package routeros

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// RESTConfig configures a REST client. Fingerprint is the lower-case hex SHA-256 of
// the router's certificate (see Fingerprint); when empty and Insecure is false, every
// request fails — call Fetch first to learn the certificate and pin it.
type RESTConfig struct {
	Host        string // host or host:port; port defaults to 443
	User        string
	Password    string
	Fingerprint string
	Insecure    bool // skip pinning entirely (CHR CI rig only)
	Timeout     time.Duration
}

// REST implements Client over the RouterOS REST API (RouterOS ≥ 7.1).
type REST struct {
	cfg  RESTConfig
	base string
	http *http.Client
}

// Fingerprint returns the lower-case hex SHA-256 of the certificate's DER bytes.
func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

var errNoPin = errors.New("routeros: no certificate fingerprint pinned (call Fetch and pin it, or set Insecure)")

// CertificateMismatchError is the pin check's refusal: the router presented a
// certificate whose fingerprint is not the pinned one. Both are lower-case hex
// SHA-256 (see Fingerprint). A caller finds it with errors.As, inside the
// *url.Error that http.Client.Do returns.
type CertificateMismatchError struct {
	Pinned    string
	Presented string
}

func (e *CertificateMismatchError) Error() string {
	return fmt.Sprintf("routeros: certificate fingerprint %s does not match pinned %s", e.Presented, e.Pinned)
}

// NewREST builds a client; it does not connect.
func NewREST(cfg RESTConfig) (*REST, error) {
	if cfg.Host == "" || cfg.User == "" {
		return nil, errors.New("routeros: host and user are required")
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 55 * time.Second // RouterOS aborts REST calls at 60 s
	}
	host := cfg.Host
	if _, _, err := net.SplitHostPort(host); err != nil {
		host = net.JoinHostPort(host, "443")
	}
	pin := strings.ToLower(cfg.Fingerprint)
	tlsCfg := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // verification is done by fingerprint below
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if cfg.Insecure {
				return nil
			}
			if pin == "" {
				return errNoPin
			}
			if len(raw) == 0 {
				return errors.New("routeros: server sent no certificate")
			}
			sum := sha256.Sum256(raw[0])
			if got := hex.EncodeToString(sum[:]); got != pin {
				return &CertificateMismatchError{Pinned: pin, Presented: got}
			}
			return nil
		},
	}
	return &REST{
		cfg:  cfg,
		base: "https://" + host + "/rest/",
		http: &http.Client{Timeout: cfg.Timeout, Transport: &http.Transport{TLSClientConfig: tlsCfg, MaxIdleConns: 4}},
	}, nil
}

// Fetch connects once without pinning and returns the router's leaf certificate.
func (r *REST) Fetch(ctx context.Context) (*x509.Certificate, error) {
	d := tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // purpose of Fetch is to learn the cert
	host := strings.TrimSuffix(strings.TrimPrefix(r.base, "https://"), "/rest/")
	conn, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, errors.New("routeros: server sent no certificate")
	}
	return certs[0], nil
}

func (r *REST) do(ctx context.Context, method, path string, body any) ([]byte, error) {
	if m, ok := body.(map[string]string); ok && m == nil {
		body = map[string]string{}
	}
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, r.base+strings.TrimPrefix(path, "/"), rdr)
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(r.cfg.User, r.cfg.Password)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := r.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		e := &Error{Status: resp.StatusCode, Message: http.StatusText(resp.StatusCode)}
		var payload struct {
			Message string `json:"message"`
			Detail  string `json:"detail"`
		}
		if json.Unmarshal(data, &payload) == nil {
			if payload.Message != "" {
				e.Message = payload.Message
			}
			e.Detail = payload.Detail
		}
		return nil, e
	}
	return data, nil
}

// decodeObjects accepts either a JSON array of objects or a single object.
func decodeObjects(data []byte) ([]Object, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if trimmed[0] == '{' {
		var o Object
		if err := json.Unmarshal(trimmed, &o); err != nil {
			return nil, err
		}
		return []Object{o}, nil
	}
	var objs []Object
	if err := json.Unmarshal(trimmed, &objs); err != nil {
		return nil, err
	}
	return objs, nil
}

// Print lists a menu. With opts it POSTs to <path>/print with .proplist/.query.
func (r *REST) Print(ctx context.Context, path string, opts *PrintOptions) ([]Object, error) {
	if opts == nil {
		data, err := r.do(ctx, http.MethodGet, path, nil)
		if err != nil {
			return nil, err
		}
		return decodeObjects(data)
	}
	body := map[string]any{}
	if len(opts.PropList) > 0 {
		body[".proplist"] = opts.PropList
	}
	if len(opts.Query) > 0 {
		body[".query"] = opts.Query
	}
	data, err := r.do(ctx, http.MethodPost, path+"/print", body)
	if err != nil {
		return nil, err
	}
	return decodeObjects(data)
}

// Add creates an object and returns its .id.
func (r *REST) Add(ctx context.Context, path string, props map[string]string) (string, error) {
	if err := checkWrite(path, props, false); err != nil {
		return "", err
	}
	data, err := r.do(ctx, http.MethodPut, path, props)
	if err != nil {
		return "", err
	}
	objs, err := decodeObjects(data)
	if err != nil || len(objs) == 0 {
		return "", fmt.Errorf("routeros: add returned no object (%v)", err)
	}
	return objs[0][".id"], nil
}

// Set changes properties of an existing object.
func (r *REST) Set(ctx context.Context, path, id string, props map[string]string) error {
	if err := checkWrite(path, props, true); err != nil {
		return err
	}
	_, err := r.do(ctx, http.MethodPatch, path+"/"+id, props)
	return err
}

// Remove deletes an object.
func (r *REST) Remove(ctx context.Context, path, id string) error {
	_, err := r.do(ctx, http.MethodDelete, path+"/"+id, nil)
	return err
}

// Move places object id before the object `before` (ordered menus only).
func (r *REST) Move(ctx context.Context, path, id, before string) error {
	_, err := r.do(ctx, http.MethodPost, path+"/move", map[string]string{"numbers": id, "destination": before})
	return err
}

// Command runs a menu command (the last path element), e.g. "system/package/update/check-for-updates".
func (r *REST) Command(ctx context.Context, path string, args map[string]string) ([]Object, error) {
	if err := checkWrite(path, args, false); err != nil {
		return nil, err
	}
	if args == nil {
		args = map[string]string{}
	}
	data, err := r.do(ctx, http.MethodPost, path, args)
	if err != nil {
		return nil, err
	}
	return decodeObjects(data)
}

var _ Client = (*REST)(nil)
