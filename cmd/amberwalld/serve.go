package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/ATGPlatforms/amberwall/internal/api"
	"github.com/ATGPlatforms/amberwall/internal/auth"
	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/engine"
	"github.com/ATGPlatforms/amberwall/internal/feeds"
	"github.com/ATGPlatforms/amberwall/internal/notify"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
	"github.com/ATGPlatforms/amberwall/internal/takeover"
	"github.com/ATGPlatforms/amberwall/web"
)

// newSender is swapped in tests to capture notifications.
var newSender = notify.NewShoutrrrSender

// apiServer is the subset of *api.Server that runServe drives. It exists so
// a test can wrap the real server and observe srv.CloseStreams() being
// called specifically — not just its effect on an SSE stream, which
// BaseContext's own ctx cancellation already produces on its own regardless
// of whether CloseStreams runs at all (review round 1, item 2: a test
// asserting only that an open stream ends, or that the shutdown log lines
// appear, still passes with the srv.CloseStreams() call below deleted).
type apiServer interface {
	Handler() http.Handler
	Run(ctx context.Context)
	CloseStreams()
}

// newAPIServer is swapped in tests to wrap the real *api.Server.
var newAPIServer = func(cfg api.Config) apiServer { return api.New(cfg) }

// newReconcileManager is swapped in tests to get hold of the manager runServe
// builds. It exists for one assertion nothing else can make: that shutdown
// really does wait for a running apply, which is a property of the
// ApplyStarted/ApplyFinished pair wired below and of nothing this process
// exposes over HTTP.
var newReconcileManager = reconcile.NewManager

// newEngine is swapped in tests to get hold of the engine.Config runServe
// builds. It exists for the same assertion newReconcileManager does: that an
// optional func field — here the resume job (M4a spec §6, D7) — was actually
// wired, which nothing this process exposes over HTTP can show.
var newEngine = engine.New

// newTakeover is swapped in tests to get hold of the takeover.Config runServe
// builds, for the same kind of assertion: that a plain field, here the log's
// target, was actually wired.
var newTakeover = takeover.New

// defaultGateway is swapped in tests to make the test's own address stand in
// for Docker's: the syslog receiver counts the lines it drops from it.
var defaultGateway = collect.DefaultGateway

// serveConfig is resolved flags → env → data/config.yaml → defaults (master
// §14; AW_SYSLOG_LISTEN was reserved and inert in M1, design §9.5 — M2a wires
// up the syslog receiver itself (Task 19) on this address, in addition to
// syslogPortFor reading it to pick the rendered syslog remote-port).
type serveConfig struct {
	DataDir      string `yaml:"dataDir"`
	Listen       string `yaml:"listen"`
	SyslogListen string `yaml:"syslogListen"`
	TLSCert      string `yaml:"tlsCert"`
	TLSKey       string `yaml:"tlsKey"`
	LogLevel     string `yaml:"logLevel"`
	InsecureHTTP bool   `yaml:"insecureHTTP"`
	BaseURL      string `yaml:"baseURL"`
	// BindAddr is AW_BIND_ADDR (docs spec §6.7 N1): the address Docker
	// publishes Amberwall's ports on. No flag and no config.yaml key — it
	// belongs to the compose file's port mappings, not to the process — so
	// the yaml tag keeps it out of the file schema, and only the environment
	// sets it. boundToLAN reads it: under the compose file the container
	// itself listens on :8443, and this is the address that says who can
	// reach it.
	BindAddr string `yaml:"-"`
	// TrustedProxiesText is the trusted-proxy setting as written (S7):
	// --trusted-proxies, AW_TRUSTED_PROXIES or trustedProxies:, resolved in
	// the same order as every setting above. TrustedProxies is it parsed.
	TrustedProxiesText string         `yaml:"trustedProxies"`
	TrustedProxies     []netip.Prefix `yaml:"-"`
}

// configErrOneLine folds a yaml or read error's multi-line message into the
// one stderr line F10 promises (docs spec §6.3, V-a3).
func configErrOneLine(err error) string {
	return strings.ReplaceAll(err.Error(), "\n", " ")
}

func loadServeConfig(args []string, stderr io.Writer) (serveConfig, error) {
	cfg := serveConfig{DataDir: "data", Listen: ":8443", SyslogListen: ":1514", LogLevel: "info"}
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := fs.String("data-dir", "", "data directory (AW_DATA_DIR)")
	listen := fs.String("listen", "", "listen address (AW_LISTEN)")
	logLevel := fs.String("log-level", "", "debug|info|warn|error (AW_LOG_LEVEL)")
	insecure := fs.Bool("insecure-http", false, "serve plain HTTP (AW_INSECURE_HTTP=1); reverse-proxy setups only")
	baseURL := fs.String("base-url", "", "public base URL for notification links (AW_BASE_URL)")
	tlsCert := fs.String("tls-cert", "", "TLS certificate file (AW_TLS_CERT)")
	tlsKey := fs.String("tls-key", "", "TLS key file (AW_TLS_KEY)")
	trustedProxies := fs.String("trusted-proxies", "", "comma-separated addresses or CIDRs of reverse proxies whose X-Forwarded-For is read (AW_TRUSTED_PROXIES)")
	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	pick := func(flagV, envKey string) string {
		if flagV != "" {
			return flagV
		}
		return os.Getenv(envKey)
	}
	over := serveConfig{
		DataDir:      pick(*dataDir, "AW_DATA_DIR"),
		Listen:       pick(*listen, "AW_LISTEN"),
		SyslogListen: os.Getenv("AW_SYSLOG_LISTEN"),
		TLSCert:      pick(*tlsCert, "AW_TLS_CERT"),
		TLSKey:       pick(*tlsKey, "AW_TLS_KEY"),
		LogLevel:     pick(*logLevel, "AW_LOG_LEVEL"),
		BaseURL:      pick(*baseURL, "AW_BASE_URL"),
		InsecureHTTP: *insecure || os.Getenv("AW_INSECURE_HTTP") == "1",

		TrustedProxiesText: pick(*trustedProxies, "AW_TRUSTED_PROXIES"),
	}
	dir := over.DataDir
	if dir == "" {
		dir = cfg.DataDir
	}
	var file serveConfig
	b, readErr := os.ReadFile(filepath.Join(dir, "config.yaml"))
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		// Docs spec §6.3 (V-a4): every read error except not-exist is a
		// config error, printed the way a malformed file is — a silently
		// skipped config.yaml falls listen, tlsCert and trustedProxies back
		// to their defaults with nobody told, and under the image's nonroot
		// user that is a root-owned 0600 file.
		readErr = fmt.Errorf("config.yaml: %w", readErr)
		fmt.Fprintln(stderr, configErrOneLine(readErr))
		return cfg, readErr
	}
	if readErr == nil {
		if err := yaml.Unmarshal(b, &file); err != nil {
			// serveCmd and healthcheckCmd exit on this without a word of
			// their own, so the reason is printed here, as the flag set
			// prints its own refusals (F10): one line, naming the file, in
			// both commands' stderr. A type error's yaml message runs over
			// several lines; the fold keeps the one-line promise (V-a3).
			err = fmt.Errorf("config.yaml: %w", err)
			fmt.Fprintln(stderr, configErrOneLine(err))
			return cfg, err
		}
	}
	merge := func(dst *string, vals ...string) {
		for _, v := range vals {
			if v != "" {
				*dst = v
				return
			}
		}
	}
	merge(&cfg.DataDir, over.DataDir, file.DataDir)
	merge(&cfg.Listen, over.Listen, file.Listen)
	merge(&cfg.SyslogListen, over.SyslogListen, file.SyslogListen)
	merge(&cfg.TLSCert, over.TLSCert, file.TLSCert)
	merge(&cfg.TLSKey, over.TLSKey, file.TLSKey)
	merge(&cfg.LogLevel, over.LogLevel, file.LogLevel)
	merge(&cfg.BaseURL, over.BaseURL, file.BaseURL)
	merge(&cfg.TrustedProxiesText, over.TrustedProxiesText, file.TrustedProxiesText)
	cfg.InsecureHTTP = over.InsecureHTTP || file.InsecureHTTP
	cfg.BindAddr = strings.TrimSpace(os.Getenv("AW_BIND_ADDR"))
	proxies, err := parseTrustedProxies(cfg.TrustedProxiesText)
	if err != nil {
		// serveCmd exits on this without a word of its own, so the reason is
		// printed here, as the flag set prints its own refusals.
		fmt.Fprintln(stderr, err)
		return cfg, err
	}
	cfg.TrustedProxies = proxies
	return cfg, nil
}

// parseTrustedProxies reads the trusted-proxy setting (S7): addresses or
// CIDRs, separated by commas. A bare address is a prefix of its own length,
// and an IPv4-mapped IPv6 address or CIDR is read as the IPv4 address or CIDR
// it carries, because the API compares peers unmapped (final review, M4). An
// IPv4-mapped CIDR shorter than /96 reaches past the IPv4 addresses, and it
// stops start-up, as any other entry that is not an address or CIDR does.
func parseTrustedProxies(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, field := range strings.Split(s, ",") {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		if p, err := netip.ParsePrefix(field); err == nil {
			if p.Addr().Is4In6() {
				if p.Bits() < 96 {
					return nil, fmt.Errorf("AW_TRUSTED_PROXIES: %q is an IPv4-mapped prefix shorter than /96: write it as an IPv4 CIDR", field)
				}
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(field)
		if err != nil {
			return nil, fmt.Errorf("AW_TRUSTED_PROXIES: %q is not an address or CIDR", field)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

// logTrustedProxies says once, at start, which proxies' X-Forwarded-For the
// API reads (S7), and warns when one of them covers every address: a client
// can then put any address it likes in front of the real one.
func logTrustedProxies(proxies []netip.Prefix) {
	if len(proxies) == 0 {
		return
	}
	list := make([]string, 0, len(proxies))
	for _, p := range proxies {
		list = append(list, p.String())
	}
	slog.Info("trusting X-Forwarded-For from these proxies", "proxies", strings.Join(list, ","))
	for _, p := range proxies {
		if p.Bits() == 0 {
			slog.Warn("AW_TRUSTED_PROXIES trusts every address: every client can then choose its own address", "proxy", p.String())
		}
	}
}

// tlsProvided reports whether the operator supplied their own certificate and
// key. Both halves are needed: one without the other means ensureTLS falls
// back to the generated self-signed pair, and HSTS against that is a lockout
// (Task 26; api.Config.TLSProvided, reconcile.ManagerConfig.TLSProvided).
func tlsProvided(cfg serveConfig) bool { return cfg.TLSCert != "" && cfg.TLSKey != "" }

// boundToLAN is audit item seventeen's third reading (Task 26): a listen
// address with no host binds every interface, which is exactly what master
// §12 says not to do by default. net.IP.IsUnspecified, not a fixed list of
// string prefixes, is what actually answers "every interface": it is true
// for 0.0.0.0 and for every spelling of IPv6's wildcard (:: and its
// equivalent ::0), so a listen address is only "on your network" once it
// names a real address the operator chose. A host SplitHostPort cannot even
// parse, or one ParseIP does not recognise as an IP at all (a hostname, e.g.
// AW_LISTEN=router.lan:8443), is treated as chosen too — the operator wrote
// something specific, even if it is not a literal address (review round 1,
// important 1: the earlier string-prefix version false-passed [::]:8443).
func boundToLAN(cfg serveConfig) bool {
	host, _, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return false
	}
	if host != "" {
		return specificAddress(host)
	}
	// Under the compose file the container listens on every address
	// (AW_LISTEN=:8443) and Docker publishes the port on AW_BIND_ADDR alone,
	// so that address is what says who can reach Amberwall — the same rule a
	// listen host is judged by (docs spec §6.7 N1). Without it, a bare port
	// means every interface, as before.
	return specificAddress(cfg.BindAddr)
}

// bindAddrUnspecific reports AW_BIND_ADDR set to a wildcard (docs spec §6.7
// N1): the household's fix is in .env, where the compose file reads it —
// telling them to change AW_LISTEN, as the old advice did, would stop the
// container. Unset is not unspecific: a bare-port listen without AW_BIND_ADDR
// keeps the AW_LISTEN advice, exactly as an install outside Docker reads.
// And a listen address that names a host decides alone (boundToLAN reads it
// alone), so the advice switches only when the listen port is bare.
func bindAddrUnspecific(cfg serveConfig) bool {
	host, _, err := net.SplitHostPort(cfg.Listen)
	if err != nil || host != "" {
		return false
	}
	return cfg.BindAddr != "" && !specificAddress(cfg.BindAddr)
}

// specificAddress is boundToLAN's rule for one host or address: a real IP
// that is not a wildcard, or a name the operator wrote on purpose; an empty
// address binds every interface. One surrounding pair of brackets comes off
// first, because Docker's port syntax writes an IPv6 host that way
// ("[::]:8443:8443"), and [::] is the IPv6 wildcard — not a name.
func specificAddress(host string) bool {
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if host == "" {
		return false
	}
	ip := net.ParseIP(host)
	return ip == nil || !ip.IsUnspecified()
}

// syslogTarget is where the router sends its log when that is not
// Amberwall's own address: AW_BIND_ADDR, when it names one IPv4 address and
// AW_HOST_IP is unset. Compose publishes the port for the router's log on
// AW_BIND_ADDR alone, so that is the one place the log can arrive, even when
// the address lies outside the router's networks. A wildcard, an IPv6
// address, a name or an unset AW_BIND_ADDR gives "", and so does a set
// AW_HOST_IP, which wins everywhere: the log then goes to Amberwall's own
// address (render.Params.LogTarget).
func syslogTarget(cfg serveConfig) string {
	if strings.TrimSpace(os.Getenv("AW_HOST_IP")) != "" {
		return ""
	}
	a, _ := netip.ParseAddr(cfg.BindAddr) // a name, or nothing, parses as no address at all
	if !a.Is4() || a.IsUnspecified() {
		return ""
	}
	return a.String()
}

// ensureTLS returns the configured cert/key pair or generates a self-signed
// one under data/tls (master §9: HTTPS by default).
func ensureTLS(dataDir string, cfg serveConfig) (certFile, keyFile string, err error) {
	if cfg.TLSCert != "" && cfg.TLSKey != "" {
		return cfg.TLSCert, cfg.TLSKey, nil
	}
	dir := filepath.Join(dataDir, "tls")
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if _, statErr := os.Stat(certFile); statErr == nil {
		return certFile, keyFile, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	host, _ := os.Hostname()
	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()),
		Subject:      pkix.Name{CommonName: "amberwall"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost", host},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", "", err
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return "", "", err
	}
	slog.Info("generated self-signed TLS certificate", "path", certFile)
	return certFile, keyFile, nil
}

func parseLogLevel(s string) slog.Level {
	switch strings.ToLower(s) {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// fastPollIntervals shrinks every poll interval to 50 ms when
// AW_DEV_FAST_POLL=1 (development and tests only — never point this at a
// production router).
func fastPollIntervals() map[string]time.Duration {
	if os.Getenv("AW_DEV_FAST_POLL") != "1" {
		return nil
	}
	d := 50 * time.Millisecond
	return map[string]time.Duration{"interfaces": d, "leases": d, "resource": d, "arp": d, "wifi": d}
}

func envDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// syslogOff reports whether listen explicitly switches the syslog receiver
// off (AW_SYSLOG_LISTEN=off, case-insensitive; also accepted in the YAML
// syslogListen key), for an operator who cannot expose the syslog port at
// all — a host already running its own syslog daemon, or a deployment that
// only wants polling (fix round 3). This is deliberately separate from an
// empty/unset value, which still means "use the default" (fix round 2's
// empty-means-default merge semantics are unchanged).
func syslogOff(listen string) bool {
	return strings.EqualFold(strings.TrimSpace(listen), "off")
}

// syslogDisabled reports whether cfg explicitly switches the syslog receiver
// off. Exposed as its own predicate so loadServeConfig's resolution of
// AW_SYSLOG_LISTEN=off is directly testable without also exercising
// runServe's full wiring (fix round 3).
func syslogDisabled(cfg serveConfig) bool {
	return syslogOff(cfg.SyslogListen)
}

// syslogPortFor is the port the renderer tells the router to send syslog to.
// The compose file listens on 5514 and publishes 5514, a port the router
// reaches directly, so it goes to the router as it is, like any other port.
// Port 1514 becomes 514: a compose file that publishes this computer's 514
// onto 1514 in the container keeps the router logging to 514. Switching the
// local receiver off (AW_SYSLOG_LISTEN=off) does not change what the router
// itself is told: the router keeps logging to 514 regardless of whether
// amberwalld is currently listening for it (fix round 3).
func syslogPortFor(listen string) int {
	if listen == "" || syslogOff(listen) {
		return 514
	}
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return 514
	}
	n, err := strconv.Atoi(port)
	if err != nil || n == 1514 {
		return 514
	}
	return n
}

// syslogPortNote is the one startup line that explains the mapping above. An
// operator who sets AW_SYSLOG_LISTEN=:1514 on bare metal gets a router logging
// to a port nobody listens on — nothing forwards 514 to 1514 there, as an old
// compose file did — and the only symptom is an audit item reading "could not
// check" (D27, afternoon finding 10's observability gap). Exactly that address
// is mapped; every other one is rendered verbatim and has nothing to explain,
// so the note is empty and nothing is logged.
func syslogPortNote(listen string) string {
	if _, port, err := net.SplitHostPort(listen); err != nil || port != "1514" {
		return ""
	}
	return "the router will be told to log to port 514, which reaches Amberwall only if this computer's port 514 is forwarded to port 1514"
}

// queryLogEnabled is the query log's switch at start-up; the default is on
// (D3), so an unreadable or absent setting means on. Only the initial state
// is read here — every later move of the switch arrives through
// reconcile.QueryLogControl.SetEnabled, not through this.
func queryLogEnabled(ctx context.Context, st *store.Store) bool {
	v, ok, err := st.Settings.Get(ctx, store.SettingDNSQueryLog)
	return err != nil || !ok || v != "off"
}

// probeDNSAddr returns the resolver func the health probe queries after an
// apply: the router itself, read fresh from settings on every call rather
// than resolved once here and frozen into ManagerConfig (I5, whole-branch
// review) — a fresh install's daemon starts before the first Connect, so
// router.host is unset at start-up, and a value captured then would leave
// the DNS check silently "skipped" for the rest of the process's life, with
// nothing logged to explain why. AW_PROBE_DNS=off disables the check
// outright (the CHR rig, where QEMU user-mode networking does not forward
// UDP/53 into the guest) and stays silent — that is an explicit operator
// choice, not a gap worth logging on every apply.
func probeDNSAddr(ctx context.Context, st *store.Store) func() string {
	return func() string {
		if os.Getenv("AW_PROBE_DNS") == "off" {
			return ""
		}
		host, _, err := st.Settings.Get(ctx, "router.host")
		if err != nil || host == "" {
			slog.Info("probe: skipping the post-apply DNS check — no router address is known yet")
			return ""
		}
		if h, _, splitErr := net.SplitHostPort(host); splitErr == nil {
			host = h
		}
		return net.JoinHostPort(host, "53")
	}
}

// lastSyslogAt is internal/takeover.Config's LastSyslogAt: the syslog
// receiver's most recently stored line, for step 6's "the router has talked
// to us since the reset" check (design §4). Read from the store on every
// call, exactly like probeDNSAddr above, rather than cached anywhere: the
// engine processes syslog off its own channel, and a value cached elsewhere
// could read stale by exactly the race step 6 exists to catch.
func lastSyslogAt(ctx context.Context, st *store.Store) func() time.Time {
	return func() time.Time {
		rows, err := st.Syslog.List(ctx, 1)
		if err != nil || len(rows) == 0 {
			return time.Time{}
		}
		return rows[0].At
	}
}

// routerAddrs resolves the managed router's address(es) for the syslog source
// filter. A hostname is resolved once at start-up; a change needs a restart,
// which is also when a router's address realistically changes.
func routerAddrs(ctx context.Context, st *store.Store) []netip.Addr {
	host, _, err := st.Settings.Get(ctx, "router.host")
	if err != nil || host == "" {
		return nil
	}
	if h, _, splitErr := net.SplitHostPort(host); splitErr == nil {
		host = h
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.Unmap())
	}
	return out
}

// maintenance runs maintainOnce at once, then every hour until ctx ends.
func maintenance(ctx context.Context, st *store.Store) {
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	maintainOnce(ctx, st, time.Now())
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			maintainOnce(ctx, st, time.Now())
		}
	}
}

// maintainOnce is one hour's housekeeping at now: it prunes sessions, metrics,
// events, alarms and the audit log, and makes a backup when the last one is
// older than 24 h (master §14; retention M1 design §6, launch-safety spec S2).
// The prunes come first, because the backup check returns early.
func maintainOnce(ctx context.Context, st *store.Store, now time.Time) {
	if err := st.Sessions.DeleteExpired(ctx); err != nil {
		slog.Error("prune sessions", "err", err)
	}
	if err := st.Metrics.Prune(ctx, now.Add(-7*24*time.Hour)); err != nil {
		slog.Error("prune metrics", "err", err)
	}
	if err := st.Events.Prune(ctx, now); err != nil {
		slog.Error("prune events", "err", err)
	}
	if err := st.Alarms.Prune(ctx, now); err != nil {
		slog.Error("prune alarms", "err", err)
	}
	if err := st.Audit.Prune(ctx, now); err != nil {
		slog.Error("prune audit log", "err", err)
	}
	last, _, err := st.Settings.Get(ctx, "backup.last")
	if err != nil {
		slog.Error("read backup.last", "err", err)
		return
	}
	lastUnix, _ := strconv.ParseInt(last, 10, 64)
	if now.Sub(time.Unix(lastUnix, 0)) < 24*time.Hour {
		return
	}
	if err := st.Backup(ctx, 14); err != nil {
		slog.Error("backup", "err", err)
		return
	}
	if err := st.Settings.Set(ctx, "backup.last", strconv.FormatInt(now.Unix(), 10)); err != nil {
		slog.Error("write backup.last", "err", err)
	}
}

// routerBusy is the disconnect gate's rule (D21), as a function of the two
// facts it reads rather than of where it reads them — runServe wires it below
// to the reconcile manager's own apply state and to the store's take-over row,
// and a test can hand it either without a router, a store or a daemon.
//
// Both signals already exist and neither is duplicated here: an apply is
// reconcile's ApplyState().Running, and a take-over is the store's active job
// — minus a preflight the wizard stopped on a blocker, which is "active" only
// in the sense that nothing has retired it. That record has no step after it
// and nothing to wait for, and forgetting the router is exactly how a household
// starts again after one, so treating it as busy would leave the screen asking
// them to wait for a set-up that never finishes (takeover.BlockedPreflight
// carries the rule; Job.Start reads the same one to let the wizard look again).
//
// A store failure comes back as itself, not as busy: it is an error line to
// show, not a reason to tell the household something is running.
func routerBusy(applyRunning func() bool, active func(context.Context) (store.TakeoverJob, bool, error)) func(context.Context) error {
	return func(ctx context.Context) error {
		if applyRunning() {
			return api.ErrRouterBusy
		}
		job, ok, err := active(ctx)
		if err != nil {
			return err
		}
		if ok && !takeover.BlockedPreflight(job) {
			return api.ErrRouterBusy
		}
		return nil
	}
}

// reconcile declares its two Protect seams as interfaces so it does not import
// internal/engine (decision P27 — it does import internal/feeds, for the
// catalogue and the cache formula), which means runServe below is the first
// and only place the real service and the real log are ever checked against
// them; these lines make that check happen
// at compile time rather than at the ManagerConfig literal, so a signature
// that drifts names the type that drifted. api.Feeder is the third of them,
// for the same reason: the refresh button and the "protect" SSE kind reach
// the API through an interface, so this is where the real service meets it.
var (
	_ reconcile.FeedsSource     = (*feeds.Service)(nil)
	_ reconcile.QueryLogControl = (*engine.DNSLog)(nil)
	_ api.Feeder                = (*feeds.Service)(nil)
)

// httpReadTimeout and httpIdleTimeout are the web server's limits
// (launch-safety spec S6b): variables so a test can make them small.
var (
	httpReadTimeout = 60 * time.Second
	httpIdleTimeout = 120 * time.Second
)

// newHTTPServer is the web server runServe runs: h on listen. ReadTimeout
// bounds how long a request may take to arrive, body included, and
// IdleTimeout how long a kept-alive connection may wait for the next one
// (S6b). It has no WriteTimeout, on purpose: that would cut the SSE stream
// and the handlers that run for minutes (Connect, the take-over Review).
// ReadTimeout does not cut them: HTTP/1.1 clears the read deadline once the
// body has been read, and HTTP/2, which browsers use over TLS, only closes
// the request body when it fires.
func newHTTPServer(ctx context.Context, listen string, h http.Handler) *http.Server {
	return &http.Server{Addr: listen, Handler: h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       httpReadTimeout,
		IdleTimeout:       httpIdleTimeout,
		// BaseContext ties every request's r.Context() to the same
		// cancellation as everything else here (default would otherwise be
		// context.Background(), immune to it): a Connect handler mid-flight
		// when shutdown begins sees it through its own ctx-aware calls (SSH
		// dial/exec, store writes) and has a chance to unwind on its own,
		// well within Shutdown's 5 s grace below, instead of depending
		// solely on rm.shutdown's closed flag as a backstop (Task 23 review,
		// fix round 1).
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
}

// runServe wires and runs everything; serveCmd adds signal handling.
func runServe(ctx context.Context, cfg serveConfig, stderr io.Writer) int {
	setUmask()
	slog.SetDefault(slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: parseLogLevel(cfg.LogLevel)})))
	// The one warning fastPollIntervals cannot give itself: it is a pure
	// lookup, and every test that shrinks the intervals (and the CHR rig)
	// relies on it, so only the daemon's own start-up says once what is on.
	// Same shape and level as the
	// AW_INSECURE_HTTP warning below: both are development-only switches
	// that must never be left on against a real router.
	if os.Getenv("AW_DEV_FAST_POLL") == "1" {
		slog.Warn("polling every 50ms (AW_DEV_FAST_POLL=1) — development and tests only; never point this at a production router")
	}
	logTrustedProxies(cfg.TrustedProxies)
	// One Amberwall at a time on a data directory (launch-safety spec O8).
	release, err := acquireDataLock(cfg.DataDir)
	if errors.Is(err, errDataDirInUse) {
		fmt.Fprintf(stderr, "Another Amberwall is already using %s. Stop it first.\n", cfg.DataDir)
		return 1
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer release()
	key, err := ensureMasterKey(cfg.DataDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	tightenDataDir(cfg.DataDir)
	st, err := store.Open(ctx, cfg.DataDir, key)
	if err != nil {
		fmt.Fprintln(stderr, openFailure(err, cfg.DataDir))
		return 1
	}
	defer func() {
		slog.Info("shutting down: closing the database")
		_ = st.Close()
	}()
	// P14: one flush of the usage unit, after every goroutine that could
	// still be feeding it has joined and before the store below goes away.
	// usage is not built yet (that happens further down, once the engine
	// and the attribution cache exist); the closure reads the variable, not
	// its value, so it sees whatever is there at shutdown. A nil usage
	// means an early return happened before it was ever built — nothing to
	// flush. WithoutCancel: by the time this runs, the caller's context is
	// already cancelled (SIGTERM), and a cancelled context would fail the
	// write this flush exists to perform.
	var usage *engine.Usage
	defer func() {
		if usage == nil {
			return
		}
		slog.Info("shutting down: flushing usage")
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		usage.Flush(fctx)
	}()
	// Every long-lived goroutine below is started through spawn, which this
	// WaitGroup joins. Registered after st.Close's and the usage flush's
	// defers so Go's LIFO defer order runs this one before both: nothing is
	// still touching the store when it goes away (M1 carry-forward, spec §12).
	//
	// ctx is shadowed with a cancellable child of itself (cancelShutdown's
	// defer below, registered after rm.shutdown's, fires before either
	// join): a caller's SIGTERM already cancels the parent and so this, but
	// some returns below never do — the listen address is already taken, or
	// ensureTLS fails — and without an explicit cancel here every spawned
	// goroutine would still be waiting on <-ctx.Done() forever, deadlocking
	// wg.Wait/rm.shutdown instead of the clean exit they exist to guarantee.
	// It also becomes httpSrv's BaseContext below, so an in-flight Connect
	// handler (bootstrapRouter alone can take minutes) observes the same
	// cancellation and has a chance to unwind on its own, rather than
	// relying solely on rm.shutdown's closed flag to stop it from starting a
	// runner (Task 23 review, fix round 1).
	ctx, cancelShutdown := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() {
		slog.Info("shutting down: waiting for goroutines to stop")
		wg.Wait()
	}()
	spawn := func(name string, fn func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fn()
			slog.Debug("goroutine stopped", "name", name)
		}()
	}
	// Declared before the feeds service and the engine so that all three
	// hooks that reach the list sync — feeds' AfterCycle, the engine's
	// OnReboot and the manager's own ApplyFinished — can be wired here and
	// still find a manager built below (it needs the feeds service in turn).
	// rm.resetDeviceMode is wired the same way, for the same reason.
	//
	// An atomic pointer rather than a plain one: newReconcileManager can
	// publish the manager before it returns — a test's wrapper hands it to
	// another goroutine from inside the call — so one of those hooks can run
	// while this function is still inside the call that assigns this, and the
	// race detector fails the build on a plain variable (make test runs
	// -race; TestShutdownWaitsForARunningApply is the witness).
	var rec atomic.Pointer[reconcile.Manager]
	// The same indirection for the routerManager: the engine's update-check
	// hook is wired before rm exists, and the engine's tick can call it
	// concurrently with this assignment (TestShutdownWaitsForARunningApply
	// is the rec-side witness for exactly this shape).
	var rmRef atomic.Pointer[routerManager]
	eng := newEngine(st, engine.Config{
		// Dynamic address-list rows do not survive a reboot (spec §5), so
		// the lists are re-synced the moment the uptime check sees one. The
		// "system started" line does not fire this: anyone on the LAN can
		// send it (launch-safety spec S2).
		OnReboot: func() {
			if r := rec.Load(); r != nil {
				r.Poke()
			}
		},
		// The pause deadlines that have passed (M4a spec §6, D7). The tick
		// runs every 15 s, comfortably inside the one-minute granularity the
		// spec asks for, and a deadline that passed while this process was
		// down is resumed on the first tick after start. rec is the same
		// atomic pointer OnReboot above reads, for the same reason: this
		// closure is wired before the manager it calls exists.
		ResumeDue: func(ctx context.Context, now time.Time) error {
			r := rec.Load()
			if r == nil {
				return nil
			}
			return r.ResumeDue(ctx, now)
		},
		// The opt-in update check's one-off client (M4b spec §9), read
		// through rmRef for the same reason as rec above. Nothing answers
		// when no router is configured — currentClient says so — and the
		// check has nothing to ask until one is.
		RouterClient: func() (routeros.Client, error) {
			m := rmRef.Load()
			if m == nil {
				return nil, errors.New("no router is connected yet")
			}
			return m.currentClient()
		},
		// Whether the household has "Tell me about hits" on (M5b spec
		// §4.3): the engine asks before raising threat_hit, so a router
		// that still logs cannot notify against the household's choice.
		// Read through rec for the same reason as ResumeDue above; with no
		// manager yet nothing has been applied, and hits raise as they
		// always have.
		LogHits: func(ctx context.Context) (bool, error) {
			r := rec.Load()
			if r == nil {
				return true, nil
			}
			return r.LogHits(ctx)
		},
	})
	// The lists Amberwall keeps on the host (spec §4). Built before the
	// reconcile manager, because the manager reads the feeds table for the
	// cache size and the resolver addresses, and before the query log, which
	// classifies against this service's matcher and applied document.
	feedsSvc := feeds.New(feeds.Config{
		Store: st,
		Dir:   filepath.Join(cfg.DataDir, "feeds"),
		// Spec §4's schedule runs once a router is managed; an explicit
		// refresh is never gated (decision P30).
		Ready: func() bool {
			managed, _, err := st.Settings.Get(ctx, reconcile.SettingManaged)
			return err == nil && managed == "1"
		},
		// The Amberwall host's own address, which Assemble cuts out of every
		// threat list (D5, decision P20). A func, because a fresh install's
		// daemon starts before the first Connect.
		HostIP: func() string {
			v, _, err := st.Settings.Get(ctx, reconcile.SettingHostIP)
			if err != nil {
				return ""
			}
			return v
		},
		// Spec §5's first trigger: after every cycle, whether or not a file
		// changed. A no-op sync is one print per list, and a cycle that
		// fetched nothing is exactly the cycle a rebooted router needs.
		AfterCycle: func(*feeds.Assembly) {
			if r := rec.Load(); r != nil {
				r.Poke()
			}
		},
	})
	// The destination-naming cache (M3c spec §6), fed by the lookup log
	// below and read by the usage unit at a tuple's first sighting.
	answers := engine.NewAnswers()
	// D13's local day is the household's, and a TZ that did not resolve
	// falls back to UTC silently, so the zone this process actually got is
	// worth one line at start-up.
	slog.Info("timezone", "local", time.Local.String())
	// The usage unit (spec §5): the same attribution cache as both logs, the
	// host's own timezone for "today" (D13; TZ in the compose file).
	usage = engine.NewUsage(engine.UsageConfig{Store: st, Attr: eng.Attribution(), Answers: answers, Local: time.Local})
	eng.SetUsage(usage)
	// The per-client query log (spec §6). Its switch defaults to on (D3); its
	// two retentions are not passed here at all, because the rollup
	// scheduler's prune reads them from the store at every hour and falls
	// back to the spec's defaults NewDNSLog fills in (ruling R12) — a value
	// read once here would only ever be the stale copy of that.
	queryLog := engine.NewDNSLog(engine.DNSLogConfig{
		Store: st,
		// One seam, so a query is classified against a document and the
		// matcher built for it: the feeds service swaps the pair together
		// under its own lock, and reading them one at a time would give that
		// back up. Matcher and Doc stay wired as the fallback the seam
		// documents.
		Snapshot: feedsSvc.Snapshot,
		Matcher:  feedsSvc.Matcher,
		Doc:      feedsSvc.Intent,
		Enabled:  queryLogEnabled(ctx, st),
		Answers:  answers,
		// Spec §6/D7's other half: switching the log off makes the cache
		// and the usage unit forget what they already knew, under the log's
		// own write lock and before the stored rows go.
		OnDisabled: func() { answers.Reset(); usage.ForgetNames() },
	})
	eng.SetDNSLog(queryLog)
	// The blocked connections the firewall logs (spec §7). Same attribution
	// cache as the query log above (decision P8): one device table, one
	// name, whichever log the household is reading.
	hitsLog := engine.NewHitsLog(engine.HitsLogConfig{Store: st, Attr: eng.Attribution()})
	eng.SetHitsLog(hitsLog)

	// The rollup scheduler (spec §9, D9): every fold and every setting-driven
	// prune, with both caches' sweeps on its hourly step. The lookup log's
	// own hour went with it (P7).
	rollups := engine.NewRollups(engine.RollupsConfig{Store: st, QueryLog: queryLog, Local: time.Local,
		Sweeps: []func(time.Time){eng.Attribution().Sweep, answers.Sweep}})
	eng.SetRollups(rollups)
	nrouter := notify.NewRouter(newSender())
	if chs, err := api.LoadChannels(ctx, st); err != nil {
		slog.Error("load notification channels", "err", err)
	} else if chs != nil {
		nrouter.SetChannels(chs)
	}
	rm := newRouterManager(st, eng)
	rmRef.Store(rm)
	// rm's own collector-runner goroutine(s) are not spawned above (launch
	// starts them, not runServe directly) — joined the same way, still ahead
	// of st.Close's defer. shutdown (not the plain wait it replaced) also
	// closes rm permanently first, so a Connect or a re-pin racing this can
	// never start a runner after the join below has already returned (Task
	// 23 review, fix round 1).
	defer func() {
		slog.Info("shutting down: stopping collectors")
		rm.shutdown()
	}()
	// Registered after rm.shutdown's defer, so LIFO order runs this first of
	// the four: cancel, then join (rm.shutdown, wg.Wait), then the usage
	// flush, then close.
	defer cancelShutdown()
	// syslogStats is the receiver's counters, handed to the API for the
	// health block and read by the security check; nil when the receiver is
	// off (the block shows that as null, P13). Declared here, before the
	// manager, and set once the receiver is built below.
	var syslogStats func() collect.SyslogStats
	rec.Store(newReconcileManager(reconcile.ManagerConfig{
		Store:  st,
		Client: rm.currentClient,
		SSH:    rm.dialSSH,
		// Pause/Resume gate the pollers during an apply (master §4.5): held
		// from the first operation until the post-apply probe passes (or the
		// apply aborts), so telemetry never races configuration.
		Pause:  rm.pausePollers,
		Resume: rm.resumePollers,
		// ApplyStarted/ApplyFinished join the running apply's own goroutine
		// onto wg, the same WaitGroup spawn uses for every other long-lived
		// goroutine (M6, whole-branch review): runApply is deliberately
		// started with `go` + context.WithoutCancel so it outlives the
		// request that triggered it, but nothing previously made shutdown
		// wait for it too — a SIGTERM during an apply could let st.Close()
		// run while finishApply was still writing the version row. wg.Add(1)
		// runs synchronously inside StartApply, before the goroutine is
		// spawned, exactly the way spawn's own wg.Add(1) precedes its `go`.
		ApplyStarted: func() { wg.Add(1) },
		ApplyFinished: func() {
			wg.Done()
			// Spec §5: a poke that found an apply running waits for it. Only
			// a DEFERRED poke is re-queued — the list sync holds the same
			// lock and fires this same hook, so an unconditional re-queue
			// would have every sync poke the next one for ever.
			if r := rec.Load(); r != nil {
				r.PokeIfDeferred()
			}
		},
		// A version that becomes current rewrites router.wan_interface — on
		// a fresh install that is Adopt, after the Connect-started runner is
		// already polling with no name. The live pollers learn the name at
		// once, so the engine watches the chosen port without waiting for a
		// restart (spec D2 ⚑).
		WANInterfaceSet: rm.nameWAN,
		// RepinREST is the audit's certificate fix's own re-pin seam
		// (Task 19). rm.repinREST is the verified check: the pin moves only
		// when the router's secure shell names the certificate the fix
		// expects, with the fingerprint the router presents (M5c §3.7).
		RepinREST:  rm.repinREST,
		SyslogPort: syslogPortFor(cfg.SyslogListen),
		// The log's target when it is not Amberwall's own address; the
		// take-over below gets the same one.
		SyslogTarget: syslogTarget(cfg),
		DailyAt:      envDefault("AW_DRIFT_DAILY_AT", "04:00"),
		DNSAddr:      probeDNSAddr(ctx, st),
		// AW_HOST_IP wins over the router's answer at every review, as it
		// does at take-over (takeover.DefaultHostAddress; launch-safety spec
		// T4).
		HostIPOverride: strings.TrimSpace(os.Getenv("AW_HOST_IP")),
		// TLSProvided/BoundToLAN/BindAddrUnspecific/LastSyslogAt feed audit item seventeen's
		// reading of Amberwall's own posture (Task 26); LastSyslogAt is the
		// same store-backed closure takeover.Config.LastSyslogAt uses below,
		// so item eleven and item seventeen never disagree about when the
		// router last spoke.
		TLSProvided:        tlsProvided(cfg),
		BoundToLAN:         boundToLAN(cfg),
		BindAddrUnspecific: bindAddrUnspecific(cfg),
		LastSyslogAt:       lastSyslogAt(ctx, st),
		// Read each time the security check runs: the receiver is built
		// after the manager.
		LogDroppedAsDocker: func() bool { return syslogStats != nil && syslogStats().DroppedAsDocker() },
		// The Protect screen's two seams (decision P27): reconcile names both
		// as interfaces so it imports neither feeds nor engine, and this is
		// the one place the real service and the real log are handed to it.
		Feeds:    feedsSvc,
		QueryLog: queryLog,
		// The router's own rule counters, adapted here because reconcile does
		// not import engine (decision P41).
		RuleCounters: func() map[string]reconcile.RuleCount {
			out := map[string]reconcile.RuleCount{}
			for k, v := range eng.RuleCounters() {
				out[k] = reconcile.RuleCount{Packets: v.Packets, Bytes: v.Bytes, Since: v.Since}
			}
			return out
		},
		// The engine's last observed WAN address, for the VPN screen's
		// carrier-NAT verdict — a plain method value, reconcile still not
		// importing engine (decision P41).
		WANAddress: eng.WANAddress,
		// The engine's last observed MikroTik DDNS name from /ip/cloud, the
		// endpoint a cloud-mode VPN is reached at (M4b spec §7) — the same
		// device, the same reason.
		CloudName: eng.CloudName,
	}))
	// rm.launch (Connect, a confirmed re-pin, and the initial start) resets
	// the cached device-mode on every reconnect (fix round 1, item 2); wired
	// here since rec depends on rm and so cannot exist any earlier.
	rm.resetDeviceMode = rec.Load().ResetDeviceMode
	// A re-pin that adopts the certificate www-ssl serves asks for a drift
	// check straight away, wired the same way for the same reason.
	rm.driftSoon = rec.Load().CheckDriftSoon
	// Disconnect must not forget a router out from under an apply or a
	// take-over (D21): the gate is the rule those two already carry, read from
	// where each keeps it (routerBusy above).
	rm.busy = routerBusy(
		func() bool {
			r := rec.Load()
			return r != nil && r.ApplyState().Running
		},
		st.Takeover.Active,
	)
	tk := newTakeover(takeover.Config{
		Store: st, Manager: rec.Load(),
		DialSSH:  routeros.DialSSH,
		DialREST: newClient,
		// Reconnect re-opens the server's own router session with the
		// credentials the take-over just recorded, which also refreshes the
		// syslog allow-list exactly as any other reconnect does (spec §4).
		Reconnect: rm.reconnect,
		Pause:     rm.pausePollers,
		Resume:    rm.resumePollers,
		// HostIP is left nil deliberately: takeover.New defaults it to
		// DefaultHostAddress, which asks the router what address this
		// session came from. Nothing in cmd can improve on that answer, and
		// AW_HOST_IP is read inside it.
		SyslogPort:   syslogPortFor(cfg.SyslogListen),
		SyslogTarget: syslogTarget(cfg),
		LastSyslogAt: lastSyslogAt(ctx, st),
		// Audit is step 9's hardening check. rec.TakeoverAuditStep() (Task 21
		// fix round 1, ruling R45) is the one place that decides how this
		// reads the router: a plain rec.CheckDrift here would hit its own
		// "an apply is running" gate, because Confirm's job still holds
		// HoldApply at this point and only releases it after step 9 — so it
		// silently returned nothing, and items eight/nine read "could not
		// check" on every take-over. TakeoverAuditStep uses the ungated
		// check instead (its own doc comment).
		Audit: rec.Load().TakeoverAuditStep(),
	})
	obs := make(chan collect.Observation, 64)
	spawn("engine", func() { // single engine consumer (engine.Process contract)
		for {
			select {
			case <-ctx.Done():
				return
			case o := <-obs:
				if err := eng.Process(ctx, o); err != nil {
					slog.Error("engine process", "err", err)
				}
				// account lines also trigger a drift check (spec §6). The
				// engine cannot do this itself: it must not import reconcile.
				if o.Kind == collect.KindSyslog && o.Syslog != nil && o.Syslog.Class == "account" {
					rec.Load().NoteAccountEvent(ctx, o.Syslog.Event, o.Syslog.At)
				}
			}
		}
	})
	// syslog receiver (spec §7): accepts only the managed router's address,
	// refreshed on every (re)connect via rm.onConnected rather than resolved
	// once at start-up — a fresh install used to need a restart after its
	// first Connect before the receiver would accept anything at all (review
	// finding, fix round 1, item 6). The receiver itself always runs: an
	// empty allow-list already accepts nothing (SyslogReceiver's own rule),
	// so there is nothing to gain by withholding the goroutine too. The one
	// exception is an explicit AW_SYSLOG_LISTEN=off (fix round 3): an
	// operator who cannot expose the syslog port at all — a host already
	// running its own syslog daemon, or a deployment that only wants polling
	// — needs the receiver never constructed at all, not merely one that ends
	// up accepting nothing.

	// The mapped-port note comes first, so an operator reading the log sees
	// what the router is being told even when the bind that follows fails.
	if note := syslogPortNote(cfg.SyslogListen); note != "" {
		slog.Info(note, "listen", cfg.SyslogListen)
	}

	if syslogDisabled(cfg) {
		slog.Info("syslog receiver disabled (AW_SYSLOG_LISTEN=off)")
	} else if cfg.SyslogListen != "" {
		allow := routerAddrs(ctx, st)
		gateway, _ := defaultGateway()
		rx := collect.NewSyslogReceiver(collect.SyslogConfig{Listen: cfg.SyslogListen, AllowFrom: allow, Gateway: gateway})
		syslogStats = rx.Stats
		if len(allow) == 0 {
			slog.Info("syslog receiver starting with no router connected yet", "listen", cfg.SyslogListen)
		} else {
			slog.Info("syslog receiver starting", "listen", cfg.SyslogListen, "addr", allow)
		}
		spawn("syslog", func() {
			// Non-fatal by design: syslog is optional telemetry (M2a's
			// account/system parsers and the M3 raw ring), never a
			// precondition for the rest of amberwalld — a bind failure here
			// must never take the HTTP API or the pollers down with it.
			if err := rx.Run(ctx, obs); err != nil && ctx.Err() == nil {
				slog.Error("syslog receiver", "addr", cfg.SyslogListen, "err", err)
			}
		})
		rm.onConnected = func() {
			allow := routerAddrs(ctx, st)
			rx.SetAllowFrom(allow)
			if len(allow) > 0 {
				slog.Info("syslog receiver now accepting from", "addr", allow)
			}
		}
	}
	// A variable, not inline: the setup banner below reads its code (S1).
	authSvc := auth.New(st)
	srv := newAPIServer(api.Config{Store: st, Auth: authSvc, Engine: eng, Notify: nrouter,
		Router: rm, Reconcile: rec.Load(), Takeover: tk, Feeds: feedsSvc, WebFS: web.Dist(), BaseURL: cfg.BaseURL,
		InsecureHTTP: cfg.InsecureHTTP, TLSProvided: tlsProvided(cfg), SyslogStats: syslogStats,
		TrustedProxies: cfg.TrustedProxies})
	spawn("maintenance", func() { maintenance(ctx, st) })
	spawn("drift", func() { rec.Load().Run(ctx) }) // drift's daily schedule and syslog debounce (spec §6)
	spawn("tick", func() {
		iv := 15 * time.Second
		if os.Getenv("AW_DEV_FAST_POLL") == "1" {
			iv = 100 * time.Millisecond
		}
		t := time.NewTicker(iv)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				if err := eng.Tick(ctx, now); err != nil {
					slog.Error("engine tick", "err", err)
				}
			}
		}
	})
	// Today's totals are what the tables hold from before this start (spec
	// §7); a failure leaves them at zero until midnight, and says so.
	if err := usage.Seed(ctx); err != nil {
		slog.Warn("today's usage could not be read back from the store", "err", err)
	}
	rm.start(ctx, obs)
	// The applied document, so the first cycle fetches the lists this
	// household actually has on. After this, refreshNewLists keeps it current.
	// Both goroutines join the same WaitGroup every other long-lived one
	// joins, so a SIGTERM waits for the query log's last flush before the
	// store closes.
	if doc := rec.Load().CurrentIntent(ctx); doc != nil {
		feedsSvc.SetIntent(doc)
	}
	// Spec §2.5: the settings in the current version that need attention,
	// once at startup. Every version that becomes current logs them again.
	rec.Load().LogAttention(ctx)
	spawn("feeds", func() { feedsSvc.Run(ctx) })
	spawn("querylog", func() { queryLog.Run(ctx) })
	spawn("hitslog", func() { hitsLog.Run(ctx) })
	// A server that restarted mid-take-over resumes at the step it reached
	// (design decision D1): the router is rebooting, or booted, whether or not
	// Amberwall is watching, and the credentials it was given are sealed in
	// the job row. A job that had not yet issued the reset is left where it
	// is, for the wizard to come back and supply the admin password again —
	// that one was never written down.
	//
	// After rm.start, and the order matters: a resumed job pauses the pollers
	// through takeover.Config.Pause, and pausePollers does nothing at all
	// while m.runner is nil. Resuming first would therefore leave a take-over
	// running beside pollers reading the very router it is reconfiguring —
	// the thing master §4.5 pauses them for. The apply lock is still claimed
	// synchronously inside Resume, so nothing can start an apply beside it,
	// and shutdown waits for the resumed job through that same lock
	// (ApplyStarted/ApplyFinished above): the job row is written before the
	// store closes.
	spawn("takeover", func() { tk.Resume(ctx) })
	spawn("api", func() { srv.Run(ctx) })
	httpSrv := newHTTPServer(ctx, cfg.Listen, srv.Handler())
	spawn("shutdown", func() {
		<-ctx.Done()
		// Closing every open SSE stream explicitly, before Shutdown, is what
		// makes this prompt: a browser left with GET /api/v1/stream open
		// used to make Shutdown wait out its full grace period below on
		// every exit, because a stalled or merely idle client's handler
		// never returns on its own and Shutdown will not interrupt an
		// active connection itself (M2b carry-forward, Task 29 item 2).
		slog.Info("shutting down: closing streams")
		srv.CloseStreams()
		slog.Info("shutting down: stopping the http server")
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(sctx)
	})
	if cfg.InsecureHTTP {
		slog.Warn("serving plain HTTP (AW_INSECURE_HTTP=1) — only do this behind a TLS reverse proxy")
		showSetupBanner(stderr, authSvc, cfg.Listen, "")
		err = httpSrv.ListenAndServe()
	} else {
		certFile, keyFile, terr := ensureTLS(cfg.DataDir, cfg)
		if terr != nil {
			fmt.Fprintln(stderr, terr)
			return 1
		}
		fingerprint, ferr := certFileFingerprint(certFile)
		if ferr != nil {
			fmt.Fprintln(stderr, ferr)
			return 1
		}
		showSetupBanner(stderr, authSvc, cfg.Listen, fingerprint)
		slog.Info("serving HTTPS", "listen", cfg.Listen, "certificate-sha256", fingerprint)
		err = httpSrv.ListenAndServeTLS(certFile, keyFile)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return 0
	}
	fmt.Fprintln(stderr, err)
	return 1
}

func serveCmd(args []string, _, stderr io.Writer) int {
	cfg, err := loadServeConfig(args, stderr)
	if err != nil {
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runServe(ctx, cfg, stderr)
}
