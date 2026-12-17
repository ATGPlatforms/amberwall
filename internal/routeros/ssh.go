package routeros

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

// SSHConfig configures an SSH connection to a router. Either Password or PrivateKey
// (PEM, ed25519) must be set. HostKeyFingerprint pins the server key (lower-case hex
// SHA-256 of the marshalled public key); when empty the key is learned (TOFU) and
// exposed through HostKeyFingerprint() for the caller to persist.
type SSHConfig struct {
	Host               string // host or host:port; port defaults to 22
	User               string
	Password           string
	PrivateKey         []byte
	HostKeyFingerprint string
	Timeout            time.Duration
}

// SSH is an open connection to a router.
type SSH struct {
	client   *ssh.Client
	cfg      SSHConfig // retained so SafeMode can open a second, "+ct"-suffixed connection
	fp       string
	upload   uploader   // swapped in tests; SCP by default
	download downloader // swapped in tests; SCP by default
}

// uploader copies a file to the router; the default implementation uses SCP.
type uploader func(ctx context.Context, s *SSH, name string, data []byte) error

// defaultUploader speaks the source side of the SCP protocol itself. RouterOS
// (7.14) refuses the exec request when the remote command carries the "-q" flag
// that go-scp hardcodes; only the plain "scp -t <name>" OpenSSH sends is accepted.
func defaultUploader(ctx context.Context, s *SSH, name string, data []byte) error {
	sess, err := s.client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	stdin, err := sess.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		return err
	}
	if err := sess.Start("scp -t " + name); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() {
		r := bufio.NewReader(stdout)
		done <- func() error {
			if err := scpAck(r); err != nil {
				return err
			}
			if _, err := fmt.Fprintf(stdin, "C0644 %d %s\n", len(data), name); err != nil {
				return err
			}
			if err := scpAck(r); err != nil {
				return err
			}
			if _, err := stdin.Write(data); err != nil {
				return err
			}
			if _, err := stdin.Write([]byte{0}); err != nil {
				return err
			}
			if err := scpAck(r); err != nil {
				return err
			}
			_ = stdin.Close()
			return sess.Wait()
		}()
	}()
	select {
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		return ctx.Err()
	case err = <-done:
	}
	if err != nil {
		return fmt.Errorf("routeros: scp %s: %w", name, err)
	}
	return nil
}

// scpAck reads one SCP status byte from the sink: 0 is success; 1 (warning) and
// 2 (fatal) are followed by a message line, which becomes the error.
func scpAck(r *bufio.Reader) error {
	b, err := r.ReadByte()
	if err != nil {
		return err
	}
	if b == 0 {
		return nil
	}
	msg, _ := r.ReadString('\n')
	if msg = strings.TrimSpace(msg); msg == "" {
		msg = "remote error"
	}
	return errors.New(msg)
}

// downloader reads a file from the router; the default implementation uses SCP.
type downloader func(ctx context.Context, s *SSH, name string) ([]byte, error)

// MaxDownloadSize bounds the payload a router is allowed to announce in its
// SCP header. Upload never needed a bound — it knows len(data) locally — but a
// download's size arrives from the other end, so an unbounded allocation would
// be a remote out-of-memory switch. A RouterOS backup of a home router is a
// few hundred kilobytes; 64 MiB is the same ceiling rest.go puts on a REST body.
var MaxDownloadSize int64 = 64 << 20

// defaultDownloader speaks the sink side of the SCP protocol — the mirror of
// defaultUploader's source side. The remote command is exactly "scp -f <name>":
// RouterOS (7.14) refuses the exec request when it carries the "-q" flag every
// off-the-shelf client sends, and OpenSSH 9's own scp would negotiate SFTP,
// which RouterOS does not speak at all.
func defaultDownloader(ctx context.Context, s *SSH, name string) ([]byte, error) {
	sess, err := s.client.NewSession()
	if err != nil {
		return nil, err
	}
	defer sess.Close()
	stdin, err := sess.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := sess.Start("scp -f " + name); err != nil {
		return nil, err
	}
	type result struct {
		data []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		data, err := scpReceive(bufio.NewReader(stdout), stdin)
		if err == nil {
			// scpReceive has already fully validated data: read the announced
			// size, then confirmed the trailing zero. A protocol-validated
			// payload must not be thrown away just because the remote closed
			// the channel without an exit-status message — the one error this
			// library returns for exactly that case is *ssh.ExitMissingError.
			// Any other Wait error is a genuine failure (e.g. a real non-zero
			// exit, same as Upload requires) and still propagates.
			if werr := sess.Wait(); werr != nil {
				var missing *ssh.ExitMissingError
				if !errors.As(werr, &missing) {
					err = werr
				}
			}
		}
		done <- result{data, err}
	}()
	select {
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		return nil, ctx.Err()
	case res := <-done:
		if res.err != nil {
			return nil, fmt.Errorf("routeros: scp %s: %w", name, res.err)
		}
		return res.data, nil
	}
}

// scpReceive drives one transfer as the sink: ack ready, read the "C<mode>
// <size> <name>" header, ack it, read exactly size bytes plus the trailing
// zero, ack that. The length is authoritative — a RouterOS .backup is binary
// and routinely contains 0x00, so scanning for the terminator would truncate it.
func scpReceive(r *bufio.Reader, w io.WriteCloser) ([]byte, error) {
	if _, err := w.Write([]byte{0}); err != nil {
		return nil, err
	}
	header, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	if len(header) > 0 && (header[0] == 1 || header[0] == 2) {
		msg := strings.TrimSpace(header[1:])
		if msg == "" {
			msg = "remote error"
		}
		return nil, errors.New(msg)
	}
	var mode, fname string
	var size int64
	if _, err := fmt.Sscanf(header, "C%s %d %s", &mode, &size, &fname); err != nil {
		return nil, fmt.Errorf("bad scp header %q", strings.TrimSpace(header))
	}
	if size < 0 || size > MaxDownloadSize {
		return nil, fmt.Errorf("refusing a %d-byte file (limit %d)", size, MaxDownloadSize)
	}
	if _, err := w.Write([]byte{0}); err != nil {
		return nil, err
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(r, data); err != nil {
		return nil, err
	}
	switch b, err := r.ReadByte(); {
	case err != nil:
		return nil, err
	case b != 0:
		return nil, fmt.Errorf("scp: unexpected trailer %#x", b)
	}
	if _, err := w.Write([]byte{0}); err != nil {
		return nil, err
	}
	_ = w.Close()
	return data, nil
}

func hostKeyFingerprint(key ssh.PublicKey) string {
	sum := sha256.Sum256(key.Marshal())
	return hex.EncodeToString(sum[:])
}

// HostKeyMismatchError is the host-key check's refusal: the router presented
// a host key whose fingerprint is not the pinned one. A caller finds it with
// errors.As, inside x/crypto's "ssh: handshake failed: %w".
type HostKeyMismatchError struct {
	Pinned    string
	Presented string
}

func (e *HostKeyMismatchError) Error() string {
	return fmt.Sprintf("routeros: host key fingerprint %s does not match pinned %s", e.Presented, e.Pinned)
}

// AuthRefusedError is a sign-in that failed after the router's host key was
// accepted, with an error that is not a network error: the router refused
// the credentials. DialSSH decides it from its own flag, never from
// x/crypto's words, which Error keeps unchanged.
//
// PasswordNotOffered says DialSSH had a password and the router never asked
// for it. x/crypto tries a method only when the server lists it, and RouterOS
// lists no password for an account that holds a key while its SSH
// password-authentication is left at its default, yes-if-no-key.
type AuthRefusedError struct {
	Err                error
	PasswordNotOffered bool
}

func (e *AuthRefusedError) Error() string { return e.Err.Error() }

func (e *AuthRefusedError) Unwrap() error { return e.Err }

// SSHFailure is why DialSSH failed, as ClassifySSHError reads it.
type SSHFailure string

// The ways DialSSH fails.
const (
	// SSHFailureHostKey: the router presented another host key
	// (*HostKeyMismatchError).
	SSHFailureHostKey SSHFailure = "host key changed"
	// SSHFailureAuthRefused: the host key was accepted, then the sign-in
	// was refused (*AuthRefusedError).
	SSHFailureAuthRefused SSHFailure = "sign-in refused"
	// SSHFailureUnreachable: a network error or a timeout, before or after
	// the host key.
	SSHFailureUnreachable SSHFailure = "unreachable"
	// SSHFailureOther: anything else, such as no credentials, a key that
	// does not parse, or a peer that hung up before it showed a host key.
	SSHFailureOther SSHFailure = "other"
)

// ClassifySSHError reads an error DialSSH returned. Call it only with an
// error.
func ClassifySSHError(err error) SSHFailure {
	var hostKey *HostKeyMismatchError
	var refused *AuthRefusedError
	switch {
	case errors.As(err, &hostKey):
		return SSHFailureHostKey
	case errors.As(err, &refused):
		return SSHFailureAuthRefused
	case isUnreachable(err):
		return SSHFailureUnreachable
	}
	return SSHFailureOther
}

// isUnreachable is the spec's "a net.Error, a timeout or
// os.ErrDeadlineExceeded" (M5c §3.1). One check covers all three:
// os.ErrDeadlineExceeded and context.DeadlineExceeded are net.Errors
// themselves, and the dial's and the connection's own errors arrive as
// *net.OpError.
func isUnreachable(err error) bool {
	var ne net.Error
	return errors.As(err, &ne)
}

// DialSSH connects and authenticates. An empty host, or one of spaces only,
// is refused before anything is dialled: joined with port 22 it would reach
// the computer Amberwall runs on.
func DialSSH(ctx context.Context, cfg SSHConfig) (*SSH, error) {
	if strings.TrimSpace(cfg.Host) == "" {
		return nil, errors.New("routeros: host is required")
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 15 * time.Second
	}
	host := cfg.Host
	if _, _, err := net.SplitHostPort(host); err != nil {
		host = net.JoinHostPort(host, "22")
	}
	var auth []ssh.AuthMethod
	if len(cfg.PrivateKey) > 0 {
		signer, err := ssh.ParsePrivateKey(cfg.PrivateKey)
		if err != nil {
			return nil, fmt.Errorf("routeros: parse private key: %w", err)
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	// offered is set when the router asks for the password, so a refusal can
	// say whether it ever did.
	var offered atomic.Bool
	if cfg.Password != "" {
		auth = append(auth, ssh.PasswordCallback(func() (string, error) {
			offered.Store(true)
			return cfg.Password, nil
		}))
	}
	if len(auth) == 0 {
		return nil, errors.New("routeros: no SSH credentials")
	}
	s := &SSH{upload: defaultUploader, download: defaultDownloader, cfg: cfg}
	pin := strings.ToLower(cfg.HostKeyFingerprint)
	// accepted is set once the host key passes, so a failure after it is the
	// sign-in's own, told apart without reading x/crypto's words.
	var accepted atomic.Bool
	ccfg := &ssh.ClientConfig{
		User:    cfg.User,
		Auth:    auth,
		Timeout: cfg.Timeout,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got := hostKeyFingerprint(key)
			if pin != "" && got != pin {
				return &HostKeyMismatchError{Pinned: pin, Presented: got}
			}
			s.fp = got
			accepted.Store(true)
			return nil
		},
	}
	d := net.Dialer{Timeout: cfg.Timeout}
	conn, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return nil, err
	}
	// ssh.NewClientConn performs the key exchange and authentication itself: it
	// takes no context, and ClientConfig.Timeout above only bounds the TCP
	// connect (NewClientConn never consults it). Without an explicit deadline on
	// the raw connection, a peer that accepts a TCP connection but never speaks
	// SSH — a port open before sshd is actually serving, observed booting CHR
	// under QEMU — hangs the handshake forever regardless of ctx. Bound it with
	// the same deadline ctx would apply, or cfg.Timeout if ctx has none, and
	// clear it once the handshake succeeds so it doesn't limit later I/O.
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(cfg.Timeout)
	}
	if err := conn.SetDeadline(deadline); err != nil {
		conn.Close()
		return nil, err
	}
	// ctx may carry no deadline of its own (only an explicit Cancel), in which
	// case the SetDeadline call above just applied cfg.Timeout and by itself
	// does not honour that cancellation. AfterFunc forces the raw connection's
	// deadline to now the moment ctx is done, by any means, so a cancelled ctx
	// interrupts a stalled handshake immediately instead of waiting up to
	// cfg.Timeout; stop is called right after the handshake settles, before the
	// deadline is cleared below, so a later, unrelated cancellation of the same
	// ctx can never reach the connection once it's handed to the ssh.Client.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	c, chans, reqs, err := ssh.NewClientConn(conn, host, ccfg)
	stop()
	if err != nil {
		conn.Close()
		// After the host key was accepted, a failure that is not a network
		// error or a timeout is the router refusing the credentials.
		if accepted.Load() && !isUnreachable(err) {
			return nil, &AuthRefusedError{Err: err, PasswordNotOffered: cfg.Password != "" && !offered.Load()}
		}
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	s.client = ssh.NewClient(c, chans, reqs)
	return s, nil
}

// HostKeyFingerprint returns the server's key fingerprint seen during the handshake.
func (s *SSH) HostKeyFingerprint() string { return s.fp }

// ScriptError is a RouterOS console error: output that carries one of
// scriptErrorMarkers, whatever the exit status. RouterOS prints command errors
// to the session's output and exits 0 anyway — confirmed on a real hAP ax3 on
// 7.24.1 (Task 19 spike S3) for a bad parameter, a value-constraint failure
// and an /import refusal — so a caller that only checks the exit status
// believes every command succeeded. Nor does a status of 1 make it something
// else: on the CHR rig, RouterOS 7.24.1 ended the same console error with 1
// on some runs and 0 on others (M5c Task 25: a missing certificate's "no such
// item" ended with 1 in 37 of 60 runs), so Exec reads the output first.
type ScriptError struct {
	Cmd    string
	Output string
	Marker string
}

// Error deliberately omits Cmd: a Bootstrap step's command can carry a
// plaintext password ("/user add … password=…"), and RouterOS's own error
// text can echo the command back. Only the router's output and the marker
// that matched go into the message; a caller that needs the command reads
// the Cmd field directly. (If RouterOS itself echoes the command inside its
// output, that text arrives via Output/the marker scan same as any other
// router text — that's the router's own behaviour, not something this
// package controls.)
func (e *ScriptError) Error() string {
	return fmt.Sprintf("routeros: %s: %s", e.Marker, strings.TrimSpace(e.Output))
}

// scriptErrorMarkers are the line prefixes RouterOS has actually been observed
// to print for a failed command. This is a heuristic, not a protocol: RouterOS
// has no machine-readable console error channel. Every entry is a string this
// project has seen a real router emit; do not add a guess. Callers that read a
// *dump* rather than run a command use ExecRaw, so a configuration line that
// happens to contain one of these words is never mistaken for a failure.
var scriptErrorMarkers = []string{
	"bad parameter",
	"syntax error",
	"expected end of command",
	"no such item",
	"failure:",
	"invalid value",
	"input does not match any value of",
	"ambiguous value of",
	"can contain only",
	"cannot be used in non-verbose mode",
}

// wordBoundaryMarkers are the markers RouterOS phrases after the offending
// field or parameter name ("action name can contain only …", "dry-run
// parameter cannot be used in non-verbose mode"), so they are also accepted
// after a space; every other marker starts its line.
var wordBoundaryMarkers = map[string]bool{"can contain only": true, "cannot be used in non-verbose mode": true}

// scriptError reports the first marker found in a line of out, if any. Every
// marker must sit at the start of a trimmed line, matching how RouterOS
// prints all but two of them ("bad parameter comment", "no such item (4)",
// …) — so a marker word glued to a quoted value or an echoed command (e.g.
// RouterOS 7.24.1's own `comment="no such item here"`, or a plain mention of
// one mid-sentence) never trips it. The two markers in wordBoundaryMarkers
// are also accepted right after a word boundary (a preceding space): RouterOS
// prints those two after the offending field or parameter name, never at the
// start of the line ("action name can contain only letters and numbers",
// "dry-run parameter cannot be used in non-verbose mode" — both confirmed on
// a real hAP ax3, Task 19 spike S3).
func scriptError(out string) string {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		for _, marker := range scriptErrorMarkers {
			if strings.HasPrefix(line, marker) || (wordBoundaryMarkers[marker] && strings.Contains(line, " "+marker)) {
				return marker
			}
		}
	}
	return ""
}

// Exec runs one RouterOS command and returns its output with CRLF normalised
// to LF. What the router printed is read before the exit status: a RouterOS
// console error is a *ScriptError whatever the status, and a non-zero status
// with no console error in the output is an *ExitStatusError. Any other error
// is returned as it came, whatever was printed before it: a session that ends
// with no exit status is how a router that reboots under a command answers.
// Use ExecRaw to read a dump (/export, /system/resource/print, /import …
// dry-run), whose output legitimately contains these words.
func (s *SSH) Exec(ctx context.Context, cmd string) (string, error) {
	out, err := s.ExecRaw(ctx, cmd)
	var exit *ExitStatusError
	if err != nil && !errors.As(err, &exit) {
		return out, err
	}
	if marker := scriptError(out); marker != "" {
		return out, &ScriptError{Cmd: cmd, Output: out, Marker: marker}
	}
	return out, err
}

// ExitStatusError is a command that ended with a non-zero exit status. Output
// is what it printed, with CRLF normalised to LF. ExecRaw returns one for
// every non-zero status; Exec only when the output holds no console error.
// RouterOS 7.24.1 ends the same console error with exit status 0 on one run
// and 1 on the next (measured on the CHR rig, M5c Task 25), so Exec reads a
// console error as a *ScriptError whatever the status.
type ExitStatusError struct {
	Cmd    string
	Status int
	Output string
}

// Error keeps the words ExecRaw used before the error had a type.
func (e *ExitStatusError) Error() string {
	return fmt.Sprintf("routeros: %q: exit status %d: %s", e.Cmd, e.Status, strings.TrimSpace(e.Output))
}

// SafeReason names the kind of failure err is, in words that hold nothing the
// router printed. ExecRaw's errors carry its output, and an /export's output
// carries every secret on the router, so a warning or a log line about a
// failed export is built from this and never from err.Error() (launch-safety
// spec S5).
func SafeReason(err error) string {
	var exit *ExitStatusError
	switch {
	case errors.As(err, &exit):
		return fmt.Sprintf("the router ended the export with status %d", exit.Status)
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled):
		return "the router took too long"
	default:
		return "the connection to the router failed"
	}
}

// ExecRaw runs one command and reports only transport-level and exit-status
// failures, the latter as an *ExitStatusError. It is the read path for dumps.
func (s *SSH) ExecRaw(ctx context.Context, cmd string) (string, error) {
	sess, err := s.client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	// Separate buffers: the session copies stdout and stderr concurrently in
	// their own goroutines, and both writing into one shared buffer would race.
	var stdout, stderr bytes.Buffer
	sess.Stdout, sess.Stderr = &stdout, &stderr
	done := make(chan error, 1)
	go func() { done <- sess.Run(cmd) }()
	select {
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		return "", ctx.Err()
	case err = <-done:
	}
	text := strings.ReplaceAll(stdout.String()+stderr.String(), "\r\n", "\n")
	if err != nil {
		var exitErr *ssh.ExitError
		if errors.As(err, &exitErr) {
			return text, &ExitStatusError{Cmd: cmd, Status: exitErr.ExitStatus(), Output: text}
		}
		return text, fmt.Errorf("routeros: %q: %w: %s", cmd, err, strings.TrimSpace(text))
	}
	return text, nil
}

// Upload copies data to the router's file store under name (SCP; needs the ftp policy).
func (s *SSH) Upload(ctx context.Context, name string, data []byte) error {
	return s.upload(ctx, s, name, data)
}

// Download copies a file out of the router's file store (SCP; needs the ftp
// policy, the same as Upload).
func (s *SSH) Download(ctx context.Context, name string) ([]byte, error) {
	return s.download(ctx, s, name)
}

// Close closes the connection.
func (s *SSH) Close() error { return s.client.Close() }
