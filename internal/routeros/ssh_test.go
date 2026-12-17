package routeros

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
)

func TestSSHExecNormalisesCRLF(t *testing.T) {
	srv := sshtest.Start(t, "secret")
	srv.Exec = func(cmd string) (string, int) {
		if cmd != "/system/identity/print" {
			return "bad command\r\n", 1
		}
		return "  name: home-router\r\n", 0
	}
	s, err := DialSSH(context.Background(), SSHConfig{Host: srv.Addr, User: "amberwall", Password: "secret", HostKeyFingerprint: srv.HostKeyFingerprint})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	out, err := s.Exec(context.Background(), "/system/identity/print")
	if err != nil {
		t.Fatal(err)
	}
	if out != "  name: home-router\n" {
		t.Errorf("out = %q", out)
	}
	if _, err := s.Exec(context.Background(), "/nope"); err == nil || !strings.Contains(err.Error(), "exit status 1") {
		t.Errorf("expected exit status error, got %v", err)
	}
}

func TestSSHHostKeyPinning(t *testing.T) {
	srv := sshtest.Start(t, "secret")
	bad := otherFingerprint(srv.HostKeyFingerprint)
	if bad == srv.HostKeyFingerprint {
		t.Fatalf("wrong pin %q equals the real fingerprint; the dial below would wrongly succeed", bad)
	}
	_, err := DialSSH(context.Background(), SSHConfig{Host: srv.Addr, User: "u", Password: "secret", HostKeyFingerprint: bad})
	var mismatch *HostKeyMismatchError
	if !errors.As(err, &mismatch) {
		t.Fatalf("err = %v (%T), want a *HostKeyMismatchError inside it", err, err)
	}
	if mismatch.Pinned != bad || mismatch.Presented != srv.HostKeyFingerprint {
		t.Errorf("mismatch = %+v, want Pinned %q and Presented %q", *mismatch, bad, srv.HostKeyFingerprint)
	}
	// It reaches the caller through x/crypto's own wrapper, as a real
	// handshake's error does, and keeps today's words.
	if want := "ssh: handshake failed: routeros: host key fingerprint " + srv.HostKeyFingerprint + " does not match pinned " + bad; err.Error() != want {
		t.Errorf("err = %q, want %q", err, want)
	}
	// The host key was refused before any sign-in, so this is not a refused key.
	var refused *AuthRefusedError
	if errors.As(err, &refused) {
		t.Errorf("err = %v reads as a refused sign-in, but the host key was never accepted", err)
	}
	if got := ClassifySSHError(err); got != SSHFailureHostKey {
		t.Errorf("ClassifySSHError(%v) = %q, want %q", err, got, SSHFailureHostKey)
	}
	s, err := DialSSH(context.Background(), SSHConfig{Host: srv.Addr, User: "u", Password: "secret"}) // TOFU: no pin → learn it
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if s.HostKeyFingerprint() != srv.HostKeyFingerprint {
		t.Errorf("learned fingerprint %q, want %q", s.HostKeyFingerprint(), srv.HostKeyFingerprint)
	}
}

func TestSSHBadPassword(t *testing.T) {
	srv := sshtest.Start(t, "secret")
	if _, err := DialSSH(context.Background(), SSHConfig{Host: srv.Addr, User: "u", Password: "wrong", Timeout: 2 * time.Second}); err == nil {
		t.Fatal("expected auth error")
	}
}

func TestSSHUploadSpeaksRouterOSSCP(t *testing.T) {
	srv := sshtest.Start(t, "secret")
	s, err := DialSSH(context.Background(), SSHConfig{Host: srv.Addr, User: "u", Password: "secret", HostKeyFingerprint: srv.HostKeyFingerprint})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	data := []byte("ssh-ed25519 AAAATEST amberwall\n")
	if err := s.Upload(context.Background(), "amberwall.pub", data); err != nil {
		t.Fatalf("Upload: %v", err)
	}
	if got, ok := srv.File("amberwall.pub"); !ok || string(got) != string(data) {
		t.Errorf("router file = %q (present=%v), want %q", got, ok, data)
	}
}

// TestDialSSHTimesOutOnStalledHandshake covers the finding that ssh.NewClientConn
// performs the key exchange and authentication itself, takes no context, and
// never consults ClientConfig.Timeout (that field only bounds the TCP connect
// done separately by net.Dialer) — so a peer that accepts a TCP connection but
// never speaks SSH (e.g. a router whose port is open before sshd is actually
// serving, exactly what was observed booting CHR under QEMU) hung DialSSH
// forever regardless of ctx. SafeMode now dials on demand, so a stalled
// handshake must not be able to hang a lockout-guard call indefinitely.
func TestDialSSHTimesOutOnStalledHandshake(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			// Accept the TCP connection but never write the SSH version banner
			// or anything else: the handshake stalls forever on the other end.
			if _, err := ln.Accept(); err != nil {
				return
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := DialSSH(ctx, SSHConfig{Host: ln.Addr().String(), User: "u", Password: "pw"})
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected an error from a stalled handshake, got nil")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("DialSSH took %s to fail, expected it to be bounded by the 500ms context", elapsed)
		}
		if !strings.Contains(err.Error(), "timeout") {
			t.Fatalf("err = %q, want it to mention a timeout", err.Error())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("DialSSH did not return within 2s of a stalled handshake — the handshake is not bounded by ctx")
	}
}

// TestDialSSHHonoursCtxCancelWithoutADeadline covers the finding that ctx
// cancellation was only honoured during the handshake when ctx itself carried a
// deadline: DialSSH takes ctx.Deadline() when present, but otherwise falls back
// to time.Now().Add(cfg.Timeout) for the raw connection's deadline — so a
// context.WithCancel ctx (no deadline of its own), cancelled early, had no
// effect on an in-progress handshake until cfg.Timeout elapsed regardless of
// the cancellation.
func TestDialSSHHonoursCtxCancelWithoutADeadline(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			// As in TestDialSSHTimesOutOnStalledHandshake: accept but never speak
			// SSH, so the handshake stalls until something bounds it.
			if _, err := ln.Accept(); err != nil {
				return
			}
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)

	done := make(chan error, 1)
	start := time.Now()
	go func() {
		// cfg.Timeout is deliberately long (10s): a deadline-less ctx cancelled
		// at 200ms must not have to wait for it.
		_, err := DialSSH(ctx, SSHConfig{Host: ln.Addr().String(), User: "u", Password: "pw", Timeout: 10 * time.Second})
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected an error when ctx is cancelled mid-handshake, got nil")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("DialSSH took %s to fail, expected it to be bounded by the 200ms cancel, not the 10s Timeout", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("DialSSH did not return within 2s of ctx being cancelled — cancellation without a deadline is not honoured")
	}
}

// TestDialSSHRefusesAnEmptyHost: DialSSH refuses an empty address, or one of
// spaces only, before it dials, as NewREST refuses one. An empty address
// would become ":22", the computer running Amberwall itself. The context is
// cancelled before the call, so a DialSSH that dialled would fail with the
// dial's own words and reach no SSH server on this machine.
func TestDialSSHRefusesAnEmptyHost(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, host := range []string{"", "   ", "\t"} {
		_, err := DialSSH(ctx, SSHConfig{Host: host, User: "admin", Password: "pw"})
		if err == nil || err.Error() != "routeros: host is required" {
			t.Errorf("DialSSH(%q) = %v, want the refusal \"routeros: host is required\"", host, err)
		}
	}
}

func TestSSHUploadSurfacesSCPError(t *testing.T) {
	srv := sshtest.Start(t, "secret")
	srv.SCPError = "no space left on device"
	s, err := DialSSH(context.Background(), SSHConfig{Host: srv.Addr, User: "u", Password: "secret", HostKeyFingerprint: srv.HostKeyFingerprint})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	err = s.Upload(context.Background(), "aw-takeover.rsc", []byte("/system identity print\n"))
	if err == nil || !strings.Contains(err.Error(), "no space left on device") {
		t.Errorf("err = %v, want the sink's message", err)
	}
}

// execServer starts a fake RouterOS SSH server that answers ANY exec request
// with output and exit, and dials it exactly as the other SSH tests do here
// (TOFU-pinned host key learned from the server, password auth) — mirroring
// TestSSHUploadSpeaksRouterOSSCP rather than special-casing the command
// string the caller happens to pass Exec.
func execServer(t *testing.T, output string, exit int) *SSH {
	t.Helper()
	srv := sshtest.Start(t, "secret")
	srv.Exec = func(string) (string, int) { return output, exit }
	s, err := DialSSH(context.Background(), SSHConfig{Host: srv.Addr, User: "amberwall", Password: "secret", HostKeyFingerprint: srv.HostKeyFingerprint})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestExecSurfacesScriptErrorsThatExitZero(t *testing.T) {
	// Every string here was printed by a real hAP ax3 on RouterOS 7.24.1
	// (Task 19 spike S3) — with a zero exit status, which is why M1's Exec
	// reported success for each of them.
	cases := []struct{ name, output, marker string }{
		{"bad parameter", "bad parameter comment\n", "bad parameter"},
		{"syntax error", "syntax error (line 1 column 34)\n", "syntax error"},
		{"value constraint", "action name can contain only letters and numbers\n", "can contain only"},
		{"expected end", "expected end of command (line 1 column 41)\n", "expected end of command"},
		{"failure", "failure: already have such address\n", "failure:"},
		{"no such item", "no such item (4)\n", "no such item"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := execServer(t, c.output, 0)
			out, err := s.Exec(context.Background(), "/anything")
			if err == nil {
				t.Fatalf("Exec returned success for %q", c.output)
			}
			var se *ScriptError
			if !errors.As(err, &se) {
				t.Fatalf("err = %T %v, want *ScriptError", err, err)
			}
			if se.Marker != c.marker {
				t.Errorf("marker = %q, want %q", se.Marker, c.marker)
			}
			if !strings.Contains(err.Error(), strings.TrimSpace(c.output)) {
				t.Errorf("the router's own text must survive into the error: %v", err)
			}
			if out != c.output {
				t.Errorf("Exec must still return the output it read: %q", out)
			}
			// ExecRaw is the escape hatch for dumps and reports no error.
			if _, rawErr := s.ExecRaw(context.Background(), "/anything"); rawErr != nil {
				t.Errorf("ExecRaw = %v, want nil", rawErr)
			}
		})
	}
}

func TestExecAcceptsOrdinaryOutput(t *testing.T) {
	// A successful command's output must not trip the scan, including output
	// that merely mentions a word from the marker list in a value.
	for _, out := range []string{
		"",
		"  uptime: 1d2h3m4s\n  version: 7.24.1 (stable)\n",
		`/ip/firewall/filter add comment="no such item here" chain=forward` + "\n",
		// "no such item" is one of the eight line-anchored markers (RouterOS
		// always prints it at the very start of the error line): mentioning it
		// mid-line, after a space, is not one of the two mid-line messages
		// (scriptErrorMarkers' "can contain only" / "cannot be used in
		// non-verbose mode") and must not trip the scan either.
		"interface bridge no such item mention\n",
	} {
		s := execServer(t, out, 0)
		if _, err := s.Exec(context.Background(), "/system/resource/print"); err != nil {
			t.Errorf("Exec(%q) = %v", out, err)
		}
	}
}

// TestScriptErrorDoesNotLeakCmdVerbatim covers the ruling that ScriptError's
// Error() must never include Cmd verbatim: a Bootstrap step's command can
// carry a plaintext password ("/user add … password=…"), and that command
// string must not end up in a log line or an operator's terminal by way of
// an error message. The Cmd field itself still carries the full command for
// a caller that legitimately needs it (e.g. to redact it before logging, as
// Bootstrap already does for its own error path).
func TestScriptErrorDoesNotLeakCmdVerbatim(t *testing.T) {
	const cmd = `/user add name=amberwall password=secret123`
	s := execServer(t, "bad parameter comment\n", 0)
	_, err := s.Exec(context.Background(), cmd)
	if err == nil {
		t.Fatal("expected a ScriptError")
	}
	if strings.Contains(err.Error(), "secret123") {
		t.Errorf("Error() must not leak the password carried in Cmd: %v", err)
	}
	if strings.Contains(err.Error(), cmd) {
		t.Errorf("Error() must not include Cmd verbatim: %v", err)
	}
	var se *ScriptError
	if !errors.As(err, &se) {
		t.Fatalf("err = %T %v, want *ScriptError", err, err)
	}
	if se.Cmd != cmd {
		t.Errorf("ScriptError.Cmd = %q, want %q (callers that need the command read the field, not Error())", se.Cmd, cmd)
	}
}

func TestDownloadReadsAFileOverSCP(t *testing.T) {
	srv := sshtest.Start(t, "pw")
	srv.SetFile("aw-before-20260904-101500.rsc", []byte("/interface/wifi/security set passphrase=\"hunter2\"\n"))
	s := dial(t, srv)
	got, err := s.Download(context.Background(), "aw-before-20260904-101500.rsc")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "/interface/wifi/security set passphrase=\"hunter2\"\n" {
		t.Errorf("download = %q", got)
	}
}

func TestDownloadCarriesBinaryContentUnchanged(t *testing.T) {
	// A .backup is binary and routinely contains a 0x00 byte, which is also
	// SCP's own end-of-payload marker: the reader must use the announced
	// length, never scan for a terminator.
	blob := []byte{0x00, 0x01, 0xff, 0x00, 0x7f, 0x00}
	srv := sshtest.Start(t, "pw")
	srv.SetFile("aw-before.backup", blob)
	s := dial(t, srv)
	got, err := s.Download(context.Background(), "aw-before.backup")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, blob) {
		t.Errorf("download = % x, want % x", got, blob)
	}
}

func TestDownloadSurfacesTheRoutersOwnMessage(t *testing.T) {
	srv := sshtest.Start(t, "pw")
	srv.SCPError = "no such file (aw-missing.rsc)"
	s := dial(t, srv)
	_, err := s.Download(context.Background(), "aw-missing.rsc")
	if err == nil || !strings.Contains(err.Error(), "no such file (aw-missing.rsc)") {
		t.Fatalf("err = %v, want the router's own message", err)
	}
}

func TestDownloadRefusesAnAbsurdlyLargeFile(t *testing.T) {
	// The size comes off the wire from the router; an unbounded make([]byte,
	// size) is a remote out-of-memory switch. Upload never needed this — it
	// knows len(data) locally.
	old := MaxDownloadSize
	MaxDownloadSize = 8
	t.Cleanup(func() { MaxDownloadSize = old })
	srv := sshtest.Start(t, "pw")
	srv.SetFile("big.rsc", bytes.Repeat([]byte("x"), 64))
	s := dial(t, srv)
	if _, err := s.Download(context.Background(), "big.rsc"); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("err = %v, want a size refusal", err)
	}
}

func TestDownloadRespectsContextCancellation(t *testing.T) {
	srv := sshtest.Start(t, "pw")
	srv.SetFile("slow.rsc", []byte("x"))
	srv.SCPStall = make(chan struct{})
	t.Cleanup(func() { close(srv.SCPStall) })
	s := dial(t, srv)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := s.Download(ctx, "slow.rsc"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the context error", err)
	}
}

// TestDownloadSurvivesAMissingExitStatus covers a review finding: scpReceive
// fully validates the payload (ready-ack, header-ack, exact-length read,
// trailer byte, final ack) before Wait is ever called, so a *ssh.ExitMissingError
// out of Wait — the one error this library returns for a channel closed
// without an exit-status message — must not discard bytes that are already
// known good. A genuine failure (TestDownloadSurfacesTheRoutersOwnMessage,
// unchanged) must still surface as an error.
func TestDownloadSurvivesAMissingExitStatus(t *testing.T) {
	srv := sshtest.Start(t, "pw")
	srv.SetFile("aw-before.rsc", []byte("/export show\n"))
	srv.SCPNoExitStatus = true
	s := dial(t, srv)
	got, err := s.Download(context.Background(), "aw-before.rsc")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "/export show\n" {
		t.Errorf("download = %q", got)
	}
}

// TestDialSSHSaysThePasswordWasNeverOffered: a router whose account holds a
// key lists only publickey, so x/crypto never sends the password. DialSSH
// says so on the refusal, and keeps x/crypto's words.
func TestDialSSHSaysThePasswordWasNeverOffered(t *testing.T) {
	srv := sshtest.Start(t, "secret")
	srv.SetKeyOnly(true)
	_, err := DialSSH(context.Background(), SSHConfig{Host: srv.Addr, User: "amberwall", Password: "secret",
		HostKeyFingerprint: srv.HostKeyFingerprint, Timeout: 5 * time.Second})
	var refused *AuthRefusedError
	if !errors.As(err, &refused) {
		t.Fatalf("err = %v (%T), want a *AuthRefusedError inside it", err, err)
	}
	if !refused.PasswordNotOffered {
		t.Errorf("PasswordNotOffered = false, want true: the router never asked for the password")
	}
	if !strings.Contains(err.Error(), "attempted methods [none], no supported methods remain") {
		t.Errorf("err = %q, want x/crypto's words kept", err)
	}
}

// TestDialSSHAPasswordOfferedAndRefusedIsNotKeyOnly: the router asked for
// the password and refused it. That is a wrong password, not an account that
// takes only a key.
func TestDialSSHAPasswordOfferedAndRefusedIsNotKeyOnly(t *testing.T) {
	srv := sshtest.Start(t, "secret")
	_, err := DialSSH(context.Background(), SSHConfig{Host: srv.Addr, User: "amberwall", Password: "wrong",
		HostKeyFingerprint: srv.HostKeyFingerprint, Timeout: 5 * time.Second})
	var refused *AuthRefusedError
	if !errors.As(err, &refused) {
		t.Fatalf("err = %v (%T), want a *AuthRefusedError inside it", err, err)
	}
	if refused.PasswordNotOffered {
		t.Errorf("PasswordNotOffered = true, want false: the router asked for the password and refused it")
	}
	if got := srv.PasswordAttempts(); len(got) != 1 {
		t.Errorf("the router saw password sign-ins %q, want one", got)
	}
}
