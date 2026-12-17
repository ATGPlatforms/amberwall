package routeros

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
)

// fakeConsole emulates a RouterOS console: prompt, Ctrl-X toggles safe mode.
func fakeConsole(events chan<- string) func(io.Reader, io.Writer) {
	return func(in io.Reader, out io.Writer) {
		io.WriteString(out, "\r\n\r\n  MMM      MMM       KKK\r\n[amberwall@home-router] > ")
		r := bufio.NewReader(in)
		safe := false
		for {
			b, err := r.ReadByte()
			if err != nil {
				if safe {
					events <- "reverted"
				}
				return
			}
			switch b {
			case 0x18:
				safe = !safe
				if safe {
					io.WriteString(out, "\r\n[Safe Mode taken]\r\n[amberwall@home-router] <SAFE> ")
					events <- "taken"
				} else {
					io.WriteString(out, "\r\n[Safe Mode released]\r\n[amberwall@home-router] > ")
					events <- "released"
				}
			case '\r', '\n':
				io.WriteString(out, "\r\n[amberwall@home-router] > ")
			}
		}
	}
}

// fakeConsoleStuckInSafeMode enters safe mode normally (prints "[Safe Mode taken]",
// emits "taken") but never acknowledges a second Ctrl-X: it prints nothing and never
// emits "[Safe Mode released]", simulating a console that hangs while leaving safe
// mode. If the connection drops while still in safe mode it emits "reverted", same
// as fakeConsole.
func fakeConsoleStuckInSafeMode(events chan<- string) func(io.Reader, io.Writer) {
	return func(in io.Reader, out io.Writer) {
		io.WriteString(out, "\r\n\r\n  MMM      MMM       KKK\r\n[amberwall@home-router] > ")
		r := bufio.NewReader(in)
		safe := false
		for {
			b, err := r.ReadByte()
			if err != nil {
				if safe {
					events <- "reverted"
				}
				return
			}
			if b == 0x18 && !safe {
				safe = true
				io.WriteString(out, "\r\n[Safe Mode taken]\r\n[amberwall@home-router] <SAFE> ")
				events <- "taken"
			}
			// Any further input, including a second Ctrl-X, is silently swallowed:
			// no release marker is ever printed.
		}
	}
}

// fakeConsoleCHR724 emulates RouterOS 7.24.1's console over a "+ct" login: the
// taken/released text differs from older versions ("[Safe Mode taken]" /
// "[Safe Mode released]"), and the prompt gains a "<SAFE>" tag while safe mode
// is active. Observed directly against a live CHR 7.24.1 VM (spike S9).
func fakeConsoleCHR724(events chan<- string) func(io.Reader, io.Writer) {
	return func(in io.Reader, out io.Writer) {
		io.WriteString(out, "\r\n\r\n  MMM      MMM       KKK\r\n[admin@CHR] > ")
		r := bufio.NewReader(in)
		safe := false
		for {
			b, err := r.ReadByte()
			if err != nil {
				if safe {
					events <- "reverted"
				}
				return
			}
			switch b {
			case 0x18:
				safe = !safe
				if safe {
					io.WriteString(out, "\r\nTaking Safe Mode session... Success!\r\n[admin@CHR] <SAFE> ")
					events <- "taken"
				} else {
					io.WriteString(out, "\r\nReleasing Safe Mode... Success!\r\n[admin@CHR] > ")
					events <- "released"
				}
			case '\r', '\n':
				io.WriteString(out, "\r\n[admin@CHR] > ")
			}
		}
	}
}

// fakeConsoleDecoyRelease enters safe mode normally on the first Ctrl-X, then —
// only once decoyTrigger fires — prints a release marker without having
// received a second Ctrl-X at all (a decoy, standing in for any stray text that
// happens to contain the marker before Commit ever writes its own Ctrl-X). The
// real second Ctrl-X (Commit's) is acknowledged with the real release marker,
// but only after releaseDelay, so a Commit call bounded by a shorter context can
// only succeed by wrongly matching the decoy.
func fakeConsoleDecoyRelease(events chan<- string, decoyTrigger <-chan struct{}, releaseDelay time.Duration) func(io.Reader, io.Writer) {
	return func(in io.Reader, out io.Writer) {
		io.WriteString(out, "\r\n\r\n  MMM      MMM       KKK\r\n[amberwall@home-router] > ")
		r := bufio.NewReader(in)
		toggles := 0
		for {
			b, err := r.ReadByte()
			if err != nil {
				events <- "reverted"
				return
			}
			switch {
			case b == 0x18 && toggles == 0:
				toggles++
				io.WriteString(out, "\r\n[Safe Mode taken]\r\n[amberwall@home-router] <SAFE> ")
				events <- "taken"
				<-decoyTrigger
				io.WriteString(out, "\r\n[Safe Mode released]\r\n[amberwall@home-router] <SAFE> ")
				events <- "decoy"
			case b == 0x18:
				toggles++
				time.Sleep(releaseDelay)
				io.WriteString(out, "\r\n[Safe Mode released]\r\n[amberwall@home-router] > ")
				events <- "released"
			case b == '\r' || b == '\n':
				io.WriteString(out, "\r\n[amberwall@home-router] <SAFE> ")
			}
		}
	}
}

// fakeConsoleFirstLoginLicense emulates a brand-new user's very first PTY
// console session: RouterOS shows its "software license" prompt before
// anything else at all, and swallows everything sent until it is answered.
// Confirmed for a freshly take-over-created "amberwall" user
// against a real CHR 7.24.1 (Task 22's rig); "admin" never hits this because
// scripts/chr/console.py already dismisses it once at boot. answer receives
// exactly what was sent as the reply, so the test can confirm SafeMode said
// "n", not merely pressed Enter. A Ctrl-X that arrives before the answer is
// dropped here exactly as a real router drops it (confirmed empirically
// against a real CHR 7.24.1, Task 22): it never becomes part of the answer.
func fakeConsoleFirstLoginLicense(events chan<- string, answer chan<- string) func(io.Reader, io.Writer) {
	return func(in io.Reader, out io.Writer) {
		io.WriteString(out, "Do you want to see the software license? [Y/n]: ")
		r := bufio.NewReader(in)
		var pending []byte
		answered, safe := false, false
		for {
			b, err := r.ReadByte()
			if err != nil {
				if safe {
					events <- "reverted"
				}
				return
			}
			if !answered {
				switch b {
				case '\r', '\n':
					answered = true
					answer <- string(pending)
					io.WriteString(out, "\r\n\r\n  MMM      MMM       KKK\r\n[amberwall@home-router] > ")
				case 0x18: // dropped, as on a real router (see doc comment)
				default:
					pending = append(pending, b)
				}
				continue
			}
			switch b {
			case 0x18:
				safe = !safe
				if safe {
					io.WriteString(out, "\r\n[Safe Mode taken]\r\n[amberwall@home-router] <SAFE> ")
					events <- "taken"
				} else {
					io.WriteString(out, "\r\n[Safe Mode released]\r\n[amberwall@home-router] > ")
					events <- "released"
				}
			case '\r', '\n':
				io.WriteString(out, "\r\n[amberwall@home-router] > ")
			}
		}
	}
}

// waitBufContains blocks, polling, until m's console buffer contains s or
// timeout elapses. White-box (same package) so the decoy test can confirm the
// decoy text has actually reached the session's buffer before calling Commit,
// rather than racing the pump goroutine that fills it.
func waitBufContains(t *testing.T, m *SafeModeSession, s string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		m.mu.Lock()
		ok := bytes.Contains(m.buf.Bytes(), []byte(s))
		m.mu.Unlock()
		if ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for the console buffer to contain %q", s)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// dial connects to srv the same way across every test in this package that
// needs a live *SSH: TOFU-pinned host key learned from the server, password
// auth against the "pw" password sshtest.Start was given.
func dial(t *testing.T, srv *sshtest.Server) *SSH {
	t.Helper()
	s, err := DialSSH(context.Background(), SSHConfig{Host: srv.Addr, User: "amberwall", Password: "pw", HostKeyFingerprint: srv.HostKeyFingerprint})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func expectEvent(t *testing.T, events <-chan string, want string) {
	t.Helper()
	select {
	case got := <-events:
		if got != want {
			t.Fatalf("event = %q, want %q", got, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timeout waiting for event %q", want)
	}
}

func TestSafeModeCommit(t *testing.T) {
	events := make(chan string, 8)
	srv := sshtest.Start(t, "pw")
	srv.Shell = fakeConsole(events)
	s := dial(t, srv)
	m, err := s.SafeMode(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	expectEvent(t, events, "taken")
	if err := m.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	expectEvent(t, events, "released")
}

// TestSafeModeCommitWaitsForItsOwnReleaseMarker covers the finding that Commit
// does not clear the console buffer before sending the release Ctrl-X, so a
// release marker printed for any other reason since safe mode was entered could
// satisfy Commit's wait early — without Commit's own Ctrl-X ever having reached
// the router. The fake console prints a decoy "[Safe Mode released]" (no actual
// second Ctrl-X) into the session's buffer, confirmed present, before Commit is
// ever called; the real marker (caused by Commit's own Ctrl-X) is withheld
// behind a delay far longer than Commit's context. Commit must therefore fail
// with a timeout, not succeed early against the decoy already sitting there.
func TestSafeModeCommitWaitsForItsOwnReleaseMarker(t *testing.T) {
	events := make(chan string, 8)
	decoyTrigger := make(chan struct{})
	srv := sshtest.Start(t, "pw")
	srv.Shell = fakeConsoleDecoyRelease(events, decoyTrigger, 2*time.Second)
	s := dial(t, srv)
	m, err := s.SafeMode(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	expectEvent(t, events, "taken")

	close(decoyTrigger)
	expectEvent(t, events, "decoy")
	waitBufContains(t, m, "[Safe Mode released]", 2*time.Second)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = m.Commit(ctx)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatalf("Commit succeeded after %s against a decoy marker printed before its own Ctrl-X; it must wait for a marker caused by its own release", elapsed)
	}
	if !strings.Contains(err.Error(), "leaving safe mode") {
		t.Fatalf("err = %q, want it to contain %q", err.Error(), "leaving safe mode")
	}
	if elapsed >= safeModeIOTimeout {
		t.Fatalf("Commit took %s, expected it to be bounded by the 300ms context, well under safeModeIOTimeout (%s)", elapsed, safeModeIOTimeout)
	}
}

func TestSafeModeAbortRevertsByDroppingSession(t *testing.T) {
	events := make(chan string, 8)
	srv := sshtest.Start(t, "pw")
	srv.Shell = fakeConsole(events)
	s := dial(t, srv)
	m, err := s.SafeMode(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	expectEvent(t, events, "taken")
	if err := m.Abort(); err != nil {
		t.Fatal(err)
	}
	expectEvent(t, events, "reverted")
}

func TestSafeModeEntryTimeout(t *testing.T) {
	srv := sshtest.Start(t, "pw")
	srv.Shell = func(_ io.Reader, out io.Writer) { io.WriteString(out, "[admin@x] > "); time.Sleep(5 * time.Second) }
	s := dial(t, srv)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if _, err := s.SafeMode(ctx); err == nil {
		t.Fatal("expected timeout error when marker never appears")
	}
}

// fakeConsoleSafeModeHeld is RouterOS straight after an aborted apply, while
// the router is still undoing it (PW-77, seen on the CHR): another session
// still holds safe mode, so the Ctrl-X that would take it is answered with a
// question instead of a taken marker. sentAfter reports every byte the
// console received after it asked, and closed is closed once the console has
// seen the connection end, so a test reads sentAfter only after everything
// sent has arrived.
func fakeConsoleSafeModeHeld() (shell func(io.Reader, io.Writer), sentAfter func() string, closed <-chan struct{}) {
	var (
		mu   sync.Mutex
		sent []byte
	)
	done := make(chan struct{})
	sentAfter = func() string { mu.Lock(); defer mu.Unlock(); return string(sent) }
	shell = func(in io.Reader, out io.Writer) {
		defer close(done)
		io.WriteString(out, "\r\n\r\n  MMM      MMM       KKK\r\n[amberwall@home-router] > ")
		r := bufio.NewReader(in)
		asked := false
		for {
			b, err := r.ReadByte()
			if err != nil {
				return
			}
			if asked {
				mu.Lock()
				sent = append(sent, b)
				mu.Unlock()
			} else if b == 0x18 {
				asked = true
				io.WriteString(out, "\r\nSafe Mode is taken by current user in another session. Unroll, release or abort [u/r]? ")
			}
		}
	}
	return shell, sentAfter, done
}

// TestSafeModeGivesUpAtOnceWhenSafeModeIsHeld is O2 of the launch-safety spec
// (PW-77). The held question matched none of the markers SafeMode waited for,
// so SafeMode sat out safeModeIOTimeout and the apply failed with the
// console's output as its error. It must return ErrSafeModeHeld as soon as the
// question appears, close the console, and answer nothing: "release" could
// keep an aborted apply's half-done changes, and "unroll" could undo another
// session's work.
func TestSafeModeGivesUpAtOnceWhenSafeModeIsHeld(t *testing.T) {
	srv := sshtest.Start(t, "pw")
	shell, sentAfter, closed := fakeConsoleSafeModeHeld()
	srv.Shell = shell
	s := dial(t, srv)
	start := time.Now()
	m, err := s.SafeMode(context.Background())
	elapsed := time.Since(start)
	if !errors.Is(err, ErrSafeModeHeld) {
		if m != nil {
			_ = m.Abort()
		}
		t.Fatalf("SafeMode after %s = %v, want ErrSafeModeHeld", elapsed.Round(100*time.Millisecond), err)
	}
	if elapsed >= safeModeIOTimeout/5 {
		t.Errorf("SafeMode took %s to give up, want well under safeModeIOTimeout (%s)", elapsed, safeModeIOTimeout)
	}
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("SafeMode returned ErrSafeModeHeld but left the console open")
	}
	if got := sentAfter(); got != "" {
		t.Errorf("the console was sent %q after the held question, want nothing: no u and no r", got)
	}
}

// TestSafeModeCommitFailureClosesSession covers the finding that a failed Commit
// (the release marker never appears) must still close the console so RouterOS
// reverts the changes, rather than leaving the pump goroutine blocked forever and
// the router stuck in safe mode with no code path left to clean it up.
func TestSafeModeCommitFailureClosesSession(t *testing.T) {
	events := make(chan string, 8)
	srv := sshtest.Start(t, "pw")
	srv.Shell = fakeConsoleStuckInSafeMode(events)
	s := dial(t, srv)
	m, err := s.SafeMode(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	expectEvent(t, events, "taken")

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = m.Commit(ctx)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected Commit to fail when the release marker never appears")
	}
	if !strings.Contains(err.Error(), "leaving safe mode") {
		t.Fatalf("err = %q, want it to contain %q", err.Error(), "leaving safe mode")
	}
	if elapsed >= safeModeIOTimeout {
		t.Fatalf("Commit took %s, expected it to be bounded by the 500ms context, well under safeModeIOTimeout (%s)", elapsed, safeModeIOTimeout)
	}
	expectEvent(t, events, "reverted")
}

// TestSafeModeDialsCtSuffixedUser covers the finding (spike S9) that RouterOS
// 7.24.1's console never proceeds past a vt100 PTY request from the plain
// configured user: it queries terminal capabilities that go unanswered. Only a
// "<user>+ct" login avoids that. SafeMode must open a second connection with
// that suffix for the PTY session while Exec keeps using the primary,
// plain-user connection.
func TestSafeModeDialsCtSuffixedUser(t *testing.T) {
	events := make(chan string, 8)
	srv := sshtest.Start(t, "pw")
	srv.Shell = fakeConsole(events)
	s := dial(t, srv) // logs in as "amberwall"
	if _, err := s.Exec(context.Background(), "/system/identity/print"); err != nil {
		t.Fatal(err)
	}
	if srv.ExecUser != "amberwall" {
		t.Errorf("ExecUser = %q, want %q (exec must keep using the primary connection)", srv.ExecUser, "amberwall")
	}
	m, err := s.SafeMode(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	expectEvent(t, events, "taken")
	if srv.ShellUser != "amberwall+ct" {
		t.Errorf("ShellUser = %q, want %q", srv.ShellUser, "amberwall+ct")
	}
	if err := m.Abort(); err != nil {
		t.Fatal(err)
	}
	expectEvent(t, events, "reverted")
}

// TestSafeModePinsCtConnectionToPrimaryFingerprint covers the finding that
// nothing pinned the dedicated "+ct" connection SafeMode dials (safemode.go
// ~58: ctCfg.HostKeyFingerprint = s.fp) to the fingerprint already verified on
// the primary connection. srvA stands in for the router the primary connection
// verified; srvB (a different host key) is what the "+ct" dial actually reaches
// — SafeMode must refuse to proceed rather than trust whatever key srvB
// presents.
func TestSafeModePinsCtConnectionToPrimaryFingerprint(t *testing.T) {
	srvA := sshtest.Start(t, "pw")
	srvB := sshtest.Start(t, "pw")
	s := &SSH{cfg: SSHConfig{Host: srvB.Addr, User: "u", Password: "pw"}, fp: srvA.HostKeyFingerprint}
	if _, err := s.SafeMode(context.Background()); err == nil {
		t.Fatal("expected SafeMode to fail when the +ct connection's host key does not match the primary's pinned fingerprint")
	} else if !strings.Contains(err.Error(), "does not match pinned") {
		t.Fatalf("err = %q, want it to contain %q", err.Error(), "does not match pinned")
	}
}

// TestSafeModeRecognisesCHR724Markers covers the finding (spike S9) that
// RouterOS 7.24.1 prints different take/release text than older versions
// ("Taking Safe Mode session... Success!" / "Releasing Safe Mode... Success!"
// instead of the bracketed "[Safe Mode taken]" / "[Safe Mode released]"); both
// forms must be recognised.
func TestSafeModeRecognisesCHR724Markers(t *testing.T) {
	events := make(chan string, 8)
	srv := sshtest.Start(t, "pw")
	srv.Shell = fakeConsoleCHR724(events)
	s := dial(t, srv)
	m, err := s.SafeMode(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	expectEvent(t, events, "taken")
	if err := m.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	expectEvent(t, events, "released")
}

// TestSafeModeAnswersFirstLoginLicensePrompt covers a real router finding
// from Task 22's CHR rig: a brand-new user's very first interactive PTY
// session - the "+ct" login SafeMode always uses - shows RouterOS's
// first-login "software license" prompt before the console is usable at
// all, and a Ctrl-X sent before it is answered goes nowhere. Confirmed
// against a real CHR 7.24.1 for the "amberwall" user a take-over script
// creates fresh: without this fix, every first apply
// against a newly taken-over router hangs entering safe mode, timing out
// with "none of [...] seen" and the license prompt sitting in the output.
// "admin" never hits this in practice because scripts/chr/console.py already
// answers it once at boot.
func TestSafeModeAnswersFirstLoginLicensePrompt(t *testing.T) {
	events := make(chan string, 8)
	answer := make(chan string, 1)
	srv := sshtest.Start(t, "pw")
	srv.Shell = fakeConsoleFirstLoginLicense(events, answer)
	s := dial(t, srv)
	m, err := s.SafeMode(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-answer:
		if got != "n" {
			t.Fatalf("license prompt answered with %q, want %q", got, "n")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SafeMode never answered the license prompt")
	}
	expectEvent(t, events, "taken")
	if err := m.Abort(); err != nil {
		t.Fatal(err)
	}
	expectEvent(t, events, "reverted")
}

// fakeConsoleFirstLoginQueuedRelease emulates the first-login licence prompt
// exactly like fakeConsoleFirstLoginLicense, but on the Ctrl-X that follows
// the prompt being answered, prints a release marker before the taken
// marker — standing in for a queued toggle from some earlier,
// unaccounted-for Ctrl-X (Task 22 fix round 1, review item 3's hardening
// target), rather than the clean single toggle every other fake console here
// produces.
func fakeConsoleFirstLoginQueuedRelease(events chan<- string) func(io.Reader, io.Writer) {
	return func(in io.Reader, out io.Writer) {
		io.WriteString(out, "Do you want to see the software license? [Y/n]: ")
		r := bufio.NewReader(in)
		answered := false
		for {
			b, err := r.ReadByte()
			if err != nil {
				return
			}
			if !answered {
				if b == '\r' || b == '\n' {
					answered = true
					io.WriteString(out, "\r\n\r\n  MMM      MMM       KKK\r\n[amberwall@home-router] > ")
				}
				continue
			}
			if b == 0x18 {
				io.WriteString(out, "\r\n[Safe Mode released]\r\n[Safe Mode taken]\r\n[amberwall@home-router] <SAFE> ")
				events <- "queued-then-taken"
				return
			}
			if b == '\r' || b == '\n' {
				io.WriteString(out, "\r\n[amberwall@home-router] > ")
			}
		}
	}
}

// TestSafeModeRejectsAQueuedTakenMarkerAfterFirstLoginPrompt covers the
// reviewer's hardening request (Task 22 fix round 1, review item 3): if a
// released marker appears before the taken marker in the buffer following
// the Ctrl-X that answers the first-login licence prompt, SafeMode must
// never treat that taken marker as real confirmation — it may be queued from
// some earlier, unaccounted-for toggle, not from this call's own Ctrl-X.
// SafeMode must return an error, not a session that looks
// successful while the router is not actually (confirmed) in safe mode.
func TestSafeModeRejectsAQueuedTakenMarkerAfterFirstLoginPrompt(t *testing.T) {
	events := make(chan string, 8)
	srv := sshtest.Start(t, "pw")
	srv.Shell = fakeConsoleFirstLoginQueuedRelease(events)
	s := dial(t, srv)
	_, err := s.SafeMode(context.Background())
	if err == nil {
		t.Fatal("expected SafeMode to fail when a release marker precedes the taken marker it is waiting for")
	}
	if !strings.Contains(err.Error(), "queued") || !strings.Contains(err.Error(), "release") {
		t.Errorf("err = %q, want it to explain the queued/release concern", err.Error())
	}
	expectEvent(t, events, "queued-then-taken")
}

// fakeConsoleFirstLoginTakenThenReleased is the other order: the Ctrl-X that
// follows the answered licence prompt produces a taken marker and then a
// release marker in the same buffer. That is a console which took safe mode
// and dropped straight back out of it — or a second, queued toggle arriving
// behind this one — and either way the session it hands back is not in safe
// mode.
func fakeConsoleFirstLoginTakenThenReleased(events chan<- string) func(io.Reader, io.Writer) {
	return func(in io.Reader, out io.Writer) {
		io.WriteString(out, "Do you want to see the software license? [Y/n]: ")
		r := bufio.NewReader(in)
		answered := false
		for {
			b, err := r.ReadByte()
			if err != nil {
				return
			}
			if !answered {
				if b == '\r' || b == '\n' {
					answered = true
					io.WriteString(out, "\r\n\r\n  MMM      MMM       KKK\r\n[amberwall@home-router] > ")
				}
				continue
			}
			if b == 0x18 {
				io.WriteString(out, "\r\n[Safe Mode taken]\r\n[Safe Mode released]\r\n[amberwall@home-router] > ")
				events <- "taken-then-released"
				return
			}
			if b == '\r' || b == '\n' {
				io.WriteString(out, "\r\n[amberwall@home-router] > ")
			}
		}
	}
}

// TestSafeModeRejectsATakenMarkerFollowedByARelease: the guard used to accept
// this, refusing only a release seen *before* the taken marker. But safe mode
// is a toggle and the whole window is one read: any release marker in it means
// the state the caller is about to be handed is not provably safe mode, in
// whichever order the two arrived. Failing closed here costs nothing — the
// caller falls back to the scheduler guard — and being wrong the other way
// costs an apply run with no safety net at all.
func TestSafeModeRejectsATakenMarkerFollowedByARelease(t *testing.T) {
	events := make(chan string, 8)
	srv := sshtest.Start(t, "pw")
	srv.Shell = fakeConsoleFirstLoginTakenThenReleased(events)
	s := dial(t, srv)
	if _, err := s.SafeMode(context.Background()); err == nil {
		t.Fatal("expected SafeMode to fail: a release marker sits in the same window as the taken one")
	}
	expectEvent(t, events, "taken-then-released")
}

// fakeConsoleReleasedAfterPrompt answers the first-login licence prompt like
// the fakes above, but the Ctrl-X that follows produces a *released* marker
// and nothing else: a console that had dropped out of safe mode, or a queued
// reply to somebody else's toggle. There is no taken marker anywhere in the
// buffer, which is the case fakeConsoleFirstLoginQueuedRelease does not cover
// — it always eventually prints one.
//
// The returned counter counts every Ctrl-X received after the licence answer,
// so a test can prove SafeMode spends exactly one there: Ctrl-X is a toggle
// and Task 14c settled that the licence branch sends one and never retries.
func fakeConsoleReleasedAfterPrompt(events chan<- string) (func(io.Reader, io.Writer), func() int) {
	var (
		mu     sync.Mutex
		ctrlXs int
	)
	count := func() int { mu.Lock(); defer mu.Unlock(); return ctrlXs }
	shell := func(in io.Reader, out io.Writer) {
		io.WriteString(out, "Do you want to see the software license? [Y/n]: ")
		r := bufio.NewReader(in)
		answered := false
		for {
			b, err := r.ReadByte()
			if err != nil {
				return
			}
			if !answered {
				if b == '\r' || b == '\n' {
					answered = true
					io.WriteString(out, "\r\n\r\n  MMM      MMM       KKK\r\n[amberwall@home-router] > ")
				}
				continue
			}
			if b == 0x18 {
				mu.Lock()
				ctrlXs++
				mu.Unlock()
				io.WriteString(out, "\r\nReleasing Safe Mode... Success!\r\n[amberwall@home-router] > ")
				events <- "released-only"
				continue
			}
			if b == '\r' || b == '\n' {
				io.WriteString(out, "\r\n[amberwall@home-router] > ")
			}
		}
	}
	return shell, count
}

// TestSafeModeRejectsAReleasedMarkerWhereATakenOneBelongs is the third M2a
// carry-forward's remaining half. Task 22 fix round 1 already refuses a taken
// marker that a release precedes (TestSafeModeRejectsAQueuedTakenMarkerAfter
// FirstLoginPrompt); this pins the case where no taken marker ever arrives at
// all. Treating the release as success would run the whole apply unguarded
// while reporting it as protected, so SafeMode must fail closed and say what
// it saw.
func TestSafeModeRejectsAReleasedMarkerWhereATakenOneBelongs(t *testing.T) {
	events := make(chan string, 8)
	srv := sshtest.Start(t, "pw")
	shell, ctrlXAfterAnswer := fakeConsoleReleasedAfterPrompt(events)
	srv.Shell = shell
	s := dial(t, srv)
	// A shorter budget than safeModeIOTimeout: this branch can only end in the
	// wait timing out (a marker that never comes), and the point of the test is
	// which way it ends, not how long the production bound is.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := s.SafeMode(ctx); err == nil {
		t.Fatal("a released marker must fail closed, not read as safe mode being open")
	} else if !strings.Contains(err.Error(), "Releasing Safe Mode") || !strings.Contains(err.Error(), "Safe Mode taken") {
		// Naming both pins which wait gave up: the one for a *taken* marker,
		// with the release it saw instead quoted back as evidence — not the
		// earlier wait for the console to settle, which never gets this far.
		t.Errorf("err = %q, want it to name the marker it waited for and quote the release it saw instead", err.Error())
	}
	expectEvent(t, events, "released-only")
	if n := ctrlXAfterAnswer(); n != 1 {
		t.Errorf("the console received %d Ctrl-X after the licence answer, want exactly one: it is a toggle, "+
			"and a retry would release safe mode while SafeMode believed it held it", n)
	}
}

// fakeConsoleFirstLoginSlowBanner is fakeConsoleFirstLoginLicense with the
// timing a real router actually has (Task 14b's CHR rig, on a virgin guest):
// answering the licence prompt does not make the console usable, it starts a
// banner flush - "Press F1 for help", cursor-movement escapes, and the
// critical log lines RouterOS replays on login - that runs for well over a
// second, and every keystroke that arrives while it is still running is
// swallowed. A Ctrl-X before the final prompt is dropped and recorded as
// "dropped"; one after it takes safe mode, as on a real console. A Ctrl-X
// sent before the licence prompt is answered is dropped silently, as in
// fakeConsoleFirstLoginLicense, and is not counted:
// the returned counter counts only what arrives after the answer, so a test
// can prove SafeMode spent exactly one Ctrl-X there. Ctrl-X is a toggle, and a
// second one would release safe mode while SafeMode believed it held it.
func fakeConsoleFirstLoginSlowBanner(events chan<- string, answer chan<- string) (func(io.Reader, io.Writer), func() int) {
	var (
		mu      sync.Mutex // guards every write to out, and the two fields below
		ready   bool       // the final prompt has been written; keystrokes land
		ctrlXs  int        // Ctrl-X bytes received since the licence was answered
		logLine = " 2026-09-05 12:58:55 system,error,critical error while running run-after-reset script: input does not match any value of interface (/interface/bridge/port/add (interface); line 23)"
	)
	count := func() int { mu.Lock(); defer mu.Unlock(); return ctrlXs }
	shell := func(in io.Reader, out io.Writer) {
		write := func(s string) {
			mu.Lock()
			defer mu.Unlock()
			io.WriteString(out, s)
		}
		io.WriteString(out, "Do you want to see the software license? [Y/n]: ")
		r := bufio.NewReader(in)
		var pending []byte
		answered, safe := false, false
		for {
			b, err := r.ReadByte()
			if err != nil {
				if safe {
					events <- "reverted"
				}
				return
			}
			if !answered {
				switch b {
				case '\r', '\n':
					answered = true
					answer <- string(pending)
					go func() {
						write("\r\n\nPress F1 for help\r\n")
						time.Sleep(150 * time.Millisecond)
						write("\r\x1b[9999B\r\x1b[9999B")
						for i := 0; i < 3; i++ {
							time.Sleep(300 * time.Millisecond)
							write("\r\n" + logLine + "\r\n")
						}
						time.Sleep(150 * time.Millisecond)
						// The prompt and the flag go up together, so a
						// Ctrl-X either lands in the flush or on a console
						// that has demonstrably finished printing it.
						mu.Lock()
						io.WriteString(out, "\r\r\r\x1b[9999B[amberwall@aw-chr] > \r[amberwall@aw-chr] > ")
						ready = true
						mu.Unlock()
					}()
				case 0x18: // dropped, as on a real router (see doc comment)
				default:
					pending = append(pending, b)
				}
				continue
			}
			switch b {
			case 0x18:
				mu.Lock()
				ctrlXs++
				landed := ready
				mu.Unlock()
				if !landed {
					events <- "dropped"
					continue
				}
				safe = !safe
				if safe {
					write("\r\n[Safe Mode taken]\r\n[amberwall@aw-chr] <SAFE> ")
					events <- "taken"
				} else {
					write("\r\n[Safe Mode released]\r\n[amberwall@aw-chr] > ")
					events <- "released"
				}
			case '\r', '\n':
				write("\r\n[amberwall@aw-chr] > ")
			}
		}
	}
	return shell, count
}

// fakeConsoleFirstLoginNeverReady answers the licence prompt and then never
// becomes usable at all: it prints a banner line every 200 ms for as long as
// the session lasts, never a prompt, and swallows every Ctrl-X. It stands for
// any console that does not settle, and pins SafeMode's two obligations there
// - give up inside safeModeIOTimeout quoting what it did see, and never spend
// its one Ctrl-X on a console that cannot receive it - so neither can be
// traded away later for a "wait a little longer" fix.
func fakeConsoleFirstLoginNeverReady(events chan<- string, answer chan<- string) (func(io.Reader, io.Writer), func() int) {
	var (
		mu     sync.Mutex
		ctrlXs int
	)
	count := func() int { mu.Lock(); defer mu.Unlock(); return ctrlXs }
	shell := func(in io.Reader, out io.Writer) {
		write := func(s string) error {
			mu.Lock()
			defer mu.Unlock()
			_, err := io.WriteString(out, s)
			return err
		}
		done := make(chan struct{})
		defer close(done)
		io.WriteString(out, "Do you want to see the software license? [Y/n]: ")
		r := bufio.NewReader(in)
		var pending []byte
		answered := false
		for {
			b, err := r.ReadByte()
			if err != nil {
				return
			}
			if !answered {
				switch b {
				case '\r', '\n':
					answered = true
					answer <- string(pending)
					go func() {
						for {
							select {
							case <-done:
								return
							case <-time.After(200 * time.Millisecond):
							}
							if err := write("\r\n 2026-09-05 12:58:55 system,error,critical error while running run-after-reset script\r\n"); err != nil {
								return
							}
						}
					}()
				case 0x18: // dropped, as on a real router
				default:
					pending = append(pending, b)
				}
				continue
			}
			if b == 0x18 {
				mu.Lock()
				ctrlXs++
				mu.Unlock()
				events <- "dropped"
			}
		}
	}
	return shell, count
}

// TestSafeModeWaitsForTheConsoleAfterTheLicenceAnswer covers the defect Task
// 14b's CHR rig found by running the take-over first, on a virgin guest: the
// licence prompt was answered and the Ctrl-X sent straight after it was
// swallowed by RouterOS's banner flush, so the first guarded apply against a
// freshly taken-over router failed to enter safe mode at all ("none of [...]
// seen: context deadline exceeded") while the router was perfectly healthy.
// SafeMode must wait for the console to print a prompt and go quiet before it
// spends the single Ctrl-X it is allowed to send - a second one is not a
// retry, it releases safe mode again.
func TestSafeModeWaitsForTheConsoleAfterTheLicenceAnswer(t *testing.T) {
	events := make(chan string, 8)
	answer := make(chan string, 1)
	srv := sshtest.Start(t, "pw")
	shell, ctrlXAfterAnswer := fakeConsoleFirstLoginSlowBanner(events, answer)
	srv.Shell = shell
	s := dial(t, srv)
	m, err := s.SafeMode(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-answer:
		if got != "n" {
			t.Fatalf("licence prompt answered with %q, want %q", got, "n")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SafeMode never answered the licence prompt")
	}
	expectEvent(t, events, "taken") // never "dropped": the Ctrl-X waited for the console
	if err := m.Abort(); err != nil {
		t.Fatal(err)
	}
	expectEvent(t, events, "reverted")
	if n := ctrlXAfterAnswer(); n != 1 {
		t.Errorf("the console received %d Ctrl-X after the licence answer, want exactly 1: Ctrl-X is a toggle, so a second one releases safe mode while SafeMode believes it holds it", n)
	}
	select {
	case extra := <-events:
		t.Errorf("unexpected extra console event %q", extra)
	default:
	}
}

// TestSafeModeGivesUpWhenTheConsoleNeverSettles is the other side of waiting
// for the console: the wait is bounded by safeModeIOTimeout and fails closed.
// A console that never prints a prompt must make SafeMode fail with the output
// it did see quoted - not hang, and not send the Ctrl-X anyway, which is how a
// router ends up in safe mode with nothing tracking that it is.
func TestSafeModeGivesUpWhenTheConsoleNeverSettles(t *testing.T) {
	events := make(chan string, 8)
	answer := make(chan string, 1)
	srv := sshtest.Start(t, "pw")
	shell, ctrlXAfterAnswer := fakeConsoleFirstLoginNeverReady(events, answer)
	srv.Shell = shell
	s := dial(t, srv)
	start := time.Now()
	_, err := s.SafeMode(context.Background())
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected SafeMode to fail when the console never prints a prompt after the licence answer")
	}
	select {
	case got := <-answer:
		if got != "n" {
			t.Fatalf("licence prompt answered with %q, want %q", got, "n")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SafeMode never answered the licence prompt")
	}
	if elapsed > safeModeIOTimeout+3*time.Second {
		t.Errorf("SafeMode took %s to give up; the wait for the console must be bounded by safeModeIOTimeout (%s)", elapsed, safeModeIOTimeout)
	}
	if !strings.Contains(err.Error(), "output so far") || !strings.Contains(err.Error(), "system,error,critical") {
		t.Errorf("err = %q, want it to quote the console output so far, as waitForAny does", err.Error())
	}
	if n := ctrlXAfterAnswer(); n != 0 {
		t.Errorf("the console received %d Ctrl-X after the licence answer, want none: it never became ready, so the one Ctrl-X SafeMode may send must not be spent on it", n)
	}
	select {
	case ev := <-events:
		t.Errorf("the console reported %q: SafeMode sent a keystroke to a console that never became ready", ev)
	default:
	}
}

// fakeConsoleFirstLoginPromptMidBurst is the case consoleQuiet exists for, and
// the one the CHR rig's own buffer shows: the console prints a prompt in the
// *middle* of its post-licence flush, is interrupted by another log line, and
// prints it again - so a prompt is not, by itself, "the console has finished".
// Only the last one it prints means anything, and a Ctrl-X sent at either of
// the earlier ones is still swallowed ("dropped"). Same counter contract as
// fakeConsoleFirstLoginSlowBanner: every Ctrl-X after the licence answer is
// counted, so a test can prove exactly one was sent.
func fakeConsoleFirstLoginPromptMidBurst(events chan<- string, answer chan<- string) (func(io.Reader, io.Writer), func() int) {
	var (
		mu      sync.Mutex
		ready   bool
		ctrlXs  int
		prompt  = "\r\x1b[9999B[amberwall@aw-chr] > "
		logLine = "\r\n 2026-09-05 12:58:55 system,error,critical error while running run-after-reset script: input does not match any value of interface (/interface/bridge/port/add (interface); line 23)\r\n"
	)
	count := func() int { mu.Lock(); defer mu.Unlock(); return ctrlXs }
	shell := func(in io.Reader, out io.Writer) {
		write := func(s string) {
			mu.Lock()
			defer mu.Unlock()
			io.WriteString(out, s)
		}
		io.WriteString(out, "Do you want to see the software license? [Y/n]: ")
		r := bufio.NewReader(in)
		var pending []byte
		answered, safe := false, false
		for {
			b, err := r.ReadByte()
			if err != nil {
				if safe {
					events <- "reverted"
				}
				return
			}
			if !answered {
				switch b {
				case '\r', '\n':
					answered = true
					answer <- string(pending)
					go func() {
						write("\r\n\nPress F1 for help\r\n")
						for i := 0; i < 2; i++ {
							// A prompt, then a 300 ms lull - long enough
							// to look settled to anything watching for a
							// shorter quiet window - then more output.
							write(prompt)
							time.Sleep(300 * time.Millisecond)
							write(logLine)
						}
						time.Sleep(150 * time.Millisecond)
						mu.Lock()
						io.WriteString(out, prompt)
						ready = true
						mu.Unlock()
					}()
				case 0x18: // dropped, as on a real router
				default:
					pending = append(pending, b)
				}
				continue
			}
			switch b {
			case 0x18:
				mu.Lock()
				ctrlXs++
				landed := ready
				mu.Unlock()
				if !landed {
					events <- "dropped"
					continue
				}
				safe = !safe
				if safe {
					write("\r\n[Safe Mode taken]\r\n[amberwall@aw-chr] <SAFE> ")
					events <- "taken"
				} else {
					write("\r\n[Safe Mode released]\r\n[amberwall@aw-chr] > ")
					events <- "released"
				}
			case '\r', '\n':
				write("\r\n[amberwall@aw-chr] > ")
			}
		}
	}
	return shell, count
}

// TestSafeModeIgnoresAPromptReprintedMidBurst is what makes consoleQuiet load
// bearing: a prompt printed mid-flush, with a 300 ms lull after it, must not be
// read as a settled console. Without the quiet window (or with one shorter than
// the lull) SafeMode sends its single Ctrl-X into the middle of the burst, it is
// swallowed exactly as in the defect this task fixed, and safe mode is never
// entered. There is no second Ctrl-X to recover with: it is a toggle.
func TestSafeModeIgnoresAPromptReprintedMidBurst(t *testing.T) {
	events := make(chan string, 8)
	answer := make(chan string, 1)
	srv := sshtest.Start(t, "pw")
	shell, ctrlXAfterAnswer := fakeConsoleFirstLoginPromptMidBurst(events, answer)
	srv.Shell = shell
	s := dial(t, srv)
	m, err := s.SafeMode(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-answer:
		if got != "n" {
			t.Fatalf("licence prompt answered with %q, want %q", got, "n")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SafeMode never answered the licence prompt")
	}
	expectEvent(t, events, "taken") // never "dropped": no mid-burst prompt was trusted
	if err := m.Abort(); err != nil {
		t.Fatal(err)
	}
	expectEvent(t, events, "reverted")
	if n := ctrlXAfterAnswer(); n != 1 {
		t.Errorf("the console received %d Ctrl-X after the licence answer, want exactly 1: Ctrl-X is a toggle, so a second one releases safe mode while SafeMode believes it holds it", n)
	}
	select {
	case extra := <-events:
		t.Errorf("unexpected extra console event %q", extra)
	default:
	}
}

// TestConsolePromptAtEnd pins the shape waitForConsoleReady reads as "the
// console is accepting input": the tail of a plain RouterOS prompt, under any
// carriage returns and cursor-movement escapes the console leaves around it,
// and never a router identity or a user name. The "<SAFE>" prompt is not that
// signal — safe mode is confirmed by safeModeTakenMarkers alone — and a
// half-arrived escape (the pump reads in 4 KiB chunks, so the buffer can end
// mid-sequence) is simply not ready yet, rather than an index into bytes that
// have not arrived.
func TestConsolePromptAtEnd(t *testing.T) {
	for _, tc := range []struct {
		name string
		buf  string
		want bool
	}{
		{"a plain prompt", "[amberwall@aw-chr] > ", true},
		{"the rig's own banner tail", "\r\n\nPress F1 for help\r\n\r\x1b[9999B\r\r\r\x1b[9999B[amberwall@aw-chr] > \r[amberwall@aw-chr] > ", true},
		{"escapes and returns after the prompt", "[admin@CHR] > \r\n\x1b[9999B\r", true},
		{"any other router", "[someone@some-other-router] > ", true},
		// Several KB of banner with the prompt at the end: the match looks
		// only at the last consoleTailWindow bytes, and must still see it.
		{"a prompt after kilobytes of banner", strings.Repeat(" 2026-09-05 12:58:55 system,error,critical error while running run-after-reset script\r\n", 40) + "\r\x1b[9999B[amberwall@aw-chr] > ", true},
		{"mid-banner", "\r\n 2026-09-05 12:58:55 system,error,critical error while running run-after-reset script\r\n", false},
		{"the licence prompt itself", "Do you want to see the software license? [Y/n]: ", false},
		{"a safe-mode prompt", "[amberwall@aw-chr] <SAFE> ", false},
		{"an escape that has only half arrived", "[amberwall@aw-chr] > \x1b[", false},
		{"nothing but half an escape", "\x1b[", false},
		{"an empty buffer", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := consolePromptAtEnd([]byte(tc.buf)); got != tc.want {
				t.Errorf("consolePromptAtEnd(%q) = %v, want %v", tc.buf, got, tc.want)
			}
		})
	}
}

// ros725Opening is what RouterOS 7.25 printed on a "+ct" vt100 console of 40
// rows by 200 columns before its first prompt, chunk by chunk, as a lab probe
// against a 7.25 CHR read it while answering every query. 7.25 ignores the
// "+ct" suffix and runs terminal detection, and it wrote each chunk only once
// every query in the one before had its answer.
var ros725Opening = []string{
	"\r\x1b[9999B\r\x1b[9999B\x1bZ  \x1b[6n",
	"\x1b[4l\x1b[20l\x1b[?7h\x1b[?5l\x1b[?25h\x1b[H\x1b[9999B\x1b[6n",
	"\x1b[H\x1b[9999B\x1bD\x1b[9999A\x1b[6n",
	"\x1b[H\x1b[9999C\x1b[6n",
	"\x1b[H\xc4\x9bH\x1b[6n\r   ",
	"\x1b[H\x1b[9999C\x1b[6n \x1b[6n \x1b[6n",
	"\v\x1b[6n",
	"\x1b[?47l\x1b[1;2r\x1b[H\x1b[6n\n\n\x1b[6n\x1b[9999B\x1b[6n\x1b[r\x1b[1;9999r",
}

// ros725Login is what followed the last answer in the same run: the banner, a
// blank line and the log line RouterOS replays at login. ros725Prompt came
// next. ros725SafePrompt followed "Taking Safe Mode session... Success!".
var ros725Login = []string{
	strings.Repeat("\r\n", 40) + "\n  MMM      MMM       KKK                          TTTTTTTTTTT      KKK\r\n  MMMM    MMMM       KKK                          TTTTTTTTTTT      KKK\r\n  MMM MMMM MMM  III  KKK  KKK  RRRRRR     OOOOOO      TTT     III  KKK  KKK\r\n  MMM  MM  MMM  III  KKKKK     RRR  RRR  OOO  OOO     TTT     III  KKKKK\r\n  MMM      MMM  III  KKK KKK   RRRRRR    OOO  OOO     TTT     III  KKK KKK\r\n  MMM      MMM  III  KKK  KKK  RRR  RRR   OOOOOO      TTT     III  KKK  KKK\r\n\n  MikroTik RouterOS 7.25 (c) 1999-2026       https://www.mikrotik.com/\r\n\r\n\r\nPress F1 for help\r\n",
	"\r\n\r\n",
	"2026-10-25 17:25:01 ssh,critical SSH host key regenerated: SHA256:rKScRSOPZLotUGyRFwsM++Yy84H1Sj7RvpcV/XuI+u0=\r\n",
}

const (
	ros725Prompt     = "\r\r\r\x1b[9999B\x1b[K[\x1b[m\x1b[36madmin\x1b[m@\x1b[m\x1b[32mCHR\x1b[m] > "
	ros725SafePrompt = "\r\x1b[9999B\r\r\r\r\x1b[9999B\x1b[K\x1b[m\x1b[32m[\x1b[m\x1b[36madmin\x1b[m\x1b[32m@CHR]\x1b[m \x1b[m\x1b[32m<SAFE>\x1b[m \x1b[c"
)

// ros725Opts shapes fakeConsoleROS725.
type ros725Opts struct {
	ignoreAnswers bool          // count no answer, as for a question the session has no answer to
	fallbackAfter time.Duration // 0 = never; else the plain prompt after this long, if detection still waits
	licence       bool          // the first-login licence question once detection is done
	replay        bool          // the prompt, a 300 ms lull, the login's log line again, then the prompt again
}

// fakeConsoleROS725 is RouterOS 7.25's console over a "+ct" login, as a lab
// probe recorded it. 7.25 ignores the suffix and starts terminal detection:
// it writes ros725Opening one chunk at a time, each only once every query in
// the one before has had exactly one answer. It answers nothing itself and
// drops every byte that is not part of an answer, as 7.25 drops a key sent
// during detection. Then come ros725Login and ros725Prompt or, with
// fallbackAfter, RouterOS's plain prompt once that long has passed with
// detection still waiting. With replay, a Ctrl-X before the last prompt is
// lost ("dropped"). A Ctrl-X then takes safe mode in two writes, and a second
// releases it, as on 7.25. beforePrompt returns every byte received before
// the first prompt; ctrlXs counts the Ctrl-Xs received after it.
func fakeConsoleROS725(events chan<- string, opts ros725Opts) (shell func(io.Reader, io.Writer), beforePrompt func() string, ctrlXs func() int) {
	var (
		mu       sync.Mutex
		before   []byte
		count    int
		prompted bool
	)
	beforePrompt = func() string { mu.Lock(); defer mu.Unlock(); return string(before) }
	ctrlXs = func() int { mu.Lock(); defer mu.Unlock(); return count }
	shell = func(in io.Reader, out io.Writer) {
		received, done := make(chan byte), make(chan struct{})
		defer close(done)
		go func() {
			defer close(received)
			r := bufio.NewReader(in)
			for {
				b, err := r.ReadByte()
				if err != nil {
					return
				}
				mu.Lock()
				if !prompted {
					before = append(before, b)
				}
				mu.Unlock()
				select {
				case received <- b:
				case <-done:
					return
				}
			}
		}()
		showPrompt := func(p string) { mu.Lock(); io.WriteString(out, p); prompted = true; mu.Unlock() }
		var fallback <-chan time.Time
		if opts.fallbackAfter > 0 {
			fallback = time.After(opts.fallbackAfter)
		}
		prompt, inAnswer := ros725Prompt, false
	detection:
		for _, chunk := range ros725Opening {
			io.WriteString(out, chunk)
			for owed := strings.Count(chunk, "\x1b[6n") + strings.Count(chunk, "\x1bZ"); owed > 0; {
				select {
				case b, ok := <-received:
					if !ok {
						return
					}
					switch {
					case b == 0x1b:
						inAnswer = true
					case inAnswer && (b == 'R' || b == 'c'):
						inAnswer = false
						if !opts.ignoreAnswers {
							owed--
						}
					}
				case <-fallback:
					prompt = "\r\r\r\r[admin@CHR] > "
					break detection
				}
			}
		}
		if opts.licence && prompt == ros725Prompt {
			io.WriteString(out, "Do you want to see the software license? [Y/n]: ")
			var reply []byte
			for b := range received {
				if b == '\r' {
					break
				}
				reply = append(reply, b)
			}
			events <- "licence " + string(reply)
		}
		for _, s := range ros725Login {
			io.WriteString(out, s)
		}
		if opts.replay {
			showPrompt(prompt)
			for lull := time.After(300 * time.Millisecond); lull != nil; {
				select {
				case b, ok := <-received:
					if !ok {
						return
					}
					if b == 0x18 {
						mu.Lock()
						count++
						mu.Unlock()
						events <- "dropped"
					}
				case <-lull:
					lull = nil
				}
			}
			io.WriteString(out, ros725Login[2])
		}
		showPrompt(prompt)
		safe := false
		for b := range received {
			switch b {
			case 0x18:
				mu.Lock()
				count++
				mu.Unlock()
				safe = !safe
				io.WriteString(out, "\r\n")
				if safe {
					io.WriteString(out, "Taking Safe Mode session... ")
					io.WriteString(out, "Success!\r\n"+ros725SafePrompt)
					events <- "taken"
				} else {
					io.WriteString(out, "Releasing Safe Mode... ")
					io.WriteString(out, "Success!\r\n"+prompt)
					events <- "released"
				}
			case '\r':
				io.WriteString(out, "\r\n"+prompt)
			}
		}
		if safe {
			events <- "reverted"
		}
	}
	return shell, beforePrompt, ctrlXs
}

// TestSafeModeAnswersRouterOS725TerminalQueries: RouterOS 7.25 ignores the
// "+ct" suffix and asks the terminal about itself before it prints a prompt.
// Left unanswered, it sat out ten seconds, and every change failed to enter
// safe mode. The session answers each question, then waits for the prompt.
func TestSafeModeAnswersRouterOS725TerminalQueries(t *testing.T) {
	events := make(chan string, 8)
	srv := sshtest.Start(t, "pw")
	srv.Shell, _, _ = fakeConsoleROS725(events, ros725Opts{})
	m, err := dial(t, srv).SafeMode(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	expectEvent(t, events, "taken")
	if err := m.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	expectEvent(t, events, "released")
}

// TestSafeModeSendsNoKeystrokeBeforeThePrompt: a key sent while 7.25 is still
// asking its questions is dropped, and the one Ctrl-X SafeMode may send is a
// toggle. So nothing but the answers goes out before the prompt, one per
// query, and then exactly one Ctrl-X, once the console has settled: here the
// login's log line comes again after a lull, with the prompt after it, and a
// Ctrl-X sent at the first prompt is lost.
func TestSafeModeSendsNoKeystrokeBeforeThePrompt(t *testing.T) {
	events := make(chan string, 8)
	srv := sshtest.Start(t, "pw")
	shell, beforePrompt, ctrlXs := fakeConsoleROS725(events, ros725Opts{replay: true})
	srv.Shell = shell
	m, err := dial(t, srv).SafeMode(context.Background())
	before := beforePrompt()
	if strings.Contains(before, ctrlX) {
		t.Errorf("a Ctrl-X went out before the prompt, where 7.25 drops it: %q", before)
	}
	answer := regexp.MustCompile(`\x1b\[(\?6c|\d+;\d+R)`)
	if n := len(answer.FindAllString(before, -1)); n != 13 {
		t.Errorf("%d answers went out before the prompt, want 13, one per query", n)
	}
	if rest := answer.ReplaceAllString(before, ""); rest != "" {
		t.Errorf("besides its answers, the console was sent %q before its prompt, want nothing", rest)
	}
	if err != nil {
		t.Fatal(err)
	}
	expectEvent(t, events, "taken") // never "dropped"
	if n := ctrlXs(); n != 1 {
		t.Errorf("the console received %d Ctrl-X after its first prompt, want exactly 1", n)
	}
	if err := m.Abort(); err != nil {
		t.Fatal(err)
	}
	expectEvent(t, events, "reverted")
}

// TestSafeModeTakesRouterOSsPlainPromptWhenAnswersAreIgnored: should a later
// RouterOS ask something the session can't answer, it gives up after about
// ten seconds and prints a plain prompt. SafeMode sends its Ctrl-X only after
// a prompt, so safe mode still opens, later. This is the way through that
// does not depend on the answers at all.
func TestSafeModeTakesRouterOSsPlainPromptWhenAnswersAreIgnored(t *testing.T) {
	events := make(chan string, 8)
	srv := sshtest.Start(t, "pw")
	srv.Shell, _, _ = fakeConsoleROS725(events, ros725Opts{ignoreAnswers: true, fallbackAfter: 1500 * time.Millisecond})
	m, err := dial(t, srv).SafeMode(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	expectEvent(t, events, "taken")
	if err := m.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	expectEvent(t, events, "released")
}

// TestSafeModeAnswersQueriesThenTheLicencePrompt: a user's first console
// session shows the licence question, which on 7.25 comes after detection.
// SafeMode answers the queries, says "n", waits for the prompt that follows
// and sends its one Ctrl-X there.
func TestSafeModeAnswersQueriesThenTheLicencePrompt(t *testing.T) {
	events := make(chan string, 8)
	srv := sshtest.Start(t, "pw")
	shell, beforePrompt, ctrlXs := fakeConsoleROS725(events, ros725Opts{licence: true})
	srv.Shell = shell
	m, err := dial(t, srv).SafeMode(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	expectEvent(t, events, "licence n")
	expectEvent(t, events, "taken")
	if before := beforePrompt(); strings.Contains(before, ctrlX) {
		t.Errorf("a Ctrl-X went out before the prompt: %q", before)
	}
	if n := ctrlXs(); n != 1 {
		t.Errorf("the console received %d Ctrl-X after its prompt, want exactly 1", n)
	}
	if err := m.Abort(); err != nil {
		t.Fatal(err)
	}
	expectEvent(t, events, "reverted")
}

// TestSafeModeIgnoresAMarkerPrintedBeforeItsCtrlX: RouterOS replays log lines
// at login, before its prompt, and they can say anything. SafeMode empties
// its buffer before the Ctrl-X, so a taken line already on the screen is
// never read as the answer to it.
func TestSafeModeIgnoresAMarkerPrintedBeforeItsCtrlX(t *testing.T) {
	srv := sshtest.Start(t, "pw")
	srv.Shell = func(_ io.Reader, out io.Writer) {
		io.WriteString(out, "\r\n 12:00:00 system,info Taking Safe Mode session... Success!\r\n[admin@CHR] > ")
		time.Sleep(3 * time.Second) // and never answers the Ctrl-X
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	if m, err := dial(t, srv).SafeMode(ctx); err == nil {
		_ = m.Abort()
		t.Fatal("SafeMode took a taken line printed before its Ctrl-X as the answer to it")
	}
}

// TestSafeModeOnRouterOS724AddsOnlyTheQuietWindow: 7.24.x honours "+ct" and
// asks nothing, so the answerer has nothing to do and the session enters and
// leaves safe mode as before. The one wait it adds is the prompt's
// consoleQuiet before the Ctrl-X: never RouterOS 7.25's ten-second fallback,
// and never the wait's own bound.
func TestSafeModeOnRouterOS724AddsOnlyTheQuietWindow(t *testing.T) {
	events := make(chan string, 8)
	srv := sshtest.Start(t, "pw")
	srv.Shell = fakeConsoleCHR724(events)
	s := dial(t, srv)
	start := time.Now()
	m, err := s.SafeMode(context.Background())
	took := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	expectEvent(t, events, "taken")
	if took < consoleQuiet || took > consoleQuiet+3*time.Second {
		t.Errorf("SafeMode took %s against a 7.24 console, want consoleQuiet (%s) and no more than a few seconds over it", took, consoleQuiet)
	}
	if err := m.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	expectEvent(t, events, "released")
}

// TestSafeModeFailsAtOnceWhenTheConsoleClosesBeforeItsPrompt: a console that
// ends before it shows a prompt fails the change at once, as it did before
// the session waited for a prompt, rather than after the prompt's bound.
func TestSafeModeFailsAtOnceWhenTheConsoleClosesBeforeItsPrompt(t *testing.T) {
	srv := sshtest.Start(t, "pw")
	srv.Shell = func(_ io.Reader, out io.Writer) { io.WriteString(out, ros725Opening[0]) }
	s := dial(t, srv)
	start := time.Now()
	if _, err := s.SafeMode(context.Background()); err == nil {
		t.Fatal("SafeMode succeeded on a console that closed before its prompt")
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("SafeMode took %s to see that the console had closed, want at once", took)
	}
}
