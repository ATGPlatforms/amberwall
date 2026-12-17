package routeros

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	ctrlX             = "\x18"
	safeModeIOTimeout = 10 * time.Second

	// safeModePromptTimeout bounds the wait for the first prompt or the
	// licence question. An unanswered RouterOS 7.25 prints a plain prompt
	// after about ten seconds, so a question the session can't answer costs
	// time, not the change.
	safeModePromptTimeout = 30 * time.Second
	// safeModeRows and safeModeCols are the PTY's size and the terminal the
	// answers describe.
	safeModeRows = 40
	safeModeCols = 200

	// consoleQuiet is how long a console that has just printed a prompt must
	// then print nothing at all before waitForConsoleReady will let a
	// keystroke be sent to it. 400 ms sits above the ~300 ms gaps observed
	// between the chunks of the post-licence banner flush on the CHR rig
	// (banner, cursor escapes, then the critical log lines RouterOS replays
	// on login — after which it reprints the prompt, so a prompt seen
	// mid-burst is not the end of the burst): a shorter window could mistake
	// one of those gaps for a settled console and lose the Ctrl-X again,
	// which is the defect this exists to fix, and
	// TestSafeModeIgnoresAPromptReprintedMidBurst fails outright if this is
	// cut below that gap. It is also 4% of
	// safeModeIOTimeout, and only ever paid once — on a user's first ever
	// console session, the only one RouterOS shows the licence prompt on.
	consoleQuiet = 400 * time.Millisecond
	// consolePollInterval is how often waitForConsoleReady looks at the
	// buffer. Silence broadcasts nothing on m.cond, so a quiet window can
	// only be noticed by looking.
	consolePollInterval = 50 * time.Millisecond
	// consolePromptSuffix is the tail of RouterOS's plain console prompt,
	// "[user@identity] > ". Only the tail is matched: what precedes it is the
	// router's identity and the user's name, neither of which this may depend
	// on.
	consolePromptSuffix = "] > "
	// consoleTailWindow is how much of the end of the console buffer
	// consolePromptAtEnd looks at. A prompt and the escapes around it are a
	// few dozen bytes; the buffer holding them can be a whole banner flush
	// long, and it is scanned under m.mu every consolePollInterval.
	consoleTailWindow = 256
)

// safeModeTakenMarkers / safeModeReleasedMarkers list every text RouterOS is
// known to print for entering/leaving safe mode. The original plan (and
// RouterOS's own docs) describe "[Safe Mode taken]" / "[Safe Mode released]" as
// the text on versions before ~7.18, but that has never actually been observed:
// the bench hAP ax3 was upgraded to 7.24.1 before spike S2 ran, so only a live
// RouterOS 7.24.1 (CHR, spike S9, and the bench, spike S2) has been directly
// confirmed, and it instead prints "Taking Safe Mode session... Success!" /
// "Releasing Safe Mode... Success!" (the prompt also gains a "<SAFE>" tag while
// active, but the take/release text alone is unambiguous so the prompt is not
// matched separately). Both forms are accepted so this works across the range
// without knowing the router's exact version ahead of time; any other, truly
// unknown text simply never matches, so SafeMode/Commit fail closed (time out)
// rather than guessing that safe mode was entered or left.
var (
	safeModeTakenMarkers    = []string{"[Safe Mode taken]", "Taking Safe Mode session... Success!"}
	safeModeReleasedMarkers = []string{"[Safe Mode released]", "Releasing Safe Mode... Success!"}
)

// licensePromptMarker is RouterOS's first-login prompt: a user's very first
// interactive PTY console session ever - confirmed for a freshly
// take-over-created "amberwall" user against a real CHR 7.24.1 (Task 22's
// rig) - shows this before the console is usable at all, and nothing sent
// before it is answered has any effect. "admin" never hits this in practice
// because scripts/chr/console.py already dismisses it once at boot.
// waitForConsole watches for it in the same wait as the first prompt, so the
// already-working case (a user who has already seen it) pays no extra latency
// at all.
const licensePromptMarker = "Do you want to see the software license"

// safeModeHeldMarker is how RouterOS starts its answer to the Ctrl-X when
// another session still holds safe mode: "Safe Mode is taken by current user
// in another session. Unroll, release or abort [u/r]?" (PW-77: on the CHR, an
// apply straight after an aborted one, while the router was still undoing
// it). SafeMode never answers the question. Going by its words, "release"
// could keep the aborted apply's half-done changes and "unroll" could undo
// another session's work, so it closes the console and returns
// ErrSafeModeHeld, and the caller waits and tries again.
const safeModeHeldMarker = "Safe Mode is taken by"

// ErrSafeModeHeld is SafeMode's error when another session still holds safe
// mode. The console was closed without answering RouterOS's question.
var ErrSafeModeHeld = errors.New("routeros: safe mode is still held by another session")

// SafeModeSession holds a RouterOS console in safe mode, on a dedicated SSH
// connection logged in as "<user>+ct" — RouterOS's plain-terminal login suffix.
// "+ct" spares RouterOS 7.24.x the terminal questions a plain-user vt100 PTY
// draws; 7.25 ignores the suffix and asks them anyway, so the session answers
// them, and it sends its Ctrl-X only after a prompt, because a key sent during
// that detection is dropped and the Ctrl-X is a toggle that may be sent only
// once. All configuration changes made from any session while safe mode is
// open are reverted by RouterOS if this connection ends without Commit (Abort,
// crash, or network loss).
type SafeModeSession struct {
	conn  *SSH // the dedicated "+ct" connection; closed by Abort, Commit, and every error path
	stdin io.WriteCloser
	wmu   sync.Mutex // serialises every write to stdin: the answers, "n\r", both Ctrl-Xs and "/quit\r"
	mu    sync.Mutex
	buf   bytes.Buffer
	cond  *sync.Cond
	err   error
	term  *terminalAnswerer // only the pump touches it
}

// SafeMode opens a second connection as "<user>+ct", opens a PTY console on it
// and enters safe mode. It returns once RouterOS acknowledges, or at once with
// ErrSafeModeHeld when another session still holds safe mode. Exec and Upload
// are unaffected and keep using the original connection.
func (s *SSH) SafeMode(ctx context.Context) (*SafeModeSession, error) {
	ctCfg := s.cfg
	ctCfg.User = s.cfg.User + "+ct"
	ctCfg.HostKeyFingerprint = s.fp // pin to the key already verified on the primary connection
	conn, err := DialSSH(ctx, ctCfg)
	if err != nil {
		return nil, fmt.Errorf("routeros: safe mode: dial +ct: %w", err)
	}
	sess, err := conn.client.NewSession()
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := sess.RequestPty("vt100", safeModeRows, safeModeCols, ssh.TerminalModes{ssh.ECHO: 0}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	m := &SafeModeSession{conn: conn, stdin: stdin, term: newTerminalAnswerer(safeModeRows, safeModeCols)}
	m.cond = sync.NewCond(&m.mu)
	go m.pump(stdout)
	if err := sess.Shell(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	// No keystroke before the console is ready for one: on 7.25 a key sent
	// during terminal detection is dropped, and the Ctrl-X is a toggle that
	// may be sent only once.
	licence, err := m.waitForConsole(ctx)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("routeros: entering safe mode: %w", err)
	}
	if licence {
		// Answer the prompt, then wait for the console to actually be able to
		// receive a keystroke before the one Ctrl-X.
		if err := m.write("n\r"); err != nil {
			_ = conn.Close()
			return nil, err
		}
		if err := m.waitForConsoleReady(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("routeros: entering safe mode: %w", err)
		}
	}
	m.mu.Lock()
	m.buf.Reset()
	m.mu.Unlock()
	if err := m.write(ctrlX); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if licence {
		if err := m.waitForConfirmedSafeModeTaken(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("routeros: entering safe mode: %w", err)
		}
		return m, nil
	}
	marker, err := m.waitForAny(ctx, append(append([]string{}, safeModeTakenMarkers...), safeModeHeldMarker))
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("routeros: entering safe mode: %w", err)
	}
	if marker == safeModeHeldMarker {
		_ = conn.Close()
		return nil, ErrSafeModeHeld
	}
	return m, nil
}

// write sends s to the console, one writer at a time: the pump's answers, the
// licence answer, both Ctrl-Xs and "/quit\r" all go through here.
func (m *SafeModeSession) write(s string) error {
	m.wmu.Lock()
	defer m.wmu.Unlock()
	_, err := io.WriteString(m.stdin, s)
	return err
}

func (m *SafeModeSession) pump(r io.Reader) {
	chunk := make([]byte, 4096)
	for {
		n, err := r.Read(chunk)
		answers := m.term.feed(chunk[:n])
		m.mu.Lock()
		m.buf.Write(chunk[:n])
		if err != nil {
			m.err = err
		}
		m.cond.Broadcast()
		m.mu.Unlock()
		// The answers go out with m.mu released: a blocked write must not
		// hold up the waiters, and a failed one is ignored, since the next
		// read shows the dead connection.
		for _, a := range answers {
			_ = m.write(string(a))
		}
		if err != nil {
			return
		}
	}
}

// waitForAny blocks until any of markers appears in the console output, the
// console closes, or ctx expires (bounded by safeModeIOTimeout). It returns
// whichever marker matched.
func (m *SafeModeSession) waitForAny(ctx context.Context, markers []string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, safeModeIOTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { m.mu.Lock(); m.cond.Broadcast(); m.mu.Unlock() })
	defer stop()
	m.mu.Lock()
	defer m.mu.Unlock()
	for {
		text := consoleText(m.buf.Bytes())
		for _, marker := range markers {
			if bytes.Contains(text, []byte(marker)) {
				m.buf.Reset()
				return marker, nil
			}
		}
		if m.err != nil {
			return "", fmt.Errorf("console closed: %w", m.err)
		}
		if ctx.Err() != nil {
			return "", fmt.Errorf("none of %q seen: %w (output so far: %q)", markers, ctx.Err(), m.buf.String())
		}
		m.cond.Wait()
	}
}

// waitForConsole blocks, before any keystroke, until the console shows the
// licence question or a prompt that has stayed quiet for consoleQuiet. RouterOS
// 7.25 asks the terminal about itself before it prints a prompt at all, and a
// key sent during that detection is dropped, so SafeMode must wait for one or
// the other. Its bound, safeModePromptTimeout, outlasts RouterOS 7.25's own
// ten-second fallback: a question the session can't answer costs time, not the
// change.
func (m *SafeModeSession) waitForConsole(ctx context.Context) (licence bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, safeModePromptTimeout)
	defer cancel()
	lastLen, lastChange := -1, time.Now()
	for {
		m.mu.Lock()
		raw := m.buf.Bytes()
		seen, atPrompt, readErr := m.buf.Len(), consolePromptAtEnd(raw), m.err
		asked := bytes.Contains(consoleText(raw), []byte(licensePromptMarker))
		m.mu.Unlock()
		if seen != lastLen {
			lastLen, lastChange = seen, time.Now()
		}
		// A closed console and an expired context come before the ready
		// return, as in waitForConsoleReady: "the console is ready" is a
		// claim about what happens next, and a session that is gone, or a
		// caller that has given up, can only make it wrong.
		if readErr != nil {
			return false, fmt.Errorf("console closed: %w", readErr)
		}
		if asked {
			return true, nil
		}
		if ctx.Err() != nil {
			m.mu.Lock()
			out := m.buf.String()
			m.mu.Unlock()
			return false, fmt.Errorf("the console never showed a prompt: %w (output so far: %q)", ctx.Err(), out)
		}
		if atPrompt && time.Since(lastChange) >= consoleQuiet {
			return false, nil
		}
		select {
		case <-ctx.Done():
		case <-time.After(consolePollInterval):
		}
	}
}

// waitForConsoleReady blocks after the licence answer until the console has
// printed a command prompt and then stayed quiet for consoleQuiet, so the
// Ctrl-X that follows cannot be swallowed by the banner flush. Answering
// RouterOS's first-login licence prompt does not hand back a usable console:
// it starts one printing "Press F1 for help", cursor-movement escapes and the
// log lines RouterOS replays on login, and a keystroke sent into that flush is
// simply lost (Task 14b's CHR rig, on a virgin guest, every time — the first
// guarded apply after a take-over then failed to enter safe mode at all). Only
// one Ctrl-X may ever be sent, because it is a toggle and a second would
// release safe mode again, so waiting is the only remedy: there is no retry.
//
// The prompt is read here as a readiness signal and nothing more — "the
// console is accepting input" — never as evidence that safe mode was taken.
// That is waitForConfirmedSafeModeTaken's job, and safeModeTakenMarkers'
// comment records the deliberate decision not to treat the prompt's "<SAFE>"
// tag as confirmation; this does not revisit it, and matches the plain
// "] > " prompt, which by definition says nothing about safe mode at all.
//
// It is bounded by safeModeIOTimeout and returns the output so far in its
// error, like waitForAny does: a console that never settles fails SafeMode
// (closed, with the evidence) rather than hanging or being sent the keystroke
// anyway.
func (m *SafeModeSession) waitForConsoleReady(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, safeModeIOTimeout)
	defer cancel()
	lastLen, lastChange := -1, time.Now()
	for {
		m.mu.Lock()
		seen, atPrompt, readErr := m.buf.Len(), consolePromptAtEnd(m.buf.Bytes()), m.err
		m.mu.Unlock()
		if seen != lastLen {
			lastLen, lastChange = seen, time.Now()
		}
		// A closed console and an expired context are checked before the
		// ready return, the opposite way round from waitForAny: a marker
		// that has already been printed is still true after the deadline,
		// but "ready" is a claim about what happens next, and a session
		// that is gone (or a caller that has given up) can only make it
		// wrong. Failing here costs a retry of the apply; being wrong here
		// means a keystroke written into a dead session and, downstream, a
		// router believed to be in safe mode that is not.
		if readErr != nil {
			return fmt.Errorf("console closed: %w", readErr)
		}
		if ctx.Err() != nil {
			m.mu.Lock()
			out := m.buf.String()
			m.mu.Unlock()
			return fmt.Errorf("the console never settled into a prompt after the license prompt was answered: %w (output so far: %q)", ctx.Err(), out)
		}
		if atPrompt && time.Since(lastChange) >= consoleQuiet {
			return nil
		}
		select {
		case <-ctx.Done():
		case <-time.After(consolePollInterval):
		}
	}
}

// consolePromptAtEnd reports whether buf ends with a RouterOS command prompt.
// Only the last consoleTailWindow bytes are looked at: this runs under m.mu
// every consolePollInterval against a buffer that only grows, and a prompt
// with its trailing escapes is two orders of magnitude shorter than the
// window, so the answer cannot change while the scan stays bounded.
// Callers must hold m.mu: buf aliases the session's own buffer.
func consolePromptAtEnd(buf []byte) bool {
	if len(buf) > consoleTailWindow {
		buf = buf[len(buf)-consoleTailWindow:]
	}
	return bytes.HasSuffix(trimConsoleTail(buf), []byte(consolePromptSuffix))
}

// trimConsoleTail drops the carriage returns, newlines and cursor-movement
// escape sequences (CSI: ESC "[", digits and semicolons, a final letter — e.g.
// the "\x1b[9999B" a RouterOS console sprays around its prompt) that trail the
// end of buf, so a prompt sitting underneath them can still be matched. A
// prompt's own trailing space is never a CSI final byte, so this can never eat
// into the prompt itself. A half-arrived escape (the pump reads in 4 KiB
// chunks, so the buffer can end mid-sequence) is left alone: it is not a
// complete sequence, so there is nothing to trim, and the next poll sees the
// rest.
func trimConsoleTail(buf []byte) []byte {
	for len(buf) > 0 {
		switch c := buf[len(buf)-1]; {
		case c == '\r', c == '\n':
			buf = buf[:len(buf)-1]
		case c >= '@' && c <= '~': // a possible CSI final byte
			esc := bytes.LastIndex(buf, []byte("\x1b["))
			if esc < 0 || esc+2 > len(buf)-1 || !isCSIParameters(buf[esc+2:len(buf)-1]) {
				return buf
			}
			buf = buf[:esc]
		default:
			return buf
		}
	}
	return buf
}

// isCSIParameters reports whether b is a CSI escape's parameter bytes.
func isCSIParameters(b []byte) bool {
	for _, c := range b {
		digit := c >= '0' && c <= '9'
		if !digit && c != ';' && c != '?' {
			return false
		}
	}
	return true
}

// consoleText returns a copy of buf with its escape sequences removed, so a
// marker can be matched wherever colour and cursor escapes sit among its
// characters. "ESC [" with the parameter bytes isCSIParameters accepts and the
// byte after them go; so do ESC and the byte after it; an escape cut off at the
// end goes.
func consoleText(buf []byte) []byte {
	out := make([]byte, 0, len(buf))
	for i := 0; i < len(buf); i++ {
		if buf[i] != 0x1b {
			out = append(out, buf[i])
			continue
		}
		if i+1 == len(buf) {
			break
		}
		if buf[i+1] != '[' {
			i++ // the byte after ESC, which ends a two-byte escape
			continue
		}
		j := i + 2
		for j < len(buf) && isCSIParameters(buf[j:j+1]) {
			j++
		}
		if j == len(buf) {
			break
		}
		i = j
	}
	return out
}

// waitForConfirmedSafeModeTaken is waitForAny for safeModeTakenMarkers, with
// one extra safety check (Task 22 fix round 1, review item 3): a
// safeModeReleasedMarkers string anywhere in the same buffer as the taken
// marker that matched means the taken marker cannot be trusted as
// confirmation of the Ctrl-X this call is actually waiting on. RouterOS only
// ever prints a release marker after some earlier take — so a "released"
// before the "taken" means the taken is queued from that earlier,
// unaccounted-for toggle, and a "released" after it means the console left
// safe mode again inside this very window. Order is not the test, presence
// is: safe mode is a toggle read here in one go, and the two readings that
// disagree are not a session anybody should apply a change under.
// It reads through consoleText, so a marker drawn in colour still counts, and
// the raw buffer is still what an error quotes. No earlier toggle of SafeMode's
// own can be queued either: the session sends its Ctrl-X only after a prompt,
// and it empties the buffer immediately before it.
// A caller that gets an error here must not proceed as if safe mode were
// active: it is not, or at least not provably so.
func (m *SafeModeSession) waitForConfirmedSafeModeTaken(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, safeModeIOTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { m.mu.Lock(); m.cond.Broadcast(); m.mu.Unlock() })
	defer stop()
	m.mu.Lock()
	defer m.mu.Unlock()
	for {
		buf := m.buf.Bytes()
		text := consoleText(buf)
		if takenAt := earliestIndex(text, safeModeTakenMarkers); takenAt >= 0 {
			released := earliestIndex(text, safeModeReleasedMarkers) >= 0
			// Captured before the Reset. buf is a slice into the buffer's own
			// array, and Reset only sets the length back to zero — so the
			// bytes survive until the next write, and the error below would be
			// formatting memory the pump is free to overwrite.
			out := string(buf)
			m.buf.Reset()
			if released {
				// In either order. A release seen *before* the taken marker is
				// the case this check was written for — a queued confirmation
				// from an earlier, unaccounted-for toggle — but safe mode is a
				// toggle and this whole window is one read, so a release
				// *after* it says the console took safe mode and came straight
				// back out of it. Neither is a session provably in safe mode,
				// and refusing costs only the fallback to the scheduler guard.
				return fmt.Errorf("a safe-mode release was observed in the same output as the taken marker this call was waiting for (output: %q); refusing to trust what may be a queued confirmation from an earlier, unaccounted-for toggle", out)
			}
			return nil
		}
		if m.err != nil {
			return fmt.Errorf("console closed: %w", m.err)
		}
		if ctx.Err() != nil {
			return fmt.Errorf("none of %q seen: %w (output so far: %q)", safeModeTakenMarkers, ctx.Err(), m.buf.String())
		}
		m.cond.Wait()
	}
}

// earliestIndex returns the smallest byte offset at which any of markers is
// found in buf, or -1 if none of them appear at all.
func earliestIndex(buf []byte, markers []string) int {
	best := -1
	for _, marker := range markers {
		if idx := bytes.Index(buf, []byte(marker)); idx >= 0 && (best == -1 || idx < best) {
			best = idx
		}
	}
	return best
}

// Commit leaves safe mode keeping all changes, then closes the dedicated "+ct"
// connection. If either step fails, the connection is still closed (mirroring
// Abort) so a failed commit degrades safely into a revert rather than leaving
// RouterOS stuck in safe mode with the pump goroutine blocked forever.
func (m *SafeModeSession) Commit(ctx context.Context) error {
	// Clear anything printed since safe mode was entered before sending the
	// release Ctrl-X: without this, output already sitting in the buffer for an
	// unrelated reason (or, as in TestSafeModeCommitWaitsForItsOwnReleaseMarker,
	// a marker printed before this call) could satisfy waitForAny below even
	// though the router hasn't actually released safe mode for this Ctrl-X yet.
	m.mu.Lock()
	m.buf.Reset()
	m.mu.Unlock()
	if err := m.write(ctrlX); err != nil {
		_ = m.conn.Close()
		return err
	}
	if _, err := m.waitForAny(ctx, safeModeReleasedMarkers); err != nil {
		_ = m.conn.Close()
		return fmt.Errorf("routeros: leaving safe mode: %w", err)
	}
	_ = m.write("/quit\r")
	return m.conn.Close()
}

// Abort drops the connection without leaving safe mode so RouterOS reverts the changes.
func (m *SafeModeSession) Abort() error {
	err := m.conn.Close()
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}
