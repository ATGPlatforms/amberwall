package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
)

// routerOps is every operation routerFailure words a failure for.
var routerOps = []string{opTakeoverStart, opTakeoverReview, opTakeoverReviewAgain, opTakeoverOther, opConnect, opRepin}

// The sentences of launch-safety spec T8's rows, word for word. They are
// written out here, not read from routererr.go, so that a change to the words
// fails a test. Rows 1 and 3, and the row for a router that stopped
// answering, name the address the connection went to: the spec's
// 192.168.88.1, the 127.0.0.1 every dial in these tests goes to, or none. A
// router that stopped answering has a longer sentence on the take-over's
// first two steps, which lead to More settings: on the first, the range comes
// after the retry, and on the second, before it. The confirm step's Check it
// again has none, so its sentence says how to get back to them. The Router
// screen's Check again is for a router Amberwall has already signed in to: no
// cable advice.
const (
	wantSSHRefusedAt88 = "Something answered at 192.168.88.1 but would not take a secure-shell connection. " +
		"The router's SSH service may be switched off. Turn it on in WinBox (IP → Services → ssh), then try again. " +
		"If Amberwall runs on a Mac, macOS may be blocking it instead: " +
		"allow Docker in System Settings → Privacy & Security → Local Network, then try again."
	wantSSHRefusedAtLocal = "Something answered at 127.0.0.1 but would not take a secure-shell connection. " +
		"The router's SSH service may be switched off. Turn it on in WinBox (IP → Services → ssh), then try again. " +
		"If Amberwall runs on a Mac, macOS may be blocking it instead: " +
		"allow Docker in System Settings → Privacy & Security → Local Network, then try again."
	wantSSHRefusedNoAddress = "Something answered at the router's address but would not take a secure-shell connection. " +
		"The router's SSH service may be switched off. Turn it on in WinBox (IP → Services → ssh), then try again. " +
		"If Amberwall runs on a Mac, macOS may be blocking it instead: " +
		"allow Docker in System Settings → Privacy & Security → Local Network, then try again."
	wantSignInRefused = "The router did not accept that user name and password. " +
		"A router fresh from a reset uses the password on its label. Older routers have none."
	wantUnreachableAt88 = "Amberwall could not reach a router at 192.168.88.1. " +
		"Check the address, and that the router is switched on and connected."
	wantUnreachableAtLocal = "Amberwall could not reach a router at 127.0.0.1. " +
		"Check the address, and that the router is switched on and connected."
	wantUnreachableNoAddress = "Amberwall could not reach the router. " +
		"Check the address, and that the router is switched on and connected."
	wantStoppedAt88 = "A router at 192.168.88.1 answered, then stopped answering while Amberwall signed in. " +
		"This can happen when its internet cable goes to another router that uses the same addresses. " +
		"Unplug this router's internet cable and try again."
	wantStoppedAt88Settings = "A router at 192.168.88.1 answered, then stopped answering while Amberwall signed in. " +
		"This can happen when its internet cable goes to another router that uses the same addresses. " +
		"Unplug this router's internet cable and try again, then choose another range, such as 192.168.89.0/24, " +
		"under More settings."
	wantStoppedAt88Review = "A router at 192.168.88.1 answered, then stopped answering while Amberwall signed in. " +
		"This can happen when its internet cable goes to another router that uses the same addresses. " +
		"Unplug this router's internet cable, choose another range, such as 192.168.89.0/24, " +
		"under More settings, then try again."
	wantStoppedAtLocal = "A router at 127.0.0.1 answered, then stopped answering while Amberwall signed in. " +
		"This can happen when its internet cable goes to another router that uses the same addresses. " +
		"Unplug this router's internet cable and try again."
	wantStoppedAtLocalSettings = "A router at 127.0.0.1 answered, then stopped answering while Amberwall signed in. " +
		"This can happen when its internet cable goes to another router that uses the same addresses. " +
		"Unplug this router's internet cable and try again, then choose another range, such as 192.168.89.0/24, " +
		"under More settings."
	wantStoppedAtLocalReview = "A router at 127.0.0.1 answered, then stopped answering while Amberwall signed in. " +
		"This can happen when its internet cable goes to another router that uses the same addresses. " +
		"Unplug this router's internet cable, choose another range, such as 192.168.89.0/24, " +
		"under More settings, then try again."
	wantStoppedNoAddress = "The router answered, then stopped answering while Amberwall signed in. " +
		"This can happen when its internet cable goes to another router that uses the same addresses. " +
		"Unplug this router's internet cable and try again."
	wantStoppedNoAddressSettings = "The router answered, then stopped answering while Amberwall signed in. " +
		"This can happen when its internet cable goes to another router that uses the same addresses. " +
		"Unplug this router's internet cable and try again, then choose another range, such as 192.168.89.0/24, " +
		"under More settings."
	wantStoppedNoAddressReview = "The router answered, then stopped answering while Amberwall signed in. " +
		"This can happen when its internet cable goes to another router that uses the same addresses. " +
		"Unplug this router's internet cable, choose another range, such as 192.168.89.0/24, " +
		"under More settings, then try again."
	wantStoppedAt88Again = "A router at 192.168.88.1 answered, then stopped answering while Amberwall signed in. " +
		"This can happen when its internet cable goes to another router that uses the same addresses. " +
		"Unplug this router's internet cable and reload the page. Then, on Your network, " +
		"choose another range, such as 192.168.89.0/24, under More settings, and press Continue."
	wantStoppedAtLocalAgain = "A router at 127.0.0.1 answered, then stopped answering while Amberwall signed in. " +
		"This can happen when its internet cable goes to another router that uses the same addresses. " +
		"Unplug this router's internet cable and reload the page. Then, on Your network, " +
		"choose another range, such as 192.168.89.0/24, under More settings, and press Continue."
	wantStoppedNoAddressAgain = "The router answered, then stopped answering while Amberwall signed in. " +
		"This can happen when its internet cable goes to another router that uses the same addresses. " +
		"Unplug this router's internet cable and reload the page. Then, on Your network, " +
		"choose another range, such as 192.168.89.0/24, under More settings, and press Continue."
	wantStoppedAt88Repin = "A router at 192.168.88.1 answered, then stopped answering while Amberwall signed in. " +
		"Check that it is switched on and connected, then try again."
	wantStoppedAtLocalRepin = "A router at 127.0.0.1 answered, then stopped answering while Amberwall signed in. " +
		"Check that it is switched on and connected, then try again."
	wantStoppedNoAddressRepin = "The router answered, then stopped answering while Amberwall signed in. " +
		"Check that it is switched on and connected, then try again."
	wantTooOld = "This router runs RouterOS 7.20. Amberwall needs 7.24.1 or newer. " +
		"If the router has internet: in WinBox, System → Packages → Check For Updates, set Channel to stable, then Download&Install. " +
		"If it hasn't: on this computer, download RouterOS for your router's architecture (System → Resources shows it) " +
		"from mikrotik.com/download, with the extra packages. " +
		"Drag every package that System → Packages lists, all at the new version, into WinBox's Files " +
		"(or first uninstall the packages you don't use, and restart once), and restart with System → Reboot. Then try again."
	wantREST         = "Amberwall signed in to the router but could not reach its secure web service."
	wantReviewFailed = "The router stopped answering while Amberwall was sending the new settings. " +
		"Nothing on it has changed. Try again."
	wantRouterFailed = "Amberwall could not finish talking to the router."
)

// The sentences of Connect's four refusals about Amberwall's own account,
// word for word.
const (
	wantServicePasswordRefused = "The router did not accept that password for Amberwall's account. " +
		"Amberwall gives that account a new password each time it connects, " +
		"so use the password from the sign-in details you saved most recently."
	wantFingerprintMismatch = "The router's web certificate doesn't match that fingerprint, so Amberwall sent it nothing. " +
		"Check that you pasted the AW_ROUTER_FINGERPRINT line, not the SSH one. " +
		"If you did, something on your network may be answering in the router's place."
	wantUnlockREST = "The router takes only a key for Amberwall's account over SSH, " +
		"and Amberwall couldn't reach the router's secure web service to clear it. " +
		"Check the address, and that the router's www-ssl service is on in WinBox (IP → Services), then try again."
	wantStillKeyOnly = "The router still won't take a password over SSH for Amberwall's account, " +
		"though Amberwall's own old key is gone. Someone may have added a key of their own to that account, " +
		"or set the router's SSH to take keys only (IP → SSH)."
)

// routerAddr is the router's address as a dial's *net.OpError carries it.
var routerAddr = &net.TCPAddr{IP: net.IPv4(192, 168, 88, 1), Port: 22}

// routerFailureRow is an error and what routerFailure answers for it. review
// is the sentence for takeover-review when it is not sentence, again the one
// for takeover-review-again, moreSettings the one for takeover-start, the step
// that leads to More settings, and repin the one for repin, each when it is
// not sentence.
type routerFailureRow struct {
	name                                                       string
	err                                                        error
	status                                                     int
	code, sentence, review, again, moreSettings, repin, detail string
}

// builtRouterFailures is launch-safety spec T8's list of built errors, with
// rows 1 and 3 both with an address and without one, and row 4 under a
// caller's words as well, which go to the detail and not to the sentence. The
// spec's &routeros.AuthRefusedError{} is given x/crypto's words: its Error()
// reads its Err, and a nil one panics. A router that stopped answering is a
// read that ran out of time, wrapped as x/crypto wraps a failed handshake,
// with an address and without one. A dial that ran out of time, and a read
// the router reset, stay unreachable.
func builtRouterFailures() []routerFailureRow {
	const authWords = "ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password], no supported methods remain"
	const keyOnlyWords = "ssh: handshake failed: ssh: unable to authenticate, attempted methods [none], no supported methods remain"
	return []routerFailureRow{
		{name: "a refused connection, at an address",
			err:    &net.OpError{Op: "dial", Addr: routerAddr, Err: syscall.ECONNREFUSED},
			status: http.StatusBadGateway, code: "ssh-refused", sentence: wantSSHRefusedAt88,
			detail: "dial 192.168.88.1:22: connection refused"},
		{name: "a refused connection, with no address",
			err:    &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED},
			status: http.StatusBadGateway, code: "ssh-refused", sentence: wantSSHRefusedNoAddress,
			detail: "dial tcp: connection refused"},
		{name: "a sign-in the router refused",
			err:    &routeros.AuthRefusedError{Err: errors.New(authWords)},
			status: http.StatusBadRequest, code: "sign-in-refused", sentence: wantSignInRefused,
			detail: authWords},
		{name: "a router that stopped answering, at an address",
			err: fmt.Errorf("ssh: handshake failed: %w",
				&net.OpError{Op: "read", Net: "tcp", Addr: routerAddr, Err: os.ErrDeadlineExceeded}),
			status: http.StatusBadGateway, code: "stopped-answering", sentence: wantStoppedAt88,
			review:       wantStoppedAt88Review,
			again:        wantStoppedAt88Again,
			moreSettings: wantStoppedAt88Settings,
			repin:        wantStoppedAt88Repin,
			detail:       "ssh: handshake failed: read tcp 192.168.88.1:22: i/o timeout"},
		{name: "a router that stopped answering, with no address",
			err:    fmt.Errorf("ssh: handshake failed: %w", &net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded}),
			status: http.StatusBadGateway, code: "stopped-answering", sentence: wantStoppedNoAddress,
			review:       wantStoppedNoAddressReview,
			again:        wantStoppedNoAddressAgain,
			moreSettings: wantStoppedNoAddressSettings,
			repin:        wantStoppedNoAddressRepin,
			detail:       "ssh: handshake failed: read tcp: i/o timeout"},
		{name: "a context deadline",
			err:    context.DeadlineExceeded,
			status: http.StatusBadGateway, code: "unreachable", sentence: wantUnreachableNoAddress,
			detail: "context deadline exceeded"},
		{name: "a dial out of time, at an address",
			err:    &net.OpError{Op: "dial", Net: "tcp", Addr: routerAddr, Err: os.ErrDeadlineExceeded},
			status: http.StatusBadGateway, code: "unreachable", sentence: wantUnreachableAt88,
			detail: "dial tcp 192.168.88.1:22: i/o timeout"},
		{name: "a read the router reset, at an address",
			err: fmt.Errorf("ssh: handshake failed: %w",
				&net.OpError{Op: "read", Net: "tcp", Addr: routerAddr, Err: os.NewSyscallError("read", syscall.ECONNRESET)}),
			status: http.StatusBadGateway, code: "unreachable", sentence: wantUnreachableAt88,
			detail: "ssh: handshake failed: read tcp 192.168.88.1:22: read: connection reset by peer"},
		{name: "a RouterOS too old",
			err:    &routeros.VersionError{Have: "7.20", Need: "7.24.1"},
			status: http.StatusConflict, code: "routeros-too-old", sentence: wantTooOld,
			detail: wantTooOld},
		{name: "a RouterOS too old, under a caller's words",
			err:    fmt.Errorf("connect: %w", &routeros.VersionError{Have: "7.20", Need: "7.24.1"}),
			status: http.StatusConflict, code: "routeros-too-old", sentence: wantTooOld,
			detail: "connect: " + wantTooOld},
		{name: "the web service, after the sign-in",
			err:    ConnectRESTError(errors.New("REST verification failed: 401 Unauthorized")),
			status: http.StatusBadGateway, code: "rest", sentence: wantREST,
			detail: "api: signed in to the router, but could not reach its web service: REST verification failed: 401 Unauthorized"},
		{name: "anything else, holding a password",
			err:    errors.New("the router answered: /user set amberwall password=secret"),
			status: http.StatusBadGateway, code: "router", sentence: wantRouterFailed, review: wantReviewFailed,
			again: wantReviewFailed, detail: "the router answered: /user set amberwall password=••••••••"},
		// Connect's four refusals about Amberwall's own account. Two keep a
		// refused sign-in under them, which row 2 must not take.
		{name: "Amberwall's own password, refused",
			err:    fmt.Errorf("%w: %w", ErrServicePasswordRefused, &routeros.AuthRefusedError{Err: errors.New(authWords)}),
			status: http.StatusBadRequest, code: "sign-in-refused", sentence: wantServicePasswordRefused,
			detail: "api: the router refused the password for Amberwall's account: " + authWords},
		{name: "a key-only account, still, after the clear",
			err: fmt.Errorf("%w: %w", ErrStillKeyOnly,
				&routeros.AuthRefusedError{PasswordNotOffered: true, Err: errors.New(keyOnlyWords)}),
			status: http.StatusBadRequest, code: "ssh-key-only", sentence: wantStillKeyOnly,
			detail: "api: the router still takes only a key for Amberwall's account: " + keyOnlyWords},
		{name: "a web certificate that is not the fingerprint's",
			err: fmt.Errorf("%w: %v", ErrFingerprintMismatch,
				&routeros.CertificateMismatchError{Pinned: "aa11", Presented: "cc33"}),
			status: http.StatusBadGateway, code: "fingerprint-mismatch", sentence: wantFingerprintMismatch,
			detail: "api: the router's web certificate does not match the fingerprint given: " +
				"routeros: certificate fingerprint cc33 does not match pinned aa11"},
		{name: "the web service, out of reach while clearing the old key",
			err: fmt.Errorf("%w: %v", ErrUnlockREST,
				&net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.IPv4(192, 168, 88, 1), Port: 443},
					Err: syscall.ECONNREFUSED}),
			status: http.StatusBadGateway, code: "unlock-rest", sentence: wantUnlockREST,
			detail: "api: could not reach the router's web service to clear Amberwall's old key: " +
				"dial tcp 192.168.88.1:443: connection refused"},
	}
}

// checkRouterFailure asks routerFailure about row.err under op, and checks its
// four answers and the one line it logs.
func checkRouterFailure(t *testing.T, op string, row routerFailureRow) {
	t.Helper()
	logs := captureLogs(t)
	status, code, sentence, detail := routerFailure(op, row.err)
	want := row.sentence
	if op == opTakeoverReview && row.review != "" {
		want = row.review
	}
	if op == opTakeoverReviewAgain && row.again != "" {
		want = row.again
	}
	if op == opTakeoverStart && row.moreSettings != "" {
		want = row.moreSettings
	}
	if op == opRepin && row.repin != "" {
		want = row.repin
	}
	if status != row.status || code != row.code || sentence != want {
		t.Errorf("routerFailure(%q, %q) = %d %q %q,\nwant %d %q %q", op, row.err, status, code, sentence,
			row.status, row.code, want)
	}
	if detail != row.detail {
		t.Errorf("detail = %q, want %q", detail, row.detail)
	}
	lines := logs.matching("a router operation failed")
	if len(lines) != 1 {
		t.Fatalf("%d log lines say a router operation failed, want 1: %q", len(lines), lines)
	}
	if !strings.Contains(lines[0], "level=WARN ") || !strings.Contains(lines[0], " op="+op+" code="+row.code+" ") ||
		!strings.HasSuffix(lines[0], " detail="+strconv.Quote(row.detail)) {
		t.Errorf("the log line is %q, want a warning with op=%s code=%s and detail=%q", lines[0], op, row.code, row.detail)
	}
}

// TestRouterFailureAnswersEachRowForEveryOp is launch-safety spec T8's table:
// each built error, for each op, gets its row's status, code and sentence, and
// its own words masked as the detail; and every row is logged. Only the two
// reviews, takeover-review and takeover-review-again, have a sentence of their
// own for an error no row before it takes.
func TestRouterFailureAnswersEachRowForEveryOp(t *testing.T) {
	// The ops are the spec's names and the confirm step's own review, which the
	// log line carries.
	if got, want := strings.Join(routerOps, " "), "takeover-start takeover-review takeover-review-again takeover-other connect repin"; got != want {
		t.Errorf("the ops are %q, want %q", got, want)
	}
	// The table reaches every code, in the spec's order, then the codes of
	// Connect's refusals about Amberwall's own account.
	rows := builtRouterFailures()
	var codes []string
	for _, row := range rows {
		if !slices.Contains(codes, row.code) {
			codes = append(codes, row.code)
		}
	}
	if got, want := strings.Join(codes, " "), "ssh-refused sign-in-refused stopped-answering unreachable routeros-too-old "+
		"rest router ssh-key-only fingerprint-mismatch unlock-rest"; got != want {
		t.Errorf("the table's codes are %q, want %q", got, want)
	}
	for _, row := range rows {
		for _, op := range routerOps {
			t.Run(row.name+"/"+op, func(t *testing.T) { checkRouterFailure(t, op, row) })
		}
	}
}

// closedPort is a local address nothing listens on: a listener is opened for
// its port and closed again, so a dial to it is refused at once.
func closedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

// silentPort is a local address that takes a connection and then sends
// nothing, so a sign-in there runs out of time reading the router's first
// words. It holds every connection it takes until the test ends: one it let
// go would be closed when collected, and the dial would read a reset instead.
func silentPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var held []net.Conn
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			held = append(held, conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
		for _, conn := range held {
			_ = conn.Close()
		}
	})
	return ln.Addr().String()
}

// dialFailure is the error routeros.DialSSH returns for cfg, which must not
// sign in.
func dialFailure(ctx context.Context, t *testing.T, cfg routeros.SSHConfig) error {
	t.Helper()
	s, err := routeros.DialSSH(ctx, cfg)
	if err == nil {
		_ = s.Close()
		t.Fatalf("the dial to %s signed in, want it to fail", cfg.Host)
	}
	return err
}

// fetchFailure is the error Connect's certificate fetch returns when the web
// service at addr refuses the connection: routeros.REST's Fetch, as
// defaultFetchRESTFingerprint (cmd/amberwalld/serve_router.go) calls it.
func fetchFailure(ctx context.Context, t *testing.T, addr string) error {
	t.Helper()
	rest, err := routeros.NewREST(routeros.RESTConfig{Host: addr, User: "amberwall"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rest.Fetch(ctx); err != nil {
		return err
	}
	t.Fatalf("the web service at %s answered, want it to refuse", addr)
	return nil
}

// TestRouterFailureAnswersTheErrorsARealDialReturns: a built error can match a
// row where the error a real dial returns would not, as when a wrap with %v
// loses the chain. So these rows come from real dials, wrapped as the callers
// wrap them: Start with "takeover: could not sign in to the router: %w"
// (internal/takeover/preflight.go), Connect with "ssh: %w"
// (cmd/amberwalld/serve_router.go), and the bootstrap's web service with
// ConnectRESTError.
func TestRouterFailureAnswersTheErrorsARealDialReturns(t *testing.T) {
	ctx := context.Background()
	closed := closedPort(t)
	// Row 1: nothing listens on the port.
	refused := dialFailure(ctx, t, routeros.SSHConfig{Host: closed, User: "admin", Password: "pw"})
	// Row 2: a router whose password is another one.
	srv := sshtest.Start(t, "the-password-on-the-label")
	wrongPassword := dialFailure(ctx, t, routeros.SSHConfig{Host: srv.Addr, User: "admin", Password: "a-mistyped-password"})
	// Row 3: a dial out of time. DialSSH dials with net.Dialer's DialContext,
	// which stops at the context's deadline or at the dialer's Timeout,
	// whichever comes first, with the same error. A deadline already past
	// stops the dial before it connects: the error of a dial that waited out
	// its time, with no wait.
	expired, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer cancel()
	timedOut := dialFailure(expired, t, routeros.SSHConfig{Host: closed, User: "admin", Password: "pw"})
	// A router that took the connection, then sent nothing: the sign-in runs
	// out of time reading its first words, and x/crypto wraps the read.
	stalled := dialFailure(ctx, t, routeros.SSHConfig{Host: silentPort(t), User: "admin", Password: "pw",
		Timeout: 200 * time.Millisecond})
	if !strings.HasPrefix(stalled.Error(), "ssh: handshake failed: read tcp ") ||
		!strings.HasSuffix(stalled.Error(), ": i/o timeout") {
		t.Fatalf("the silent router's dial failed with %q, want a handshake read that ran out of time", stalled)
	}

	// Row 5: the web service refused the connection, after the sign-in.
	restRefused := fetchFailure(ctx, t, closed)

	var rows []routerFailureRow
	for _, caller := range []struct {
		name string
		wrap func(error) error
	}{
		{"as Start wraps it", func(err error) error { return fmt.Errorf("takeover: could not sign in to the router: %w", err) }},
		{"as Connect wraps it", func(err error) error { return fmt.Errorf("ssh: %w", err) }},
	} {
		rows = append(rows,
			routerFailureRow{name: "a closed port, " + caller.name, err: caller.wrap(refused),
				status: http.StatusBadGateway, code: "ssh-refused", sentence: wantSSHRefusedAtLocal},
			routerFailureRow{name: "another password, " + caller.name, err: caller.wrap(wrongPassword),
				status: http.StatusBadRequest, code: "sign-in-refused", sentence: wantSignInRefused},
			routerFailureRow{name: "a dial out of time, " + caller.name, err: caller.wrap(timedOut),
				status: http.StatusBadGateway, code: "unreachable", sentence: wantUnreachableAtLocal},
			routerFailureRow{name: "a router that stopped answering, " + caller.name, err: caller.wrap(stalled),
				status: http.StatusBadGateway, code: "stopped-answering", sentence: wantStoppedAtLocal,
				review:       wantStoppedAtLocalReview,
				again:        wantStoppedAtLocalAgain,
				moreSettings: wantStoppedAtLocalSettings,
				repin:        wantStoppedAtLocalRepin},
		)
	}
	rows = append(rows, routerFailureRow{name: "a web service that refused, as the bootstrap wraps it",
		err: ConnectRESTError(restRefused), status: http.StatusBadGateway, code: "rest", sentence: wantREST})
	for _, row := range rows {
		row.detail = row.err.Error() // a real dial's words hold nothing to mask
		for _, op := range routerOps {
			t.Run(row.name+"/"+op, func(t *testing.T) { checkRouterFailure(t, op, row) })
		}
	}
}

// TestARefusedConnectionIsCheckedBeforeUnreachable is the order launch-safety
// spec T8's table depends on (§6.1): a refused connection is a net.Error as
// well, which ClassifySSHError calls unreachable, so row 1 is checked before
// row 3. The test first checks that each error is still both, so that it
// cannot pass for want of the overlap.
func TestARefusedConnectionIsCheckedBeforeUnreachable(t *testing.T) {
	ctx := context.Background()
	for name, err := range map[string]error{
		"built":   &net.OpError{Op: "dial", Addr: routerAddr, Err: syscall.ECONNREFUSED},
		"dialled": dialFailure(ctx, t, routeros.SSHConfig{Host: closedPort(t), User: "admin", Password: "pw"}),
	} {
		if !errors.Is(err, syscall.ECONNREFUSED) || routeros.ClassifySSHError(err) != routeros.SSHFailureUnreachable {
			t.Fatalf("%s: %q is not both refused and unreachable, so it shows no order", name, err)
		}
		if _, code, _, _ := routerFailure(opTakeoverStart, err); code != "ssh-refused" {
			t.Errorf("%s: routerFailure(%q) code = %q, want ssh-refused: row 1 comes before row 3", name, err, code)
		}
	}
}

// TestConnectRESTErrorKeepsTheWordsAndDropsTheChain: a web service that
// refused the connection fails with ECONNREFUSED, which row 1 takes before
// row 5 in launch-safety spec T8's order. ConnectRESTError keeps the words for
// the detail and drops the chain, so the household reads row 5's sentence.
func TestConnectRESTErrorKeepsTheWordsAndDropsTheChain(t *testing.T) {
	refused := fetchFailure(context.Background(), t, closedPort(t))
	if !errors.Is(refused, syscall.ECONNREFUSED) {
		t.Fatalf("the fetch failed with %q, want a refused connection, which row 1 would take", refused)
	}
	err := ConnectRESTError(refused)
	if !errors.Is(err, ErrConnectREST) || errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("ConnectRESTError(%q) = %q: Is ErrConnectREST %v, Is ECONNREFUSED %v; want true, false",
			refused, err, errors.Is(err, ErrConnectREST), errors.Is(err, syscall.ECONNREFUSED))
	}
	if !strings.Contains(err.Error(), refused.Error()) {
		t.Errorf("ConnectRESTError(%q) = %q, want the refused connection's words in it", refused, err)
	}
	if _, code, sentence, _ := routerFailure(opConnect, err); code != "rest" || sentence != wantREST {
		t.Errorf("routerFailure(connect, %q) = %q %q, want rest %q", err, code, sentence, wantREST)
	}
}

// TestRouterFailureKeepsSecretsOutOfTheLogAndTheAnswer is launch-safety spec
// §6.1's rule for T8: an error whose words hold a secret leaves none in the
// log or in the answer, whatever its row. Each built error is wrapped as
// routeros's ExecRaw wraps a session that broke under a command, with the
// command in the words.
func TestRouterFailureKeepsSecretsOutOfTheLogAndTheAnswer(t *testing.T) {
	for _, row := range builtRouterFailures() {
		err := fmt.Errorf("routeros: %q: %w: %s", "/user set amberwall password=secret", row.err, "")
		for _, op := range routerOps {
			t.Run(row.name+"/"+op, func(t *testing.T) {
				logs := captureLogs(t)
				status, code, sentence, detail := routerFailure(op, err)
				if code != row.code {
					t.Errorf("code = %q, want %q: the wrap must not move the error to another row", code, row.code)
				}
				rec := httptest.NewRecorder()
				writeErrDetail(rec, status, sentence, code, detail)
				if len(logs.matching("a router operation failed")) != 1 {
					t.Fatalf("no log line says a router operation failed")
				}
				if leaked := logs.matching("secret"); len(leaked) > 0 {
					t.Errorf("the log holds the password: %q", leaked)
				}
				if strings.Contains(rec.Body.String(), "secret") {
					t.Errorf("the answer holds the password: %s", rec.Body.String())
				}
				var out map[string]string
				if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(out["detail"], "password=••••••••") {
					t.Errorf("detail = %q, want the error's words with the password masked", out["detail"])
				}
			})
		}
	}
}

// TestFailedRoutesKeepSecretsOutOfTheLogAndTheAnswer is launch-safety spec
// §6.1's rule for T8 through the routes themselves: a take-over Start, a
// Connect, a Check again and a Disconnect that fail with an error holding a
// password leave the password in neither the log nor the answer. Each route
// logs its failure, so the log is not clean for want of a line.
func TestFailedRoutesKeepSecretsOutOfTheLogAndTheAnswer(t *testing.T) {
	leak := fmt.Errorf("routeros: %q: %w", "/user set amberwall password=secret", io.ErrUnexpectedEOF)
	ts, c, _ := testServerWithConfig(t, func(cfg *Config) {
		cfg.Router = &failingRouterManager{err: leak}
		cfg.Takeover = &fakeTakeover{startErr: leak}
	})
	setupAndLogin(t, c, ts.URL)
	logs := captureLogs(t)
	for _, rt := range []struct{ method, path, body, logged string }{
		{"POST", "/api/v1/takeover", `{"host":"192.168.88.1","user":"admin","password":"pw"}`, "a router operation failed"},
		{"POST", "/api/v1/router/connect", `{"host":"192.168.88.1","username":"admin","password":"pw"}`, "a router operation failed"},
		{"POST", "/api/v1/router/repin", "", "a router operation failed"},
		{"DELETE", "/api/v1/router", "", "the router could not be disconnected"},
	} {
		before := len(logs.matching(rt.logged))
		resp, out := doJSON(t, c, rt.method, ts.URL+rt.path, rt.body)
		if resp.StatusCode < 500 || out == nil {
			t.Fatalf("%s %s = %d %v, want a failure answered in JSON", rt.method, rt.path, resp.StatusCode, out)
		}
		if strings.Contains(fmt.Sprint(out), "secret") {
			t.Errorf("%s %s's answer holds the password: %v", rt.method, rt.path, out)
		}
		if got := len(logs.matching(rt.logged)); got != before+1 {
			t.Errorf("%s %s logged %d lines saying %q, want 1", rt.method, rt.path, got-before, rt.logged)
		}
	}
	if leaked := logs.matching("secret"); len(leaked) > 0 {
		t.Errorf("the log holds the password: %q", leaked)
	}
}

// TestWriteErrDetailAnswersTheSentenceTheCodeAndTheDetail is the answer
// launch-safety spec T8 gives routerFailure's rows: {"error", "code",
// "detail"}, and nothing else.
func TestWriteErrDetailAnswersTheSentenceTheCodeAndTheDetail(t *testing.T) {
	rec := httptest.NewRecorder()
	writeErrDetail(rec, http.StatusBadRequest, wantSignInRefused, "sign-in-refused", "ssh: handshake failed")
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"error": wantSignInRefused, "code": "sign-in-refused", "detail": "ssh: handshake failed"}
	if !reflect.DeepEqual(out, want) {
		t.Errorf("body = %v, want %v", out, want)
	}
}

// TestAnAmberwallRefusalNeverMentionsTheLabel: the label's password is the
// admin's, on a router fresh from a reset. Nothing Connect says about
// Amberwall's own account sends the household there; another user's refused
// sign-in still does.
func TestAnAmberwallRefusalNeverMentionsTheLabel(t *testing.T) {
	refused := &routeros.AuthRefusedError{Err: errors.New("ssh: handshake failed")}
	for _, err := range []error{
		fmt.Errorf("%w: %w", ErrServicePasswordRefused, refused),
		fmt.Errorf("%w: %w", ErrStillKeyOnly, refused),
		fmt.Errorf("%w: %v", ErrFingerprintMismatch, errors.New("another certificate")),
		fmt.Errorf("%w: %v", ErrUnlockREST, errors.New("connection refused")),
	} {
		if _, _, sentence, _ := routerFailure(opConnect, err); strings.Contains(sentence, "label") {
			t.Errorf("routerFailure(connect, %q) says %q, which sends the household to the label", err, sentence)
		}
	}
	for _, sentence := range []string{fingerprintNeededMessage, sshFingerprintPastedMessage, fingerprintUnreadableMessage} {
		if strings.Contains(sentence, "label") {
			t.Errorf("%q sends the household to the label", sentence)
		}
	}
	if _, _, sentence, _ := routerFailure(opConnect, refused); !strings.Contains(sentence, "label") {
		t.Errorf("another user's refused sign-in says %q, want its own sentence, label and all", sentence)
	}
}
