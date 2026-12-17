package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/store"
)

func testService(t *testing.T) (*Service, *store.Store) {
	t.Helper()
	key := make([]byte, 32)
	st, err := store.Open(context.Background(), t.TempDir(), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return New(st), st
}

func TestSetupOnceThenLogin(t *testing.T) {
	ctx := context.Background()
	s, _ := testService(t)
	needs, err := s.NeedsSetup(ctx)
	if err != nil || !needs {
		t.Fatalf("NeedsSetup = %v %v", needs, err)
	}
	if _, err := s.Setup(ctx, "ajay", "short", s.SetupCode(), "10.0.0.1"); err == nil {
		t.Fatal("want error for a password under 8 chars")
	}
	u, err := s.Setup(ctx, "ajay", "a-long-password", s.SetupCode(), "10.0.0.1")
	if err != nil || u.Name != "ajay" {
		t.Fatalf("Setup = %+v %v", u, err)
	}
	if _, err := s.Setup(ctx, "eve", "another-password", s.SetupCode(), "10.0.0.1"); err == nil {
		t.Fatal("second setup must fail")
	}
	if _, _, err := s.Login(ctx, "ajay", "wrong", "", "10.0.0.1"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("wrong password: %v", err)
	}
	token, csrf, err := s.Login(ctx, "ajay", "a-long-password", "", "10.0.0.1")
	if err != nil || len(token) != 64 || len(csrf) != 64 {
		t.Fatalf("Login = %q %q %v", token, csrf, err)
	}
	if err := s.Logout(ctx, token); err != nil {
		t.Fatal(err)
	}
}

// TestSetupCannotCreateTwoAdminsUnderRacingRequests is the M1 carry-forward
// (Task 28): Setup used to be a NeedsSetup read followed by a Create write,
// two separate calls with nothing holding the gap between them shut. Argon2id
// hashing alone (HashPassword, run on every one of these goroutines before
// the write) is slow enough to keep 8 concurrent first-run requests inside
// that gap together, so — before the fix — every one of them can see
// "needs = true" and all 8 create a distinct admin. The fix removes the gap
// entirely: Setup's write is a single atomic INSERT ... SELECT ... WHERE
// COUNT(*) = 0 (store.UsersRepo.CreateFirst), the same shape Delete's
// last-user guard already uses, so at most one request's write can ever see
// an empty table.
func TestSetupCannotCreateTwoAdminsUnderRacingRequests(t *testing.T) {
	svc, _ := testService(t)
	code := svc.SetupCode()
	var wg sync.WaitGroup
	created := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := svc.Setup(context.Background(), fmt.Sprintf("user%d", i), "a-long-password", code, fmt.Sprintf("10.0.0.%d", i))
			created <- err
		}(i)
	}
	wg.Wait()
	close(created)
	ok := 0
	for err := range created {
		if err == nil {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("%d setups succeeded, want exactly 1", ok)
	}
}

func TestLoginRateLimit(t *testing.T) {
	ctx := context.Background()
	s, _ := testService(t)
	if _, err := s.Setup(ctx, "ajay", "a-long-password", s.SetupCode(), "10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if _, _, err := s.Login(ctx, "ajay", "wrong", "", "10.9.9.9"); !errors.Is(err, ErrBadCredentials) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if _, _, err := s.Login(ctx, "ajay", "a-long-password", "", "10.9.9.9"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("6th attempt from the same IP must be rate limited, got %v", err)
	}
	// A different IP is unaffected.
	if _, _, err := s.Login(ctx, "ajay", "a-long-password", "", "10.9.9.10"); err != nil {
		t.Fatalf("other IP: %v", err)
	}
}

// TestRateLimiterShedsExpiredKeysInsteadOfGrowingForever is the M1
// carry-forward (Task 28): allow used to always write l.hits[key] back,
// win or lose, and nothing ever removed a key once created — so a scanning
// botnet varying the source IP grows the map forever, long after every hit
// in it has aged out of the window. A key whose entire window has passed
// must be dropped, not just trimmed to an empty slice that lingers.
func TestRateLimiterShedsExpiredKeysInsteadOfGrowingForever(t *testing.T) {
	l := newRateLimiter(1, 20*time.Millisecond)
	l.allow("203.0.113.1")
	time.Sleep(100 * time.Millisecond) // well past the window
	l.allow("203.0.113.2")             // any later check should sweep the first key away

	l.mu.Lock()
	_, stillThere := l.hits["203.0.113.1"]
	n := len(l.hits)
	l.mu.Unlock()
	if stillThere {
		t.Fatalf("an expired key must be shed from the map, got %d keys total", n)
	}
}

// TestRateLimiterShedDoesNotResetALiveWindow guards the fix above against
// the wrong version of itself: shedding must only ever drop a key with zero
// hits inside the window, never reset a DIFFERENT key's still-live one just
// because some other key was checked in the same call.
func TestRateLimiterShedDoesNotResetALiveWindow(t *testing.T) {
	l := newRateLimiter(1, time.Minute)
	if !l.allow("203.0.113.1") {
		t.Fatal("first attempt must be allowed")
	}
	if l.allow("203.0.113.1") {
		t.Fatal("second attempt within the window must be rate limited")
	}
	l.allow("203.0.113.2") // a different key's check must not reset the first
	if l.allow("203.0.113.1") {
		t.Fatal("a shed triggered by a different key's check must not reset a still-live window")
	}
}

// TestRateLimiterShedRunsAtMostOncePerWindow is review round 1, important 4:
// shedExpiredLocked was an O(keys×hits) full-map scan run on every single
// allow call, under the one mutex every login attempt serialises on. It now
// runs at most once per l.window (lastShed). This is a pure performance
// fix — for any given instant, sweeping more or less often cannot change
// which keys are stale, only how promptly a stale one is actually removed —
// so the only way to observe it is that a key which has itself just gone
// stale survives a little longer than it otherwise would, until the next
// shed is actually due.
func TestRateLimiterShedRunsAtMostOncePerWindow(t *testing.T) {
	// A one-second window with 200 ms of slack on every side of every
	// comparison below. The margins were 50 ms, which a loaded runner can eat
	// on a single Sleep — and the failure that produced would read as the
	// shedding bug this test exists to catch rather than as the scheduling
	// hiccup it was (P4 minor 7).
	const window = time.Second
	l := newRateLimiter(1, window)

	l.allow("203.0.113.1")             // A: hit at t=0 (also the trivial first-ever shed)
	time.Sleep(400 * time.Millisecond) // t=400ms
	l.allow("203.0.113.2")             // B: hit at t=400ms

	time.Sleep(800 * time.Millisecond) // t=1200ms: A is stale (1200>1000); B is not (800<1000)
	l.allow("203.0.113.3")             // a shed is due (1200ms since the one at t=0): drops A, keeps B

	time.Sleep(400 * time.Millisecond) // t=1600ms: B is now stale too (1200>1000)
	l.allow("203.0.113.4")             // only ~400ms since the last shed: must NOT shed again

	l.mu.Lock()
	_, aStillThere := l.hits["203.0.113.1"]
	_, bStillThere := l.hits["203.0.113.2"]
	l.mu.Unlock()
	if aStillThere {
		t.Fatal("the first (due) shed must have dropped the already-stale key")
	}
	if !bStillThere {
		t.Fatal("shedding must not run again inside the same window as the last one — a key that only just went stale must survive until the next shed is due")
	}
}

func TestMiddleware(t *testing.T) {
	ctx := context.Background()
	s, _ := testService(t)
	if _, err := s.Setup(ctx, "ajay", "a-long-password", s.SetupCode(), "10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	token, _, err := s.Login(ctx, "ajay", "a-long-password", "", "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	h := s.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, ok := UserFrom(r.Context())
		fmt.Fprintf(w, "%v:%s", ok, u.Name)
	}))
	req := httptest.NewRequest("GET", "/x", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("no cookie: code = %d", rec.Code)
	}
	req = httptest.NewRequest("GET", "/x", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookie, Value: token})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "true:ajay" {
		t.Fatalf("with cookie: %d %q", rec.Code, rec.Body.String())
	}
}

// TestJSONErrorRoundTripsAwkwardCharacters pins m1.md:303-306: jsonError
// built its body by string concatenation, which a message containing a
// quote or a backslash breaks.
func TestJSONErrorRoundTripsAwkwardCharacters(t *testing.T) {
	rec := httptest.NewRecorder()
	jsonError(rec, http.StatusBadRequest, `bad "quote" and a \backslash`)
	var got struct{ Error string }
	if err := json.NewDecoder(rec.Body).Decode(&got); err != nil {
		t.Fatalf("response body is not valid JSON: %v (body %q)", err, rec.Body.String())
	}
	if got.Error != `bad "quote" and a \backslash` {
		t.Fatalf("Error = %q, want the message unchanged", got.Error)
	}
}

// wrongByOne changes the code's last character, so it is one keystroke wrong.
func wrongByOne(code string) string {
	last := "0"
	if strings.HasSuffix(code, "0") {
		last = "1"
	}
	return code[:len(code)-1] + last
}

// countHashes swaps the service's hasher for one that counts its calls, so a
// test can show which refusals cost no Argon2id.
func countHashes(s *Service) *int {
	n := new(int)
	s.hashPassword = func(pw string) (string, error) {
		*n++
		return HashPassword(pw)
	}
	return n
}

// TestSetupNeedsTheCode is S1's Setup table: the code as a person might type
// it creates the account; a missing or wrong code is ErrSetupCode, creates
// nothing, and runs no hash.
func TestSetupNeedsTheCode(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		typed  func(code string) string
		want   error
		hashes int
	}{
		{"as printed", func(c string) string { return c }, nil, 1},
		{"in lower case", strings.ToLower, nil, 1},
		{"with spaces for hyphens", func(c string) string { return strings.ReplaceAll(c, "-", " ") }, nil, 1},
		{"without hyphens", func(c string) string { return strings.ReplaceAll(c, "-", "") }, nil, 1},
		{"missing", func(string) string { return "" }, ErrSetupCode, 0},
		{"wrong by one character", wrongByOne, ErrSetupCode, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := testService(t)
			hashes := countHashes(s)
			_, err := s.Setup(ctx, "ajay", "a-long-password", tc.typed(s.SetupCode()), "10.0.0.1")
			if !errors.Is(err, tc.want) {
				t.Fatalf("Setup = %v, want %v", err, tc.want)
			}
			if *hashes != tc.hashes {
				t.Errorf("%d hashes, want %d", *hashes, tc.hashes)
			}
			needs, err := s.NeedsSetup(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if needs != (tc.want != nil) {
				t.Errorf("NeedsSetup = %v after Setup returned %v", needs, tc.want)
			}
		})
	}
}

// TestSetupChecksTheLimitThenTheCodeThenThePassword pins S1's order, one
// check at a time: a sixth guess is refused by the limit and not by the
// code, so wrong codes cannot be tried without end; and a wrong code with a
// short password is refused for the code, so the password rule says nothing
// to a caller without it.
func TestSetupChecksTheLimitThenTheCodeThenThePassword(t *testing.T) {
	ctx := context.Background()
	s, _ := testService(t)
	for i := 1; i <= 5; i++ {
		if _, err := s.Setup(ctx, "ajay", "short", "WRONG-CODE-0000", "10.0.0.1"); !errors.Is(err, ErrSetupCode) {
			t.Fatalf("guess %d = %v, want ErrSetupCode before the password rule", i, err)
		}
	}
	if _, err := s.Setup(ctx, "ajay", "a-long-password", "WRONG-CODE-0000", "10.0.0.1"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("a sixth guess in the minute = %v, want ErrRateLimited before the code", err)
	}
}

// TestSetupLimitsEachAddressAndTheTotal (S1): five attempts a minute from one
// address, and thirty a minute in all.
func TestSetupLimitsEachAddressAndTheTotal(t *testing.T) {
	ctx := context.Background()
	s, _ := testService(t)
	guess := func(from string) error {
		_, err := s.Setup(ctx, "ajay", "a-long-password", "WRONG-CODE-0000", from)
		return err
	}
	for i := 1; i <= 5; i++ {
		if err := guess("10.0.0.1"); !errors.Is(err, ErrSetupCode) {
			t.Fatalf("10.0.0.1's guess %d = %v, want ErrSetupCode", i, err)
		}
	}
	if err := guess("10.0.0.1"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("10.0.0.1's sixth guess = %v, want ErrRateLimited", err)
	}
	// Twenty-five more addresses, one guess each, bring the total to thirty.
	for i := 2; i <= 26; i++ {
		if err := guess(fmt.Sprintf("10.0.0.%d", i)); !errors.Is(err, ErrSetupCode) {
			t.Fatalf("10.0.0.%d's guess = %v, want ErrSetupCode: the total is not reached yet", i, err)
		}
	}
	if err := guess("10.0.0.27"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("a guess past thirty in the minute = %v, want ErrRateLimited", err)
	}
}

// TestTheSetupCodeIsGoneOnceSetupSucceeds (S1): the code works once.
func TestTheSetupCodeIsGoneOnceSetupSucceeds(t *testing.T) {
	ctx := context.Background()
	s, _ := testService(t)
	code := s.SetupCode()
	if code == "" {
		t.Fatal("no setup code before the first account")
	}
	if _, err := s.Setup(ctx, "ajay", "a-long-password", code, "10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if got := s.SetupCode(); got != "" {
		t.Errorf("SetupCode() = %q after setup, want \"\"", got)
	}
	if _, err := s.Setup(ctx, "eve", "another-password", code, "10.0.0.2"); !errors.Is(err, ErrSetupComplete) {
		t.Errorf("the code again = %v, want ErrSetupComplete", err)
	}
}

// TestNoSetupCodeWhenAnAccountExistsAtNew (S1): a restored data directory
// already holds its accounts, so it gets no code and no banner.
func TestNoSetupCodeWhenAnAccountExistsAtNew(t *testing.T) {
	_, st := testService(t)
	hash, err := HashPassword("a-long-password")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Users.CreateFirst(context.Background(), "ajay", hash); err != nil {
		t.Fatal(err)
	}
	if got := New(st).SetupCode(); got != "" {
		t.Errorf("SetupCode() = %q with an account already there, want \"\"", got)
	}
}

// wantedCodes sets an OnSetupCodeWanted hook that records each code it is
// called with, and a clock the test moves through the returned pointer.
func wantedCodes(s *Service) (*[]string, *time.Time) {
	var codes []string
	now := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	s.wantClock = func() time.Time { return now }
	s.OnSetupCodeWanted(func(code string) { codes = append(codes, code) })
	return &codes, &now
}

// TestTheSetupCodeIsWantedOnceAMinuteWhileSetupIsOpen (S1): the setup page
// asks NeedsSetup when it opens, and serve prints its banner again, so
// `docker logs --tail 20 amberwall` shows the code, but at most once a
// minute.
func TestTheSetupCodeIsWantedOnceAMinuteWhileSetupIsOpen(t *testing.T) {
	ctx := context.Background()
	s, _ := testService(t)
	codes, now := wantedCodes(s)
	ask := func() {
		t.Helper()
		if needs, err := s.NeedsSetup(ctx); err != nil || !needs {
			t.Fatalf("NeedsSetup = %v %v", needs, err)
		}
	}
	ask()
	if want := []string{s.SetupCode()}; !slices.Equal(*codes, want) {
		t.Fatalf("hook calls after NeedsSetup = %q, want %q", *codes, want)
	}
	*now = now.Add(59 * time.Second)
	ask()
	if len(*codes) != 1 {
		t.Fatalf("%d hook calls within the minute, want 1", len(*codes))
	}
	*now = now.Add(time.Second)
	ask()
	if len(*codes) != 2 {
		t.Fatalf("%d hook calls a minute after the first, want 2", len(*codes))
	}
}

// TestAFailedSetupWantsTheCode (S1): a setup attempt that fails shows the
// code again; one that succeeds does not.
func TestAFailedSetupWantsTheCode(t *testing.T) {
	ctx := context.Background()
	s, _ := testService(t)
	codes, now := wantedCodes(s)
	code := s.SetupCode()
	if _, err := s.Setup(ctx, "ajay", "a-long-password", "WRONG-CODE-0000", "10.0.0.1"); !errors.Is(err, ErrSetupCode) {
		t.Fatalf("Setup = %v, want ErrSetupCode", err)
	}
	if want := []string{code}; !slices.Equal(*codes, want) {
		t.Fatalf("hook calls after a failed setup = %q, want %q", *codes, want)
	}
	*now = now.Add(time.Minute)
	if _, err := s.Setup(ctx, "ajay", "a-long-password", code, "10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if len(*codes) != 1 {
		t.Errorf("hook calls = %q after a setup that succeeded, want still one", *codes)
	}
}

// TestNoCodeIsWantedOnceSetupIsDone (S1): once an account exists there is
// no code to show, whether the account came through Setup or not, and a
// store that cannot be read shows nothing either.
func TestNoCodeIsWantedOnceSetupIsDone(t *testing.T) {
	ctx := context.Background()
	t.Run("after Setup", func(t *testing.T) {
		s, _ := testService(t)
		codes, now := wantedCodes(s)
		if _, err := s.Setup(ctx, "ajay", "a-long-password", s.SetupCode(), "10.0.0.1"); err != nil {
			t.Fatal(err)
		}
		*now = now.Add(time.Minute)
		if needs, err := s.NeedsSetup(ctx); err != nil || needs {
			t.Fatalf("NeedsSetup = %v %v, want false", needs, err)
		}
		if _, err := s.Setup(ctx, "eve", "another-password", "WRONG-CODE-0000", "10.0.0.2"); !errors.Is(err, ErrSetupComplete) {
			t.Fatalf("a second setup = %v, want ErrSetupComplete", err)
		}
		if len(*codes) != 0 {
			t.Errorf("hook calls = %q once an account exists, want none", *codes)
		}
	})
	t.Run("an account the store already holds", func(t *testing.T) {
		s, st := testService(t)
		codes, _ := wantedCodes(s)
		hash, err := HashPassword("a-long-password")
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := st.Users.CreateFirst(ctx, "ajay", hash); err != nil {
			t.Fatal(err)
		}
		if needs, err := s.NeedsSetup(ctx); err != nil || needs {
			t.Fatalf("NeedsSetup = %v %v, want false", needs, err)
		}
		if len(*codes) != 0 {
			t.Errorf("hook calls = %q with an account in the store, want none", *codes)
		}
	})
	t.Run("a store that cannot be read", func(t *testing.T) {
		s, st := testService(t)
		codes, _ := wantedCodes(s)
		_ = st.Close()
		if _, err := s.NeedsSetup(ctx); err == nil {
			t.Fatal("NeedsSetup on a closed store = nil error")
		}
		if len(*codes) != 0 {
			t.Errorf("hook calls = %q when the store could not be read, want none", *codes)
		}
	})
}

// captureLog sends the default logger to a buffer for one test. No test in
// this package runs in parallel, and only the test's own goroutine logs.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &buf
}

// await is the next value on ch, or the test's end when none comes in 5 s.
func await[T any](t *testing.T, ch chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("no %s in 5 s", what)
		var zero T
		return zero
	}
}

// cheapArgon swaps Argon2id for SHA-256 for one test, so the test can sign
// in a hundred times in well under a second. Each run still takes a slot.
func cheapArgon(t *testing.T) {
	t.Helper()
	old := argonDerive
	t.Cleanup(func() { argonDerive = old })
	argonDerive = func(pw, salt []byte, _, _ uint32, _ uint8, keyLen uint32) []byte {
		sum := sha256.Sum256(append(slices.Clone(salt), pw...))
		return sum[:keyLen]
	}
}

// argonHold stands in for Argon2id and for the 5 s wait (holdArgon). Each run
// sends on started as it begins and then waits for a value on release. Each
// caller that finds no slot free sends the wait it asked for on waits, and
// every such wait ends once expire has been called.
type argonHold struct {
	started chan struct{}
	release chan struct{}
	waits   chan time.Duration
	expired chan time.Time
	expire  func()
	wg      sync.WaitGroup
}

func holdArgon(t *testing.T) *argonHold {
	t.Helper()
	h := &argonHold{started: make(chan struct{}, 8), release: make(chan struct{}),
		waits: make(chan time.Duration, 8), expired: make(chan time.Time)}
	h.expire = sync.OnceFunc(func() { close(h.expired) })
	oldKey, oldAfter := argonDerive, argonAfter
	argonDerive = func(_, _ []byte, _, _ uint32, _ uint8, keyLen uint32) []byte {
		h.started <- struct{}{}
		<-h.release
		return make([]byte, keyLen)
	}
	argonAfter = func(d time.Duration) <-chan time.Time {
		h.waits <- d
		return h.expired
	}
	t.Cleanup(func() {
		// Every run still held ends and every wait gives up, so a test that
		// failed halfway leaves both slots free for the next one.
		close(h.release)
		h.expire()
		h.wg.Wait()
		argonDerive, argonAfter = oldKey, oldAfter
	})
	return h
}

// run calls f on a goroutine of its own and answers on the channel it
// returns. holdArgon's cleanup waits for every such goroutine.
func (h *argonHold) run(f func() error) chan error {
	done := make(chan error, 1)
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		done <- f()
	}()
	return done
}

// TestAThirdPasswordWaitsForASlot is S6c's limit at once: two Argon2id runs
// at most in the whole process, as each takes 64 MiB. A third waits, for 5 s
// at most, and runs as soon as one of the two ends.
func TestAThirdPasswordWaitsForASlot(t *testing.T) {
	h := holdArgon(t)
	verify := func() error {
		_, err := VerifyPassword(dummyHash, "a-long-password")
		return err
	}
	first, second := h.run(verify), h.run(verify)
	await(t, h.started, "first run")
	await(t, h.started, "second run: two may run at once")
	third := h.run(verify)
	select {
	case d := <-h.waits:
		if d != 5*time.Second {
			t.Errorf("the third waits up to %v, want 5s", d)
		}
	case <-h.started:
		t.Fatal("a third Argon2id run started while two were under way")
	case err := <-third:
		t.Fatalf("the third verification ended at once (%v), want it to wait for a slot", err)
	case <-time.After(5 * time.Second):
		t.Fatal("the third verification neither ran nor waited in 5 s")
	}
	h.release <- struct{}{}
	await(t, h.started, "third run once a slot came free")
	h.release <- struct{}{}
	h.release <- struct{}{}
	for _, done := range []chan error{first, second, third} {
		if err := await(t, done, "verification's answer"); err != nil {
			t.Errorf("VerifyPassword = %v, want no error", err)
		}
	}
}

// TestAPasswordThatWaitsFiveSecondsIsRateLimited (S6c): when no slot comes
// free in the 5 s, every caller gets ErrRateLimited: a hash, a check, Setup,
// turning TOTP off, and Login, for an unknown name as for a known one, so
// busy slots do not tell the two apart.
func TestAPasswordThatWaitsFiveSecondsIsRateLimited(t *testing.T) {
	ctx := context.Background()
	s, st := testService(t)
	fresh, _ := testService(t) // no account yet, for Setup
	hash, err := HashPassword("a-long-password")
	if err != nil {
		t.Fatal(err)
	}
	u, _, err := st.Users.CreateFirst(ctx, "ajay", hash)
	if err != nil {
		t.Fatal(err)
	}
	h := holdArgon(t)
	for range 2 {
		h.run(func() error {
			_, err := VerifyPassword(dummyHash, "a-long-password")
			return err
		})
		await(t, h.started, "run holding a slot")
	}
	h.expire() // every wait from here on has run its 5 s
	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"HashPassword", func() error { _, err := HashPassword("a-long-password"); return err }},
		{"VerifyPassword", func() error { _, err := VerifyPassword(hash, "a-long-password"); return err }},
		{"Login with a known name", func() error { _, _, err := s.Login(ctx, "ajay", "a-long-password", "", "10.0.0.1"); return err }},
		{"Login with an unknown name", func() error { _, _, err := s.Login(ctx, "nobody", "a-long-password", "", "10.0.0.2"); return err }},
		{"Setup", func() error {
			_, err := fresh.Setup(ctx, "ajay", "a-long-password", fresh.SetupCode(), "10.0.0.3")
			return err
		}},
		{"DisableTOTP", func() error { return s.DisableTOTP(ctx, u.ID, "a-long-password") }},
	} {
		if err := await(t, h.run(tc.call), tc.name+"'s answer"); !errors.Is(err, ErrRateLimited) {
			t.Errorf("%s with both slots busy for 5 s = %v, want ErrRateLimited", tc.name, err)
		}
	}
}

// TestLoginRefusesEveryoneAfterSixtyAttemptsAMinute is S6c's limit in total:
// sixty sign-in attempts a minute from every address together, then
// ErrRateLimited for every address, the right password included, with one
// Warn a minute. An address over its own limit spends none of the sixty.
func TestLoginRefusesEveryoneAfterSixtyAttemptsAMinute(t *testing.T) {
	logs := captureLog(t)
	cheapArgon(t)
	ctx := context.Background()
	s, _ := testService(t)
	if _, err := s.Setup(ctx, "ajay", "a-long-password", s.SetupCode(), "10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	for _, l := range []*rateLimiter{s.limiter, s.loginTotal, s.loginWarn} {
		l.now = func() time.Time { return now }
	}
	login := func(password, from string) error {
		_, _, err := s.Login(ctx, "ajay", password, "", from)
		return err
	}
	spend := func(n int, network string) {
		t.Helper()
		for i := 1; i <= n; i++ {
			from := fmt.Sprintf("%s.%d", network, i)
			if err := login("not-the-password", from); !errors.Is(err, ErrBadCredentials) {
				t.Fatalf("a wrong password from %s = %v, want ErrBadCredentials: the sixty are not spent yet", from, err)
			}
		}
	}
	refused := func(from string) {
		t.Helper()
		if err := login("a-long-password", from); !errors.Is(err, ErrRateLimited) {
			t.Fatalf("the right password from %s past sixty in the minute = %v, want ErrRateLimited", from, err)
		}
	}
	const warn = `level=WARN msg="sign-ins are being refused: more than 60 attempts in the last minute"` + "\n"

	// 10.0.0.1 spends five; its own limit refuses three more, which spend none.
	for range 8 {
		_ = login("not-the-password", "10.0.0.1")
	}
	spend(55, "10.0.1")
	refused("10.0.2.1")
	refused("10.0.2.2")
	if n := strings.Count(logs.String(), warn); n != 1 {
		t.Errorf("%d Warns for two refusals in a minute, want 1:\n%s", n, logs.String())
	}

	now = now.Add(time.Minute)
	if err := login("a-long-password", "10.0.3.1"); err != nil {
		t.Fatalf("a sign-in a minute later = %v, want it to succeed", err)
	}
	spend(59, "10.0.4")
	refused("10.0.5.1")
	if n := strings.Count(logs.String(), warn); n != 2 {
		t.Errorf("%d Warns after a refusal in a second minute, want 2:\n%s", n, logs.String())
	}
}
