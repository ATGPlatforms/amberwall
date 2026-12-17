package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/ATGPlatforms/amberwall/internal/store"
)

// Sentinel errors: every refusal this package raises for a caller to act on,
// named so an HTTP handler can tell it apart from the others — and from
// whatever the store underneath failed with — using errors.Is instead of
// matching an error's text. The strings below are Go-side wording; the
// sentence a household is shown is the handler's own.
var (
	ErrBadCredentials = errors.New("auth: bad credentials")
	ErrTOTPRequired   = errors.New("auth: totp required")
	// ErrRateLimited is a limit's refusal: Login's and Setup's limits, and a
	// password that waited 5 s for an Argon2id slot (password.go).
	ErrRateLimited = errors.New("auth: rate limited")
	// ErrSetupComplete is Setup's race-loser error: the same "no default
	// credentials, first run creates the admin" refusal handleAuthSetup's
	// own NeedsSetup pre-check already answers 409 for, so a caller mapping
	// this one the same way — instead of leaking a bare 400 with this
	// string's Go-ism attached — reports one consistent condition
	// (review round 1, minor 7).
	ErrSetupComplete = errors.New("auth: setup is already complete")
	// ErrWeakCredentials is Setup's only other refusal the caller can act on:
	// a missing name or a password under eight characters. It is a sentinel
	// so handleAuthSetup can tell it from a store that could not write —
	// which used to reach the browser as a 400 with a Go-ism attached,
	// telling a household to fix something they had not broken.
	ErrWeakCredentials = errors.New("auth: username and a password of at least 8 characters are required")
	// ErrSetupCode is Setup's refusal of a setup code that is missing or
	// wrong (S1).
	ErrSetupCode = errors.New("auth: wrong setup code")
	// The two-factor routes' own refusals (internal/auth/totp.go), named for
	// the same reason as Setup's: each is something the caller can correct,
	// and the handlers used to answer every one of them — plus a store fault
	// they could not be told apart from — with a 400 carrying the Go error's
	// own text. ErrNoSuchUser is the odd one out: an absent row is a not-found
	// everywhere else in the API, not a bad request.
	ErrNoSuchUser          = errors.New("auth: no such user")
	ErrNoTOTPInProgress    = errors.New("auth: no TOTP setup in progress — call setup first")
	ErrTOTPExpired         = errors.New("auth: TOTP setup expired — start again")
	ErrTOTPTooManyAttempts = errors.New("auth: too many wrong codes — start TOTP setup again")
	ErrWrongCode           = errors.New("auth: wrong code")
	ErrWrongPassword       = errors.New("auth: wrong password")
)

// Cookie names and session lifetime (master §12: short-lived, rotated per login).
const (
	SessionCookie = "aw_session"
	CSRFCookie    = "aw_csrf"
	SessionTTL    = 24 * time.Hour
)

// dummyHash keeps the unknown-user path as slow as the wrong-password path.
var dummyHash = func() string {
	h, err := HashPassword("amberwall-timing-dummy")
	if err != nil {
		panic(err)
	}
	return h
}()

// Service implements setup, login, logout and the session middleware.
type Service struct {
	store   *store.Store
	limiter *rateLimiter
	// loginTotal is Login's limit in all: sixty attempts a minute from every
	// address together (S6c). loginWarn keeps the Warn about it to once a
	// minute.
	loginTotal *rateLimiter
	loginWarn  *rateLimiter
	// setupLimiter and setupTotal are Setup's limits (S1): five attempts a
	// minute from one address, as Login, and thirty a minute in all.
	setupLimiter *rateLimiter
	setupTotal   *rateLimiter
	// hashPassword is HashPassword. Tests swap it to count the hashes Setup
	// runs: a wrong setup code must cost no Argon2id at all.
	hashPassword func(string) (string, error)
	// setupMu guards setupCode: the code New made when no account existed,
	// and "" once Setup has created the first one. It guards the
	// OnSetupCodeWanted hook too: wantHook, wantedAt, the last time the hook
	// ran, and wantClock, the clock that keeps it to once a minute (a test
	// seam).
	setupMu   sync.Mutex
	setupCode string
	wantHook  func(code string)
	wantedAt  time.Time
	wantClock func() time.Time
	// totpMu serialises ConfirmTOTP's read-modify-write of the pending
	// secret's attempt counter (internal/auth/totp.go): see ConfirmTOTP's
	// own comment. The caller is already authenticated by this point, so
	// serialising every household member's TOTP confirmation behind one
	// mutex costs, at most, a wait on an operation nobody does twice a
	// second.
	totpMu sync.Mutex
}

// New builds a Service with the master-spec login rate limit (5/min/IP), and
// sixty sign-in attempts a minute in all (S6c). When no account exists yet,
// it makes the setup code (S1). The code is kept in memory only, so each
// restart makes a new one. A store that cannot be read counts as empty: a
// code where none was needed refuses nobody.
func New(st *store.Store) *Service {
	s := &Service{store: st, limiter: newRateLimiter(5, time.Minute),
		loginTotal: newRateLimiter(60, time.Minute), loginWarn: newRateLimiter(1, time.Minute),
		setupLimiter: newRateLimiter(5, time.Minute), setupTotal: newRateLimiter(30, time.Minute),
		hashPassword: HashPassword, wantClock: time.Now}
	if n, err := st.Users.Count(context.Background()); err != nil || n == 0 {
		s.setupCode = newSetupCode()
	}
	return s
}

// SetupCode is the code the first account needs (S1), as the banner shows
// it, or "" once an account exists.
func (s *Service) SetupCode() string {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	return s.setupCode
}

// OnSetupCodeWanted sets fn as the hook that shows the setup code again
// (S1): serve prints its banner with it. The service calls fn, at most once
// a minute, when NeedsSetup answers true and when Setup fails, as long as
// there is a code to show.
func (s *Service) OnSetupCodeWanted(fn func(code string)) {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	s.wantHook = fn
}

// setupCodeWanted runs the OnSetupCodeWanted hook, unless there is no code
// or no hook, or the hook already ran in the last minute.
func (s *Service) setupCodeWanted() {
	s.setupMu.Lock()
	code, fn, now := s.setupCode, s.wantHook, s.wantClock()
	if code == "" || fn == nil || now.Sub(s.wantedAt) < time.Minute {
		s.setupMu.Unlock()
		return
	}
	s.wantedAt = now
	s.setupMu.Unlock()
	fn(code) // outside the lock: serve's hook writes to stderr
}

// NeedsSetup reports whether no user exists yet (first run). When none does,
// someone is at the setup page, so it asks for the setup code to be shown
// again (S1).
func (s *Service) NeedsSetup(ctx context.Context) (bool, error) {
	n, err := s.store.Users.Count(ctx)
	if err == nil && n == 0 {
		s.setupCodeWanted()
	}
	return n == 0, err
}

// Setup creates the first admin. It refuses once any user exists (master §9:
// no default credentials, first run creates the admin). It checks, in this
// order (S1): the limits, five attempts a minute from the address from and
// thirty in all; the setup code; the weak-credentials rule; and only then
// hashes, so a wrong guess costs no Argon2id. The refusal of a second admin
// is decided by a single atomic statement (store.UsersRepo.CreateFirst), not
// a NeedsSetup-then-Create pair: two racing setup requests can otherwise
// both observe an empty table and both create an admin (M1 carry-forward,
// Task 28) — NeedsSetup itself remains a plain read, fine for a UI deciding
// whether to show the setup screen, but it is no longer what authorizes the
// write. With no code left (an account existed at New, or Setup already
// succeeded), the answer is ErrSetupComplete, so a racing loser hears the
// same refusal whichever side of the clearing it arrived on.
func (s *Service) Setup(ctx context.Context, name, password, code, from string) (store.User, error) {
	// Every attempt asks for the code to be shown again (S1): a failed one
	// leaves the code in place, and a successful one has cleared it, so it
	// shows nothing.
	defer s.setupCodeWanted()
	if !s.setupLimiter.allow(from) || !s.setupTotal.allow("") {
		return store.User{}, ErrRateLimited
	}
	want := s.SetupCode()
	if want == "" {
		return store.User{}, ErrSetupComplete
	}
	if !setupCodeMatches(code, want) {
		return store.User{}, ErrSetupCode
	}
	if name == "" || len(password) < 8 {
		return store.User{}, ErrWeakCredentials
	}
	hash, err := s.hashPassword(password)
	if err != nil {
		return store.User{}, err
	}
	u, ok, err := s.store.Users.CreateFirst(ctx, name, hash)
	if err != nil {
		return store.User{}, err
	}
	if !ok {
		return store.User{}, ErrSetupComplete
	}
	s.setupMu.Lock()
	s.setupCode = ""
	s.setupMu.Unlock()
	return u, nil
}

// randomHex returns n random bytes hex-encoded (2n characters).
func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// Login verifies credentials (and the TOTP code when the user has one) and
// returns a fresh session token and CSRF token. It checks the address's own
// limit first, so an address over it spends none of the sixty a minute that
// every address shares (S6c).
func (s *Service) Login(ctx context.Context, name, password, totpCode, ip string) (token, csrf string, err error) {
	if !s.limiter.allow(ip) {
		return "", "", ErrRateLimited
	}
	if !s.loginTotal.allow("") {
		if s.loginWarn.allow("") {
			slog.Warn("sign-ins are being refused: more than 60 attempts in the last minute")
		}
		return "", "", ErrRateLimited
	}
	u, ok, err := s.store.Users.GetByName(ctx, name)
	if err != nil {
		return "", "", err
	}
	if !ok {
		// An unknown name costs the same Argon2id as a wrong password, and
		// gives up on busy slots the same way, so neither the time nor the
		// answer tells the two apart.
		if _, err := VerifyPassword(dummyHash, password); err != nil {
			return "", "", err
		}
		return "", "", ErrBadCredentials
	}
	okPw, err := VerifyPassword(u.PasswordHash, password)
	if err != nil {
		return "", "", err
	}
	if !okPw {
		return "", "", ErrBadCredentials
	}
	if u.TOTPEnabled {
		if totpCode == "" {
			return "", "", ErrTOTPRequired
		}
		secret, ok, err := s.store.Users.TOTPSecret(ctx, u.ID)
		if err != nil {
			return "", "", err
		}
		if !ok || !totp.Validate(totpCode, secret) {
			return "", "", ErrBadCredentials
		}
	}
	return s.mintSession(ctx, u.ID)
}

// mintSession creates a fresh session token and CSRF token for userID —
// shared by Login (a fresh sign-in) and RotateSession (a password change,
// which must not leave the caller's own prior token live either).
func (s *Service) mintSession(ctx context.Context, userID int64) (token, csrf string, err error) {
	token, err = s.store.Sessions.Create(ctx, userID, SessionTTL)
	if err != nil {
		return "", "", err
	}
	csrf, err = randomHex(32)
	if err != nil {
		return "", "", err
	}
	return token, csrf, nil
}

// RotateSession issues a fresh session and CSRF token for an already
// authenticated user. Rotating the caller's own session on a password change
// is the point of the change: a password is changed because it might be
// known. Sibling sessions were already invalidated (the substantive half,
// Task 9 review); this closes the caller's own, which is the one an attacker
// would be holding (M1 carry-forward, Task 28).
func (s *Service) RotateSession(ctx context.Context, userID int64) (token, csrf string, err error) {
	return s.mintSession(ctx, userID)
}

// Logout deletes the session for a raw token.
func (s *Service) Logout(ctx context.Context, token string) error {
	return s.store.Sessions.Delete(ctx, token)
}

type ctxKey int

const userKey ctxKey = 0

// Middleware rejects requests without a valid session cookie and stores the
// user in the request context.
func (s *Service) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(SessionCookie)
		if err != nil {
			jsonError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		sess, ok, err := s.store.Sessions.Get(r.Context(), c.Value)
		if err != nil {
			jsonError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if !ok {
			jsonError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		u, ok, err := s.store.Users.GetByID(r.Context(), sess.UserID)
		if err != nil || !ok {
			jsonError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey, u)))
	})
}

// UserFrom returns the user the Middleware stored in ctx.
func UserFrom(ctx context.Context) (store.User, bool) {
	u, ok := ctx.Value(userKey).(store.User)
	return u, ok
}

func jsonError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	body, err := json.Marshal(struct {
		Error string `json:"error"`
	}{Error: msg})
	if err != nil {
		body = []byte(`{"error":"internal error"}`)
	}
	_, _ = w.Write(body)
}

// rateLimiter is a per-key sliding-window counter. now is its clock,
// time.Now outside tests.
type rateLimiter struct {
	mu       sync.Mutex
	limit    int
	window   time.Duration
	hits     map[string][]time.Time
	lastShed time.Time
	now      func() time.Time
}

func newRateLimiter(limit int, window time.Duration) *rateLimiter {
	return &rateLimiter{limit: limit, window: window, hits: map[string][]time.Time{}, now: time.Now}
}

func (l *rateLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	// shedExpiredLocked is an O(keys×hits) full-map scan; every login
	// attempt serialises on l.mu, so running it unconditionally here made
	// every single attempt pay that cost. Once per window is enough — a key
	// cannot go stale faster than that (review round 1, important 4).
	if now.Sub(l.lastShed) >= l.window {
		l.shedExpiredLocked(now)
		l.lastShed = now
	}
	kept := l.hits[key][:0]
	for _, t := range l.hits[key] {
		if now.Sub(t) < l.window {
			kept = append(kept, t)
		}
	}
	if len(kept) >= l.limit {
		l.hits[key] = kept
		return false
	}
	l.hits[key] = append(kept, now)
	return true
}

// shedExpiredLocked drops every key whose hits have all aged out of the
// window. Nothing else in allow ever removes a key — only trims its slice —
// so without this, l.hits only grows: a scanning botnet varying its source
// IP would grow it forever (M1 carry-forward, Task 28). A key is only ever
// dropped here when NONE of its hits are still inside the window, so this
// can never reset a window that is actually rate-limiting a caller — that
// would require a live hit to be discarded, and a live hit is exactly what
// "not expired" means. Must be called with l.mu held.
func (l *rateLimiter) shedExpiredLocked(now time.Time) {
	for k, hits := range l.hits {
		live := false
		for _, t := range hits {
			if now.Sub(t) < l.window {
				live = true
				break
			}
		}
		if !live {
			delete(l.hits, k)
		}
	}
}
