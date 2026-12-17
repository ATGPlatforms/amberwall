package auth

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

func TestTOTPLifecycle(t *testing.T) {
	ctx := context.Background()
	s, st := testService(t)
	u, err := s.Setup(ctx, "ajay", "a-long-password", s.SetupCode(), "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	secret, uri, err := s.StartTOTP(ctx, u.ID)
	if err != nil || secret == "" || !strings.HasPrefix(uri, "otpauth://totp/") {
		t.Fatalf("StartTOTP = %q %q %v", secret, uri, err)
	}
	if err := s.ConfirmTOTP(ctx, u.ID, "000000"); err == nil {
		t.Fatal("wrong code must not enable TOTP")
	}
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmTOTP(ctx, u.ID, code); err != nil {
		t.Fatal(err)
	}
	got, _, _ := st.Users.GetByID(ctx, u.ID)
	if !got.TOTPEnabled {
		t.Fatal("TOTP not enabled after confirm")
	}
	// Login now requires the code.
	if _, _, err := s.Login(ctx, "ajay", "a-long-password", "", "10.0.0.1"); !errors.Is(err, ErrTOTPRequired) {
		t.Fatalf("login without code: %v", err)
	}
	code2, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Login(ctx, "ajay", "a-long-password", code2, "10.0.0.1"); err != nil {
		t.Fatalf("login with code: %v", err)
	}
	if err := s.DisableTOTP(ctx, u.ID, "wrong"); err == nil {
		t.Fatal("disable must require the password")
	}
	if err := s.DisableTOTP(ctx, u.ID, "a-long-password"); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := st.Users.GetByID(ctx, u.ID); got.TOTPEnabled {
		t.Fatal("TOTP still enabled after disable")
	}
}

// TestConfirmTOTPRejectsAnExpiredPendingSecret is the M1 carry-forward
// (Task 28): a pending TOTP secret used to have no expiry at all, so a
// StartTOTP an operator never finished stayed confirmable indefinitely. The
// fix gives it a 10-minute window; totpNow is the test seam that lets this
// move past it without an actual 10-minute sleep.
//
// totp.Validate reads the real wall clock, not totpNow (review round 1,
// important 1): a code minted for "future" is ~22 periods away from the
// actual instant this test runs, so it is also just plain wrong, and
// ConfirmTOTP would return "auth: wrong code" even with the expiry check
// deleted outright — the bare "err == nil" check below cannot tell the two
// branches apart on its own. Only the expiry branch deletes the pending
// key; the wrong-code branch only counts the attempt. Asserting the key is
// gone pins this test to the expiry branch specifically.
func TestConfirmTOTPRejectsAnExpiredPendingSecret(t *testing.T) {
	ctx := context.Background()
	s, st := testService(t)
	u, err := s.Setup(ctx, "ajay", "a-long-password", s.SetupCode(), "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	secret, _, err := s.StartTOTP(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(pendingTOTPTTL + time.Minute)
	oldNow := totpNow
	totpNow = func() time.Time { return future }
	defer func() { totpNow = oldNow }()

	code, err := totp.GenerateCode(secret, future)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmTOTP(ctx, u.ID, code); err == nil {
		t.Fatal("a pending secret older than the expiry window must be rejected, even with the right code")
	}
	if _, ok, err := st.Settings.GetSecret(ctx, pendingKey(u.ID)); err != nil {
		t.Fatal(err)
	} else if ok {
		t.Fatal("an expired pending secret must be deleted, not merely rejected — a wrong-code rejection would leave it in place")
	}
}

// TestConfirmTOTPDiscardsThePendingSecretAfterTooManyWrongAttempts is the
// other half of Task 28's TOTP fix: ConfirmTOTP used to have no attempt
// limit, so a pending secret could be guessed against forever. After
// pendingTOTPMaxAttempts wrong codes the pending secret is discarded
// outright, so even the right code presented afterwards must fail.
func TestConfirmTOTPDiscardsThePendingSecretAfterTooManyWrongAttempts(t *testing.T) {
	ctx := context.Background()
	s, _ := testService(t)
	u, err := s.Setup(ctx, "ajay", "a-long-password", s.SetupCode(), "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	secret, _, err := s.StartTOTP(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < pendingTOTPMaxAttempts; i++ {
		if err := s.ConfirmTOTP(ctx, u.ID, "000000"); err == nil {
			t.Fatalf("attempt %d: wrong code must not succeed", i)
		}
	}
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmTOTP(ctx, u.ID, code); err == nil {
		t.Fatal("too many wrong attempts must discard the pending secret, so even the right code must now fail")
	}
}

// TestConfirmTOTPDiscardsALegacyBareStringPendingSecretWithoutEchoingIt is
// review round 1, minor 9: a pre-Task-28 (M1-era) pending secret was stored
// as a bare base32 string, not this file's JSON envelope. json.Unmarshal
// fails on it, and encoding/json's own error text can quote a fragment of
// the offending input (e.g. "invalid character 'J' looking for beginning of
// value") — which used to reach the caller verbatim via ConfirmTOTP's
// "return err". Fix: treat an unmarshal failure exactly like an expired
// secret — discard it and ask for a fresh start, echoing none of it.
func TestConfirmTOTPDiscardsALegacyBareStringPendingSecretWithoutEchoingIt(t *testing.T) {
	ctx := context.Background()
	s, st := testService(t)
	u, err := s.Setup(ctx, "ajay", "a-long-password", s.SetupCode(), "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	const legacy = "JBSWY3DPEHPK3PXP" // a bare base32 secret, the pre-Task-28 shape
	if err := st.Settings.SetSecret(ctx, pendingKey(u.ID), legacy); err != nil {
		t.Fatal(err)
	}

	confirmErr := s.ConfirmTOTP(ctx, u.ID, "000000")
	if confirmErr == nil {
		t.Fatal("a legacy bare-string pending secret must not confirm")
	}
	if strings.Contains(confirmErr.Error(), legacy) {
		t.Fatalf("error must not echo the legacy secret: %q", confirmErr.Error())
	}
	if strings.Contains(confirmErr.Error(), "'"+legacy[:1]+"'") {
		t.Fatalf("error must not quote even the legacy secret's first character (json.Unmarshal's own leak shape): %q", confirmErr.Error())
	}
	if _, ok, err := st.Settings.GetSecret(ctx, pendingKey(u.ID)); err != nil {
		t.Fatal(err)
	} else if ok {
		t.Fatal("a legacy pending secret that fails to parse must be discarded, not left in place")
	}
}

// TestConfirmTOTPAttemptCounterIsRaceSafe is the M1 carry-forward
// (m2b.md:538-539, Task 28): the read-modify-write of the pending secret's
// Attempts used to race, so lost increments could let more than
// pendingTOTPMaxAttempts wrong codes through before the pending secret was
// finally discarded. With the read, increment and write serialised, the
// outcome is deterministic regardless of scheduling: exactly
// pendingTOTPMaxAttempts-1 calls see "wrong code", exactly one sees the
// discard, and every call after that sees "no setup in progress" — a race
// that dropped increments would let more calls than that see "wrong code".
func TestConfirmTOTPAttemptCounterIsRaceSafe(t *testing.T) {
	ctx := context.Background()
	s, _ := testService(t)
	u, err := s.Setup(ctx, "ajay", "a-long-password", s.SetupCode(), "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.StartTOTP(ctx, u.ID); err != nil {
		t.Fatal(err)
	}

	const n = 12
	var wg sync.WaitGroup
	results := make(chan error, n)
	start := make(chan struct{})
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			results <- s.ConfirmTOTP(ctx, u.ID, "000000")
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	var wrong, tooMany, gone int
	for err := range results {
		switch {
		case err == nil:
			t.Fatal("a wrong code must never succeed")
		case errors.Is(err, ErrTOTPTooManyAttempts):
			tooMany++
		case errors.Is(err, ErrNoTOTPInProgress):
			gone++
		case errors.Is(err, ErrWrongCode):
			wrong++
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if wrong != pendingTOTPMaxAttempts-1 || tooMany != 1 || gone != n-pendingTOTPMaxAttempts {
		t.Fatalf("wrong=%d tooMany=%d gone=%d, want wrong=%d tooMany=1 gone=%d (a lost increment moves these)",
			wrong, tooMany, gone, pendingTOTPMaxAttempts-1, n-pendingTOTPMaxAttempts)
	}
}
