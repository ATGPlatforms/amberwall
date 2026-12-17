package auth

import (
	"regexp"
	"testing"
)

// TestNewSetupCodeIsTwelveCrockfordCharactersInThreeGroups (S1): 60 bits,
// in an alphabet with no look-alikes, shown as K7QM-4X2D-9HTR.
func TestNewSetupCodeIsTwelveCrockfordCharactersInThreeGroups(t *testing.T) {
	shape := regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$`)
	seen := map[string]bool{}
	for range 50 {
		code := newSetupCode()
		if !shape.MatchString(code) {
			t.Fatalf("newSetupCode() = %q, want three groups of four Crockford base32 characters", code)
		}
		seen[code] = true
	}
	if len(seen) != 50 {
		t.Errorf("%d distinct codes in 50, want 50", len(seen))
	}
}

// TestSetupCodeMatchesHowAPersonTypesIt (S1): upper case, spaces and hyphens
// dropped, I and L read as 1, O as 0. One row pins each rule.
func TestSetupCodeMatchesHowAPersonTypesIt(t *testing.T) {
	const code = "K7QM-4X2D-1H0R"
	for _, tc := range []struct {
		typed string
		want  bool
	}{
		{"K7QM-4X2D-1H0R", true},
		{"k7qm-4x2d-1h0r", true},    // lower case
		{"K7QM 4X2D 1H0R", true},    // spaces
		{"K7QM4X2D1H0R", true},      // no hyphens
		{" K7QM-4X2D-1H0R\n", true}, // pasted with white space around it
		{"K7QM-4X2D-IH0R", true},    // I for 1
		{"K7QM-4X2D-lH0R", true},    // l for 1
		{"K7QM-4X2D-1HOR", true},    // O for 0
		{"K7QM-4X2D-1H0S", false},   // one character wrong
		{"K7QM-4X2D-1H0", false},    // one short
		{"", false},
	} {
		if got := setupCodeMatches(tc.typed, code); got != tc.want {
			t.Errorf("setupCodeMatches(%q, %q) = %v, want %v", tc.typed, code, got, tc.want)
		}
	}
}
