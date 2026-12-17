package intent

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// TestARefusalCarriesEveryProblem is spec §2.4's carrier: a write refused by
// the rules hands back every problem, in order, behind its own sentinel. The
// text is for logs, so it names every problem by path and sentence, and never
// by value: a Wi-Fi password is a value.
func TestARefusalCarriesEveryProblem(t *testing.T) {
	sentinel := errors.New("writer: refused")
	problems := []Problem{
		{Path: "router.identity", Rule: "identity-required", Message: "The router needs a name."},
		{Path: "wifi.ssids[home].passphrase", Rule: "wifi-password-length",
			Message: "The Wi-Fi password for 'MyHome' must be 8 to 63 characters.", value: "s3cr3t!"},
	}
	err := fmt.Errorf("%w: %w", sentinel, &Refusal{Problems: problems})
	if !errors.Is(err, sentinel) {
		t.Errorf("errors.Is(%v, sentinel) = false; the writer's sentinel must still match", err)
	}
	var ref *Refusal
	if !errors.As(err, &ref) {
		t.Fatalf("errors.As found no *Refusal in %v", err)
	}
	if len(ref.Problems) != 2 {
		t.Fatalf("problems = %d, want both", len(ref.Problems))
	}
	want := "router.identity: The router needs a name.; " +
		"wifi.ssids[home].passphrase: The Wi-Fi password for 'MyHome' must be 8 to 63 characters."
	if got := ref.Error(); got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if strings.Contains(err.Error(), "s3cr3t!") {
		t.Errorf("the refusal's text shows the password: %q", err)
	}
}
