package api

import (
	"errors"
	"net/http"
	"reflect"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

// needsAttention is what the manager finds in a current version saved before
// M5c: two strict problems, in document order.
var needsAttention = []intent.Problem{
	{Path: "router.timezone", Rule: "time-zone-unknown",
		Message: "The time zone 'London' isn't one the router knows: use a name from its list, like Europe/London, or UTC."},
	{Path: "devices[old-tv].notes", Rule: "text-control",
		Message: "The note on 'Old TV' has a hidden character in it, such as a tab or a line break: type it again without one."},
}

// TestAttentionAnswersEveryProblem is spec §2.5's GET /intent/attention: the
// current version's problems, in the manager's order, each as a refusal
// places one (spec §2.4): its path and its sentence, and nothing else.
func TestAttentionAnswersEveryProblem(t *testing.T) {
	ts, c, _ := testServerWithReconciler(t, &fakeReconciler{attention: needsAttention})
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "GET", ts.URL+"/api/v1/intent/attention", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("attention = %d %v", resp.StatusCode, out)
	}
	want := map[string]any{"problems": []any{
		map[string]any{"path": "router.timezone",
			"message": "The time zone 'London' isn't one the router knows: use a name from its list, like Europe/London, or UTC."},
		map[string]any{"path": "devices[old-tv].notes",
			"message": "The note on 'Old TV' has a hidden character in it, such as a tab or a line break: type it again without one."},
	}}
	if !reflect.DeepEqual(out, want) {
		t.Errorf("body = %v\nwant   %v", out, want)
	}
}

// TestAttentionAnswersAnEmptyList: nothing needs attention, so the list is
// empty, and a client reads its length without asking whether it is there.
func TestAttentionAnswersAnEmptyList(t *testing.T) {
	ts, c, _ := testServerWithReconciler(t, &fakeReconciler{})
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "GET", ts.URL+"/api/v1/intent/attention", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("attention = %d %v", resp.StatusCode, out)
	}
	if want := map[string]any{"problems": []any{}}; !reflect.DeepEqual(out, want) {
		t.Errorf("body = %v, want %v", out, want)
	}
}

// TestAttentionSaysWhenItCannotRead: a store that cannot be read is not a
// version that needs nothing, so the route fails rather than answering an
// empty list.
func TestAttentionSaysWhenItCannotRead(t *testing.T) {
	ts, c, _ := testServerWithReconciler(t, &fakeReconciler{attentionErr: errors.New("sql: database is closed")})
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "GET", ts.URL+"/api/v1/intent/attention", "")
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("attention = %d %v, want 502", resp.StatusCode, out)
	}
	if want := map[string]any{"error": "sql: database is closed"}; !reflect.DeepEqual(out, want) {
		t.Errorf("body = %v, want %v", out, want)
	}
}
