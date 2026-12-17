package api

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
)

func TestNetworkPatchIsAuditedWithoutTheSecret(t *testing.T) {
	rec := &fakeReconciler{}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, _ := doJSON(t, c, "PATCH", ts.URL+"/api/v1/network",
		`{"ssid":{"key":"home","name":"Home 2","passphrase":"a-very-secret-passphrase"}}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("patch = %d", resp.StatusCode)
	}
	if rec.patch.SSID == nil || rec.patch.SSID.Key != "home" || rec.patch.SSID.Name == nil || *rec.patch.SSID.Name != "Home 2" {
		t.Fatalf("patch = %+v", rec.patch)
	}
	if rec.patch.SSID.Passphrase == nil || *rec.patch.SSID.Passphrase != "a-very-secret-passphrase" {
		t.Fatal("the handler must pass the passphrase through to the manager")
	}
	entries, _ := st.Audit.List(context.Background(), 5)
	if len(entries) == 0 || entries[0].Action != "network.patch" {
		t.Fatalf("audit = %+v", entries)
	}
	if strings.Contains(entries[0].Detail, "a-very-secret-passphrase") {
		t.Fatal("the audit log must record that the password changed, never the password")
	}
	if !strings.Contains(entries[0].Detail, "passphrase") {
		t.Errorf("audit detail = %q, want the changed field names", entries[0].Detail)
	}
}

// TestNetworkAuditRowsStayShortWhateverTheCallerSends: an audit row is meant
// to be a short readable fact, and every piece of it that a caller chooses —
// the row key, the field names, the host and user a take-over was started
// with, and the name of a section that does not exist — is text nobody
// validated a length on. A 200-character key with a 5,000-character unknown
// field beside it produced a 5,232-character detail; handleSSIDShare already
// clips its own key, and so does everything else now.
func TestNetworkAuditRowsStayShortWhateverTheCallerSends(t *testing.T) {
	rec := &fakeReconciler{}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	long := strings.Repeat("k", 200)
	huge := strings.Repeat("f", 5000)
	resp, _ := doJSON(t, c, "PATCH", ts.URL+"/api/v1/network",
		fmt.Sprintf(`{"ssid":{"key":%q,"name":"Home 2",%q:1}}`, long, huge))
	_ = resp.Body.Close()
	entries, _ := st.Audit.List(context.Background(), 5)
	if len(entries) == 0 || entries[0].Action != "network.patch" {
		t.Fatalf("audit = %+v", entries)
	}
	if n := len(entries[0].Detail); n > 512 {
		t.Errorf("audit detail is %d characters long; a row is a fact, not whatever the caller sent", n)
	}

	// And many small fields, which no per-name clip can bound on its own.
	var b strings.Builder
	b.WriteString(`{"ssid":{"key":"home"`)
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&b, `,"field-%d":1`, i)
	}
	b.WriteString("}}")
	resp, _ = doJSON(t, c, "PATCH", ts.URL+"/api/v1/network", b.String())
	_ = resp.Body.Close()
	entries, _ = st.Audit.List(context.Background(), 5)
	if n := len(entries[0].Detail); n > 512 {
		t.Errorf("audit detail is %d characters long with two hundred field names in it", n)
	}

	// The refusal for a section that does not exist is the same kind of
	// caller-chosen text, quoted straight back into an error the browser
	// shows.
	resp, out := doJSON(t, c, "PATCH", ts.URL+"/api/v1/network", fmt.Sprintf(`{%q:{}}`, huge))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown section = %d, want 400", resp.StatusCode)
	}
	if n := len(fmt.Sprint(out["error"])); n > 256 {
		t.Errorf("refusal is %d characters long; it only has to name what was wrong", n)
	}
}

// TestSSIDShareIsMaskedUnlessRevealedAndAudited is handleExport's own pattern
// (masked by default, ?reveal=1 for the real thing, one audit row when
// revealed) applied to a Wi-Fi network's sharing details — the route the
// take-over wizard's done step falls back to once it no longer holds the
// passphrase in memory (Task 17), and the Network screen reuses later.
func TestSSIDShareIsMaskedUnlessRevealedAndAudited(t *testing.T) {
	rec := &fakeReconciler{ssidShare: reconcile.SSIDShare{Key: "home", Name: "Amberwall",
		Security: "wpa2-wpa3", Passphrase: "amber-cedar-harbour-maple-42", Hidden: false}}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	// Sampled before the masked request too (fix round 1, minor 6's own
	// lesson, applied here as well): otherwise "revealing writes exactly one
	// row" never actually proves the masked call above it wrote none.
	before, _ := st.Audit.List(context.Background(), 50)
	resp, out := doJSON(t, c, "GET", ts.URL+"/api/v1/network/ssids/home/share", "")
	if resp.StatusCode != http.StatusOK || out["passphrase"] != "" || out["revealed"] != false {
		t.Fatalf("masked share = %d %v", resp.StatusCode, out)
	}
	if rec.ssidShareKey != "home" {
		t.Errorf("key asked of the manager = %q", rec.ssidShareKey)
	}
	if afterMasked, _ := st.Audit.List(context.Background(), 50); len(afterMasked) != len(before) {
		t.Fatalf("the masked request must never write an audit row: %+v", afterMasked)
	}
	resp, out = doJSON(t, c, "GET", ts.URL+"/api/v1/network/ssids/home/share?reveal=1", "")
	if resp.StatusCode != http.StatusOK || out["passphrase"] != "amber-cedar-harbour-maple-42" || out["revealed"] != true {
		t.Fatalf("revealed share = %d %v", resp.StatusCode, out)
	}
	if out["name"] != "Amberwall" || out["security"] != "wpa2-wpa3" {
		t.Errorf("body = %v", out)
	}
	after, _ := st.Audit.List(context.Background(), 50)
	if len(after) != len(before)+1 || after[0].Action != "network.ssid.share" {
		t.Fatalf("revealing must write exactly one audit row: %+v", after)
	}
	if strings.Contains(after[0].Detail, "amber-cedar-harbour-maple-42") {
		t.Error("the audit row must never carry the Wi-Fi password")
	}
}

// TestSSIDShareAuditDetailClipsALongKey is fix round 1, minor 4: {key} comes
// straight from the URL path with no length limit of its own, so an audit
// detail built from it unbounded lets whoever controls the URL write
// whatever they like into the activity log.
func TestSSIDShareAuditDetailClipsALongKey(t *testing.T) {
	longKey := strings.Repeat("x", 200)
	rec := &fakeReconciler{ssidShare: reconcile.SSIDShare{Key: longKey, Name: "Amberwall",
		Security: "wpa2-wpa3", Passphrase: "amber-cedar-harbour-maple-42"}}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, _ := doJSON(t, c, "GET", ts.URL+"/api/v1/network/ssids/"+longKey+"/share?reveal=1", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("share = %d", resp.StatusCode)
	}
	rows, _ := st.Audit.List(context.Background(), 5)
	if len(rows) == 0 {
		t.Fatal("no audit row was written")
	}
	if want := "ssid=" + strings.Repeat("x", 64); rows[0].Detail != want {
		t.Errorf("detail = %q, want the key clipped to %q", rows[0].Detail, want)
	}
}

func TestSSIDShareWithAnUnknownKeyMapsLikeEveryOtherReconcileRoute(t *testing.T) {
	rec := &fakeReconciler{ssidShareErr: fmt.Errorf("%w: there is no Wi-Fi network called %q", reconcile.ErrInvalidIntent, "nope")}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "GET", ts.URL+"/api/v1/network/ssids/nope/share", "")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("share = %d %v", resp.StatusCode, out)
	}
	if msg, _ := out["error"].(string); strings.Contains(msg, "reconcile:") {
		t.Errorf("error = %q, want the package prefix stripped", msg)
	}
}

func TestNetworkViewIsServed(t *testing.T) {
	view := reconcile.NetworkView{Pending: true}
	view.WAN.Interface, view.WAN.Type = "ether1", "dhcp"
	view.SSIDs = []reconcile.SSIDSummary{{Key: "guest", Name: "MyHome-Guest", NetworkKind: "guest", Guest: true, Enabled: true}}
	rec := &fakeReconciler{network: view}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "GET", ts.URL+"/api/v1/network", "")
	if resp.StatusCode != http.StatusOK || out["pending"] != true {
		t.Fatalf("network = %d %v", resp.StatusCode, out)
	}
	ssids := out["ssids"].([]any)
	if len(ssids) != 1 || ssids[0].(map[string]any)["guest"] != true {
		t.Errorf("ssids = %v", ssids)
	}
}

// TestNetworkPatchErrorsMapLikeEveryOtherReconcileRoute is fix round 1, item
// 1: handleNetworkPatch used to write every PatchNetwork error as a bare 400
// with err.Error(), so an unmanaged router leaked a 400 with the raw
// "reconcile: this router is not managed..." sentinel text instead of the
// 409 plain sentence its sibling GET (and every other reconcile-backed
// handler) already gives via reconcileError. PatchNetwork must now wrap its
// own validation failures with reconcile.ErrInvalidIntent so they still map
// to 400 once every error — not just some — goes through reconcileError.
func TestNetworkPatchErrorsMapLikeEveryOtherReconcileRoute(t *testing.T) {
	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantPrefix string
		wantSub    string
	}{
		{"an unmanaged router", reconcile.ErrNotManaged, http.StatusConflict, "this router", ""},
		{"a too-short passphrase",
			fmt.Errorf("%w: %w", reconcile.ErrInvalidIntent, &intent.Refusal{Problems: []intent.Problem{{
				Path: "wifi.ssids[home].passphrase", Rule: "wifi-password-length",
				Message: "The Wi-Fi password for 'MyHome' must be 8 to 63 characters."}}}),
			http.StatusBadRequest, "The Wi-Fi password", "8 to 63 characters"},
		{"a guest-only refusal",
			fmt.Errorf("%w: only a guest Wi-Fi network can be switched off here", reconcile.ErrInvalidIntent),
			http.StatusBadRequest, "", "guest"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := &fakeReconciler{patchErr: c.err}
			ts, cl, _ := testServerWithReconciler(t, rec)
			setupAndLogin(t, cl, ts.URL)
			resp, out := doJSON(t, cl, "PATCH", ts.URL+"/api/v1/network", `{"ssid":{"key":"home","passphrase":"short"}}`)
			if resp.StatusCode != c.wantStatus {
				t.Fatalf("status = %d, want %d (body = %v)", resp.StatusCode, c.wantStatus, out)
			}
			msg, _ := out["error"].(string)
			if strings.Contains(msg, "reconcile:") {
				t.Errorf("error message leaked the package prefix: %q", msg)
			}
			if c.wantPrefix != "" && !strings.HasPrefix(msg, c.wantPrefix) {
				t.Errorf("error message = %q, want it to start with %q", msg, c.wantPrefix)
			}
			if c.wantSub != "" && !strings.Contains(msg, c.wantSub) {
				t.Errorf("error message = %q, want it to contain %q", msg, c.wantSub)
			}
		})
	}
}

func TestPatchNetworkAcceptsEachSectionAndAuditsFieldNamesOnly(t *testing.T) {
	for _, tc := range []struct{ name, body, wantDetail string }{
		{"wan", `{"wan":{"type":"static","address":"203.0.113.7/24"}}`, "section=wan fields=[address,type]"},
		{"network", `{"network":{"key":"guest","leaseTime":"2h"}}`, "section=network key=guest fields=[leaseTime]"},
		{"radio", `{"radio":{"band":"5g","channel":"5180"}}`, "section=radio band=5g fields=[channel]"},
		{"ssid", `{"ssid":{"key":"home","passphrase":"a-new-secret"}}`, "section=ssid key=home fields=[passphrase]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &fakeReconciler{}
			ts, c, st := testServerWithReconciler(t, rec)
			setupAndLogin(t, c, ts.URL)
			if resp, out := doJSON(t, c, "PATCH", ts.URL+"/api/v1/network", tc.body); resp.StatusCode != http.StatusOK {
				t.Fatalf("patch = %d %v", resp.StatusCode, out)
			}
			rows, _ := st.Audit.List(context.Background(), 10)
			if rows[0].Detail != tc.wantDetail {
				t.Fatalf("detail = %q, want %q", rows[0].Detail, tc.wantDetail)
			}
			// Field names, never values: an audit log full of Wi-Fi passwords
			// is a second copy of every secret in the product.
			if strings.Contains(rows[0].Detail, "a-new-secret") || strings.Contains(rows[0].Detail, "203.0.113.7") {
				t.Fatal("the audit detail must record which fields changed, never their values")
			}
		})
	}
}

func TestPatchNetworkWithNothingToChangeIs400(t *testing.T) {
	rec := &fakeReconciler{patchErr: reconcile.ErrNothingToChange}
	ts, c, _ := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "PATCH", ts.URL+"/api/v1/network", `{}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("= %d", resp.StatusCode)
	}
	if out["error"] != "There's nothing new to save." {
		t.Errorf("error = %v", out["error"])
	}
}

// TestPatchNetworkTreatsAnExplicitNullAsAbsent is fix round 1, Critical:
// "changed" was decided by which raw keys are present, not by their decoded
// value, so a serializer that sends null for a field its form never touched
// audited that field anyway, and a section sent as null shadowed the section
// actually present (the loop stopped at the first raw key, null or not).
// Both changedFields' field scan and patchDetail's section scan must treat a
// literal null the same as absent — exactly how every apply*Patch in
// reconcile already treats a nil pointer as "not sent".
func TestPatchNetworkTreatsAnExplicitNullAsAbsent(t *testing.T) {
	for _, tc := range []struct{ name, body, wantDetail string }{
		{"a null field within the right section",
			`{"ssid":{"key":"home","name":null,"passphrase":"abc"}}`,
			"section=ssid key=home fields=[passphrase]"},
		{"a null section must not shadow the real one",
			`{"wan":null,"network":{"key":"guest","leaseTime":"2h"}}`,
			"section=network key=guest fields=[leaseTime]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &fakeReconciler{}
			ts, c, st := testServerWithReconciler(t, rec)
			setupAndLogin(t, c, ts.URL)
			if resp, out := doJSON(t, c, "PATCH", ts.URL+"/api/v1/network", tc.body); resp.StatusCode != http.StatusOK {
				t.Fatalf("patch = %d %v", resp.StatusCode, out)
			}
			rows, _ := st.Audit.List(context.Background(), 10)
			if rows[0].Detail != tc.wantDetail {
				t.Fatalf("detail = %q, want %q", rows[0].Detail, tc.wantDetail)
			}
		})
	}
}

// TestPatchNetworkUnreadableBodyIsNotAudited is fix round 1, Important: the
// second-decode branch (JSON that parses but does not fit the sectioned
// shape, e.g. a section sent as a string instead of an object) and outright
// unparsable JSON both had zero coverage, and neither must write an audit
// row — nothing changed, so there is nothing to record.
func TestPatchNetworkUnreadableBodyIsNotAudited(t *testing.T) {
	for _, tc := range []struct{ name, body, wantSub string }{
		{"a section shaped wrong", `{"wan":"oops"}`, "that is not a change this can read"},
		{"not json at all", `not json`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &fakeReconciler{}
			ts, c, st := testServerWithReconciler(t, rec)
			setupAndLogin(t, c, ts.URL)
			before, _ := st.Audit.List(context.Background(), 50)
			resp, out := doJSON(t, c, "PATCH", ts.URL+"/api/v1/network", tc.body)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (body = %v)", resp.StatusCode, out)
			}
			if tc.wantSub != "" {
				if msg, _ := out["error"].(string); !strings.Contains(msg, tc.wantSub) {
					t.Errorf("error = %q, want it to contain %q", msg, tc.wantSub)
				}
			}
			after, _ := st.Audit.List(context.Background(), 50)
			if len(after) != len(before) {
				t.Fatalf("an unreadable body must never write an audit row: before=%+v after=%+v", before, after)
			}
		})
	}
}

// TestPatchNetworkWithAnUnknownSectionNamesItAndDoesNotAudit is ruling R51: a
// typo such as "ssids" used to be silently dropped by the marshal/unmarshal
// round trip (Go ignores unknown JSON fields by default) and read back as
// "nothing to change" with no hint why. The raw-map decode already sees
// every top-level key, so an unknown one is now a 400 that names it, and —
// like every other refusal here — writes no audit row.
func TestPatchNetworkWithAnUnknownSectionNamesItAndDoesNotAudit(t *testing.T) {
	rec := &fakeReconciler{}
	ts, c, st := testServerWithReconciler(t, rec)
	setupAndLogin(t, c, ts.URL)
	before, _ := st.Audit.List(context.Background(), 50)
	resp, out := doJSON(t, c, "PATCH", ts.URL+"/api/v1/network", `{"ssids":{"key":"home"}}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (body = %v)", resp.StatusCode, out)
	}
	if msg, _ := out["error"].(string); !strings.Contains(msg, "ssids") {
		t.Errorf("error = %q, want it to name the unknown section", msg)
	}
	after, _ := st.Audit.List(context.Background(), 50)
	if len(after) != len(before) {
		t.Fatalf("an unknown section must never write an audit row: before=%+v after=%+v", before, after)
	}
}
