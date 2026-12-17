package api

import (
	"context"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/takeover"
)

// TestRestoreSavedRestoresAndIsAudited is M5c spec §3.9's "Restore your saved
// settings" at the API: POST /takeover/restore-saved, with no body, reaches
// the job as the signed-in user and answers the set-up it leaves. The audit
// row names the state the job moved to, and nothing from inside the settings.
func TestRestoreSavedRestoresAndIsAudited(t *testing.T) {
	tk := &fakeTakeover{status: takeover.Status{Active: true, State: takeover.StateConfigured,
		Intent: "schemaVersion: 2\n"}}
	ts, c, st := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover/restore-saved", "")
	if resp.StatusCode != http.StatusOK || out["state"] != "configured" {
		t.Fatalf("restore-saved = %d %v, want 200 and the set-up, configured", resp.StatusCode, out)
	}
	if tk.restoredBy != "ajay" {
		t.Errorf("the restore reached the job as %q, want the signed-in user", tk.restoredBy)
	}
	rows, err := st.Audit.List(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 || rows[0].Action != "takeover.restore_saved" || rows[0].Detail != "state=configured" {
		t.Fatalf("audit = %+v, want takeover.restore_saved with state=configured", rows)
	}
}

// TestRestoreSavedThatCannotRunIsAConflict: the restore's refusal (spec §3.9)
// answers 409 in the household's words, with no package prefix, and nothing
// is audited as a restore.
func TestRestoreSavedThatCannotRunIsAConflict(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{takeover.ErrNoSavedSettings, "there are no saved settings to restore"},
	} {
		tk := &fakeTakeover{restoreErr: tc.err}
		ts, c, st := testServerWithTakeover(t, tk)
		setupAndLogin(t, c, ts.URL)
		resp, out := doJSON(t, c, "POST", ts.URL+"/api/v1/takeover/restore-saved", "")
		if resp.StatusCode != http.StatusConflict || out["error"] != tc.want {
			t.Errorf("restore-saved refused with %q = %d %v, want 409 and %q", tc.err, resp.StatusCode, out, tc.want)
		}
		rows, err := st.Audit.List(context.Background(), 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			if row.Action == "takeover.restore_saved" {
				t.Errorf("a refused restore was audited as one that ran: %+v", row)
			}
		}
	}
}

// TestTheSetUpCarriesTheOfferAndTheProblemsByName pins the two fields a
// set-up gained (spec §3.9) by the names the wizard reads: restore, the
// first screen's offer, and problems, what doesn't fit this router, each a
// path and a sentence and nothing more. A real set-up never carries both at
// once; this one does so that one read pins both.
func TestTheSetUpCarriesTheOfferAndTheProblemsByName(t *testing.T) {
	tk := &fakeTakeover{status: takeover.Status{Active: true, State: takeover.StateConfigured,
		Restore: &takeover.RestoreOffer{Version: 7, SavedAt: time.Date(2026, 8, 28, 19, 30, 0, 0, time.UTC),
			Left: []string{"Amberwall won't come back on 5 GHz: this router has no 5 GHz radio."}},
		Problems: []takeover.Problem{{Path: "networks[main].ports[ether5]",
			Message: "This router has no port called 'ether5', so no network can use it."}}}}
	ts, c, _ := testServerWithTakeover(t, tk)
	setupAndLogin(t, c, ts.URL)
	resp, out := doJSON(t, c, "GET", ts.URL+"/api/v1/takeover", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("takeover = %d %v", resp.StatusCode, out)
	}
	restore, _ := out["restore"].(map[string]any)
	if restore["version"] != float64(7) || restore["savedAt"] != "2026-08-28T19:30:00Z" ||
		!reflect.DeepEqual(restore["left"], []any{"Amberwall won't come back on 5 GHz: this router has no 5 GHz radio."}) {
		t.Errorf("restore = %v, want version 7, savedAt 2026-08-28T19:30:00Z, the left-out sentence", out["restore"])
	}
	problems, _ := out["problems"].([]any)
	if len(problems) != 1 {
		t.Fatalf("problems = %v, want the one problem", out["problems"])
	}
	first, _ := problems[0].(map[string]any)
	if len(first) != 2 || first["path"] != "networks[main].ports[ether5]" ||
		first["message"] != "This router has no port called 'ether5', so no network can use it." {
		t.Errorf("problem = %v, want exactly its path and its sentence", problems[0])
	}
}
