package reconcile

import (
	"context"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// TestRecordTakeoverWithdrawsTheRestoreOffer is M5c spec §3.9's "When the
// offer goes": a take-over that completes clears render.restore_version,
// whichever settings it set the router up with, so a later take-over offers
// nothing until the next Disconnect keeps a version again.
func TestRecordTakeoverWithdrawsTheRestoreOffer(t *testing.T) {
	ctx := context.Background()
	m, st := testManager(t, routeros.NewFake())
	if err := st.Settings.Set(ctx, "render.restore_version", "5"); err != nil {
		t.Fatal(err)
	}
	doc := loadDoc(t, "hap-ax3-home.yaml")
	if _, err := m.RecordTakeover(ctx, "ajay", TakeoverRecord{Doc: doc, Set: mustRender(t, doc)}); err != nil {
		t.Fatal(err)
	}
	if v, ok, err := st.Settings.Get(ctx, "render.restore_version"); err != nil || ok {
		t.Errorf("render.restore_version = %q ok=%v err=%v after the take-over, want it gone", v, ok, err)
	}
}
