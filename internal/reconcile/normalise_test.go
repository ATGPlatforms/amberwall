package reconcile

import (
	"bytes"
	"context"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// TestStartingUpChangesNoStoredBytes pins spec §2.2: normalisation "changes
// no stored bytes until the next write". The daemon reads the current
// version twice as it starts (cmd/amberwalld/serve.go). CurrentIntent hands
// its document to the feeds service, and Run asks first whether the version
// is older, and checks the router straight away if it is. Both read it
// through currentDoc, whose Load normalises. The version stored here holds a
// fractional power, which Load reads as its whole part. It recorded no
// inputs, so it is older, and Run's check at startup runs too. After both
// reads the version still holds the bytes it was stored with, and no version
// was added.
func TestStartingUpChangesNoStoredBytes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m, st, _ := adoptedManager(t)
	adopted := currentVersion(t, st, "adopt")
	doc, err := intent.Load(adopted.Intent)
	if err != nil {
		t.Fatal(err)
	}
	r := doc.Wifi.Radios["5g"]
	r.TxPower = "17.5"
	doc.Wifi.Radios["5g"] = r
	raw, err := doc.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	v := storeVersionLike(t, st, adopted, func(nv *store.NewVersion) {
		nv.Intent = raw
		nv.Inputs = nil
	})
	before, err := st.Versions.List(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}

	// The manager reads the power as its whole part, so saving what it read
	// would change the stored bytes.
	read := m.CurrentIntent(ctx)
	if read == nil {
		t.Fatal("the current version could not be read")
	}
	norm, err := read.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(norm, raw) {
		t.Fatalf("the manager read a power of %q, as stored: Load normalised nothing, so the test proves nothing",
			read.Wifi.Radios["5g"].TxPower)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.Run(ctx)
	}()
	t.Cleanup(func() { cancel(); <-done })
	if rep, ok := firstEvent(t, m, "drift").Data.(DriftReport); !ok || rep.Error != "" {
		t.Fatalf("Run's check at startup did not finish: %+v", rep)
	}
	cancel()
	<-done

	got, ok, err := st.Versions.Get(context.Background(), v.ID)
	if err != nil || !ok {
		t.Fatalf("version %d = %v %v", v.ID, ok, err)
	}
	if !bytes.Equal(got.Intent, raw) {
		t.Errorf("starting up rewrote version %d's stored document:\n got %s\nwant %s", v.ID, got.Intent, raw)
	}
	after, err := st.Versions.List(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(before, after); diff != "" {
		t.Errorf("starting up changed the versions (-before +after):\n%s", diff)
	}
}
