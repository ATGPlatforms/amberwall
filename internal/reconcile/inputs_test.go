package reconcile

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// recordedInputs is what v recorded, failing the test when it recorded none.
func recordedInputs(t *testing.T, v store.Version) render.Inputs {
	t.Helper()
	in, err := inputsOf(v)
	if err != nil {
		t.Fatalf("version %d (%s): %v", v.ID, v.Source, err)
	}
	if in == nil {
		t.Fatalf("version %d (%s) recorded no inputs: every path that records a version records them (spec §6.1)",
			v.ID, v.Source)
	}
	return *in
}

// reRendersItsOwnSet renders v's choices again from the inputs v recorded,
// with the secrets paramsFor reads today, and compares the result with v's
// stored set: what the leftovers pass does to decide whether v is older. A
// version whose inputs are not the ones its set was rendered with fails here.
func reRendersItsOwnSet(t *testing.T, m *Manager, v store.Version) {
	t.Helper()
	ctx := context.Background()
	in := recordedInputs(t, v)
	doc, err := intent.Load(v.Intent)
	if err != nil {
		t.Fatal(err)
	}
	p, err := m.paramsFor(ctx, doc)
	if err != nil {
		t.Fatal(err)
	}
	set, err := render.Render(doc, in.Params(p.AmberwallPassword, p.AdminPassword))
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(v.Rendered) {
		t.Errorf("version %d (%s): the inputs it recorded, %+v, do not render its stored set again", v.ID, v.Source, in)
	}
}

// moveHost is the Amberwall host changing address between two versions, the
// one input that changes in a way every rendered set shows: the management
// list carries it.
func moveHost(t *testing.T, st *store.Store) {
	t.Helper()
	if err := st.Settings.Set(context.Background(), SettingHostIP, "192.168.88.20"); err != nil {
		t.Fatal(err)
	}
}

// maintain runs one audit fix through StartMaintenance and waits for it.
// /system/logging/action is a menu the differ never manages, so the fake
// router has no table for it until something writes one.
func maintain(t *testing.T, m *Manager, f *routeros.Fake) {
	t.Helper()
	f.Tables["system/logging/action"] = []routeros.Object{{".id": "*99", "name": "awremote", "remote": "10.0.0.1"}}
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	ops := []Op{{Kind: OpSet, Menu: "/system/logging/action", Path: "system/logging/action",
		Ref: "name:awremote", ID: "*99", Props: map[string]string{"remote": "192.168.88.20"}}}
	if err := m.StartMaintenance(context.Background(), "ajay", ops, []string{"Told the router where to send its log again"}); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("maintenance = %+v", state.Result)
	}
}

func currentVersion(t *testing.T, st *store.Store, source string) store.Version {
	t.Helper()
	v, ok, err := st.Versions.Current(context.Background())
	if err != nil || !ok {
		t.Fatalf("current version = %v %v", ok, err)
	}
	if v.Source != source {
		t.Fatalf("current version %d is a %q, want %q", v.ID, v.Source, source)
	}
	return v
}

func TestAnAdoptionRecordsItsInputs(t *testing.T) {
	m, st, _ := managedManager(t) // adopts a converged router: version 1, no operations
	v := currentVersion(t, st, "adopt")
	want := render.Inputs{HostIP: "192.168.88.10", SyslogPort: 514, SSHPublicKeyFile: "amberwall.pub", CertName: "aw-rest"}
	if got := recordedInputs(t, v); got != want {
		t.Errorf("inputs = %+v, want %+v", got, want)
	}
	reRendersItsOwnSet(t, m, v)
}

// An apply renders the draft afresh, so it records today's inputs, not the
// ones the version before it recorded: the host moved in between.
func TestAnApplyRecordsTheInputsItRenderedWith(t *testing.T) {
	m, st, _ := managedManager(t)
	moveHost(t, st)
	applyDraft(t, m)
	v := currentVersion(t, st, "import")
	if got := recordedInputs(t, v); got.HostIP != "192.168.88.20" {
		t.Errorf("inputs = %+v, want the host's new address: the apply rendered with it", got)
	}
	reRendersItsOwnSet(t, m, v)
}

// An apply that carried the address its review read from the router records
// it twice (launch-safety spec T4): in the version's inputs, so the leftovers
// pass renders the version again as it was applied, and in render.host_ip,
// which every later render falls back to.
func TestAnApplyRecordsTheAddressItsReviewRead(t *testing.T) {
	m, st, _ := managedManager(t)
	answerOwnSession(t, m, "192.168.88.61")
	applyDraft(t, m)
	v := currentVersion(t, st, "import")
	if got := recordedInputs(t, v); got.HostIP != "192.168.88.61" {
		t.Errorf("inputs = %+v, want the address the review read: the apply rendered with it", got)
	}
	reRendersItsOwnSet(t, m, v)
	recordedHostIP(t, st, "192.168.88.61")
}

// A pause renders the current version's choices afresh, like an apply.
func TestAnInstantApplyRecordsTheInputsItRenderedWith(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	moveHost(t, st)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	if err := m.StartInstant(ctx, "ajay", pauseDevice("kids-ipad", true), "pause", "paused Kids iPad"); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	v := currentVersion(t, st, "pause")
	if got := recordedInputs(t, v); got.HostIP != "192.168.88.20" {
		t.Errorf("inputs = %+v, want the host's new address: the pause rendered with it", got)
	}
	reRendersItsOwnSet(t, m, v)
}

// An audit fix records the current version's own set, so it records that
// version's inputs too, not today's. Today's would re-render the set with the
// host's new address, and the leftovers pass would call the move an earlier
// change that never reached the router.
func TestAnAuditFixRecordsTheCurrentVersionsInputs(t *testing.T) {
	m, st, f := managedManager(t)
	before := currentVersion(t, st, "adopt")
	moveHost(t, st)
	maintain(t, m, f)
	v := currentVersion(t, st, "audit-fix")
	if got, want := recordedInputs(t, v), recordedInputs(t, before); got != want {
		t.Errorf("inputs = %+v, want version %d's %+v: an audit fix records that version's set", got, before.ID, want)
	}
	reRendersItsOwnSet(t, m, v)
}

// An audit fix over a version saved before M5b records no inputs either: its
// set is that version's, rendered by an older Amberwall, and inputs from today
// would pass it off as one this Amberwall rendered.
func TestAnAuditFixOverAVersionWithoutInputsRecordsNone(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	cur := currentVersion(t, st, "adopt")
	old, err := st.Versions.Create(ctx, store.NewVersion{At: time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC),
		User: "ajay", Source: "import", State: "applied", LiveHash: cur.LiveHash,
		Intent: cur.Intent, Rendered: cur.Rendered, Ops: []byte("[]")})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Versions.SetCurrent(ctx, old.ID); err != nil {
		t.Fatal(err)
	}
	maintain(t, m, f)
	v := currentVersion(t, st, "audit-fix")
	if in, err := inputsOf(v); err != nil || in != nil {
		t.Errorf("inputs = %+v (%v), want none: version %d recorded none", in, err, old.ID)
	}
}

func TestRecordTakeoverRecordsTheInputsItIsGiven(t *testing.T) {
	ctx := context.Background()
	m, _ := testManager(t, routeros.NewFake())
	doc := loadDoc(t, "hap-ax3-home.yaml")
	in := render.Inputs{HostIP: "10.73.31.204", SyslogPort: 1514, SSHPublicKeyFile: "amberwall.pub", CertName: "aw-rest"}
	v, err := m.RecordTakeover(ctx, "ajay", TakeoverRecord{
		Doc: doc, Set: mustRenderWith(t, doc, in.Params("service-password", "admin-password")), Inputs: in,
		Host: "10.73.31.114", HostIP: in.HostIP, WANInterface: doc.WAN.Interface,
		CertName: in.CertName, SSHKeyFile: in.SSHPublicKeyFile,
		ServicePassword: "service-password", AdminPassword: "admin-password",
		SSHPrivateKeyPEM: "-----BEGIN OPENSSH PRIVATE KEY-----\nnot-a-real-key\n-----END OPENSSH PRIVATE KEY-----\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := recordedInputs(t, v); got != in {
		t.Errorf("inputs = %+v, want %+v", got, in)
	}
	reRendersItsOwnSet(t, m, v)
}

func TestInputsOfReadsWhatAVersionRecorded(t *testing.T) {
	if in, err := inputsOf(store.Version{}); err != nil || in != nil {
		t.Errorf("no inputs = %+v (%v), want none", in, err)
	}
	in, err := inputsOf(store.Version{Inputs: json.RawMessage(`{"hostIP":"192.168.88.10","dnsCacheKiB":65536}`)})
	if err != nil || in == nil || *in != (render.Inputs{HostIP: "192.168.88.10", DNSCacheKiB: 65536}) {
		t.Errorf("inputs = %+v (%v)", in, err)
	}
	if _, err := inputsOf(store.Version{ID: 7, Inputs: json.RawMessage(`{"hostIP":`)}); err == nil {
		t.Error("inputs that do not decode must be an error, not none")
	}
}
