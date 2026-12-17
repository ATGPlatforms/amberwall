package reconcile

import (
	"context"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// ruleWith is one Amberwall filter row, keyed rule:x, with extra properties.
func ruleWith(extra map[string]string) *render.ResourceSet {
	props := map[string]string{"chain": "forward", "action": "drop"}
	maps.Copy(props, extra)
	return &render.ResourceSet{Objects: []render.Object{
		{Menu: "/ip/firewall/filter", Op: "add", Key: "rule:x", Props: props},
	}}
}

// setOnlyConfig is a Wi-Fi configuration row the set only ever sets: Diff
// cannot add it, so it reaches the projection and missing-row branches.
func setOnlyConfig(extra map[string]string) *render.ResourceSet {
	props := map[string]string{"ssid": "home"}
	maps.Copy(props, extra)
	return &render.ResourceSet{Objects: []render.Object{
		{Menu: "/interface/wifi/configuration", Op: "set", Key: "wifi:cfg:x", Target: "cfg-x", Props: props},
	}}
}

// liveRule is ruleWith's row as a router reports it, with props laid over it.
// A value of "-" removes the property from the row.
func liveRule(t *testing.T, props map[string]string) Live {
	t.Helper()
	live := liveOf(t, ruleWith(nil))
	st := mustMenu(t, &live, "/ip/firewall/filter")
	for k, v := range props {
		if v == "-" {
			delete(st.Rows[0].Props, k)
			continue
		}
		st.Rows[0].Props[k] = v
	}
	setLiveMenu(&live, st)
	return live
}

// checkNoMarker fails t if v, as JSON, carries the not-set marker: people read
// a plan's report and its changes, and the marker is not a value.
func checkNoMarker(t *testing.T, what string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(b); strings.Contains(s, `\u001f`) || strings.Contains(s, "aw:not-set") {
		t.Errorf("%s carries the not-set marker: %s", what, s)
	}
}

// setRecorder keeps a copy of every Set's properties: the Fake records only
// "set <path> <id>", and these tests must see exactly what was sent.
type setRecorder struct {
	*routeros.Fake
	sets []map[string]string
}

func (r *setRecorder) Set(ctx context.Context, path, id string, props map[string]string) error {
	r.sets = append(r.sets, maps.Clone(props))
	return r.Fake.Set(ctx, path, id, props)
}

// clearTime is the op every clear test builds: a set that gives rule:x an
// address and takes its time off.
func clearTime() Op {
	return Op{Kind: OpSet, Menu: "/ip/firewall/filter", Path: "ip/firewall/filter", Ref: "aw:rule:x", ID: "*7",
		Props: map[string]string{"dst-address": "203.0.113.9", "time": render.NotSet}}
}

func TestNotSetAgainstAbsentIsConverged(t *testing.T) {
	set := ruleWith(map[string]string{"time": render.NotSet})
	live := liveOf(t, set)
	if v, ok := mustMenu(t, &live, "/ip/firewall/filter").Rows[0].Props["time"]; ok {
		t.Errorf("the projected row carries time=%q: a property that must not be set reads as absent", v)
	}
	plan := Diff(live, set, Options{Previous: set})
	for _, op := range plan.Ops {
		t.Errorf("unexpected operation: %s", op.Line())
	}
	for _, d := range plan.Drift {
		t.Errorf("unexpected drift: %s %s", d.Kind, d.Ident())
	}
	checkNoMarker(t, "the plan", plan)
}

func TestNotSetAgainstAPresentValueIsAChange(t *testing.T) {
	set := ruleWith(map[string]string{"time": render.NotSet})
	plan := Diff(liveRule(t, map[string]string{"time": "9h-17h,mon"}), set, Options{Previous: set})
	if len(plan.Ops) != 1 {
		t.Fatalf("want exactly one operation, got %d: %+v", len(plan.Ops), plan.Ops)
	}
	op := plan.Ops[0]
	if op.Kind != OpSet || op.Ref != "aw:rule:x" {
		t.Errorf("op = %s, want a set on aw:rule:x", op.Line())
	}
	if want := map[string]string{"time": render.NotSet}; !reflect.DeepEqual(op.Props, want) {
		t.Errorf("Props = %q, want %q", op.Props, want)
	}
	if want := map[string]string{"time": "9h-17h,mon"}; !reflect.DeepEqual(op.Prev, want) {
		t.Errorf("Prev = %q, want %q", op.Prev, want)
	}
}

// TestNotSetAgainstAPresentEmptyValueIsAChange is spec §3.2's "even an empty
// value": a row that reads time="" still carries the property, so the clear
// tests presence, not value.
func TestNotSetAgainstAPresentEmptyValueIsAChange(t *testing.T) {
	set := ruleWith(map[string]string{"time": render.NotSet})
	plan := Diff(liveRule(t, map[string]string{"time": ""}), set, Options{Previous: set})
	if len(plan.Ops) != 1 || plan.Ops[0].Kind != OpSet ||
		!reflect.DeepEqual(plan.Ops[0].Props, map[string]string{"time": render.NotSet}) {
		t.Fatalf("want exactly one set of time to NotSet, got %+v", plan.Ops)
	}
}

func TestAddLeavesNotSetOut(t *testing.T) {
	live := liveOf(t, &render.ResourceSet{})
	plan := Diff(live, ruleWith(map[string]string{"time": render.NotSet}), Options{})
	adds := opsOf(plan, OpAdd)
	if len(adds) != 1 {
		t.Fatalf("want exactly one add, got %+v", plan.Ops)
	}
	props := adds[0].Props
	if _, ok := props["time"]; ok {
		t.Errorf("the add carries time=%q: a row being created has nothing to clear", props["time"])
	}
	for _, k := range []string{"chain", "action", "comment"} {
		if _, ok := props[k]; !ok {
			t.Errorf("the add lost %s: %q", k, props)
		}
	}
	checkNoMarker(t, "the plan", plan)
}

func TestProjectionSetLeavesNotSetOut(t *testing.T) {
	plan := Diff(LiveFromRendered(&render.ResourceSet{}, "b"), setOnlyConfig(map[string]string{"tx-power": render.NotSet}),
		Options{Projection: true})
	if len(plan.Ops) != 1 || plan.Ops[0].Kind != OpSet {
		t.Fatalf("want exactly one set, got %+v", plan.Ops)
	}
	if want := map[string]string{"comment": "aw:wifi:cfg:x", "ssid": "home"}; !reflect.DeepEqual(plan.Ops[0].Props, want) {
		t.Errorf("Props = %q, want %q: the older side never configured the row, so there is nothing to clear",
			plan.Ops[0].Props, want)
	}
	checkNoMarker(t, "the plan", plan)
}

func TestDriftMissingShowsAClearAsEmpty(t *testing.T) {
	set := setOnlyConfig(map[string]string{"tx-power": render.NotSet})
	plan := Diff(LiveFromRendered(&render.ResourceSet{}, "b"), set, Options{Previous: set})
	if len(plan.Drift) != 1 || plan.Drift[0].Kind != DriftMissing {
		t.Fatalf("want exactly one missing-row drift item, got %+v", plan.Drift)
	}
	item := plan.Drift[0]
	if want := map[string]string{"comment": "aw:wifi:cfg:x", "ssid": "home", "tx-power": ""}; !reflect.DeepEqual(item.Want, want) {
		t.Errorf("Want = %q, want %q", item.Want, want)
	}
	m, _ := render.MenuFor("/interface/wifi/configuration")
	if want := Fingerprint(m, map[string]string{"comment": "aw:wifi:cfg:x", "ssid": "home"}); item.Fingerprint != want {
		t.Errorf("Fingerprint = %s, want %s, the row's fingerprint without the clear", item.Fingerprint, want)
	}
	checkNoMarker(t, "the drift item", item)
}

func TestDriftReportsAHandSetValueOnAClearedProperty(t *testing.T) {
	set := ruleWith(map[string]string{"time": render.NotSet})
	plan := Diff(liveRule(t, map[string]string{"time": "9h-17h,mon"}), set, Options{Previous: set})
	if len(plan.Drift) != 1 || plan.Drift[0].Kind != DriftChanged {
		t.Fatalf("want exactly one changed-row drift item, got %+v", plan.Drift)
	}
	item := plan.Drift[0]
	if want := map[string]string{"time": "9h-17h,mon"}; !reflect.DeepEqual(item.Live, want) {
		t.Errorf("Live = %q, want %q", item.Live, want)
	}
	if want := map[string]string{"time": ""}; !reflect.DeepEqual(item.Want, want) {
		t.Errorf("Want = %q, want %q", item.Want, want)
	}
	if len(plan.Ops) != 1 || plan.Ops[0].Props["time"] != render.NotSet {
		t.Errorf("want the one set that clears it beside the report, got %+v", plan.Ops)
	}
	checkNoMarker(t, "the drift item", item)

	if plan := Diff(liveOf(t, set), set, Options{Previous: set}); len(plan.Drift) != 0 {
		t.Errorf("with time absent, want no drift, got %+v", plan.Drift)
	}
}

func TestFingerprintLeavesNotSetOut(t *testing.T) {
	m, _ := render.MenuFor("/ip/firewall/filter")
	if !slices.Contains(m.Props, "time") {
		t.Fatal("the filter menu no longer reads time, so this test would pass for the wrong reason")
	}
	with := Fingerprint(m, map[string]string{"chain": "forward", "time": render.NotSet})
	if without := Fingerprint(m, map[string]string{"chain": "forward"}); with != without {
		t.Errorf("a cleared time moved the fingerprint: %s, want %s", with, without)
	}
}

// TestLiveFromRenderedLetsALaterClearWin: two objects for one row, an add
// with a time and a later set that clears it. desiredMenu merges in object
// order, so the clear wins there too, and the set is converged with its own
// projection.
func TestLiveFromRenderedLetsALaterClearWin(t *testing.T) {
	set := &render.ResourceSet{Objects: []render.Object{
		{Menu: "/ip/firewall/filter", Op: "add", Key: "rule:x",
			Props: map[string]string{"chain": "forward", "action": "drop", "time": "9h-17h"}},
		{Menu: "/ip/firewall/filter", Op: "set", Key: "rule:x", Props: map[string]string{"time": render.NotSet}},
	}}
	live := liveOf(t, set)
	rows := mustMenu(t, &live, "/ip/firewall/filter").Rows
	if len(rows) != 1 {
		t.Fatalf("want the two objects as one row, got %d", len(rows))
	}
	if v, ok := rows[0].Props["time"]; ok {
		t.Errorf("the projected row carries time=%q: the later clear must win", v)
	}
	if plan := Diff(live, set, Options{Previous: set}); plan.OpCount() != 0 || len(plan.Drift) != 0 {
		t.Errorf("the set is not converged with its own projection: %+v, drift %+v", plan.Ops, plan.Drift)
	}
}

func TestOpLineShowsAClearAsAnUnset(t *testing.T) {
	op := Op{Kind: OpSet, Menu: "/ip/firewall/filter", Ref: "aw:rule:x",
		Props: map[string]string{"dst-address": "203.0.113.9", "time": render.NotSet}}
	if got, want := op.Line(), "/ip/firewall/filter set aw:rule:x dst-address=203.0.113.9 !time"; got != want {
		t.Errorf("Line() = %q, want %q", got, want)
	}
}

func TestChangesMarkAClear(t *testing.T) {
	op := clearTime()
	op.Prev = map[string]string{"time": "9h-17h"}
	want := []Change{
		{Op: 0, Menu: "/ip/firewall/filter", Key: "aw:rule:x", Prop: "dst-address", To: "203.0.113.9"},
		{Op: 0, Menu: "/ip/firewall/filter", Key: "aw:rule:x", Prop: "time", From: "9h-17h", To: "", Cleared: true},
	}
	if got := changesOf(Plan{Ops: []Op{op}}); !reflect.DeepEqual(got, want) {
		t.Errorf("changes = %+v, want %+v", got, want)
	}

	// Live was present and empty, so there is no previous value to show; the
	// op still runs, so the review still names the clear.
	op.Prev = nil
	got := changesOf(Plan{Ops: []Op{op}})
	cleared := Change{Op: 0, Menu: "/ip/firewall/filter", Key: "aw:rule:x", Prop: "time", Cleared: true}
	if len(got) != 2 || got[1] != cleared {
		t.Fatalf("changes = %+v, want the cleared %+v last", got, cleared)
	}
	checkNoMarker(t, "the changes", got)
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var raw []map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	if raw[1]["cleared"] != true || raw[1]["to"] != "" {
		t.Errorf("the clear's JSON is %v, want \"cleared\":true and \"to\":\"\"", raw[1])
	}
	if _, ok := raw[0]["cleared"]; ok {
		t.Errorf("an ordinary change's JSON carries a cleared key: %v", raw[0])
	}
}

func TestExecOpSendsAClearInsideItsSet(t *testing.T) {
	rec := &setRecorder{Fake: routeros.NewFake()}
	rec.Tables["ip/firewall/filter"] = []routeros.Object{
		{".id": "*7", "comment": "aw:rule:x", "chain": "forward", "time": "9h-17h"}}
	if err := execOp(context.Background(), rec, clearTime(), map[string]string{}, nil); err != nil {
		t.Fatal(err)
	}
	if want := []map[string]string{{"dst-address": "203.0.113.9", "!time": ""}}; !reflect.DeepEqual(rec.sets, want) {
		t.Errorf("sets sent = %q, want exactly %q: one PATCH carries the value and the clear", rec.sets, want)
	}
	want := routeros.Object{".id": "*7", "comment": "aw:rule:x", "chain": "forward", "dst-address": "203.0.113.9"}
	if got := rec.Tables["ip/firewall/filter"][0]; !reflect.DeepEqual(got, want) {
		t.Errorf("row = %v, want %v", got, want)
	}
}

func TestWholeSetOpsLeaveNotSetOut(t *testing.T) {
	var adds []Op
	for _, op := range opsForWholeSet(ruleWith(map[string]string{"time": render.NotSet})) {
		if op.Menu == "/ip/firewall/filter" {
			adds = append(adds, op)
		}
	}
	if len(adds) != 1 {
		t.Fatalf("want the one filter add, got %+v", adds)
	}
	if v, ok := adds[0].Props["time"]; ok {
		t.Errorf("the whole-set add carries time=%q", v)
	}
	checkNoMarker(t, "the whole-set ops", adds)
}
