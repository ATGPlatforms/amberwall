package reconcile

import (
	"context"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// defaultLogActions are the four log actions RouterOS carries out of the box.
func defaultLogActions() []routeros.Object {
	return []routeros.Object{
		{".id": "*0", "name": "memory", "target": "memory"},
		{".id": "*1", "name": "disk", "target": "disk"},
		{".id": "*2", "name": "echo", "target": "echo"},
		{".id": "*3", "name": "remote", "target": "remote", "remote": "0.0.0.0", "remote-port": "514"},
	}
}

// seedLogAction gives f's router RouterOS's four default log actions and
// Amberwall's own, copied from the action set renders, under the .id *AW.
// edit, when not nil, changes Amberwall's row first. The fake has no table
// for the menu until a test gives it one: Diff never walks it.
func seedLogAction(t *testing.T, f *routeros.Fake, set *render.ResourceSet, edit func(routeros.Object)) {
	t.Helper()
	row := routeros.Object{}
	for _, o := range set.Objects {
		if o.Menu == "/system/logging/action" && o.Props["name"] != "" {
			for k, v := range o.Props {
				row[k] = v
			}
		}
	}
	if len(row) == 0 {
		t.Fatal("the set renders no log action")
	}
	row[".id"] = "*AW"
	if edit != nil {
		edit(row)
	}
	f.Tables["system/logging/action"] = append(defaultLogActions(), row)
}

// logActionOps is the review's operations on the router's log actions, as op lines.
func logActionOps(p Preview) []string {
	var out []string
	for _, op := range p.Ops {
		if strings.HasPrefix(op, "/system/logging/action ") {
			out = append(out, op)
		}
	}
	return out
}

// logActionLines is the review's lines for those operations: the first len(Ops)
// lines pair with Ops.
func logActionLines(p Preview) []Line {
	var out []Line
	for i, op := range p.Ops {
		if strings.HasPrefix(op, "/system/logging/action ") {
			out = append(out, p.Lines[i])
		}
	}
	return out
}

// logActionReadFails answers the log actions' print with err, and every
// other call as the router would.
type logActionReadFails struct {
	routeros.Client
	err error
}

func (c logActionReadFails) Print(ctx context.Context, path string, opts *routeros.PrintOptions) ([]routeros.Object, error) {
	if path == "system/logging/action" {
		return nil, c.err
	}
	return c.Client.Print(ctx, path, opts)
}

// TestAReviewAfterTheAddressChangedPointsTheLogAtTheNewAddress: the review
// gave the management list Amberwall's new address and said it updates the
// router's records of it, but the router's log action is no menu Diff walks,
// so the router went on sending its log to the old address and Amberwall
// heard nothing. The review now compares Amberwall's own action with the one
// the plan renders, and sets what differs. It writes nothing.
func TestAReviewAfterTheAddressChangedPointsTheLogAtTheNewAddress(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t) // adopted with Amberwall at 192.168.88.10
	seedLogAction(t, f, renderFixture(t, "hap-ax3-home.yaml"), nil)
	answerOwnSession(t, m, "192.168.88.61")
	putUnchangedDraft(t, m)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	op := "/system/logging/action set name:awremote remote=192.168.88.61 remote-port=514 src-address=192.168.88.1"
	if diff := cmp.Diff([]string{op}, logActionOps(p)); diff != "" {
		t.Errorf("the log operations (-want +got):\n%s", diff)
	}
	want := []Line{{Kind: "set", Text: "Send the router's log to Amberwall at 192.168.88.61, port 514", Detail: op}}
	if diff := cmp.Diff(want, logActionLines(p)); diff != "" {
		t.Errorf("the review's log lines (-want +got):\n%s", diff)
	}
	if !hasOp(p.Ops, mgmtHostOp("192.168.88.61")) {
		t.Errorf("ops = %q, want the management list's change as well", p.Ops)
	}
	recordedHostIP(t, st, "192.168.88.10")
	if got := rowNamed(f.Tables["system/logging/action"], "awremote")["remote"]; got != "192.168.88.10" {
		t.Errorf("the router's log action names %q, want it untouched by a review", got)
	}
}

// TestAnApplyAfterTheAddressChangedPointsTheLogAtTheNewAddress: the apply
// carries the review's set to the router by .id, leaves RouterOS's own
// actions as they were, and records the new address.
func TestAnApplyAfterTheAddressChangedPointsTheLogAtTheNewAddress(t *testing.T) {
	m, st, f := managedManager(t)
	seedLogAction(t, f, renderFixture(t, "hap-ax3-home.yaml"), nil)
	answerOwnSession(t, m, "192.168.88.61")
	putUnchangedDraft(t, m)
	applyDraft(t, m)
	rows := f.Tables["system/logging/action"]
	if got := rowNamed(rows, "awremote")["remote"]; got != "192.168.88.61" {
		t.Errorf("the router's log action names %q, want 192.168.88.61", got)
	}
	if diff := cmp.Diff(defaultLogActions(), rows[:4]); diff != "" {
		t.Errorf("RouterOS's own log actions (-want +got):\n%s", diff)
	}
	recordedHostIP(t, st, "192.168.88.61")
}

// TestAReviewPointsTheLogAtANewSyslogPort: Amberwall listening on another
// port reaches the router's log action too.
func TestAReviewPointsTheLogAtANewSyslogPort(t *testing.T) {
	m, _, f := managedManager(t)
	seedLogAction(t, f, renderFixture(t, "hap-ax3-home.yaml"), nil) // at 514
	m.cfg.SyslogPort = 5514
	putUnchangedDraft(t, m)
	p, err := m.Preview(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/system/logging/action set name:awremote remote=192.168.88.10 remote-port=5514 src-address=192.168.88.1"}
	if diff := cmp.Diff(want, logActionOps(p)); diff != "" {
		t.Errorf("the log operations (-want +got):\n%s", diff)
	}
	if lines := logActionLines(p); len(lines) != 1 || !strings.HasSuffix(lines[0].Text, ", port 5514") {
		t.Errorf("the review's log lines = %+v, want one ending \", port 5514\"", lines)
	}
}

// TestTheSecurityCheckMovesTheLogToANewSyslogPort: after an upgrade that moves
// the port Amberwall listens on, the router still sends its log to the old
// one. The security check says so and offers Fix this, and Fix this sets the
// router's log action to the new port.
func TestTheSecurityCheckMovesTheLogToANewSyslogPort(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	_ = m.DeleteDraft(ctx)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{} }
	seedLogAction(t, f, renderFixture(t, "hap-ax3-home.yaml"), nil) // at 514
	m.cfg.SyslogPort = 5514
	rep, err := m.Audit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	item := itemOf(rep.Items, "syslog-arriving")
	if item.Reason != "The router sends its log to Amberwall on port 514, but Amberwall expects it on port 5514." || item.FixKind != fixMaintenance {
		t.Fatalf("syslog-arriving = %q with fix %q, want the two ports, and Fix this", item.Reason, item.FixKind)
	}
	if _, err := m.AuditFix(ctx, "ajay", "syslog-arriving"); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	row := rowNamed(f.Tables["system/logging/action"], "awremote")
	if row["remote-port"] != "5514" || row["remote"] != "192.168.88.10" {
		t.Errorf("the router's log action sends to %s port %s, want 192.168.88.10 port 5514", row["remote"], row["remote-port"])
	}
}

// TestARestoreSendsTheLogToTodaysPort: a version records the port its set was
// rendered with, and restoring it renders its choices with today's port, so
// the router's log goes where Amberwall listens now.
func TestARestoreSendsTheLogToTodaysPort(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	seedLogAction(t, f, renderFixture(t, "hap-ax3-home.yaml"), nil) // at 514
	v, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatalf("current version: %v, %v", ok, err)
	}
	if in, err := inputsOf(v); err != nil || in == nil || in.SyslogPort != 514 {
		t.Fatalf("version %d recorded the inputs %+v (%v), want port 514", v.ID, in, err)
	}
	m.cfg.SyslogPort = 5514
	if _, _, err := m.Rollback(ctx, "ajay", v.ID); err != nil {
		t.Fatal(err)
	}
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/system/logging/action set name:awremote remote=192.168.88.10 remote-port=5514 src-address=192.168.88.1"}
	if diff := cmp.Diff(want, logActionOps(p)); diff != "" {
		t.Errorf("the log operations (-want +got):\n%s", diff)
	}
}

// TestTheSecurityCheckAsksWhetherTheLogIsDroppedAsDockers: the manager asks
// the receiver each time the check runs. Lines dropped as Docker's take Fix
// this away from the item that says so, and only from it: a router still
// sending to the old port after an upgrade keeps its Fix this.
func TestTheSecurityCheckAsksWhetherTheLogIsDroppedAsDockers(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	seedLogAction(t, f, renderFixture(t, "hap-ax3-home.yaml"), nil) // at 514
	f.Tables["system/logging"] = []routeros.Object{{"topics": "firewall", "action": "awremote"}}
	m.cfg.LogDroppedAsDocker = func() bool { return true }
	rep, err := m.Audit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	item := itemOf(rep.Items, "syslog-arriving")
	if item.Reason != "The router's log reaches Amberwall from Docker's own address, not the router's. "+
		"Amberwall can't tell those lines from another device pretending to be the router, so it drops them. "+
		"On Docker Desktop, and on rootless Docker as it is set up by default, Amberwall goes without the router's log." || item.FixKind != fixNone {
		t.Fatalf("syslog-arriving = %q with fix %q, want Docker's own address, and no Fix this", item.Reason, item.FixKind)
	}
	m.cfg.SyslogPort = 5514
	if rep, err = m.Audit(ctx); err != nil {
		t.Fatal(err)
	}
	item = itemOf(rep.Items, "syslog-arriving")
	if item.Reason != "The router sends its log to Amberwall on port 514, but Amberwall expects it on port 5514." || item.FixKind != fixMaintenance {
		t.Fatalf("syslog-arriving = %q with fix %q, want the two ports, and Fix this", item.Reason, item.FixKind)
	}
}

// TestAReviewSendsTheLogToItsTarget: the router sees Amberwall's session come
// from 192.168.88.252, while Amberwall's ports are published on 192.168.88.254
// alone. The log goes to .254, the one address it can arrive at, and the
// management list names .252, the address the router sees.
func TestAReviewSendsTheLogToItsTarget(t *testing.T) {
	m, _, f := managedManager(t) // adopted with Amberwall at 192.168.88.10
	seedLogAction(t, f, renderFixture(t, "hap-ax3-home.yaml"), nil)
	m.cfg.SyslogTarget = "192.168.88.254"
	answerOwnSession(t, m, "192.168.88.252")
	putUnchangedDraft(t, m)
	p, err := m.Preview(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	op := "/system/logging/action set name:awremote remote=192.168.88.254 remote-port=514 src-address=192.168.88.1"
	if diff := cmp.Diff([]string{op}, logActionOps(p)); diff != "" {
		t.Errorf("the log operations (-want +got):\n%s", diff)
	}
	want := []Line{{Kind: "set", Text: "Send the router's log to Amberwall at 192.168.88.254, port 514", Detail: op}}
	if diff := cmp.Diff(want, logActionLines(p)); diff != "" {
		t.Errorf("the review's log lines (-want +got):\n%s", diff)
	}
	if !hasOp(p.Ops, mgmtHostOp("192.168.88.252")) {
		t.Errorf("ops = %q, want the management list to name the address the router sees", p.Ops)
	}
}

// TestTheSecurityCheckSendsTheLogToItsTarget: a router whose log action still
// names Amberwall's own address hears so from the security check, and its Fix
// this sends the log to the target. RouterOS's own remote action names
// 0.0.0.0 and sends nothing, so the check names the address Amberwall's
// action holds.
func TestTheSecurityCheckSendsTheLogToItsTarget(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t) // adopted with Amberwall at 192.168.88.10
	_ = m.DeleteDraft(ctx)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{} }
	seedLogAction(t, f, renderFixture(t, "hap-ax3-home.yaml"), nil) // sends to 192.168.88.10
	m.cfg.SyslogTarget = "192.168.88.254"
	rep, err := m.Audit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	item := itemOf(rep.Items, "syslog-arriving")
	if item.Reason != "The router sends its log to 192.168.88.10 rather than to Amberwall." || item.FixKind != fixMaintenance {
		t.Fatalf("syslog-arriving = %q with fix %q, want the address Amberwall's action names, and Fix this", item.Reason, item.FixKind)
	}
	if _, err := m.AuditFix(ctx, "ajay", "syslog-arriving"); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	if got := rowNamed(f.Tables["system/logging/action"], "awremote")["remote"]; got != "192.168.88.254" {
		t.Errorf("the router's log action names %q, want 192.168.88.254", got)
	}
}

// TestAReviewSendsTheLogFromTheRoutersOwnAddress: the action sends from the
// main network's gateway, so an action that names another source, such as
// one left from before the network was renumbered, gets it back.
func TestAReviewSendsTheLogFromTheRoutersOwnAddress(t *testing.T) {
	m, _, f := managedManager(t)
	seedLogAction(t, f, renderFixture(t, "hap-ax3-home.yaml"), func(r routeros.Object) { r["src-address"] = "192.168.77.1" })
	putUnchangedDraft(t, m)
	p, err := m.Preview(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/system/logging/action set name:awremote remote=192.168.88.10 remote-port=514 src-address=192.168.88.1"}
	if diff := cmp.Diff(want, logActionOps(p)); diff != "" {
		t.Errorf("the log operations (-want +got):\n%s", diff)
	}
}

// TestAReviewLeavesAMatchingLogTargetAlone: an action that already sends
// where the plan renders gets no operation. RouterOS leaves out a port on its
// default, so an absent one is 514. The comparison is with this plan, which
// renders the address the router sees now, not with the address Amberwall
// last gave the router.
func TestAReviewLeavesAMatchingLogTargetAlone(t *testing.T) {
	for _, tc := range []struct {
		name  string
		edit  func(routeros.Object)
		moved bool // Amberwall's address moved to .61, and the action names it already
	}{
		{"the action as the plan renders it", nil, false},
		{"the action leaves out the default port", func(r routeros.Object) { delete(r, "remote-port") }, false},
		{"the action already names the new address", func(r routeros.Object) { r["remote"] = "192.168.88.61" }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _, f := managedManager(t)
			seedLogAction(t, f, renderFixture(t, "hap-ax3-home.yaml"), tc.edit)
			if tc.moved {
				answerOwnSession(t, m, "192.168.88.61")
			}
			putUnchangedDraft(t, m)
			p, err := m.Preview(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if got := logActionOps(p); len(got) != 0 {
				t.Errorf("the log operations = %q, want none", got)
			}
			if tc.moved && !hasOp(p.Ops, mgmtHostOp("192.168.88.61")) {
				t.Errorf("ops = %q, want the management list's change", p.Ops)
			}
			if !tc.moved && p.OpCount != 0 {
				t.Errorf("ops = %q, want none", p.Ops)
			}
		})
	}
}

// TestAReviewDoesNotAddAMissingLogAction: with no action of Amberwall's on
// the router, the review adds none: putting it back is the security check's
// Fix this. An action the household made under its own name is never
// matched, even one that sends the log somewhere.
func TestAReviewDoesNotAddAMissingLogAction(t *testing.T) {
	m, _, f := managedManager(t)
	household := func() routeros.Object {
		return routeros.Object{".id": "*9", "name": "mysyslog", "target": "remote", "remote": "192.168.88.50"}
	}
	f.Tables["system/logging/action"] = append(defaultLogActions(), household())
	putUnchangedDraft(t, m)
	p, err := m.Preview(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if p.OpCount != 0 {
		t.Errorf("ops = %q, want none", p.Ops)
	}
	if diff := cmp.Diff(append(defaultLogActions(), household()), f.Tables["system/logging/action"]); diff != "" {
		t.Errorf("the router's log actions (-want +got):\n%s", diff)
	}
}

// TestAReviewThatCannotReadTheLogTargetStillGoesAhead: a review never fails
// on this read, and the next review reads again. A router that refuses it
// keeps its action as it is, and the log says why; a router with no such
// menu keeps it silently.
func TestAReviewThatCannotReadTheLogTargetStillGoesAhead(t *testing.T) {
	const warning = "the router's log destination could not be read; the review leaves it as it is"
	for _, tc := range []struct {
		name   string
		fails  bool
		logged int
	}{
		{"the read fails", true, 1},
		{"the router has no such menu", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _, f := managedManager(t)
			logs := captureSlog(t)
			if tc.fails {
				// An action that differs, so only the failed read keeps the
				// operation out.
				seedLogAction(t, f, renderFixture(t, "hap-ax3-home.yaml"), func(r routeros.Object) { r["remote"] = "192.168.88.99" })
				m.cfg.Client = func() (routeros.Client, error) {
					return logActionReadFails{Client: f, err: &routeros.Error{Status: 500, Message: "Internal Server Error"}}, nil
				}
			}
			putUnchangedDraft(t, m)
			p, err := m.Preview(context.Background())
			if err != nil {
				t.Fatalf("the review failed: %v", err)
			}
			if got := logActionOps(p); len(got) != 0 {
				t.Errorf("the log operations = %q, want none", got)
			}
			if got := len(logLines(logs, warning)); got != tc.logged {
				t.Errorf("the warning was logged %d times, want %d:\n%s", got, tc.logged, logs)
			}
		})
	}
}
