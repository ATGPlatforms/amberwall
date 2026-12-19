package takeover

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

func TestNewFillsInTheSeamsItCanDefault(t *testing.T) {
	j := New(Config{})
	if j.cfg.Now == nil || j.cfg.Now().IsZero() {
		t.Error("Now must default to the wall clock")
	}
	if j.cfg.SyslogPort != 514 {
		t.Errorf("syslog port = %d, want the IANA default", j.cfg.SyslogPort)
	}
	if j.cfg.HostIP == nil {
		t.Error("HostIP must default to DefaultHostAddress, so serve wires nothing for it")
	}
	if j.Events() == nil {
		t.Error("the event channel must exist before anything subscribes")
	}
}

func TestStatusWithNoJobIsAnEmptyAnswer(t *testing.T) {
	ctx := context.Background()
	srv, _ := ax3Server(t, "pw")
	j, _ := testJob(t, ax3Fake(), srv)
	got, err := j.Status(ctx)
	if err != nil {
		t.Fatalf("GET /takeover on a fresh server must answer, not fail: %v", err)
	}
	if got.Active || got.State != "" || got.Facts != nil {
		t.Errorf("status = %+v", got)
	}
	if got.Messages == nil {
		t.Error("Messages must never marshal as JSON null: the wizard maps over it")
	}
}

// TestStatusAfterADisconnectHasNoSetUp: after a Disconnect the wizard must open
// on the sign-in form, not on the last set-up's "Your router is ready", so a
// finished job the Disconnect closed is no set-up at all.
func TestStatusAfterADisconnectHasNoSetUp(t *testing.T) {
	ctx := context.Background()
	st := storeWithJob(t, StepAudit, StateDone)
	if err := st.Takeover.CloseFinished(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := jobOver(t, st).Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != 0 || got.State != "" || got.Messages == nil || len(got.Messages) != 0 {
		t.Errorf("status after a Disconnect = job %d, state %q, %d messages; want no set-up", got.ID, got.State, len(got.Messages))
	}
}

// TestAnActiveJobIsNeverHiddenByAClose: a Try again in another tab claimed the
// failed job just as a Disconnect closed it, and a second Disconnect came
// after. The job the household is driving is still the set-up.
func TestAnActiveJobIsNeverHiddenByAClose(t *testing.T) {
	ctx := context.Background()
	st := storeWithJob(t, StepVerify, StateFailed)
	if err := st.Takeover.CloseFinished(ctx); err != nil {
		t.Fatal(err)
	}
	job := jobIn(t, st)
	job.State, job.Step = string(StateConfigured), string(StepRender)
	if _, err := st.Takeover.Put(ctx, job); err != nil {
		t.Fatal(err)
	}
	if err := st.Takeover.CloseFinished(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := jobOver(t, st).Status(ctx)
	if err != nil || got.ID != job.ID || got.State != StateConfigured || !got.Active {
		t.Fatalf("status = job %d, state %q, active %v (%v); want the job Try again claimed", got.ID, got.State, got.Active, err)
	}
}

func TestTheAdminPasswordNeverReachesTheDatabase(t *testing.T) {
	ctx := context.Background()
	// The one place this value is written down. Nothing below ever prints it,
	// on any path: a failure says what is wrong without quoting the secret.
	const password = "label-password"
	srv, _ := ax3Server(t, password)
	j, st := testJob(t, ax3Fake(), srv)
	if _, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: password}); err != nil {
		t.Fatal(err)
	}
	dump, err := st.RawDumpForTest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(dump, password) {
		t.Fatal("the router's admin password reached a database column; it lives in the job's memory only (spec §4, Persistence)")
	}
	// It is still held, though — the reset in step 4 signs in with it.
	got, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.NeedsPassword {
		t.Error("the job that just typed the password must not ask for it again")
	}
}

func TestAJobThatOutlivedItsProcessAsksForThePasswordAgain(t *testing.T) {
	ctx := context.Background()
	srv, _ := ax3Server(t, "pw")
	j, _ := testJob(t, ax3Fake(), srv)
	if _, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	// A restarted server: the same store and the same wiring, a new Job that
	// never saw the password because it was never written down.
	restarted := New(j.cfg)
	got, err := restarted.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != StatePreflight || !got.Active {
		t.Fatalf("the persisted job must be found again: %+v", got)
	}
	if !got.NeedsPassword {
		t.Error("a job resumed before the reset must ask for the router's admin password again")
	}
	if got.Facts == nil || got.Facts.Board != "hAP ax^3" {
		t.Errorf("the facts are persisted, so they survive the restart: %+v", got.Facts)
	}
}

func TestAbandonEndsTheJobAndForgetsThePassword(t *testing.T) {
	ctx := context.Background()
	srv, _ := ax3Server(t, "pw")
	j, _ := testJob(t, ax3Fake(), srv)
	if _, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	if err := j.Abandon(ctx, "ajay"); err != nil {
		t.Fatal(err)
	}
	got, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The finished job is still the answer, so the wizard's last screen
	// survives a reload rather than turning into "nothing is happening".
	if got.Active || got.State != StateAbandoned {
		t.Errorf("status = %+v", got)
	}
	if got.NeedsPassword {
		t.Error("a job that has ended never asks for a password again")
	}
	if err := j.Abandon(ctx, "ajay"); !errors.Is(err, ErrNoJob) {
		t.Fatalf("a second abandon = %v, want ErrNoJob", err)
	}
}

func TestAFinishedJobSurvivesARestart(t *testing.T) {
	ctx := context.Background()
	srv, _ := ax3Server(t, "pw")
	j, _ := testJob(t, ax3Fake(), srv)
	if _, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	if err := j.Abandon(ctx, "ajay"); err != nil {
		t.Fatal(err)
	}
	// A restarted daemon: the same store, a new Job that never saw this job
	// run. A finished take-over is exactly when the wizard has the most to
	// say — "Put back what you had", "Try again" — so it must still be found.
	restarted := New(j.cfg)
	got, err := restarted.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != StateAbandoned || got.Active {
		t.Fatalf("status after a restart = %+v", got)
	}
	if got.Facts == nil || got.Facts.Board != "hAP ax^3" {
		t.Errorf("the facts must come back with it: %+v", got.Facts)
	}
	if got.Intent == "" || strings.Contains(got.Intent, "passphrase: \"\"") {
		t.Error("the stored configuration must come back too, masked but present")
	}
	if got.NeedsPassword {
		t.Error("a job that has ended never asks for a password again")
	}
}

func TestPutIntentNeedsAJobToPutItOn(t *testing.T) {
	ctx := context.Background()
	srv, _ := ax3Server(t, "pw")
	j, _ := testJob(t, ax3Fake(), srv)
	if _, err := j.PutIntent(ctx, "ajay", "schemaVersion: 2\n"); !errors.Is(err, ErrNoJob) {
		t.Fatalf("PutIntent with no job = %v, want ErrNoJob", err)
	}
}

func TestPutIntentRecordsTheGatewayTheWizardWillReconnectTo(t *testing.T) {
	ctx := context.Background()
	srv, _ := ax3Server(t, "pw")
	j, _ := testJob(t, ax3Fake(), srv)
	got := startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if gw := mustActive(t, j).Gateway; gw != "192.168.88.1" {
		t.Fatalf("gateway after the preflight = %q", gw)
	}
	doc, err := intent.Load([]byte(got.Intent))
	if err != nil {
		t.Fatal(err)
	}
	for i := range doc.Networks {
		if doc.Networks[i].Kind != "main" {
			continue
		}
		doc.Networks[i].Subnet = "10.7.0.0/24"
		doc.Networks[i].Gateway = "10.7.0.1"
		doc.Networks[i].DHCP.RangeStart = "10.7.0.100"
		doc.Networks[i].DHCP.RangeEnd = "10.7.0.254"
	}
	y, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.PutIntent(ctx, "ajay", string(y)); err != nil {
		t.Fatal(err)
	}
	// The gateway is the address the wizard reconnects to once the router has
	// reset itself, so an edited subnet has to move it too.
	if gw := mustActive(t, j).Gateway; gw != "10.7.0.1" {
		t.Errorf("gateway = %q, want the edited main network's", gw)
	}
}

// TestMovingTheMainNetworkOffAmberwallsComputerWarns is launch-safety spec
// T1's renumber warning. The spec names no failing-first test for it, and
// this is the one this plan chose, from the spec's row "the renumber warning
// in Status, PutIntent and RestoreSaved". Amberwall's computer is at
// 10.10.0.50 on the router's own network, 10.10.0.0/24, which the offered
// settings keep, so its address stays good through the reset. Moved to
// 192.168.88.0/24, the network no longer holds it: after the reset the
// computer needs a new address, and the household is told so beside the
// subnet. The warning refuses nothing, and moving the network back takes it
// away.
func TestMovingTheMainNetworkOffAmberwallsComputerWarns(t *testing.T) {
	ctx := context.Background()
	srv, _, _ := hostSideConsole(t, customLAN)
	j, _ := testJobWith(t, ax3Fake(), srv, hostAt("10.10.0.50"))
	started := startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if w := warningsOf(t, started); len(w) != 0 {
		t.Errorf("Start warns %q, but the main network it offers still holds 10.10.0.50", w)
	}
	moved := putEdited(t, j, started, mainOn("192.168.88.0/24", "192.168.88.1", "192.168.88.100", "192.168.88.254"))
	fetched, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []Problem{{Path: "networks[main].subnet", Message: renumberWarning("10.10.0.50")}}
	for call, st := range map[string]Status{"PutIntent": moved, "Status": fetched} {
		if w := warningsOf(t, st); !reflect.DeepEqual(w, want) {
			t.Errorf("%s warns %q, want %q", call, w, want)
		}
	}
	back := putEdited(t, j, moved, mainOn("10.10.0.0/24", "10.10.0.1", "10.10.0.100", "10.10.0.254"))
	if w := warningsOf(t, back); len(w) != 0 {
		t.Errorf("moved back to 10.10.0.0/24, PutIntent still warns %q", w)
	}
}

// TestRestoringSettingsFromAnotherRangeWarns is the renumber warning on the
// saved-settings path (launch-safety spec T1). Settings kept from an earlier
// router, whose main network is 10.9.8.0/24, are restored for a computer at
// 10.10.0.50 on this router's own 10.10.0.0/24: RestoreSaved's answer warns,
// and so does a reload. Settings kept on this router's own range don't.
func TestRestoringSettingsFromAnotherRangeWarns(t *testing.T) {
	for _, tc := range []struct {
		name  string
		saved *intent.Document
		want  []Problem
	}{
		{"kept on 10.9.8.0/24", savedAx3(nil),
			[]Problem{{Path: "networks[main].subnet", Message: renumberWarning("10.10.0.50")}}},
		{"kept on 10.10.0.0/24", savedAx3(func(d *intent.Document) {
			main := &d.Networks[0]
			main.Subnet, main.Gateway = "10.10.0.0/24", "10.10.0.1"
			main.DHCP.RangeStart, main.DHCP.RangeEnd = "10.10.0.100", "10.10.0.254"
		}), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			srv, _, _ := hostSideConsole(t, customLAN)
			j, st := testJobWith(t, ax3Fake(), srv, hostAt("10.10.0.50"))
			keepSaved(t, st, tc.saved)
			if _, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"}); err != nil {
				t.Fatal(err)
			}
			restored, err := j.RestoreSaved(ctx, "ajay")
			if err != nil {
				t.Fatal(err)
			}
			reloaded, err := j.Status(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for call, got := range map[string]Status{"RestoreSaved": restored, "Status": reloaded} {
				if w := warningsOf(t, got); !reflect.DeepEqual(w, tc.want) {
					t.Errorf("%s warns %q, want %q", call, w, tc.want)
				}
			}
		})
	}
}

// TestTheRenumberWarningNeedsTheLANSideAndAMovedNetwork pins each half of
// the renumber warning's condition (launch-safety spec T1): Amberwall's
// computer is on the router's own network, and the main network no longer
// holds its address. A computer on the router's internet side, beyond
// another router, or on a side the router won't tell keeps its address
// through the reset whatever the main network is, so it is not warned. A
// main network that still holds the address, a wider one included, keeps
// it. Defaults falling back is the other way the network moves, and Start's
// own answer warns. The main network is found by its kind, not its place in
// the list.
func TestTheRenumberWarningNeedsTheLANSideAndAMovedNetwork(t *testing.T) {
	wanOn10 := hostReads{
		addresses: "0 D address=10.10.0.31/24 network=10.10.0.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n",
		arp:       "0 DC address=10.10.0.50 mac-address=AA:BB:CC:DD:EE:50 interface=ether1 published=no status=reachable vrf=main\r\n\r\n",
	}
	routed := hostReads{
		addresses: "0 address=192.168.88.1/24 network=192.168.88.0 interface=bridge actual-interface=bridge vrf=main\r\n" +
			"1 D address=198.51.100.2/24 network=198.51.100.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n",
	}
	wide := hostReads{
		addresses: "0 address=192.168.0.1/16 network=192.168.0.0 interface=bridge actual-interface=bridge vrf=main\r\n" +
			"1 D address=10.1.2.3/8 network=10.0.0.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n",
		arp: "0 DC address=192.168.5.20 mac-address=AA:BB:CC:DD:EE:50 interface=bridge published=no status=reachable vrf=main\r\n\r\n",
	}
	moved := mainOn("192.168.88.0/24", "192.168.88.1", "192.168.88.100", "192.168.88.254")
	for _, tc := range []struct {
		name, hostIP string
		reads        hostReads
		edit         func(*intent.Document) // the household's change, saved through PutIntent; nil saves nothing
		warns        string                 // the address the warning names; "" for no warning
	}{
		{name: "LAN, the network kept", hostIP: "10.10.0.50", reads: customLAN},
		{name: "LAN, the network moved", hostIP: "10.10.0.50", reads: customLAN, edit: moved, warns: "10.10.0.50"},
		{name: "LAN, the network widened to a /23 that still holds the computer", hostIP: "10.10.0.50", reads: customLAN,
			edit: mainOn("10.10.0.0/23", "10.10.0.1", "10.10.0.200", "10.10.1.254")},
		{name: "LAN, the network kept, listed after the guest network", hostIP: "10.10.0.50", reads: customLAN,
			edit: func(d *intent.Document) { d.Networks[0], d.Networks[1] = d.Networks[1], d.Networks[0] }},
		{name: "LAN, on a range Amberwall can't keep, so Defaults fell back", hostIP: "192.168.5.20", reads: wide, warns: "192.168.5.20"},
		{name: "WAN, outside the main network", hostIP: "10.10.0.50", reads: wanOn10},
		{name: "routed, beyond another router", hostIP: "10.73.31.204", reads: routed},
		{name: "a side the router won't tell, outside the main network", hostIP: "10.73.31.204", reads: hostReads{failing: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, _ := hostSideConsole(t, tc.reads)
			j, _ := testJobWith(t, ax3Fake(), srv, hostAt(tc.hostIP))
			got := startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
			if tc.edit != nil {
				got = putEdited(t, j, got, tc.edit)
			}
			var want []Problem
			if tc.warns != "" {
				want = []Problem{{Path: "networks[main].subnet", Message: renumberWarning(tc.warns)}}
			}
			if w := warningsOf(t, got); !reflect.DeepEqual(w, want) {
				t.Errorf("warnings = %q, want %q", w, want)
			}
		})
	}
}

// TestTheRenumberWarningNeedsAnAddressThatParses pins the last term of the
// renumber warning's condition (launch-safety spec T1): the address the
// sentence is written around has to be one. The router's own answer is
// stored verbatim (job.HostIP), so an address that doesn't parse is left
// alone rather than quoted back at the household. The other terms hold here
// — the computer is on the router's own network, and the settings have moved
// that network off the computer's address — and the same settings with a
// real address do warn, so the row cannot pass for want of a warning to
// make.
func TestTheRenumberWarningNeedsAnAddressThatParses(t *testing.T) {
	srv, _, _ := hostSideConsole(t, customLAN)
	j, _ := testJobWith(t, ax3Fake(), srv, hostAt("10.10.0.50"))
	started := startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	moved := putEdited(t, j, started, mainOn("192.168.88.0/24", "192.168.88.1", "192.168.88.100", "192.168.88.254"))
	doc := statusDoc(t, moved)
	job := mustActive(t, j)
	if w := renumberWarnings(doc, &job); len(w) != 1 {
		t.Fatalf("these settings with the address the router gave warn %q, want the renumber warning: the row needs a warning to take away", w)
	}
	job.HostIP = "not-an-address"
	if w := renumberWarnings(doc, &job); len(w) != 0 {
		t.Errorf("an address that doesn't parse warns %q, want no warning", w)
	}
}

// TestReviewCarriesTheRenumberWarning is the renumber warning on Review's
// screen (launch-safety spec T1), where the web shows it above the
// confirmation phrase: the same words, and the review goes ahead. A review
// of settings that keep the computer's network carries none.
func TestReviewCarriesTheRenumberWarning(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*intent.Document)
		want []string
	}{
		{"the network moved", mainOn("192.168.88.0/24", "192.168.88.1", "192.168.88.100", "192.168.88.254"),
			[]string{renumberWarning("10.10.0.50")}},
		{"the network kept", mainOn("10.10.0.0/24", "10.10.0.1", "10.10.0.100", "10.10.0.254"), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, _ := hostSideConsole(t, customLAN)
			j, _ := testJobWith(t, ax3Fake(), srv, hostAt("10.10.0.50"))
			started := startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
			putEdited(t, j, started, tc.edit)
			res, err := j.Review(context.Background(), "ajay", "")
			if err != nil {
				t.Fatalf("Review = %v, want it to go ahead: the warning refuses nothing", err)
			}
			if w := reviewWarningsOf(t, res); !reflect.DeepEqual(w, tc.want) {
				t.Errorf("Review warns %q, want %q", w, tc.want)
			}
		})
	}
}

// TestStatusSaysWhenTheResetCutsTheComputerOff is Status.CutOff, which tells
// the wizard that an unreachable ending's error is the household's sentence.
// The reset cuts the computer running Amberwall off from the router by
// design when the settings move the computer's network off its address, or
// when the computer was on the Wi-Fi the reset replaces and the settings name
// the network to join, or when another router on the internet cable uses the
// same range as the main network (P7, whose conditions
// TestTheClashSentenceNeedsEveryCondition pins). That is a property of the
// job's facts and settings, not of how the job ended, so a reviewed job says
// what a failed one says. Settings that can't be read cut nothing off.
func TestStatusSaysWhenTheResetCutsTheComputerOff(t *testing.T) {
	for _, tc := range []struct {
		name string
		c    cutOffCase
		want bool
	}{
		{"wired, its network moved", cutOffCase{}, true},
		{"wired, its network kept", cutOffCase{kept: true}, false},
		{"on the router's Wi-Fi, its network moved", cutOffCase{onWifi: true}, true},
		{"on the router's Wi-Fi, its network kept", cutOffCase{onWifi: true, kept: true}, true},
		{"on the router's Wi-Fi, with the main network's Wi-Fi switched off", cutOffCase{onWifi: true, wifiOff: true}, false},
		{"wired, its network moved, in settings that can't be read", cutOffCase{unreadable: true}, false},
	} {
		for _, at := range []struct {
			step  Step
			state State
		}{{StepRender, StateReviewed}, {StepWait, StateFailed}} {
			t.Run(tc.name+", "+string(at.state), func(t *testing.T) {
				st := storeWithJob(t, at.step, at.state)
				tc.c.put(t, st)
				got, err := jobOver(t, st).Status(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				if got.CutOff != tc.want {
					t.Errorf("cutOff = %v, want %v", got.CutOff, tc.want)
				}
			})
		}
	}
}

// TestReviewRepeatsThePortMove is this plan's Review Focus 3: the warning
// shows at the field and again above the phrase (spec D2).
func TestReviewRepeatsThePortMove(t *testing.T) {
	bridgeHostCmd := func(mac string) string {
		return "/interface/bridge/host print terse where mac-address=" + routeros.Quote(mac)
	}
	srv, facts, _ := hostSideConsole(t, customLAN)
	facts.setPrint(routePrintCmd, " 0 A S dst-address=0.0.0.0/0 gateway=198.51.100.1%ether2 immediate-gw=198.51.100.1%ether2 distance=1\n")
	// The internet's port has a link, as a port with an active route does, so
	// the warning says to move the cable, not to plug it in.
	facts.setInterfaces(strings.Replace(ax3Interfaces, " 1  S name=ether2 ", " 1 RS name=ether2 ", 1))
	facts.setPrint(bridgeHostCmd("AA:BB:CC:DD:EE:50"), " 0 mac-address=AA:BB:CC:DD:EE:50 on-interface=ether3 bridge=bridge\n")
	j, _ := testJobWith(t, ax3Fake(), srv, hostAt("10.10.0.50"))
	started := startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	// The household's edit: the internet moves to ether4, and ether4 leaves
	// the main network's ports with it. ether3 stays the computer's own port,
	// so the pick is refused by nothing.
	picked := putEdited(t, j, started, func(d *intent.Document) {
		d.WAN.Interface = "ether4"
		var ports []string
		for _, p := range d.Networks[0].Ports {
			if p != "ether4" {
				ports = append(ports, p)
			}
		}
		d.Networks[0].Ports = ports
	})
	want := []Problem{{Path: "wan.interface", Message: portMoveWords("ether2", "ether4")}}
	if w := warningsOf(t, picked); !reflect.DeepEqual(w, want) {
		t.Fatalf("status warns %q, want the port-move warning at the field: the row needs a warning for the review to repeat", w)
	}
	res, err := j.Review(context.Background(), "ajay", "")
	if err != nil {
		t.Fatalf("Review = %v, want it to go ahead: the warning refuses nothing", err)
	}
	if w := reviewWarningsOf(t, res); !reflect.DeepEqual(w, []string{portMoveWords("ether2", "ether4")}) {
		t.Errorf("Review warns %q, want the port-move warning above the phrase", w)
	}
}

// TestMovingTheMainNetworkOffAmberwallsComputerReleasesItsAddress is the
// household's edit of launch-safety spec T4's reservation. The settings Start
// offers reserve 10.10.0.50 for Amberwall's computer on the router's own
// 10.10.0.0/24. A main network that still holds the address keeps the
// reservation, a wider one included, wherever the network is listed. One
// moved off it releases the address and keeps the device, so the settings
// are saved, as the renumber warning says they are, and the script leases
// the computer nothing.
func TestMovingTheMainNetworkOffAmberwallsComputerReleasesItsAddress(t *testing.T) {
	for _, tc := range []struct {
		name     string
		edit     func(*intent.Document)
		reserved string // the fixed address the device keeps; "" for none
	}{
		{"the network kept", mainOn("10.10.0.0/24", "10.10.0.1", "10.10.0.100", "10.10.0.254"), "10.10.0.50"},
		{"the network widened to a /23 that still holds the computer",
			mainOn("10.10.0.0/23", "10.10.0.1", "10.10.0.200", "10.10.1.254"), "10.10.0.50"},
		{"the network kept, listed after the guest network",
			func(d *intent.Document) { d.Networks[0], d.Networks[1] = d.Networks[1], d.Networks[0] }, "10.10.0.50"},
		{"the network moved", mainOn("192.168.88.0/24", "192.168.88.1", "192.168.88.100", "192.168.88.254"), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, _ := hostSideConsole(t, customLAN)
			j, _ := testJobWith(t, ax3Fake(), srv, hostAt("10.10.0.50"))
			started := startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
			saved := putEdited(t, j, started, tc.edit)
			want := []intent.Device{{Key: "amberwall", Name: "Amberwall", MAC: "AA:BB:CC:DD:EE:50", ReservedIP: tc.reserved}}
			if devices := statusDoc(t, saved).Devices; !reflect.DeepEqual(devices, want) {
				t.Errorf("devices = %+v, want %+v", devices, want)
			}
			res, err := j.Review(context.Background(), "ajay", "")
			if err != nil {
				t.Fatal(err)
			}
			if leased := strings.Contains(res.Script, "comment=aw:dev:amberwall:lease"); leased != (tc.reserved != "") {
				t.Errorf("the script leases Amberwall's computer an address: %v, want %v", leased, tc.reserved != "")
			}
		})
	}
}

// renumberWarning is launch-safety spec T1's renumber warning, word for
// word, for Amberwall's computer at ip.
func renumberWarning(ip string) string {
	return "The computer running Amberwall is on this network now, at " + ip + ". After this change it needs a new address, " +
		"which it gets the next time it renews its lease. If Amberwall can't find the router after the restart, unplug " +
		"that computer's network cable for ten seconds, then press Check again. If you open Amberwall by its address, " +
		"that address changes too, and AW_BASE_URL, which notification links use, may need updating. " +
		"Under Docker, put the new address in .env as AW_BIND_ADDR, then run docker compose up -d."
}

// mainOn is a change to the settings: the main network moves to subnet, at
// gateway, handing out first to last.
func mainOn(subnet, gateway, first, last string) func(*intent.Document) {
	return func(doc *intent.Document) {
		for i := range doc.Networks {
			if n := &doc.Networks[i]; n.Kind == "main" {
				n.Subnet, n.Gateway, n.DHCP.RangeStart, n.DHCP.RangeEnd = subnet, gateway, first, last
			}
		}
	}
}

// putEdited saves the settings st shows, changed by edit, and returns
// PutIntent's answer. The settings must be saved: no warning refuses them.
func putEdited(t *testing.T, j *Job, st Status, edit func(*intent.Document)) Status {
	t.Helper()
	doc := statusDoc(t, st)
	edit(doc)
	y, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	got, err := j.PutIntent(context.Background(), "ajay", string(y))
	if err != nil {
		t.Fatalf("PutIntent = %v, want the settings saved: a warning refuses nothing", err)
	}
	return got
}

func TestStartShowsTheGeneratedPassphraseExactlyOnce(t *testing.T) {
	ctx := context.Background()
	srv, _ := ax3Server(t, "pw")
	j, _ := testJob(t, ax3Fake(), srv)
	started, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	// Read out of the database. Never printed below, on any path.
	home := storedPassphrase(t, j, "home")
	if len(home) < 8 {
		t.Fatal("the offered configuration must carry a real generated passphrase")
	}
	// Spec §5 step 2: the generated Wi-Fi passwords are readable words and
	// digits, shown in clear on this step only. They were made for the user in
	// this very call, and the user has to see them to accept or replace them.
	if !strings.Contains(started.Intent, home) {
		t.Fatal("Start must offer the freshly generated Wi-Fi password in clear")
	}
	// On this step only: every later read is masked, so a browser that
	// reloads sees placeholders and types a new password instead.
	fetched, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(fetched.Intent, home) {
		t.Fatal("GET /takeover carried the Wi-Fi passphrase in clear")
	}
	if !strings.Contains(fetched.Intent, maskText) {
		t.Error("the masked document must show the placeholder, not a blank field")
	}
}

func TestPutIntentRefusesAPlaceholderItCannotRestore(t *testing.T) {
	ctx := context.Background()
	srv, _ := ax3Server(t, "pw")
	j, _ := testJob(t, ax3Fake(), srv)
	got, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	// A placeholder Amberwall has nothing to put back in its place is not a
	// password: eight bullet characters pass every length check there is, and
	// would become the router's real Wi-Fi password.
	for _, tc := range []struct {
		name  string
		edit  func(*intent.Document)
		wants string
	}{
		{"an SSID the stored document has never seen", func(d *intent.Document) {
			d.Wifi.SSIDs = append(d.Wifi.SSIDs, intent.SSID{Key: "extra", Name: "Studio",
				Passphrase: maskText, Security: "wpa2", Network: "main", Bands: []string{"5g"}})
		}, "Studio"},
		{"a remote-access key that was never generated", func(d *intent.Document) {
			d.VPN.WireGuard.PrivateKey = maskText
		}, "remote-access key"},
		{"a broadband password that was never stored", func(d *intent.Document) {
			d.WAN.Type = "pppoe"
			d.WAN.PPPoE = &intent.PPPoE{Username: "someone@isp", Password: maskText}
		}, "broadband"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := intent.Load([]byte(got.Intent))
			if err != nil {
				t.Fatal(err)
			}
			tc.edit(doc)
			y, err := doc.YAML()
			if err != nil {
				t.Fatal(err)
			}
			_, err = j.PutIntent(ctx, "ajay", string(y))
			if !errors.Is(err, ErrInvalidIntent) {
				t.Fatalf("PutIntent = %v, want ErrInvalidIntent", err)
			}
			if !strings.Contains(err.Error(), tc.wants) {
				t.Errorf("the refusal %q must say which password to type again", err)
			}
			// Nothing was stored: the job is still the one the preflight left.
			if State(mustActive(t, j).State) != StatePreflight {
				t.Error("a refused configuration must not advance the job")
			}
		})
	}
}

func TestPutIntentKeepsASecretTheUserNeverSaw(t *testing.T) {
	ctx := context.Background()
	srv, _ := ax3Server(t, "pw")
	j, _ := testJob(t, ax3Fake(), srv)
	startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	// Never printed below.
	home, guest := storedPassphrase(t, j, "home"), storedPassphrase(t, j, "guest")

	// A browser that reloaded gets the masked document from GET /takeover,
	// changes the Wi-Fi name and sends the whole thing back. The masked
	// passphrases it echoes are the ones it was shown, not new ones: writing
	// them through would make the router's Wi-Fi password eight bullets.
	after, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := intent.Load([]byte(after.Intent))
	if err != nil {
		t.Fatal(err)
	}
	reloaded.Wifi.SSIDs[0].Name = "The Smiths"
	y, err := reloaded.YAML()
	if err != nil {
		t.Fatal(err)
	}
	put, err := j.PutIntent(ctx, "ajay", string(y))
	if err != nil {
		t.Fatal(err)
	}
	// The restored secrets must not come straight back out again: the caller
	// sent placeholders and gets placeholders.
	if strings.Contains(put.Intent, home) || strings.Contains(put.Intent, guest) {
		t.Fatal("PUT /takeover/intent handed a stored Wi-Fi passphrase back to the caller")
	}
	stored, err := intent.Load(mustActive(t, j).Intent)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Wifi.SSIDs[0].Name != "The Smiths" {
		t.Errorf("the edit was not saved: %q", stored.Wifi.SSIDs[0].Name)
	}
	if stored.Wifi.SSIDs[0].Passphrase != home || stored.Wifi.SSIDs[1].Passphrase != guest {
		t.Fatal("a masked passphrase overwrote the real one; the router would get the placeholder as its Wi-Fi password")
	}

	// A passphrase the user really did change still lands.
	reloaded.Wifi.SSIDs[0].Passphrase = "kestrel-lantern-meadow-nutmeg-31"
	y, err = reloaded.YAML()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.PutIntent(ctx, "ajay", string(y)); err != nil {
		t.Fatal(err)
	}
	stored, err = intent.Load(mustActive(t, j).Intent)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Wifi.SSIDs[0].Passphrase != "kestrel-lantern-meadow-nutmeg-31" {
		t.Error("a passphrase the user typed must replace the stored one")
	}
}

func TestMaskingFailsClosedOnAnUnreadableConfiguration(t *testing.T) {
	ctx := context.Background()
	srv, _ := ax3Server(t, "pw")
	j, st := testJob(t, ax3Fake(), srv)
	if _, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	// A document that cannot be parsed cannot be masked, and a half-masked
	// document is worse than none: the only safe answer is nothing at all.
	job := mustActive(t, j)
	job.Intent = []byte("schemaVersion: 99\n")
	if _, err := st.Takeover.Put(ctx, job); err != nil {
		t.Fatal(err)
	}
	got, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.Intent != "" {
		t.Errorf("status intent = %q, want nothing rather than an unmasked document", got.Intent)
	}
	if !strings.Contains(logs.String(), "could not be read") {
		t.Error("swallowing this silently would hide a blank wizard form")
	}
	if got.Facts == nil {
		t.Error("the rest of the status is still worth showing")
	}
}

func TestEventsAreTheSameShapeReconcileEmits(t *testing.T) {
	ctx := context.Background()
	srv, _ := ax3Server(t, "pw")
	j, _ := testJob(t, ax3Fake(), srv)
	if _, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-j.Events():
		// serve fans this into the API hub by name, with the identical
		// goroutine it uses for reconcile's own events (plan decision P7).
		if ev.Name != "takeover" {
			t.Errorf("event name = %q", ev.Name)
		}
		p, ok := ev.Data.(Progress)
		if !ok {
			t.Fatalf("event data = %T, want Progress", ev.Data)
		}
		if p.Step != StepPreflight || p.Status != "ok" {
			t.Errorf("progress = %+v", p)
		}
	case <-time.After(time.Second):
		t.Fatal("the preflight emitted nothing")
	}
}

func TestProgressIsPersistedBeforeItIsAnnounced(t *testing.T) {
	ctx := context.Background()
	srv, _ := ax3Server(t, "pw")
	j, st := testJob(t, ax3Fake(), srv)
	if _, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	// By the time an event is readable the row already says where the job got
	// to: a browser that never reconnects must still be able to find out.
	if p := drain(j); len(p) != 1 {
		t.Fatalf("progress = %+v", p)
	}
	job, ok, err := st.Takeover.Active(ctx)
	if err != nil || !ok {
		t.Fatalf("active = %v %v", ok, err)
	}
	if job.Step != string(StepPreflight) || job.User != "ajay" {
		t.Errorf("row = %+v", job.Step)
	}
	if got, err := j.Status(ctx); err != nil || len(got.Messages) != 1 {
		t.Errorf("the replayable log = %+v (%v)", got.Messages, err)
	}
}

// TestProgressSurvivesARestart is P11's whole point:
// the messages a job has already emitted live in the job row, so a daemon
// restarted mid-take-over answers GET /takeover with the progress the wizard
// was drawing rather than an empty list for a job that is still recoverable.
func TestProgressSurvivesARestart(t *testing.T) {
	ctx := context.Background()
	j, srv, _ := reviewedJob(t)
	before, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	id := mustActive(t, j).ID
	want := []Progress{
		{JobID: id, Step: StepPreflight, Status: "ok"},
		{JobID: id, Step: StepSnapshot, Status: "running"},
		{JobID: id, Step: StepSnapshot, Status: "ok", Message: "kept a copy as aw-before-20260904-101500"},
		{JobID: id, Step: StepRender, Status: "running"},
		{JobID: id, Step: StepRender, Status: "ok", Message: "the router can read the new configuration"},
	}
	if !reflect.DeepEqual(before.Messages, want) {
		t.Fatalf("the live progress list =\n%+v\nwant\n%+v", before.Messages, want)
	}
	// The restart: a second Job over the same store, holding none of the first
	// one's memory — exactly what serve builds at startup.
	after, err := jobOverWithSSH(t, j.cfg.Store, srv).Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(after.Messages, want) {
		t.Fatalf("after a restart the progress list =\n%+v\nwant\n%+v", after.Messages, want)
	}
}

// TestCheckAgainStartsTheProgressListAgain is the other half of a row-backed
// list: "Check again" re-reads the same router over the same row, so the step
// it records replaces the blocked look's rather than stacking under it.
func TestCheckAgainStartsTheProgressListAgain(t *testing.T) {
	ctx := context.Background()
	srv, facts := ax3Server(t, "pw")
	facts.setDeviceMode("home")
	j, _ := testJob(t, ax3Fake(), srv)
	req := StartRequest{Host: srv.Addr, User: "admin", Password: "pw"}
	blocked, err := j.Start(ctx, "ajay", req)
	if err != nil || len(blocked.Messages) != 1 || blocked.Messages[0].Status != "failed" {
		t.Fatalf("the blocked look = %+v (%v)", blocked.Messages, err)
	}
	facts.setDeviceMode("advanced")
	again, err := j.Start(ctx, "ajay", req)
	if err != nil || len(again.Messages) != 1 || again.Messages[0].Status != "ok" {
		t.Fatalf("the second look = %+v (%v), want one message, not two", again.Messages, err)
	}
}

// TestProgressEventsNameTheirJob closes P11's other half: the SSE stream
// is one stream for the whole daemon, so a second browser tab that starts a
// fresh job used to have its progress applied to the first tab's status. The
// row id rides both the event and the status, and the wizard matches them.
func TestProgressEventsNameTheirJob(t *testing.T) {
	ctx := context.Background()
	srv, _ := ax3Server(t, "pw")
	j, _ := testJob(t, ax3Fake(), srv)
	st, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if st.ID == 0 || st.ID != mustActive(t, j).ID {
		t.Fatalf("status id = %d, want the row id %d", st.ID, mustActive(t, j).ID)
	}
	got := drain(j)
	if len(got) != 1 || got[0].JobID != st.ID {
		t.Fatalf("progress = %+v, want one event carrying job %d", got, st.ID)
	}
	// The persisted copy names it too, so a wizard that reconnects and replays
	// the list matches on the field it matches live events on.
	after, err := j.Status(ctx)
	if err != nil || len(after.Messages) != 1 || after.Messages[0].JobID != st.ID {
		t.Fatalf("messages = %+v (%v)", after.Messages, err)
	}
}

func TestStepLabelsAreThePlainWordsTheWizardShows(t *testing.T) {
	for _, s := range Steps {
		if s.Label() == "" {
			t.Errorf("step %q has no label; the API, the CLI and the SSE stream all read it from here", s)
		}
	}
	if Step("nonsense").Label() != "" {
		t.Error("an unknown step must not invent a label")
	}
}

// TestRouterClearedReadsTheProgressList is A1's rule, one row per shape of
// list, and each of its three terms has a row only it makes true: the
// reset's "ok"; any step after the reset, generated from Steps so a step
// added there later cannot be missed; and an entry classified anything but
// nothing-changed. The lists are the ones a job writes: a review's steps, a
// refused reset's, a partial failure's, each followed by the review Try
// again runs.
func TestRouterClearedReadsTheProgressList(t *testing.T) {
	p := func(s Step, status string, class Classification) Progress {
		return Progress{JobID: 7, Step: s, Status: status, Classification: class}
	}
	reviewed := []Progress{p(StepPreflight, "ok", ""), p(StepSnapshot, "running", ""), p(StepSnapshot, "ok", ""),
		p(StepRender, "running", ""), p(StepRender, "ok", "")}
	refused := append(slices.Clone(reviewed), p(StepReset, "running", ""), p(StepReset, "failed", ClassNothingChanged))
	partial := append(slices.Clone(reviewed), p(StepReset, "running", ""), p(StepReset, "ok", ""),
		p(StepWait, "running", ""), p(StepWait, "ok", ""), p(StepVerify, "running", ""), p(StepVerify, "failed", ClassPartial))
	type row struct {
		name string
		msgs []Progress
		want bool
	}
	rows := []row{
		{"no progress yet", nil, false},
		{"a review that passed", reviewed, false},
		{"a first look a blocker stopped", []Progress{p(StepPreflight, "failed", "")}, false},
		{"a review that failed", append(slices.Clone(reviewed), p(StepRender, "failed", ClassNothingChanged)), false},
		{"a review that expired", append(slices.Clone(reviewed), p(StepRender, "failed", "")), false},
		{"the reset confirmed but not yet gone out", append(slices.Clone(reviewed), p(StepReset, "running", "")), false},
		{"a refused reset", refused, false},
		{"a refused reset, then Try again's review", append(slices.Clone(refused), p(StepRender, "running", ""), p(StepRender, "ok", "")), false},
		{"the reset went out", append(slices.Clone(reviewed), p(StepReset, "running", ""), p(StepReset, "ok", "")), true},
		{"a failure at the reset step named by asking the router", append(slices.Clone(reviewed), p(StepReset, "running", ""), p(StepReset, "failed", ClassPartial)), true},
		{"a partial failure, then Try again's review", append(slices.Clone(partial), p(StepRender, "running", ""), p(StepRender, "ok", "")), true},
		{"a partial failure, then a Try again whose review failed", append(slices.Clone(partial), p(StepRender, "running", ""), p(StepRender, "failed", ClassNothingChanged)), true},
	}
	// A resumed job never writes the reset's "ok" (D4): it goes straight on
	// to the wait, so every step after the reset has to say so by itself.
	after := Steps[slices.Index(Steps, StepReset)+1:]
	if len(after) < 5 {
		t.Fatalf("only %d steps after the reset; want wait, verify, cleanup, record and audit", len(after))
	}
	for _, s := range after {
		rows = append(rows, row{"the " + string(s) + " step running, the reset's ok never written",
			append(slices.Clone(reviewed), p(StepReset, "running", ""), p(s, "running", "")), true})
	}
	for _, tc := range rows {
		if got := routerCleared(tc.msgs); got != tc.want {
			t.Errorf("%s: routerCleared = %v, want %v", tc.name, got, tc.want)
		}
	}
}
