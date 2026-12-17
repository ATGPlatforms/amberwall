package engine

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// radioStart is when the radios in these tests are first read.
var radioStart = time.Date(2026, 11, 9, 10, 0, 0, 0, time.UTC)

// The states the radio poller reads, as the bench ax3's radios answered.
var (
	wifi1Failed  = collect.RadioState{Name: "wifi1", Band: "5g", State: "failed", About: "no available channels"}
	wifi1Running = collect.RadioState{Name: "wifi1", Band: "5g", State: "running"}
	wifi1Radar   = collect.RadioState{Name: "wifi1", Band: "5g", State: "cac", About: "DFS channel availability check (1 min)"}
	wifi1Unread  = collect.RadioState{Name: "wifi1", Band: "5g"}
	wifi2Failed  = collect.RadioState{Name: "wifi2", Band: "2g", State: "failed", About: "no available channels"}
	wifi2Running = collect.RadioState{Name: "wifi2", Band: "2g", State: "running"}
)

// readRadios hands the engine one read of the radios, taken minutes after
// radioStart.
func readRadios(t *testing.T, e *Engine, minutes int, radios ...collect.RadioState) {
	t.Helper()
	obs := collect.Observation{Kind: collect.KindRadios, At: radioStart.Add(time.Duration(minutes) * time.Minute), Radios: radios}
	if err := e.Process(context.Background(), obs); err != nil {
		t.Fatal(err)
	}
}

// openRadioAlarms is every radio_failed alarm still "new", newest first.
func openRadioAlarms(t *testing.T, st *store.Store) []store.Alarm {
	t.Helper()
	var open []store.Alarm
	for _, a := range trustAlarms(t, st, "radio_failed") {
		if a.State == "new" {
			open = append(open, a)
		}
	}
	return open
}

// TestARadioFailedForTwoMinutesRaisesAnAlertAndRecoveryClearsIt: a failed
// radio is listed for the Router screen from its first failed read. Failed
// for a minute it raises nothing; failed for two it raises one alert, and
// only one however long it stays failed; when it comes back the alert is
// acknowledged and the line goes.
func TestARadioFailedForTwoMinutesRaisesAnAlertAndRecoveryClearsIt(t *testing.T) {
	e, st := testEngine(t)
	readRadios(t, e, 0, wifi1Failed, wifi2Running)
	if got, want := e.FailedRadios(), []FailedRadio{{Name: "wifi1", Band: "5g", Reason: "no available channels"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("FailedRadios = %+v at the first failed read, want %+v", got, want)
	}
	readRadios(t, e, 1, wifi1Failed, wifi2Running)
	if a := trustAlarms(t, st, "radio_failed"); len(a) != 0 {
		t.Fatalf("failed for a minute raised %+v, want nothing", a)
	}
	readRadios(t, e, 2, wifi1Failed, wifi2Running)
	a := trustAlarms(t, st, "radio_failed")
	if len(a) != 1 || a[0].State != "new" || a[0].DedupeKey != "wifi1" ||
		string(a[0].Payload) != `{"band":"5g","radio":"wifi1","reason":"no available channels"}` {
		t.Fatalf("failed for two minutes raised %+v, want one new alert for wifi1", a)
	}
	if p := pushedOf(e, "radio_failed"); len(p) != 1 {
		t.Errorf("pushed %+v, want the one alert", p)
	}
	readRadios(t, e, 3, wifi1Failed, wifi2Running)
	if a := trustAlarms(t, st, "radio_failed"); len(a) != 1 {
		t.Errorf("failed for three minutes the alerts are %+v, want still the one", a)
	}
	readRadios(t, e, 4, wifi1Running, wifi2Running)
	if a := trustAlarms(t, st, "radio_failed"); len(a) != 1 || a[0].State != "acknowledged" {
		t.Errorf("after the radio came back the alerts are %+v, want the one, acknowledged", a)
	}
	if got := e.FailedRadios(); len(got) != 0 {
		t.Errorf("FailedRadios = %+v after the radio came back, want none", got)
	}
}

// TestTheRouterScreenListsTheFailedRadiosByName: two failed radios, read in
// either order, are listed by name.
func TestTheRouterScreenListsTheFailedRadiosByName(t *testing.T) {
	e, _ := testEngine(t)
	readRadios(t, e, 0, wifi2Failed, wifi1Failed)
	want := []FailedRadio{
		{Name: "wifi1", Band: "5g", Reason: "no available channels"},
		{Name: "wifi2", Band: "2g", Reason: "no available channels"},
	}
	if got := e.FailedRadios(); !reflect.DeepEqual(got, want) {
		t.Errorf("FailedRadios = %+v, want %+v", got, want)
	}
}

// TestARadioWaitingOnARadarCheckIsNotAFailedRadio: a radio listening for
// radar before it may use its channel is not failed. It gets no Router
// screen line and no alert, however long it waits.
func TestARadioWaitingOnARadarCheckIsNotAFailedRadio(t *testing.T) {
	e, st := testEngine(t)
	for m := 0; m <= 10; m++ {
		readRadios(t, e, m, wifi1Radar, wifi2Running)
	}
	if got := e.FailedRadios(); len(got) != 0 {
		t.Errorf("FailedRadios = %+v, want none: a radar check is not a failure", got)
	}
	if a := trustAlarms(t, st, "radio_failed"); len(a) != 0 {
		t.Errorf("ten minutes of radar check raised %+v, want nothing", a)
	}
}

// TestARadioTheHouseholdSwitchedOffIsNotAFailedRadio: a radio the household
// has switched off is not a failed radio. The radio poller does not list
// it, and from that read it has no Router screen line and no open alert,
// however long it stays off, whether it had failed for a minute or long
// enough to raise one.
func TestARadioTheHouseholdSwitchedOffIsNotAFailedRadio(t *testing.T) {
	for _, failedFor := range []int{1, 3} {
		e, st := testEngine(t)
		for m := 0; m <= failedFor; m++ {
			readRadios(t, e, m, wifi1Failed, wifi2Running)
		}
		for m := failedFor + 1; m <= failedFor+60; m++ {
			readRadios(t, e, m, wifi2Running)
			if got := e.FailedRadios(); len(got) != 0 {
				t.Fatalf("failed for %d min, then switched off for %d: FailedRadios = %+v, want none", failedFor, m-failedFor, got)
			}
		}
		if a := openRadioAlarms(t, st); len(a) != 0 {
			t.Errorf("failed for %d min, then switched off for an hour: open alerts %+v, want none", failedFor, a)
		}
	}
}

// TestARadioThatCouldNotBeReadKeepsItsLineAndItsClock: a read that could not
// ask a failed radio says nothing either way. The radio keeps its Router
// screen line, and its two minutes still run from its first failed read.
func TestARadioThatCouldNotBeReadKeepsItsLineAndItsClock(t *testing.T) {
	e, st := testEngine(t)
	readRadios(t, e, 0, wifi1Failed)
	readRadios(t, e, 1, wifi1Unread)
	if got := e.FailedRadios(); len(got) != 1 {
		t.Fatalf("FailedRadios = %+v after a read that could not ask it, want it still listed", got)
	}
	readRadios(t, e, 2, wifi1Failed)
	if a := openRadioAlarms(t, st); len(a) != 1 {
		t.Errorf("failed at 0 and 2 minutes, unread between: open alerts %+v, want one", a)
	}
}

// TestAnAcknowledgedRadioAlertStaysQuietUntilTheRadioComesBack: once the
// household has acknowledged the alert, a radio still failed raises no
// other while Amberwall runs. When it comes back and fails again, its two
// minutes start again.
func TestAnAcknowledgedRadioAlertStaysQuietUntilTheRadioComesBack(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	for m := 0; m <= 2; m++ {
		readRadios(t, e, m, wifi1Failed)
	}
	a := openRadioAlarms(t, st)
	if len(a) != 1 {
		t.Fatalf("open alerts %+v, want one", a)
	}
	if _, err := st.Alarms.Ack(ctx, a[0].ID); err != nil {
		t.Fatal(err)
	}
	for m := 3; m <= 10; m++ {
		readRadios(t, e, m, wifi1Failed)
	}
	if a := trustAlarms(t, st, "radio_failed"); len(a) != 1 {
		t.Fatalf("still failed after the acknowledgement, the alerts are %+v, want the one", a)
	}
	readRadios(t, e, 11, wifi1Running)
	readRadios(t, e, 12, wifi1Failed)
	readRadios(t, e, 13, wifi1Failed)
	if a := trustAlarms(t, st, "radio_failed"); len(a) != 1 {
		t.Fatalf("back, then failed again for a minute, the alerts are %+v, want still the one", a)
	}
	readRadios(t, e, 14, wifi1Failed)
	if a := openRadioAlarms(t, st); len(a) != 1 {
		t.Errorf("failed again for two minutes, open alerts %+v, want a new one", a)
	}
}

// TestARadioThatFailsAgainAfterARestartRaisesANewAlert: the acknowledged
// alert of a failure that ended does not keep a new failure quiet after a
// restart.
func TestARadioThatFailsAgainAfterARestartRaisesANewAlert(t *testing.T) {
	e, st := testEngine(t)
	for m := 0; m <= 2; m++ {
		readRadios(t, e, m, wifi1Failed)
	}
	readRadios(t, e, 3, wifi1Running)
	restarted := New(st, Config{})
	for m := 10; m <= 12; m++ {
		readRadios(t, restarted, m, wifi1Failed)
	}
	if a := openRadioAlarms(t, st); len(a) != 1 {
		t.Errorf("failed again for two minutes after the restart, open alerts %+v, want a new one", a)
	}
}

// TestARadioAlertRaisedBeforeARestartClearsWhenTheRadioComesBack: the alert
// a previous run raised is acknowledged when the radio comes back after a
// restart.
func TestARadioAlertRaisedBeforeARestartClearsWhenTheRadioComesBack(t *testing.T) {
	e, st := testEngine(t)
	for m := 0; m <= 2; m++ {
		readRadios(t, e, m, wifi1Failed)
	}
	restarted := New(st, Config{})
	readRadios(t, restarted, 3, wifi1Running)
	if a := trustAlarms(t, st, "radio_failed"); len(a) != 1 || a[0].State != "acknowledged" {
		t.Errorf("after the restart and the radio's return the alerts are %+v, want the one, acknowledged", a)
	}
}

// readRadiosFailingStore is readRadios with a store that refuses every call:
// the context is cancelled, as a full disk or an I/O error would refuse it.
// The radios are already seeded, so the in-memory work runs first.
func readRadiosFailingStore(t *testing.T, e *Engine, minutes int, radios ...collect.RadioState) error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	obs := collect.Observation{Kind: collect.KindRadios, At: radioStart.Add(time.Duration(minutes) * time.Minute), Radios: radios}
	return e.Process(ctx, obs)
}

// TestARadioAlertWhoseClearFailedIsClearedLater: a clear whose store write
// failed is tried again by a later read, so a radio that is back ends with no
// open alert.
func TestARadioAlertWhoseClearFailedIsClearedLater(t *testing.T) {
	e, st := testEngine(t)
	for m := 0; m <= 2; m++ {
		readRadios(t, e, m, wifi1Failed)
	}
	if a := openRadioAlarms(t, st); len(a) != 1 {
		t.Fatalf("open alerts %+v, want one", a)
	}
	if err := readRadiosFailingStore(t, e, 3, wifi1Running); err == nil {
		t.Fatal("the failing read returned no error")
	}
	for m := 4; m <= 30; m++ {
		readRadios(t, e, m, wifi1Running)
	}
	if a := openRadioAlarms(t, st); len(a) != 0 {
		t.Errorf("the radio has been back for 27 minutes, yet open alerts %+v, want none", a)
	}
}

// TestARadioAlertWhoseRaiseFailedIsRaisedLater: a raise whose store write
// failed is tried again by a later read while the radio stays failed.
func TestARadioAlertWhoseRaiseFailedIsRaisedLater(t *testing.T) {
	e, st := testEngine(t)
	readRadios(t, e, 0, wifi1Failed)
	readRadios(t, e, 1, wifi1Failed)
	if err := readRadiosFailingStore(t, e, 2, wifi1Failed); err == nil {
		t.Fatal("the failing read returned no error")
	}
	for m := 3; m <= 30; m++ {
		readRadios(t, e, m, wifi1Failed)
	}
	if a := openRadioAlarms(t, st); len(a) != 1 {
		t.Errorf("the radio has been failed for 30 minutes, yet open alerts %+v, want one", a)
	}
}

// TestAFailedClearDoesNotDropAnotherRadiosRaise: a clear that fails doesn't
// stop the same read's other store calls, so the other radio's alert is
// raised, by a later read if that read's raise failed too.
func TestAFailedClearDoesNotDropAnotherRadiosRaise(t *testing.T) {
	e, st := testEngine(t)
	for m := 0; m <= 2; m++ {
		readRadios(t, e, m, wifi1Failed, wifi2Running)
	}
	readRadios(t, e, 3, wifi1Failed, wifi2Failed)
	readRadios(t, e, 4, wifi1Failed, wifi2Failed)
	// At 5 minutes wifi1 is back (a clear) and wifi2 has been failed for two
	// minutes (a raise). The store refuses that one read's writes.
	if err := readRadiosFailingStore(t, e, 5, wifi1Running, wifi2Failed); err == nil {
		t.Fatal("the failing read returned no error")
	}
	for m := 6; m <= 30; m++ {
		readRadios(t, e, m, wifi1Running, wifi2Failed)
	}
	var wifi2Open bool
	for _, a := range openRadioAlarms(t, st) {
		wifi2Open = wifi2Open || a.DedupeKey == "wifi2"
	}
	if !wifi2Open {
		t.Errorf("wifi2 has been failed for 27 minutes, yet it has no open alert: %+v", openRadioAlarms(t, st))
	}
}

// TestARouterLosingWifiClearsItsFailedRadios: when the radio poller retires
// (the router's Wi-Fi is gone) it hands the engine an empty radios read, and
// that clears every failed radio and acknowledges its open alert — the Router
// screen stops listing a radio the router no longer has.
func TestARouterLosingWifiClearsItsFailedRadios(t *testing.T) {
	e, st := testEngine(t)
	for m := 0; m <= 2; m++ {
		readRadios(t, e, m, wifi1Failed, wifi2Running)
	}
	if a := openRadioAlarms(t, st); len(a) != 1 {
		t.Fatalf("open alerts %+v, want one for wifi1", a)
	}
	readRadios(t, e, 3) // the router lost its Wi-Fi: an empty read
	if got := e.FailedRadios(); len(got) != 0 {
		t.Errorf("FailedRadios = %+v after the router lost its Wi-Fi, want none", got)
	}
	if a := openRadioAlarms(t, st); len(a) != 0 {
		t.Errorf("open alerts %+v after the router lost its Wi-Fi, want none (acknowledged)", a)
	}
}

// forgetRadios forgets the radios as Disconnect does, with the engine's clock
// at radioStart plus minutes.
func forgetRadios(ctx context.Context, e *Engine, minutes int) error {
	e.now = func() time.Time { return radioStart.Add(time.Duration(minutes) * time.Minute) }
	return e.ForgetRadios(ctx)
}

// TestForgettingTheRadiosClearsTheirLinesAndTheirAlerts: Disconnect forgets
// the router, and with it every radio its reads found failed. The Router
// screen's list empties and every open radio alert is acknowledged. A radio
// of the next router that fails for two minutes raises its own alert, as a
// first failure does.
func TestForgettingTheRadiosClearsTheirLinesAndTheirAlerts(t *testing.T) {
	e, st := testEngine(t)
	for m := 0; m <= 2; m++ {
		readRadios(t, e, m, wifi1Failed, wifi2Failed)
	}
	if a := openRadioAlarms(t, st); len(a) != 2 {
		t.Fatalf("open alerts %+v, want one for each radio", a)
	}
	if err := forgetRadios(context.Background(), e, 5); err != nil {
		t.Fatal(err)
	}
	if got := e.FailedRadios(); len(got) != 0 {
		t.Errorf("FailedRadios = %+v after the radios were forgotten, want none", got)
	}
	if a := openRadioAlarms(t, st); len(a) != 0 {
		t.Errorf("open alerts %+v after the radios were forgotten, want none", a)
	}
	for m := 10; m <= 12; m++ {
		readRadios(t, e, m, wifi1Failed)
	}
	if a := openRadioAlarms(t, st); len(a) != 1 || a[0].DedupeKey != "wifi1" {
		t.Errorf("the next router's wifi1 failed for two minutes, yet open alerts are %+v, want a new one for wifi1", a)
	}
}

// TestForgettingTheRadiosClosesTheAlertsALastRunLeftOpen: Amberwall restarted
// while a radio's alert was open, and no radio read has come since, as when
// the router is unplugged. Forgetting the radios still closes that alert.
func TestForgettingTheRadiosClosesTheAlertsALastRunLeftOpen(t *testing.T) {
	e, st := testEngine(t)
	for m := 0; m <= 2; m++ {
		readRadios(t, e, m, wifi1Failed)
	}
	restarted := New(st, Config{})
	if err := forgetRadios(context.Background(), restarted, 5); err != nil {
		t.Fatal(err)
	}
	if a := openRadioAlarms(t, st); len(a) != 0 {
		t.Errorf("open alerts %+v after the restarted engine forgot the radios, want none", a)
	}
}

// TestARadioAlertWhoseForgetFailedIsClosedByTheNextRead: the store refuses
// the acknowledgement while the radios are forgotten. The list empties all
// the same, the call says so, and the alert's flag stays, so the next
// router's first read closes the alert: a read without wifi1, or one that
// reads wifi1 healthy.
func TestARadioAlertWhoseForgetFailedIsClosedByTheNextRead(t *testing.T) {
	for _, tc := range []struct {
		name string
		next collect.RadioState
	}{
		{"the next router has only wifi2", wifi2Running},
		{"the next router's wifi1 is running", wifi1Running},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, st := testEngine(t)
			for m := 0; m <= 2; m++ {
				readRadios(t, e, m, wifi1Failed)
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if err := forgetRadios(ctx, e, 5); err == nil {
				t.Fatal("forgetting the radios with a store that refuses returned no error")
			}
			if got := e.FailedRadios(); len(got) != 0 {
				t.Errorf("FailedRadios = %+v after the radios were forgotten, want none", got)
			}
			if a := openRadioAlarms(t, st); len(a) != 1 {
				t.Fatalf("open alerts %+v after the refused acknowledgement, want the one still open", a)
			}
			readRadios(t, e, 10, tc.next)
			if a := openRadioAlarms(t, st); len(a) != 0 {
				t.Errorf("open alerts %+v after the next router's first read, want none", a)
			}
		})
	}
}

// TestAForgetWaitsForAReadThatIsRaisingAnAlert: a radio read has marked
// wifi1's alert due, and not yet raised it, when Disconnect forgets the
// radios. The forget waits for the read to raise the alert, then
// acknowledges it, so no alert is left open with no flag to close it.
func TestAForgetWaitsForAReadThatIsRaisingAnAlert(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	readRadios(t, e, 0, wifi1Failed)
	readRadios(t, e, 1, wifi1Failed)
	e.now = func() time.Time { return radioStart.Add(3 * time.Minute) }
	marked, release := make(chan struct{}), make(chan struct{})
	e.beforeRadioRaise = func() {
		close(marked)
		<-release
	}
	read := make(chan error, 1)
	go func() {
		read <- e.Process(ctx, collect.Observation{Kind: collect.KindRadios, At: radioStart.Add(2 * time.Minute),
			Radios: []collect.RadioState{wifi1Failed}})
	}()
	select {
	case <-marked:
	case <-time.After(10 * time.Second):
		t.Fatal("the read never came to raise the alert")
	}
	waiting := make(chan struct{})
	e.radioMuBusy = func() { close(waiting) }
	forgot := make(chan error, 1)
	go func() { forgot <- e.ForgetRadios(ctx) }()
	select {
	case <-waiting: // the forget waits for the read
	case err := <-forgot: // the forget ran while the read was paused
		forgot <- err
	case <-time.After(10 * time.Second):
		t.Fatal("the forget neither waited for the read nor finished")
	}
	close(release)
	if err := <-read; err != nil {
		t.Fatal(err)
	}
	if err := <-forgot; err != nil {
		t.Fatal(err)
	}
	if a := openRadioAlarms(t, st); len(a) != 0 {
		t.Errorf("open alerts %+v after the forget, want none", a)
	}
	e.mu.Lock()
	flags := len(e.radioAlarms)
	e.mu.Unlock()
	if flags != 0 {
		t.Errorf("%d radio alert flags after the forget, want none", flags)
	}
}

// TestARadioReadStampedBeforeTheForgetIsDropped: a radio read the forgotten
// router's runner made, still queued for the engine or in flight when
// Disconnect stopped it, reaches the engine after the forget. It is stamped
// at or before the forget, so it changes nothing: the Router screen lists no
// radio, and the next router's failed radio raises its alert two minutes
// after its own first failed read, not sooner.
func TestARadioReadStampedBeforeTheForgetIsDropped(t *testing.T) {
	for _, tc := range []struct {
		name    string
		minutes int
	}{
		{"stamped before the forget", 4},
		{"stamped as the forget ran", 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, st := testEngine(t)
			for m := 0; m <= 2; m++ {
				readRadios(t, e, m, wifi1Failed)
			}
			if err := forgetRadios(context.Background(), e, 5); err != nil {
				t.Fatal(err)
			}
			readRadios(t, e, tc.minutes, wifi1Failed)
			if got := e.FailedRadios(); len(got) != 0 {
				t.Errorf("FailedRadios = %+v after a read the forgotten router made, want none", got)
			}
			readRadios(t, e, 6, wifi1Failed)
			readRadios(t, e, 7, wifi1Failed)
			if a := openRadioAlarms(t, st); len(a) != 0 {
				t.Errorf("open alerts %+v a minute into the next router's failure, want none", a)
			}
			readRadios(t, e, 8, wifi1Failed)
			if a := openRadioAlarms(t, st); len(a) != 1 {
				t.Errorf("open alerts %+v two minutes into the next router's failure, want one", a)
			}
		})
	}
}
