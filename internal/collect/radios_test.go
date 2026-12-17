package collect

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// monitorRouter is a router whose radios each answer /interface/wifi/monitor
// with their own state, as RouterOS does over REST, and that keeps every
// monitor request it is sent. A radio missing from states answers with an
// error.
type monitorRouter struct {
	*routeros.Fake
	states map[string]routeros.Object
	asked  []map[string]string
}

func (r *monitorRouter) Command(ctx context.Context, path string, args map[string]string) ([]routeros.Object, error) {
	if path != "interface/wifi/monitor" {
		return r.Fake.Command(ctx, path, args)
	}
	r.asked = append(r.asked, args)
	state, ok := r.states[args["numbers"]]
	if !ok {
		return nil, &routeros.Error{Status: 400, Message: "Bad Request", Detail: "no such item"}
	}
	return []routeros.Object{state}, nil
}

// newMonitorRouter is an hAP ax3 as Amberwall sets it up: its two radios,
// a virtual AP on the 2.4 GHz one, which can read back with its radio's
// comment, a third radio Amberwall leaves as it is, which someone labelled
// 5g, and a fourth whose comment someone edited by hand to name no band.
// Every one of them would answer the monitor, so the requests say which
// were asked.
func newMonitorRouter() *monitorRouter {
	f := routeros.NewFake()
	f.Tables["interface/wifi"] = []routeros.Object{
		{".id": "*1", "name": "wifi1", "comment": "aw:wifi:radio:5g", "disabled": "false", "configuration": "aw-cfg-home-5g"},
		{".id": "*2", "name": "wifi2", "comment": "aw:wifi:radio:2g", "disabled": "false", "configuration": "aw-cfg-home-2g"},
		{".id": "*3", "name": "wifi2-guest", "comment": "aw:wifi:radio:2g", "master-interface": "wifi2", "disabled": "false"},
		{".id": "*4", "name": "wifi3", "comment": "5g", "disabled": "false"},
		{".id": "*5", "name": "wifi4", "comment": "aw:wifi:radio:", "disabled": "false"},
	}
	return &monitorRouter{Fake: f, states: map[string]routeros.Object{
		"wifi1":       {".about": "no available channels", "state": "failed"},
		"wifi2":       {"channel": "2437/ax", "state": "running", "tx-power": "8"},
		"wifi2-guest": {"state": "running"},
		"wifi3":       {"state": "running"},
		"wifi4":       {"state": "failed"},
	}}
}

func TestTheRadioPollerReadsOnceAMinute(t *testing.T) {
	p := NewRadioPoller()
	if p.Name() != "radios" || p.Interval() != time.Minute {
		t.Fatalf("poller %q every %v, want radios every minute", p.Name(), p.Interval())
	}
}

// TestTheRadioPollerAsksOnlyAmberwallsRadiosThatAreOn: each radio Amberwall
// sets up says its own state, with the router's reason, and nothing else on
// the router is asked: not a virtual AP, though it carries its radio's
// comment, not a radio Amberwall leaves as it is, though someone labelled it
// 5g, and not one whose comment names no band Amberwall sets up.
func TestTheRadioPollerAsksOnlyAmberwallsRadiosThatAreOn(t *testing.T) {
	r := newMonitorRouter()
	obs, err := NewRadioPoller().Poll(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	want := []RadioState{
		{Name: "wifi1", Band: "5g", State: "failed", About: "no available channels"},
		{Name: "wifi2", Band: "2g", State: "running"},
	}
	if obs.Kind != KindRadios || !reflect.DeepEqual(obs.Radios, want) {
		t.Errorf("obs = %+v, want the two radios' states %+v", obs, want)
	}
	if asked := []map[string]string{{"numbers": "wifi1", "once": ""}, {"numbers": "wifi2", "once": ""}}; !reflect.DeepEqual(r.asked, asked) {
		t.Errorf("asked %v, want each of Amberwall's radios once: %v", r.asked, asked)
	}
}

// TestTheRadioPollerNeverAsksARadioThatIsSwitchedOff: a radio the household
// has switched off is not read and not listed, though it would answer
// failed.
func TestTheRadioPollerNeverAsksARadioThatIsSwitchedOff(t *testing.T) {
	r := newMonitorRouter()
	r.Tables["interface/wifi"][0]["disabled"] = "true"
	obs, err := NewRadioPoller().Poll(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if want := []RadioState{{Name: "wifi2", Band: "2g", State: "running"}}; !reflect.DeepEqual(obs.Radios, want) {
		t.Errorf("radios = %+v, want only the radio that is on: %+v", obs.Radios, want)
	}
	if asked := []map[string]string{{"numbers": "wifi2", "once": ""}}; !reflect.DeepEqual(r.asked, asked) {
		t.Errorf("asked %v, want only the radio that is on: %v", r.asked, asked)
	}
}

// TestTheRadioPollerListsARadioItCouldNotRead: a radio whose state could not
// be read is listed with no state, which says nothing either way, and the
// others are still read.
func TestTheRadioPollerListsARadioItCouldNotRead(t *testing.T) {
	r := newMonitorRouter()
	delete(r.states, "wifi1")
	obs, err := NewRadioPoller().Poll(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	want := []RadioState{{Name: "wifi1", Band: "5g"}, {Name: "wifi2", Band: "2g", State: "running"}}
	if !reflect.DeepEqual(obs.Radios, want) {
		t.Errorf("radios = %+v, want %+v", obs.Radios, want)
	}
}

// TestTheRadioPollerRetiresOnARouterWithNoWifi: a router without Wi-Fi, by
// a missing menu or an empty one, retires the poller, as the Wi-Fi poller
// does, and no radio is asked.
func TestTheRadioPollerRetiresOnARouterWithNoWifi(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		rows         []routeros.Object
	}{
		{name: "no Wi-Fi menu", reason: "menu absent on this device"},
		{name: "no Wi-Fi interfaces", reason: "no wireless interfaces on this device", rows: []routeros.Object{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &monitorRouter{Fake: routeros.NewFake()}
			if tc.rows != nil {
				r.Tables["interface/wifi"] = tc.rows
			}
			obs, err := NewRadioPoller().Poll(context.Background(), r)
			var dr *disableErr
			if !errors.Is(err, ErrDisable) || !errors.As(err, &dr) || dr.reason != tc.reason {
				t.Errorf("err = %v, want the poller retired: %s", err, tc.reason)
			}
			if obs.Kind != KindRadios || len(obs.Radios) != 0 {
				t.Errorf("retiring obs = %+v, want an empty radios read to clear the engine's failed radios", obs)
			}
			if len(r.asked) != 0 {
				t.Errorf("asked %v, want nothing", r.asked)
			}
		})
	}
}
