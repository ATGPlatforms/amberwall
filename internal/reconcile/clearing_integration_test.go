//go:build integration

package reconcile

import (
	"context"
	"fmt"
	"maps"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/intent/intenttest"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// M5b's proofs on real RouterOS (spec §7.4). The unit tests can only say what
// Amberwall sends; these say what the router keeps. Each clearing form was
// measured by hand first (the ledger's spikes 3, 6 and 7, probes 15 to 17),
// and these tests hold the product to those measurements.

// testComment marks every row these tests make by hand. It is not an
// Amberwall marker ("aw:" is), so the live reader treats each row as a
// stranger's, and nothing fills in what the row leaves out.
const testComment = "aw-test:m5b"

// managedMenu is a managed menu by its script path.
func managedMenu(t *testing.T, script string) render.Menu {
	t.Helper()
	m, ok := render.MenuFor(script)
	if !ok {
		t.Fatalf("%s is not a managed menu", script)
	}
	return m
}

// addRow makes one row and removes it again when the test ends.
func addRow(t *testing.T, rig *chrRig, m render.Menu, props map[string]string) string {
	t.Helper()
	id, err := rig.rest.Add(context.Background(), m.Path, props)
	if err != nil {
		t.Fatalf("add %s %v: %v", m.Script, props, err)
	}
	t.Cleanup(func() {
		if err := rig.rest.Remove(context.Background(), m.Path, id); err != nil {
			t.Errorf("remove %s %s: %v", m.Script, id, err)
		}
	})
	return id
}

// setRow writes props to one row through execOp, the product's own write
// path: NotSet becomes "!prop" there and nowhere else. id is "" for a
// singleton.
func setRow(t *testing.T, rig *chrRig, m render.Menu, id string, props map[string]string) {
	t.Helper()
	op := Op{Kind: OpSet, Menu: m.Script, Path: m.Path, ID: id, Props: props}
	if err := execOp(context.Background(), rig.rest, op, map[string]string{}, nil); err != nil {
		t.Fatalf("%s: %v", op.Line(), err)
	}
}

// readRaw prints one row the way the live reader does, with the menu's own
// proplist and REST's booleans normalised, and nothing more: no AbsentMeans
// fill, so a property RouterOS leaves out stays out. id is "" for a
// singleton.
func readRaw(t *testing.T, rig *chrRig, m render.Menu, id string) routeros.Object {
	t.Helper()
	opts := &routeros.PrintOptions{PropList: proplist(m)}
	if id != "" {
		opts.Query = []string{".id=" + id}
	}
	return onlyRow(t, rig, m, opts, id)
}

// liveByComment is readRaw for a row Amberwall made, found by its marker.
func liveByComment(t *testing.T, rig *chrRig, m render.Menu, comment string) routeros.Object {
	t.Helper()
	return onlyRow(t, rig, m, &routeros.PrintOptions{PropList: proplist(m), Query: []string{"comment=" + comment}}, comment)
}

func onlyRow(t *testing.T, rig *chrRig, m render.Menu, opts *routeros.PrintOptions, what string) routeros.Object {
	t.Helper()
	rows, err := rig.rest.Print(context.Background(), m.Path, opts)
	if err != nil {
		t.Fatalf("print %s: %v", m.Script, err)
	}
	if len(rows) != 1 {
		t.Fatalf("print %s %s: %d rows, want 1", m.Script, what, len(rows))
	}
	return normalizeRow(m, rows[0])
}

// readsAs reports whether a raw row says what want says, the way the differ
// reads it: NotSet is absent; anything else is present and equal, or absent
// where absent already means it ("" always does, and AbsentMeans names the
// rest).
func readsAs(m render.Menu, row routeros.Object, prop, want string) bool {
	got, present := row[prop]
	switch {
	case want == render.NotSet:
		return !present
	case present:
		return got == want
	default:
		return want == "" || m.AbsentMeans[prop] == want
	}
}

// described is want in a failure message.
func described(want string) string {
	if want == render.NotSet {
		return "absent"
	}
	return strconv.Quote(want)
}

// read is a raw property in a failure message.
func read(row routeros.Object, prop string) string {
	if v, ok := row[prop]; ok {
		return strconv.Quote(v)
	}
	return "absent"
}

// unsetCase is one Unsettable property's round trip: a row made with the
// property set, then the household edit that clears it, with the rest of the
// edit in the same PATCH, as execOp writes a real one.
type unsetCase struct {
	add, set map[string]string
}

// unsetCases mirrors the edits that clear each property in the product (spec
// §4). The filter rows are switched off and sit at the chain's end, so none
// of them ever matches a packet.
var unsetCases = map[string]unsetCase{
	// A scheduled port rule set to "at any time".
	"/ip/firewall/filter time": {
		add: map[string]string{"chain": "forward", "action": "drop", "disabled": "yes", "protocol": "tcp", "dst-port": "8443", "in-interface-list": "!WAN", "time": "9h-17h,mon,tue,wed,thu,fri"},
		set: map[string]string{}},
	// A port rule that becomes an address rule: dst-port and protocol go in
	// one PATCH, which RouterOS checks as a whole (spike 6).
	"/ip/firewall/filter protocol": {
		add: map[string]string{"chain": "forward", "action": "drop", "disabled": "yes", "protocol": "tcp", "dst-port": "8080", "in-interface-list": "!WAN"},
		set: map[string]string{"dst-address": "198.51.100.0/24", "dst-port": render.NotSet}},
	// A port rule that becomes a domain rule.
	"/ip/firewall/filter dst-port": {
		add: map[string]string{"chain": "forward", "action": "drop", "disabled": "yes", "protocol": "tcp", "dst-port": "8080", "in-interface-list": "!WAN"},
		set: map[string]string{"dst-address-list": "aw-test-dom", "protocol": render.NotSet}},
	// An address rule that becomes a port rule.
	"/ip/firewall/filter dst-address": {
		add: map[string]string{"chain": "forward", "action": "drop", "disabled": "yes", "dst-address": "198.51.100.0/24", "in-interface-list": "!WAN"},
		set: map[string]string{"protocol": "tcp", "dst-port": "8080"}},
	// A domain rule that becomes an address rule.
	"/ip/firewall/filter dst-address-list": {
		add: map[string]string{"chain": "forward", "action": "drop", "disabled": "yes", "dst-address-list": "aw-test-dom", "src-address-list": "aw-test-grp"},
		set: map[string]string{"dst-address": "203.0.113.0/24"}},
	// A group's rule that becomes everyone's.
	"/ip/firewall/filter src-address-list": {
		add: map[string]string{"chain": "forward", "action": "drop", "disabled": "yes", "dst-address": "192.0.2.0/24", "src-address-list": "aw-test-grp"},
		set: map[string]string{"in-interface-list": "!WAN"}},
	// Everyone's rule that becomes a group's.
	"/ip/firewall/filter in-interface-list": {
		add: map[string]string{"chain": "forward", "action": "drop", "disabled": "yes", "dst-address": "192.0.2.0/24", "in-interface-list": "!WAN"},
		set: map[string]string{"src-address-list": "aw-test-grp"}},
	// A scheduled block for everyone whose schedule is taken off (spec §4.2).
	"/ip/dns/static forward-to": {
		add: map[string]string{"name": "aw-test-unset.example", "type": "FWD", "forward-to": "aw-upstream", "address-list": "aw-test-dom"},
		set: map[string]string{"type": "NXDOMAIN", "address-list": ""}},
	// A fixed channel set back to automatic.
	"/interface/wifi/channel frequency": {
		add: map[string]string{"name": "aw-test-unset-ch", "band": "2ghz-ax", "width": "20/40mhz", "frequency": "2437"},
		set: map[string]string{}},
	// A network moved onto the main network.
	"/interface/wifi/datapath vlan-id": {
		add: map[string]string{"name": "aw-test-unset-dp", "vlan-id": "20"},
		set: map[string]string{}},
	// A fixed power set back to automatic.
	"/interface/wifi/configuration tx-power": {
		add: map[string]string{"name": "aw-test-unset-cfg", "ssid": "AwTestUnset", "mode": "ap", "country": "United Kingdom", "tx-power": "17"},
		set: map[string]string{}},
}

// Every Unsettable property clears on RouterOS through the product's own
// write (spec §7.4). RouterOS answers 200 to "!prop" on a property it cannot
// unset and changes nothing (spike 6), so the only proof is the read after.
func TestManagedIntegrationEveryUnsettablePropertyClears(t *testing.T) {
	rig := ensureManagedCHR(t)
	proved := 0
	for _, m := range render.Managed() {
		for _, prop := range m.Unsettable {
			name := m.Script + " " + prop
			if m.Script == "/interface/wifi" {
				// A radio is hardware, and the CHR has none. The bench
				// proves this one (spec §7.4).
				t.Logf("skipped %s: the CHR has no radios", name)
				continue
			}
			c, ok := unsetCases[name]
			if !ok {
				t.Errorf("%s is Unsettable but has no case here. RouterOS ignores a clear it cannot do, "+
					"so each property is proven to clear before the renderer relies on it", name)
				continue
			}
			proved++
			t.Run(strings.ReplaceAll(strings.TrimPrefix(name, "/"), "/", "_"), func(t *testing.T) {
				add := maps.Clone(c.add)
				add["comment"] = testComment
				id := addRow(t, rig, m, add)
				if got := readRaw(t, rig, m, id); got[prop] != c.add[prop] {
					t.Fatalf("the row was made with %s=%s but reads %s: there is nothing to clear", prop, c.add[prop], read(got, prop))
				}
				edit := maps.Clone(c.set)
				edit[prop] = render.NotSet
				setRow(t, rig, m, id, edit)
				got := readRaw(t, rig, m, id)
				for k, v := range edit {
					if !readsAs(m, got, k, v) {
						t.Errorf("after the edit %s reads %s, want %s", k, read(got, k), described(v))
					}
				}
			})
		}
	}
	if proved != len(unsetCases) {
		t.Errorf("%d cases, %d of them for an Unsettable property: a case for a property that is no longer Unsettable proves nothing",
			len(unsetCases), proved)
	}
	if proved < 11 {
		t.Fatalf("proved %d Unsettable properties, want at least 11", proved)
	}
}

// offCase is one off value's round trip: a row made with the property on,
// then the edit that writes its off value. with is the rest of that edit.
type offCase struct {
	menu, prop, on, off string
	add, with           map[string]string
}

// offCases is every off value spec §4 names, bar disabled, which
// TestManagedIntegrationARowSwitchedOffReadsTrue proves. The firewall rows
// sit in a chain nothing jumps to. The /ip/dns rows are the router's own
// settings: the test sets the on value first and puts the original back.
var offCases = []offCase{
	{menu: "/ip/firewall/filter", prop: "log", on: "yes", off: "no", add: map[string]string{"chain": "aw-test-m5b", "action": "drop"}},
	{menu: "/ip/firewall/filter", prop: "log-prefix", on: "aw-test:", off: "", add: map[string]string{"chain": "aw-test-m5b", "action": "drop"}},
	{menu: "/ip/firewall/raw", prop: "log", on: "yes", off: "no", add: map[string]string{"chain": "aw-test-m5b", "action": "drop"}},
	{menu: "/ip/firewall/raw", prop: "log-prefix", on: "aw-test:", off: "", add: map[string]string{"chain": "aw-test-m5b", "action": "drop"}},
	{menu: "/ipv6/firewall/filter", prop: "log", on: "yes", off: "no", add: map[string]string{"chain": "aw-test-m5b", "action": "drop"}},
	{menu: "/ipv6/firewall/filter", prop: "log-prefix", on: "aw-test:", off: "", add: map[string]string{"chain": "aw-test-m5b", "action": "drop"}},
	{menu: "/ip/dns/static", prop: "match-subdomain", on: "yes", off: "no", add: map[string]string{"name": "aw-test-sub.example", "type": "NXDOMAIN"}},
	{menu: "/ip/dns/static", prop: "address-list", on: "aw-test-dom", off: "", add: map[string]string{"name": "aw-test-list.example", "type": "FWD", "forward-to": "aw-upstream"}},
	{menu: "/ip/dns/forwarders", prop: "doh-servers", on: "https://dns.quad9.net/dns-query", off: "", add: map[string]string{"name": "aw-test-fwd", "dns-servers": "10.0.2.3"}},
	{menu: "/ipv6/dhcp-client", prop: "pool-name", on: "aw-test-pd", off: "",
		add:  map[string]string{"interface": "aw-test-br", "request": "prefix", "add-default-route": "no", "use-peer-dns": "no", "disabled": "yes"},
		with: map[string]string{"request": "address"}},
	{menu: "/interface/wifi/configuration", prop: "hide-ssid", on: "yes", off: "no", add: map[string]string{"name": "aw-test-off-cfg", "ssid": "AwTestOff", "mode": "ap", "country": "United Kingdom"}},
	{menu: "/ip/dns", prop: "use-doh-server", on: "https://dns.quad9.net/dns-query", off: ""},
	{menu: "/ip/dns", prop: "verify-doh-cert", on: "yes", off: "no"},
	{menu: "/ip/dns", prop: "mdns-repeat-ifaces", on: "bridge", off: ""},
}

// Every off value reads back as the differ expects (spec §7.4): present and
// equal, or absent where absent means the off value.
func TestManagedIntegrationEveryOffValueReadsBack(t *testing.T) {
	ctx := context.Background()
	rig := ensureManagedCHR(t)
	covered := map[string]bool{}
	for _, c := range offCases {
		covered[c.menu+" "+c.prop] = true
	}
	for _, m := range render.Managed() {
		for prop := range m.AbsentMeans {
			// disabled: the switched-off test below. A write-only property
			// is never read back at all.
			if prop == "disabled" || m.IsWriteOnly(prop) {
				continue
			}
			if !covered[m.Script+" "+prop] {
				t.Errorf("%s %s has an AbsentMeans entry but no case here: absent is read as the off value "+
					"only because RouterOS was shown to read the off value back that way", m.Script, prop)
			}
		}
	}
	// The DHCPv6 client needs an interface of its own.
	addRow(t, rig, managedMenu(t, "/interface/bridge"), map[string]string{"name": "aw-test-br", "comment": testComment})
	ran := 0
	for _, c := range offCases {
		m := managedMenu(t, c.menu)
		ran++
		t.Run(strings.ReplaceAll(strings.TrimPrefix(c.menu+" "+c.prop, "/"), "/", "_"), func(t *testing.T) {
			id := ""
			if m.Identity == render.Singleton {
				was := readRaw(t, rig, m, "")[c.prop]
				t.Cleanup(func() {
					if _, err := rig.rest.Command(ctx, m.Path+"/set", map[string]string{c.prop: was}); err != nil {
						t.Errorf("put %s %s back to %q: %v", c.menu, c.prop, was, err)
					}
				})
				setRow(t, rig, m, "", map[string]string{c.prop: c.on})
			} else {
				add := maps.Clone(c.add)
				add[c.prop] = c.on
				add["comment"] = testComment
				id = addRow(t, rig, m, add)
			}
			if got := readRaw(t, rig, m, id); !readsAs(m, got, c.prop, c.on) {
				t.Fatalf("made with %s=%s, the row reads %s: there is nothing to switch off", c.prop, c.on, read(got, c.prop))
			}
			edit := maps.Clone(c.with)
			if edit == nil {
				edit = map[string]string{}
			}
			edit[c.prop] = c.off
			setRow(t, rig, m, id, edit)
			got := readRaw(t, rig, m, id)
			t.Logf("%s=%q reads %s", c.prop, c.off, read(got, c.prop))
			for k, v := range edit {
				if !readsAs(m, got, k, v) {
					t.Errorf("after the edit %s reads %s, want %s", k, read(got, k), described(v))
				}
			}
		})
	}
	if ran < 14 {
		t.Fatalf("ran %d off values, want at least 14", ran)
	}
}

// q1Rows makes one row in each menu that states disabled because of Q1
// (Task 14), in an order that lets each row name the ones before it. None
// carries traffic: the bridges have no physical port, the lists are this
// test's own, and the Kid-Control device is a locally administered MAC.
var q1Rows = []struct {
	menu string
	add  map[string]string
}{
	{"/interface/bridge", map[string]string{"name": "aw-test-q1-br"}},
	{"/interface/vlan", map[string]string{"name": "aw-test-q1-vlan", "interface": "aw-test-q1-parent", "vlan-id": "99"}},
	{"/interface/bridge/port", map[string]string{"bridge": "aw-test-q1-br", "interface": "aw-test-q1-vlan"}},
	{"/interface/bridge/vlan", map[string]string{"bridge": "aw-test-q1-br", "vlan-ids": "99", "tagged": "aw-test-q1-br"}},
	{"/interface/list/member", map[string]string{"list": "aw-test-q1-list", "interface": "aw-test-q1-br"}},
	{"/ip/dns/forwarders", map[string]string{"name": "aw-test-q1-fwd", "dns-servers": "10.0.2.3"}},
	{"/ip/firewall/address-list", map[string]string{"list": "aw-test-q1", "address": "192.0.2.77"}},
	{"/ipv6/firewall/address-list", map[string]string{"list": "aw-test-q1", "address": "2001:db8::77"}},
	{"/ip/kid-control", map[string]string{"name": "aw-test-q1-kc", "mon": "7h-20h"}},
	{"/ip/kid-control/device", map[string]string{"name": "aw-test-q1-dev", "user": "aw-test-q1-kc", "mac-address": "02:00:00:00:15:01"}},
	{"/interface/wifi/channel", map[string]string{"name": "aw-test-q1-ch", "band": "2ghz-ax", "width": "20mhz"}},
	{"/interface/wifi/security", map[string]string{"name": "aw-test-q1-sec", "authentication-types": "wpa2-psk", "passphrase": "aw-test-q1-passphrase"}},
	{"/interface/wifi/datapath", map[string]string{"name": "aw-test-q1-dp"}},
	{"/interface/wifi/configuration", map[string]string{"name": "aw-test-q1-cfg", "ssid": "AwTestQ1", "mode": "ap", "country": "United Kingdom"}},
}

// A row switched off reads so on RouterOS, in every menu Q1 states disabled
// on (Task 14). The add states disabled=no, as the product's add does; a
// hand switch-off then reads yes, and the product's edit puts it back.
func TestManagedIntegrationARowSwitchedOffReadsTrue(t *testing.T) {
	rig := ensureManagedCHR(t)
	// Q1's menus list disabled and leave it out of a stranger's fingerprint.
	want := map[string]bool{}
	for _, m := range render.Managed() {
		if m.IsNotFingerprinted("disabled") {
			want[m.Script] = true
		}
	}
	// Two rows the ones under test hang off.
	addRow(t, rig, managedMenu(t, "/interface/bridge"), map[string]string{"name": "aw-test-q1-parent", "comment": testComment})
	addRow(t, rig, managedMenu(t, "/interface/list"), map[string]string{"name": "aw-test-q1-list", "comment": testComment})
	proved := 0
	for _, r := range q1Rows {
		if !want[r.menu] {
			t.Errorf("%s has a row here but is not a menu Q1 states disabled on", r.menu)
			continue
		}
		delete(want, r.menu)
		m := managedMenu(t, r.menu)
		add := maps.Clone(r.add)
		add["disabled"] = "no"
		if !strings.HasPrefix(r.menu, "/ip/kid-control") { // Kid-Control rows cannot carry a comment
			add["comment"] = testComment
		}
		id := addRow(t, rig, m, add)
		for _, step := range []struct{ set, want string }{{"", "no"}, {"yes", "yes"}, {"no", "no"}} {
			if step.set != "" {
				setRow(t, rig, m, id, map[string]string{"disabled": step.set})
			}
			if got := readRaw(t, rig, m, id); got["disabled"] != step.want {
				t.Errorf("%s: after disabled=%q the row reads disabled %s, want %q", r.menu, step.set, read(got, "disabled"), step.want)
			}
		}
		proved++
	}
	for menu := range want {
		t.Errorf("%s states disabled (Q1) but has no row here", menu)
	}
	if proved < 14 {
		t.Fatalf("proved %d menus, want at least 14", proved)
	}
}

// settles parks doc again and previews it. An apply that converged leaves
// nothing to do; anything left is a property RouterOS keeps in another
// spelling, or a clear that did not take.
func settles(t *testing.T, rig *chrRig, doc *intent.Document) {
	t.Helper()
	ctx := context.Background()
	yaml, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rig.m.PutDraft(ctx, "ci", string(yaml)); err != nil {
		t.Fatal(err)
	}
	p, err := rig.m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p.OpCount != 0 {
		for _, op := range p.Ops {
			t.Logf("residual operation: %s", op)
		}
		t.Fatalf("a second preview wants %d more operations; the apply did not converge", p.OpCount)
	}
}

// restoreFixture applies chr-ci again, so the next test adopts the router it
// expects. It runs from a Cleanup, so it reports rather than stops.
func restoreFixture(t *testing.T, rig *chrRig) {
	t.Helper()
	ctx := context.Background()
	if _, err := rig.m.PutDraft(ctx, "ci", rig.doc); err != nil {
		t.Errorf("the fixture could not be parked: %v", err)
		return
	}
	p, err := rig.m.Preview(ctx)
	if err != nil {
		t.Errorf("the fixture could not be previewed: %v", err)
		return
	}
	if err := rig.m.StartApply(ctx, "ci", p.LiveHash, false); err != nil {
		t.Errorf("the fixture could not be applied: %v", err)
		return
	}
	if state := waitApply(t, rig.m, 8*time.Minute); !state.Result.OK {
		t.Errorf("putting the fixture back failed: %+v", state.Result)
	}
}

// The household with every omitted state on, then every one of them flipped
// (spec §7.4, intenttest.Before and After): the router reads as the second,
// and a drift check finds nothing. Wi-Fi needs radios, so the bench covers
// it; chr-ci has none.
func TestManagedIntegrationBeforeAndAfterHousehold(t *testing.T) {
	ctx := context.Background()
	rig := ensureManagedCHR(t)
	full, err := intent.Load([]byte(rig.doc))
	if err != nil {
		t.Fatal(err)
	}
	before, after := intenttest.Before(t, full), intenttest.After(t, full)
	t.Cleanup(func() { restoreFixture(t, rig) })

	applyDoc(t, rig, before)
	settles(t, rig, before)
	if p := applyDoc(t, rig, after); p.OpCount == 0 {
		t.Fatal("the after household changed nothing, so nothing below was cleared by an apply")
	}
	settles(t, rig, after)

	rep, err := rig.m.CheckDrift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range rep.Items {
		t.Logf("drift: %s %s %s", item.Menu, item.Kind, item.Key)
	}
	if len(rep.Items) != 0 {
		t.Errorf("the router must read as the version it is on; got %d drift items", len(rep.Items))
	}
	// And nothing is left to finish (spec §7.4): the version this Amberwall
	// just recorded renders again as it was applied.
	for _, l := range rep.Leftovers {
		t.Logf("leftover: %s %s %s: %s", l.Op, l.Menu, l.Ref, l.Sentence)
	}
	if len(rep.Leftovers) != 0 {
		t.Errorf("the router must have nothing left to finish; got %d leftovers", len(rep.Leftovers))
	}

	// Every property the after household takes off reads absent: read raw,
	// not through the differ.
	cur, ok, err := rig.st.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatalf("current version = %v %v", ok, err)
	}
	set, err := renderedOf(cur)
	if err != nil {
		t.Fatal(err)
	}
	cleared := 0
	for _, o := range set.Objects {
		m, ok := render.MenuFor(o.Menu)
		if !ok || o.Op != "add" || o.Key == "" || m.Identity != render.ByComment {
			continue
		}
		var gone []string
		for k, v := range o.Props {
			if v == render.NotSet {
				gone = append(gone, k)
			}
		}
		if len(gone) == 0 {
			continue
		}
		row := liveByComment(t, rig, m, "aw:"+o.Key)
		for _, k := range gone {
			cleared++
			if _, present := row[k]; present {
				t.Errorf("%s aw:%s: %s reads %s, want absent", o.Menu, o.Key, k, read(row, k))
			}
		}
	}
	// Not fatal: a clear the render stopped stating drops out of this
	// sweep, and the checks by name below say which one it was.
	if cleared < 30 {
		t.Errorf("checked %d cleared properties, want at least 30", cleared)
	}

	// Each flip, by name.
	for _, c := range []struct {
		menu, comment string
		want          map[string]string
	}{
		{"/ip/firewall/filter", "aw:rule:m5b-time", map[string]string{"time": render.NotSet, "dst-port": "8443", "protocol": "tcp"}},
		{"/ip/firewall/filter", "aw:rule:m5b-port", map[string]string{"dst-address": "198.51.100.0/24", "dst-port": render.NotSet, "protocol": render.NotSet}},
		{"/ip/firewall/filter", "aw:rule:m5b-domain", map[string]string{"dst-address": "203.0.113.0/24", "dst-address-list": render.NotSet}},
		{"/ip/firewall/filter", "aw:rule:m5b-scope", map[string]string{"in-interface-list": "!WAN", "src-address-list": render.NotSet}},
		{"/ip/dns/static", "aw:rule:m5b-everyone:dns", map[string]string{"type": "NXDOMAIN", "forward-to": render.NotSet, "address-list": "", "match-subdomain": "no"}},
		{"/ip/firewall/filter", "aw:fw:fwd:block-dot", map[string]string{"log": "no", "log-prefix": ""}},
		{"/ip/firewall/filter", "aw:fw:fwd:block-doh", map[string]string{"log": "no", "log-prefix": ""}},
		{"/ipv6/firewall/filter", "aw:fw6:fwd:block-dot", map[string]string{"log": "no", "log-prefix": ""}},
		{"/ipv6/firewall/filter", "aw:fw6:fwd:block-doh", map[string]string{"log": "no", "log-prefix": ""}},
		{"/ip/dns/static", "aw:dns:block:m5b-subdomains.example", map[string]string{"match-subdomain": "no"}},
		{"/ip/dns/static", "aw:dns:allow:m5b-allowed.example", map[string]string{"match-subdomain": "no"}},
		{"/ip/dns/forwarders", "aw:dns:forwarder:upstream", map[string]string{"doh-servers": ""}},
		{"/ipv6/dhcp-client", "aw:wan:dhcpv6-client", map[string]string{"pool-name": "", "request": "address"}},
	} {
		m := managedMenu(t, c.menu)
		row := liveByComment(t, rig, m, c.comment)
		for k, v := range c.want {
			if !readsAs(m, row, k, v) {
				t.Errorf("%s %s: %s reads %s, want %s", c.menu, c.comment, k, read(row, k), described(v))
			}
		}
	}
	dns := managedMenu(t, "/ip/dns")
	row := readRaw(t, rig, dns, "")
	for k, v := range map[string]string{"use-doh-server": "", "verify-doh-cert": "no", "mdns-repeat-ifaces": ""} {
		if !readsAs(dns, row, k, v) {
			t.Errorf("/ip/dns: %s reads %s, want %s", k, read(row, k), described(v))
		}
	}
	// And the rows the after household no longer has.
	for _, c := range []struct{ menu, comment string }{
		{"/ip/dns/static", "aw:rule:m5b-domain:dns"},
		{"/ip/firewall/filter", "aw:rule:m5b-everyone"},
		{"/ipv6/firewall/filter", "aw:rule:m5b-everyone:v6"},
	} {
		rows, err := rig.rest.Print(ctx, managedMenu(t, c.menu).Path, &routeros.PrintOptions{PropList: []string{"comment"}, Query: []string{"comment=" + c.comment}})
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 0 {
			t.Errorf("%s %s survived an apply of a household without it", c.menu, c.comment)
		}
	}
}

// resolvesBothFamilies reports whether this host can resolve name over IPv4
// and IPv6. The CHR asks the host's resolver (QEMU's 10.0.2.3), so without
// both answers here the router cannot fill both lists.
func resolvesBothFamilies(name string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, network := range []string{"ip4", "ip6"} {
		if ips, err := net.DefaultResolver.LookupIP(ctx, network, name); err != nil || len(ips) == 0 {
			return false
		}
	}
	return true
}

// listEntries counts a list's entries in one family's address-list menu,
// waiting up to within for the first.
func listEntries(t *testing.T, rig *chrRig, path, list string, within time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		rows, err := rig.rest.Print(context.Background(), path, &routeros.PrintOptions{
			PropList: []string{"address", "list", "dynamic"}, Query: []string{"list=" + list}})
		if err != nil {
			t.Fatalf("print %s: %v", path, err)
		}
		if len(rows) > 0 || time.Now().After(deadline) {
			t.Logf("%s %s: %v", path, list, rows)
			return len(rows)
		}
		time.Sleep(time.Second)
	}
}

// A scheduled domain block for everyone fills its list for both address
// families, and both drop rows carry the schedule (spec §4.2, §7.4). The
// days are a weekend: RouterOS keeps them Sunday first, so the apply settling
// is Task 9a's proof on a real router too.
func TestManagedIntegrationAScheduledEveryoneBlockFillsBothFamilies(t *testing.T) {
	ctx := context.Background()
	name := chrEnv("AW_CHR_DUAL_STACK_NAME", "cloudflare.com")
	if !resolvesBothFamilies(name) {
		t.Skipf("this host cannot resolve %s over both IPv4 and IPv6, and the CHR asks this host's resolver; "+
			"set AW_CHR_DUAL_STACK_NAME to a name that has both", name)
	}
	rig := ensureManagedCHR(t)
	full, err := intent.Load([]byte(rig.doc))
	if err != nil {
		t.Fatal(err)
	}
	// A key of this run's own: RouterOS fills a list once per address, and
	// an entry removed by hand never comes back, not even through a new FWD
	// row after a cache flush (probe 20). An earlier run's cleanup would
	// leave this run's list empty for good.
	key := fmt.Sprintf("m5b-weekend-%d", time.Now().Unix())
	doc := intenttest.Clone(t, full)
	doc.WAN.IPv6 = intent.IPv6{Enabled: true}
	doc.Rules = append(doc.Rules, intent.Rule{Key: key, Name: "M5b weekend", Enabled: true, Action: "block",
		Target: intent.Target{Type: "domain", Value: name}, Scope: intent.Scope{Type: "all"}, Direction: "outbound",
		Schedule: &intent.RuleSchedule{Days: []string{"sat", "sun"}, From: "09:00", To: "17:00"}})
	list := "aw-dom-" + key
	families := []string{"ip/firewall/address-list", "ipv6/firewall/address-list"}
	t.Cleanup(func() { restoreFixture(t, rig) })
	t.Cleanup(func() {
		// The resolver's entries are dynamic, and outlive the FWD row that
		// made them (probe 21): no apply removes them.
		for _, path := range families {
			rows, err := rig.rest.Print(context.Background(), path, &routeros.PrintOptions{PropList: []string{".id"}, Query: []string{"list=" + list}})
			if err != nil {
				t.Errorf("print %s: %v", path, err)
				continue
			}
			for _, r := range rows {
				if err := rig.rest.Remove(context.Background(), path, r[".id"]); err != nil {
					t.Errorf("remove %s %s: %v", path, r[".id"], err)
				}
			}
		}
	})

	applyDoc(t, rig, doc)
	settles(t, rig, doc)

	v4 := liveByComment(t, rig, managedMenu(t, "/ip/firewall/filter"), "aw:rule:"+key)
	v6 := liveByComment(t, rig, managedMenu(t, "/ipv6/firewall/filter"), "aw:rule:"+key+":v6")
	for family, row := range map[string]routeros.Object{"IPv4": v4, "IPv6": v6} {
		if row["time"] == "" || row["dst-address-list"] != list || row["in-interface-list"] != "!WAN" {
			t.Errorf("the %s drop reads time %s, dst-address-list %s, in-interface-list %s; want the schedule, %s and !WAN",
				family, read(row, "time"), read(row, "dst-address-list"), read(row, "in-interface-list"), list)
		}
	}
	if v4["time"] != v6["time"] {
		t.Errorf("the two drops carry different schedules: %q and %q", v4["time"], v6["time"])
	}
	lookup := liveByComment(t, rig, managedMenu(t, "/ip/dns/static"), "aw:rule:"+key+":dns")
	if lookup["type"] != "FWD" || lookup["address-list"] != list {
		t.Fatalf("the lookup row reads type %s, address-list %s; want FWD and %s", read(lookup, "type"), read(lookup, "address-list"), list)
	}

	// Spike 7's method: ask the router's own DNS server, as a device on the
	// network does, with the cache flushed so the answer passes the FWD row.
	// The router's query to itself arrives over the loopback, which chr-ci's
	// input chain drops like anything else the LAN did not send (probe 19),
	// so a row of the test's own lets it through, just before that drop.
	filter := managedMenu(t, "/ip/firewall/filter")
	addRow(t, rig, filter, map[string]string{"chain": "input", "action": "accept", "protocol": "udp", "dst-port": "53",
		"src-address": "127.0.0.1", "dst-address": "127.0.0.1", "comment": testComment,
		"place-before": liveByComment(t, rig, filter, "aw:fw:in:drop")[".id"]})
	for _, path := range families {
		if n := listEntries(t, rig, path, list, 0); n != 0 {
			t.Fatalf("%s holds %d entries in %s before any lookup: the check below would prove nothing", path, n, list)
		}
	}
	if _, err := rig.rest.Command(ctx, "ip/dns/cache/flush", nil); err != nil {
		t.Fatal(err)
	}
	for _, family := range []string{"ipv4", "ipv6"} {
		script := fmt.Sprintf(":put [:resolve domain-name=%s type=%s server=127.0.0.1]", name, family)
		out, err := rig.rest.Command(ctx, "execute", map[string]string{"script": script, "as-string": ""})
		if err != nil {
			t.Fatalf("resolving %s over %s through the router: %v", name, family, err)
		}
		// A script that fails still answers 200; the failure is its output.
		if len(out) != 1 || net.ParseIP(out[0]["ret"]) == nil {
			t.Fatalf("resolving %s over %s through the router answered %v, not an address", name, family, out)
		}
		t.Logf("the router resolved %s over %s to %s", name, family, out[0]["ret"])
	}
	for _, path := range families {
		if listEntries(t, rig, path, list, 30*time.Second) == 0 {
			t.Errorf("%s holds nothing in %s after the router resolved %s: the block does not reach this family", path, list, name)
		}
	}
}

// The take-over script's /import takes every off value (spec §7.4). chr-ci's
// own take-over imports the DNS ones; this imports the rest, as rendered for
// a household that has them: hap-ax3-home with every omitted state off. Each
// line is made harmless without touching a property under test: firewall
// rows move to a chain nothing jumps to, names and interfaces become the
// test's own, and the Wi-Fi rows lose their profile references.
func TestManagedIntegrationImportTakesTheOffValues(t *testing.T) {
	ctx := context.Background()
	rig := ensureManagedCHR(t)
	set := mustRender(t, intenttest.After(t, loadDoc(t, "hap-ax3-home.yaml")))
	addRow(t, rig, managedMenu(t, "/interface/bridge"), map[string]string{"name": "aw-test-import-br", "comment": testComment})

	// A row is picked when it states the property under test and not as on,
	// in whatever spelling, so a wrong off value fails the read below
	// instead of dropping out of the pick.
	off := func(o render.Object, prop, on string) bool {
		v, ok := o.Props[prop]
		return ok && v != on
	}
	var imported []render.Object
	for _, o := range set.Objects {
		if o.Op != "add" {
			continue
		}
		o.Props = maps.Clone(o.Props)
		n := strconv.Itoa(len(imported))
		switch {
		case (o.Menu == "/ip/firewall/filter" || o.Menu == "/ip/firewall/raw" || o.Menu == "/ipv6/firewall/filter") && off(o, "log", "yes"):
			o.Props["chain"] = "aw-test-import"
		case o.Menu == "/ip/dns/static" && off(o, "match-subdomain", "yes"):
			o.Props["name"] = n + ".aw-test-import.example"
		case o.Menu == "/ipv6/dhcp-client" && !strings.Contains(o.Props["request"], "prefix"):
			o.Props["interface"] = "aw-test-import-br"
		case o.Menu == "/interface/wifi/configuration" && off(o, "hide-ssid", "yes"):
			o.Props["name"] = "aw-test-import-" + n
			delete(o.Props, "channel")
			delete(o.Props, "security")
			delete(o.Props, "datapath")
		default:
			continue
		}
		o.Key = ""
		o.Props["comment"] = "aw-test:import:" + n
		imported = append(imported, o)
	}
	var script strings.Builder
	perMenu := map[string]int{}
	for _, o := range imported {
		script.WriteString(o.Line() + "\n")
		perMenu[o.Menu]++
	}
	for _, menu := range []string{"/ip/firewall/filter", "/ip/firewall/raw", "/ipv6/firewall/filter", "/ip/dns/static", "/ipv6/dhcp-client", "/interface/wifi/configuration"} {
		if perMenu[menu] == 0 {
			t.Fatalf("hap-ax3-home's after household renders no %s add with an off value: this test lost its input", menu)
		}
	}
	t.Logf("importing %d lines: %v", len(imported), perMenu)

	// Whatever the import makes goes again, even if it stops part way.
	t.Cleanup(func() {
		for menu := range perMenu {
			m := managedMenu(t, menu)
			rows, err := rig.rest.Print(context.Background(), m.Path, &routeros.PrintOptions{PropList: []string{".id", "comment"}})
			if err != nil {
				t.Errorf("print %s: %v", menu, err)
				continue
			}
			for _, r := range rows {
				if strings.HasPrefix(r["comment"], "aw-test:import:") {
					if err := rig.rest.Remove(context.Background(), m.Path, r[".id"]); err != nil {
						t.Errorf("remove %s %s: %v", menu, r[".id"], err)
					}
				}
			}
		}
	})
	const file = "aw-test-import.rsc"
	fileID, err := rig.rest.Add(ctx, "file", map[string]string{"name": file, "contents": script.String()})
	if err != nil {
		t.Fatalf("upload %s: %v", file, err)
	}
	t.Cleanup(func() {
		if err := rig.rest.Remove(context.Background(), "file", fileID); err != nil {
			t.Errorf("remove %s: %v", file, err)
		}
	})
	// A line RouterOS refuses fails the whole call, and nothing after it
	// runs (probe 17).
	if _, err := rig.rest.Command(ctx, "import", map[string]string{"file-name": file, "verbose": "yes"}); err != nil {
		t.Fatalf("RouterOS refused the script: %v\n%s", err, script.String())
	}
	for _, o := range imported {
		m := managedMenu(t, o.Menu)
		row := liveByComment(t, rig, m, o.Props["comment"])
		for k, v := range o.Props {
			if k == "comment" || !containsProp(m.Props, k) || m.IsWriteOnly(k) {
				continue
			}
			if !readsAs(m, row, k, v) {
				t.Errorf("%s: %s reads %s, want %s", o.Line(), k, read(row, k), described(v))
			}
		}
	}
}
