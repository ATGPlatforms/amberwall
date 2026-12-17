package reconcile

import (
	"context"
	"maps"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// The leftovers pass (M5b spec §6.2): what an older Amberwall meant the
// router to hold and never wrote, told apart from drift, from a row the
// version did write, and from a re-tag.

// leftoverLines is each leftover's RouterOS command text, sorted.
func leftoverLines(ops []Op) []string {
	out := make([]string, len(ops))
	for i, o := range ops {
		out[i] = o.Line()
	}
	slices.Sort(out)
	return out
}

func readLive(t *testing.T, f *routeros.Fake) Live {
	t.Helper()
	live, err := ReadLive(context.Background(), f, render.Managed())
	if err != nil {
		t.Fatal(err)
	}
	return live
}

// cloneSet is a deep copy of set, so a test can change one side of a
// comparison and not the other.
func cloneSet(set *render.ResourceSet) *render.ResourceSet {
	out := &render.ResourceSet{Objects: make([]render.Object, len(set.Objects))}
	for i, o := range set.Objects {
		o.Props = maps.Clone(o.Props)
		out.Objects[i] = o
	}
	return out
}

// objectIn is the object in set on menu whose key is key. It fails the test
// when there is none.
func objectIn(t *testing.T, set *render.ResourceSet, menu, key string) *render.Object {
	t.Helper()
	for i := range set.Objects {
		if set.Objects[i].Menu == menu && set.Objects[i].Key == key {
			return &set.Objects[i]
		}
	}
	t.Fatalf("the set has no %s object keyed %q", menu, key)
	return nil
}

// withoutObjects is set without the objects on menu keyed key or targeting
// target: a version that never wrote that row.
func withoutObjects(set *render.ResourceSet, menu, key, target string) *render.ResourceSet {
	out := cloneSet(set)
	out.Objects = slices.DeleteFunc(out.Objects, func(o render.Object) bool {
		return o.Menu == menu && (o.Key == key || (target != "" && o.Target == target))
	})
	return out
}

// dropRow removes the row at path whose comment is comment from f.
func dropRow(t *testing.T, f *routeros.Fake, path, comment string) {
	t.Helper()
	n := len(f.Tables[path])
	f.Tables[path] = slices.DeleteFunc(f.Tables[path], func(r routeros.Object) bool { return r["comment"] == comment })
	if len(f.Tables[path]) != n-1 {
		t.Fatalf("the router has no %s row %s to drop", path, comment)
	}
}

// Every fixture's stale router holds these: the household moved from
// "before" to "after", and an older Amberwall wrote the move by leaving
// properties out.
var staleEverywhere = []string{
	"/ip/dns set singleton mdns-repeat-ifaces= use-doh-server= verify-doh-cert=no",
	"/ip/dns/forwarders set aw:dns:forwarder:upstream doh-servers=",
	"/ip/dns/static set aw:dns:allow:m5b-allowed.example match-subdomain=no",
	"/ip/dns/static set aw:dns:block:m5b-subdomains.example match-subdomain=no",
	"/ip/dns/static set aw:rule:m5b-everyone:dns match-subdomain=no",
	"/ip/firewall/filter set aw:fw:fwd:block-doh log=no log-prefix=",
	"/ip/firewall/filter set aw:fw:fwd:block-dot log=no log-prefix=",
	"/ip/firewall/filter set aw:rule:m5b-domain !dst-address-list",
	"/ip/firewall/filter set aw:rule:m5b-port !dst-port !protocol",
	"/ip/firewall/filter set aw:rule:m5b-scope !src-address-list",
	"/ip/firewall/filter set aw:rule:m5b-time !time",
	"/ipv6/dhcp-client set aw:wan:dhcpv6-client pool-name=",
	"/ipv6/firewall/filter set aw:fw6:fwd:block-doh log=no log-prefix=",
	"/ipv6/firewall/filter set aw:fw6:fwd:block-dot log=no log-prefix=",
}

// The two home fixtures also block domains by name and switch threat lists on.
var staleWithLists = []string{
	"/ip/dns/static set aw:dns:allow:needed.example.net match-subdomain=no",
	"/ip/dns/static set aw:dns:block:example.com match-subdomain=no",
	"/ip/firewall/raw set aw:fw:raw:threat-dst:dshield log=no log-prefix=",
	"/ip/firewall/raw set aw:fw:raw:threat-dst:feodo log=no log-prefix=",
	"/ip/firewall/raw set aw:fw:raw:threat-dst:firehol-level1 log=no log-prefix=",
	"/ip/firewall/raw set aw:fw:raw:threat-dst:spamhaus-drop log=no log-prefix=",
	"/ip/firewall/raw set aw:fw:raw:threat-src:dshield log=no log-prefix=",
	"/ip/firewall/raw set aw:fw:raw:threat-src:feodo log=no log-prefix=",
	"/ip/firewall/raw set aw:fw:raw:threat-src:firehol-level1 log=no log-prefix=",
	"/ip/firewall/raw set aw:fw:raw:threat-src:spamhaus-drop log=no log-prefix=",
}

// And the hAP has Wi-Fi.
var staleWithWifi = []string{
	"/interface/wifi/channel set aw:wifi:ch:2g !frequency",
	"/interface/wifi/configuration set aw:wifi:cfg:guest:2g hide-ssid=no !tx-power",
	"/interface/wifi/configuration set aw:wifi:cfg:guest:5g hide-ssid=no !tx-power",
	"/interface/wifi/configuration set aw:wifi:cfg:home:2g hide-ssid=no !tx-power",
	"/interface/wifi/configuration set aw:wifi:cfg:home:5g hide-ssid=no !tx-power",
	"/interface/wifi/datapath set aw:wifi:dp:guest !vlan-id",
}

// TestLeftoversOnARouterAnOlderAmberwallLeft is the pass's core case: the
// stale router Task 1 captured, the version an older Amberwall stored for
// "after", and this Amberwall's render of the same choices. Every §1 defect is
// listed, cut down to the properties it left behind, and the drift check on
// the same router finds nothing: without the pass, nothing would ever say so.
// On chr-ci the pass lists its management source too, which no older
// Amberwall wrote (managementSource).
func TestLeftoversOnARouterAnOlderAmberwallLeft(t *testing.T) {
	lists := append(slices.Clone(staleEverywhere), staleWithLists...)
	want := map[string][]string{
		"chr-ci":       append(slices.Clone(staleEverywhere), managementSource),
		"rb5009-home":  lists,
		"hap-ax3-home": append(slices.Clone(lists), staleWithWifi...),
	}
	visited := 0
	for _, fx := range preM5bFixtures {
		live := readLive(t, preM5bRouter(t, fx, "stale"))
		stored := preM5bSet(t, fx, "after")
		if drift := Diff(live, stored, Options{Previous: stored}).Drift; len(drift) != 0 {
			t.Fatalf("%s: the drift check finds %+v on the stale router, want nothing", fx, drift)
		}
		got := leftoverLines(Leftovers(live, mustRender(t, preM5bIntent(t, fx, "after")), stored, false))
		wantLines := slices.Clone(want[fx])
		slices.Sort(wantLines)
		if diff := cmp.Diff(wantLines, got); diff != "" {
			t.Errorf("%s leftovers (-want +got):\n%s", fx, diff)
		}
		visited++
	}
	if visited != len(want) {
		t.Fatalf("visited %d fixtures, want %d", visited, len(want))
	}
}

// Review Focus 3: a hand edit made before the upgrade, on something the older
// Amberwall never stated, is invisible to the drift check. The pass lists it,
// in words.
func TestAHandEditBeforeTheUpgradeIsALeftover(t *testing.T) {
	const fx = "hap-ax3-home"
	f := preM5bRouter(t, fx, "base")
	routerRow(f, "ip/firewall/filter", "aw:fw:in:drop")["disabled"] = "true"
	routerRow(f, "interface/wifi/configuration", "aw:wifi:cfg:home:2g")["tx-power"] = "10"
	live := readLive(t, f)
	stored := preM5bSet(t, fx, "base")
	if drift := Diff(live, stored, Options{Previous: stored}).Drift; len(drift) != 0 {
		t.Fatalf("the drift check finds %+v, want nothing: the older Amberwall never stated either property", drift)
	}
	doc := preM5bIntent(t, fx, "base")
	ops := Leftovers(live, mustRender(t, doc), stored, false)
	want := []string{
		"/interface/wifi/configuration set aw:wifi:cfg:home:2g !tx-power",
		"/ip/firewall/filter set aw:fw:in:drop disabled=no",
	}
	if diff := cmp.Diff(want, leftoverLines(ops)); diff != "" {
		t.Fatalf("leftovers (-want +got):\n%s", diff)
	}
	var sentences []string
	for _, l := range Describe(Plan{Ops: ops}, doc) {
		sentences = append(sentences, l.Text)
	}
	slices.Sort(sentences)
	wantSentences := []string{
		"Change Wi-Fi network 'MyHome' on 2.4 GHz: transmit power is now as strong as the country allows",
		"Change block unwanted Internet traffic rule: turn on",
	}
	if diff := cmp.Diff(wantSentences, sentences); diff != "" {
		t.Errorf("sentences (-want +got):\n%s", diff)
	}
}

// A hand edit on something the version stated is drift, and the drift check
// reports it. It is never a leftover, with inputs or without.
func TestAHandEditOnAStatedPropertyIsDriftNotALeftover(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	set := mustRender(t, doc)
	f := routerAfter(t, doc, set)
	routerRow(f, "ip/firewall/filter", "aw:fw:in:drop")["disabled"] = "true"
	routerRow(f, "interface/wifi/configuration", "aw:wifi:cfg:home:2g")["tx-power"] = "10"
	live := readLive(t, f)
	if drift := Diff(live, set, Options{Previous: set}).Drift; len(drift) != 2 {
		t.Fatalf("drift = %+v, want the two hand edits", drift)
	}
	for _, recorded := range []bool{true, false} {
		if got := Leftovers(live, set, set, recorded); len(got) != 0 {
			t.Errorf("recorded %v: leftovers %q, want none: both edits are drift", recorded, leftoverLines(got))
		}
	}
}

// One row can carry both: a property the router no longer holds as stored is
// drift, and one the stored row never stated is a leftover. The leftover
// carries only its own.
func TestALeftoverCarriesOnlyItsOwnProperties(t *testing.T) {
	const fx = "hap-ax3-home"
	f := preM5bRouter(t, fx, "base")
	drop := routerRow(f, "ip/firewall/filter", "aw:fw:in:drop")
	drop["disabled"] = "true" // never stated
	drop["action"] = "accept" // stated
	live := readLive(t, f)
	stored := preM5bSet(t, fx, "base")
	drift := Diff(live, stored, Options{Previous: stored}).Drift
	if len(drift) != 1 || !maps.Equal(drift[0].Want, map[string]string{"action": "drop"}) {
		t.Fatalf("drift = %+v, want the drop rule's action", drift)
	}
	want := []string{"/ip/firewall/filter set aw:fw:in:drop disabled=no"}
	if diff := cmp.Diff(want, leftoverLines(Leftovers(live, mustRender(t, preM5bIntent(t, fx, "base")), stored, false))); diff != "" {
		t.Errorf("leftovers (-want +got):\n%s", diff)
	}
}

// A value this Amberwall states differently for the same choices and the
// same inputs is a leftover while the router still holds the stored value,
// and only for a version that recorded its inputs. Without them, the value
// may differ because an input did: the DNS cache size follows the lists'
// entry counts, which change at every refresh.
func TestAValueStatedDifferentlyIsALeftoverOnlyWithInputs(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	stored := mustRender(t, doc)
	p := testParams
	p.DNSCacheKiB = 65536
	fresh := mustRenderWith(t, doc, p)
	f := routerAfter(t, doc, stored)
	live := readLive(t, f)
	if got := leftoverLines(Leftovers(live, fresh, stored, false)); len(got) != 0 {
		t.Errorf("without inputs: leftovers %q, want none", got)
	}
	want := []string{"/ip/dns set singleton cache-size=" + objectIn(t, fresh, "/ip/dns", "").Props["cache-size"]}
	if diff := cmp.Diff(want, leftoverLines(Leftovers(live, fresh, stored, true))); diff != "" {
		t.Errorf("with inputs: leftovers (-want +got):\n%s", diff)
	}
	f.Tables["ip/dns"][0]["cache-size"] = "1234"
	if got := leftoverLines(Leftovers(readLive(t, f), fresh, stored, true)); len(got) != 0 {
		t.Errorf("with inputs, the cache resized by hand: leftovers %q, want none: that is drift", got)
	}
}

// A stored NotSet the router still holds, by leaving the property out, is
// the router matching the stored row, so a value this Amberwall writes there
// instead is a leftover.
func TestAStoredNotSetTheRouterHoldsIsALeftover(t *testing.T) {
	doc := preM5bIntent(t, "hap-ax3-home", "after")
	stored := mustRender(t, doc)
	if got := objectIn(t, stored, "/ip/firewall/filter", "rule:m5b-time").Props["time"]; got != render.NotSet {
		t.Fatalf("rule m5b-time states time=%q, want NotSet: the rule applies at any time", got)
	}
	fresh := cloneSet(stored)
	objectIn(t, fresh, "/ip/firewall/filter", "rule:m5b-time").Props["time"] = "9h-17h,mon,tue,wed,thu,fri"
	live := readLive(t, routerAfter(t, doc, stored))
	want := []string{"/ip/firewall/filter set aw:rule:m5b-time time=9h-17h,mon,tue,wed,thu,fri"}
	if diff := cmp.Diff(want, leftoverLines(Leftovers(live, fresh, stored, true))); diff != "" {
		t.Errorf("leftovers (-want +got):\n%s", diff)
	}
}

// The router never returns a write-only property, so nothing says whether it
// still holds the stored value.
func TestAWriteOnlyPropertyIsNeverALeftover(t *testing.T) {
	doc := preM5bIntent(t, "hap-ax3-home", "after") // plain DNS
	stored := mustRender(t, doc)
	fresh := cloneSet(stored)
	fwd := objectIn(t, fresh, "/ip/dns/forwarders", "dns:forwarder:upstream")
	if fwd.Props["verify-doh-cert"] != "no" {
		t.Fatalf("the forwarder states verify-doh-cert=%q, want no", fwd.Props["verify-doh-cert"])
	}
	fwd.Props["verify-doh-cert"] = "yes"
	live := readLive(t, routerAfter(t, doc, stored))
	want := []string{"/ip/dns/forwarders set aw:dns:forwarder:upstream verify-doh-cert=yes"}
	if diff := cmp.Diff(want, opLines(Diff(live, fresh, Options{Previous: stored}))); diff != "" {
		t.Fatalf("the diff (-want +got):\n%s", diff)
	}
	if got := leftoverLines(Leftovers(live, fresh, stored, true)); len(got) != 0 {
		t.Errorf("leftovers %q, want none", got)
	}
}

// The stored row a live row is compared with is the one the drift check
// matches it to: the row its tag names, else the row that targets it by name.
// A live row no stored row claims states nothing.
func TestTheStoredRowIsTheOneTheDriftCheckMatches(t *testing.T) {
	const fx = "hap-ax3-home"
	stored := preM5bSet(t, fx, "base")
	fresh := mustRender(t, preM5bIntent(t, fx, "base"))
	radioDrift := func(t *testing.T, f *routeros.Fake) {
		t.Helper()
		drift := Diff(readLive(t, f), stored, Options{Previous: stored}).Drift
		if len(drift) != 1 || drift[0].Menu != "/interface/wifi" || drift[0].Kind != DriftChanged {
			t.Fatalf("drift = %+v, want the radio changed", drift)
		}
	}

	t.Run("a row matched by name under a new key, by its old tag", func(t *testing.T) {
		f := preM5bRouter(t, fx, "base")
		rowWhere(t, f, "interface/wifi", "name", "wifi2")["configuration"] = "aw-cfg-guest-2g"
		radioDrift(t, f)
		live := readLive(t, f)
		want := []string{
			"/interface/wifi set aw:wifi:radio:2g comment=aw:wifi:radio:2g configuration=aw-cfg-home-2g",
			"/interface/wifi set aw:wifi:radio:5g comment=aw:wifi:radio:5g",
			ntpUpgrade,
		}
		if diff := cmp.Diff(want, opLines(Diff(live, fresh, Options{Previous: stored}))); diff != "" {
			t.Fatalf("the diff (-want +got):\n%s", diff)
		}
		if got := leftoverLines(Leftovers(live, fresh, stored, false)); len(got) != 0 {
			t.Errorf("leftovers %q, want none: the configuration is drift, and the comment a re-tag", got)
		}
	})

	t.Run("an untagged row a stored row targets by name", func(t *testing.T) {
		f := preM5bRouter(t, fx, "base")
		radio := rowWhere(t, f, "interface/wifi", "name", "wifi2")
		delete(radio, "comment")
		radio["disabled"] = "true"
		radioDrift(t, f)
		if got := leftoverLines(Leftovers(readLive(t, f), fresh, stored, false)); len(got) != 0 {
			t.Errorf("leftovers %q, want none: the stored row stated both", got)
		}
	})

	t.Run("an untagged row no stored row claims", func(t *testing.T) {
		f := preM5bRouter(t, fx, "base")
		radio := rowWhere(t, f, "interface/wifi", "name", "wifi2")
		delete(radio, "comment")
		radio["disabled"] = "true"
		never := withoutObjects(stored, "/interface/wifi", "wifi:if:home:2g", "")
		if drift := Diff(readLive(t, f), never, Options{Previous: never}).Drift; len(drift) != 0 {
			t.Fatalf("drift = %+v, want none: a radio nothing targets is not drift", drift)
		}
		want := []string{"/interface/wifi set aw:wifi:radio:2g disabled=no"}
		if diff := cmp.Diff(want, leftoverLines(Leftovers(readLive(t, f), fresh, never, false))); diff != "" {
			t.Errorf("leftovers (-want +got):\n%s", diff)
		}
	})

	t.Run("a row matched by name before another stored row's tag reaches it", func(t *testing.T) {
		doc := loadDoc(t, fx+".yaml")
		set := mustRender(t, doc)
		f := routerAfter(t, doc, set)
		// The 2.4 GHz radio carries the 5 GHz row's tag and the 5 GHz radio
		// none, so the drift check matches the 2.4 GHz row to it by name
		// first, and the 5 GHz row to the other radio.
		rowWhere(t, f, "interface/wifi", "name", "wifi2")["comment"] = "aw:wifi:radio:5g"
		delete(rowWhere(t, f, "interface/wifi", "name", "wifi1"), "comment")
		live := readLive(t, f)
		drift := Diff(live, set, Options{Previous: set}).Drift
		if len(drift) != 2 {
			t.Fatalf("drift = %+v, want both radios' tags", drift)
		}
		for _, d := range drift {
			if d.Kind != DriftChanged || len(d.Want) != 1 || d.Want["comment"] == "" {
				t.Fatalf("drift = %+v, want only each radio's tag", drift)
			}
		}
		fresh := cloneSet(set)
		objectIn(t, fresh, "/interface/wifi", "wifi:radio:2g").Props["configuration"] = "aw-cfg-home-2ghz"
		want := []string{"/interface/wifi set aw:wifi:radio:2g configuration=aw-cfg-home-2ghz"}
		if diff := cmp.Diff(want, leftoverLines(Leftovers(live, fresh, set, true))); diff != "" {
			t.Errorf("leftovers (-want +got):\n%s", diff)
		}
	})
}

// An add is a leftover only when the version never wrote the row. A row it
// did write goes back on the router at the next apply, as it always has.
func TestAnAddIsALeftoverOnlyWhenTheVersionNeverWroteTheRow(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	set := mustRender(t, doc)
	for _, tc := range []struct {
		name, path, comment, menu, key, target string
		want                                   []string
	}{
		{name: "an address-list row", path: "ip/firewall/address-list", comment: "aw:fw:mgmt:host",
			menu: "/ip/firewall/address-list", key: "fw:mgmt:host",
			want: []string{"/ip/firewall/address-list add aw:fw:mgmt:host address=192.168.88.10 comment=aw:fw:mgmt:host disabled=no list=aw-mgmt"}},
		{name: "the bridge, whose vlan-filtering is split off", path: "interface/bridge", comment: "aw:net:bridge",
			menu: "/interface/bridge", key: "net:bridge", target: "bridge",
			want: []string{
				"/interface/bridge add aw:net:bridge comment=aw:net:bridge disabled=no name=bridge",
				"/interface/bridge set aw:net:bridge vlan-filtering=yes",
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := routerAfter(t, doc, set)
			dropRow(t, f, tc.path, tc.comment)
			live := readLive(t, f)
			if diff := cmp.Diff(tc.want, leftoverLines(Diff(live, set, Options{Previous: set}).Ops)); diff != "" {
				t.Fatalf("the diff (-want +got):\n%s", diff)
			}
			if got := leftoverLines(Leftovers(live, set, set, true)); len(got) != 0 {
				t.Errorf("the version wrote it: leftovers %q, want none", got)
			}
			never := withoutObjects(set, tc.menu, tc.key, tc.target)
			if diff := cmp.Diff(tc.want, leftoverLines(Leftovers(live, set, never, true))); diff != "" {
				t.Errorf("the version never wrote it: leftovers (-want +got):\n%s", diff)
			}
		})
	}
}

// A take-over is sorted like the add it replaces: a leftover exactly when the
// stored version never wrote the row. A row the version wrote, removed by hand
// and added again switched off, is not one: the next apply takes the copy over
// and switches it on, as the add would have put the row back.
func TestATakeOverIsALeftoverExactlyWhenItsAddWouldBe(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	set := mustRender(t, doc)
	t.Run("the version never wrote the row", func(t *testing.T) {
		f := routerAfter(t, doc, set)
		handCopy(t, f, "interface/bridge/port", "net:main:port:ether2", nil)
		never := withoutObjects(set, bridgePortMenu, "net:main:port:ether2", "")
		want := []string{"/interface/bridge/port set aw:net:main:port:ether2 comment=aw:net:main:port:ether2"}
		if diff := cmp.Diff(want, leftoverLines(Leftovers(readLive(t, f), set, never, true))); diff != "" {
			t.Errorf("leftovers (-want +got):\n%s", diff)
		}
	})
	t.Run("the version wrote it, and it was removed by hand", func(t *testing.T) {
		f := routerAfter(t, doc, set)
		handCopy(t, f, "interface/bridge/port", "net:main:port:ether2",
			func(r routeros.Object) { r["disabled"] = "true" })
		if got := leftoverLines(Leftovers(readLive(t, f), set, set, true)); len(got) != 0 {
			t.Errorf("leftovers %q, want none", got)
		}
	})
}

// A tagged row this Amberwall would not write is always a leftover, whether
// or not the version wrote it. The card says which: a row the version never
// wrote was left on the router (M5c spec §4.7).
func TestARemoveIsAlwaysALeftover(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	set := mustRender(t, doc)
	f := routerAfter(t, doc, set)
	f.Tables["ip/firewall/address-list"] = append(f.Tables["ip/firewall/address-list"],
		routeros.Object{".id": "*old", "address": "10.9.9.9", "list": "aw-old", "comment": "aw:fw:old:thing"})
	live := readLive(t, f)
	wrote := cloneSet(set)
	wrote.Add("/ip/firewall/address-list", "fw:old:thing", map[string]string{"address": "10.9.9.9", "list": "aw-old", "disabled": "no"})
	want := []string{"/ip/firewall/address-list remove aw:fw:old:thing"}
	for _, tc := range []struct {
		name     string
		stored   *render.ResourceSet
		sentence string
	}{
		{"the version wrote it", wrote, "Remove the address list entry no longer in your settings"},
		{"it did not", set, "Remove an address list entry, left on the router and not in your settings"},
	} {
		ops := Leftovers(live, set, tc.stored, false)
		if diff := cmp.Diff(want, leftoverLines(ops)); diff != "" {
			t.Errorf("%s: leftovers (-want +got):\n%s", tc.name, diff)
		}
		if got := reviewOf(Plan{Ops: ops}, doc); got != tc.sentence {
			t.Errorf("%s: the card reads %q, want %q", tc.name, got, tc.sentence)
		}
	}
}

// A move is never a leftover: it rides along with whatever is applied next.
func TestAMoveIsNeverALeftover(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	set := mustRender(t, doc)
	f := routerAfter(t, doc, set)
	rows := f.Tables["ip/firewall/filter"]
	rows[0], rows[1] = rows[1], rows[0]
	live := readLive(t, f)
	moves := 0
	for _, op := range Diff(live, set, Options{Previous: set}).Ops {
		if op.Kind == OpMove {
			moves++
		}
	}
	if moves == 0 {
		t.Fatal("the diff has no move: the test is not testing anything")
	}
	if got := leftoverLines(Leftovers(live, set, set, true)); len(got) != 0 {
		t.Errorf("leftovers %q, want none", got)
	}
}

// A version is older when this Amberwall renders its choices, from its own
// inputs, differently from what it stored: object by object, in order, with
// write-only properties left out.
func TestOlder(t *testing.T) {
	set := mustRender(t, loadDoc(t, "hap-ax3-home.yaml"))
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, s *render.ResourceSet)
		older  bool
	}{
		{name: "the same set", change: func(*testing.T, *render.ResourceSet) {}},
		{name: "a property the stored row lacks", older: true, change: func(t *testing.T, s *render.ResourceSet) {
			delete(objectIn(t, s, "/ip/firewall/filter", "fw:in:drop").Props, "disabled")
		}},
		{name: "a value stated differently", older: true, change: func(t *testing.T, s *render.ResourceSet) {
			objectIn(t, s, "/ip/dns", "").Props["cache-size"] = "4096KiB"
		}},
		{name: "a write-only value stated differently", change: func(t *testing.T, s *render.ResourceSet) {
			objectIn(t, s, "/interface/wifi/security", "wifi:sec:home").Props["passphrase"] = "an older passphrase"
		}},
		{name: "an object keyed differently", older: true, change: func(t *testing.T, s *render.ResourceSet) {
			objectIn(t, s, "/interface/wifi", "wifi:radio:2g").Key = "wifi:if:home:2g"
		}},
		{name: "an object in another menu", older: true, change: func(t *testing.T, s *render.ResourceSet) {
			objectIn(t, s, "/ip/firewall/filter", "fw:in:drop").Menu = "/ipv6/firewall/filter"
		}},
		{name: "an object set, not added", older: true, change: func(t *testing.T, s *render.ResourceSet) {
			objectIn(t, s, "/ip/firewall/filter", "fw:in:drop").Op = "set"
		}},
		{name: "an object aimed at another row", older: true, change: func(t *testing.T, s *render.ResourceSet) {
			objectIn(t, s, "/interface/wifi", "wifi:radio:2g").Target = "wifi3"
		}},
		{name: "a raw line written differently", older: true, change: func(t *testing.T, s *render.ResourceSet) {
			i := slices.IndexFunc(s.Objects, func(o render.Object) bool { return o.Op == "raw" && o.Raw == ":delay 3s" })
			if i < 0 {
				t.Fatal("no :delay 3s line to change")
			}
			s.Objects[i].Raw = ":delay 5s"
		}},
		{name: "two objects in another order", older: true, change: func(_ *testing.T, s *render.ResourceSet) {
			s.Objects[0], s.Objects[1] = s.Objects[1], s.Objects[0]
		}},
		{name: "one object more", older: true, change: func(_ *testing.T, s *render.ResourceSet) {
			s.Add("/ip/firewall/address-list", "fw:old:thing", map[string]string{"address": "10.9.9.9", "list": "aw-old"})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stored := cloneSet(set)
			tc.change(t, stored)
			if got := Older(stored, set); got != tc.older {
				t.Errorf("Older = %v, want %v", got, tc.older)
			}
		})
	}
}

// TestLeftoversOnARouterWhoseSettingsMenusCarryNoID is the stale routers as
// RouterOS presents them: a settings menu's one row carries no .id over REST
// (execOp, apply.go), where the frozen fixtures give it a synthetic one. Its
// set reaches the pass with an empty ID, as the trailing half of a split add
// does, and must still be judged as a set: the pass lists the same leftovers
// with the .id or without it.
func TestLeftoversOnARouterWhoseSettingsMenusCarryNoID(t *testing.T) {
	visited := 0
	for _, fx := range preM5bFixtures {
		stored := preM5bSet(t, fx, "after")
		fresh := mustRender(t, preM5bIntent(t, fx, "after"))
		withID := Leftovers(readLive(t, preM5bRouter(t, fx, "stale")), fresh, stored, false)
		if !slices.ContainsFunc(withID, func(op Op) bool { return op.Ref == string(RefSingleton) }) {
			t.Fatalf("%s: no settings-menu leftover to lose in %q", fx, leftoverLines(withID))
		}
		f := preM5bRouter(t, fx, "stale")
		stripped := 0
		for _, m := range render.Managed() {
			if m.Identity != render.Singleton {
				continue
			}
			for _, row := range f.Tables[m.Path] {
				if _, ok := row[".id"]; ok {
					delete(row, ".id")
					stripped++
				}
			}
		}
		if stripped == 0 {
			t.Fatalf("%s: the stale router has no settings-menu row with an .id to take away", fx)
		}
		got := leftoverLines(Leftovers(readLive(t, f), fresh, stored, false))
		if diff := cmp.Diff(leftoverLines(withID), got); diff != "" {
			t.Errorf("%s: leftovers once the settings menus carry no .id (-with +without):\n%s", fx, diff)
		}
		visited++
	}
	if visited != 3 {
		t.Fatalf("visited %d fixtures, want the 3 stale routers", visited)
	}
}
