package reconcile

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// TestFindingMarshalsLowercaseJSON pins Finding's wire shape: the web client
// and the brief's own examples expect lowercase keys. Finding's field names
// are capitalised Go convention (Level/Rule/Message), so this only holds if
// each field carries an explicit json tag — a pre-declaration with none would
// serialise capitalised instead (controller ruling, Task 9).
func TestFindingMarshalsLowercaseJSON(t *testing.T) {
	data, err := json.Marshal(Finding{Level: "fatal", Rule: "host-network", Message: "boom"})
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]json.RawMessage
	if err := json.Unmarshal(data, &generic); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"level", "rule", "message"} {
		if _, ok := generic[key]; !ok {
			t.Errorf("marshalled Finding = %s, want lowercase key %q", data, key)
		}
	}
}

// predictInputFor builds the PredictInput a mutated fixture would produce:
// the mutated document rendered as Desired, the unmutated fixture as both
// Live and Plan's Previous. Factored out of predictFor so a test that needs
// the same triggering input under both Strict values (TestPredictStrictModePromotesEveryRiskyRule
// below) can build it once and flip Strict, rather than re-deriving it and
// risking the two derivations drifting apart.
func predictInputFor(t *testing.T, mutate func(*intent.Document)) PredictInput {
	t.Helper()
	doc := loadDoc(t, "hap-ax3-home.yaml")
	if mutate != nil {
		mutate(doc)
	}
	set, err := render.Render(doc, testParams)
	if err != nil {
		// A document the renderer rejects can never reach the predictor in
		// production — build the set from the unmutated document and mutate the
		// rendered objects instead when a test needs that shape.
		t.Fatalf("render: %v", err)
	}
	prev := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, prev)
	return PredictInput{Doc: doc, Desired: set, Live: live,
		Plan: Diff(live, set, Options{Previous: prev}), HostIP: testParams.HostIP}
}

// predictInputBetween builds the PredictInput for a change made to a router
// that already runs before: the fixture with before applied, rendered, is
// both Live and Plan's Previous, and the fixture with before and then change
// applied is the document and Desired. predictInputFor is the case with no
// before. A rule that reads the plan (M5c spec §4.2) needs it to show that a
// state the router is already in draws nothing when something else changes.
func predictInputBetween(t *testing.T, before, change func(*intent.Document)) PredictInput {
	t.Helper()
	was := loadDoc(t, "hap-ax3-home.yaml")
	doc := loadDoc(t, "hap-ax3-home.yaml")
	if before != nil {
		before(was)
		before(doc)
	}
	if change != nil {
		change(doc)
	}
	prev := mustRender(t, was)
	set := mustRender(t, doc)
	live := liveOf(t, prev)
	return PredictInput{Doc: doc, Desired: set, Live: live,
		Plan: Diff(live, set, Options{Previous: prev}), HostIP: testParams.HostIP}
}
func predictFor(t *testing.T, mutate func(*intent.Document)) []Finding {
	t.Helper()
	return Predict(predictInputFor(t, mutate))
}

func findRule(f []Finding, rule string) *Finding {
	for i := range f {
		if f[i].Rule == rule {
			return &f[i]
		}
	}
	return nil
}

func TestPredictCleanPlanHasNoFindings(t *testing.T) {
	if f := predictFor(t, nil); len(f) != 0 {
		t.Fatalf("a converged, valid plan must produce nothing: %+v", f)
	}
}

func TestPredictFatalRules(t *testing.T) {
	// F1: the host's network is renumbered without a matching host address.
	// Devices keep a reserved IP in the renumbered subnet, same last octet as
	// the fixture (192.168.88.50/.51 -> 10.77.0.50/.51): kids-ipad is a rule
	// scope (the "kids" group), and intent.Validate requires a reservedIp for
	// any device used as a rule scope, so clearing it (as opposed to moving
	// it) would fail validation before Predict ever saw the document.
	f := predictFor(t, func(d *intent.Document) {
		d.Networks[0].Subnet = "10.77.0.0/24"
		d.Networks[0].Gateway = "10.77.0.1"
		d.Networks[0].DHCP.RangeStart = "10.77.0.100"
		d.Networks[0].DHCP.RangeEnd = "10.77.0.254"
		d.Devices[0].ReservedIP = "10.77.0.50" // kids-ipad, was 192.168.88.50
		d.Devices[1].ReservedIP = "10.77.0.51" // old-tv, was 192.168.88.51
	})
	if got := findRule(f, "host-network"); got == nil || got.Level != "fatal" {
		t.Fatalf("host-network = %+v (all findings: %+v)", got, f)
	}
	// F4: the amberwall user disappears
	set := renderFixture(t, "hap-ax3-home.yaml")
	stripped := &render.ResourceSet{}
	for _, o := range set.Objects {
		if o.Menu == "/user" && o.Key == "user:amberwall" {
			continue
		}
		stripped.Objects = append(stripped.Objects, o)
	}
	doc := loadDoc(t, "hap-ax3-home.yaml")
	live := liveOf(t, set)
	got := Predict(PredictInput{Doc: doc, Desired: stripped, Live: live, HostIP: testParams.HostIP})
	if r := findRule(got, "amberwall-user"); r == nil || r.Level != "fatal" {
		t.Fatalf("amberwall-user = %+v", got)
	}
	// F2: the aw-mgmt accept rule is no longer first in the input chain
	reordered := &render.ResourceSet{}
	for _, o := range set.Objects {
		if o.Key == "fw:in:mgmt" {
			continue
		}
		reordered.Objects = append(reordered.Objects, o)
	}
	got = Predict(PredictInput{Doc: doc, Desired: reordered, Live: live, HostIP: testParams.HostIP})
	if r := findRule(got, "mgmt-rule"); r == nil || r.Level != "fatal" {
		t.Fatalf("mgmt-rule = %+v", got)
	}
	// F3: management services turned off
	f = predictFor(t, func(d *intent.Document) { d.Security.Services["ssh"] = "off" })
	if r := findRule(f, "management-services"); r == nil || r.Level != "fatal" {
		t.Fatalf("management-services = %+v", f)
	}
	// F5: no DHCP server on a main network — remove the rendered object
	noDHCP := &render.ResourceSet{}
	for _, o := range set.Objects {
		if o.Menu == "/ip/dhcp-server" && strings.Contains(o.Key, "main") {
			continue
		}
		noDHCP.Objects = append(noDHCP.Objects, o)
	}
	got = Predict(PredictInput{Doc: doc, Desired: noDHCP, Live: live, HostIP: testParams.HostIP})
	if r := findRule(got, "main-dhcp"); r == nil || r.Level != "fatal" {
		t.Fatalf("main-dhcp = %+v", got)
	}
	// F6: the WAN has neither a DHCP client nor a static address
	noWAN := &render.ResourceSet{}
	for _, o := range set.Objects {
		if o.Menu == "/ip/dhcp-client" {
			continue
		}
		noWAN.Objects = append(noWAN.Objects, o)
	}
	got = Predict(PredictInput{Doc: doc, Desired: noWAN, Live: live, HostIP: testParams.HostIP})
	if r := findRule(got, "wan-addressing"); r == nil || r.Level != "fatal" {
		t.Fatalf("wan-addressing = %+v", got)
	}
	// F7: VLAN filtering on while the management VLAN is not a bridge member
	hostOnVLAN := loadDoc(t, "hap-ax3-home.yaml")
	noVLANMember := &render.ResourceSet{}
	for _, o := range set.Objects {
		if o.Menu == "/interface/bridge/vlan" {
			continue
		}
		noVLANMember.Objects = append(noVLANMember.Objects, o)
	}
	got = Predict(PredictInput{Doc: hostOnVLAN, Desired: noVLANMember, Live: live,
		HostIP: "192.168.20.10"}) // the host now sits on the guest VLAN
	r := findRule(got, "management-vlan")
	if r == nil || r.Level != "fatal" {
		t.Fatalf("management-vlan = %+v", got)
	}
	// The sentence verbatim (fix-round ruling): "VLAN separation", the
	// network named in apposition, "the router's bridge" — never "bridge
	// VLAN". "VLAN" itself stays: standard networking, and this is a fatal
	// prediction where precision serves the reader.
	if want := "VLAN separation is switched on, but 'Guests' — the network Amberwall is on — is not carried through the router's bridge, so Amberwall would lose access."; r.Message != want {
		t.Errorf("management-vlan sentence = %q, want %q", r.Message, want)
	}
	// F8: an SSID points at a network that no longer exists
	doc8 := loadDoc(t, "hap-ax3-home.yaml")
	doc8.Wifi.SSIDs[0].Network = "gone"
	got = Predict(PredictInput{Doc: doc8, Desired: set, Live: live, HostIP: testParams.HostIP})
	if r := findRule(got, "ssid-network"); r == nil || r.Level != "fatal" {
		t.Fatalf("ssid-network = %+v", got)
	}
}

func TestPredictRiskyRulesAndStrictMode(t *testing.T) {
	cases := []struct {
		rule   string
		mutate func(*intent.Document)
	}{
		{"host-dhcp-range", func(d *intent.Document) { d.Networks[0].DHCP.RangeStart = "192.168.88.120" }},
		{"winbox-off", func(d *intent.Document) { d.Security.Services["winbox"] = "off" }},
		{"no-ssids", func(d *intent.Document) { d.Wifi.SSIDs = nil }},
		{"ssid-master-off", func(d *intent.Document) {
			no := false
			d.Wifi.SSIDs[0].Enabled = &no // "home" holds the master slot on both bands
		}},
		{"vpn-overlap", func(d *intent.Document) {
			d.VPN.WireGuard.Subnet = "192.168.88.0/24"
			d.VPN.WireGuard.Peers[0].Address = "192.168.88.2/32"
		}},
	}
	for _, c := range cases {
		t.Run(c.rule, func(t *testing.T) {
			f := predictFor(t, c.mutate)
			got := findRule(f, c.rule)
			if got == nil || got.Level != "risky" {
				t.Fatalf("%s = %+v (all: %+v)", c.rule, got, f)
			}
			if HasFatal(f) {
				t.Errorf("a risky finding must not block the apply: %+v", f)
			}
		})
	}
	// guest network without its own DHCP server
	set := renderFixture(t, "hap-ax3-home.yaml")
	noGuestDHCP := &render.ResourceSet{}
	for _, o := range set.Objects {
		if o.Menu == "/ip/dhcp-server" && strings.Contains(o.Key, "guest") {
			continue
		}
		noGuestDHCP.Objects = append(noGuestDHCP.Objects, o)
	}
	doc := loadDoc(t, "hap-ax3-home.yaml")
	live := liveOf(t, set)
	f := Predict(PredictInput{Doc: doc, Desired: noGuestDHCP, Live: live, HostIP: testParams.HostIP})
	if r := findRule(f, "guest-dhcp"); r == nil || r.Level != "risky" {
		t.Fatalf("guest-dhcp = %+v", f)
	}
	// strict mode promotes every risky finding
	strict := Predict(PredictInput{Doc: doc, Desired: noGuestDHCP, Live: live,
		HostIP: testParams.HostIP, Strict: true})
	r := findRule(strict, "guest-dhcp")
	if r == nil || r.Level != "fatal" || !HasFatal(strict) {
		t.Fatalf("strict mode must promote risky to fatal: %+v", strict)
	}
}

// TestPredictAllSSIDsDisabledCountsAsNoSSIDs pins the "no-ssids" rule to the
// user-visible effect, not the document shape: a document that still lists
// every SSID but has switched all of them off takes Wi-Fi off the air exactly
// as thoroughly as a document with an empty SSID list, so it must trigger the
// same warning (Task 16 — SSID.Enabled).
func TestPredictAllSSIDsDisabledCountsAsNoSSIDs(t *testing.T) {
	f := predictFor(t, func(d *intent.Document) {
		no := false
		for i := range d.Wifi.SSIDs {
			d.Wifi.SSIDs[i].Enabled = &no
		}
	})
	r := findRule(f, "no-ssids")
	if r == nil || r.Level != "risky" {
		t.Fatalf("no-ssids = %+v (all: %+v)", r, f)
	}
	if HasFatal(f) {
		t.Errorf("a risky finding must not block the apply: %+v", f)
	}
}

// TestPredictSomeSSIDsDisabledIsNotNoSSIDs makes sure the widened check does
// not over-fire: switching off one SSID while another stays on must not warn
// that every Wi-Fi network would go dark, because it would not.
func TestPredictSomeSSIDsDisabledIsNotNoSSIDs(t *testing.T) {
	f := predictFor(t, func(d *intent.Document) {
		no := false
		d.Wifi.SSIDs[0].Enabled = &no
	})
	if r := findRule(f, "no-ssids"); r != nil {
		t.Errorf("no-ssids = %+v, want no finding while another SSID stays on", r)
	}
}

func TestPredictMainSubnetChangeIsRisky(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	prev := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, prev)
	doc.Networks[0].Subnet = "192.168.88.0/25" // same gateway, smaller subnet
	// the fixture's rangeEnd (.254) falls outside the shrunk /25 (.0-.127);
	// pull it back in so the document still validates.
	doc.Networks[0].DHCP.RangeEnd = "192.168.88.126"
	set, err := render.Render(doc, testParams)
	if err != nil {
		t.Fatal(err)
	}
	f := Predict(PredictInput{Doc: doc, Desired: set, Live: live,
		Plan: Diff(live, set, Options{Previous: prev}), HostIP: testParams.HostIP})
	if r := findRule(f, "main-subnet-change"); r == nil || r.Level != "risky" {
		t.Fatalf("main-subnet-change = %+v", f)
	}
	if !strings.Contains(findRule(f, "main-subnet-change").Message, "re-lease") {
		t.Errorf("message = %q, want it to explain the re-lease", findRule(f, "main-subnet-change").Message)
	}
}

// TestPredictStrictModePromotesEveryRiskyRule is fix round 1: strict-mode
// promotion was previously exercised only for guest-dhcp (in
// TestPredictRiskyRulesAndStrictMode). This builds each risky rule's own
// triggering input once (reusing the same mutations/fixture surgery those
// other tests use) and checks it both ways — "risky" under Strict: false,
// "fatal" under Strict: true — for all six risky rules, then separately
// confirms an already-fatal finding is left alone by Strict.
func TestPredictStrictModePromotesEveryRiskyRule(t *testing.T) {
	cases := []struct {
		rule  string
		build func(t *testing.T) PredictInput
	}{
		{"host-dhcp-range", func(t *testing.T) PredictInput {
			return predictInputFor(t, func(d *intent.Document) { d.Networks[0].DHCP.RangeStart = "192.168.88.120" })
		}},
		{"main-subnet-change", func(t *testing.T) PredictInput {
			return predictInputFor(t, func(d *intent.Document) {
				d.Networks[0].Subnet = "192.168.88.0/25" // same gateway, smaller subnet
				// the fixture's rangeEnd (.254) falls outside the shrunk /25
				// (.0-.127); pull it back in so the document still validates.
				d.Networks[0].DHCP.RangeEnd = "192.168.88.126"
			})
		}},
		{"winbox-off", func(t *testing.T) PredictInput {
			return predictInputFor(t, func(d *intent.Document) { d.Security.Services["winbox"] = "off" })
		}},
		{"no-ssids", func(t *testing.T) PredictInput {
			return predictInputFor(t, func(d *intent.Document) { d.Wifi.SSIDs = nil })
		}},
		{"ssid-master-off", func(t *testing.T) PredictInput {
			return predictInputFor(t, func(d *intent.Document) {
				no := false
				d.Wifi.SSIDs[0].Enabled = &no // "home" holds the master slot on both bands
			})
		}},
		{"guest-dhcp", func(t *testing.T) PredictInput {
			// guest network without its own DHCP server — same resource-set
			// surgery TestPredictRiskyRulesAndStrictMode uses, since this rule
			// looks only at Desired/Doc, not Plan.
			set := renderFixture(t, "hap-ax3-home.yaml")
			noGuestDHCP := &render.ResourceSet{}
			for _, o := range set.Objects {
				if o.Menu == "/ip/dhcp-server" && strings.Contains(o.Key, "guest") {
					continue
				}
				noGuestDHCP.Objects = append(noGuestDHCP.Objects, o)
			}
			doc := loadDoc(t, "hap-ax3-home.yaml")
			live := liveOf(t, set)
			return PredictInput{Doc: doc, Desired: noGuestDHCP, Live: live, HostIP: testParams.HostIP}
		}},
		{"vpn-overlap", func(t *testing.T) PredictInput {
			return predictInputFor(t, func(d *intent.Document) {
				d.VPN.WireGuard.Subnet = "192.168.88.0/24"
				d.VPN.WireGuard.Peers[0].Address = "192.168.88.2/32"
			})
		}},
	}
	for _, c := range cases {
		t.Run(c.rule, func(t *testing.T) {
			in := c.build(t)
			in.Strict = false
			notStrict := Predict(in)
			if r := findRule(notStrict, c.rule); r == nil || r.Level != "risky" {
				t.Fatalf("%s under Strict=false = %+v (want risky; all: %+v)", c.rule, r, notStrict)
			}
			in.Strict = true
			strict := Predict(in)
			r := findRule(strict, c.rule)
			if r == nil || r.Level != "fatal" {
				t.Fatalf("%s under Strict=true = %+v (want fatal; all: %+v)", c.rule, r, strict)
			}
			if !HasFatal(strict) {
				t.Errorf("%s under Strict=true must set HasFatal", c.rule)
			}
		})
	}

	// A finding that is already fatal must not change when Strict flips: only
	// risky() reads in.Strict; fatal() always writes "fatal" regardless — but
	// that invariant deserves its own direct check, not just an absence of
	// contrary evidence in the table above.
	t.Run("a fatal finding is unaffected by Strict", func(t *testing.T) {
		in := predictInputFor(t, func(d *intent.Document) {
			d.Security.Services["ssh"] = "off"    // fatal: management-services
			d.Security.Services["winbox"] = "off" // risky: winbox-off
		})
		in.Strict = false
		notStrict := Predict(in)
		fatalBefore := findRule(notStrict, "management-services")
		riskyBefore := findRule(notStrict, "winbox-off")
		if fatalBefore == nil || fatalBefore.Level != "fatal" {
			t.Fatalf("management-services under Strict=false = %+v (want fatal)", fatalBefore)
		}
		if riskyBefore == nil || riskyBefore.Level != "risky" {
			t.Fatalf("winbox-off under Strict=false = %+v (want risky)", riskyBefore)
		}
		in.Strict = true
		strict := Predict(in)
		fatalAfter := findRule(strict, "management-services")
		riskyAfter := findRule(strict, "winbox-off")
		if fatalAfter == nil || fatalAfter.Level != "fatal" {
			t.Errorf("an already-fatal finding must not change level under Strict: before=%+v after=%+v", fatalBefore, fatalAfter)
		}
		if riskyAfter == nil || riskyAfter.Level != "fatal" {
			t.Errorf("winbox-off under Strict=true = %+v (want fatal)", riskyAfter)
		}
	})
}

// TestPredictHostOutsideEveryLANIsReachableOverWAN covers the bench wiring
// as it was: Amberwall on the router's WAN side with
// security.managementFromWan on and no managementSources. The renderer lists
// the host in aw-mgmt unconditionally (fw:mgmt:host) and, with the flag,
// fw:in:mgmt-wan accepts it on WAN, so that host never depended on a LAN
// subnet and the host-network rule must not block — it did, on the first M2a
// bench adoption (a one-line change to disable the admin account was
// "Blocked"). Without the flag the same host is unreachable, and a LAN-side
// host whose own network is renumbered stays blocked even with the flag on:
// that host would lose the path it has today.
func TestPredictHostOutsideEveryLANIsReachableOverWAN(t *testing.T) {
	params := testParams
	params.HostIP = "10.73.31.204" // the bench's dev box, on the WAN side
	prev := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, prev)
	inputFor := func(fromWAN bool) PredictInput {
		doc := loadDoc(t, "hap-ax3-home.yaml")
		doc.Security.ManagementFromWan = fromWAN
		doc.Security.ManagementSources = nil
		set, err := render.Render(doc, params)
		if err != nil {
			t.Fatalf("render: %v", err)
		}
		return PredictInput{Doc: doc, Desired: set, Live: live,
			Plan: Diff(live, set, Options{Previous: prev}), HostIP: params.HostIP}
	}
	if r := findRule(Predict(inputFor(true)), "host-network"); r != nil {
		t.Fatalf("a WAN-side host with managementFromWan must be reachable: %+v", r)
	}
	if r := findRule(Predict(inputFor(false)), "host-network"); r == nil || r.Level != "fatal" {
		t.Fatalf("without managementFromWan the same host is unreachable: %+v", r)
	}
	// F1 with the flag on: the LAN-side fixture host (192.168.88.10) whose
	// network is renumbered would lose its path today, flag or no flag.
	f := predictFor(t, func(d *intent.Document) {
		d.Security.ManagementFromWan = true
		d.Networks[0].Subnet = "10.77.0.0/24"
		d.Networks[0].Gateway = "10.77.0.1"
		d.Networks[0].DHCP.RangeStart = "10.77.0.100"
		d.Networks[0].DHCP.RangeEnd = "10.77.0.254"
		d.Devices[0].ReservedIP = "10.77.0.50"
		d.Devices[1].ReservedIP = "10.77.0.51"
	})
	if r := findRule(f, "host-network"); r == nil || r.Level != "fatal" {
		t.Fatalf("renumbering the network a LAN-side host is on must stay fatal: %+v", f)
	}
}

// TestPredictSaysWhatTheReviewReadOfAmberwallsAddress is launch-safety spec
// T4's two sentences, word for word with the spec's own addresses: the review
// read a new address, or could not read one and used the one it knew. A
// review that read the address it knew says nothing. The census classes both
// rules: a warning, even unguarded.
func TestPredictSaysWhatTheReviewReadOfAmberwallsAddress(t *testing.T) {
	for _, tc := range []struct {
		name            string
		hostIP, was     string
		unread          bool
		changed, unsure string // the findings' "level: message", "" for none
	}{
		{"a new address", "10.10.0.61", "10.10.0.50", false,
			"risky: Amberwall's own address changed from 10.10.0.50 to 10.10.0.61. This change updates the router's records of it.", ""},
		{"no answer", "10.10.0.50", "", true,
			"", "risky: Amberwall couldn't check its own address this time, so it used the one it knew: 10.10.0.50."},
		{"the address it knew", "10.10.0.50", "", false, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := predictInputFor(t, nil)
			in.HostIP, in.HostIPWas, in.HostIPUnread = tc.hostIP, tc.was, tc.unread
			f := Predict(in)
			if got := strings.Join(ruleFindings(f, "host-address-changed"), " | "); got != tc.changed {
				t.Errorf("host-address-changed = %q, want %q", got, tc.changed)
			}
			if got := strings.Join(ruleFindings(f, "host-address-unread"), " | "); got != tc.unsure {
				t.Errorf("host-address-unread = %q, want %q", got, tc.unsure)
			}
		})
	}
}

// addAdditions puts three things someone added outside Amberwall on the
// router: an address, a port forward and a fixed address.
func addAdditions(t *testing.T, in *PredictInput) {
	t.Helper()
	addLiveAddress(in, "192.168.88.250/24", "bridge")
	addHandMade(t, in, "/ip/firewall/nat", routeros.Object{".id": "*hand1", "chain": "dstnat", "action": "dst-nat",
		"protocol": "tcp", "dst-port": "25565", "in-interface-list": "WAN", "to-addresses": "192.168.88.20", "to-ports": "25565"})
	addHandMade(t, in, "/ip/dhcp-server/lease", routeros.Object{".id": "*hand2", "server": "aw-dhcp-main",
		"address": "192.168.88.30", "mac-address": "AA:BB:CC:00:00:30"})
}

// untaggedFingerprint is the fingerprint the router's changes give the one
// row someone added in menu: what Ignore this keeps (Manager.IgnoreDrift).
func untaggedFingerprint(t *testing.T, in PredictInput, menu string) string {
	t.Helper()
	for _, d := range Diff(in.Live, in.Desired, Options{Previous: in.Desired}).Drift {
		if d.Menu == menu && d.Kind == DriftUntagged {
			return d.Fingerprint
		}
	}
	t.Fatalf("the router's changes hold nothing someone added in %s", menu)
	return ""
}

// TestPredictSaysItRemovesWhatSomeoneAdded: a plan that removes rows someone
// added outside Amberwall says how many, that Amberwall can't put them back,
// and how to keep one (removes-additions, launch-safety spec O4). One row
// reads as one thing. A row the household chose Ignore this on stays, and is
// not counted. It is not a lockout, so Strict never promotes it.
func TestPredictSaysItRemovesWhatSomeoneAdded(t *testing.T) {
	const (
		three = "risky: This removes 3 things someone added to the router outside Amberwall. Amberwall didn't make them and can't put them back. To keep one, choose Ignore this on it under the router's changes first."
		two   = "risky: This removes 2 things someone added to the router outside Amberwall. Amberwall didn't make them and can't put them back. To keep one, choose Ignore this on it under the router's changes first."
		one   = "risky: This removes one thing someone added to the router outside Amberwall. Amberwall didn't make it and can't put it back. To keep it, choose Ignore this on it under the router's changes first."
	)
	cases := []struct {
		name    string
		add     func(t *testing.T, in *PredictInput)
		ignore  string // the menu of the one row the household chose Ignore this on, or ""
		removes int    // the rows the plan removes
		want    string
	}{
		{name: "three things", add: addAdditions, removes: 3, want: three},
		{name: "one of them ignored", add: addAdditions, ignore: "/ip/firewall/nat", removes: 2, want: two},
		{name: "one thing", removes: 1, want: one,
			add: func(_ *testing.T, in *PredictInput) { addLiveAddress(in, "192.168.88.250/24", "bridge") }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, nil, nil)
			c.add(t, &in)
			opts := Options{Previous: in.Desired, RemoveUntagged: true}
			if c.ignore != "" {
				opts.Ignores = []Ignore{{Menu: c.ignore, Fingerprint: untaggedFingerprint(t, in, c.ignore)}}
			}
			in.Plan = Diff(in.Live, in.Desired, opts)
			if got := len(opsOf(in.Plan, OpRemove)); got != c.removes || len(in.Plan.Ops) != c.removes {
				t.Fatalf("the plan removes %d rows, want %d and nothing else: %+v", got, c.removes, in.Plan.Ops)
			}
			for _, strict := range []bool{false, true} {
				in.Strict = strict
				if diff := cmp.Diff([]string{c.want}, ruleFindings(Predict(in), "removes-additions")); diff != "" {
					t.Errorf("Strict=%v: removes-additions (-want +got):\n%s", strict, diff)
				}
			}
		})
	}
}

// TestPredictRemovesAdditionsNeedsItsTrigger: each row keeps a plan that
// touches a row, or a router that holds what someone added, without one of
// the finding's terms, so removes-additions stays silent. What someone added
// is kept, because the box is not ticked; Amberwall's own network port is
// taken off; Amberwall's own screen-time schedule, a row Amberwall owns by
// its name rather than by a comment, is removed; and a router service is
// switched off, which changes a row Amberwall did not add but removes none.
func TestPredictRemovesAdditionsNeedsItsTrigger(t *testing.T) {
	t.Run("kept: the box is not ticked", func(t *testing.T) {
		in := predictInputBetween(t, nil, nil)
		addAdditions(t, &in)
		in.Plan = Diff(in.Live, in.Desired, Options{Previous: in.Desired})
		if n := len(in.Plan.Drift); len(in.Plan.Ops) != 0 || n != 3 {
			t.Fatalf("the plan = %+v with %d of the router's changes, want no op and 3", in.Plan.Ops, n)
		}
		if got := ruleFindings(Predict(in), "removes-additions"); got != nil {
			t.Errorf("removes-additions = %q, want none", got)
		}
	})
	cases := []struct {
		name   string
		change func(*intent.Document)
		kind   OpKind // the plan still does this to ref
		ref    string
	}{
		{name: "Amberwall's own network port taken off", kind: OpRemove, ref: "aw:net:main:port:ether4",
			change: func(d *intent.Document) { dropPort(d, 0, "ether4") }},
		{name: "Amberwall's own screen-time schedule removed", kind: OpRemove, ref: "name:aw-kc-kids-ipad",
			change: func(d *intent.Document) { d.Devices[0].Schedule = nil }},
		{name: "a router service switched off", kind: OpSet, ref: "name:winbox",
			change: func(d *intent.Document) { d.Security.Services["winbox"] = "off" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := predictInputBetween(t, nil, c.change)
			if !planHas(in.Plan, c.kind, c.ref) {
				t.Fatalf("the plan does not %s %s: %+v", c.kind, c.ref, in.Plan.Ops)
			}
			f := Predict(in)
			if got := ruleFindings(f, "removes-additions"); got != nil {
				t.Errorf("removes-additions = %q, want none (all: %+v)", got, f)
			}
		})
	}
}

// TestAHandRowHoldingAnAddsValueBlocksTheReview: a row someone added outside
// Amberwall that holds a value an add needs (heldAlone), and that the plan
// leaves in place, blocks the review (held-value): RouterOS would refuse the
// add and stop the apply partway. The finding names the row, once however
// many adds it blocks, and says how to go on. A row the plan removes first,
// or takes over, blocks nothing, and neither does a row someone added that
// holds none of the add's values, nor Amberwall's own row, by its comment
// or, on a menu that can carry none, by its name. A row taken over is
// Amberwall's own from then on. The last three plans are crafted: no render
// adds a row beside Amberwall's own with its value.
func TestAHandRowHoldingAnAddsValueBlocksTheReview(t *testing.T) {
	const port = "fatal: this change is refused: the router already has a network port someone added outside Amberwall: ether2 on bridge, and it can't keep Amberwall's beside it. Remove that one on the router first, then review this change again."
	lease := func(named string) string {
		return "fatal: this change is refused: the router already has a fixed address someone added outside Amberwall: " + named + ", and it can't keep Amberwall's beside it. Remove that one on the router first, then review this change again."
	}
	doc := loadDoc(t, "hap-ax3-home.yaml")
	set := mustRender(t, doc)
	portOn := func(edit func(routeros.Object)) func(*testing.T, *routeros.Fake) {
		return func(t *testing.T, f *routeros.Fake) {
			handCopy(t, f, "interface/bridge/port", "net:main:port:ether2", edit)
		}
	}
	oldTV := func(prop, value string) func(*testing.T, *routeros.Fake) {
		return func(t *testing.T, f *routeros.Fake) {
			handCopy(t, f, "ip/dhcp-server/lease", "dev:old-tv:lease", func(r routeros.Object) { r[prop] = value })
		}
	}
	otherVLAN := func(r routeros.Object) { r["pvid"] = "99" }
	cases := []struct {
		name   string
		router func(*testing.T, *routeros.Fake)
		ticked bool
		ignore bool // the household chose Ignore this on the row *hand1
		add    *Op  // a crafted add the plan also carries
		want   []string
	}{
		{name: "a port on another VLAN", router: portOn(otherVLAN), want: []string{port}},
		{name: "a fixed address for another device", router: oldTV("mac-address", "02:00:00:00:00:99"),
			want: []string{lease("192.168.88.51 for 02:00:00:00:00:99")}},
		{name: "the same device at another address", router: oldTV("address", "192.168.88.99"),
			want: []string{lease("192.168.88.99 for AA:BB:CC:DD:EE:01")}},
		{name: "a fixed address holding none of the add's values", router: func(t *testing.T, f *routeros.Fake) {
			handCopy(t, f, "ip/dhcp-server/lease", "dev:old-tv:lease", func(r routeros.Object) {
				r["address"], r["mac-address"] = "192.168.88.77", "02:00:00:00:00:77"
			})
		}},
		{name: "ticked: the plan removes the row first", router: portOn(otherVLAN), ticked: true},
		{name: "an identical copy, taken over", router: portOn(nil)},
		{name: "ticked, but the household ignored the row", router: portOn(otherVLAN), ticked: true, ignore: true,
			want: []string{port}},
		{name: "one row holding two adds' values", want: []string{lease("192.168.88.51 for AA:BB:CC:DD:EE:FF")},
			router: func(t *testing.T, f *routeros.Fake) {
				dropRow(t, f, "ip/dhcp-server/lease", "aw:dev:old-tv:lease")
				dropRow(t, f, "ip/dhcp-server/lease", "aw:dev:kids-ipad:lease")
				f.Tables["ip/dhcp-server/lease"] = append(f.Tables["ip/dhcp-server/lease"], routeros.Object{".id": "*hand1",
					"server": "aw-dhcp-main", "address": "192.168.88.51", "mac-address": "AA:BB:CC:DD:EE:FF"})
			}},
		{name: "beside a fixed address taken over", router: func(t *testing.T, f *routeros.Fake) {
			handCopy(t, f, "ip/dhcp-server/lease", "dev:old-tv:lease", nil)
		}, add: &Op{Kind: OpAdd, Menu: "/ip/dhcp-server/lease", Ref: "aw:dev:twin:lease",
			Props: map[string]string{"server": "aw-dhcp-main", "address": "192.168.88.51", "mac-address": "AA:BB:CC:DD:EE:02"}}},
		{name: "beside Amberwall's own fixed address", add: &Op{Kind: OpAdd, Menu: "/ip/dhcp-server/lease", Ref: "aw:dev:twin:lease",
			Props: map[string]string{"server": "aw-dhcp-main", "address": "192.168.88.51", "mac-address": "AA:BB:CC:DD:EE:02"}}},
		{name: "beside Amberwall's own bedtime device", add: &Op{Kind: OpAdd, Menu: "/ip/kid-control/device", Ref: "name:twin",
			Props: map[string]string{"name": "twin", "mac-address": "AA:BB:CC:DD:EE:FF", "user": "aw-kc-twin"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := routerAfter(t, doc, set)
			if c.router != nil {
				c.router(t, f)
			}
			live := readLive(t, f)
			opts := Options{Previous: set, RemoveUntagged: c.ticked}
			if c.ignore {
				opts.Ignores = []Ignore{{Menu: "/interface/bridge/port", Fingerprint: untaggedFingerprint(t,
					PredictInput{Live: live, Desired: set}, "/interface/bridge/port")}}
			}
			in := PredictInput{Doc: doc, Desired: set, Live: live, Plan: Diff(live, set, opts), HostIP: testParams.HostIP}
			if c.add != nil {
				in.Plan.Ops = append(in.Plan.Ops, *c.add)
			}
			if diff := cmp.Diff(c.want, ruleFindings(Predict(in), "held-value")); diff != "" {
				t.Errorf("held-value (-want +got):\n%s", diff)
			}
		})
	}
}

// TestFriendlyServiceNamesNoRawServiceIdentifier pins the fix-round ruling:
// the management-services sentences are household prose, and a raw RouterOS
// service identifier must never reach them. The live path maps both of its
// services; this holds the whole table so a future caller inherits the
// mappings, and the fallback — which exists for exactly that future —
// renders the identifier as a quoted name rather than bare jargon.
func TestFriendlyServiceNamesNoRawServiceIdentifier(t *testing.T) {
	cases := map[string]string{
		"www-ssl": "secure web access",
		"ssh":     "secure shell access",
		"www":     "web access",
		"api":     "the programming interface",
		"api-ssl": "the secure programming interface",
		"winbox":  "Winbox app access",
		"telnet":  "old-style terminal access",
		"ftp":     "file transfer access",
	}
	for svc, want := range cases {
		if got := friendlyService(svc); got != want {
			t.Errorf("friendlyService(%q) = %q, want %q", svc, got, want)
		}
	}
	if got := friendlyService("mesh-backhaul"); got != `"mesh-backhaul" access` {
		t.Errorf("friendlyService fallback = %q, want the quoted-identifier form", got)
	}
}
