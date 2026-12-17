package reconcile

import (
	"context"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// hardenedInput is a router that passes every check: the state a take-over
// leaves behind. Each case below breaks exactly one thing, so a check that
// accidentally depends on another's input fails loudly.
//
// It is built from the rendered fixture rather than hand-written rows, so a
// renderer change that would newly fail an audit item shows up here rather
// than on somebody's bench.
func hardenedInput(t *testing.T) AuditInput {
	t.Helper()
	set := renderFixture(t, "hap-ax3-home.yaml")
	// The router's own addresses are the rendered ones. The internet port's
	// lease is a dynamic row, in no rendered set, so it is written here, from
	// a range none of the router's networks uses.
	var addresses []routeros.Object
	for _, o := range set.Objects {
		if o.Menu == "/ip/address" {
			addresses = append(addresses, routeros.Object{"address": o.Props["address"], "interface": o.Props["interface"]})
		}
	}
	addresses = append(addresses, routeros.Object{"address": "198.51.100.23/24", "interface": "ether1", "dynamic": "true"})
	return AuditInput{
		Live: liveOf(t, set),
		Users: []routeros.Object{
			{"name": "admin", "group": "full", "disabled": "true"},
			{"name": "amberwall", "group": "full", "disabled": "false"},
		},
		Certs: []routeros.Object{
			{"name": "aw-rest", "expires-after": "520w1d", "common-name": "home-router"},
			{"name": "cert_1", "expires-after": "800w", "common-name": "ISRG Root X1"},
		},
		Logging: []routeros.Object{
			{"topics": "firewall", "action": "awremote"},
			{"name": "awremote", "target": "remote", "remote": "192.168.88.10", "remote-port": "514"},
		},
		// The third row is /system/package/update's: it is what says somebody
		// has looked for newer software at all. Without it the item can only
		// answer "could not check" (fix round 1, important 1).
		Packages: []routeros.Object{{"name": "routeros", "version": "7.24.1"}, {"name": "wifi-qcom"},
			{"name": "update", "channel": "stable", "installed-version": "7.24.1", "latest-version": "7.24.1"}},
		Board: routeros.Object{"current-firmware": "7.24.1", "upgrade-firmware": "7.24.1"},
		Mode:  routeros.Object{"mode": "advanced", "scheduler": "true", "flagged": "false"},
		Drift: DriftReport{CheckedAt: time.Now(), Items: []DriftItem{}},
		Self: SelfFacts{TOTPOnEveryUser: true, TLSProvided: true, BoundToLAN: true,
			LastSyslogAt: time.Now().Add(-time.Minute)},
		Addresses: addresses,
	}
}

// setUser, setCert, setService, setSingleton and setSecurity each break one
// thing in a hardenedInput, by the same identity the audit reads it back with.
func setUser(in *AuditInput, name string, props map[string]string) {
	for i := range in.Users {
		if in.Users[i]["name"] == name {
			for k, v := range props {
				in.Users[i][k] = v
			}
		}
	}
}

func setCert(in *AuditInput, name string, props map[string]string) {
	for i := range in.Certs {
		if in.Certs[i]["name"] == name {
			for k, v := range props {
				in.Certs[i][k] = v
			}
		}
	}
}

func setService(in *AuditInput, name string, props map[string]string) {
	st, _ := in.Live.Menu("/ip/service")
	for i := range st.Rows {
		if st.Rows[i].Ref.Value == name {
			for k, v := range props {
				st.Rows[i].Props[k] = v
			}
		}
	}
	setLiveMenu(&in.Live, st)
}

func setSingleton(in *AuditInput, script string, props map[string]string) {
	st, _ := in.Live.Menu(script)
	if len(st.Rows) == 0 {
		st.Rows = []Row{{Ref: Ref{Kind: RefSingleton}, Props: map[string]string{}}}
	}
	for k, v := range props {
		st.Rows[0].Props[k] = v
	}
	setLiveMenu(&in.Live, st)
}

func setSecurity(in *AuditInput, key string, props map[string]string) {
	st, _ := in.Live.Menu("/interface/wifi/security")
	for i := range st.Rows {
		if st.Rows[i].Ref.Value == key {
			for k, v := range props {
				st.Rows[i].Props[k] = v
			}
		}
	}
	setLiveMenu(&in.Live, st)
}

// setInternetAddress swaps the hardened router's internet lease for rows:
// none at all is a port with no cable in it, or no lease yet.
func setInternetAddress(in *AuditInput, rows ...routeros.Object) {
	var kept []routeros.Object
	for _, row := range in.Addresses {
		if row["dynamic"] != "true" {
			kept = append(kept, row)
		}
	}
	kept = append(kept, rows...)
	in.Addresses = kept
}

// ids is what a failed lookup prints, so a missing item names the nineteen
// that do exist rather than an empty struct.
func ids(items []AuditItem) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.ID
	}
	return out
}

func itemOf(items []AuditItem, id string) AuditItem {
	for _, it := range items {
		if it.ID == id {
			return it
		}
	}
	return AuditItem{}
}

func TestAuditPassesEverythingOnAHardenedRouter(t *testing.T) {
	items := AuditChecks(hardenedInput(t), loadDoc(t, "hap-ax3-home.yaml"), "192.168.88.10")
	if len(items) != 19 {
		t.Fatalf("items = %d, want all nineteen", len(items))
	}
	for _, it := range items {
		if it.Level != "pass" {
			t.Errorf("%s = %s: %s", it.ID, it.Level, it.Reason)
		}
		if it.Title == "" || strings.Contains(it.Title, "/") {
			t.Errorf("%s: title %q must be plain words, not a RouterOS path", it.ID, it.Title)
		}
	}
	// Every ID is stable kebab-case: a stored row and a fix URL both name it.
	for _, it := range items {
		if !regexp.MustCompile(`^[a-z][a-z0-9-]*$`).MatchString(it.ID) {
			t.Errorf("id %q is not stable kebab-case", it.ID)
		}
	}
}

func TestAuditFindsEachProblem(t *testing.T) {
	for _, tc := range []struct {
		name       string
		breakIt    func(*AuditInput)
		id         string
		wantLevel  string
		wantFix    string
		wantReason string
	}{
		{"admin still enabled", func(in *AuditInput) {
			setUser(in, "admin", map[string]string{"disabled": "false"})
		}, "admin-disabled", "fail", "instruction", "admin"},
		// "address" and not "available-from": ReadLive renames the REST
		// property to its console name (live.go's normalizeRow), so "address"
		// is the key a live row really carries and the one this must break to
		// exercise the production path (fix round 1, minor 4).
		{"the service account is reachable from anywhere", func(in *AuditInput) {
			setService(in, "www-ssl", map[string]string{"address": ""})
		}, "service-user-restricted", "fail", "apply", "anywhere"},
		{"a second full-rights user", func(in *AuditInput) {
			in.Users = append(in.Users, routeros.Object{"name": "bob", "group": "full", "disabled": "false"})
		}, "no-other-full-users", "warn", "instruction", "bob"},
		{"telnet is on", func(in *AuditInput) {
			setService(in, "telnet", map[string]string{"disabled": "false"})
		}, "services-restricted", "fail", "apply", "telnet"},
		{"weak ssh crypto", func(in *AuditInput) {
			setSingleton(in, "/ip/ssh", map[string]string{"strong-crypto": "false"})
		}, "ssh-strong-crypto", "warn", "instruction", ""},
		{"the bandwidth server is on", func(in *AuditInput) {
			setSingleton(in, "/tool/bandwidth-server", map[string]string{"enabled": "true"})
		}, "discovery-services-off", "fail", "instruction", "speed"},
		// Not only "all": a list Amberwall did not create may well name the WAN
		// interface, and the audit cannot resolve one (fix round 1, minor 5).
		{"MAC logins answered on a list Amberwall does not know", func(in *AuditInput) {
			setSingleton(in, "/tool/mac-server", map[string]string{"allowed-interface-list": "WAN"})
		}, "discovery-services-off", "fail", "instruction", "WAN"},
		{"neighbour discovery on every interface", func(in *AuditInput) {
			setSingleton(in, "/ip/neighbor/discovery-settings", map[string]string{"discover-interface-list": "all"})
		}, "neighbour-discovery-lan", "warn", "apply", ""},
		{"neighbour discovery on a list Amberwall does not know", func(in *AuditInput) {
			setSingleton(in, "/ip/neighbor/discovery-settings", map[string]string{"discover-interface-list": "WAN"})
		}, "neighbour-discovery-lan", "warn", "apply", "WAN"},
		{"the firewall has drifted", func(in *AuditInput) {
			in.Drift = DriftReport{Items: []DriftItem{{Menu: "/ip/firewall/filter", Kind: DriftChanged,
				Key: "fw:in:mgmt", Summary: "a rule was edited outside Amberwall"}}}
		}, "firewall-matches", "fail", "instruction", "outside Amberwall"},
		{"something was let in from the internet", func(in *AuditInput) {
			in.Drift = DriftReport{Items: []DriftItem{{Menu: "/ip/firewall/filter", Kind: DriftUntagged,
				Live: map[string]string{"chain": "input", "action": "accept", "in-interface-list": "WAN"}}}}
		}, "no-untagged-wan-accept", "fail", "instruction", "internet"},
		// The commonest hand-made way in carries no interface matcher at all:
		// "accept tcp 8291, from anywhere" (fix round 1, important 3).
		{"an accept with no matcher at all", func(in *AuditInput) {
			in.Drift = DriftReport{Items: []DriftItem{{Menu: "/ip/firewall/filter", Kind: DriftUntagged,
				Live: map[string]string{"chain": "input", "action": "accept", "protocol": "tcp", "dst-port": "8291"}}}}
		}, "no-untagged-wan-accept", "fail", "instruction", "internet"},
		// Ruling R36: ignoring a way in on the drift card hides it from item
		// eight but never from item nine.
		{"a way in that was ignored on the drift card", func(in *AuditInput) {
			in.Drift = DriftReport{Items: []DriftItem{{Menu: "/ip/firewall/filter", Kind: DriftUntagged,
				Ignored: true,
				Live:    map[string]string{"chain": "input", "action": "accept", "in-interface-list": "WAN"}}}}
		}, "no-untagged-wan-accept", "fail", "instruction", "does not close the door"},
		// A LAN-only accept is still a change to explain (item eight), but it
		// is not a way in from the internet, so item nine must stay quiet.
		{"a LAN-only accept is a change, not a way in", func(in *AuditInput) {
			in.Drift = DriftReport{Items: []DriftItem{{Menu: "/ip/firewall/filter", Kind: DriftUntagged,
				Summary: "a rule was added outside Amberwall",
				Live:    map[string]string{"chain": "input", "action": "accept", "in-interface-list": "LAN"}}}}
		}, "firewall-matches", "fail", "instruction", "outside Amberwall"},
		// Every LAN-side list the renderer creates earns the exemption, not
		// just the one called LAN (ruling R46: the audit now reads the names
		// from render.LANSideLists rather than keeping its own copy).
		{"a VPN-only accept is a change, not a way in", func(in *AuditInput) {
			in.Drift = DriftReport{Items: []DriftItem{{Menu: "/ip/firewall/filter", Kind: DriftUntagged,
				Summary: "a rule was added outside Amberwall",
				Live:    map[string]string{"chain": "input", "action": "accept", "in-interface-list": "VPN"}}}}
		}, "firewall-matches", "fail", "instruction", "outside Amberwall"},
		{"an accept from a private address is a change, not a way in", func(in *AuditInput) {
			in.Drift = DriftReport{Items: []DriftItem{{Menu: "/ip/firewall/filter", Kind: DriftUntagged,
				Summary: "a rule was added outside Amberwall",
				Live:    map[string]string{"chain": "input", "action": "accept", "src-address": "192.168.88.0/24"}}}}
		}, "firewall-matches", "fail", "instruction", "outside Amberwall"},
		// Only Amberwall's own LAN-side lists earn the exemption: a list it did
		// not create may be the WAN port under another name (fix round 2, minor 2).
		{"an accept on a list Amberwall did not create", func(in *AuditInput) {
			in.Drift = DriftReport{Items: []DriftItem{{Menu: "/ip/firewall/filter", Kind: DriftUntagged,
				Live: map[string]string{"chain": "input", "action": "accept", "in-interface-list": "ISP"}}}}
		}, "no-untagged-wan-accept", "fail", "instruction", "internet"},
		{"an accept on a negated LAN list", func(in *AuditInput) {
			in.Drift = DriftReport{Items: []DriftItem{{Menu: "/ip/firewall/filter", Kind: DriftUntagged,
				Live: map[string]string{"chain": "input", "action": "accept", "in-interface-list": "!LAN"}}}}
		}, "no-untagged-wan-accept", "fail", "instruction", "internet"},
		// Link-local is on-link with the ISP's router, so it is not a household
		// address (fix round 2, minor 3).
		{"an IPv6 accept from link-local", func(in *AuditInput) {
			in.Drift = DriftReport{Items: []DriftItem{{Menu: "/ipv6/firewall/filter", Kind: DriftUntagged,
				Live: map[string]string{"chain": "input", "action": "accept", "src-address": "fe80::/10"}}}}
		}, "no-untagged-wan-accept", "fail", "instruction", "internet"},
		{"an IPv6 accept from a unique-local address is a change, not a way in", func(in *AuditInput) {
			in.Drift = DriftReport{Items: []DriftItem{{Menu: "/ipv6/firewall/filter", Kind: DriftUntagged,
				Summary: "a rule was added outside Amberwall",
				Live:    map[string]string{"chain": "input", "action": "accept", "src-address": "fd00::/8"}}}}
		}, "firewall-matches", "fail", "instruction", "outside Amberwall"},
		{"wpa2 only on the main network", func(in *AuditInput) {
			setSecurity(in, "wifi:sec:home", map[string]string{"authentication-types": "wpa2-psk"})
		}, "wifi-security", "warn", "apply", "WPA3"},
		{"no syslog has arrived in a day", func(in *AuditInput) {
			in.Self.LastSyslogAt = time.Now().Add(-30 * time.Hour)
		}, "syslog-arriving", "warn", "maintenance", "24 hours"},
		// Deviation from the brief's own table (task-18 report): the brief
		// replaced the whole Certs slice here, which also deleted the CA
		// bundle and so moved TWO items — tripping this table's own "exactly
		// one item moved" rule. Breaking the expiry by the identity the audit
		// reads it back with is what the helper family above is for.
		{"the certificate expires next month", func(in *AuditInput) {
			setCert(in, "aw-rest", map[string]string{"expires-after": "4w2d"})
		}, "rest-certificate", "fail", "maintenance", "expire"},
		{"no CA bundle", func(in *AuditInput) {
			in.Certs = []routeros.Object{{"name": "aw-rest", "expires-after": "520w"}}
		}, "ca-bundle", "warn", "maintenance", "DNS"},
		{"device mode blocks the scheduler", func(in *AuditInput) {
			in.Mode = routeros.Object{"mode": "home", "scheduler": "false"}
		}, "device-mode-guard", "warn", "instruction", "reset or mode button"},
		{"stale routerboard firmware", func(in *AuditInput) {
			in.Board = routeros.Object{"current-firmware": "7.20.1", "upgrade-firmware": "7.24.1"}
		}, "routerboard-firmware", "warn", "instruction", "7.24.1"},
		{"a newer RouterOS", func(in *AuditInput) {
			in.Packages = append(in.Packages, routeros.Object{"name": "update", "latest-version": "7.25"})
		}, "routeros-update", "warn", "instruction", "7.25"},
		// Only the daily check the household switches on in Settings asks the
		// router to look, so a router nobody has asked must say so rather than
		// pass for ever (fix round 1, important 1; fix round 2, finding 1).
		// RouterOS answers this menu from boot with the channel and the
		// installed version, which is what the row below is.
		{"nobody has looked for newer software", func(in *AuditInput) {
			in.Packages = []routeros.Object{{"name": "routeros", "version": "7.24.1"}, {"name": "wifi-qcom"},
				{"channel": "stable", "installed-version": "7.24.1"}}
		}, "routeros-update", "warn", "none", "could not check"},
		{"Amberwall itself is not hardened", func(in *AuditInput) {
			in.Self.TOTPOnEveryUser = false
		}, "amberwall-hardening", "warn", "instruction", "two-step"},
		// Task 26 dispatch notes: filling in SelfFacts.LastSyslogAt makes item
		// eleven real. A fresh install (forwarding is set up and lines are
		// being sent — hardenedInput's baseline — but none has arrived yet)
		// must read as a check with no answer, never as a pass — and that
		// branch carries the maintenance fix with it (D26, afternoon finding
		// 9): re-rendering the logging rows is the only self-service repair a
		// feed that has never worked has, and it is harmless when they are
		// already right.
		{"no syslog has ever arrived (fresh install)", func(in *AuditInput) {
			in.Self.LastSyslogAt = time.Time{}
		}, "syslog-arriving", "warn", "maintenance", "could not check"},
		{"the internet address is inside the main network", func(in *AuditInput) {
			setInternetAddress(in, routeros.Object{"address": "192.168.88.23/24", "interface": "ether1", "dynamic": "true"})
		}, "internet-address-outside-networks", "fail", "instruction", "“Home”"},
		{"no address on the internet port", func(in *AuditInput) {
			setInternetAddress(in)
		}, "internet-address-outside-networks", "warn", "none", "could not check"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := hardenedInput(t)
			tc.breakIt(&in)
			items := AuditChecks(in, loadDoc(t, "hap-ax3-home.yaml"), "192.168.88.10")
			got := itemOf(items, tc.id)
			if got.ID == "" {
				t.Fatalf("no item %q in %v", tc.id, ids(items))
			}
			if got.Level != tc.wantLevel || got.FixKind != tc.wantFix {
				t.Fatalf("%s = %s/%s, want %s/%s", tc.id, got.Level, got.FixKind, tc.wantLevel, tc.wantFix)
			}
			// Every failing branch's fix kind is the one audit_fix.go knows
			// how to carry out (fix round 1, minor 11): AuditFix dispatches on
			// the stored row, so a branch that named a kind with no fix behind
			// it would put a button on the card that can only ever refuse.
			if tc.wantFix != fixNone && got.FixKind != auditFixKinds[tc.id] {
				t.Errorf("%s fails with fix kind %q but audit_fix.go pairs it with %q",
					tc.id, got.FixKind, auditFixKinds[tc.id])
			}
			if tc.wantReason != "" && !strings.Contains(got.Reason, tc.wantReason) {
				t.Errorf("reason = %q, want it to name %q", got.Reason, tc.wantReason)
			}
			if got.FixKind == "instruction" && got.Instruction == "" {
				t.Error("an instruction-kind item with no instruction is a dead end")
			}
			// Exactly one item moved, with one deliberate exception: a
			// router whose log has never reached Amberwall cannot answer
			// whether its encrypted lookups work either, so the fresh-install
			// case moves item eighteen's "could not check" as well (D28).
			// Naming the pair here keeps the rule strict for every other
			// case rather than weakening it for all of them.
			alsoMoves := map[string]string{
				"no syslog has ever arrived (fresh install)": "encrypted-dns-working",
			}
			for _, other := range items {
				if other.ID == tc.id || other.ID == alsoMoves[tc.name] {
					continue
				}
				if other.Level != "pass" {
					t.Errorf("%s also failed: the checks are not independent", other.ID)
				}
			}
		})
	}
}

// TestAuditCallsAWifiNetworkWithNoSecurityOpen: a network the router runs with
// no authentication types lets anyone nearby join, whatever its password, so
// the item fails and says so, for a guest network as for the main one. An open
// main network whose document lacks WPA3 is said in the same phrase not to
// offer it, since the fix drafts WPA3 too; one whose document offers it isn't.
func TestAuditCallsAWifiNetworkWithNoSecurityOpen(t *testing.T) {
	for _, c := range []struct {
		name, key string
		main      string // the main network's security in the document, when not the fixture's
		want      string
	}{
		{"the guest network", "wifi:sec:guest", "", "“MyHome-Guest” lets anyone nearby join without a password."},
		{"the main network", "wifi:sec:home", "", "“MyHome” lets anyone nearby join without a password."},
		{"the main network, set to WPA2 only", "wifi:sec:home", "wpa2",
			"“MyHome” lets anyone nearby join without a password and does not offer WPA3."},
	} {
		t.Run(c.name, func(t *testing.T) {
			in := hardenedInput(t)
			setSecurity(&in, c.key, map[string]string{"authentication-types": ""})
			doc := loadDoc(t, "hap-ax3-home.yaml")
			if c.main != "" {
				doc.Wifi.SSIDs[0].Security = c.main
			}
			got := itemOf(AuditChecks(in, doc, "192.168.88.10"), "wifi-security")
			if got.Level != "fail" || got.FixKind != "apply" || got.Reason != c.want {
				t.Errorf("wifi-security = %s/%s %q, want fail/apply %q", got.Level, got.FixKind, got.Reason, c.want)
			}
		})
	}
}

// TestAuditChecksTheInternetAddressAgainstEveryNetwork: the router's address
// on its internet port must lie outside every network it serves, and outside
// the remote-access range while remote access is on. A set-up with no guest
// network, or with remote access off, has no such range to compare. With PPPoE
// the address is the connection's own, and a fixed address counts as a lease
// does. A network's range is chosen on the Network screen, and no screen
// chooses the remote-access range, so its words say what can be done instead.
// A row RouterOS doesn't use (disabled or invalid), or an address that doesn't
// parse, is no address: the check could not run.
func TestAuditChecksTheInternetAddressAgainstEveryNetwork(t *testing.T) {
	const (
		network = "This happens when the router's internet cable goes to another router that uses the same addresses. " +
			"On the Network screen, choose another range for that network, save, then review and apply the change."
		main = "This happens when the router's internet cable goes to another router that uses the same addresses. " +
			"Amberwall reaches the router on your main network, so it can't move that network to another range: " +
			"change the addresses the other router uses."
		remote = "This happens when the router's internet cable goes to another router that uses the same addresses. " +
			"Amberwall can't move remote access to another range, so change the addresses the other router uses, " +
			"or turn off remote access on the Remote access screen."
	)
	for _, tc := range []struct {
		name            string
		doc             func(*intent.Document)
		rows            []routeros.Object
		wantLevel       string
		wantReason      string
		wantInstruction string
	}{
		{"a lease inside the guest network", nil,
			[]routeros.Object{{"address": "192.168.20.23/24", "interface": "ether1"}},
			"fail", "The router's internet address, 192.168.20.23, is inside “Guests” (192.168.20.0/24).", network},
		{"the same lease with no guest network", func(d *intent.Document) {
			var kept []intent.Network
			for _, n := range d.Networks {
				if n.Kind != "guest" {
					kept = append(kept, n)
				}
			}
			d.Networks = kept
		}, []routeros.Object{{"address": "192.168.20.23/24", "interface": "ether1"}}, "pass", "", ""},
		{"a lease inside the remote-access range", func(d *intent.Document) { d.VPN.WireGuard.Subnet = "203.0.113.0/24" },
			[]routeros.Object{{"address": "203.0.113.23/24", "interface": "ether1"}},
			"fail", "The router's internet address, 203.0.113.23, is inside the remote-access range (203.0.113.0/24).", remote},
		{"the same lease with remote access off", func(d *intent.Document) {
			d.VPN.WireGuard.Subnet = "203.0.113.0/24"
			d.VPN.WireGuard.Enabled = false
		}, []routeros.Object{{"address": "203.0.113.23/24", "interface": "ether1"}}, "pass", "", ""},
		{"a lease outside every network", nil,
			[]routeros.Object{{"address": "198.51.100.23/24", "interface": "ether1"}}, "pass", "", ""},
		{"PPPoE: the connection's address inside the main network", func(d *intent.Document) { d.WAN.Type = "pppoe" },
			[]routeros.Object{{"address": "192.168.88.23/32", "interface": "pppoe-wan"}},
			"fail", "The router's internet address, 192.168.88.23, is inside “Home” (192.168.88.0/24).", main},
		{"a fixed address inside the main network", func(d *intent.Document) {
			d.WAN.Type = "static"
			d.WAN.Static = &intent.StaticWAN{Address: "192.168.88.2/24", Gateway: "192.168.88.254"}
		}, []routeros.Object{{"address": "192.168.88.2/24", "interface": "ether1"}},
			"fail", "The router's internet address, 192.168.88.2, is inside “Home” (192.168.88.0/24).", main},
		{"no lease; a disabled hand-made row outside every network", nil, []routeros.Object{
			{"address": "198.51.100.40/24", "interface": "ether1", "dynamic": "false", "disabled": "true", "invalid": "false"}},
			"warn", cannotCheck("the router has no internet address right now"), ""},
		{"no lease; a disabled hand-made row inside the main network", nil, []routeros.Object{
			{"address": "192.168.88.40/24", "interface": "ether1", "dynamic": "false", "disabled": "true", "invalid": "false"}},
			"warn", cannotCheck("the router has no internet address right now"), ""},
		{"no lease; an invalid row inside the main network", nil, []routeros.Object{
			{"address": "192.168.88.40/24", "interface": "ether1", "dynamic": "false", "disabled": "false", "invalid": "true"}},
			"warn", cannotCheck("the router has no internet address right now"), ""},
		{"a good lease and a disabled leftover inside the main network", nil, []routeros.Object{
			{"address": "198.51.100.23/24", "interface": "ether1", "dynamic": "true", "disabled": "false", "invalid": "false"},
			{"address": "192.168.88.40/24", "interface": "ether1", "dynamic": "false", "disabled": "true", "invalid": "false"}},
			"pass", "", ""},
		{"an address that does not parse", nil, []routeros.Object{
			{"address": "not-an-address", "interface": "ether1", "dynamic": "true"}},
			"warn", cannotCheck("the router has no internet address right now"), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := hardenedInput(t)
			setInternetAddress(&in, tc.rows...)
			doc := loadDoc(t, "hap-ax3-home.yaml")
			if tc.doc != nil {
				tc.doc(doc)
			}
			got := itemOf(AuditChecks(in, doc, "192.168.88.10"), "internet-address-outside-networks")
			if got.Level != tc.wantLevel || got.Reason != tc.wantReason || got.Instruction != tc.wantInstruction {
				t.Errorf("= %s %q %q, want %s %q %q",
					got.Level, got.Reason, got.Instruction, tc.wantLevel, tc.wantReason, tc.wantInstruction)
			}
		})
	}
}

// TestTheAuditsLanSideListsComeFromTheRenderer holds item nine's exemption to
// the renderer's own set (ruling R46). render/network.go creates the interface
// lists; a fifth one added there and not here would make the audit call a rule
// pinned to it a way in from the internet, and a list dropped there and left
// here would exempt a name the router no longer has.
func TestTheAuditsLanSideListsComeFromTheRenderer(t *testing.T) {
	want := render.LANSideLists()
	if len(want) != len(lanSideLists) {
		t.Fatalf("lanSideLists = %v, want exactly the renderer's %v", lanSideLists, want)
	}
	for _, name := range want {
		if !lanSideLists[name] {
			t.Errorf("the renderer creates the LAN-side list %q, which the audit does not exempt", name)
		}
	}
	if lanSideLists[render.WANList] {
		t.Errorf("the audit exempts %q, the one list that faces the internet", render.WANList)
	}
}

// TestAmberwallHardeningReadsAllThreeFacts is item seventeen's own table:
// spec §6 writes Amberwall's own posture as three readings joined into one
// row, and each case here breaks exactly one of them from an otherwise clean
// posture.
func TestAmberwallHardeningReadsAllThreeFacts(t *testing.T) {
	for _, tc := range []struct {
		name   string
		self   SelfFacts
		want   string
		reason string
	}{
		{"all three", SelfFacts{TOTPOnEveryUser: true, TLSProvided: true, BoundToLAN: true}, "pass", ""},
		{"no totp", SelfFacts{TLSProvided: true, BoundToLAN: true}, "warn", "two-step"},
		{"self-signed", SelfFacts{TOTPOnEveryUser: true, BoundToLAN: true}, "warn", "certificate"},
		{"listening everywhere", SelfFacts{TOTPOnEveryUser: true, TLSProvided: true}, "warn", "any network"},
		// Task 18 review hand-off: a household that has hardened nothing at
		// all has every one of these three false, which — before Populated
		// existed — was bit for bit the same struct as an unpopulated
		// SelfFacts{} (silence). Manager.selfFacts now sets Populated
		// unconditionally, so this must read as three real warnings, not as
		// "could not check".
		{"nothing hardened yet, and Manager.selfFacts really ran", SelfFacts{Populated: true}, "warn", "two-step"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := hardenedInput(t)
			in.Self = tc.self
			got := itemOf(AuditChecks(in, loadDoc(t, "hap-ax3-home.yaml"), "192.168.88.10"), "amberwall-hardening")
			if got.Level != tc.want {
				t.Fatalf("level = %s, want %s (%s)", got.Level, tc.want, got.Reason)
			}
			if tc.reason != "" && !strings.Contains(got.Reason, tc.reason) {
				t.Errorf("reason = %q, want it to mention %q", got.Reason, tc.reason)
			}
			if strings.Contains(got.Reason, "could not check") {
				t.Errorf("reason = %q: a real (if entirely bad) posture must never read as silence", got.Reason)
			}
			// Review round 1, minor 6: reason: "" on the brief's own table
			// row asserted nothing, since it sits behind `tc.reason != ""`.
			if tc.want == "pass" && got.Reason != "" {
				t.Errorf("pass reason = %q, want empty", got.Reason)
			}
		})
	}
}

// TestAmberwallHardeningInstructionNamesOnlyWhatIsMissing: item seventeen's
// instruction is one step for each fact that is missing, in a fixed order, and
// no step for a fact that holds (bench 2026-09-27 finding 42, item 17). It was
// all three steps whatever was missing, so a household that lacked only
// two-step sign-in was told to change its listen address as well. A stored row
// with no words of its own says nothing about which fact was missing, so its
// fallback is every step.
func TestAmberwallHardeningInstructionNamesOnlyWhatIsMissing(t *testing.T) {
	const (
		totp   = "Turn on two-step sign-in for everyone from Settings."
		cert   = "Give Amberwall your own certificate with AW_TLS_CERT and AW_TLS_KEY."
		listen = "Set AW_LISTEN to this computer's own address rather than a bare port."
		bind   = "Set AW_BIND_ADDR in .env to this computer's own address."
	)
	for _, tc := range []struct {
		name string
		self SelfFacts
		want string
	}{
		{"no totp", SelfFacts{TLSProvided: true, BoundToLAN: true}, totp},
		{"self-signed", SelfFacts{TOTPOnEveryUser: true, BoundToLAN: true}, cert},
		{"listening everywhere", SelfFacts{TOTPOnEveryUser: true, TLSProvided: true}, listen},
		// Docs spec §6.7 N1: a wildcard AW_BIND_ADDR is the household's to
		// fix in .env, where the compose file reads it — the AW_LISTEN advice
		// names a variable the compose file pins, and following it would stop
		// the container.
		{"wildcard bind address", SelfFacts{TOTPOnEveryUser: true, TLSProvided: true, BindAddrUnspecific: true}, bind},
		{"two missing", SelfFacts{TLSProvided: true}, totp + " " + listen},
		{"nothing hardened yet", SelfFacts{Populated: true}, totp + " " + cert + " " + listen},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := hardenedInput(t)
			in.Self = tc.self
			got := itemOf(AuditChecks(in, loadDoc(t, "hap-ax3-home.yaml"), "192.168.88.10"), "amberwall-hardening")
			if got.Instruction != tc.want {
				t.Errorf("instruction = %q, want %q", got.Instruction, tc.want)
			}
		})
	}
	if got, want := instructionFixes["amberwall-hardening"], totp+" "+cert+" "+listen; got != want {
		t.Errorf("a stored row's fallback = %q, want every step: %q", got, want)
	}
}

// TestAmberwallHardeningReasonMatchesHouseStyle is review round 1, important
// 2 (ruling R53): every other joined-list reason in audit.go is a sentence
// that starts with a capital letter and ends in a full stop
// (upperFirst(joinPhrases(...))+"." at :317, :379, :688, :922) — item
// seventeen's brief-verbatim wording used to be the one exception. The `; `
// join itself is deliberate and stays: these are three independent readings,
// not phrases in one flowing sentence, and joinPhrases' "x, y and z" would
// blur that. Only the capitalisation and the final stop were missing.
func TestAmberwallHardeningReasonMatchesHouseStyle(t *testing.T) {
	in := hardenedInput(t)
	in.Self = SelfFacts{Populated: true} // every one of the three missing
	got := itemOf(AuditChecks(in, loadDoc(t, "hap-ax3-home.yaml"), "192.168.88.10"), "amberwall-hardening")
	want := "Not everyone who signs in to Amberwall uses two-step sign-in; " +
		"Amberwall is using a certificate it made for itself, so your browser warns about it; " +
		"Amberwall is listening on any network it can reach, not just yours."
	if got.Reason != want {
		t.Errorf("reason = %q, want %q", got.Reason, want)
	}
}

// TestSelfFactsReportedIsNotFooledByAZeroValuePosture is the same Task 18
// hand-off, isolated to the one method it is about: reported() must still
// read false for a SelfFacts nobody ever populated (an older stored report,
// or a test fixture built by hand), but true the moment Populated says
// Manager.selfFacts actually ran — whatever it found.
func TestSelfFactsReportedIsNotFooledByAZeroValuePosture(t *testing.T) {
	if (SelfFacts{}).reported() {
		t.Error("an unpopulated SelfFacts{} must read as silence")
	}
	if !(SelfFacts{Populated: true}).reported() {
		t.Error("Populated alone must be enough, even with every other field false or zero")
	}
}

// TestAuditUpdateCheckNeedsAnAnswer: RouterOS answers /system/package/update
// from the moment it boots, with the channel it follows and the version it is
// running. Only the daily check the household switches on in Settings runs
// check-for-updates, so item sixteen may only pass on an answer somebody
// actually got — otherwise the card would read "A newer version of the
// router's software is available ✓" for as long as nothing looks (fix round
// 2, finding 1).
func TestAuditUpdateCheckNeedsAnAnswer(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	for _, tc := range []struct {
		name       string
		row        routeros.Object
		wantLevel  string
		wantReason string
	}{
		{"no update row at all", nil, "warn", "could not check"},
		{"the menu answered but nobody has checked",
			routeros.Object{"channel": "stable", "installed-version": "7.24.1"}, "warn", "could not check"},
		{"a check is still running",
			routeros.Object{"channel": "stable", "installed-version": "7.24.1", "status": "finding out latest version..."},
			"warn", "could not check"},
		{"the check said it is up to date",
			routeros.Object{"channel": "stable", "installed-version": "7.24.1", "status": "System is already up to date"},
			"pass", ""},
		{"the check found the same version",
			routeros.Object{"channel": "stable", "installed-version": "7.24.1", "latest-version": "7.24.1"},
			"pass", ""},
		{"the check found a newer one",
			routeros.Object{"channel": "stable", "installed-version": "7.24.1", "latest-version": "7.25",
				"status": "New version is available"},
			"warn", "7.25"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := hardenedInput(t)
			in.Packages = []routeros.Object{{"name": "routeros", "version": "7.24.1"}, {"name": "wifi-qcom"}}
			if tc.row != nil {
				in.Packages = append(in.Packages, tc.row)
			}
			got := itemOf(AuditChecks(in, doc, "192.168.88.10"), "routeros-update")
			if got.Level != tc.wantLevel {
				t.Fatalf("routeros-update = %s (%q), want %s", got.Level, got.Reason, tc.wantLevel)
			}
			if tc.wantReason != "" && !strings.Contains(got.Reason, tc.wantReason) {
				t.Errorf("reason = %q, want it to name %q", got.Reason, tc.wantReason)
			}
		})
	}
}

// TestAuditUpdateCheckSaysHowTheRouterLooks: a router nobody has asked says
// how it comes to look, in the Settings switch's own words, as the reason
// after "Amberwall could not check this:" (bench 2026-09-27 finding 42, item
// 16). It is true with the switch off, and with it on and the first check
// still to come or failed.
func TestAuditUpdateCheckSaysHowTheRouterLooks(t *testing.T) {
	in := hardenedInput(t)
	in.Packages = []routeros.Object{{"name": "routeros", "version": "7.24.1"}, {"name": "wifi-qcom"},
		{"channel": "stable", "installed-version": "7.24.1"}}
	got := itemOf(AuditChecks(in, loadDoc(t, "hap-ax3-home.yaml"), "192.168.88.10"), "routeros-update")
	const want = "Amberwall could not check this: the router has not looked for newer software yet. " +
		"It looks once a day while “Check for RouterOS updates daily” is on in Settings."
	if got.Reason != want {
		t.Errorf("reason = %q, want %q", got.Reason, want)
	}
}

// TestAuditUpdateInstructionGivesBothWays: item sixteen keeps its own
// lead-in, then gives the steps the version refusals give, with internet and
// without. The audit doesn't read the router's architecture, so the words say
// where WinBox shows it. audit_fix.go's fallback hands back the same words.
func TestAuditUpdateInstructionGivesBothWays(t *testing.T) {
	const want = "Install it when you have a few minutes: the router restarts, and the internet is off while it does. " +
		"If the router has internet: in WinBox, System → Packages → Check For Updates, set Channel to stable, then Download&Install. " +
		"If it hasn't: on this computer, download RouterOS for your router's architecture (System → Resources shows it) " +
		"from mikrotik.com/download, with the extra packages. " +
		"Drag every package that System → Packages lists, all at the new version, into WinBox's Files " +
		"(or first uninstall the packages you don't use, and restart once), and restart with System → Reboot."
	if routerosUpdateInstruction != want {
		t.Errorf("routerosUpdateInstruction = %q, want %q", routerosUpdateInstruction, want)
	}
	if got := instructionFixes["routeros-update"]; got != want {
		t.Errorf("the fallback for routeros-update = %q, want %q", got, want)
	}
}

// TestAuditUpdateInstructionAboveTheTestedVersion is launch-safety spec T11
// on item sixteen, whose instruction is all that changes. An update to a
// version newer than any Amberwall has been tested with says so after the
// usual words, and where to look once it is installed, without telling
// anyone to wait. An update to routeros.TestedVersion, or to one below it,
// keeps the usual words alone.
func TestAuditUpdateInstructionAboveTheTestedVersion(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	for _, tc := range []struct{ installed, offered, want string }{
		{"7.24.1", "7.99.0", routerosUpdateInstruction + " Amberwall has been tested with versions up to " +
			routeros.TestedVersion + ". Newer versions usually work. After updating, check Overview."},
		{"7.20.1", routeros.TestedVersion, routerosUpdateInstruction},
		{"7.20.1", "7.24.0", routerosUpdateInstruction},
	} {
		t.Run(tc.offered, func(t *testing.T) {
			in := hardenedInput(t)
			in.Packages = []routeros.Object{{"name": "routeros", "version": tc.installed}, {"name": "wifi-qcom"},
				{"channel": "stable", "installed-version": tc.installed, "latest-version": tc.offered,
					"status": "New version is available"}}
			got := itemOf(AuditChecks(in, doc, "192.168.88.10"), "routeros-update")
			if got.Level != "warn" || got.Instruction != tc.want {
				t.Errorf("routeros-update = %s with %q, want warn with %q", got.Level, got.Instruction, tc.want)
			}
		})
	}
}

// TestAuditReadsTheCertificateByItsAdoptedName: Adopt takes the REST
// certificate's name from the caller (SettingCertName), so a router set up
// under any other name must not have item twelve permanently reporting a
// healthy certificate as gone, nor item thirteen counting Amberwall's own
// certificate as somebody's certificate authority.
func TestAuditReadsTheCertificateByItsAdoptedName(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	in := hardenedInput(t)
	in.CertName = "home-rest"
	setService(&in, "www-ssl", map[string]string{"certificate": "home-rest"})
	in.Certs = []routeros.Object{
		{"name": "home-rest", "expires-after": "520w1d", "common-name": "home-router"},
		{"name": "cert_1", "expires-after": "800w", "common-name": "ISRG Root X1"},
	}
	for _, id := range []string{"rest-certificate", "ca-bundle"} {
		if got := itemOf(AuditChecks(in, doc, "192.168.88.10"), id); got.Level != "pass" {
			t.Errorf("%s = %s: %s", id, got.Level, got.Reason)
		}
	}
	// The router's own certificate is never the CA bundle, whatever it is called.
	in.Certs = []routeros.Object{{"name": "home-rest", "expires-after": "520w1d"}}
	items := AuditChecks(in, doc, "192.168.88.10")
	if got := itemOf(items, "rest-certificate"); got.Level != "pass" {
		t.Errorf("rest-certificate = %s: %s", got.Level, got.Reason)
	}
	if got := itemOf(items, "ca-bundle"); got.Level != "warn" {
		t.Errorf("ca-bundle = %s: %s — the router's own certificate is not a CA bundle", got.Level, got.Reason)
	}
	// And a served certificate that isn't on the router fails.
	setService(&in, "www-ssl", map[string]string{"certificate": "aw-rest"})
	if got := itemOf(AuditChecks(in, doc, "192.168.88.10"), "rest-certificate"); got.Level != "fail" {
		t.Errorf("rest-certificate = %s, want a fail: www-ssl serves a certificate the router doesn't hold", got.Level)
	}
}

// TestAuditEncryptedDNSWorking is item 18's own table (D28, afternoon
// finding 11). The router logs its DoH failures and then falls back to the
// plain servers the renderer writes beside use-doh-server, so a household
// whose encrypted lookups have stopped working sees nothing wrong: the
// configuration is intact and names still resolve. The log is the only
// evidence of the failure, and a real lookup through the router tells the
// fallback from a router that can't look names up at all.
//
// A router that fell back needs nothing done: the decision was to keep the
// fallback. Only one that can't look names up, or may not be able to, is
// told the way out, and a lookup that could not be made must not read "Not
// checked": the log was read.
func TestAuditEncryptedDNSWorking(t *testing.T) {
	for _, tc := range []struct {
		name      string
		mode      string
		lookups   LookupResult
		breakIt   func(*AuditInput)
		wantLevel string
		wantWhy   string
		wantFix   string // the instruction; "" means no fix
	}{
		{"a plain upstream is not falling back to anything", "plain", LookupFailed, func(in *AuditInput) {
			// Even so: nothing about a router that never used encrypted DNS
			// is a fallback, however the ring reads.
			in.DoHFailing = true
		}, levelPass, "This router does not use encrypted DNS.", ""},
		{"no log line has ever arrived", "doh", LookupNotRun, func(in *AuditInput) {
			in.Self.LastSyslogAt = time.Time{}
		}, levelWarn, cannotCheck("Amberwall has not heard from the router's log yet"), ""},
		{"the router is falling back to plain DNS", "doh", LookupAnswered, func(in *AuditInput) {
			in.DoHFailing = true
		}, levelWarn, "Encrypted lookups are failing, so the router is using plain DNS.", ""},
		{"the router can't look names up", "doh", LookupFailed, func(in *AuditInput) {
			in.DoHFailing = true
		}, levelFail, "Encrypted lookups are failing, and the router can't look up names, so websites won't open.",
			dohPlainInstruction},
		{"the lookup could not be made", "doh", LookupUnknown, func(in *AuditInput) {
			in.DoHFailing = true
		}, levelWarn, "Encrypted lookups are failing. Amberwall could not ask the router for a name, so it can't tell whether lookups still work.",
			dohPlainIfNeededInstruction},
		{"no lookup was run", "doh", LookupNotRun, func(in *AuditInput) {
			in.DoHFailing = true
		}, levelWarn, "Encrypted lookups are failing. Amberwall could not ask the router for a name, so it can't tell whether lookups still work.",
			dohPlainIfNeededInstruction},
		{"encrypted lookups are working", "doh", LookupNotRun, func(*AuditInput) {}, levelPass, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := loadDoc(t, "hap-ax3-home.yaml")
			doc.DNS.Upstream.Mode = tc.mode
			in := hardenedInput(t)
			in.DoHLookups = tc.lookups
			tc.breakIt(&in)
			got := itemOf(AuditChecks(in, doc, "192.168.88.10"), "encrypted-dns-working")
			if got.ID == "" {
				t.Fatal("no encrypted-dns-working item in the report")
			}
			if got.Title != "Lookups leave the router encrypted" {
				t.Errorf("title = %q", got.Title)
			}
			if got.Level != tc.wantLevel || got.Reason != tc.wantWhy {
				t.Fatalf("= %s %q, want %s %q", got.Level, got.Reason, tc.wantLevel, tc.wantWhy)
			}
			wantKind := fixNone
			if tc.wantFix != "" {
				wantKind = fixInstruction
			}
			if got.FixKind != wantKind || got.Instruction != tc.wantFix {
				t.Errorf("fix = %s %q, want %s %q", got.FixKind, got.Instruction, wantKind, tc.wantFix)
			}
		})
	}
}

// TestAuditCaBundleTitleSaysWhatTheItemCounts: item thirteen's title used to
// read "The router can check who it is asking for DNS", which is what a CA
// bundle is *for* rather than what the row is about — and it read as a clean
// pass in exactly the state D28's finding was about. The title now names the
// thing the item counts.
func TestAuditCaBundleTitleSaysWhatTheItemCounts(t *testing.T) {
	got := itemOf(AuditChecks(hardenedInput(t), loadDoc(t, "hap-ax3-home.yaml"), "192.168.88.10"), "ca-bundle")
	if got.Title != "The router has the certificates encrypted DNS needs" {
		t.Fatalf("title = %q", got.Title)
	}
}

// TestAuditCannotCheckAmberwallsOwnAddressWhenItDoesNotKnowIt: two items ask
// whether something on the router is pointed at *Amberwall*, and both used to
// answer yes when Amberwall did not know its own address. Item two skipped the
// "is this address allowed through" half and passed on the other half alone;
// item eleven counted any remote log target at all as "sends to Amberwall", so
// a router logging everything it does to a stranger passed both. Not knowing
// is not the same as being satisfied, and RecordTakeover accepts an empty host
// address where Adopt refuses it, so this really can happen.
func TestAuditCannotCheckAmberwallsOwnAddressWhenItDoesNotKnowIt(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	in := hardenedInput(t)
	// The router is set up perfectly — for somebody else.
	in.Logging = []routeros.Object{
		{"topics": "firewall", "action": "awremote"},
		{"name": "awremote", "target": "remote", "remote": "203.0.113.9", "remote-port": "514"},
	}
	for _, id := range []string{"service-user-restricted", "syslog-arriving"} {
		got := itemOf(AuditChecks(in, doc, ""), id)
		if got.Level != "warn" {
			t.Errorf("%s = %s (%s), want a warning: Amberwall does not know its own address",
				id, got.Level, got.Reason)
		}
		if !strings.Contains(got.Reason, "could not check") {
			t.Errorf("%s reason = %q, want it to say what could not be checked", id, got.Reason)
		}
	}
	// And with the address known, both answer the question they were asked:
	// this router logs somewhere else, and does not allow this address in.
	for _, id := range []string{"service-user-restricted", "syslog-arriving"} {
		got := itemOf(AuditChecks(in, doc, "203.0.113.250"), id)
		if got.Level == "pass" || strings.Contains(got.Reason, "could not check") {
			t.Errorf("%s = %s (%s), want a real answer once the address is known",
				id, got.Level, got.Reason)
		}
	}
}

// TestAuditSyslogTellsOnePortFromAnother is D27 (afternoon finding 10): item
// eleven matched on the address alone, so a router logging to Amberwall on a
// port nothing listens on — the bench held remote-port=514 while the
// receiver was on 5514 — read as a pass. Nothing then arrived, so the item
// fell through to the branch below it and the household saw only "could not
// check". An action is Amberwall's only when its address and its port are
// both what the renderer wrote; an action aimed at Amberwall on another port
// is a definite failure, named in both directions, and that case comes
// before the "sends its log to <elsewhere>" one.
func TestAuditSyslogTellsOnePortFromAnother(t *testing.T) {
	const hostIP = "192.168.88.10"
	for _, tc := range []struct {
		name        string
		remote      string // the action's own remote; empty means Amberwall's address
		port        string // the action's remote-port; empty leaves the property off
		alsoElse    bool   // add a second action, pointed at somebody else
		alsoStray   bool   // add a second action, aimed at Amberwall on another port
		staleSyslog bool   // nothing has arrived in 30 hours
		wantPort    int    // AuditInput.SyslogPort
		wantLevel   string
		wantFix     string
		wantText    string
	}{
		{name: "the port the router logs to is the one Amberwall expects",
			port: "514", wantPort: 514, wantLevel: "pass", wantFix: "none"},
		// RouterOS leaves remote-port off an action whose port is the
		// default, so an absent property is not a mismatch.
		{name: "an absent port is RouterOS's own 514",
			wantPort: 514, wantLevel: "pass", wantFix: "none"},
		// An input that does not name a port is not "unknown": the renderer
		// writes render.Params' own default, so the comparison is against 514.
		{name: "an input that names no port is 514",
			port: "514", wantPort: 0, wantLevel: "pass", wantFix: "none"},
		{name: "a port nothing listens on is a definite failure",
			port: "514", wantPort: 5514, wantLevel: "warn", wantFix: "maintenance",
			wantText: "The router sends its log to Amberwall on port 514, but Amberwall expects it on port 5514."},
		// The default is a reading of an absent property, not an exemption
		// from the comparison: read as "matches anything", this router —
		// which Amberwall expects on 5514 and which sends to 514 — would
		// pass, which is the whole finding.
		{name: "an absent port is still the default when Amberwall expects another one",
			wantPort: 5514, wantLevel: "warn", wantFix: "maintenance",
			wantText: "The router sends its log to Amberwall on port 514, but Amberwall expects it on port 5514."},
		// The address half, pinned on its own: a row that is not aimed at
		// Amberwall at all keeps the sentence it always had, whatever port
		// it names.
		{name: "somebody else's address is still the other sentence",
			remote: "203.0.113.9", port: "514", wantPort: 514, wantLevel: "warn", wantFix: "maintenance",
			wantText: "The router sends its log to 203.0.113.9 rather than to Amberwall."},
		// The port case comes before the "sends its log to <elsewhere>" one:
		// a router holding both rows is nearest to working, and the port is
		// the one difference the household cannot see without being told.
		{name: "the port is named before somebody else's address",
			port: "5514", alsoElse: true, wantPort: 514, wantLevel: "warn", wantFix: "maintenance",
			wantText: "The router sends its log to Amberwall on port 5514, but Amberwall expects it on port 514."},
		// The port sentence is for a router whose only way to Amberwall is the
		// wrong one. A hand-made second action on another port must not fail
		// the item while Amberwall's own action is right and forwarding: the
		// syslog fix rebuilds Amberwall's own rows and could never clear a
		// warning somebody else's row caused, and a permanent warning with a
		// button that cannot clear it is worse than saying nothing about the
		// stray row (orchestrator's ruling on D27).
		{name: "a stray action on the wrong port does not fail it while Amberwall's own is right",
			port: "514", alsoStray: true, wantPort: 514, wantLevel: "pass", wantFix: "none"},
		// The item's own reading still decides: the stray row must not preempt
		// the branches the correct action falls through to, here the one that
		// says the feed has gone quiet.
		{name: "a stray action does not hide a feed that has gone quiet",
			port: "514", alsoStray: true, staleSyslog: true, wantPort: 514,
			wantLevel: "warn", wantFix: "maintenance", wantText: "24 hours"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := hardenedInput(t)
			remote := tc.remote
			if remote == "" {
				remote = hostIP
			}
			action := routeros.Object{"name": "awremote", "target": "remote", "remote": remote}
			if tc.port != "" {
				action["remote-port"] = tc.port
			}
			rows := []routeros.Object{{"topics": "firewall", "action": "awremote"}, action}
			if tc.alsoElse {
				rows = append(rows, routeros.Object{"name": "stranger", "target": "remote",
					"remote": "203.0.113.9", "remote-port": "514"})
			}
			if tc.alsoStray {
				rows = append(rows, routeros.Object{"name": "handmade", "target": "remote",
					"remote": hostIP, "remote-port": "5514"})
			}
			in.Logging = rows
			if tc.staleSyslog {
				in.Self.LastSyslogAt = time.Now().Add(-30 * time.Hour)
			}
			in.SyslogPort = tc.wantPort
			got := itemOf(AuditChecks(in, loadDoc(t, "hap-ax3-home.yaml"), hostIP), "syslog-arriving")
			if got.Level != tc.wantLevel || got.FixKind != tc.wantFix {
				t.Fatalf("syslog-arriving = %s/%s (%q), want %s/%s",
					got.Level, got.FixKind, got.Reason, tc.wantLevel, tc.wantFix)
			}
			if tc.wantText != "" && !strings.Contains(got.Reason, tc.wantText) {
				t.Errorf("reason = %q, want it to say %q", got.Reason, tc.wantText)
			}
		})
	}
}

// TestAuditSyslogSaysWhenTheLogIsDroppedAsDockers: on Docker Desktop, and on
// rootless Docker as it is set up by default, the router's log reaches
// Amberwall from Docker's own address, and Amberwall drops every line.
// Telling the router again where to send its log can't change that, so that
// case offers no Fix this. A router that sends to the wrong port, or to
// somebody else, keeps its Fix this whatever arrives: that fix is how a
// router learns a new port.
func TestAuditSyslogSaysWhenTheLogIsDroppedAsDockers(t *testing.T) {
	const hostIP = "192.168.88.10"
	const docker = "The router's log reaches Amberwall from Docker's own address, not the router's. " +
		"Amberwall can't tell those lines from another device pretending to be the router, so it drops them. " +
		"On Docker Desktop, and on rootless Docker as it is set up by default, Amberwall goes without the router's log."
	for _, tc := range []struct {
		name       string
		remote     string        // the action's remote; empty means Amberwall's address
		port       string        // the action's remote-port
		expects    int           // AuditInput.SyslogPort; 0 reads as 514
		heard      time.Duration // how long ago the last line arrived; 0 means never
		docker     bool          // SelfFacts.LogDroppedAsDocker
		wantLevel  string
		wantFix    string
		wantReason string
	}{
		{name: "every line is dropped as Docker's", port: "514", docker: true,
			wantLevel: "warn", wantFix: "none", wantReason: docker},
		{name: "nothing has arrived, and nothing was dropped as Docker's", port: "514",
			wantLevel: "warn", wantFix: "maintenance",
			wantReason: cannotCheck("Amberwall has not recorded when it last heard from the router")},
		{name: "the old port keeps its Fix this", port: "514", expects: 5514, docker: true,
			wantLevel: "warn", wantFix: "maintenance",
			wantReason: "The router sends its log to Amberwall on port 514, but Amberwall expects it on port 5514."},
		{name: "somebody else's address keeps its Fix this", remote: "203.0.113.9", port: "514", docker: true,
			wantLevel: "warn", wantFix: "maintenance",
			wantReason: "The router sends its log to 203.0.113.9 rather than to Amberwall."},
		{name: "a log that went quiet a day ago, its lines now dropped as Docker's, says so", port: "514",
			heard: 30 * time.Hour, docker: true, wantLevel: "warn", wantFix: "none", wantReason: docker},
		{name: "a log heard a minute ago, its lines now dropped as Docker's, says so", port: "514",
			heard: time.Minute, docker: true, wantLevel: "warn", wantFix: "none", wantReason: docker},
		{name: "a log that went quiet a day ago keeps its words", port: "514", heard: 30 * time.Hour,
			wantLevel: "warn", wantFix: "maintenance",
			wantReason: "Nothing has arrived from the router in the last 24 hours."},
		{name: "lines from the router itself pass", port: "514", heard: time.Minute,
			wantLevel: "pass", wantFix: "none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := hardenedInput(t)
			remote := tc.remote
			if remote == "" {
				remote = hostIP
			}
			in.Logging = []routeros.Object{{"topics": "firewall", "action": "awremote"},
				{"name": "awremote", "target": "remote", "remote": remote, "remote-port": tc.port}}
			in.SyslogPort = tc.expects
			in.Self.LastSyslogAt = time.Time{}
			if tc.heard != 0 {
				in.Self.LastSyslogAt = time.Now().Add(-tc.heard)
			}
			in.Self.LogDroppedAsDocker = tc.docker
			got := itemOf(AuditChecks(in, loadDoc(t, "hap-ax3-home.yaml"), hostIP), "syslog-arriving")
			if got.Level != tc.wantLevel || got.FixKind != tc.wantFix || got.Reason != tc.wantReason {
				t.Fatalf("syslog-arriving = %s/%s %q, want %s/%s %q",
					got.Level, got.FixKind, got.Reason, tc.wantLevel, tc.wantFix, tc.wantReason)
			}
		})
	}
}

// TestAuditSyslogLooksPastRouterOSsOwnRemoteAction: RouterOS carries an action
// named remote that names 0.0.0.0 until somebody sets it, and sends nothing.
// The item names the address Amberwall's own action holds, and a router with
// no action of Amberwall's at all is one not set up to send its log.
func TestAuditSyslogLooksPastRouterOSsOwnRemoteAction(t *testing.T) {
	routerOS := routeros.Object{"name": "remote", "target": "remote", "remote": "0.0.0.0", "remote-port": "514"}
	for _, tc := range []struct {
		name string
		rows []routeros.Object
		want string
	}{
		{"Amberwall's action names another address",
			[]routeros.Object{routerOS, {"name": "awremote", "target": "remote", "remote": "192.168.88.252"}},
			"The router sends its log to 192.168.88.252 rather than to Amberwall."},
		// Two other addresses: the first one the router lists is the one named.
		{"the first other address is the one named",
			[]routeros.Object{routerOS, {"name": "awremote", "target": "remote", "remote": "192.168.88.252"},
				{"name": "stranger", "target": "remote", "remote": "203.0.113.9"}},
			"The router sends its log to 192.168.88.252 rather than to Amberwall."},
		{"Amberwall has no action", []routeros.Object{routerOS},
			"The router is not set up to send its log to Amberwall."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := hardenedInput(t)
			in.Logging = tc.rows
			got := itemOf(AuditChecks(in, loadDoc(t, "hap-ax3-home.yaml"), "192.168.88.10"), "syslog-arriving")
			if got.Reason != tc.want || got.FixKind != fixMaintenance {
				t.Errorf("syslog-arriving = %q with fix %q, want %q with Fix this", got.Reason, got.FixKind, tc.want)
			}
		})
	}
}

// TestAuditComparesThePortTheManagerActuallyRenders is D27's other half, and
// the half a unit test of AuditChecks cannot reach: the comparison is only
// real while the input's port comes from the same config the renderer reads.
// Without that, the input silently defaults to 514 — every check above stays
// green — while a manager rendering another port reports item eleven as
// anything but the mismatch it is.
func TestAuditComparesThePortTheManagerActuallyRenders(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	// The router's own logging rows, exactly as the bench held them: the
	// action Amberwall put there, aimed at Amberwall's address on the port it
	// was rendered with. The fake is seeded from the managed menus, so the
	// two takeover-only ones (M2a deviation 11) are written here instead.
	f.Tables["system/logging/action"] = []routeros.Object{
		{"name": "awremote", "target": "remote", "remote": "192.168.88.10", "remote-port": "514"}}
	f.Tables["system/logging"] = []routeros.Object{{"topics": "firewall", "action": "awremote"}}
	// What syslogPortFor renders for a bare-metal listen address: the audit
	// must read this from the manager, not from AuditInput's zero value.
	m.cfg.SyslogPort = 5514
	rep, err := m.Audit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := itemOf(rep.Items, "syslog-arriving")
	if got.Level != levelWarn || got.FixKind != fixMaintenance {
		t.Fatalf("syslog-arriving = %s/%s (%q), want %s/%s — the manager's own port belongs in the check",
			got.Level, got.FixKind, got.Reason, levelWarn, fixMaintenance)
	}
	if want := "on port 514, but Amberwall expects it on port 5514"; !strings.Contains(got.Reason, want) {
		t.Errorf("reason = %q, want it to say %q", got.Reason, want)
	}
}

// TestASecondCertificateFixDoesNotTurnTheBundleIntoAPass: SettingPrevCertName
// is a single slot, so it remembers only the certificate the *last* fix
// superseded — and item twelve's fix leaves every old certificate on the
// router on purpose, because removing the one www-ssl is serving is how you
// lose REST mid-apply. Recognising exactly two names would therefore let the
// first superseded certificate become "somebody's certificate authority" the
// moment a second fix ran, and a household with no bundle at all would flip
// from a warning to a pass. Every name that fix can produce is the adopted
// base name, or that name with a date on it, so that is what is recognised.
func TestASecondCertificateFixDoesNotTurnTheBundleIntoAPass(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	in := hardenedInput(t)
	in.CertName = "aw-rest-20270101"   // what the second fix pinned
	in.PrevCertName = "aw-rest-202609" // one slot, and it is the wrong one now
	in.Certs = []routeros.Object{
		{"name": "aw-rest", "expires-after": "1w", "common-name": "home-router"},
		{"name": "aw-rest-20260903", "expires-after": "20w", "common-name": "home-router"},
		{"name": "aw-rest-20270101", "expires-after": "520w1d", "common-name": "home-router"},
	}
	if got := itemOf(AuditChecks(in, doc, "192.168.88.10"), "ca-bundle"); got.Level != "warn" {
		t.Errorf("ca-bundle = %s (%s), want a warning: all three are Amberwall's own",
			got.Level, got.Reason)
	}
	// A real bundle beside them still counts, which is the other half of the
	// rule: /certificate import names what it takes in cert_1, cert_2 …
	in.Certs = append(in.Certs, routeros.Object{
		"name": "cert_1", "expires-after": "800w", "common-name": "ISRG Root X1"})
	if got := itemOf(AuditChecks(in, doc, "192.168.88.10"), "ca-bundle"); got.Level != "pass" {
		t.Errorf("ca-bundle = %s (%s), want a pass: cert_1 is a certificate authority",
			got.Level, got.Reason)
	}
}

// TestAuditNamesNoSecret: a passphrase, a password or a key must never reach a
// reason or an instruction. The fixture's own secrets are the ones a real
// report would leak if a check ever read a write-only property (P7).
func TestAuditNamesNoSecret(t *testing.T) {
	in := hardenedInput(t)
	setSecurity(&in, "wifi:sec:home", map[string]string{"authentication-types": "wpa2-psk"})
	setUser(&in, "admin", map[string]string{"disabled": "false"})
	for _, items := range [][]AuditItem{
		AuditChecks(in, loadDoc(t, "hap-ax3-home.yaml"), "192.168.88.10"),
		AuditChecks(AuditInput{}, loadDoc(t, "hap-ax3-home.yaml"), "192.168.88.10"),
	} {
		for _, it := range items {
			for _, secret := range []string{"correct horse battery", "welcome-2026",
				testParams.AmberwallPassword, testParams.AdminPassword} {
				if strings.Contains(it.Reason+it.Instruction, secret) {
					t.Errorf("%s names a secret: %q / %q", it.ID, it.Reason, it.Instruction)
				}
			}
		}
	}
}

// TestAuditWithNothingReadReportsCouldNotCheck: a device that has none of the
// menus (a CHR has no routerboard and no Wi-Fi package) or a read that came
// back empty must not turn silence into a clean bill of health. Every one of
// the nineteen says "could not check" rather than passing.
func TestAuditWithNothingReadReportsCouldNotCheck(t *testing.T) {
	items := AuditChecks(AuditInput{}, loadDoc(t, "hap-ax3-home.yaml"), "192.168.88.10")
	if len(items) != 19 {
		t.Fatalf("items = %d, want all nineteen", len(items))
	}
	for _, it := range items {
		if it.Level == "pass" {
			t.Errorf("%s passed on a router nothing was read from", it.ID)
		}
		if !strings.Contains(it.Reason, "could not check") {
			t.Errorf("%s = %s: %q — an unread menu must say so", it.ID, it.Level, it.Reason)
		}
	}
}

func TestAuditIsReadOnly(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	before := len(f.Calls)
	if _, err := m.Audit(ctx); err != nil {
		t.Fatal(err)
	}
	for _, call := range f.Calls[before:] {
		if !strings.HasPrefix(call, "print ") {
			t.Errorf("the audit wrote to the router: %q", call)
		}
	}
}

func TestAuditStoresItsResultAndCountsIt(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	rep, err := m.Audit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Pass+rep.Warn+rep.NotChecked+rep.Fail != len(rep.Items) {
		t.Fatalf("counts %d/%d/%d/%d do not add up to %d items", rep.Pass, rep.Warn, rep.NotChecked, rep.Fail, len(rep.Items))
	}
	rows, checked, err := st.Hardening.List(ctx)
	if err != nil || len(rows) != len(rep.Items) || checked.IsZero() {
		t.Fatalf("stored = %d rows at %v, %v", len(rows), checked, err)
	}
	// The stored report is readable without touching the router.
	again, err := m.AuditReport(ctx)
	if err != nil || len(again.Items) != len(rep.Items) {
		t.Fatalf("stored report = %+v %v", again, err)
	}
}

// TestReportOfCountsNotCheckedApart is the summary's rule: a row the audit
// could not check is counted on its own, so the four counts match the four
// words the card shows beside the rows, and they still add up to the item
// list. Only a warn is ever read as not checked: a fail whose reason starts
// with the same words still counts as a fail, so a failure is never
// quietened.
func TestReportOfCountsNotCheckedApart(t *testing.T) {
	rows := []struct {
		item           AuditItem
		wantNotChecked bool
	}{
		{AuditItem{ID: "admin-disabled", Level: levelPass}, false},
		{AuditItem{ID: "syslog-arriving", Level: levelWarn, Reason: "nothing has arrived in 30 hours."}, false},
		{AuditItem{ID: "rest-certificate", Level: levelWarn,
			Reason: cannotCheck("the router did not report its certificates")}, true},
		{AuditItem{ID: "ca-bundle", Level: levelFail,
			Reason: cannotCheck("the router did not report its certificates")}, false},
		{AuditItem{ID: "services-restricted", Level: levelFail, Reason: "telnet is switched on."}, false},
	}
	items := make([]AuditItem, 0, len(rows))
	for _, r := range rows {
		if got := notChecked(r.item); got != r.wantNotChecked {
			t.Errorf("%s (%s, %q): notChecked = %v, want %v", r.item.ID, r.item.Level, r.item.Reason, got, r.wantNotChecked)
		}
		items = append(items, r.item)
	}
	rep := reportOf(time.Date(2026, 10, 26, 4, 0, 0, 0, time.UTC), items)
	if rep.Pass != 1 || rep.Warn != 1 || rep.NotChecked != 1 || rep.Fail != 2 {
		t.Fatalf("pass=%d warn=%d notChecked=%d fail=%d, want 1, 1, 1 and 2",
			rep.Pass, rep.Warn, rep.NotChecked, rep.Fail)
	}
}

// TestTakeoverSummarySaysNotCheckedOnlyWhenThereAreSome is the take-over's
// step-9 line. Rows the audit could not check get their own count at the
// end; a report with none reads exactly as it always has. The third case's
// four numbers all differ, so no two can trade places unseen.
func TestTakeoverSummarySaysNotCheckedOnlyWhenThereAreSome(t *testing.T) {
	for _, tc := range []struct {
		rep  AuditReport
		want string
	}{
		{AuditReport{Pass: 13, Warn: 2, NotChecked: 2}, "13 checks passed, 2 worth fixing, 0 need fixing, 2 not checked"},
		{AuditReport{Pass: 17, Warn: 1}, "17 checks passed, 1 worth fixing, 0 need fixing"},
		{AuditReport{Pass: 12, Warn: 3, NotChecked: 1, Fail: 2}, "12 checks passed, 3 worth fixing, 2 need fixing, 1 not checked"},
	} {
		if got := takeoverSummary(tc.rep); got != tc.want {
			t.Errorf("takeoverSummary(%+v) = %q, want %q", tc.rep, got, tc.want)
		}
	}
}

// TestAuditCardUsesGoNotCheckedPrefix ties the card's copy of the
// could-not-check words to the audit's own: the card labels a row "Not
// checked" by that prefix and the summary counts it by the same one, so a
// change to either spelling alone fails here.
func TestAuditCardUsesGoNotCheckedPrefix(t *testing.T) {
	b, err := os.ReadFile("../../web/src/components/AuditCard.tsx")
	if err != nil {
		t.Fatal(err)
	}
	if want := `const NOT_CHECKED_PREFIX = "` + cannotCheckPrefix + `";`; !strings.Contains(string(b), want) {
		t.Errorf("AuditCard.tsx does not hold %s", want)
	}
}

// TestTakeoverAuditStepReadsTheRouterDespiteHoldApply is Task 21 fix round
// 1's Important finding 1 (ruling R45): the take-over holds the apply lock
// (HoldApply) from the reset until after step 9, so a step 9 that went
// through the ordinary, gated CheckDrift would find ApplyState().Running
// still true and get back whatever was already stored — nothing, on a
// take-over — rather than a real read. TakeoverAuditStep must use the
// ungated checkDriftNow instead, the same exception finishApply's own
// post-apply drift check already relies on.
func TestTakeoverAuditStepReadsTheRouterDespiteHoldApply(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	release, err := m.HoldApply("setting the router up from scratch")
	if err != nil {
		t.Fatal(err)
	}
	defer release(Result{OK: true})
	if !m.ApplyState().Running {
		t.Fatal("HoldApply did not mark an apply running")
	}

	before := len(f.Calls)
	summary, err := m.TakeoverAuditStep()(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if summary == "" {
		t.Fatal("empty summary")
	}
	if len(f.Calls) == before {
		t.Fatal("the router was never read: TakeoverAuditStep must not be gated by the very apply lock it is called under")
	}
	rep, err := m.Drift(ctx)
	if err != nil || rep.CheckedAt.IsZero() {
		t.Fatalf("drift report = %+v, %v — want a real, stored drift check despite HoldApply", rep, err)
	}
	if _, checked, err := st.Hardening.List(ctx); err != nil || checked.IsZero() {
		t.Fatalf("hardening report checked at = %v, %v", checked, err)
	}
	// The step's line counts the rows the audit could not check on their
	// own. The Fake, like a fresh CHR, has never looked for newer software,
	// so its report always has one.
	stored, err := m.AuditReport(ctx)
	if err != nil || stored.NotChecked == 0 {
		t.Fatalf("stored report counts pass=%d warn=%d notChecked=%d fail=%d, %v — want at least one row the audit could not check",
			stored.Pass, stored.Warn, stored.NotChecked, stored.Fail, err)
	}
	if want := takeoverSummary(stored); summary != want {
		t.Errorf("step 9 says %q, want %q", summary, want)
	}
}

func TestAuditReplacesRatherThanAccumulates(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	if _, err := m.Audit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Audit(ctx); err != nil {
		t.Fatal(err)
	}
	rows, _, _ := st.Hardening.List(ctx)
	if len(rows) != 19 {
		t.Fatalf("rows = %d, want the checks replaced not appended", len(rows))
	}
}

func TestAuditItemsAreLowercaseJSON(t *testing.T) {
	b, err := json.Marshal(AuditItem{ID: "admin-disabled", Level: "pass", FixKind: "none"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"id"`, `"title"`, `"level"`, `"reason"`, `"fixKind"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("%s missing from %s", want, b)
		}
	}
}

// TestRestCertificateWatchesTheServedCertificate: item twelve judges the
// certificate www-ssl serves, the one the pin checks, whatever
// render.cert_name names. home-cert expires in four weeks; aw-rest is healthy.
func TestRestCertificateWatchesTheServedCertificate(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	for _, tc := range []struct{ name, setting, served, want string }{
		{"served and named, and expiring", "home-cert", "home-cert", "fail"},
		{"served and expiring, while the named one is healthy", "aw-rest", "home-cert", "fail"},
		{"served and healthy, while the named one is expiring", "home-cert", "aw-rest", "pass"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := hardenedInput(t)
			in.CertName = tc.setting
			setService(&in, "www-ssl", map[string]string{"certificate": tc.served})
			in.Certs = []routeros.Object{
				{"name": "aw-rest", "expires-after": "520w1d", "common-name": "home-router"},
				{"name": "home-cert", "expires-after": "4w", "common-name": "home-router"},
				{"name": "cert_1", "expires-after": "800w", "common-name": "ISRG Root X1"},
			}
			got := itemOf(AuditChecks(in, doc, "192.168.88.10"), "rest-certificate")
			if got.Level != tc.want {
				t.Errorf("rest-certificate = %s (%s), want %s", got.Level, got.Reason, tc.want)
			}
			if tc.want == "fail" && !strings.Contains(got.Reason, "will expire in") {
				t.Errorf("rest-certificate says %q, want the served certificate's expiry", got.Reason)
			}
		})
	}
}

// TestRestCertificateWithoutTheServiceRowCannotCheck: a read with no www-ssl
// row doesn't say which certificate is served, so item twelve can't judge one.
func TestRestCertificateWithoutTheServiceRowCannotCheck(t *testing.T) {
	in := hardenedInput(t)
	st, _ := in.Live.Menu("/ip/service")
	var kept []Row
	for _, r := range st.Rows {
		if serviceName(r) != "www-ssl" {
			kept = append(kept, r)
		}
	}
	if len(kept) == 0 || len(kept) != len(st.Rows)-1 {
		t.Fatalf("%d of %d /ip/service rows kept, want all but www-ssl", len(kept), len(st.Rows))
	}
	st.Rows = kept
	setLiveMenu(&in.Live, st)
	got := itemOf(AuditChecks(in, loadDoc(t, "hap-ax3-home.yaml"), "192.168.88.10"), "rest-certificate")
	if got.Level != "warn" || got.Reason != cannotCheck("the router did not say which certificate its web service uses") {
		t.Errorf("rest-certificate = %s (%s), want a warning that the served certificate is unknown",
			got.Level, got.Reason)
	}
}

// TestCABundleKeepsEveryAwRestCertificateAmberwalls: aw-rest and its dated
// renewals stay Amberwall's own once render.cert_name names another
// certificate, and so does the certificate www-ssl serves, whatever it is
// called. Counting either as a certificate authority would turn a household
// with no bundle into a pass.
func TestCABundleKeepsEveryAwRestCertificateAmberwalls(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	t.Run("an adopted name", func(t *testing.T) {
		in := hardenedInput(t)
		in.CertName = "home-cert"
		setService(&in, "www-ssl", map[string]string{"certificate": "home-cert"})
		in.Certs = []routeros.Object{
			{"name": "home-cert", "expires-after": "520w1d", "common-name": "home-router"},
			{"name": "aw-rest", "expires-after": "1w", "common-name": "home-router"},
			{"name": "aw-rest-20261025", "expires-after": "20w", "common-name": "home-router"},
		}
		if got := itemOf(AuditChecks(in, doc, "192.168.88.10"), "ca-bundle"); got.Level != "warn" {
			t.Errorf("ca-bundle = %s (%s), want a warning: all three are Amberwall's own", got.Level, got.Reason)
		}
	})
	t.Run("a served certificate the setting doesn't name", func(t *testing.T) {
		in := hardenedInput(t)
		setService(&in, "www-ssl", map[string]string{"certificate": "home-cert"})
		in.Certs = []routeros.Object{
			{"name": "home-cert", "expires-after": "520w1d", "common-name": "home-router"},
			{"name": "aw-rest", "expires-after": "520w1d", "common-name": "home-router"},
		}
		if got := itemOf(AuditChecks(in, doc, "192.168.88.10"), "ca-bundle"); got.Level != "warn" {
			t.Errorf("ca-bundle = %s (%s), want a warning: www-ssl's certificate is Amberwall's own", got.Level, got.Reason)
		}
	})
	t.Run("an adopted name the certificate fix renewed twice", func(t *testing.T) {
		in := hardenedInput(t)
		in.CertName = "home-cert-20271026"
		in.PrevCertName = "home-cert-20261026"
		setService(&in, "www-ssl", map[string]string{"certificate": "home-cert-20271026"})
		in.Certs = []routeros.Object{
			{"name": "home-cert", "expires-after": "1w", "common-name": "home-router"},
			{"name": "home-cert-20261026", "expires-after": "20w", "common-name": "home-router"},
			{"name": "home-cert-20271026", "expires-after": "520w1d", "common-name": "home-router"},
		}
		if got := itemOf(AuditChecks(in, doc, "192.168.88.10"), "ca-bundle"); got.Level != "warn" {
			t.Errorf("ca-bundle = %s (%s), want a warning: all three are Amberwall's own", got.Level, got.Reason)
		}
	})
}

// TestServedCertNameReadsTheWebServiceRow: the certificate www-ssl serves,
// with RouterOS's "none" read as no certificate, and not known at all when
// the read has no www-ssl row.
func TestServedCertNameReadsTheWebServiceRow(t *testing.T) {
	for _, tc := range []struct{ served, want string }{{"home-cert", "home-cert"}, {"none", ""}} {
		in := hardenedInput(t)
		setService(&in, "www-ssl", map[string]string{"certificate": tc.served})
		if name, known := in.servedCertName(); name != tc.want || !known {
			t.Errorf("www-ssl serving %q: servedCertName = %q, %v; want %q, true", tc.served, name, known, tc.want)
		}
	}
	if name, known := (AuditInput{}).servedCertName(); name != "" || known {
		t.Errorf("no www-ssl row: servedCertName = %q, %v; want nothing, not known", name, known)
	}
}

// TestTheAuditJudgesTheCertificateTheRouterServes: the audit reads which
// certificate www-ssl serves from the router itself. A certificate someone
// pointed it at by hand is judged, not the one the settings name; and on a
// store an older build wrote, with no name at all, the audit watches aw-rest
// as it always has.
func TestTheAuditJudgesTheCertificateTheRouterServes(t *testing.T) {
	ctx := context.Background()
	t.Run("a certificate pointed at by hand", func(t *testing.T) {
		m, _, f := managedManager(t)
		rowNamed(f.Tables["ip/service"], "www-ssl")["certificate"] = "home-cert"
		f.Tables["certificate"] = []routeros.Object{
			{"name": "aw-rest", "expires-after": "4w", "common-name": "amberwall"},
			{"name": "home-cert", "expires-after": "520w1d", "common-name": "home-router"},
		}
		rep, err := m.Audit(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if got := itemOf(rep.Items, "rest-certificate"); got.Level != levelPass {
			t.Errorf("rest-certificate = %s (%s), want a pass: www-ssl serves home-cert, which is healthy",
				got.Level, got.Reason)
		}
	})
	t.Run("an older store, with no certificate name", func(t *testing.T) {
		m, st, f := managedManager(t)
		setSetting(t, st, SettingCertName, "")
		if got := rowNamed(f.Tables["ip/service"], "www-ssl")["certificate"]; got != "aw-rest" {
			t.Fatalf("the fixture's www-ssl serves %q, want aw-rest", got)
		}
		f.Tables["certificate"] = []routeros.Object{
			{"name": "aw-rest", "expires-after": "4w", "common-name": "amberwall"}}
		rep, err := m.Audit(ctx)
		if err != nil {
			t.Fatal(err)
		}
		got := itemOf(rep.Items, "rest-certificate")
		if got.Level != levelFail || !strings.Contains(got.Reason, "will expire in 28 days") {
			t.Errorf("rest-certificate = %s (%s), want aw-rest's expiry, as before", got.Level, got.Reason)
		}
	})
}

// TestRestCertificateFailsWhenTheNamedCertificateIsGone: the certificate the
// settings name must be on the router, because every render and the drift
// check name it. A hand rename leaves www-ssl serving it under a new name, so
// the served one alone looks healthy. The served one is still the one judged
// for expiry, and an empty list or a missing www-ssl row still cannot check.
func TestRestCertificateFailsWhenTheNamedCertificateIsGone(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml")
	const gone = "The certificate Amberwall uses to recognise your router is not on the router any more."
	cert1 := routeros.Object{"name": "cert_1", "expires-after": "800w", "common-name": "ISRG Root X1"}
	for _, tc := range []struct {
		name      string
		served    string
		noService bool
		certs     []routeros.Object
		level     string
		reason    string
		fix       string
	}{
		{"renamed by hand", "renamed-by-hand", false, []routeros.Object{
			{"name": "renamed-by-hand", "expires-after": "520w1d", "common-name": "home-router"},
			cert1,
		}, levelFail, gone, fixMaintenance},
		{"renamed by hand, and expiring", "renamed-by-hand", false, []routeros.Object{
			{"name": "renamed-by-hand", "expires-after": "4w", "common-name": "home-router"},
			cert1,
		}, levelFail, gone, fixMaintenance},
		{"the named one is on the router, and www-ssl serves another, healthy one", "aw-rest-20260903", false, []routeros.Object{
			{"name": "aw-rest", "expires-after": "4w", "common-name": "home-router"},
			{"name": "aw-rest-20260903", "expires-after": "520w1d", "common-name": "home-router"},
			cert1,
		}, levelPass, "", fixNone},
		{"an empty list", "aw-rest", false, nil, levelWarn,
			cannotCheck("the router did not report its certificates"), fixNone},
		{"no www-ssl row", "", true, []routeros.Object{
			{"name": "renamed-by-hand", "expires-after": "520w1d", "common-name": "home-router"},
			cert1,
		}, levelWarn, cannotCheck("the router did not say which certificate its web service uses"), fixNone},
		{"www-ssl serves one the list does not have", "gone-by-hand", false, []routeros.Object{
			{"name": "aw-rest", "expires-after": "520w1d", "common-name": "home-router"},
			cert1,
		}, levelFail, gone, fixMaintenance},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := hardenedInput(t)
			in.CertName = "aw-rest"
			if tc.noService {
				st, ok := in.Live.Menu("/ip/service")
				if !ok {
					t.Fatal("the fixture has no /ip/service menu")
				}
				var kept []Row
				for _, r := range st.Rows {
					if serviceName(r) != "www-ssl" {
						kept = append(kept, r)
					}
				}
				st.Rows = kept
				setLiveMenu(&in.Live, st)
			} else {
				setService(&in, "www-ssl", map[string]string{"certificate": tc.served})
			}
			in.Certs = tc.certs
			got := itemOf(AuditChecks(in, doc, "192.168.88.10"), "rest-certificate")
			if got.Level != tc.level || got.Reason != tc.reason || got.FixKind != tc.fix {
				t.Errorf("rest-certificate = %s (%q, %s), want %s (%q, %s)",
					got.Level, got.Reason, got.FixKind, tc.level, tc.reason, tc.fix)
			}
		})
	}
}
