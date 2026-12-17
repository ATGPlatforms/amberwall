package reconcile

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// draftAsStored is the draft decoded from the bytes the store holds
// (storedDraft), never through intent.Load, which would normalise it again
// and hide a draft stored exactly as it was sent.
func draftAsStored(t *testing.T, st *store.Store) intent.Document {
	t.Helper()
	var doc intent.Document
	if err := json.Unmarshal([]byte(storedDraft(t, st)), &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// TestAWriteNormalisesTheNamesItReceives is spec §2.2 for names at each
// writer that receives one: PUT draft, which receives every name, and the
// Rules screen, which receives a rule's website. The Protect screen's names
// go through the same NormaliseDomain (applyDomainPatch):
// TestPatchProtectDomains pins what it rewrites, and the last row here what
// it no longer rewrites. No other writer receives a name.
func TestAWriteNormalisesTheNamesItReceives(t *testing.T) {
	ctx := context.Background()
	t.Run("PUT draft stores a rule's website normalised", func(t *testing.T) {
		m, st, _ := managedManager(t)
		doc := loadDoc(t, "hap-ax3-home.yaml")
		doc.Rules[0].Target.Value = "TikTok.COM."
		if err := putDoc(t, m, doc); err != nil {
			t.Fatal(err)
		}
		if got := draftAsStored(t, st).Rules[0].Target.Value; got != "tiktok.com" {
			t.Errorf("the stored website = %q, want tiktok.com", got)
		}
	})
	t.Run("PUT draft stores a local name made small", func(t *testing.T) {
		m, st, _ := managedManager(t)
		doc := loadDoc(t, "hap-ax3-home.yaml")
		doc.DNS.LocalRecords[0].Name = "NAS.Home"
		if err := putDoc(t, m, doc); err != nil {
			t.Fatal(err)
		}
		if got := draftAsStored(t, st).DNS.LocalRecords[0].Name; got != "nas.home" {
			t.Errorf("the stored local name = %q, want nas.home", got)
		}
	})
	t.Run("the Rules screen stores a rule's website normalised", func(t *testing.T) {
		m, st, _ := managedManager(t)
		if _, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{Key: "no-tiktok-kids",
			Target: &TargetPatch{Type: "domain", Value: "Kids-Video.EXAMPLE.", IncludeSubdomains: boolptr(true)}}}); err != nil {
			t.Fatal(err)
		}
		if got := draftAsStored(t, st).Rules[0].Target.Value; got != "kids-video.example" {
			t.Errorf("the stored website = %q, want kids-video.example", got)
		}
	})
	t.Run("the Rules screen compares a rule's website normalised", func(t *testing.T) {
		m, _, _ := managedManager(t)
		_, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{Key: "no-tiktok-kids",
			Target: &TargetPatch{Type: "domain", Value: "TikTok.COM.", IncludeSubdomains: boolptr(true)}}})
		if !errors.Is(err, ErrNothingToChange) {
			t.Fatalf("err = %v, want ErrNothingToChange: tiktok.com is what the rule already names", err)
		}
	})
	// strings.ToLower, which the Protect screen used before, reads the Kelvin
	// sign as a k, and would have saved a name the household never typed.
	t.Run("the Protect screen refuses a Kelvin sign rather than read it as a k", func(t *testing.T) {
		m, st, f := managedManager(t)
		was := untouchedNow(t, st, f)
		_, err := m.PatchProtect(ctx, "ajay", ProtectPatch{BlockedDomain: &DomainPatch{Domain: "Kids.example"}})
		want := intent.Problem{Path: "dns.blockedDomains[Kids.example].domain", Rule: "domain-format",
			Message: "'Kids.example' on the blocked list must be a lower-case name like example.com, with no dot at the start or the end."}
		if problems := refusalOf(t, err); !hasProblem(problems, want) {
			t.Errorf("problems = %#v, want %#v among them", problems, want)
		}
		if now := untouchedNow(t, st, f); string(now.draft) != string(was.draft) {
			t.Error("the refused write changed the pending change")
		}
	})
}

// TestTheBlocklistWarningReadsTheWebsiteAsItIsSaved: the Rules screen's
// warning that a blocklist already covers a rule's website (decision 6)
// looks up the website the rule will carry, normalised, not the one typed,
// which a blocklist's names would never match, and names it so. A row for
// each scope's sentence; a block with times has sentences of its own
// (TestPatchRulesWarnsForABlockWithTimes). The rule for a group is a block,
// because a website allow can't be limited to some devices (launch-safety
// spec O5), and the one for every device an allow, because a block for every
// device with no times un-blocks nothing.
func TestTheBlocklistWarningReadsTheWebsiteAsItIsSaved(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name, action string
		scope        func(t *testing.T, st *store.Store) *ScopePatch
		want         string
	}{
		{"for every device", "allow", func(*testing.T, *store.Store) *ScopePatch { return &ScopePatch{Type: "all"} },
			"tiktok.com is already blocked for every device by HaGeZi Light. This rule makes it reachable again for every device."},
		{"for a group", "block", func(t *testing.T, st *store.Store) *ScopePatch {
			g, err := st.Groups.Create(ctx, "Teens", "person")
			if err != nil {
				t.Fatal(err)
			}
			storeDevice(t, st, "AA:BB:CC:DD:EE:03", "Tim's phone", &g.ID)
			return &ScopePatch{Type: "group", GroupID: &g.ID}
		}, "tiktok.com is already blocked for every device by HaGeZi Light. This rule makes it reachable again for every device it does not cover."},
	} {
		t.Run(c.name, func(t *testing.T) {
			m, st, _ := managedManager(t)
			_ = m.DeleteDraft(ctx)
			m.cfg.Feeds = &stubFeeds{matcher: blockedTikTok()}
			_, notes, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{
				Name:   strptr("TikTok again"),
				Action: strptr(c.action),
				Target: &TargetPatch{Type: "domain", Value: "TikTok.COM."},
				Scope:  c.scope(t, st)}})
			if err != nil {
				t.Fatal(err)
			}
			if notes.Warning != c.want {
				t.Errorf("warning = %q, want %q", notes.Warning, c.want)
			}
		})
	}
}

// TestAScreenRefusesANameOrPasswordTheRulesRefuse is what a household reads
// where it types these values. The Rules screen's Save with a * in the
// website, and the Network screen's with a password the rules refuse, are
// each refused in the value's own sentence, and the pending change is left as
// it was. The website is checked as it will be saved, so the sentence quotes
// it in small letters.
func TestAScreenRefusesANameOrPasswordTheRulesRefuse(t *testing.T) {
	ctx := context.Background()
	password := func(s string) func(m *Manager) error {
		return func(m *Manager) error {
			_, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{SSID: &SSIDPatch{Key: "home", Passphrase: strptr(s)}})
			return err
		}
	}
	for _, c := range []struct {
		name  string
		write func(m *Manager) error
		want  intent.Problem
	}{
		{"the Rules screen, a website with a * before it", func(m *Manager) error {
			_, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{Key: "no-tiktok-kids",
				Target: &TargetPatch{Type: "domain", Value: "*.TikTok.com", IncludeSubdomains: boolptr(false)}}})
			return err
		}, intent.Problem{Path: "rules[no-tiktok-kids].target.value", Rule: "rule-domain-wildcard",
			Message: "The rule 'No TikTok for kids' must name a website without a *, not '*.tiktok.com': name the website itself, like tiktok.com, and tick 'Everything under it too'."}},
		{"the Network screen, a password with an accent", password("caf\u00e9 au lait"),
			intent.Problem{Path: "wifi.ssids[home].passphrase", Rule: "wifi-password-ascii",
				Message: "The Wi-Fi password for 'MyHome' must use only letters without accents, digits, spaces and symbols like ! or #: a device may not join a network whose password has anything else."}},
		{"the Network screen, a password with a space at its end", password("correct horse battery "),
			intent.Problem{Path: "wifi.ssids[home].passphrase", Rule: "wifi-password-space",
				Message: "The Wi-Fi password for 'MyHome' must not start or end with a space."}},
	} {
		t.Run(c.name, func(t *testing.T) {
			m, st, f := managedManager(t)
			was := untouchedNow(t, st, f)
			if problems := refusalOf(t, c.write(m)); !hasProblem(problems, c.want) {
				t.Errorf("problems = %#v, want %#v among them", problems, c.want)
			}
			if now := untouchedNow(t, st, f); string(now.draft) != string(was.draft) {
				t.Error("the refused write changed the pending change")
			}
		})
	}
}

// TestAnAuditFixBesideAWiFiPasswordTheStrictTierRefuses: the Wi-Fi security
// fix moves a network's security and never its password, and every network
// has a password of 8 to 63 bytes, whatever its security (Validate). So the
// fix can neither bring the password rules a problem nor leave a network
// open. Beside a password the rules refuse, the fix is saved and the password
// is as it was: the household reads the fix's own result, and Check goes on
// naming the password, for the attention card.
func TestAnAuditFixBesideAWiFiPasswordTheStrictTierRefuses(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	plantDraft(t, m, st, func(d *intent.Document) {
		d.Wifi.SSIDs[0].Security = "wpa2"
		d.Wifi.SSIDs[0].Passphrase = "café au lait"
	})
	seedFailingAudit(t, m, "wifi-security")
	if _, err := m.AuditFix(ctx, "ajay", "wifi-security"); err != nil {
		t.Fatalf("err = %v, want the fix saved beside the password it started with", err)
	}
	got := parkedDoc(t, st)
	if s := got.Wifi.SSIDs[0]; s.Security != "wpa2-wpa3" || s.Passphrase != "café au lait" {
		t.Errorf("home = %s, %q; want wpa2-wpa3 and the password it started with", s.Security, s.Passphrase)
	}
	want := intent.Problem{Path: "wifi.ssids[home].passphrase", Rule: "wifi-password-ascii",
		Message: "The Wi-Fi password for 'MyHome' must use only letters without accents, digits, spaces and symbols like ! or #: a device may not join a network whose password has anything else."}
	if !hasProblem(intent.Check(&got), want) {
		t.Errorf("Check no longer names the password: %#v", intent.Check(&got))
	}
}

// TestTwoLocalNamesThatDifferOnlyInCaseAtTheWriters is Review Focus 1 at the
// writers. A change parked before M5c with "NAS.home" and "nas.home" is, once
// loaded, two records under one name. PUT draft, the one writer of local
// names, saves a change beside the two, and a change that ends the duplicate
// by removing one or by giving one a name of its own, and asks the household
// to remove one when a change moves either while both remain. The next
// apply leaves the router one record for the name, the later one, as the
// differ keeps the later of two objects under one key.
func TestTwoLocalNamesThatDifferOnlyInCaseAtTheWriters(t *testing.T) {
	pair := func(d *intent.Document) {
		d.DNS.LocalRecords = []intent.LocalRecord{{Name: "NAS.home", Address: "192.168.88.10"}, {Name: "nas.home", Address: "192.168.88.11"}}
	}
	for _, tc := range []struct {
		name string
		edit func(d *intent.Document)
		want *intent.Problem // nil: saved
	}{
		{"a change beside them is saved", func(d *intent.Document) { d.Networks[0].DHCP.LeaseTime = "12h" }, nil},
		{"a change that removes one is saved", func(d *intent.Document) { d.DNS.LocalRecords = d.DNS.LocalRecords[:1] }, nil},
		{"a change that renames one to a name of its own is saved", func(d *intent.Document) { d.DNS.LocalRecords[0].Name = "nas2.home" }, nil},
		{"a change that moves one is asked to remove one", func(d *intent.Document) { d.DNS.LocalRecords[1].Address = "192.168.88.12" },
			&intent.Problem{Path: "dns.localRecords[nas.home].name", Rule: "local-record-duplicate",
				Message: "The local name 'nas.home' is given twice, to 192.168.88.10 and to 192.168.88.12: a name can point to only one address, so remove one."}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, st, _ := managedManager(t)
			plantDraft(t, m, st, pair)
			doc := parkedDoc(t, st)
			tc.edit(&doc)
			err := putDoc(t, m, &doc)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("err = %v, want the change saved", err)
				}
				return
			}
			if problems := refusalOf(t, err); !hasProblem(problems, *tc.want) {
				t.Errorf("problems = %#v, want %#v among them", problems, *tc.want)
			}
		})
	}
	t.Run("the next apply leaves the router the later record", func(t *testing.T) {
		stored := loadDoc(t, "hap-ax3-home.yaml")
		pair(stored)
		was := mustRender(t, stored)
		data, err := stored.YAML()
		if err != nil {
			t.Fatal(err)
		}
		now := mustRender(t, mustLoad(t, string(data)))
		var ops []string
		for _, op := range Diff(LiveFromRendered(was, "x"), now, Options{Previous: was}).Ops {
			ops = append(ops, op.Line())
		}
		if want := []string{"/ip/dns/static remove aw:dns:local:NAS.home"}; !slices.Equal(ops, want) {
			t.Errorf("the next apply = %q, want %q", ops, want)
		}
	})
}

// TestAWriteBesideAPasswordOrWebsiteTheRulesRefuseIsSaved is ⚑7 on the
// screens that edit these values, beside DW's PUT draft and AF's audit fix: a
// Wi-Fi password or a rule's website saved before this task's rules is not
// the write's problem. A save on the same screen is saved, and the value is
// kept as it was stored.
func TestAWriteBesideAPasswordOrWebsiteTheRulesRefuseIsSaved(t *testing.T) {
	ctx := context.Background()
	tiktok := func(d *intent.Document) *intent.Rule {
		return &d.Rules[slices.IndexFunc(d.Rules, func(r intent.Rule) bool { return r.Key == "no-tiktok-kids" })]
	}
	for _, c := range []struct {
		name  string
		plant func(d *intent.Document)
		rule  string
		write func(m *Manager) error
		kept  func(d intent.Document) bool
	}{
		{"the Network screen, beside a password with an accent",
			func(d *intent.Document) { d.Wifi.SSIDs[0].Passphrase = "café au lait" }, "wifi-password-ascii",
			func(m *Manager) error {
				_, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{SSID: &SSIDPatch{Key: "home", Name: strptr("MyHome 2")}})
				return err
			}, func(d intent.Document) bool {
				return d.Wifi.SSIDs[0].Name == "MyHome 2" && d.Wifi.SSIDs[0].Passphrase == "café au lait"
			}},
		{"the Rules screen, beside a website with a * before it",
			func(d *intent.Document) { tiktok(d).Target.Value = "*.tiktok.com" }, "rule-domain-wildcard",
			func(m *Manager) error {
				_, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{Key: "no-tiktok-kids", Enabled: boolptr(false)}})
				return err
			}, func(d intent.Document) bool { r := tiktok(&d); return !r.Enabled && r.Target.Value == "*.tiktok.com" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			m, st, _ := managedManager(t)
			plantDraft(t, m, st, c.plant)
			stored := parkedDoc(t, st)
			if !slices.ContainsFunc(intent.Check(&stored), func(p intent.Problem) bool { return p.Rule == c.rule }) {
				t.Fatalf("the stored value draws no %s, so the row proves nothing", c.rule)
			}
			if err := c.write(m); err != nil {
				t.Fatalf("err = %v, want the change saved beside the value it started with", err)
			}
			if !c.kept(draftAsStored(t, st)) {
				t.Error("the saved change lost the write, or the value it started with")
			}
		})
	}
}

// TestPortsTheRulesRefuseAtTheRulesScreen is ⚑7 for a rule's ports, at the
// Rules screen, the one screen that writes them. A rule stored with its
// ports written as RouterOS rewrites them, +80 here, is not a save's
// problem: turning the rule off is saved, and the value is kept as it was
// stored. A save that writes such ports is refused in the rule's own
// sentence, which names the plain form, and the pending change is left as
// it was.
func TestPortsTheRulesRefuseAtTheRulesScreen(t *testing.T) {
	ctx := context.Background()
	telnet := func(d *intent.Document) *intent.Rule {
		return &d.Rules[slices.IndexFunc(d.Rules, func(r intent.Rule) bool { return r.Key == "no-telnet" })]
	}
	t.Run("a save beside ports stored as +80 is saved, and keeps them", func(t *testing.T) {
		m, st, _ := managedManager(t)
		plantDraft(t, m, st, func(d *intent.Document) { telnet(d).Target.Value = "+80" })
		stored := parkedDoc(t, st)
		if !slices.ContainsFunc(intent.Check(&stored), func(p intent.Problem) bool { return p.Rule == "rule-ports-form" }) {
			t.Fatal("the stored value draws no rule-ports-form, so the row proves nothing")
		}
		if _, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{Key: "no-telnet", Enabled: boolptr(false)}}); err != nil {
			t.Fatalf("err = %v, want the change saved beside the value it started with", err)
		}
		saved := draftAsStored(t, st)
		if r := telnet(&saved); r.Enabled || r.Target.Value != "+80" {
			t.Error("the saved change lost the write, or the value it started with")
		}
	})
	t.Run("a save that writes 080 is refused", func(t *testing.T) {
		m, st, f := managedManager(t)
		was := untouchedNow(t, st, f)
		_, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{Key: "no-telnet",
			Target: &TargetPatch{Type: "port", Value: "080", Protocol: strptr("tcp")}}})
		want := intent.Problem{Path: "rules[no-telnet].target.value", Rule: "rule-ports-form",
			Message: "The rule 'No telnet anywhere' must name its ports without a plus sign, leading zeros or a range of one port: write '80', not '080'."}
		if problems := refusalOf(t, err); !hasProblem(problems, want) {
			t.Errorf("problems = %#v, want %#v among them", problems, want)
		}
		if now := untouchedNow(t, st, f); string(now.draft) != string(was.draft) {
			t.Error("the refused write changed the pending change")
		}
	})
}
