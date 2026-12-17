package reconcile

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// plantDraft parks a pending change straight into the store, past PutDraft's
// validation: the only way a working document that breaks the rules can
// exist, and the one every writer below starts from.
func plantDraft(t *testing.T, m *Manager, st *store.Store, edit func(*intent.Document)) {
	t.Helper()
	doc := loadDoc(t, "hap-ax3-home.yaml")
	edit(doc)
	raw, err := doc.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Drafts.Put(context.Background(), store.Draft{At: m.cfg.Now(), User: "ajay",
		Source: "network", BaseVersion: 1, Intent: raw}); err != nil {
		t.Fatal(err)
	}
}

// twoProblems breaks two of Validate's rules in two sections, so a refusal
// that kept only the first problem loses the second.
func twoProblems(d *intent.Document) {
	d.Router.Identity = ""
	d.DNS.Upstream.Mode = ""
}

// refusalOf is the refusal a write returned: ErrInvalidIntent, carrying every
// problem as an *intent.Refusal.
func refusalOf(t *testing.T, err error) []intent.Problem {
	t.Helper()
	if !errors.Is(err, ErrInvalidIntent) {
		t.Fatalf("err = %v, want ErrInvalidIntent", err)
	}
	var ref *intent.Refusal
	if !errors.As(err, &ref) {
		t.Fatalf("err = %v, want every problem as an *intent.Refusal", err)
	}
	return ref.Problems
}

// hasPaths reports whether every path in want names one of problems.
func hasPaths(problems []intent.Problem, want ...string) bool {
	for _, w := range want {
		if !slices.ContainsFunc(problems, func(p intent.Problem) bool { return p.Path == w }) {
			return false
		}
	}
	return true
}

// TestEveryWriterRefusesWithEveryProblem is spec §2.4 (N2): each write that
// validates the whole document refuses with every problem it found, not the
// first. Each row reaches its own call site; the working document already
// breaks two rules, and the write changes something else.
func TestEveryWriterRefusesWithEveryProblem(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		write func(t *testing.T, m *Manager, st *store.Store) error
	}{
		{"PUT draft", func(t *testing.T, m *Manager, _ *store.Store) error {
			doc := loadDoc(t, "hap-ax3-home.yaml")
			twoProblems(doc)
			y, err := doc.YAML()
			if err != nil {
				t.Fatal(err)
			}
			_, err = m.PutDraft(ctx, "ajay", string(y))
			return err
		}},
		{"the Network screen", func(t *testing.T, m *Manager, st *store.Store) error {
			plantDraft(t, m, st, twoProblems)
			_, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{SSID: &SSIDPatch{Key: "home", Name: strptr("MyHome 2")}})
			return err
		}},
		{"the Protect screen", func(t *testing.T, m *Manager, st *store.Store) error {
			plantDraft(t, m, st, twoProblems)
			_, err := m.PatchProtect(ctx, "ajay", ProtectPatch{Threats: &ThreatsPatch{LogHits: boolptr(false)}})
			return err
		}},
		{"the Rules screen", func(t *testing.T, m *Manager, st *store.Store) error {
			plantDraft(t, m, st, twoProblems)
			_, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{Key: "no-telnet", Enabled: boolptr(false)}})
			return err
		}},
		{"remote access on", func(t *testing.T, m *Manager, st *store.Store) error {
			plantDraft(t, m, st, twoProblems)
			_, err := m.EnableVPN(ctx, "ajay", EnableVPNInput{EndpointMode: "manual", EndpointHost: "vpn.example.net"})
			return err
		}},
		{"remote access off", func(t *testing.T, m *Manager, st *store.Store) error {
			plantDraft(t, m, st, twoProblems)
			_, err := m.DisableVPN(ctx, "ajay")
			return err
		}},
		{"an audit fix", func(t *testing.T, m *Manager, st *store.Store) error {
			plantDraft(t, m, st, func(d *intent.Document) {
				twoProblems(d)
				d.Security.NeighborDiscovery = "off"
			})
			seedFailingAudit(t, m, "neighbour-discovery-lan")
			_, err := m.AuditFix(ctx, "ajay", "neighbour-discovery-lan")
			return err
		}},
		{"an instant change", func(_ *testing.T, m *Manager, _ *store.Store) error {
			return m.StartInstant(ctx, "ajay", func(d *intent.Document) error {
				twoProblems(d)
				return nil
			}, "pause", "paused everything")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, st, _ := managedManager(t)
			problems := refusalOf(t, tc.write(t, m, st))
			if !hasPaths(problems, "router.identity", "dns.upstream.mode") {
				t.Errorf("problems = %v, want both router.identity and dns.upstream.mode", problems)
			}
		})
	}
}

// TestFlipDraftWarnsWithEveryProblem is the same rule for the one
// writer that answers in a warning rather than an error: flipDraft leaves a
// draft it cannot validate alone, and its warning gives every problem's
// sentence — no path, which is for placing, and this warning is only read.
func TestFlipDraftWarnsWithEveryProblem(t *testing.T) {
	m, st, _ := managedManager(t)
	plantDraft(t, m, st, twoProblems)
	got := m.flipDraft(context.Background(), func(*intent.Document) error { return nil })
	want := Warning{Words: "The pending change was left as it was, so applying it later may undo this change. " +
		"The router needs a name. Lookups must be doh (encrypted) or plain, not ''."}
	if got != want {
		t.Errorf("warning = %+v, want %+v", got, want)
	}
}

// TestNothingToChangeIsOneSentinel is spec §2.4 (A7): every write that would
// leave the document as it is refuses with the one sentinel, so the API gives
// it one sentence wherever it came from. One row per call site.
func TestNothingToChangeIsOneSentinel(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		write func(t *testing.T, m *Manager) error
	}{
		{"the Network screen, no section", func(_ *testing.T, m *Manager) error {
			_, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{})
			return err
		}},
		{"the Network screen, the name it already has", func(_ *testing.T, m *Manager) error {
			_, err := m.PatchNetwork(ctx, "ajay", NetworkPatch{SSID: &SSIDPatch{Key: "home", Name: strptr("MyHome")}})
			return err
		}},
		{"the Protect screen, no section", func(_ *testing.T, m *Manager) error {
			_, err := m.PatchProtect(ctx, "ajay", ProtectPatch{})
			return err
		}},
		{"the Protect screen, a switch already on", func(_ *testing.T, m *Manager) error {
			_, err := m.PatchProtect(ctx, "ajay", ProtectPatch{Threats: &ThreatsPatch{LogHits: boolptr(true)}})
			return err
		}},
		{"the lookup log, no field", func(_ *testing.T, m *Manager) error {
			_, err := m.SetQueryLog(ctx, nil, nil)
			return err
		}},
		{"the Rules screen, no section", func(_ *testing.T, m *Manager) error {
			_, _, err := m.PatchRules(ctx, "ajay", RulesPatch{})
			return err
		}},
		{"the Rules screen, a rule already on", func(_ *testing.T, m *Manager) error {
			_, _, err := m.PatchRules(ctx, "ajay", RulesPatch{Rule: &RulePatch{Key: "no-telnet", Enabled: boolptr(true)}})
			return err
		}},
		{"remote access on, as it is", func(_ *testing.T, m *Manager) error {
			_, err := m.EnableVPN(ctx, "ajay", EnableVPNInput{EndpointMode: "mikrotik-cloud"})
			return err
		}},
		{"remote access off, as it is", func(t *testing.T, m *Manager) error {
			putWorkingDoc(t, m, func(d *intent.Document) { d.VPN.WireGuard.Enabled = false })
			_, err := m.DisableVPN(ctx, "ajay")
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _, _ := managedManager(t)
			err := tc.write(t, m)
			if !errors.Is(err, ErrNothingToChange) {
				t.Fatalf("err = %v, want ErrNothingToChange", err)
			}
			// Still an ErrInvalidIntent, so whatever answered 400 for it
			// before still does.
			if !errors.Is(err, ErrInvalidIntent) {
				t.Errorf("err = %v, want it to be an ErrInvalidIntent too", err)
			}
		})
	}
}

// TestTheWiFiNameRefusalCountsBytes is spec §2.4: the Wi-Fi name rule is 1
// to 32 bytes, and the refusal says so. Seventeen accented letters are 17
// characters and 34 bytes. The Network screen's save refuses in Validate's
// own words, at the name's own path, and the password in the same save is
// refused beside it rather than instead of it.
func TestTheWiFiNameRefusalCountsBytes(t *testing.T) {
	m, _, _ := managedManager(t)
	name := strings.Repeat("é", 17)
	_, err := m.PatchNetwork(context.Background(), "ajay", NetworkPatch{SSID: &SSIDPatch{Key: "home",
		Name: &name, Passphrase: strptr("short")}})
	problems := refusalOf(t, err)
	want := []intent.Problem{
		{Path: "wifi.ssids[home].name", Rule: "wifi-name-length", Message: "A Wi-Fi name must be 1 to 32 bytes, and '" + name +
			"' is 34. Letters and digits take 1 byte each; accented letters, other alphabets and emoji take 2 to 4."},
		{Path: "wifi.ssids[home].passphrase", Rule: "wifi-password-length",
			Message: "The Wi-Fi password for '" + name + "' must be 8 to 63 characters."},
	}
	for _, w := range want {
		if !slices.ContainsFunc(problems, func(p intent.Problem) bool {
			return p.Path == w.Path && p.Rule == w.Rule && p.Message == w.Message
		}) {
			t.Errorf("no problem %#v in %#v", w, problems)
		}
	}
}

// TestTheInternetPortIsRefusedInPlace: the Network screen's port patch lets
// the internet port through to Validate's port-is-internet rule, so the
// refusal carries the port's path. It must not stop at the profile's own
// port list either, which would call ether1 a port the router does not have.
func TestTheInternetPortIsRefusedInPlace(t *testing.T) {
	m, _, _ := managedManager(t)
	_, err := m.PatchNetwork(context.Background(), "ajay", NetworkPatch{Network: &NetworkEdit{
		Key: "guest", Ports: &[]string{"ether1"}}})
	problems := refusalOf(t, err)
	if !slices.ContainsFunc(problems, func(p intent.Problem) bool {
		return p.Path == "networks[guest].ports[ether1]" && p.Rule == "port-is-internet" &&
			p.Message == "ether1 is the internet port and can never be part of a network."
	}) {
		t.Errorf("problems = %#v, want port-is-internet at networks[guest].ports[ether1]", problems)
	}
}

// TestPreviewOfADraftThatCannotRenderIsUnrenderable is N1 at the manager: a
// parked document Render refuses reaches the API as the one typed error, for
// the rules and for the marker alike.
func TestPreviewOfADraftThatCannotRenderIsUnrenderable(t *testing.T) {
	for _, tc := range []struct {
		name   string
		edit   func(*intent.Document)
		marker bool
	}{
		{"the rules", twoProblems, false},
		{"the marker", func(d *intent.Document) { d.Router.Identity = render.NotSet }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, st, _ := managedManager(t)
			plantDraft(t, m, st, tc.edit)
			_, err := m.Preview(context.Background())
			var u *render.UnrenderableError
			if !errors.As(err, &u) {
				t.Fatalf("Preview = %v, want *render.UnrenderableError", err)
			}
			if got := errors.Is(err, render.ErrMisplacedNotSet); got != tc.marker {
				t.Errorf("errors.Is(ErrMisplacedNotSet) = %v, want %v", got, tc.marker)
			}
			if !tc.marker && !hasPaths(u.Problems, "router.identity", "dns.upstream.mode") {
				t.Errorf("problems = %v, want both", u.Problems)
			}
		})
	}
}
