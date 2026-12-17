package reconcile

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// placed is each problem as a form places it: its path, and its rule.
func placed(problems []intent.Problem) []string {
	out := make([]string, len(problems))
	for i, p := range problems {
		out[i] = p.Path + " [" + p.Rule + "]"
	}
	return out
}

// savedNothing fails the test when a refused Adopt left anything behind: one
// of the three values it saves beside the document, the managed flag, a
// pending change, a version, or a write to the router. Spec §2.7: Adopt
// checks before it saves any of them (N14). It reads the router first (Any
// MikroTik spec D1) — the part the document is fitted against — so reads are
// expected here, and only writes count.
func savedNothing(t *testing.T, st *store.Store, f *routeros.Fake) {
	t.Helper()
	ctx := context.Background()
	for _, k := range []string{SettingHostIP, SettingCertName, SettingSSHKeyFile, SettingManaged} {
		if v, ok, err := st.Settings.Get(ctx, k); err != nil || ok {
			t.Errorf("%s = %q (saved: %v, err: %v), want nothing saved", k, v, ok, err)
		}
	}
	if _, ok, err := st.Drafts.Get(ctx); err != nil || ok {
		t.Errorf("a pending change was parked (%v, %v), want none", ok, err)
	}
	if list, err := st.Versions.List(ctx, 10); err != nil || len(list) != 0 {
		t.Errorf("%d versions recorded (err: %v), want none", len(list), err)
	}
	for _, call := range f.Calls {
		if !strings.HasPrefix(call, "print ") {
			t.Errorf("the router was told %q, want nothing written before the refusal", call)
		}
	}
}

// TestAdoptChecksWhatItSavesBesideTheDocument is spec §2.7's first half:
// Adopt checks the Amberwall computer's address, the certificate's name and
// the key file's name before it saves any of them. It used to save all three
// and then render, so a refused adoption left them behind (N14). A row for
// each way the address can be wrong that the spec and Review Focus 5 name, a
// row for each name, and rows Adopt takes, which save what they were given.
func TestAdoptChecksWhatItSavesBesideTheDocument(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name                      string
		hostIP, certName, keyFile string
		refused                   string // "<path> [<rule>]", or "" when Adopt takes it
	}{
		{"a name, not an address", "amberwall.local", "aw-rest", "amberwall.pub", "hostIp [host-address-ipv4]"},
		{"an address with a zone", "fe80::1%eth0", "aw-rest", "amberwall.pub", "hostIp [host-address-ipv4]"},
		{"an address and a size", "192.168.88.2/24", "aw-rest", "amberwall.pub", "hostIp [host-address-ipv4]"},
		{"no address", "", "aw-rest", "amberwall.pub", "hostIp [host-address-required]"},
		{"a space before the address", " 192.168.88.10", "aw-rest", "amberwall.pub", "hostIp [host-address-ipv4]"},
		{"a space after the address", "192.168.88.10 ", "aw-rest", "amberwall.pub", "hostIp [host-address-ipv4]"},
		{"an IPv6 address", "2001:db8::10", "aw-rest", "amberwall.pub", "hostIp [host-address-ipv4]"},
		{"a space in the certificate's name", "192.168.88.10", "aw rest", "amberwall.pub", "certName [cert-name-format]"},
		{"a space in the key file's name", "192.168.88.10", "aw-rest", "amber wall.pub", "sshKeyFile [key-file-name-format]"},
		{"an IPv4 address", "192.168.88.10", "aw-rest", "amberwall.pub", ""},
		{"no names: Adopt fills in its own", "192.168.88.10", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := fakeFromDoc(t, loadDoc(t, "hap-ax3-home.yaml"))
			m, st := testManager(t, f)
			req := adoptRequest(t, "hap-ax3-home.yaml")
			req.HostIP, req.CertName, req.SSHKeyFile = tc.hostIP, tc.certName, tc.keyFile
			_, err := m.Adopt(ctx, "ajay", req)
			if tc.refused == "" {
				if err != nil {
					t.Fatalf("adopt = %v, want it taken", err)
				}
				for k, want := range map[string]string{SettingHostIP: tc.hostIP,
					SettingCertName: orDefault(tc.certName, "aw-rest"), SettingSSHKeyFile: orDefault(tc.keyFile, "amberwall.pub")} {
					if got, _, _ := st.Settings.Get(ctx, k); got != want {
						t.Errorf("%s = %q, want %q", k, got, want)
					}
				}
				return
			}
			if got := placed(refusalOf(t, err)); len(got) != 1 || got[0] != tc.refused {
				t.Errorf("refused with %q, want [%q]", got, tc.refused)
			}
			savedNothing(t, st, f)
		})
	}
}

// TestAdoptRefusesEveryProblemCheckFinds is spec §2.7's second half: Adopt
// is fully strict. It refuses every problem intent.Check finds in the
// document, each in its place, and not only Validate's; nothing decides
// which problems count (⚑7's "introduced" is for the writers that start from
// a document, and Adopt starts from none). The first three rows pass
// Validate: a hidden character in a note is the every-string rule's, and a
// time zone the router does not know is one of spec §2.3's rules. The last
// row is Validate's own.
func TestAdoptRefusesEveryProblemCheckFinds(t *testing.T) {
	londn := func(d *intent.Document) { d.Router.Timezone = "Europe/Londn" }
	for _, tc := range []struct {
		name      string
		edit      func(d *intent.Document)
		validates bool     // whether Validate takes the document
		refused   []string // "<path> [<rule>]", in the order Check finds them
	}{
		{"a hidden character in a note", tabbedNote, true,
			[]string{"devices[old-tv].notes [text-control]"}},
		{"a time zone the router does not know", londn, true,
			[]string{"router.timezone [time-zone-unknown]"}},
		{"both, each in its place", func(d *intent.Document) { tabbedNote(d); londn(d) }, true,
			[]string{"devices[old-tv].notes [text-control]", "router.timezone [time-zone-unknown]"}},
		{"a Wi-Fi password Validate refuses", func(d *intent.Document) { d.Wifi.SSIDs[0].Passphrase = "x" }, false,
			[]string{"wifi.ssids[home].passphrase [wifi-password-length]"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := loadDoc(t, "hap-ax3-home.yaml")
			tc.edit(doc)
			if got := len(intent.Validate(doc)) == 0; got != tc.validates {
				t.Fatalf("Validate takes the document: %v, want %v: the row does not test what it says", got, tc.validates)
			}
			yaml, err := doc.YAML()
			if err != nil {
				t.Fatal(err)
			}
			f := fakeFromDoc(t, loadDoc(t, "hap-ax3-home.yaml"))
			m, st := testManager(t, f)
			req := adoptRequest(t, "hap-ax3-home.yaml")
			req.Intent = string(yaml)
			_, err = m.Adopt(context.Background(), "ajay", req)
			problems := refusalOf(t, err)
			if got := placed(problems); !slices.Equal(got, tc.refused) {
				t.Errorf("refused with %q, want %q", got, tc.refused)
			}
			// Every problem, in Check's words: the refusal is Check's list.
			for i, want := range intent.Check(doc) {
				if i >= len(problems) || problems[i].Message != want.Message {
					t.Errorf("problem %d is not Check's %q [%s] %q", i, want.Path, want.Rule, want.Message)
				}
			}
			savedNothing(t, st, f)
		})
	}
}

// TestAdoptTakesACheckCleanDocument: fully strict refuses what Check finds
// and nothing more. Each fixture this package adopts elsewhere has no problem
// Check finds, and each still adopts, with nothing to change, straight to
// version 1.
func TestAdoptTakesACheckCleanDocument(t *testing.T) {
	ctx := context.Background()
	for _, name := range []string{"hap-ax3-home.yaml", "rb5009-home.yaml", "chr-ci.yaml"} {
		t.Run(name, func(t *testing.T) {
			if p := intent.Check(loadDoc(t, name)); len(p) != 0 {
				t.Fatalf("Check finds %q in %s, so the row proves nothing", placed(p), name)
			}
			m, _ := testManager(t, fakeFromDoc(t, loadDoc(t, name)))
			res, err := m.Adopt(ctx, "ajay", adoptRequest(t, name))
			if err != nil || !res.Managed || res.Version == 0 {
				t.Fatalf("adopt = %+v %v, want version 1", res, err)
			}
		})
	}
}

// TestHostNetworkSaysWhenTheSavedAddressIsNotAnAddress is F7 (spec §2.7,
// N11). An address Adopt saved before it checked (N14) can be one that does
// not parse, and every apply's review then blocked with "would no longer be
// on any network this router serves", which blames the change. That address
// is on no network before the change either. So it has a sentence of its
// own, which says the saved address is not an address. An address that parses
// and is outside every network keeps the old sentence, which is true of it.
func TestHostNetworkSaysWhenTheSavedAddressIsNotAnAddress(t *testing.T) {
	for _, tc := range []struct{ name, hostIP, want string }{
		{"a saved address that is not an address", "amberwall.local",
			"Amberwall's own address is saved as 'amberwall.local', which is not an address, so Amberwall cannot check that it could still reach the router after the change"},
		{"an address outside every network", "10.99.0.5",
			"Amberwall's own address 10.99.0.5 would no longer be on any network this router serves, so Amberwall could not reach the router after the change"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := predictInputFor(t, nil)
			in.HostIP = tc.hostIP
			f := Predict(in)
			got := findRule(f, "host-network")
			if got == nil || got.Level != "fatal" || got.Message != tc.want {
				t.Fatalf("host-network = %+v, want fatal %q (all findings: %+v)", got, tc.want, f)
			}
		})
	}
}
