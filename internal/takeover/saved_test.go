package takeover

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// The settings Amberwall kept when it last disconnected from a router (M5c
// spec §3.9, ⚑2): a version the household applied, which
// render.restore_version names.

// savedAt is when the kept version was recorded, a week before the tests'
// clock.
var savedAt = time.Date(2026, 8, 28, 19, 30, 0, 0, time.UTC)

// The two Wi-Fi passwords the saved settings hold. Tests compare against them
// and never print them.
const (
	savedHomePassphrase  = "correct horse battery staple"
	savedGuestPassphrase = "visitors welcome 2026"
)

// savedAx3 is settings kept from an ax3, with everything a restore must bring
// back set apart from what Start offers: the Wi-Fi network's name and both
// passwords, the country and the time zone the household chose (Start offers
// neither: launch-safety spec T9), the main network moved to 10.9.8.0/24, and
// the router's announcements switched off. Its management settings are a
// fresh set-up's on a computer inside the main network, which the tests'
// computer is not.
func savedAx3(edit func(*intent.Document)) *intent.Document {
	doc := intent.Defaults(intent.DefaultsInput{Hardware: intent.Hardware{Board: "hAP ax^3",
		Ports: []string{"ether1", "ether2", "ether3", "ether4", "ether5"},
		Radios: map[string]intent.HardwareRadio{
			"2g": {Interface: "wifi2", Band: "2ghz-ax"},
			"5g": {Interface: "wifi1", Band: "5ghz-ax"},
		}},
		WANInterface: "ether1", Guest: true,
		Country: testCountry, Timezone: testTimezone})
	for i := range doc.Wifi.SSIDs {
		switch s := &doc.Wifi.SSIDs[i]; s.Key {
		case "home":
			s.Name, s.Passphrase = "The Smiths", savedHomePassphrase
		case "guest":
			s.Passphrase = savedGuestPassphrase
		}
	}
	main := &doc.Networks[0]
	main.Subnet, main.Gateway = "10.9.8.0/24", "10.9.8.1"
	main.DHCP.RangeStart, main.DHCP.RangeEnd = "10.9.8.100", "10.9.8.254"
	doc.Security.NeighborDiscovery = "off"
	if edit != nil {
		edit(doc)
	}
	return doc
}

// canonical is doc as a version stores it.
func canonical(t *testing.T, doc *intent.Document) []byte {
	t.Helper()
	raw, err := doc.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// recordSaved records raw as the settings of a version the household applied,
// and keeps nothing.
func recordSaved(t *testing.T, st *store.Store, raw []byte) store.Version {
	t.Helper()
	v, err := st.Versions.Create(context.Background(), store.NewVersion{At: savedAt, User: "ajay",
		Source: "network", State: "applied", Guard: "safe-mode", LiveHash: "abc",
		Summary: []string{"Rename the Wi-Fi network 'Amberwall' to 'The Smiths'"}, Intent: raw})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// keep names what Disconnect kept, as it does (⚑2).
func keep(t *testing.T, st *store.Store, value string) {
	t.Helper()
	if err := st.Settings.Set(context.Background(), "render.restore_version", value); err != nil {
		t.Fatal(err)
	}
}

// keepSaved records doc as a version the household applied and keeps it, as a
// Disconnect does.
func keepSaved(t *testing.T, st *store.Store, doc *intent.Document) store.Version {
	t.Helper()
	v := recordSaved(t, st, canonical(t, doc))
	keep(t, st, strconv.FormatInt(v.ID, 10))
	return v
}

// savedJob is a job at the first screen over the bench ax3, with doc kept as
// the saved settings (none when doc is nil). router changes what the router
// says about itself, and config the job's Config, before Start looks.
func savedJob(t *testing.T, doc *intent.Document, router func(*consoleFacts), config func(*Config)) (*Job, *store.Store, Status) {
	t.Helper()
	srv, facts := ax3Server(t, "pw")
	if router != nil {
		router(facts)
	}
	j, st := testJobWith(t, ax3Fake(), srv, config)
	if doc != nil {
		keepSaved(t, st, doc)
	}
	got, err := j.Start(context.Background(), "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	return j, st, got
}

// offersSaved fails the test unless st offers to restore version id.
func offersSaved(t *testing.T, call string, st Status, id int64) {
	t.Helper()
	if st.Restore == nil {
		t.Fatalf("%s offers nothing, want to restore version %d", call, id)
	}
	if st.Restore.Version != id || !st.Restore.SavedAt.Equal(savedAt) {
		t.Errorf("%s offers %+v, want version %d saved at %v", call, *st.Restore, id, savedAt)
	}
}

// statusDoc is the settings a Status shows.
func statusDoc(t *testing.T, st Status) *intent.Document {
	t.Helper()
	doc, err := intent.Load([]byte(st.Intent))
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

// TestStartOffersTheSavedSettings is spec §3.9's offer: the take-over's first
// screen, which Start answers, offers to restore the settings
// render.restore_version names, beside a fresh start. A reload of that screen
// offers them again.
func TestStartOffersTheSavedSettings(t *testing.T) {
	srv, _ := ax3Server(t, "pw")
	j, st := testJob(t, ax3Fake(), srv)
	v := keepSaved(t, st, savedAx3(nil))
	got, err := j.Start(context.Background(), "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	offersSaved(t, "Start", got, v.ID)
	reloaded, err := j.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	offersSaved(t, "Status", reloaded, v.ID)
}

// TestNoOfferWithoutSavedSettingsToRestore: the offer is made only when
// render.restore_version names a version this Amberwall can read. History
// alone offers nothing, and neither does a kept setting that names no
// version, a version that is gone, or settings from a newer Amberwall. Asked
// for anyway, the restore is refused and the job stays as it was.
func TestNoOfferWithoutSavedSettingsToRestore(t *testing.T) {
	for _, tc := range []struct {
		name string
		keep func(*testing.T, *store.Store)
	}{
		{"nothing was kept, though there is history", func(t *testing.T, st *store.Store) {
			recordSaved(t, st, canonical(t, savedAx3(nil)))
		}},
		{"what was kept names no version", func(t *testing.T, st *store.Store) {
			recordSaved(t, st, canonical(t, savedAx3(nil)))
			keep(t, st, "seven")
		}},
		{"the version kept is gone", func(t *testing.T, st *store.Store) {
			keep(t, st, "999")
		}},
		{"the settings kept are ones this Amberwall cannot read", func(t *testing.T, st *store.Store) {
			v := recordSaved(t, st, []byte(`{"schemaVersion":99}`))
			keep(t, st, strconv.FormatInt(v.ID, 10))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			srv, _ := ax3Server(t, "pw")
			j, st := testJob(t, ax3Fake(), srv)
			tc.keep(t, st)
			got, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
			if err != nil {
				t.Fatal(err)
			}
			if got.Restore != nil {
				t.Errorf("Start offers %+v, want no offer", *got.Restore)
			}
			if reloaded, err := j.Status(ctx); err != nil || reloaded.Restore != nil {
				t.Errorf("Status offers %+v (%v), want no offer", reloaded.Restore, err)
			}
			if _, err := j.RestoreSaved(ctx, "ajay"); !errors.Is(err, ErrNoSavedSettings) {
				t.Errorf("RestoreSaved = %v, want ErrNoSavedSettings", err)
			}
			if State(mustActive(t, j).State) != StatePreflight {
				t.Error("a refused restore must leave the job at its first screen")
			}
		})
	}
}

// TestNoOfferOnARouterAmberwallCannotSetUp: a look a blocker stopped offers
// no settings at all, and no restore either, and a restore asked for anyway
// is refused.
func TestNoOfferOnARouterAmberwallCannotSetUp(t *testing.T) {
	ctx := context.Background()
	j, _, got := savedJob(t, savedAx3(nil), func(f *consoleFacts) { f.setDeviceMode("home") }, nil)
	if got.Facts == nil || got.Facts.Blocker == "" {
		t.Fatalf("Start = %+v, want the look stopped by a blocker", got)
	}
	if got.Restore != nil {
		t.Errorf("Start offers %+v on a router Amberwall cannot set up, want no offer", *got.Restore)
	}
	if reloaded, err := j.Status(ctx); err != nil || reloaded.Restore != nil {
		t.Errorf("Status offers %+v (%v), want no offer", reloaded.Restore, err)
	}
	if _, err := j.RestoreSaved(ctx, "ajay"); !errors.Is(err, ErrWrongState) {
		t.Errorf("RestoreSaved = %v, want ErrWrongState", err)
	}
	if job := mustActive(t, j); State(job.State) != StatePreflight || len(job.Intent) != 0 {
		t.Errorf("job at %s holding %d bytes of settings, want it at its first screen holding none", job.State, len(job.Intent))
	}
}

// TestNoOfferOnceTheSettingsAreChosen: the offer is the first screen's
// choice. Once settings are saved for the set-up, a fresh start's or the
// restored ones, it is gone, and a second restore is refused.
func TestNoOfferOnceTheSettingsAreChosen(t *testing.T) {
	for _, tc := range []struct {
		name   string
		choose func(*Job, Status) error
	}{
		{"a fresh start, saved", func(j *Job, got Status) error {
			// With the country and the time zone chosen, which a fresh
			// start's settings leave to the household (launch-safety spec
			// T9).
			doc, err := intent.Load([]byte(got.Intent))
			if err != nil {
				return err
			}
			choosePlace(doc)
			y, err := doc.YAML()
			if err != nil {
				return err
			}
			_, err = j.PutIntent(context.Background(), "ajay", string(y))
			return err
		}},
		{"the saved settings, restored", func(j *Job, _ Status) error {
			_, err := j.RestoreSaved(context.Background(), "ajay")
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			j, _, got := savedJob(t, savedAx3(nil), nil, nil)
			if err := tc.choose(j, got); err != nil {
				t.Fatal(err)
			}
			if reloaded, err := j.Status(ctx); err != nil || reloaded.Restore != nil {
				t.Errorf("Status offers %+v (%v) once the settings are chosen, want no offer", reloaded.Restore, err)
			}
			if _, err := j.RestoreSaved(ctx, "ajay"); !errors.Is(err, ErrWrongState) {
				t.Errorf("a second RestoreSaved = %v, want ErrWrongState", err)
			}
		})
	}
}

// TestSettingsSavedOnAnotherModelAreRestoredOnThisRoutersHardware is this
// task's failing-first test: the part is the job's, whatever doesn't fit is
// listed in place, and the two misfits no field can clear are left out with
// a sentence each in the offer (Any MikroTik spec D1).
func TestSettingsSavedOnAnotherModelAreRestoredOnThisRoutersHardware(t *testing.T) {
	for _, tc := range []struct {
		name  string
		guest bool
		want  []string
	}{
		{"two Wi-Fi networks, said in the plural", true, []string{
			"Your Wi-Fi networks Amberwall and Amberwall Guest won't come back: this router has no Wi-Fi Amberwall can set up."}},
		{"one Wi-Fi network, said in the singular", false, []string{
			"Your Wi-Fi network Amberwall won't come back: this router has no Wi-Fi Amberwall can set up."}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Saved on an ax3: five ports, both radios, Wi-Fi on both bands.
			saved := intent.Defaults(intent.DefaultsInput{
				Hardware: intent.Hardware{Board: "hAP ax^3",
					Ports:  []string{"ether1", "ether2", "ether3", "ether4", "ether5"},
					Radios: map[string]intent.HardwareRadio{"2g": {Interface: "wifi2", Band: "2ghz-ax"}, "5g": {Interface: "wifi1", Band: "5ghz-ax"}}},
				WANInterface: "ether1", Guest: tc.guest,
				Country: "United Kingdom", Timezone: "Europe/London",
			})
			// ... and the router the settings meet is wired, five ports and
			// no radios, with its internet on ether1 (the suggested port,
			// until D2 finds it).
			j, _, got := savedJob(t, saved, func(f *consoleFacts) { f.setRadios("") }, nil)
			// The offer said what would be left out.
			if got.Restore == nil {
				t.Fatal("Start offers nothing, want the saved settings offered")
			}
			if !reflect.DeepEqual(got.Restore.Left, tc.want) {
				t.Errorf("offer.Left = %q, want %q", got.Restore.Left, tc.want)
			}
			st, err := j.RestoreSaved(context.Background(), "ajay")
			if err != nil {
				t.Fatalf("settings saved on another model must restore: %v", err)
			}
			if len(st.Problems) != 0 {
				t.Errorf("RestoreSaved lists %+v, want nothing once the misfits are left out", st.Problems)
			}
			// The restored document has no Wi-Fi and passes the strict tier.
			doc, err := intent.Load(mustActive(t, j).Intent)
			if err != nil {
				t.Fatal(err)
			}
			if len(doc.Wifi.Radios) != 0 || len(doc.Wifi.SSIDs) != 0 {
				t.Errorf("the restored document keeps Wi-Fi the router cannot carry: %+v", doc.Wifi)
			}
			if problems := intent.Check(doc); len(problems) != 0 {
				t.Errorf("Check refuses the restored document: %v", problems)
			}
			// The part is the job's: this router's five ports and none of the
			// saved router's radios (the boards agree here, so the graft shows
			// in the ports and radios alone).
			if len(doc.Router.Hardware.Radios) != 0 {
				t.Errorf("the restored document's part keeps the saved router's radios: %+v", doc.Router.Hardware.Radios)
			}
			if want := []string{"ether1", "ether2", "ether3", "ether4", "ether5"}; !slices.Equal(doc.Router.Hardware.Ports, want) {
				t.Errorf("the restored document's part = %v, want this router's %v", doc.Router.Hardware.Ports, want)
			}
		})
	}
}

// TestTheRestoreLeavesOutWhatThisRouterCannotCarry: one sentence per thing
// left out (spec D1's examples). Saved on a router with six ports and both
// radios; restored on one with five ports and a 2.4 GHz radio alone:
//   - the 5 GHz radio entry goes, 5g leaves every SSID, and the SSID left
//     with no band goes;
//   - ether6 leaves the main network.
func TestTheRestoreLeavesOutWhatThisRouterCannotCarry(t *testing.T) {
	saved := intent.Defaults(intent.DefaultsInput{
		Hardware: intent.Hardware{Board: "hAP ax^3",
			Ports:  []string{"ether1", "ether2", "ether3", "ether4", "ether5", "ether6"},
			Radios: map[string]intent.HardwareRadio{"2g": {Interface: "wifi2", Band: "2ghz-ax"}, "5g": {Interface: "wifi1", Band: "5ghz-ax"}}},
		WANInterface: "ether1", Guest: true,
		Country: "United Kingdom", Timezone: "Europe/London",
	})
	// 'Amberwall' is on 5 GHz alone, so the restore leaves it out, and the
	// sentence names no band — no band comes back; 'Amberwall Guest' is on
	// both bands, so it stays on 2.4 GHz and the sentence names the lost
	// band. The main network already lists ether6, the sixth port of the
	// part it was saved on — the port this router lacks.
	saved.Wifi.SSIDs[0].Bands = []string{"5g"}

	j, _, got := savedJob(t, saved, func(f *consoleFacts) { f.setRadios(ax3RadiosWithout("wifi1")) }, nil)
	if got.Restore == nil {
		t.Fatal("Start offers nothing, want the saved settings offered")
	}
	want := []string{
		"Amberwall won't come back: this router has no 5 GHz radio.",
		"Amberwall Guest won't come back on 5 GHz: this router has no 5 GHz radio.",
		"Port ether6 won't come back to Home: this router has no ether6.",
	}
	if !reflect.DeepEqual(got.Restore.Left, want) {
		t.Fatalf("offer.Left = %q, want %q", got.Restore.Left, want)
	}
	st, err := j.RestoreSaved(context.Background(), "ajay")
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Problems) != 0 {
		t.Errorf("RestoreSaved lists %+v, want nothing once the misfits are left out", st.Problems)
	}
	doc, err := intent.Load(mustActive(t, j).Intent)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := doc.Wifi.Radios["5g"]; ok || len(doc.Wifi.Radios) != 1 {
		t.Errorf("the restored document's radios = %+v, want the 2.4 GHz one alone", doc.Wifi.Radios)
	}
	if len(doc.Wifi.SSIDs) != 1 || doc.Wifi.SSIDs[0].Key != "guest" {
		t.Fatalf("the restored document's SSIDs = %+v, want 'Amberwall Guest' alone", doc.Wifi.SSIDs)
	}
	if bands := doc.Wifi.SSIDs[0].Bands; !slices.Equal(bands, []string{"2g"}) {
		t.Errorf("'Amberwall Guest' bands = %v, want 2g alone", bands)
	}
	if slices.Contains(doc.Networks[0].Ports, "ether6") {
		t.Errorf("the main network keeps ether6: %v", doc.Networks[0].Ports)
	}
	if problems := intent.Check(doc); len(problems) != 0 {
		t.Errorf("Check refuses the restored document: %v", problems)
	}
}

// TestRestoreSeedsTheSavedSettings is spec §3.9's seeding: the set-up's
// settings become the saved ones in place of the ones Start offered, but for
// this computer's two management settings, which come from the look at the
// router. The job moves on to its settings, with the address the wizard
// reconnects to moved with the main network, and settings that fit this
// router list nothing.
func TestRestoreSeedsTheSavedSettings(t *testing.T) {
	ctx := context.Background()
	saved := savedAx3(nil)
	j, _, got := savedJob(t, saved, nil, nil)
	restored, err := j.RestoreSaved(ctx, "ajay")
	if err != nil {
		t.Fatal(err)
	}
	if restored.State != StateConfigured || restored.Restore != nil {
		t.Errorf("RestoreSaved answered %s offering %+v, want configured with no offer", restored.State, restored.Restore)
	}
	offered := statusDoc(t, got)
	want, err := intent.Load(canonical(t, saved))
	if err != nil {
		t.Fatal(err)
	}
	want.Security.ManagementFromWan = offered.Security.ManagementFromWan
	want.Security.ManagementSources = offered.Security.ManagementSources
	job := mustActive(t, j)
	if string(job.Intent) != string(canonical(t, want)) {
		t.Errorf("the job holds\n%s\nwant the saved settings with this computer's management settings\n%s",
			job.Intent, canonical(t, want))
	}
	if job.Gateway != "10.9.8.1" {
		t.Errorf("gateway = %q, want 10.9.8.1, the saved main network's", job.Gateway)
	}
	if len(restored.Problems) != 0 {
		t.Errorf("RestoreSaved lists %+v, want nothing for settings that fit", restored.Problems)
	}
	if reloaded, err := j.Status(ctx); err != nil || len(reloaded.Problems) != 0 {
		t.Errorf("Status lists %+v (%v), want nothing for settings that fit", reloaded.Problems, err)
	}
}

// TestRestoreTakesThisComputersManagementSettingsFromTheLook: exactly the two
// fields Start fills in from the look come from it (spec §3.9, "as in a fresh
// set-up"), whichever side of the router this computer is on now, and
// whatever the saved settings said.
func TestRestoreTakesThisComputersManagementSettingsFromTheLook(t *testing.T) {
	for _, tc := range []struct {
		name   string
		hostIP string
		saved  func(*intent.Document)
	}{
		{"outside the router's networks, saved from inside", "10.73.31.204", nil},
		{"inside the router's networks, saved from outside", "192.168.88.254", func(d *intent.Document) {
			d.Security.ManagementFromWan = true
			d.Security.ManagementSources = []string{"10.73.31.99/32"}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j, _, got := savedJob(t, savedAx3(tc.saved), nil, func(c *Config) {
				c.HostIP = func(context.Context, *routeros.SSH, string) (string, error) { return tc.hostIP, nil }
			})
			if _, err := j.RestoreSaved(context.Background(), "ajay"); err != nil {
				t.Fatal(err)
			}
			offered := statusDoc(t, got).Security
			seeded, err := intent.Load(mustActive(t, j).Intent)
			if err != nil {
				t.Fatal(err)
			}
			if seeded.Security.ManagementFromWan != offered.ManagementFromWan {
				t.Errorf("managementFromWan = %v, want %v, as Start offered", seeded.Security.ManagementFromWan, offered.ManagementFromWan)
			}
			if !reflect.DeepEqual(seeded.Security.ManagementSources, offered.ManagementSources) {
				t.Errorf("managementSources = %#v, want %#v, as Start offered", seeded.Security.ManagementSources, offered.ManagementSources)
			}
		})
	}
}

// TestRestoreTakesTheManagementSettingsFromTheSide is launch-safety spec T1
// on the saved-settings path: the two management settings follow the side of
// the router the look found this computer on, as Start's do, and not the
// address alone. A computer on a LAN of its own range is on the router's own
// network; one at 192.168.88.20 beside the router, on its internet side, is
// not, and the router lets in the whole of that private upstream network
// (launch-safety spec T4). Behind a public upstream network, it lets in the
// computer's own address.
func TestRestoreTakesTheManagementSettingsFromTheSide(t *testing.T) {
	for _, tc := range []struct {
		name, hostIP, addresses string
		fromWan                 bool
		sources                 []string
	}{
		{"on the router's LAN, on 10.10.0.0/24", "10.10.0.50",
			"0 address=10.10.0.1/24 network=10.10.0.0 interface=bridge actual-interface=bridge vrf=main\r\n" +
				"1 D address=198.51.100.2/24 network=198.51.100.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n",
			false, []string{}},
		{"beside the router, behind an upstream on 192.168.88.0/24", "192.168.88.20",
			"0 D address=192.168.88.31/24 network=192.168.88.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n",
			true, []string{"192.168.88.0/24"}},
		{"beside the router, behind a public upstream network", "198.51.100.20",
			"0 D address=198.51.100.2/24 network=198.51.100.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n",
			true, []string{"198.51.100.20/32"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			srv, _, _ := hostSideConsole(t, hostReads{addresses: tc.addresses})
			j, st := testJobWith(t, ax3Fake(), srv, hostAt(tc.hostIP))
			keepSaved(t, st, savedAx3(func(d *intent.Document) {
				d.Security.ManagementFromWan = !tc.fromWan
				d.Security.ManagementSources = []string{"10.73.31.99/32"}
			}))
			if _, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"}); err != nil {
				t.Fatal(err)
			}
			if _, err := j.RestoreSaved(ctx, "ajay"); err != nil {
				t.Fatal(err)
			}
			seeded, err := intent.Load(mustActive(t, j).Intent)
			if err != nil {
				t.Fatal(err)
			}
			if seeded.Security.ManagementFromWan != tc.fromWan || !reflect.DeepEqual(seeded.Security.ManagementSources, tc.sources) {
				t.Errorf("managementFromWan = %v from %#v, want %v from %#v",
					seeded.Security.ManagementFromWan, seeded.Security.ManagementSources, tc.fromWan, tc.sources)
			}
		})
	}
}

// TestRestoreBringsBackTheWiFiPasswordsAndShowsNone is spec §3.9: the Wi-Fi
// passwords come back as saved. No answer shows one — not Start's, not the
// restore's, not a reload's — and saving the settings as shown keeps them.
func TestRestoreBringsBackTheWiFiPasswordsAndShowsNone(t *testing.T) {
	ctx := context.Background()
	saved := savedAx3(nil)
	j, _, got := savedJob(t, saved, nil, nil)
	restored, err := j.RestoreSaved(ctx, "ajay")
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	answers := map[string]Status{"Start": got, "RestoreSaved": restored, "Status": reloaded}
	checked := 0
	for _, s := range saved.Wifi.SSIDs {
		checked++
		if storedPassphrase(t, j, s.Key) != s.Passphrase {
			t.Errorf("the Wi-Fi password for %q is not the one saved", s.Key)
		}
		for call, st := range answers {
			raw, err := json.Marshal(st)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), s.Passphrase) {
				t.Errorf("%s's answer shows the saved Wi-Fi password for %q", call, s.Key)
			}
		}
	}
	if checked < 2 {
		t.Fatalf("checked %d Wi-Fi passwords, want both of the saved settings'", checked)
	}
	if _, err := j.PutIntent(ctx, "ajay", restored.Intent); err != nil {
		t.Fatal(err)
	}
	for _, s := range saved.Wifi.SSIDs {
		if storedPassphrase(t, j, s.Key) != s.Passphrase {
			t.Errorf("after saving the settings as shown, the Wi-Fi password for %q is not the one saved", s.Key)
		}
	}
}

// TestRestoredSettingsListWhatDoesntFitThisRouter is spec §3.9's "Anything
// that doesn't fit": the two misfits no field on the settings screen could
// clear are left out of the restored settings, silently, with their sentence
// in the offer; what the fit cannot clear is listed, in plain words and in
// place, in the restore's answer and in every reload.
func TestRestoredSettingsListWhatDoesntFitThisRouter(t *testing.T) {
	for _, tc := range []struct {
		name    string
		router  func(*consoleFacts)
		saved   func(*intent.Document)
		wantOff []string
		want    []Problem
		check   func(*testing.T, *intent.Document)
	}{
		{"a port this router lacks", func(f *consoleFacts) { f.setInterfaces(ax3InterfacesWithout("ether5")) }, nil,
			[]string{"Port ether5 won't come back to Home: this router has no ether5."}, nil,
			func(t *testing.T, doc *intent.Document) {
				if want := []string{"ether2", "ether3", "ether4"}; !slices.Equal(doc.Networks[0].Ports, want) {
					t.Errorf("the main network keeps %v, want the fit to have left ether5 out: %v", doc.Networks[0].Ports, want)
				}
			}},
		{"a radio this router lacks", func(f *consoleFacts) { f.setRadios(ax3RadiosWithout("wifi2")) }, nil,
			// The review's copy: a network that keeps the other band is
			// named with the band it loses.
			[]string{
				"The Smiths won't come back on 2.4 GHz: this router has no 2.4 GHz radio.",
				"Amberwall Guest won't come back on 2.4 GHz: this router has no 2.4 GHz radio.",
			}, nil,
			func(t *testing.T, doc *intent.Document) {
				if _, ok := doc.Wifi.Radios["2g"]; ok || len(doc.Wifi.Radios) != 1 {
					t.Errorf("the restored settings' radios = %+v, want the 5 GHz one alone", doc.Wifi.Radios)
				}
				for _, s := range doc.Wifi.SSIDs {
					if !slices.Equal(s.Bands, []string{"5g"}) {
						t.Errorf("'%s' bands = %v, want 5g alone: the band the router lacks was to leave it", s.Name, s.Bands)
					}
				}
			}},
		{"the internet port this router lacks", func(f *consoleFacts) { f.setInterfaces(ax3InterfacesWithout("ether1")) }, nil,
			nil, []Problem{{Path: "wan.interface",
				Message: "This router has no port called 'ether1', so the internet can't come in on it."}}, nil},
		{"a Wi-Fi password the rules now refuse", nil, func(d *intent.Document) { d.Wifi.SSIDs[0].Passphrase = "café au lait" },
			nil, []Problem{{Path: "wifi.ssids[home].passphrase",
				Message: "The Wi-Fi password for 'The Smiths' must use only letters without accents, digits, spaces and symbols like ! or #: a device may not join a network whose password has anything else."}}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			j, _, got := savedJob(t, savedAx3(tc.saved), tc.router, nil)
			if got.Restore == nil {
				t.Fatal("Start offers nothing, want the saved settings offered")
			}
			if !reflect.DeepEqual(got.Restore.Left, tc.wantOff) {
				t.Errorf("offer.Left = %q, want %q", got.Restore.Left, tc.wantOff)
			}
			restored, err := j.RestoreSaved(ctx, "ajay")
			if err != nil {
				t.Fatal(err)
			}
			var want []Problem
			if len(tc.want) != 0 {
				want = tc.want
			}
			if !reflect.DeepEqual(restored.Problems, want) {
				t.Errorf("RestoreSaved lists %+v, want exactly %+v", restored.Problems, want)
			}
			doc, err := intent.Load(mustActive(t, j).Intent)
			if err != nil {
				t.Fatal(err)
			}
			if tc.check != nil {
				tc.check(t, doc)
				if problems := intent.Check(doc); len(problems) != 0 {
					t.Errorf("Check refuses the restored document: %v", problems)
				}
			}
			reloaded, err := j.Status(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(reloaded.Problems, want) {
				t.Errorf("Status lists %+v, want exactly %+v", reloaded.Problems, want)
			}
		})
	}
}

// TestOfferedSettingsListNothing: problems are listed for settings the
// household has chosen. The first screen's own settings list none, even on a
// router they don't fit; Review refuses those as it always has.
func TestOfferedSettingsListNothing(t *testing.T) {
	j, _, got := savedJob(t, nil, func(f *consoleFacts) { f.setInterfaces(ax3InterfacesWithout("ether5")) }, nil)
	if len(got.Problems) != 0 {
		t.Errorf("Start lists %+v, want nothing at the first screen", got.Problems)
	}
	if reloaded, err := j.Status(context.Background()); err != nil || len(reloaded.Problems) != 0 {
		t.Errorf("Status lists %+v (%v), want nothing at the first screen", reloaded.Problems, err)
	}
}

// TestRestoredSettingsAreRefusedUntilTheyFit is spec §3.9: what doesn't fit
// must be fixed before Review. The one misfit the restore cannot leave out is
// the port the internet comes in on — no network carries it, so the fit has
// nothing to take it out of — and it is listed in place. Review and a save of
// the settings unchanged both refuse them, before anything reaches the
// router; once fixed, they go through with the saved Wi-Fi passwords still in
// them.
func TestRestoredSettingsAreRefusedUntilTheyFit(t *testing.T) {
	ctx := context.Background()
	j, _, _ := savedJob(t, savedAx3(nil), func(f *consoleFacts) { f.setInterfaces(ax3InterfacesWithout("ether1")) }, nil)
	restored, err := j.RestoreSaved(ctx, "ajay")
	if err != nil {
		t.Fatal(err)
	}
	dialed := len(j.dialedHostsForTest())
	_, err = j.Review(ctx, "ajay", "")
	refusedWith(t, "Review", err, theMissingInternet)
	if got := j.dialedHostsForTest()[dialed:]; len(got) > 0 {
		t.Errorf("Review connected to %q, want the settings refused before anything reaches the router", got)
	}
	_, err = j.PutIntent(ctx, "ajay", restored.Intent)
	refusedWith(t, "PutIntent", err, theMissingInternet)

	// The fix: the internet moves to a port this router has, and leaves the
	// main network as it goes.
	fixed := statusDoc(t, restored)
	fixed.WAN.Interface = "ether2"
	kept := fixed.Networks[0].Ports[:0]
	for _, port := range fixed.Networks[0].Ports {
		if port != "ether2" {
			kept = append(kept, port)
		}
	}
	fixed.Networks[0].Ports = kept
	y, err := fixed.YAML()
	if err != nil {
		t.Fatal(err)
	}
	saved, err := j.PutIntent(ctx, "ajay", string(y))
	if err != nil {
		t.Fatalf("PutIntent of the fixed settings = %v", err)
	}
	if len(saved.Problems) != 0 {
		t.Errorf("the fixed settings list %+v, want nothing", saved.Problems)
	}
	if _, err := j.Review(ctx, "ajay", ""); err != nil {
		t.Fatalf("Review of the fixed settings = %v", err)
	}
	if storedPassphrase(t, j, "home") != savedHomePassphrase {
		t.Error("the fixed settings lost the saved Wi-Fi password")
	}
}

// restoreOffered reports whether render.restore_version is still kept.
func restoreOffered(t *testing.T, j *Job) bool {
	t.Helper()
	_, ok, err := j.cfg.Store.Settings.Get(context.Background(), "render.restore_version")
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

// TestAFreshTakeoverWithdrawsTheOffer is spec §3.9's "When the offer goes":
// a take-over that completes clears render.restore_version, here one set up
// from the settings Start offered.
func TestAFreshTakeoverWithdrawsTheOffer(t *testing.T) {
	j, srv, _ := reviewedJob(t)
	keep(t, j.cfg.Store, "5")
	srv.Exec = afterResetConsole(srv)
	if err := j.Confirm(context.Background(), "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	waitForFinish(t, j, StateDone)
	if restoreOffered(t, j) {
		t.Error("render.restore_version is still kept after a take-over completed, want the offer withdrawn")
	}
}

// TestARestoredTakeoverWithdrawsTheOffer: a take-over set up from the
// restored settings records them as the router's version, and withdraws the
// offer.
func TestARestoredTakeoverWithdrawsTheOffer(t *testing.T) {
	ctx := context.Background()
	srv, _ := routerConsole(t)
	j, st := testJob(t, takenOverFake(), srv)
	keepSaved(t, st, savedAx3(nil))
	if _, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	if _, err := j.RestoreSaved(ctx, "ajay"); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Review(ctx, "ajay", ""); err != nil {
		t.Fatal(err)
	}
	srv.Exec = afterResetConsole(srv)
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	waitForFinish(t, j, StateDone)
	if restoreOffered(t, j) {
		t.Error("render.restore_version is still kept after a take-over completed, want the offer withdrawn")
	}
	v, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatalf("current version = %v %v", ok, err)
	}
	doc, err := intent.Load(v.Intent)
	if err != nil {
		t.Fatal(err)
	}
	if home := doc.Wifi.SSIDs[0]; home.Name != "The Smiths" || home.Passphrase != savedHomePassphrase {
		t.Errorf("the version records the Wi-Fi network %q, want 'The Smiths' with its saved password", home.Name)
	}
	if doc.Networks[0].Gateway != "10.9.8.1" {
		t.Errorf("the version records the main network at %s, want the saved 10.9.8.1", doc.Networks[0].Gateway)
	}
}

// TestAFailedTakeoverKeepsTheOffer: only a take-over that completes withdraws
// the offer. One that failed leaves the router to be reset and set up again,
// and the saved settings on offer for it.
func TestAFailedTakeoverKeepsTheOffer(t *testing.T) {
	shrinkReconnect(t, 200*time.Millisecond, 20*time.Millisecond)
	j, srv, _ := reviewedJobWith(t, restFailsAsAmberwall)
	keep(t, j.cfg.Store, "5")
	srv.Exec = partialTakeoverConsole(srv)
	if err := j.Confirm(context.Background(), "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	waitForFinish(t, j, StateFailed)
	if !restoreOffered(t, j) {
		t.Error("a failed take-over withdrew the offer, want render.restore_version kept")
	}
}

// TestAnAbandonedSetUpKeepsTheOffer: nor does a set-up the household
// stopped, at the first screen or after restoring the saved settings.
// Choosing them is not completing a take-over.
func TestAnAbandonedSetUpKeepsTheOffer(t *testing.T) {
	for _, tc := range []struct {
		name    string
		restore bool
	}{
		{"at the first screen", false},
		{"after restoring the saved settings", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			j, _, _ := savedJob(t, savedAx3(nil), nil, nil)
			if tc.restore {
				if _, err := j.RestoreSaved(ctx, "ajay"); err != nil {
					t.Fatal(err)
				}
			}
			if err := j.Abandon(ctx, "ajay"); err != nil {
				t.Fatal(err)
			}
			if !restoreOffered(t, j) {
				t.Error("an abandoned set-up withdrew the offer, want render.restore_version kept")
			}
		})
	}
}

// TestNoRestoreOfferOnStaleFacts is review R9's failing-first test: on stale
// facts the offer told a false story — fitted against the partless facts,
// Left said "this router has no Wi-Fi Amberwall can set up" — and
// RestoreSaved refused the job anyway.
func TestNoRestoreOfferOnStaleFacts(t *testing.T) {
	j, st := ax3JobOnEmptyStore(t)
	keepSaved(t, st, savedAx3(nil))
	staleJob(t, st, "preflight")
	got, err := j.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !got.FactsOutOfDate {
		t.Fatal("the parked look predates the upgrade; it must read as stale")
	}
	if got.Restore != nil {
		t.Fatalf("a stale job is offered no restore: %+v", got.Restore)
	}
}

// TestTheAllWiFiSentenceNeedsANetwork is review R11's failing-first test:
// radios but no Wi-Fi networks — the all-Wi-Fi sentence has no names to
// name, so it is no sentence at all; the radios still go.
func TestTheAllWiFiSentenceNeedsANetwork(t *testing.T) {
	doc := savedAx3(nil)
	doc.Wifi.SSIDs = nil
	left := fitSaved(doc, intent.Hardware{Board: "hAP ax^3",
		Ports: []string{"ether1", "ether2", "ether3", "ether4", "ether5"}})
	if len(left) != 0 {
		t.Fatalf("Left = %q, want no sentence: there is no network to lose", left)
	}
	if len(doc.Wifi.Radios) != 0 {
		t.Errorf("the radios are still to go: %+v", doc.Wifi.Radios)
	}
}

// TestRestoreWhoseInternetPortThisRouterLacksAcceptsTheWebsMove pairs the
// web's port move with PutIntent's door (whole-branch review R16, PROBE 3's
// Go half): settings saved on an eight-port router with the internet on
// ether8, restored on the bench ax3 (ether1-ether5). The restored document
// carries the missing port at wan.interface and nowhere else — fitSaved
// takes it out of every network — and each pick the web's move sends (the
// new port in, the old port NOT rejoined to main, because this router has
// no such port) is accepted. The move as the web sent it before (ether8
// back into main) is refused at networks[main].ports, leaving every pick
// refused.
func TestRestoreWhoseInternetPortThisRouterLacksAcceptsTheWebsMove(t *testing.T) {
	saved := intent.Defaults(intent.DefaultsInput{
		Hardware: intent.Hardware{Board: "RB5009UG+S+",
			Ports: []string{"ether1", "ether2", "ether3", "ether4", "ether5", "ether6", "ether7", "ether8"}},
		WANInterface: "ether8", Guest: true,
		Country: testCountry, Timezone: testTimezone,
	})
	j, _, _ := savedJob(t, saved, nil, nil)
	restored, err := j.RestoreSaved(context.Background(), "ajay")
	if err != nil {
		t.Fatalf("RestoreSaved: %v", err)
	}
	doc := statusDoc(t, restored)
	if doc.WAN.Interface != "ether8" {
		t.Fatalf("restored wan.interface = %q, want ether8", doc.WAN.Interface)
	}
	for _, n := range doc.Networks {
		if slices.Contains(n.Ports, "ether8") {
			t.Errorf("restored %s carries ether8: %v", n.Key, n.Ports)
		}
	}
	for _, pick := range []string{"ether1", "ether2", "ether3", "ether4", "ether5"} {
		candidate := statusDoc(t, restored)
		candidate.WAN.Interface = pick
		for i := range candidate.Networks {
			candidate.Networks[i].Ports = slices.DeleteFunc(slices.Clone(candidate.Networks[i].Ports),
				func(p string) bool { return p == pick })
		}
		y, err := candidate.YAML()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := j.PutIntent(context.Background(), "ajay", string(y)); err != nil {
			t.Errorf("pick %s: PutIntent = %v, want accepted", pick, err)
		}
	}
}
