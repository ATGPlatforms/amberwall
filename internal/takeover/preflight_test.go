package takeover

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

func TestStartReadsTheRouterAndOffersDefaults(t *testing.T) {
	ctx := context.Background()
	srv, _ := ax3Server(t, "label-password")
	j, st := testJob(t, ax3Fake(), srv)
	got, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "label-password"})
	if err != nil {
		t.Fatal(err)
	}
	if got.State != StatePreflight || got.Facts == nil {
		t.Fatalf("status = %+v", got)
	}
	f := got.Facts
	if f.Board != "hAP ax^3" || f.Version != "7.24.1" {
		t.Errorf("facts = %+v", f)
	}
	if len(f.Hardware.Ports) != 5 || f.Hardware.Ports[0] != "ether1" || f.Hardware.Ports[4] != "ether5" {
		t.Errorf("ports = %v, want the router's own five", f.Hardware.Ports)
	}
	// The radios come from the device, not from a profile's assumption, and
	// the band carries no ":20mhz" width suffix — real hardware sends those,
	// and the part keeps the band name alone.
	if f.Hardware.Radios["5g"] != (intent.HardwareRadio{Interface: "wifi1", Band: "5ghz-ax"}) ||
		f.Hardware.Radios["2g"] != (intent.HardwareRadio{Interface: "wifi2", Band: "2ghz-ax"}) {
		t.Errorf("radios = %v", f.Hardware.Radios)
	}
	if f.Blocker != "" {
		t.Errorf("blocker = %q, want none for a supported router", f.Blocker)
	}
	// The wizard's forms are pre-filled from a real, validating document.
	doc, err := intent.Load([]byte(got.Intent))
	if err != nil {
		t.Fatalf("the offered intent must parse: %v", err)
	}
	if problems := intent.Validate(doc); len(problems) > 0 {
		t.Fatalf("the offered intent must validate: %v", problems)
	}
	if doc.Router.Hardware.Board != "hAP ax^3" || doc.WAN.Interface != "ether1" {
		t.Errorf("doc = %+v", doc.Router)
	}
	// The job is persisted before Start returns: a browser that never comes
	// back must not leave the server with no record of what it did.
	if _, ok, err := st.Takeover.Active(ctx); err != nil || !ok {
		t.Fatalf("active job = %v %v", ok, err)
	}
	if p := drain(j); len(p) == 0 || p[0].Step != StepPreflight || p[0].Status != "ok" {
		t.Errorf("progress = %+v", p)
	}
}

// TestTheDefaultDocumentHasNoCountryAndNoTimeZoneAndReviewRefusesIt is the
// launch-safety spec's T9. The settings Start offered said United Kingdom and
// Europe/London for every router, and the country sets which channels and
// transmit power the radios may use, so a household elsewhere that clicked
// through broke its own country's rules. The household chooses both now:
// Start offers neither, and Review refuses the settings as offered, naming
// both, before anything reaches the router.
func TestTheDefaultDocumentHasNoCountryAndNoTimeZoneAndReviewRefusesIt(t *testing.T) {
	ctx := context.Background()
	srv, _ := routerConsole(t)
	j, _ := testJob(t, ax3Fake(), srv)
	got, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := intent.Load([]byte(got.Intent))
	if err != nil {
		t.Fatal(err)
	}
	if doc.Router.Timezone != "" {
		t.Errorf("the offered time zone = %q, want none: the household chooses it", doc.Router.Timezone)
	}
	radios := 0
	for band, r := range doc.Wifi.Radios {
		radios++
		if r.Country != "" {
			t.Errorf("the %s radio's offered country = %q, want none: the household chooses it", band, r.Country)
		}
	}
	if radios != 2 {
		t.Fatalf("the offered settings have %d radios, want the ax3's two", radios)
	}
	dialed := len(j.dialedHostsForTest())
	_, err = j.Review(ctx, "ajay", "")
	var ref *intent.Refusal
	if !errors.Is(err, ErrInvalidIntent) || !errors.As(err, &ref) {
		t.Fatalf("Review = %v, want the offered settings refused as an *intent.Refusal behind ErrInvalidIntent", err)
	}
	var problems []string
	for _, p := range ref.Problems {
		problems = append(problems, p.Path+" ["+p.Rule+"] "+p.Message)
	}
	want := []string{
		"router.timezone [time-zone-required] The router needs a time zone, like Europe/London.",
		"wifi.radios[2g].country [country-required] The 2.4 GHz radio needs the country the router is in, like United Kingdom.",
		"wifi.radios[5g].country [country-required] The 5 GHz radio needs the country the router is in, like United Kingdom.",
	}
	if !slices.Equal(problems, want) {
		t.Errorf("Review refused with\n%s\nwant exactly\n%s", strings.Join(problems, "\n"), strings.Join(want, "\n"))
	}
	if got := j.dialedHostsForTest()[dialed:]; len(got) > 0 {
		t.Errorf("Review connected to %q, want the settings refused before anything reaches the router", got)
	}
}

// TestStartReadsTheRouterOverSSHAndNeverDialsREST is the whole of ruling R23.
// A RouterOS device Amberwall has never connected to serves no REST at all —
// www-ssl is disabled and there is no certificate to enable it with — so a
// step 1 that dialled REST could only ever read a router somebody had already
// prepared. The rendered script creates that certificate; REST is step 5's,
// and Config.DialREST exists for it and for nothing before it.
func TestStartReadsTheRouterOverSSHAndNeverDialsREST(t *testing.T) {
	ctx := context.Background()
	srv, _ := ax3Server(t, "pw")
	j, _ := testJobWith(t, ax3Fake(), srv, func(c *Config) {
		c.DialREST = func(routeros.RESTConfig) (routeros.Client, error) {
			t.Error("step 1 must read the router over SSH: a virgin router serves no REST (master §7.1 step 1)")
			return nil, errors.New("no REST before step 5")
		}
	})
	got, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	// And it read the same router: the board, the version and the radios all
	// came off the console rather than out of a REST menu.
	if got.Facts.Board != "hAP ax^3" || got.Facts.Version != "7.24.1" || got.Facts.Blocker != "" {
		t.Errorf("facts = %+v", got.Facts)
	}
	if got.Facts.Hardware.Radios["5g"].Interface != "wifi1" || got.Facts.Hardware.Radios["2g"].Interface != "wifi2" {
		t.Errorf("radios = %v", got.Facts.Hardware.Radios)
	}
	// The identity comes off the same session, and is what a restore is later
	// confirmed against.
	if got.Facts.Identity != "home-router" {
		t.Errorf("identity = %q", got.Facts.Identity)
	}
}

func TestStartStopsOnAnOldRouterOS(t *testing.T) {
	ctx := context.Background()
	srv, facts := ax3Server(t, "pw")
	facts.setVersion("7.14.3 (stable)")
	j, _ := testJob(t, ax3Fake(), srv)
	got, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err) // a blocker is a normal answer, not an error
	}
	if got.Facts.Blocker != "routeros-too-old" {
		t.Fatalf("blocker = %q", got.Facts.Blocker)
	}
	if !strings.Contains(got.Facts.BlockerHelp, "7.24.1") {
		t.Errorf("help = %q, want the version it needs", got.Facts.BlockerHelp)
	}
	if got.Intent != "" {
		t.Error("a blocked preflight offers no configuration to edit")
	}
}

func TestStartStopsOnARouterBelowTheNewFloor(t *testing.T) {
	ctx := context.Background()
	srv, facts := ax3Server(t, "pw")
	// Exactly the old floor: acceptable the day before decision 1 of
	// 2026-09-11 and refused after it. 7.24.1 is the only RouterOS the
	// renderer's /ip/service list has ever been checked against (M2b spec
	// deviation 20: a build with no reverse-proxy row fails the differ and
	// the pre-reset dry run), so the floor is the version we have proof for.
	facts.setVersion("7.20.1 (stable)")
	j, _ := testJob(t, ax3Fake(), srv)
	got, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err) // a blocker is a normal answer, not an error
	}
	if got.Facts.Blocker != "routeros-too-old" {
		t.Fatalf("blocker = %q for RouterOS 7.20.1, want the wizard stopped at the 7.24.1 floor", got.Facts.Blocker)
	}
	if !strings.Contains(got.Facts.BlockerHelp, "7.24.1") {
		t.Errorf("help = %q, want it to name the version the router needs", got.Facts.BlockerHelp)
	}
	if got.Intent != "" {
		t.Error("a blocked preflight offers no configuration to edit")
	}
}

// TestStartWarnsAboveTheTestedVersionAndCarriesOn is launch-safety spec T11's
// ceiling. Amberwall has been tested with RouterOS up to one version, and a
// router newer than that runs software nobody has set up with Amberwall yet.
// That is no reason to stop: newer versions usually work, and a set-up that
// fails can put the old settings back. So preflight says so in a warning on
// the found card and offers the settings as usual.
func TestStartWarnsAboveTheTestedVersionAndCarriesOn(t *testing.T) {
	ctx := context.Background()
	srv, facts := ax3Server(t, "pw")
	facts.setVersion("7.99.0 (stable)")
	j, _ := testJob(t, ax3Fake(), srv)
	got, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Facts.Blocker != "" || got.Intent == "" {
		t.Fatalf("blocker = %q, settings offered = %t, want no blocker and the settings offered: the warning never stops the wizard",
			got.Facts.Blocker, got.Intent != "")
	}
	// This computer is not on the router's Wi-Fi, so the version's is the
	// only warning there can be.
	if len(got.Facts.Warnings) != 1 {
		t.Fatalf("warnings = %q, want exactly the version warning", got.Facts.Warnings)
	}
	const (
		starts = "This router runs RouterOS 7.99.0. Amberwall has been tested with versions up to "
		ends   = ". Newer versions usually work. If the set-up fails, Amberwall can put your old settings back."
	)
	if w := got.Facts.Warnings[0]; !strings.HasPrefix(w, starts) || !strings.HasSuffix(w, ends) {
		t.Errorf("warning = %q, want it to start %q and end %q", w, starts, ends)
	}
}

// TestStartStillStopsJustBelowTheFloor is T11's floor, one patch below it:
// the ceiling only warns, and the floor still stops the wizard. The words
// name the packages for the router's own architecture, and still end "Then
// check again.", the wizard's way back once the router is updated.
func TestStartStillStopsJustBelowTheFloor(t *testing.T) {
	ctx := context.Background()
	srv, facts := ax3Server(t, "pw")
	facts.setVersion("7.24.0 (stable)")
	j, _ := testJob(t, ax3Fake(), srv)
	got, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err) // a blocker is a normal answer, not an error
	}
	const help = "This router runs RouterOS 7.24.0. Amberwall needs 7.24.1 or newer. " +
		"If the router has internet: in WinBox, System → Packages → Check For Updates, set Channel to stable, then Download&Install. " +
		"If it hasn't: on this computer, download RouterOS for arm64 from mikrotik.com/download, with the extra packages. " +
		"Drag every package that System → Packages lists, all at the new version, into WinBox's Files " +
		"(or first uninstall the packages you don't use, and restart once), and restart with System → Reboot. Then check again."
	if got.Facts.Blocker != "routeros-too-old" || got.Facts.BlockerHelp != help {
		t.Fatalf("blocker = %q, help = %q, want routeros-too-old with %q", got.Facts.Blocker, got.Facts.BlockerHelp, help)
	}
	if got.Intent != "" || len(got.Facts.Warnings) != 0 {
		t.Errorf("settings offered = %t, warnings = %q, want neither on a router below the floor",
			got.Intent != "", got.Facts.Warnings)
	}
}

// TestPreflightWarnsOnlyAboveTheTestedVersion pins the warning's second
// number, routeros.TestedVersion, and where the warning starts: a router on
// TestedVersion itself is one Amberwall has been tested with, and gets none.
// Read from the constant, the test moves with the ceiling when the bench
// raises it.
func TestPreflightWarnsOnlyAboveTheTestedVersion(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    []string
	}{
		{routeros.TestedVersion, nil},
		{"7.99.0", []string{"This router runs RouterOS 7.99.0. Amberwall has been tested with versions up to " +
			routeros.TestedVersion + ". Newer versions usually work. If the set-up fails, Amberwall can put your old settings back."}},
	} {
		f := &routeros.Facts{BoardName: "hAP ax^3", Version: tc.version, DeviceMode: "advanced",
			TotalMemory: 1024 << 20,
			Interfaces: []routeros.Interface{
				{Name: "ether1", Type: "ether", DefaultName: "ether1"},
				{Name: "ether2", Type: "ether", DefaultName: "ether2"},
				{Name: "wifi1", Type: "wifi", DefaultName: "wifi1"},
			},
			Radios: []routeros.Radio{{Interface: "wifi1", Bands: []string{"5ghz-ax"}}}}
		if pf := preflightFrom(f, "192.168.88.2"); pf.Blocker != "" || !slices.Equal(pf.Warnings, tc.want) {
			t.Errorf("RouterOS %s: blocker = %q, warnings = %q, want no blocker and %q",
				tc.version, pf.Blocker, pf.Warnings, tc.want)
		}
	}
}

// TestABoardAmberwallHasntTestedGetsNoBlocker is D3's failing-first test:
// the board-name refusal went, and nothing else stops an untested board
// that passes the gates (Any MikroTik spec D3). Two ports and no radios,
// because one port with no radio is exactly what the nothing-for-home gate
// stops.
func TestABoardAmberwallHasntTestedGetsNoBlocker(t *testing.T) {
	pf := preflightFrom(&routeros.Facts{
		BoardName: "hEX refresh", Version: "7.24.1", DeviceMode: "advanced",
		TotalMemory: 1024 << 20,
		Interfaces: []routeros.Interface{
			{Name: "ether1", Type: "ether", DefaultName: "ether1"},
			{Name: "ether2", Type: "ether", DefaultName: "ether2"},
		},
	}, "10.0.0.2")
	if pf.Blocker != "" || pf.BlockerHelp != "" {
		t.Fatalf("blocker = %q %q, want none", pf.Blocker, pf.BlockerHelp)
	}
	if pf.Hardware.Board != "hEX refresh" || len(pf.Hardware.Ports) != 2 {
		t.Errorf("the part = %+v, want the router's own", pf.Hardware)
	}
}

// TestTheGatesEachStopAlone: one row per gate, from facts that pass every
// other (spec §4.1 — each condition flipped alone), and the first two rows
// of TestTwoGatesAtOnceGiveTheFirst pin the order.
func TestTheGatesEachStopAlone(t *testing.T) {
	passing := func() *routeros.Facts {
		return &routeros.Facts{
			BoardName: "hAP ax^3", Version: "7.24.1", DeviceMode: "advanced",
			TotalMemory: 1024 << 20, Packages: []string{"routeros", "wifi-qcom"},
			Interfaces: []routeros.Interface{
				{Name: "ether1", Type: "ether", DefaultName: "ether1"},
				{Name: "ether2", Type: "ether", DefaultName: "ether2"},
				{Name: "wifi1", Type: "wifi", DefaultName: "wifi1"},
			},
			Radios: []routeros.Radio{{Interface: "wifi1", Bands: []string{"5ghz-ax:20mhz"}}},
		}
	}
	for _, tc := range []struct {
		name, code string
		edit       func(*routeros.Facts)
	}{
		{"routeros too old", "routeros-too-old", func(f *routeros.Facts) { f.Version = "7.23.1" }},
		{"device mode home", "device-mode-home", func(f *routeros.Facts) { f.DeviceMode = "home" }},
		{"not enough memory", "not-enough-memory", func(f *routeros.Facts) { f.TotalMemory = 899 << 20 }},
		{"the old wifi", "old-wifi", func(f *routeros.Facts) {
			f.Interfaces = append(f.Interfaces, routeros.Interface{Name: "wlan1", Type: "wlan", DefaultName: "wlan1"})
		}},
		{"no ethernet port", "internet-not-ethernet", func(f *routeros.Facts) {
			f.Interfaces = f.Interfaces[2:]
			f.Radios = nil
		}},
		{"nothing for the home", "nothing-for-home", func(f *routeros.Facts) {
			f.Interfaces = f.Interfaces[:1]
			f.Radios = nil
			f.Packages = []string{"routeros"}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := passing()
			tc.edit(f)
			pf := preflightFrom(f, "10.0.0.2")
			if pf.Blocker != tc.code {
				t.Fatalf("blocker = %q, want %q", pf.Blocker, tc.code)
			}
			if pf.BlockerHelp == "" {
				t.Error("a blocker carries its own words")
			}
		})
	}
	// 900 MiB exactly passes: the memory gate's tolerance for a 1 GB router
	// that reports a little under (spec D3).
	exactly := passing()
	exactly.TotalMemory = 900 << 20
	if pf := preflightFrom(exactly, "10.0.0.2"); pf.Blocker != "" {
		t.Errorf("900 MiB exactly must pass: %q", pf.Blocker)
	}
}

// TestTwoGatesAtOnceGiveTheFirst: the order is the gates table's.
func TestTwoGatesAtOnceGiveTheFirst(t *testing.T) {
	f := &routeros.Facts{BoardName: "Old Thing", Version: "7.23.1", DeviceMode: "home",
		TotalMemory: 899 << 20}
	if pf := preflightFrom(f, "10.0.0.2"); pf.Blocker != "routeros-too-old" {
		t.Fatalf("blocker = %q, want the first", pf.Blocker)
	}
	f.Version, f.DeviceMode = "7.24.1", "advanced"
	if pf := preflightFrom(f, "10.0.0.2"); pf.Blocker != "not-enough-memory" {
		t.Fatalf("blocker = %q, want the memory gate", pf.Blocker)
	}
}

func TestStartStopsOnDeviceModeHome(t *testing.T) {
	ctx := context.Background()
	srv, facts := ax3Server(t, "pw")
	facts.setDeviceMode("home")
	j, _ := testJob(t, ax3Fake(), srv)
	got, _ := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if got.Facts.Blocker != "device-mode-home" {
		t.Fatalf("blocker = %q", got.Facts.Blocker)
	}
	// Spike S8's own words, captured verbatim from the router.
	for _, want := range []string{"reset or mode button", "5m", "reboot"} {
		if !strings.Contains(got.Facts.BlockerHelp, want) {
			t.Errorf("help %q is missing %q", got.Facts.BlockerHelp, want)
		}
	}
}

// TestTheCHRs512MiBCaptureStops: the capture RC-37 will replace, kept at
// chr-512, is the memory gate's fixture (spec §4.3).
func TestTheCHRs512MiBCaptureStops(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "routeros", "testdata", "facts-ssh", "chr-512", "system-resource-print.txt"))
	if err != nil {
		t.Fatal(err)
	}
	var memory string
	for _, line := range strings.Split(string(body), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "total-memory:"); ok {
			memory = strings.TrimSpace(v)
		}
	}
	if memory == "" || !strings.Contains(memory, "MiB") {
		t.Fatalf("the capture's total-memory = %q, want the 512 MiB one", memory)
	}
	srv, facts := ax3Server(t, "pw")
	facts.setMemory(memory)
	j, _ := testJobWith(t, ax3Fake(), srv, nil)
	st, err := j.Start(context.Background(), "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if st.Facts.Blocker != "not-enough-memory" {
		t.Fatalf("blocker = %q, want not-enough-memory", st.Facts.Blocker)
	}
}

// TestStartRefusesAnEmptyAdminPassword: a router with no admin password got
// past Start and no further — Review and Confirm would ask for it again, and
// "Put back what you had" could never confirm its restore (spec D3). The
// refusal comes before any sign-in; sshtest has no connect hook, so the proof
// that the router was never asked anything is that the server recorded no
// exec request and no password attempt.
func TestStartRefusesAnEmptyAdminPassword(t *testing.T) {
	srv, _ := ax3Server(t, "pw")
	j, _ := testJobWith(t, ax3Fake(), srv, nil)
	_, err := j.Start(context.Background(), "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: ""})
	if !errors.Is(err, ErrNoAdminPassword) {
		t.Fatalf("err = %v, want ErrNoAdminPassword", err)
	}
	if cmds := srv.Commands(); len(cmds) != 0 {
		t.Errorf("the router was asked %v; the refusal must come before the router is dialled", cmds)
	}
	if attempts := srv.PasswordAttempts(); len(attempts) != 0 {
		t.Errorf("a sign-in was attempted (%v); the refusal must come before the router is dialled", attempts)
	}
}

// TestStartRefusesAnEmptyRouterAddress: an empty address, or one of spaces
// only, never reaches the dialler, which made ":22" of it, the computer
// running Amberwall itself. The refusal comes before the password is looked
// at, so a household that left both empty is asked for the address first.
// The job records every host it dials, and the server every exec request and
// password attempt, so all three empty is the proof nothing was dialled.
func TestStartRefusesAnEmptyRouterAddress(t *testing.T) {
	for _, tc := range []struct{ name, host, password string }{
		{"empty", "", "pw"},
		{"spaces only", "   ", "pw"},
		{"a tab", "\t", "pw"},
		{"empty, and no password either", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := ax3Server(t, "pw")
			j, _ := testJobWith(t, ax3Fake(), srv, nil)
			_, err := j.Start(context.Background(), "ajay", StartRequest{Host: tc.host, User: "admin", Password: tc.password})
			if !errors.Is(err, ErrNoRouterAddress) {
				t.Fatalf("err = %v, want ErrNoRouterAddress", err)
			}
			if hosts := j.dialedHostsForTest(); len(hosts) != 0 {
				t.Errorf("the job dialled %q; the refusal must come before the router is dialled", hosts)
			}
			if cmds := srv.Commands(); len(cmds) != 0 {
				t.Errorf("the router was asked %v; the refusal must come before the router is dialled", cmds)
			}
			if attempts := srv.PasswordAttempts(); len(attempts) != 0 {
				t.Errorf("a sign-in was attempted (%v); the refusal must come before the router is dialled", attempts)
			}
		})
	}
}

func TestStartSetsManagementFromWanWhenTheHostIsOutside(t *testing.T) {
	ctx := context.Background()
	srv, _ := ax3Server(t, "pw")
	j, _ := testJob(t, ax3Fake(), srv)
	// The stubbed HostIP answers 10.73.31.204 — outside 192.168.88.0/24 and
	// 192.168.20.0/24, which is exactly the documented bench wiring.
	got, _ := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	doc, err := intent.Load([]byte(got.Intent))
	if err != nil {
		t.Fatal(err)
	}
	if !doc.Security.ManagementFromWan {
		t.Fatal("a host outside every default network must set managementFromWan (spec §4 step 1)")
	}
	if len(doc.Security.ManagementSources) != 1 || doc.Security.ManagementSources[0] != "10.73.31.204/32" {
		t.Errorf("managementSources = %v", doc.Security.ManagementSources)
	}
	if !got.Facts.ManagementFromWan {
		t.Error("the wizard needs to know so it can show the one-line note")
	}
}

// TestManagementFromWanFollowsTheSide is launch-safety spec T1's side
// decision, a row per side: on the router's own network the router needs to
// let Amberwall in from nowhere else, beside it or beyond another router it
// needs a way in from its internet side, and a side the router would not tell
// keeps the guess from the address. Each address is the one the guess would
// get wrong for that side.
func TestManagementFromWanFollowsTheSide(t *testing.T) {
	for _, tc := range []struct {
		side, hostIP string
		want         bool
	}{
		{"lan", "10.73.31.204", false},
		{"wan", "192.168.88.20", true},
		{"routed", "192.168.88.20", true},
		{"", "10.73.31.204", true},
		{"", "192.168.88.20", false},
	} {
		if got := managementFromWan(tc.side, tc.hostIP); got != tc.want {
			t.Errorf("managementFromWan(%q, %s) = %v, want %v", tc.side, tc.hostIP, got, tc.want)
		}
	}
}

// TestAComputerOnACustomLANIsOnTheLANSide is the launch-safety spec's T0,
// failing first: "a computer on a 10.10.0.0/24 LAN is on the LAN side". The
// preflight learned only Amberwall's address and guessed the side from the
// two subnets Defaults hands out, so a computer at 10.10.0.50 behind a router
// at 10.10.0.1 read as outside the router's own network. The router now says
// which of its networks holds the computer.
func TestAComputerOnACustomLANIsOnTheLANSide(t *testing.T) {
	srv, _, _ := hostSideConsole(t, hostReads{
		addresses: "0 address=10.10.0.1/24 network=10.10.0.0 interface=bridge actual-interface=bridge vrf=main\r\n" +
			"1 D address=198.51.100.2/24 network=198.51.100.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n",
		arp: "0 DC address=10.10.0.50 mac-address=AA:BB:CC:DD:EE:50 interface=bridge published=no status=reachable vrf=main\r\n\r\n",
	})
	j, _ := testJobWith(t, ax3Fake(), srv, hostAt("10.10.0.50"))
	got, err := j.Start(context.Background(), "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	host := hostOf(t, got)
	if host.Side != "lan" || host.Subnet != "10.10.0.0/24" || host.RouterAddress != "10.10.0.1" {
		t.Errorf("host = %+v, want side lan, on 10.10.0.0/24, where the router is 10.10.0.1", host)
	}
	// Launch-safety spec T1: the side decides. A computer on the router's own
	// network needs no way in from the internet side, and the router keeps
	// the range its network has, so the computer's address stays good.
	if got.Facts.ManagementFromWan {
		t.Error("managementFromWan = true, want false: the computer is on the router's own network")
	}
	if main := networkWords(statusDoc(t, got), "main"); main != "10.10.0.0/24 at 10.10.0.1, handing out 10.10.0.100-10.10.0.254" {
		t.Errorf("the main network offered is %s, want 10.10.0.0/24 at 10.10.0.1, handing out 10.10.0.100-10.10.0.254: the range the router has", main)
	}
}

// TestALANSideDefaultDocumentCarriesTheAmberwallDevice is launch-safety spec
// T4's take-over row: "a LAN-side default document carries the Amberwall
// device, and the script has comment=aw:dev:amberwall:lease". The router
// keeps its own network's range (T1), so the computer on that network keeps
// the address it has now, and the main network reserves that address for the
// computer's MAC address. Before, nothing held it, and the computer took
// whatever address the new DHCP server handed it next.
func TestALANSideDefaultDocumentCarriesTheAmberwallDevice(t *testing.T) {
	srv, _, _ := hostSideConsole(t, customLAN)
	j, _ := testJobWith(t, ax3Fake(), srv, hostAt("10.10.0.50"))
	st := startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	want := []intent.Device{{Key: "amberwall", Name: "Amberwall", MAC: "AA:BB:CC:DD:EE:50", ReservedIP: "10.10.0.50"}}
	if devices := statusDoc(t, st).Devices; !slices.Equal(devices, want) {
		t.Errorf("devices = %+v, want %+v", devices, want)
	}
	res, err := j.Review(context.Background(), "ajay", "")
	if err != nil {
		t.Fatal(err)
	}
	var leases []string
	for _, line := range strings.Split(res.Script, "\n") {
		if strings.HasPrefix(line, "/ip/dhcp-server/lease ") {
			leases = append(leases, line)
		}
	}
	const lease = `/ip/dhcp-server/lease add address=10.10.0.50 address-lists="" disabled=no mac-address=AA:BB:CC:DD:EE:50 server=aw-dhcp-main comment=aw:dev:amberwall:lease`
	if !slices.Contains(leases, lease) {
		t.Errorf("the script's leases are %q, want %s among them", leases, lease)
	}
}

// TestTheAmberwallDeviceNeedsTheLANSide pins the side in launch-safety spec
// T4's condition, which Start holds: DefaultsInput carries no side, so Start
// gives Defaults the computer's MAC address and address on side lan only. The
// router knows the MAC address of a computer beside it on its internet side
// too. This router's internet port has two addresses, and the computer is on
// the second, 192.168.88.0/24, which is also the main network Amberwall
// offers when the computer is on that side: the one way through the
// preflight to a computer on another side that the main network holds. In
// both rows the router knows the MAC address and the main network holds the
// computer, so only the side differs.
func TestTheAmberwallDeviceNeedsTheLANSide(t *testing.T) {
	for _, tc := range []struct {
		name, iface, side string
		devices           []intent.Device
	}{
		{"on the router's own network", "bridge", "lan",
			[]intent.Device{{Key: "amberwall", Name: "Amberwall", MAC: "AA:BB:CC:DD:EE:20", ReservedIP: "192.168.88.20"}}},
		{"beside the router, on its internet side", "ether1", "wan", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, _ := hostSideConsole(t, hostReads{
				addresses: "0 D address=198.51.100.2/24 network=198.51.100.0 interface=ether1 actual-interface=ether1 vrf=main\r\n" +
					"1 address=192.168.88.31/24 network=192.168.88.0 interface=" + tc.iface + " actual-interface=" + tc.iface + " vrf=main\r\n\r\n",
				arp: "0 DC address=192.168.88.20 mac-address=AA:BB:CC:DD:EE:20 interface=" + tc.iface +
					" published=no status=reachable vrf=main\r\n\r\n",
			})
			j, _ := testJobWith(t, ax3Fake(), srv, hostAt("192.168.88.20"))
			got, err := j.Start(context.Background(), "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
			if err != nil {
				t.Fatal(err)
			}
			if host := hostOf(t, got); host.Side != tc.side || host.MAC != "AA:BB:CC:DD:EE:20" {
				t.Errorf("host = %+v, want side %s, with the MAC address the router knows", host, tc.side)
			}
			doc := statusDoc(t, got)
			if main := networkWords(doc, "main"); !strings.HasPrefix(main, "192.168.88.0/24 at ") {
				t.Errorf("the main network offered is %s, want 192.168.88.0/24, which holds the computer", main)
			}
			if !slices.Equal(doc.Devices, tc.devices) {
				t.Errorf("devices = %+v, want %+v", doc.Devices, tc.devices)
			}
		})
	}
}

// networkWords is the network of that kind in doc, as its subnet, its
// gateway and the addresses it hands out.
func networkWords(doc *intent.Document, kind string) string {
	for _, n := range doc.Networks {
		if n.Kind == kind {
			return n.Subnet + " at " + n.Gateway + ", handing out " + n.DHCP.RangeStart + "-" + n.DHCP.RangeEnd
		}
	}
	return "none"
}

// notesOf is the found card's notes in st's facts, as JSON carries them.
func notesOf(t *testing.T, st Status) []string {
	t.Helper()
	body, err := json.Marshal(st.Facts)
	if err != nil {
		t.Fatal(err)
	}
	var facts struct {
		Notes []string `json:"notes"`
	}
	if err := json.Unmarshal(body, &facts); err != nil {
		t.Fatal(err)
	}
	return facts.Notes
}

// hostSeen is Preflight.Host as the API serves it: read back from the JSON of
// the Status, under the names launch-safety spec T0 gives each field.
type hostSeen struct {
	Side           string `json:"side"`
	Subnet         string `json:"subnet"`
	RouterAddress  string `json:"routerAddress"`
	UpstreamSubnet string `json:"upstreamSubnet"`
	MAC            string `json:"mac"`
	Port           string `json:"port"`
	OnWifi         bool   `json:"onWifi"`
	SSID           string `json:"ssid"`
}

// hostOf is the host part of st's facts, as JSON carries it.
func hostOf(t *testing.T, st Status) hostSeen {
	t.Helper()
	body, err := json.Marshal(st.Facts)
	if err != nil {
		t.Fatal(err)
	}
	var facts struct {
		Host hostSeen `json:"host"`
	}
	if err := json.Unmarshal(body, &facts); err != nil {
		t.Fatal(err)
	}
	return facts.Host
}

// TestPreflightReadsWhichSideOfTheRouterAmberwallIsOn is T0's table. The
// router's addresses say which of its networks holds Amberwall's computer:
// one on the internet port is side wan, one on any other interface side lan,
// and none side routed. The first address on the internet port is the
// upstream network, and the first that holds the computer counts. The ARP
// entry gives the computer's MAC address, and the Wi-Fi clients are asked for
// it only on side lan, with a MAC address to ask for. A router that won't say
// leaves the side unknown and logs a warning, and the preflight carries on. A
// router Amberwall can't set up is not asked at all.
func TestPreflightReadsWhichSideOfTheRouterAmberwallIsOn(t *testing.T) {
	lan := "0 address=192.168.88.1/24 network=192.168.88.0 interface=bridge actual-interface=bridge vrf=main\r\n" +
		"1 D address=198.51.100.2/24 network=198.51.100.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n"
	arpRow := func(ip, mac, iface string) string {
		return "0 DC address=" + ip + " mac-address=" + mac + " interface=" + iface +
			" published=no status=reachable vrf=main\r\n\r\n"
	}
	addressRead := "/ip/address print terse"
	arpRead := func(ip string) string { return "/ip/arp print terse where address=" + ip }
	wifiRead := func(mac string) string {
		return `/interface/wifi/registration-table print terse where mac-address="` + mac + `"`
	}
	for _, tc := range []struct {
		name       string
		hostIP     string
		deviceMode string // "" for the ax3, which Amberwall can set up
		reads      hostReads
		want       hostSeen
		wantReads  []string
		warned     bool
	}{
		{
			name: "LAN on 192.168.88.0/24", hostIP: "192.168.88.10",
			reads: hostReads{addresses: lan, arp: arpRow("192.168.88.10", "AA:BB:CC:DD:EE:10", "bridge")},
			want: hostSeen{Side: "lan", Subnet: "192.168.88.0/24", RouterAddress: "192.168.88.1",
				UpstreamSubnet: "198.51.100.0/24", MAC: "AA:BB:CC:DD:EE:10"},
			wantReads: []string{addressRead, arpRead("192.168.88.10"), wifiRead("AA:BB:CC:DD:EE:10")},
		},
		{
			name: "LAN on 10.10.0.0/24", hostIP: "10.10.0.50",
			reads: hostReads{
				addresses: "0 address=10.10.0.1/24 network=10.10.0.0 interface=bridge actual-interface=bridge vrf=main\r\n" +
					"1 D address=198.51.100.2/24 network=198.51.100.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n",
				arp: arpRow("10.10.0.50", "AA:BB:CC:DD:EE:50", "bridge"),
			},
			want: hostSeen{Side: "lan", Subnet: "10.10.0.0/24", RouterAddress: "10.10.0.1",
				UpstreamSubnet: "198.51.100.0/24", MAC: "AA:BB:CC:DD:EE:50"},
			wantReads: []string{addressRead, arpRead("10.10.0.50"), wifiRead("AA:BB:CC:DD:EE:50")},
		},
		{
			name: "LAN, with a second address on each port", hostIP: "192.168.88.10",
			reads: hostReads{
				addresses: "0 address=192.168.88.1/24 network=192.168.88.0 interface=bridge actual-interface=bridge vrf=main\r\n" +
					"1 address=192.168.88.2/24 network=192.168.88.0 interface=bridge actual-interface=bridge vrf=main\r\n" +
					"2 D address=198.51.100.2/24 network=198.51.100.0 interface=ether1 actual-interface=ether1 vrf=main\r\n" +
					"3 address=203.0.113.9/24 network=203.0.113.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n",
				arp: arpRow("192.168.88.10", "AA:BB:CC:DD:EE:10", "bridge"),
			},
			want: hostSeen{Side: "lan", Subnet: "192.168.88.0/24", RouterAddress: "192.168.88.1",
				UpstreamSubnet: "198.51.100.0/24", MAC: "AA:BB:CC:DD:EE:10"},
			wantReads: []string{addressRead, arpRead("192.168.88.10"), wifiRead("AA:BB:CC:DD:EE:10")},
		},
		{
			name: "WAN, as RC-1 captured it on a fresh CHR", hostIP: "10.0.2.2",
			reads: hostReads{
				addresses: routerCapture(t, "chr/ip-address-print-terse.txt"),
				arp:       routerCapture(t, "chr/ip-arp-print-terse-where-address=10.0.2.2.txt"),
			},
			want: hostSeen{Side: "wan", Subnet: "10.0.2.0/24", RouterAddress: "10.0.2.15",
				UpstreamSubnet: "10.0.2.0/24", MAC: "52:55:0A:00:02:02"},
			wantReads: []string{addressRead, arpRead("10.0.2.2")},
		},
		{
			name: "WAN, behind an upstream on 192.168.88.0/24", hostIP: "192.168.88.20",
			reads: hostReads{
				addresses: "0 D address=192.168.88.31/24 network=192.168.88.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n",
				arp:       arpRow("192.168.88.20", "AA:BB:CC:DD:EE:20", "ether1"),
			},
			want: hostSeen{Side: "wan", Subnet: "192.168.88.0/24", RouterAddress: "192.168.88.31",
				UpstreamSubnet: "192.168.88.0/24", MAC: "AA:BB:CC:DD:EE:20"},
			wantReads: []string{addressRead, arpRead("192.168.88.20")},
		},
		{
			name: "routed, beyond another router", hostIP: "10.73.31.204",
			reads:     hostReads{addresses: lan},
			want:      hostSeen{Side: "routed", UpstreamSubnet: "198.51.100.0/24"},
			wantReads: []string{addressRead, arpRead("10.73.31.204")},
		},
		{
			name: "LAN, on the router's Wi-Fi", hostIP: "192.168.88.30",
			reads: hostReads{addresses: lan, arp: arpRow("192.168.88.30", "AA:BB:CC:DD:EE:01", "bridge"),
				wifi: routerCapture(t, "synthetic/interface-wifi-registration-table-print-terse.txt")},
			want: hostSeen{Side: "lan", Subnet: "192.168.88.0/24", RouterAddress: "192.168.88.1",
				UpstreamSubnet: "198.51.100.0/24", MAC: "AA:BB:CC:DD:EE:01", OnWifi: true, SSID: "MyHome"},
			wantReads: []string{addressRead, arpRead("192.168.88.30"), wifiRead("AA:BB:CC:DD:EE:01")},
		},
		{
			name: "LAN, on a router with no wifi menu", hostIP: "192.168.88.10",
			reads: hostReads{addresses: lan, arp: arpRow("192.168.88.10", "AA:BB:CC:DD:EE:10", "bridge"),
				wifi: "bad command name wifi (line 1 column 12)\r\n"},
			want: hostSeen{Side: "lan", Subnet: "192.168.88.0/24", RouterAddress: "192.168.88.1",
				UpstreamSubnet: "198.51.100.0/24", MAC: "AA:BB:CC:DD:EE:10"},
			wantReads: []string{addressRead, arpRead("192.168.88.10"), wifiRead("AA:BB:CC:DD:EE:10")},
		},
		{
			name: "LAN, with no ARP entry for the computer", hostIP: "192.168.88.40",
			reads: hostReads{addresses: lan},
			want: hostSeen{Side: "lan", Subnet: "192.168.88.0/24", RouterAddress: "192.168.88.1",
				UpstreamSubnet: "198.51.100.0/24"},
			wantReads: []string{addressRead, arpRead("192.168.88.40")},
		},
		{
			name: "every read failing", hostIP: "192.168.88.10",
			reads:     hostReads{addresses: lan, failing: true},
			wantReads: []string{addressRead},
			warned:    true,
		},
		{
			name: "a router that lists no addresses", hostIP: "192.168.88.10",
			wantReads: []string{addressRead},
			warned:    true,
		},
		{
			name: "an address that is not one", hostIP: "10.10.0.300",
			reads:  hostReads{addresses: lan},
			warned: true,
		},
		{
			name: "a router Amberwall can't set up", hostIP: "192.168.88.10", deviceMode: "home",
			reads: hostReads{addresses: lan, arp: arpRow("192.168.88.10", "AA:BB:CC:DD:EE:10", "bridge")},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLog(t)
			srv, facts, ran := hostSideConsole(t, tc.reads)
			if tc.deviceMode != "" {
				facts.setDeviceMode(tc.deviceMode)
			}
			j, _ := testJobWith(t, ax3Fake(), srv, hostAt(tc.hostIP))
			got, err := j.Start(context.Background(), "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
			if err != nil {
				t.Fatalf("Start = %v, want the preflight to carry on whatever the router says", err)
			}
			if host := hostOf(t, got); host != tc.want {
				t.Errorf("host = %+v, want %+v", host, tc.want)
			}
			var reads []string
			for _, cmd := range ran() {
				if isHostRead(cmd) {
					reads = append(reads, cmd)
				}
			}
			if !slices.Equal(reads, tc.wantReads) {
				t.Errorf("the router was asked\n%q\nwant\n%q", reads, tc.wantReads)
			}
			warned := strings.Contains(logs.String(),
				`level=WARN msg="could not tell which side of the router Amberwall is on" err=`)
			if warned != tc.warned {
				t.Errorf("warned = %v, want %v; the log is %q", warned, tc.warned, logs.String())
			}
		})
	}
}

// hostARPRow is one ARP table row, as RouterOS prints it terse, for the
// computer at ip with mac on iface — the shape the side table's rows read
// the computer's MAC address from.
func hostARPRow(ip, mac, iface string) string {
	return "0 DC address=" + ip + " mac-address=" + mac + " interface=" + iface +
		" published=no status=reachable vrf=main\r\n\r\n"
}

// bridgedInterfaces is the ax3's interface list with a bridge on top (Any
// MikroTik spec D2): the internet followed to the bridge, and the computer
// on one of the bridge's ports.
const bridgedInterfaces = ax3Interfaces + " 7 R  name=bridge default-name=bridge type=bridge mac-address=AA:BB:CC:00:00:06\n"

// TestTheSideIsReadAgainstTheInternetsPath is Any MikroTik spec D2's table:
// the side is read against the path the finder followed, the names the
// interfaces have now from the route's interface down to the port. The
// computer is on side wan when the address row that holds it names an
// interface in the path — a PPPoE client's own address included — and the
// upstream network is the first address on the path that is not a /32, so
// the client's /32 never becomes it and the bridge path's first real network
// does. The internet on a bridge puts the side on the computer's own bridge
// port: the port the internet was followed to is side wan, another port side
// lan.
func TestTheSideIsReadAgainstTheInternetsPath(t *testing.T) {
	addressRead := "/ip/address print terse"
	arpRead := func(ip string) string { return "/ip/arp print terse where address=" + ip }
	bridgeHostRead := func(mac string) string {
		return `/interface/bridge/host print terse where mac-address="` + mac + `"`
	}
	wifiRead := func(mac string) string {
		return `/interface/wifi/registration-table print terse where mac-address="` + mac + `"`
	}
	// An internet followed to a bridge: the route runs over bridge1, and the
	// gateway's MAC address is learned on ether2, so the path is bridge1,
	// ether2 and the internet port is ether2. hostMAC sits on hostPort.
	bridgeInternet := func(facts *consoleFacts, hostMAC, hostPort string) {
		facts.setInterfaces(ax3Interfaces + " 7   name=bridge1 default-name= type=bridge\n")
		facts.setPrint(routePrintCmd,
			" 0 A S dst-address=0.0.0.0/0 routing-table=main gateway=10.0.3.2 immediate-gw=10.0.3.2%bridge1 distance=1 scope=30 target-scope=10 vrf-interface=bridge1\n")
		facts.setPrint("/ip/arp print terse where address=10.0.3.2",
			" 0 DC address=10.0.3.2 mac-address=52:55:0A:00:03:02 interface=bridge1 published=no status=reachable vrf=main\n")
		facts.setPrint(`/interface/bridge/host print terse where mac-address="`+"52:55:0A:00:03:02"+`"`,
			" 0 D mac-address=52:55:0A:00:03:02 interface=bridge1 bridge=bridge1 on-interface=ether2\n")
		facts.setPrint(`/interface/bridge/host print terse where mac-address="`+hostMAC+`"`,
			" 0 D mac-address="+hostMAC+" interface=bridge1 bridge=bridge1 on-interface="+hostPort+"\n")
	}
	// the internet through a bridge port the household renamed: the host
	// table's answer is the name it carries now, the path's last name too.
	bridgeInternetRenamed := func(facts *consoleFacts, hostMAC string) {
		bridgeInternet(facts, hostMAC, "uplink")
		facts.setPrint(`/interface/bridge/host print terse where mac-address="52:55:0A:00:03:02"`,
			" 0 D mac-address=52:55:0A:00:03:02 interface=bridge1 bridge=bridge1 on-interface=uplink\n")
		facts.setInterfaces(strings.Replace(ax3Interfaces,
			"name=ether2 default-name=ether2", "name=uplink default-name=ether2", 1) +
			" 7   name=bridge1 default-name= type=bridge\n")
	}
	pppoeInternet := func(facts *consoleFacts) {
		facts.setInterfaces(ax3Interfaces + " 7   name=pppoe-wan default-name= type=pppoe-out\n")
		facts.setPrint(routePrintCmd,
			" 0 A S dst-address=0.0.0.0/0 routing-table=main gateway=pppoe-wan immediate-gw=pppoe-wan distance=1 scope=30 target-scope=10 vrf-interface=pppoe-wan\n")
		facts.setPrint("/interface/pppoe-client print terse where name="+routeros.Quote("pppoe-wan"),
			routerCapture(t, "synthetic/interface-pppoe-client-print-terse-where-name=pppoe-wan.txt"))
	}
	etherInternet := func(facts *consoleFacts) {
		facts.setPrint(routePrintCmd,
			" 0 A S dst-address=0.0.0.0/0 routing-table=main gateway=10.0.2.2 immediate-gw=10.0.2.2%ether2 distance=1 scope=30 target-scope=10 vrf-interface=ether2\n")
	}
	for _, tc := range []struct {
		name      string
		hostIP    string
		sets      func(*consoleFacts)
		reads     hostReads
		want      hostSeen
		wantReads []string
	}{
		{
			name:   "the internet on ether2, the computer on ether2's network",
			hostIP: "10.0.2.42",
			sets:   etherInternet,
			reads: hostReads{
				addresses: "0 D address=10.0.2.15/24 network=10.0.2.0 interface=ether2 actual-interface=ether2 vrf=main\r\n\r\n",
				arp:       "0 DC address=10.0.2.42 mac-address=AA:BB:CC:DD:EE:42 interface=ether2 published=no status=reachable vrf=main\r\n\r\n",
			},
			want: hostSeen{Side: "wan", Subnet: "10.0.2.0/24", RouterAddress: "10.0.2.15",
				UpstreamSubnet: "10.0.2.0/24", MAC: "AA:BB:CC:DD:EE:42"},
			wantReads: []string{addressRead, arpRead("10.0.2.42")},
		},
		{
			name:   "the internet on a PPPoE client over ether1, the computer on the client's address",
			hostIP: "100.64.10.6",
			sets:   pppoeInternet,
			reads: hostReads{
				addresses: "0 D address=100.64.10.6/32 network=100.64.10.6 interface=pppoe-wan actual-interface=pppoe-wan vrf=main\r\n\r\n",
				arp:       "0 DC address=100.64.10.6 mac-address=AA:BB:CC:DD:EE:06 interface=pppoe-wan published=no status=reachable vrf=main\r\n\r\n",
			},
			want: hostSeen{Side: "wan", Subnet: "100.64.10.6/32", RouterAddress: "100.64.10.6",
				MAC: "AA:BB:CC:DD:EE:06"},
			wantReads: []string{addressRead, arpRead("100.64.10.6")},
		},
		{
			name:   "the internet on a bridge, the computer on the internet port",
			hostIP: "203.0.113.42",
			sets:   func(facts *consoleFacts) { bridgeInternet(facts, "AA:BB:CC:DD:EE:42", "ether2") },
			reads: hostReads{
				addresses: "0 D address=203.0.113.15/24 network=203.0.113.0 interface=bridge1 actual-interface=bridge1 vrf=main\r\n\r\n",
				arp:       "0 DC address=203.0.113.42 mac-address=AA:BB:CC:DD:EE:42 interface=bridge1 published=no status=reachable vrf=main\r\n\r\n",
			},
			want: hostSeen{Side: "wan", Subnet: "203.0.113.0/24", RouterAddress: "203.0.113.15",
				UpstreamSubnet: "203.0.113.0/24", MAC: "AA:BB:CC:DD:EE:42"},
			wantReads: []string{
				arpRead("10.0.3.2"), bridgeHostRead("52:55:0A:00:03:02"),
				addressRead, arpRead("203.0.113.42"), bridgeHostRead("AA:BB:CC:DD:EE:42"),
			},
		},
		{
			// The internet on a bridge port the household renamed, the
			// computer on that port: host table and path both name it as it
			// is now, and the side is decided through the port's default
			// name (spec D2).
			name:   "the internet on a renamed bridge port, the computer on it",
			hostIP: "203.0.113.42",
			sets:   func(facts *consoleFacts) { bridgeInternetRenamed(facts, "AA:BB:CC:DD:EE:42") },
			reads: hostReads{
				addresses: "0 D address=203.0.113.15/24 network=203.0.113.0 interface=bridge1 actual-interface=bridge1 vrf=main\r\n\r\n",
				arp:       "0 DC address=203.0.113.42 mac-address=AA:BB:CC:DD:EE:42 interface=bridge1 published=no status=reachable vrf=main\r\n\r\n",
			},
			want: hostSeen{Side: "wan", Subnet: "203.0.113.0/24", RouterAddress: "203.0.113.15",
				UpstreamSubnet: "203.0.113.0/24", MAC: "AA:BB:CC:DD:EE:42"},
			wantReads: []string{
				arpRead("10.0.3.2"), bridgeHostRead("52:55:0A:00:03:02"),
				addressRead, arpRead("203.0.113.42"), bridgeHostRead("AA:BB:CC:DD:EE:42"),
			},
		},
		{
			name:   "the internet on a bridge, the computer on another port",
			hostIP: "192.168.88.30",
			sets:   func(facts *consoleFacts) { bridgeInternet(facts, "AA:BB:CC:DD:EE:30", "ether3") },
			reads: hostReads{
				addresses: "0 D address=203.0.113.15/24 network=203.0.113.0 interface=bridge1 actual-interface=bridge1 vrf=main\r\n" +
					"1 address=192.168.88.1/24 network=192.168.88.0 interface=bridge1 actual-interface=bridge1 vrf=main\r\n\r\n",
				arp: "0 DC address=192.168.88.30 mac-address=AA:BB:CC:DD:EE:30 interface=bridge1 published=no status=reachable vrf=main\r\n\r\n",
			},
			want: hostSeen{Side: "lan", Subnet: "192.168.88.0/24", RouterAddress: "192.168.88.1",
				UpstreamSubnet: "203.0.113.0/24", MAC: "AA:BB:CC:DD:EE:30", Port: "ether3"},
			wantReads: []string{
				arpRead("10.0.3.2"), bridgeHostRead("52:55:0A:00:03:02"),
				addressRead, arpRead("192.168.88.30"), bridgeHostRead("AA:BB:CC:DD:EE:30"),
				wifiRead("AA:BB:CC:DD:EE:30"),
			},
		},
		{
			// The router's own address prints ahead of the DHCP lease, whose
			// network holds the route's gateway, 203.0.113.1.
			name:   "the internet on a bridge, the router's own address printed first",
			hostIP: "192.168.88.30",
			sets: func(facts *consoleFacts) {
				bridgeInternet(facts, "AA:BB:CC:DD:EE:30", "ether3")
				facts.setPrint(routePrintCmd,
					" 0 A S dst-address=0.0.0.0/0 routing-table=main gateway=203.0.113.1 immediate-gw=203.0.113.1%bridge1 distance=1 scope=30 target-scope=10 vrf-interface=bridge1\n")
				facts.setPrint("/ip/arp print terse where address=203.0.113.1",
					" 0 DC address=203.0.113.1 mac-address=52:55:0A:00:03:02 interface=bridge1 published=no status=reachable vrf=main\n")
			},
			reads: hostReads{
				addresses: "0 address=192.168.88.1/24 network=192.168.88.0 interface=bridge1 actual-interface=bridge1 vrf=main\r\n" +
					"1 D address=203.0.113.15/24 network=203.0.113.0 interface=bridge1 actual-interface=bridge1 vrf=main\r\n\r\n",
				arp: "0 DC address=192.168.88.30 mac-address=AA:BB:CC:DD:EE:30 interface=bridge1 published=no status=reachable vrf=main\r\n\r\n",
			},
			want: hostSeen{Side: "lan", Subnet: "192.168.88.0/24", RouterAddress: "192.168.88.1",
				UpstreamSubnet: "203.0.113.0/24", MAC: "AA:BB:CC:DD:EE:30", Port: "ether3"},
			wantReads: []string{
				arpRead("203.0.113.1"), bridgeHostRead("52:55:0A:00:03:02"),
				addressRead, arpRead("192.168.88.30"), bridgeHostRead("AA:BB:CC:DD:EE:30"),
				wifiRead("AA:BB:CC:DD:EE:30"),
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, facts, ran := hostSideConsole(t, tc.reads)
			if tc.sets != nil {
				tc.sets(facts)
			}
			j, _ := testJobWith(t, ax3Fake(), srv, hostAt(tc.hostIP))
			got, err := j.Start(context.Background(), "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
			if err != nil {
				t.Fatal(err)
			}
			if host := hostOf(t, got); host != tc.want {
				t.Errorf("host = %+v, want %+v", host, tc.want)
			}
			var reads []string
			for _, cmd := range ran() {
				if isHostRead(cmd) {
					reads = append(reads, cmd)
				}
			}
			if !slices.Equal(reads, tc.wantReads) {
				t.Errorf("the router was asked\n%q\nwant\n%q", reads, tc.wantReads)
			}
		})
	}
}

// TestNothingFoundMakesTheSuggestedPortTheFoundPort is Any MikroTik spec D2's
// ⚑: with the finder's answer unknown, the suggested port's current name is
// the path the side is read against, and a computer whose network is on that
// port makes it the found port — as far as anyone can tell, it is the
// internet side.
func TestNothingFoundMakesTheSuggestedPortTheFoundPort(t *testing.T) {
	srv, _, _ := hostSideConsole(t, hostReads{
		addresses: "0 D address=192.168.88.31/24 network=192.168.88.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n",
	})
	j, _ := testJobWith(t, ax3Fake(), srv, hostAt("192.168.88.20"))
	got, err := j.Start(context.Background(), "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if host := hostOf(t, got); host.Side != "wan" {
		t.Errorf("host = %+v, want side wan: the computer's network is on the suggested port", host)
	}
	if in := got.Facts.Internet; in.Port != "ether1" || in.State != "unknown" || !slices.Equal(in.Path, []string{"ether1"}) {
		t.Errorf("internet = %+v, want the suggested port ether1 as the found one, state unknown, path ether1", in)
	}
}

// TestTheComputersOwnPort is Any MikroTik spec D2's ⚑: a LAN-side computer
// with a MAC address gets the port it is plugged into — the bridge host
// table's answer, for a computer on a bridge. A computer on the router's
// Wi-Fi has none, and neither has one when the read fails: the side survives
// a failed port read.
func TestTheComputersOwnPort(t *testing.T) {
	bridgeHostRead := func(mac string) string {
		return `/interface/bridge/host print terse where mac-address="` + mac + `"`
	}
	for _, tc := range []struct {
		name   string
		hostIP string
		sets   func(*consoleFacts)
		reads  hostReads
		want   hostSeen
	}{
		{
			name:   "on a bridge port",
			hostIP: "192.168.88.30",
			sets: func(facts *consoleFacts) {
				facts.setInterfaces(ax3Interfaces + " 7   name=bridge1 default-name= type=bridge\n")
				facts.setPrint(bridgeHostRead("AA:BB:CC:DD:EE:30"),
					" 0 D mac-address=AA:BB:CC:DD:EE:30 interface=bridge1 bridge=bridge1 on-interface=ether3\n")
			},
			reads: hostReads{
				addresses: "0 address=192.168.88.1/24 network=192.168.88.0 interface=bridge1 actual-interface=bridge1 vrf=main\r\n\r\n",
				arp:       "0 DC address=192.168.88.30 mac-address=AA:BB:CC:DD:EE:30 interface=bridge1 published=no status=reachable vrf=main\r\n\r\n",
			},
			want: hostSeen{Side: "lan", Subnet: "192.168.88.0/24", RouterAddress: "192.168.88.1",
				MAC: "AA:BB:CC:DD:EE:30", Port: "ether3"},
		},
		{
			name:   "on a bridge port the household renamed",
			hostIP: "192.168.88.30",
			sets: func(facts *consoleFacts) {
				facts.setInterfaces(strings.Replace(ax3Interfaces,
					"name=ether3 default-name=ether3", "name=office default-name=ether3", 1) +
					" 7   name=bridge1 default-name= type=bridge\n")
				facts.setPrint(bridgeHostRead("AA:BB:CC:DD:EE:30"),
					" 0 D mac-address=AA:BB:CC:DD:EE:30 interface=bridge1 bridge=bridge1 on-interface=office\n")
			},
			reads: hostReads{
				addresses: "0 address=192.168.88.1/24 network=192.168.88.0 interface=bridge1 actual-interface=bridge1 vrf=main\r\n\r\n",
				arp:       "0 DC address=192.168.88.30 mac-address=AA:BB:CC:DD:EE:30 interface=bridge1 published=no status=reachable vrf=main\r\n\r\n",
			},
			want: hostSeen{Side: "lan", Subnet: "192.168.88.0/24", RouterAddress: "192.168.88.1",
				MAC: "AA:BB:CC:DD:EE:30", Port: "ether3"},
		},
		{
			// The bridge host table names a bridged Wi-Fi interface: not a
			// port, so the computer has none (spec D2).
			name:   "on a bridged Wi-Fi interface",
			hostIP: "192.168.88.30",
			sets: func(facts *consoleFacts) {
				facts.setInterfaces(ax3Interfaces + " 7   name=bridge1 default-name= type=bridge\n")
				facts.setPrint(bridgeHostRead("AA:BB:CC:DD:EE:30"),
					" 0 D mac-address=AA:BB:CC:DD:EE:30 interface=bridge1 bridge=bridge1 on-interface=wifi1\n")
			},
			reads: hostReads{
				addresses: "0 address=192.168.88.1/24 network=192.168.88.0 interface=bridge1 actual-interface=bridge1 vrf=main\r\n\r\n",
				arp:       "0 DC address=192.168.88.30 mac-address=AA:BB:CC:DD:EE:30 interface=bridge1 published=no status=reachable vrf=main\r\n\r\n",
			},
			want: hostSeen{Side: "lan", Subnet: "192.168.88.0/24", RouterAddress: "192.168.88.1",
				MAC: "AA:BB:CC:DD:EE:30"},
		},
		{
			name:   "on the router's Wi-Fi",
			hostIP: "192.168.88.30",
			reads: hostReads{
				addresses: "0 address=192.168.88.1/24 network=192.168.88.0 interface=wifi2 actual-interface=wifi2 vrf=main\r\n\r\n",
				arp:       "0 DC address=192.168.88.30 mac-address=AA:BB:CC:DD:EE:01 interface=wifi2 published=no status=reachable vrf=main\r\n\r\n",
				wifi:      routerCapture(t, "synthetic/interface-wifi-registration-table-print-terse.txt"),
			},
			want: hostSeen{Side: "lan", Subnet: "192.168.88.0/24", RouterAddress: "192.168.88.1",
				MAC: "AA:BB:CC:DD:EE:01", OnWifi: true, SSID: "MyHome"},
		},
		{
			name:   "a port read that fails",
			hostIP: "192.168.88.30",
			sets: func(facts *consoleFacts) {
				facts.setInterfaces(ax3Interfaces + " 7   name=bridge1 default-name= type=bridge\n")
				facts.failPrint(bridgeHostRead("AA:BB:CC:DD:EE:30"))
			},
			reads: hostReads{
				addresses: "0 address=192.168.88.1/24 network=192.168.88.0 interface=bridge1 actual-interface=bridge1 vrf=main\r\n\r\n",
				arp:       "0 DC address=192.168.88.30 mac-address=AA:BB:CC:DD:EE:30 interface=bridge1 published=no status=reachable vrf=main\r\n\r\n",
			},
			want: hostSeen{Side: "lan", Subnet: "192.168.88.0/24", RouterAddress: "192.168.88.1",
				MAC: "AA:BB:CC:DD:EE:30"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, facts, _ := hostSideConsole(t, tc.reads)
			if tc.sets != nil {
				tc.sets(facts)
			}
			j, _ := testJobWith(t, ax3Fake(), srv, hostAt(tc.hostIP))
			got, err := j.Start(context.Background(), "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
			if err != nil {
				t.Fatal(err)
			}
			if host := hostOf(t, got); host != tc.want {
				t.Errorf("host = %+v, want %+v", host, tc.want)
			}
		})
	}
}

// TestBridgeInternetWithTheComputerUpstreamOffersTheInternetPort is Any
// MikroTik spec D2: the internet on a bridge and the computer's MAC learned
// on the internet port — an access point behind an ISP router, the computer
// elsewhere on the home network — reads side wan with no port of its own, so
// the settings as offered draw no problem at wan.interface and the household
// can carry on.
func TestBridgeInternetWithTheComputerUpstreamOffersTheInternetPort(t *testing.T) {
	srv, facts, _ := hostSideConsole(t, hostReads{
		addresses: "0 D address=203.0.113.15/24 network=203.0.113.0 interface=bridge1 actual-interface=bridge1 vrf=main\r\n\r\n",
		arp:       "0 DC address=203.0.113.42 mac-address=AA:BB:CC:DD:EE:42 interface=bridge1 published=no status=reachable vrf=main\r\n\r\n",
	})
	facts.setInterfaces(ax3Interfaces + " 7   name=bridge1 default-name= type=bridge\n")
	facts.setPrint(routePrintCmd,
		" 0 A S dst-address=0.0.0.0/0 routing-table=main gateway=10.0.3.2 immediate-gw=10.0.3.2%bridge1 distance=1 scope=30 target-scope=10 vrf-interface=bridge1\n")
	facts.setPrint("/ip/arp print terse where address=10.0.3.2",
		" 0 DC address=10.0.3.2 mac-address=52:55:0A:00:03:02 interface=bridge1 published=no status=reachable vrf=main\n")
	facts.setPrint(`/interface/bridge/host print terse where mac-address="52:55:0A:00:03:02"`,
		" 0 D mac-address=52:55:0A:00:03:02 interface=bridge1 bridge=bridge1 on-interface=ether2\n")
	facts.setPrint(`/interface/bridge/host print terse where mac-address="AA:BB:CC:DD:EE:42"`,
		" 0 D mac-address=AA:BB:CC:DD:EE:42 interface=bridge1 bridge=bridge1 on-interface=ether2\n")
	j, _ := testJobWith(t, ax3Fake(), srv, hostAt("203.0.113.42"))
	startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	job := mustActive(t, j)
	pf, ok := preflightOf(&job)
	if !ok {
		t.Fatal("the job carries no preflight")
	}
	if pf.Host.Side != "wan" || pf.Host.Port != "" {
		t.Fatalf("host = %+v, want side wan with no port: the computer is beside the router on its internet side", pf.Host)
	}
	doc, err := intent.Load(job.Intent)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range factsProblems(doc, pf) {
		if p.Path == "wan.interface" {
			t.Errorf("the offered settings draw %q [%s] at wan.interface, want no problem there", p.Message, p.Rule)
		}
	}
}

// TestTheComputersPortIsThePortByItsDefaultName is Any MikroTik spec D2:
// HostSide.Port is the port's default name — the names the settings' ports
// carry — even when the household renamed the port, so a pick of the
// computer's own port by its default name is still refused.
func TestTheComputersPortIsThePortByItsDefaultName(t *testing.T) {
	// ether3 as the household renamed it: office, its default name
	// unchanged. The computer is on it, on the bridge.
	renamed := strings.Replace(ax3Interfaces, "name=ether3 default-name=ether3", "name=office default-name=ether3", 1)
	if renamed == ax3Interfaces {
		t.Fatal("the rename did not apply")
	}
	srv, facts, _ := hostSideConsole(t, hostReads{
		addresses: "0 address=192.168.88.1/24 network=192.168.88.0 interface=bridge1 actual-interface=bridge1 vrf=main\r\n\r\n",
		arp:       "0 DC address=192.168.88.30 mac-address=AA:BB:CC:DD:EE:30 interface=bridge1 published=no status=reachable vrf=main\r\n\r\n",
	})
	facts.setInterfaces(renamed + " 7   name=bridge1 default-name= type=bridge\n")
	facts.setPrint(routePrintCmd,
		" 0 A S dst-address=0.0.0.0/0 routing-table=main gateway=198.51.100.1 immediate-gw=198.51.100.1%ether1 distance=1 scope=30 target-scope=10 vrf-interface=ether1\n")
	facts.setPrint(`/interface/bridge/host print terse where mac-address="AA:BB:CC:DD:EE:30"`,
		" 0 D mac-address=AA:BB:CC:DD:EE:30 interface=bridge1 bridge=bridge1 on-interface=office\n")
	j, _ := testJobWith(t, ax3Fake(), srv, hostAt("192.168.88.30"))
	startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	job := mustActive(t, j)
	pf, ok := preflightOf(&job)
	if !ok {
		t.Fatal("the job carries no preflight")
	}
	if pf.Host.Port != "ether3" {
		t.Fatalf("host.Port = %q, want the port by its default name ether3, not the name it answers to now", pf.Host.Port)
	}
	doc, err := intent.Load(job.Intent)
	if err != nil {
		t.Fatal(err)
	}
	doc.WAN.Interface = "ether3"
	want := intent.Problem{Path: "wan.interface", Rule: "internet-port-is-amberwalls",
		Message: "The computer running Amberwall is plugged into ether3, so that can't be the internet port. Choose another, or plug the computer into another port first."}
	if problems := factsProblems(doc, pf); len(problems) != 1 || problems[0] != want {
		t.Errorf("problems = %+v, want exactly %+v", problems, want)
	}
}

// wifiWarningOn is the found card's Wi-Fi warning (launch-safety spec T7),
// word for word, for a computer on the router's Wi-Fi network ssid by a
// universal MAC address, which the new Wi-Fi network doesn't change.
func wifiWarningOn(ssid string) string {
	return `The computer running Amberwall is connected to this router over Wi-Fi ("` + ssid + `"). ` +
		"The set-up restarts the router and replaces its Wi-Fi, so that computer will lose its connection part-way through. " +
		"Plug it into one of the router's network ports with a cable before you start."
}

// privateWifiWarningOn is the same warning, word for word, for a computer on
// that network by a private Wi-Fi address, a locally administered one, which
// the new Wi-Fi network changes: the set-up reserves it nothing.
func privateWifiWarningOn(ssid string) string {
	return `The computer running Amberwall is connected to this router over Wi-Fi ("` + ssid + `"). ` +
		"The set-up restarts the router and replaces its Wi-Fi, so that computer will lose its connection part-way through. " +
		"It uses a private Wi-Fi address, which changes on a new Wi-Fi network, so the set-up can't keep its address. " +
		"On the new Wi-Fi it will probably get a new address. " +
		"Then you can't open Amberwall until you put the new address in .env as AW_BIND_ADDR and run docker compose up -d. " +
		"Plug it into one of the router's network ports with a cable before you start."
}

// factWarningsOf is the found card's warnings in st's facts, as JSON carries
// them.
func factWarningsOf(t *testing.T, st Status) []string {
	t.Helper()
	body, err := json.Marshal(st.Facts)
	if err != nil {
		t.Fatal(err)
	}
	var facts struct {
		Warnings []string `json:"warnings"`
	}
	if err := json.Unmarshal(body, &facts); err != nil {
		t.Fatal(err)
	}
	return facts.Warnings
}

// TestARegistrationRowForTheComputersMACGivesAWiFiWarning is launch-safety
// spec T7's failing-first test: a row in the router's Wi-Fi registration
// table for the computer's MAC address puts the Wi-Fi warning on the found
// card, naming the network the computer is on now, and a wired computer gets
// none. A row with no network name gives the warning without one. The
// computer's MAC address, AA:BB:CC:DD:EE:01, is locally administered, as a
// private Wi-Fi address is, so the warning says the set-up can't keep its
// address. The router runs RouterOS 7.24.1, no newer than the tested version,
// so no other warning can be in the list.
func TestARegistrationRowForTheComputersMACGivesAWiFiWarning(t *testing.T) {
	lan := "0 address=192.168.88.1/24 network=192.168.88.0 interface=bridge actual-interface=bridge vrf=main\r\n" +
		"1 D address=198.51.100.2/24 network=198.51.100.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n"
	arp := "0 DC address=192.168.88.30 mac-address=AA:BB:CC:DD:EE:01 interface=bridge published=no status=reachable vrf=main\r\n\r\n"
	for _, tc := range []struct {
		name string
		wifi string
		want []string
	}{
		{
			name: "on the router's Wi-Fi",
			wifi: routerCapture(t, "synthetic/interface-wifi-registration-table-print-terse.txt"),
			want: []string{privateWifiWarningOn("MyHome")},
		},
		{
			name: "on the router's Wi-Fi, in a row with no network name",
			wifi: "0 interface=wifi1 mac-address=AA:BB:CC:DD:EE:01 uptime=1h2m3s\r\n\r\n",
			want: []string{"The computer running Amberwall is connected to this router over Wi-Fi. " +
				"The set-up restarts the router and replaces its Wi-Fi, so that computer will lose its connection part-way through. " +
				"It uses a private Wi-Fi address, which changes on a new Wi-Fi network, so the set-up can't keep its address. " +
				"On the new Wi-Fi it will probably get a new address. " +
				"Then you can't open Amberwall until you put the new address in .env as AW_BIND_ADDR and run docker compose up -d. " +
				"Plug it into one of the router's network ports with a cable before you start."},
		},
		{name: "wired, so the registration table lists nothing", wifi: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, _ := hostSideConsole(t, hostReads{addresses: lan, arp: arp, wifi: tc.wifi})
			j, _ := testJobWith(t, ax3Fake(), srv, hostAt("192.168.88.30"))
			got, err := j.Start(context.Background(), "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
			if err != nil {
				t.Fatal(err)
			}
			if warnings := factWarningsOf(t, got); !slices.Equal(warnings, tc.want) {
				t.Errorf("warnings =\n%q\nwant\n%q", warnings, tc.want)
			}
		})
	}
}

// TestAComputerOnWiFiByAPrivateAddressGetsNoReservation: the computer running
// Amberwall is on the router's own network at 192.168.88.30, and the main
// network keeps that range. On the router's Wi-Fi by a private Wi-Fi address,
// a locally administered one, which the new Wi-Fi network changes, it gets no
// reservation, and the warning says why. On the Wi-Fi by a universal address,
// and on a cable by any address, it keeps its address, as before.
func TestAComputerOnWiFiByAPrivateAddressGetsNoReservation(t *testing.T) {
	lan := "0 address=192.168.88.1/24 network=192.168.88.0 interface=bridge actual-interface=bridge vrf=main\r\n" +
		"1 D address=198.51.100.2/24 network=198.51.100.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n"
	arp := func(mac string) string {
		return "0 DC address=192.168.88.30 mac-address=" + mac + " interface=bridge published=no status=reachable vrf=main\r\n\r\n"
	}
	registered := func(mac string) string {
		return "0 interface=wifi1 ssid=MyHome mac-address=" + mac + " uptime=1h2m3s signal=-52\r\n\r\n"
	}
	amberwall := func(mac string) []intent.Device {
		return []intent.Device{{Key: "amberwall", Name: "Amberwall", MAC: mac, ReservedIP: "192.168.88.30"}}
	}
	for _, tc := range []struct {
		name     string
		reads    hostReads
		devices  []intent.Device
		warnings []string
	}{
		{"on the router's Wi-Fi by a private address",
			hostReads{addresses: lan, arp: arp("AA:BB:CC:DD:EE:01"), wifi: registered("AA:BB:CC:DD:EE:01")},
			nil, []string{privateWifiWarningOn("MyHome")}},
		{"on the router's Wi-Fi by a universal address",
			hostReads{addresses: lan, arp: arp("00:00:5E:00:53:01"), wifi: registered("00:00:5E:00:53:01")},
			amberwall("00:00:5E:00:53:01"), []string{wifiWarningOn("MyHome")}},
		{"on a cable by a locally administered address",
			hostReads{addresses: lan, arp: arp("02:AA:BB:CC:DD:01")},
			amberwall("02:AA:BB:CC:DD:01"), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, _ := hostSideConsole(t, tc.reads)
			j, _ := testJobWith(t, ax3Fake(), srv, hostAt("192.168.88.30"))
			st, err := j.Start(context.Background(), "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
			if err != nil {
				t.Fatal(err)
			}
			if devices := statusDoc(t, st).Devices; !slices.Equal(devices, tc.devices) {
				t.Errorf("devices = %+v, want %+v", devices, tc.devices)
			}
			if warnings := factWarningsOf(t, st); !slices.Equal(warnings, tc.warnings) {
				t.Errorf("warnings =\n%q\nwant\n%q", warnings, tc.warnings)
			}
		})
	}
}

// TestTheSideDecidesWhatIsOffered is launch-safety spec T1's preflight table:
// for each side, whether the router lets Amberwall in from its internet side
// and from where, the main and guest networks offered, and the found card's
// notes. A router whose LAN holds the computer keeps its range, with the
// gateway kept out of the addresses it hands out; the networks move off the
// upstream network, and each move adds its note; a kept range Check refuses
// falls back to the main network Amberwall would choose without it. Beside
// the router, on its internet side, the router lets in the whole upstream
// network when it is private and holds both the router's address there and
// the computer (launch-safety spec T4), and otherwise the computer's own
// address: behind a public upstream network, or one that holds the router's
// address and not the computer. The upstream network is the internet port's
// first, so one that holds the computer holds the router's address too, as
// readHostSide reads them: TestTheSourcesWidenOnlyToAPrivateUpstreamThatHoldsBoth
// flips that condition alone.
func TestTheSideDecidesWhatIsOffered(t *testing.T) {
	lan := "0 address=192.168.88.1/24 network=192.168.88.0 interface=bridge actual-interface=bridge vrf=main\r\n" +
		"1 D address=198.51.100.2/24 network=198.51.100.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n"
	lanOn := func(address, network string) string {
		return "0 address=" + address + " network=" + network + " interface=bridge actual-interface=bridge vrf=main\r\n" +
			"1 D address=198.51.100.2/24 network=198.51.100.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n"
	}
	wanOn := func(address, network string) string {
		return "0 D address=" + address + " network=" + network + " interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n"
	}
	arpRow := func(ip, iface string) string {
		return "0 DC address=" + ip + " mac-address=AA:BB:CC:DD:EE:50 interface=" + iface +
			" published=no status=reachable vrf=main\r\n\r\n"
	}
	wanNote := func(ip string) string {
		return "Amberwall is not on this router's own network, so the router will let in only the address of the computer running Amberwall, " +
			ip + ". Give that computer a fixed address on your other router: if its address changes, Amberwall can no longer reach this router."
	}
	privateNote := func(subnet string) string {
		return "Amberwall is not on this router's own network. The router will accept sign-in attempts from your other network, " + subnet +
			", so Amberwall can still reach it if the address of the computer running Amberwall changes. Nothing else is opened. " +
			"Giving that computer a fixed address on your other router is still the safest choice."
	}
	const (
		unknownNote = "Amberwall is not on this router's own network, so it will keep its own way in. Nothing else is opened."
		guestNote   = "Amberwall chose 10.20.0.0/24 for the guest network, because 192.168.20.0/24 is already in use."
		main88      = "192.168.88.0/24 at 192.168.88.1, handing out 192.168.88.100-192.168.88.254"
		guest20     = "192.168.20.0/24 at 192.168.20.1, handing out 192.168.20.100-192.168.20.254"
		guest10     = "10.20.0.0/24 at 10.20.0.1, handing out 10.20.0.100-10.20.0.254"
	)
	for _, tc := range []struct {
		name, hostIP string
		reads        hostReads
		fromWan      bool
		sources      []string // the computer's own address when fromWan, if nil
		main, guest  string
		notes        []string
	}{
		{
			name: "LAN on 192.168.88.0/24", hostIP: "192.168.88.10",
			reads: hostReads{addresses: lan, arp: arpRow("192.168.88.10", "bridge")},
			main:  main88, guest: guest20,
		},
		{
			name: "LAN on 10.10.0.0/24, whose range the router keeps", hostIP: "10.10.0.50",
			reads: hostReads{addresses: lanOn("10.10.0.1/24", "10.10.0.0"), arp: arpRow("10.10.0.50", "bridge")},
			main:  "10.10.0.0/24 at 10.10.0.1, handing out 10.10.0.100-10.10.0.254", guest: guest20,
		},
		{
			name: "LAN, where the router's address is inside the range it would hand out", hostIP: "10.10.0.50",
			reads: hostReads{addresses: lanOn("10.10.0.200/24", "10.10.0.0"), arp: arpRow("10.10.0.50", "bridge")},
			main:  "10.10.0.0/24 at 10.10.0.200, handing out 10.10.0.100-10.10.0.199", guest: guest20,
		},
		{
			name: "LAN on 192.168.20.0/24, so the guest network moves", hostIP: "192.168.20.30",
			reads: hostReads{addresses: lanOn("192.168.20.1/24", "192.168.20.0"), arp: arpRow("192.168.20.30", "bridge")},
			main:  "192.168.20.0/24 at 192.168.20.1, handing out 192.168.20.100-192.168.20.254", guest: guest10,
			notes: []string{guestNote},
		},
		{
			name: "LAN on a range the guest network can't avoid, so Amberwall falls back", hostIP: "192.168.5.20",
			reads: hostReads{
				addresses: "0 address=192.168.0.1/16 network=192.168.0.0 interface=bridge actual-interface=bridge vrf=main\r\n" +
					"1 D address=10.1.2.3/8 network=10.0.0.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n",
				arp: arpRow("192.168.5.20", "bridge"),
			},
			main: main88, guest: guest20,
		},
		{
			name: "WAN, as RC-1 captured it on a fresh CHR", hostIP: "10.0.2.2",
			reads: hostReads{
				addresses: routerCapture(t, "chr/ip-address-print-terse.txt"),
				arp:       routerCapture(t, "chr/ip-arp-print-terse-where-address=10.0.2.2.txt"),
			},
			fromWan: true, sources: []string{"10.0.2.0/24"}, main: main88, guest: guest20,
			notes: []string{privateNote("10.0.2.0/24")},
		},
		{
			name: "WAN, behind an upstream on 192.168.88.0/24", hostIP: "192.168.88.20",
			reads:   hostReads{addresses: wanOn("192.168.88.31/24", "192.168.88.0"), arp: arpRow("192.168.88.20", "ether1")},
			fromWan: true, sources: []string{"192.168.88.0/24"},
			main: "192.168.89.0/24 at 192.168.89.1, handing out 192.168.89.100-192.168.89.254", guest: guest20,
			notes: []string{privateNote("192.168.88.0/24"),
				"Amberwall chose 192.168.89.0/24 for this router's own network, because your other router already uses 192.168.88.0/24."},
		},
		{
			name: "WAN, behind an upstream on 192.168.88.0/23", hostIP: "192.168.88.20",
			reads:   hostReads{addresses: wanOn("192.168.89.31/23", "192.168.88.0"), arp: arpRow("192.168.88.20", "ether1")},
			fromWan: true, sources: []string{"192.168.88.0/23"},
			main: "10.88.0.0/24 at 10.88.0.1, handing out 10.88.0.100-10.88.0.254", guest: guest20,
			notes: []string{privateNote("192.168.88.0/23"),
				"Amberwall chose 10.88.0.0/24 for this router's own network, because your other router already uses 192.168.88.0/23."},
		},
		{
			name: "WAN, behind an upstream on 192.168.20.0/24", hostIP: "192.168.20.40",
			reads:   hostReads{addresses: wanOn("192.168.20.31/24", "192.168.20.0"), arp: arpRow("192.168.20.40", "ether1")},
			fromWan: true, sources: []string{"192.168.20.0/24"}, main: main88, guest: guest10,
			notes: []string{privateNote("192.168.20.0/24"), guestNote},
		},
		{
			name: "WAN, behind a public upstream network", hostIP: "198.51.100.20",
			reads:   hostReads{addresses: wanOn("198.51.100.2/24", "198.51.100.0"), arp: arpRow("198.51.100.20", "ether1")},
			fromWan: true, main: main88, guest: guest20,
			notes: []string{wanNote("198.51.100.20")},
		},
		{
			name: "WAN, where the upstream network holds the router's address but not the computer", hostIP: "10.0.2.100",
			reads: hostReads{
				addresses: "0 address=10.0.2.1/28 network=10.0.2.0 interface=ether1 actual-interface=ether1 vrf=main\r\n" +
					"1 D address=10.0.2.5/24 network=10.0.2.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n",
				arp: arpRow("10.0.2.100", "ether1"),
			},
			fromWan: true, main: main88, guest: guest20,
			notes: []string{wanNote("10.0.2.100")},
		},
		{
			name: "routed, beyond another router", hostIP: "10.73.31.204",
			reads:   hostReads{addresses: lan},
			fromWan: true, main: main88, guest: guest20,
			notes: []string{wanNote("10.73.31.204")},
		},
		{
			name: "a side the router won't tell, outside the networks Amberwall hands out", hostIP: "10.73.31.204",
			reads:   hostReads{failing: true},
			fromWan: true, main: main88, guest: guest20,
			notes: []string{unknownNote},
		},
		{
			name: "a side the router won't tell, inside them", hostIP: "192.168.88.20",
			reads: hostReads{failing: true},
			main:  main88, guest: guest20,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, _ := hostSideConsole(t, tc.reads)
			j, _ := testJobWith(t, ax3Fake(), srv, hostAt(tc.hostIP))
			got, err := j.Start(context.Background(), "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
			if err != nil {
				t.Fatal(err)
			}
			doc := statusDoc(t, got)
			sources := tc.sources
			if tc.fromWan && sources == nil {
				sources = []string{tc.hostIP + "/32"}
			}
			if got.Facts.ManagementFromWan != tc.fromWan || doc.Security.ManagementFromWan != tc.fromWan ||
				!slices.Equal(doc.Security.ManagementSources, sources) {
				t.Errorf("managementFromWan = %v in the facts and %v in the settings, from %q; want %v, from %q",
					got.Facts.ManagementFromWan, doc.Security.ManagementFromWan, doc.Security.ManagementSources, tc.fromWan, sources)
			}
			if main := networkWords(doc, "main"); main != tc.main {
				t.Errorf("main network = %s, want %s", main, tc.main)
			}
			if guest := networkWords(doc, "guest"); guest != tc.guest {
				t.Errorf("guest network = %s, want %s", guest, tc.guest)
			}
			if notes := notesOf(t, got); !slices.Equal(notes, tc.notes) {
				t.Errorf("notes =\n%q\nwant\n%q", notes, tc.notes)
			}
		})
	}
}

// TestTheSourcesWidenOnlyToAPrivateUpstreamThatHoldsBoth is launch-safety
// spec T4's widening, one condition at a time (spec §6.1): beside the router,
// on its internet side, the router lets in the whole upstream network only
// when it is private (all of it inside RFC 1918's ranges), holds the router's
// address there and holds the computer. Each row after the first two changes
// one fact of the first, and so one condition. The facts are written by hand:
// as readHostSide reads them, an upstream network that holds the computer
// holds the router's address too, so Start can't flip that one alone.
func TestTheSourcesWidenOnlyToAPrivateUpstreamThatHoldsBoth(t *testing.T) {
	beside := HostSide{Side: sideWAN, Subnet: "10.0.2.0/24", RouterAddress: "10.0.2.15", UpstreamSubnet: "10.0.2.0/24"}
	with := func(change func(*HostSide)) HostSide {
		h := beside
		change(&h)
		return h
	}
	for _, tc := range []struct {
		name   string
		host   HostSide
		hostIP string
		want   []string
	}{
		{"a private upstream network that holds both", beside, "10.0.2.2", []string{"10.0.2.0/24"}},
		{"all of 192.168.0.0/16, one of RFC 1918's ranges",
			HostSide{Side: sideWAN, Subnet: "192.168.0.0/16", RouterAddress: "192.168.0.1", UpstreamSubnet: "192.168.0.0/16"},
			"192.168.7.7", []string{"192.168.0.0/16"}},
		{"a network reaching past RFC 1918's ranges",
			with(func(h *HostSide) { h.UpstreamSubnet = "10.0.0.0/7" }), "10.0.2.2", []string{"10.0.2.2/32"}},
		{"an upstream network that doesn't hold the router's address",
			with(func(h *HostSide) { h.RouterAddress = "10.0.3.1" }), "10.0.2.2", []string{"10.0.2.2/32"}},
		{"an upstream network that doesn't hold the computer", beside, "10.0.3.2", []string{"10.0.3.2/32"}},
		{"beyond another router", with(func(h *HostSide) { h.Side = sideRouted }), "10.0.2.2", []string{"10.0.2.2/32"}},
		{"a job saved before the side was read", HostSide{}, "10.0.2.2", []string{"10.0.2.2/32"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := managementSourcesFor(tc.host, tc.hostIP); !slices.Equal(got, tc.want) {
				t.Errorf("managementSourcesFor(%+v, %s) = %q, want %q", tc.host, tc.hostIP, got, tc.want)
			}
		})
	}
}

func TestPreflightRecordsWhetherAdminWasAlreadyOff(t *testing.T) {
	// The preflight reads the router's admin user over its own session, by
	// the read classify makes after the reset (launch-safety spec T1). A
	// disabled admin after the reset proves the script ran its last line
	// only if admin was on before it, so an admin that is disabled, missing
	// or unreadable sets AdminOffBefore. The first two answers are RC-1's
	// captures from a fresh CHR and from the CHR the take-over left.
	for _, tc := range []struct {
		name   string
		answer string
		exit   int
		want   bool
	}{
		{"admin is on", routerCapture(t, "chr/user-print-terse-where-name=admin.txt"), 0, false},
		{"admin is disabled", routerCapture(t, "chr-managed/user-print-terse-where-name=admin.txt"), 0, true},
		{"the router lists no admin", "\r\n", 0, true},
		{"the read fails", "", 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := routerConsole(t)
			inner := srv.Exec
			srv.Exec = func(cmd string) (string, int) {
				if cmd == adminCommand {
					return tc.answer, tc.exit
				}
				return inner(cmd)
			}
			j, _ := testJob(t, ax3Fake(), srv)
			st := startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
			if st.Facts == nil {
				t.Fatal("Start answered with no preflight facts")
			}
			if st.Facts.AdminOffBefore != tc.want {
				t.Errorf("AdminOffBefore = %t, want %t", st.Facts.AdminOffBefore, tc.want)
			}
			body, err := json.Marshal(st)
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(string(body), `"adminOffBefore":true`); got != tc.want {
				t.Errorf("the answer carries adminOffBefore true: %t, want %t", got, tc.want)
			}
		})
	}
}

func TestOnlyOneJobAtATime(t *testing.T) {
	ctx := context.Background()
	srv, _ := ax3Server(t, "pw")
	j, _ := testJob(t, ax3Fake(), srv)
	if _, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Start(ctx, "sam", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"}); !errors.Is(err, ErrJobActive) {
		t.Fatalf("second start = %v, want ErrJobActive", err)
	}
	if err := j.Abandon(ctx, "ajay"); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Start(ctx, "sam", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"}); err != nil {
		t.Errorf("a start after an abandon: %v", err)
	}
}

func TestCheckAgainReRunsABlockedPreflight(t *testing.T) {
	ctx := context.Background()
	srv, facts := ax3Server(t, "pw")
	facts.setDeviceMode("home")
	j, _ := testJob(t, ax3Fake(), srv)
	req := StartRequest{Host: srv.Addr, User: "admin", Password: "pw"}
	got, err := j.Start(ctx, "ajay", req)
	if err != nil || got.Facts.Blocker != "device-mode-home" {
		t.Fatalf("first look = %+v %v", got.Facts, err)
	}
	if got.Intent != "" {
		t.Error("a blocked look offers no configuration, so there is no passphrase to show either")
	}
	first := mustActive(t, j)
	// The wizard's "Check again" re-runs the same call with the same
	// credentials once the user has unlocked the router; a blocked look is
	// not a set-up in progress, so it must not refuse itself.
	facts.setDeviceMode("advanced")
	got, err = j.Start(ctx, "ajay", req)
	if err != nil {
		t.Fatalf("check again = %v", err)
	}
	if got.Facts.Blocker != "" || got.Intent == "" {
		t.Errorf("the second look must clear the blocker and offer a configuration: %+v", got.Facts)
	}
	again := mustActive(t, j)
	if again.ID != first.ID {
		t.Errorf("check again started job %d over job %d; it is the same set-up, looked at twice", again.ID, first.ID)
	}
	if !again.StartedAt.Equal(first.StartedAt) {
		t.Error("the set-up started when the user first typed the address, not when they checked again")
	}
	// An unblocked job is a set-up in progress again, and refuses a second one.
	if _, err := j.Start(ctx, "sam", req); !errors.Is(err, ErrJobActive) {
		t.Fatalf("a third start = %v, want ErrJobActive", err)
	}
}

func TestPutIntentValidatesAndParks(t *testing.T) {
	ctx := context.Background()
	srv, _ := ax3Server(t, "pw")
	j, st := testJob(t, ax3Fake(), srv)
	got := startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	doc, _ := intent.Load([]byte(got.Intent))
	doc.Wifi.SSIDs[0].Name = "The Smiths"
	y, _ := doc.YAML()
	after, err := j.PutIntent(ctx, "ajay", string(y))
	if err != nil {
		t.Fatal(err)
	}
	if after.State != StateConfigured {
		t.Errorf("state = %q", after.State)
	}
	job, _, _ := st.Takeover.Active(ctx)
	if !strings.Contains(string(job.Intent), "The Smiths") {
		t.Error("the edited intent must be persisted, not held in the browser")
	}
	if _, err := j.PutIntent(ctx, "ajay", "schemaVersion: 2\nrouter: {profile: nope}\n"); err == nil {
		t.Error("an invalid intent must be refused before anything touches the router")
	}
}

func TestStatusMasksPassphrases(t *testing.T) {
	ctx := context.Background()
	srv, _ := ax3Server(t, "pw")
	j, _ := testJob(t, ax3Fake(), srv)
	got, _ := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if strings.Contains(got.Intent, "passphrase: \"\"") {
		t.Fatal("a generated passphrase must be present in the offered document, not blanked")
	}
	after, _ := j.Status(ctx)
	if strings.Contains(after.Intent, "passphrase") && !strings.Contains(after.Intent, "••••••••") {
		t.Error("GET /takeover must not echo a passphrase back after it was stored")
	}
}

// TestPutIntentRefusesSettingsForAnotherRouter is this task's failing-first
// test: the door fits what it is given against the job's part, so settings
// whose hardware lines name another router — here the same five ports but
// the 5 GHz radio on wifi3 — are refused with hardware-not-this-router.
// Today the rules pass them: the model name matches and the bands exist.
func TestPutIntentRefusesSettingsForAnotherRouter(t *testing.T) {
	ctx := context.Background()
	srv, _ := ax3Server(t, "pw")
	j, _ := testJob(t, ax3Fake(), srv)
	got := startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	doc, err := intent.Load([]byte(got.Intent))
	if err != nil {
		t.Fatal(err)
	}
	doc.Router.Hardware.Radios["5g"] = intent.HardwareRadio{Interface: "wifi3", Band: "5ghz-ax"}
	raw, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	_, err = j.PutIntent(ctx, "ajay", string(raw))
	if err == nil {
		t.Fatal("settings for another router must be refused")
	}
	if !strings.Contains(err.Error(), "The hardware lines in these settings are for another router") {
		t.Fatalf("err = %v, want the hardware refusal first", err)
	}
}

// TestStartOffersTheRoutersOwnHardware: the part the router answered with is
// the part the offered document carries, and the defaults put the internet
// on the suggested port (spec D1, until D2's finder). This console answers
// with four ports — its ether5 is missing — so the part is the router's own
// four, and ether1 is still the suggested port while the router has one.
func TestStartOffersTheRoutersOwnHardware(t *testing.T) {
	ctx := context.Background()
	srv, facts := ax3Server(t, "pw")
	j, _ := testJob(t, ax3Fake(), srv)
	facts.setInterfaces(ax3InterfacesWithout("ether5"))
	st, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if hw := st.Facts.Hardware; len(hw.Ports) != 4 || hw.Ports[0] != "ether1" || hw.Radios["5g"].Interface != "wifi1" {
		t.Errorf("the part = %+v, want the router's own four ports and both radios", hw)
	}
	doc, err := intent.Load(mustActive(t, j).Intent)
	if err != nil {
		t.Fatal(err)
	}
	if doc.Router.Hardware.Board != "hAP ax^3" || len(doc.Router.Hardware.Ports) != 4 {
		t.Errorf("the offered document's part = %+v", doc.Router.Hardware)
	}
	if doc.WAN.Interface != "ether1" {
		t.Errorf("the suggested port is ether1 while the router has one: %q", doc.WAN.Interface)
	}
}

// TestPreflightListsTheRoutersOwnPorts: Ports is every Ethernet port the
// router has, each by the name the router gave it, because a reset gives a
// renamed port that name back. A port the router gave no name of its own
// keeps the one it has; a bridge, a Wi-Fi interface and a VLAN are not ports.
func TestPreflightListsTheRoutersOwnPorts(t *testing.T) {
	f := &routeros.Facts{BoardName: "hAP ax^3", Version: "7.24.1 (stable)", DeviceMode: "advanced",
		Interfaces: []routeros.Interface{
			{Name: "ether1", Type: "ether", DefaultName: "ether1"},
			{Name: "tv", Type: "ether", DefaultName: "ether2"},
			{Name: "ether3", Type: "ether"},
			{Name: "bridge", Type: "bridge"},
			{Name: "wifi1", Type: "wifi", DefaultName: "wifi1"},
			{Name: "vlan-guest", Type: "vlan"},
		}}
	pf := preflightFrom(f, "192.168.88.2")
	if want := []string{"ether1", "ether2", "ether3"}; !slices.Equal(pf.Hardware.Ports, want) {
		t.Errorf("ports = %q, want %q", pf.Hardware.Ports, want)
	}
}

// reorderedInterfaces is the ax3's interface list with the ports in an
// order of the router's own, not the names' order: ether3 first, ether1
// third. hardware.FromFacts lists the ports in the list's order, so this is
// a router whose port order differs from every default's assumption.
const reorderedInterfaces = " 0 R  name=ether3 default-name=ether3 type=ether mac-address=AA:BB:CC:00:00:03\n" +
	" 1  S name=ether1 default-name=ether1 type=ether mac-address=AA:BB:CC:00:00:01\n" +
	" 2  S name=ether2 default-name=ether2 type=ether mac-address=AA:BB:CC:00:00:02\n" +
	" 3  S name=ether4 default-name=ether4 type=ether mac-address=AA:BB:CC:00:00:04\n" +
	" 4  S name=ether5 default-name=ether5 type=ether mac-address=AA:BB:CC:00:00:05\n" +
	" 5  S name=wifi1 default-name=wifi1 type=wifi mac-address=AA:BB:CC:00:00:07\n" +
	" 6  S name=wifi2 default-name=wifi2 type=wifi mac-address=AA:BB:CC:00:00:08\n"

// TestARouterWhoseInternetComesInOnEther2OffersEther2 is D2's failing-first
// test: the defaults put the internet on the port the finder found, which on
// this router is ether2 (spec D2). Today the suggested port — ether1 — is
// what Start offers.
func TestARouterWhoseInternetComesInOnEther2OffersEther2(t *testing.T) {
	srv, facts := ax3Server(t, "pw")
	// The route row carries immediate-gw, as every route row on this harness
	// and in the RC-37 captures does: routeInterface reads the row's
	// interface from immediate-gw's % suffix, and a bare gateway= that names
	// an address, not an interface, names no interface at all.
	facts.setPrint(routePrintCmd, " 0 A S dst-address=0.0.0.0/0 gateway=10.0.2.2%ether2 immediate-gw=10.0.2.2%ether2 distance=1\n")
	j, _ := testJobWith(t, ax3Fake(), srv, nil)
	st, err := j.Start(context.Background(), "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := intent.Load(mustActive(t, j).Intent)
	if err != nil {
		t.Fatal(err)
	}
	if doc.WAN.Interface != "ether2" {
		t.Fatalf("the offered internet port = %q, want ether2", doc.WAN.Interface)
	}
	if got := strings.Join(doc.Networks[0].Ports, ","); got != "ether1,ether3,ether4,ether5" {
		t.Errorf("the main network's ports = %q, want every other port in the router's order", got)
	}
	_ = st
}

// TestDefaultsKeepTheRoutersOrderWithTheFoundPortUnlisted is this plan's
// Review Focus 5.
//
// A console whose interfaces list ether3, ether1, ether2, ether4, ether5
// in that order, the route on ether2 → main ports "ether3,ether1,ether4,ether5".
func TestDefaultsKeepTheRoutersOrderWithTheFoundPortUnlisted(t *testing.T) {
	srv, facts := ax3Server(t, "pw")
	facts.setInterfaces(reorderedInterfaces)
	facts.setPrint(routePrintCmd, " 0 A S dst-address=0.0.0.0/0 gateway=10.0.2.2%ether2 immediate-gw=10.0.2.2%ether2 distance=1\n")
	j, _ := testJobWith(t, ax3Fake(), srv, nil)
	if _, err := j.Start(context.Background(), "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	doc, err := intent.Load(mustActive(t, j).Intent)
	if err != nil {
		t.Fatal(err)
	}
	if doc.WAN.Interface != "ether2" {
		t.Fatalf("the offered internet port = %q, want the found ether2", doc.WAN.Interface)
	}
	if got := doc.Networks[0].Ports; !slices.Equal(got, []string{"ether3", "ether1", "ether4", "ether5"}) {
		t.Errorf("the main network's ports = %q, want the router's order with the found port unlisted", got)
	}
}

// TestAComputerOnTheUpstreamKeepsNoLanRange: the internet on a bridge whose
// network holds the computer — MainSubnet is not kept, Defaults picks a
// range clear of the upstream, and the renumber warning applies (spec D2 ⚑).
func TestAComputerOnTheUpstreamKeepsNoLanRange(t *testing.T) {
	bridgeHostCmd := func(mac string) string {
		return "/interface/bridge/host print terse where mac-address=" + routeros.Quote(mac)
	}
	srv, facts, _ := hostSideConsole(t, hostReads{
		addresses: "0 address=192.168.88.1/24 network=192.168.88.0 interface=bridge actual-interface=bridge vrf=main\r\n\r\n",
		arp:       hostARPRow("192.168.88.50", "AA:BB:CC:DD:EE:50", "bridge"),
	})
	facts.setInterfaces(bridgedInterfaces)
	facts.setPrint(routePrintCmd, " 0 A S dst-address=0.0.0.0/0 gateway=192.168.88.1%bridge immediate-gw=192.168.88.1%bridge distance=1\n")
	facts.setPrint("/ip/arp print terse where address=192.168.88.1", hostARPRow("192.168.88.1", "AA:BB:CC:00:00:99", "ether2"))
	facts.setPrint(bridgeHostCmd("AA:BB:CC:00:00:99"), " 0 mac-address=AA:BB:CC:00:00:99 on-interface=ether2 bridge=bridge\n")
	facts.setPrint(bridgeHostCmd("AA:BB:CC:DD:EE:50"), " 0 mac-address=AA:BB:CC:DD:EE:50 on-interface=ether3 bridge=bridge\n")
	j, _ := testJobWith(t, ax3Fake(), srv, hostAt("192.168.88.50"))
	got, err := j.Start(context.Background(), "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	// The row's precondition, read back out of the facts: the computer is on
	// the router's own side, on the bridge, and the network it sits on is the
	// one the internet comes in on.
	if host := hostOf(t, got); host.Side != "lan" || host.Port != "ether3" ||
		host.Subnet != "192.168.88.0/24" || host.UpstreamSubnet != "192.168.88.0/24" {
		t.Fatalf("host = %+v, want the computer on the router's own side of an upstream bridge, on ether3: the row needs that computer to have a range to lose", host)
	}
	doc := statusDoc(t, got)
	if doc.WAN.Interface != "ether2" {
		t.Fatalf("the offered internet port = %q, want the found ether2", doc.WAN.Interface)
	}
	if main := networkWords(doc, "main"); main != "192.168.89.0/24 at 192.168.89.1, handing out 192.168.89.100-192.168.89.254" {
		t.Errorf("main network = %s, want the first candidate clear of the upstream, not the computer's own range", main)
	}
	want := []Problem{
		{Path: "networks[main].subnet", Message: renumberWarning("192.168.88.50")},
		{Path: "wan.interface", Message: cableOutWords("ether2")},
	}
	if w := warningsOf(t, got); !reflect.DeepEqual(w, want) {
		t.Errorf("warnings = %q, want the renumber warning and the cable-out sentence: the range the computer is on is gone, and no cable was read in the found port", w)
	}
}

// bridgeLeaseAddresses is the address read of a lab router whose internet
// arrives by a DHCP client on its bridge: the factory address prints first,
// the ISP's lease second.
const bridgeLeaseAddresses = "0   comment=defconf address=192.168.88.1/24 network=192.168.88.0 interface=bridge actual-interface=bridge vrf=main\r\n" +
	"1 D address=192.168.1.199/24 network=192.168.1.0 interface=bridge actual-interface=bridge vrf=main\r\n\r\n"

// bridgeLeaseInternet is that router's internet on the bridge: the default
// route runs over the bridge to the ISP's router at 192.168.1.1, whose MAC
// address the bridge learned on ether1, so the path is bridge, ether1.
func bridgeLeaseInternet(facts *consoleFacts) {
	facts.setInterfaces(bridgedInterfaces)
	facts.setPrint(routePrintCmd,
		"DAd dst-address=0.0.0.0/0 routing-table=main gateway=192.168.1.1 immediate-gw=192.168.1.1%bridge distance=1 scope=30 target-scope=10 vrf-interface=bridge\n")
	facts.setPrint("/ip/arp print terse where address=192.168.1.1", hostARPRow("192.168.1.1", "52:54:00:A0:00:02", "bridge"))
	facts.setPrint(bridgeHostCommand+routeros.Quote("52:54:00:A0:00:02"),
		"1 D  mac-address=52:54:00:A0:00:02 interface=ether1 bridge=bridge on-interface=ether1\n")
}

// TestTheUpstreamIsTheNetworkThatHoldsTheGateway: on that bridge the
// upstream is the ISP's 192.168.1.0/24, which holds the gateway, never the
// factory range printed first. A computer on another port is offered the
// factory range, with the renumber warning; one beside the internet port is
// let in from the ISP's whole range, with no note that Amberwall chose one.
func TestTheUpstreamIsTheNetworkThatHoldsTheGateway(t *testing.T) {
	const main88 = "192.168.88.0/24 at 192.168.88.1, handing out 192.168.88.100-192.168.88.254"
	privateNote := "Amberwall is not on this router's own network. The router will accept sign-in attempts from your other network, " +
		"192.168.1.0/24, so Amberwall can still reach it if the address of the computer running Amberwall changes. Nothing else is opened. " +
		"Giving that computer a fixed address on your other router is still the safest choice."
	for _, tc := range []struct {
		name           string
		port           string // the bridge port the computer's MAC address was learned on
		want           hostSeen
		sources, notes []string
		warnings       []Problem
	}{
		{
			name: "the computer on another port",
			port: "ether2",
			want: hostSeen{Side: "lan", Subnet: "192.168.1.0/24", RouterAddress: "192.168.1.199",
				UpstreamSubnet: "192.168.1.0/24", MAC: "02:AA:00:00:00:10", Port: "ether2"},
			warnings: []Problem{{Path: "networks[main].subnet", Message: renumberWarning("192.168.1.197")}},
		},
		{
			name: "the computer beside the internet port",
			port: "ether1",
			want: hostSeen{Side: "wan", Subnet: "192.168.1.0/24", RouterAddress: "192.168.1.199",
				UpstreamSubnet: "192.168.1.0/24", MAC: "02:AA:00:00:00:10"},
			sources: []string{"192.168.1.0/24"},
			notes:   []string{privateNote},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, facts, _ := hostSideConsole(t, hostReads{addresses: bridgeLeaseAddresses,
				arp: hostARPRow("192.168.1.197", "02:AA:00:00:00:10", "bridge")})
			bridgeLeaseInternet(facts)
			facts.setPrint(bridgeHostCommand+routeros.Quote("02:AA:00:00:00:10"),
				"0 D  mac-address=02:AA:00:00:00:10 interface="+tc.port+" bridge=bridge on-interface="+tc.port+"\n")
			j, _ := testJobWith(t, ax3Fake(), srv, hostAt("192.168.1.197"))
			got := startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
			if host := hostOf(t, got); host != tc.want {
				t.Errorf("host = %+v, want %+v", host, tc.want)
			}
			doc := statusDoc(t, got)
			if main := networkWords(doc, "main"); main != main88 {
				t.Errorf("main network = %s, want %s: the ISP's range is never the router's own", main, main88)
			}
			if !slices.Equal(doc.Security.ManagementSources, tc.sources) {
				t.Errorf("management sources = %q, want %q", doc.Security.ManagementSources, tc.sources)
			}
			if w := warningsOf(t, got); !slices.Equal(w, tc.warnings) {
				t.Errorf("warnings = %q, want %q", w, tc.warnings)
			}
			if notes := notesOf(t, got); !slices.Equal(notes, tc.notes) {
				t.Errorf("notes =\n%q\nwant\n%q", notes, tc.notes)
			}
		})
	}
}

// TestIsInternetPortNamesTheFollowedPort pins isInternetPort's two terms,
// each alone: the port is the internet port when it is the path's last name
// and the path ends on a port, and when the path ended on a bridge, when the
// address row's interface appears in the path ahead of it — a vlan on that
// bridge, say, whose host table named no port.
func TestIsInternetPortNamesTheFollowedPort(t *testing.T) {
	f := &routeros.Facts{Interfaces: []routeros.Interface{
		{Name: "bridge1", Type: "bridge", DefaultName: "bridge1"},
		{Name: "ether2", Type: "ether", DefaultName: "ether2"},
		{Name: "rc37", Type: "vlan", DefaultName: "rc37"},
	}}
	for _, tc := range []struct {
		name     string
		port     string
		internet []string
		want     bool
	}{
		{"the path's last name is the port", "ether2", []string{"ether2"}, true},
		{"the path ended at a bridge, the port named earlier in the path", "rc37", []string{"rc37", "bridge1"}, true},
		{"a port the internet was not followed through", "ether2", []string{"ether3"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isInternetPort(f, tc.port, tc.internet); got != tc.want {
				t.Errorf("isInternetPort(%q, %q) = %v, want %v", tc.port, tc.internet, got, tc.want)
			}
		})
	}
}

// TestUpstreamOfPrefersTheNetworkThatHoldsTheGateway: one case per branch,
// and one per term of the row filter.
func TestUpstreamOfPrefersTheNetworkThatHoldsTheGateway(t *testing.T) {
	onBridge := map[string]bool{"bridge": true, "ether1": true}
	lease := routeros.ParseTerse(bridgeLeaseAddresses)
	for _, tc := range []struct {
		name    string
		rows    []map[string]string
		onPath  map[string]bool
		gateway string
		want    string
	}{
		{"the gateway held by the second row", lease, onBridge, "192.168.1.1", "192.168.1.0/24"},
		{"no gateway", lease, onBridge, "", "192.168.88.0/24"},
		{"a gateway no row holds", lease, onBridge, "10.0.3.2", "192.168.88.0/24"},
		{"a /32 whose network= is the gateway, and no other row",
			routeros.ParseTerse("1 D address=198.51.100.50/32 network=198.51.100.1 interface=pppoe-out1 actual-interface=pppoe-out1 vrf=main\r\n\r\n"),
			map[string]bool{"pppoe-out1": true, "ether1": true}, "198.51.100.1", ""},
		{"a row off the path that holds the gateway",
			routeros.ParseTerse("0 address=192.168.88.1/24 network=192.168.88.0 interface=bridge actual-interface=bridge vrf=main\r\n" +
				"1 address=192.168.1.5/24 network=192.168.1.0 interface=ether5 actual-interface=ether5 vrf=main\r\n\r\n"),
			onBridge, "192.168.1.1", "192.168.88.0/24"},
		{"a row whose address doesn't read, ahead of the rest",
			routeros.ParseTerse("0 address=192.168.88.1 network=192.168.88.0 interface=bridge actual-interface=bridge vrf=main\r\n" + bridgeLeaseAddresses),
			onBridge, "", "192.168.88.0/24"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := upstreamOf(tc.rows, tc.onPath, tc.gateway); got != tc.want {
				t.Errorf("upstreamOf(gateway %q) = %q, want %q", tc.gateway, got, tc.want)
			}
		})
	}
}

// TestPortLinksLeavesOutADisabledPort: a disabled port isn't running, cable
// or not, so its link says nothing about the cable.
func TestPortLinksLeavesOutADisabledPort(t *testing.T) {
	f := &routeros.Facts{Interfaces: []routeros.Interface{
		{Name: "ether1", DefaultName: "ether1", Type: "ether", Disabled: true},
		{Name: "ether2", DefaultName: "ether2", Type: "ether"},
	}}
	got := portLinks(f)
	if _, read := got["ether1"]; read || len(got) != 1 || got["ether2"] {
		t.Errorf("portLinks = %v, want only ether2, down: a disabled port's link isn't read", got)
	}
}
