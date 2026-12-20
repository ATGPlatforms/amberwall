package takeover

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// testRESTFingerprint stands in for the certificate the reset regenerated: the
// value itself means nothing, but the job must learn it after the reset and
// pin exactly it, replacing whatever Connect had.
const testRESTFingerprint = "5f1c9a0b7e2d4c6a8b0d2f4e6a8c0e2f4a6c8e0b2d4f6a8c0e2b4d6f8a0c2e4b"

// ax3Fake is a router that answers the REST menus the job reads *after* the
// reset — step 5's reachability probe and step 6's verification. Step 1 no
// longer comes through here at all: it reads the router over the console, and
// consoleFacts is what answers it.
func ax3Fake() *routeros.Fake {
	f := routeros.NewFake()
	f.Tables["system/resource"] = []routeros.Object{{".id": "*0",
		"board-name": "hAP ax^3", "version": "7.24.1 (stable)", "architecture-name": "arm64",
		"cpu-count": "4", "total-memory": "1073741824", "free-memory": "700000000", "uptime": "1m2s"}}
	return f
}

// consoleFacts is what the fake console tells step 1 about the router: the
// three values the preflight's blockers turn on, and the interface and radio
// lists the take-over's settings are checked against (facts.go). Everything
// else the six print commands answer is fixed, and shaped exactly like the
// bench ax3's own output — internal/routeros/testdata/facts-ssh/hap-ax3 holds
// the real captures, and internal/routeros is where the parsing of them is
// proved. Here the shape matters only so much as the job reads it correctly.
//
// The fields are read on the sshtest server's own goroutine and written
// by the test that owns them — "Check again" is a test changing one between
// two Starts — so they are behind a lock rather than left to the ordering the
// SSH round trip happens to give. Same hazard restFailsAsAmberwall's comment
// names, made impossible by construction instead of by convention.
type consoleFacts struct {
	mu                                                     sync.Mutex
	board, version, deviceMode, interfaces, radios, memory string
	// prints and failing are the finder's overlay (Any MikroTik spec D2):
	// one answer per print command, ahead of the fixed six, or one read
	// made to fail with exit status 1.
	prints  map[string]string
	failing map[string]bool
}

// ax3Facts is the bench ax3 as it answers a router nothing has taken over
// (spike S1: board "hAP ax^3", RouterOS 7.24.1 stable, device-mode advanced,
// wifi-qcom with wifi1 on 5 GHz and wifi2 on 2.4 GHz).
func ax3Facts() *consoleFacts {
	return &consoleFacts{board: "hAP ax^3", version: "7.24.1 (stable)", deviceMode: "advanced",
		interfaces: ax3Interfaces, radios: ax3Radios, memory: "1024.0MiB"}
}

// ax3Interfaces is the bench ax3's interface list as /interface/print terse
// answers it: five Ethernet ports and two radios, each under the name the
// router gave it.
const ax3Interfaces = " 0 R  name=ether1 default-name=ether1 type=ether mac-address=AA:BB:CC:00:00:01\n" +
	" 1  S name=ether2 default-name=ether2 type=ether mac-address=AA:BB:CC:00:00:02\n" +
	" 2  S name=ether3 default-name=ether3 type=ether mac-address=AA:BB:CC:00:00:03\n" +
	" 3  S name=ether4 default-name=ether4 type=ether mac-address=AA:BB:CC:00:00:04\n" +
	" 4  S name=ether5 default-name=ether5 type=ether mac-address=AA:BB:CC:00:00:05\n" +
	" 5  S name=wifi1 default-name=wifi1 type=wifi mac-address=AA:BB:CC:00:00:07\n" +
	" 6  S name=wifi2 default-name=wifi2 type=wifi mac-address=AA:BB:CC:00:00:08\n"

// ax3InterfacesWithout is ax3Interfaces less one port, named as the router
// named it: a router that lacks a port its model has, for the tests of the
// take-over's check against the router (facts.go).
func ax3InterfacesWithout(port string) string {
	var out strings.Builder
	for _, line := range strings.SplitAfter(ax3Interfaces, "\n") {
		if !strings.Contains(line, " default-name="+port+" ") {
			out.WriteString(line)
		}
	}
	return out.String()
}

// ax3Radios is the bench ax3's radio list as /interface/wifi/radio/print terse
// answers it: wifi1 on 5 GHz and wifi2 on 2.4 GHz.
const ax3Radios = "0 L radio-mac=AA:BB:CC:00:00:07 countries=all interface=wifi1" +
	" bands=5ghz-a:20mhz,5ghz-ax:20mhz,20/40mhz,20/40/80mhz\n" +
	"1 L radio-mac=AA:BB:CC:00:00:08 countries=all interface=wifi2" +
	" bands=2ghz-g:20mhz,2ghz-ax:20mhz,20/40mhz\n"

// ax3RadiosWithout is ax3Radios less the radio on one interface: a router that
// lacks a radio its model has, for the tests of the check against the router.
func ax3RadiosWithout(iface string) string {
	var out strings.Builder
	for _, line := range strings.SplitAfter(ax3Radios, "\n") {
		if !strings.Contains(line, " interface="+iface+" ") {
			out.WriteString(line)
		}
	}
	return out.String()
}

// setBoard, setMemory, setVersion, setDeviceMode, setInterfaces and setRadios
// change what the router says about itself from the next preflight onwards.
func (f *consoleFacts) setBoard(v string)   { f.mu.Lock(); defer f.mu.Unlock(); f.board = v }
func (f *consoleFacts) setMemory(v string)  { f.mu.Lock(); defer f.mu.Unlock(); f.memory = v }
func (f *consoleFacts) setVersion(v string) { f.mu.Lock(); defer f.mu.Unlock(); f.version = v }
func (f *consoleFacts) setDeviceMode(v string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deviceMode = v
}
func (f *consoleFacts) setInterfaces(v string) { f.mu.Lock(); defer f.mu.Unlock(); f.interfaces = v }
func (f *consoleFacts) setRadios(v string)     { f.mu.Lock(); defer f.mu.Unlock(); f.radios = v }

// setPrint answers one additional print command from the next preflight on;
// failPrint makes one fail. RC-37's captures are files, and the finder's
// reads are prints.
func (f *consoleFacts) setPrint(cmd, out string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.prints == nil {
		f.prints = map[string]string{}
	}
	f.prints[cmd] = out
}

func (f *consoleFacts) failPrint(cmd string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failing == nil {
		f.failing = map[string]bool{}
	}
	f.failing[cmd] = true
}

// exec answers the six print commands routeros.GetFactsSSH runs, and the
// router's own addresses, and reports whether cmd was one of them. Real
// hardware sends no "name" on a radio row and suffixes each band with its
// widths (spike S1); terse output carries the running and disabled state in
// the flag column rather than as properties. The finder's overlay answers
// ahead of the fixed six, and a command failPrint named answers with exit
// status 1.
func (f *consoleFacts) exec(cmd string) (string, int, bool) {
	f.mu.Lock()
	board, version, deviceMode, interfaces, radios, memory := f.board, f.version, f.deviceMode, f.interfaces, f.radios, f.memory
	prints, failing := f.prints, f.failing
	f.mu.Unlock()
	if failing[cmd] {
		return "", 1, true
	}
	if out, ok := prints[cmd]; ok {
		return out, 0, true
	}
	switch cmd {
	case "/system/resource/print":
		return "        board-name: " + board + "\n" +
			"           version: " + version + "\n" +
			" architecture-name: arm64\n" +
			"         cpu-count: 4\n" +
			"      total-memory: " + memory + "\n" +
			"       free-memory: 655.0MiB\n" +
			"            uptime: 1m2s\n", 0, true
	case "/system/routerboard/print":
		return "            model: C53UiG+5HPaxD2HPaxD\n" +
			"    serial-number: REDACTED\n", 0, true
	case "/system/device-mode/print":
		return "       mode: " + deviceMode + "\n" +
			"    flagged: no\n", 0, true
	case "/system/package/print terse":
		return "0 name=routeros version=7.24.1\n1 name=wifi-qcom version=7.24.1\n", 0, true
	case "/interface/print terse":
		return interfaces, 0, true
	case "/interface/wifi/radio/print terse":
		return radios, 0, true
	case addressCommand:
		// A router lists its own addresses, as the factory bridge keeps them
		// until something changes them (C7).
		return lanOnlyAddresses, 0, true
	}
	return "", 0, false
}

// ax3Server is a router that answers everything the job asks over SSH: the six
// print commands step 1 reads it with, and the commands steps 2 and 3 run.
//
// The consoleFacts it hands back is live — changing a field changes what the
// *next* preflight sees, which is exactly what the wizard's "Check again" is.
func ax3Server(t *testing.T, password string) (*sshtest.Server, *consoleFacts) {
	t.Helper()
	srv := sshtest.Start(t, password)
	facts := ax3Facts()
	srv.Exec = routerConsoleExecAs(srv, facts)
	return srv, facts
}

// testJob wires a Job against a fake REST router and a real store, with an SSH
// server that answers exec but nothing destructive.
func testJob(t *testing.T, c routeros.Client, srv *sshtest.Server) (*Job, *store.Store) {
	t.Helper()
	return testJobWith(t, c, srv, nil)
}

// testJobWith is testJob with a chance to change the Config before New sees it.
func testJobWith(t *testing.T, c routeros.Client, srv *sshtest.Server, tweak func(*Config)) (*Job, *store.Store) {
	t.Helper()
	return testJobOn(t, emptyStore(t), c, srv, tweak)
}

// testJobOn is testJobWith over a store the caller already holds — the shape a
// resumed job takes, where the database outlived the process that wrote it.
// The manager is wired to that same store rather than one of its own, so the
// version step 8 records lands where the test reads it from.
func testJobOn(t *testing.T, st *store.Store, c routeros.Client, srv *sshtest.Server, tweak func(*Config)) (*Job, *store.Store) {
	t.Helper()
	mgr := reconcile.NewManager(reconcile.ManagerConfig{
		Store: st, Client: func() (routeros.Client, error) { return c, nil },
		Now: func() time.Time { return time.Date(2026, 9, 4, 10, 15, 0, 0, time.UTC) },
	})
	cfg := Config{
		Store: st, Manager: mgr,
		DialSSH: func(ctx context.Context, sc routeros.SSHConfig) (*routeros.SSH, error) {
			sc.Host = srv.Addr
			sc.HostKeyFingerprint = srv.HostKeyFingerprint
			return routeros.DialSSH(ctx, sc)
		},
		DialREST: func(routeros.RESTConfig) (routeros.Client, error) { return c, nil },
		Now:      func() time.Time { return time.Date(2026, 9, 4, 10, 15, 0, 0, time.UTC) },
		// The real DefaultHostAddress is exercised in hostaddr_test.go; here it
		// is stubbed so every other test has one fixed, WAN-side answer.
		HostIP: func(context.Context, *routeros.SSH, string) (string, error) {
			return "10.73.31.204", nil
		},
		LastSyslogAt: func() time.Time { return time.Date(2026, 9, 4, 10, 16, 0, 0, time.UTC) },
		SyslogPort:   1514,
		// The three seams step 5 and step 6 reach the world through. The
		// real RESTFingerprint is exercised against a TLS server of its own
		// in apply_test.go; the resolver and the audit are stubbed here so no
		// test in this package ever queries DNS or waits on a hardening run.
		RESTFingerprint: func(context.Context, string) (string, error) { return testRESTFingerprint, nil },
		Resolve:         func(context.Context, string, string) error { return nil },
		Audit: func(context.Context) (string, error) {
			return "17 checks passed, 0 worth fixing, 0 need fixing", nil
		},
	}
	if tweak != nil {
		tweak(&cfg)
	}
	j := New(cfg)
	j.testSSH = srv
	return j, st
}

// dialJobSSH opens one SSH connection to a sshtest server, for the tests that
// drive a package function directly rather than through the job.
func dialJobSSH(t *testing.T, srv *sshtest.Server) *routeros.SSH {
	t.Helper()
	s, err := routeros.DialSSH(context.Background(), routeros.SSHConfig{
		Host: srv.Addr, User: "admin", Password: "pw", HostKeyFingerprint: srv.HostKeyFingerprint})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// factsOf reads the facts over a session the test already holds, the way step
// 1 reads them: the finder takes the facts, not the raw answers, and this is
// where the tests get them.
func factsOf(t *testing.T, s *routeros.SSH) *routeros.Facts {
	t.Helper()
	f, err := routeros.GetFactsSSH(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// mustActive returns the one active job, failing the test when there is none.
func mustActive(t *testing.T, j *Job) store.TakeoverJob {
	t.Helper()
	job, ok, err := j.cfg.Store.Takeover.Active(context.Background())
	if err != nil || !ok {
		t.Fatalf("no active take-over job: %v %v", ok, err)
	}
	return job
}

// storedPassphrase is one SSID's real Wi-Fi password, read out of the
// database. No Status carries one, so this is the only way a test can get at
// the value it is asserting the absence of. Callers must never print it.
func storedPassphrase(t *testing.T, j *Job, key string) string {
	t.Helper()
	doc, err := intent.Load(mustActive(t, j).Intent)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range doc.Wifi.SSIDs {
		if s.Key == key {
			return s.Passphrase
		}
	}
	t.Fatalf("no SSID %q in the stored configuration", key)
	return ""
}

// routerConsoleExec answers the commands step 1 reads the router with and the
// commands steps 2 and 3 run, writing into and deleting from the server's own
// file store exactly where a router would. RouterOS prints its errors to
// stdout with a zero exit status, so this fake does too — that is the whole
// reason the dry-run is decided by its text.
//
// It is a function rather than the console itself so a test that swaps the
// handler out for a failing one can put this back.
func routerConsoleExec(srv *sshtest.Server) func(string) (string, int) {
	return routerConsoleExecAs(srv, ax3Facts())
}

// routerConsoleExecAs is routerConsoleExec over a set of facts the caller
// keeps hold of, for the tests that change what the router says about itself
// between one preflight and the next.
func routerConsoleExecAs(srv *sshtest.Server, facts *consoleFacts) func(string) (string, int) {
	return func(cmd string) (string, int) {
		if out, status, ok := facts.exec(cmd); ok {
			return out, status
		}
		switch {
		case strings.HasPrefix(cmd, "/system backup save name="):
			// The name runs to the first space: the password follows it
			// (launch-safety spec T12).
			name, _, _ := strings.Cut(strings.TrimPrefix(cmd, "/system backup save name="), " ")
			srv.SetFile(name+".backup", []byte{0x00, 0x42, 0xff})
			return "Configuration backup saved", 0
		case strings.HasPrefix(cmd, "/export terse show-sensitive file="):
			srv.SetFile(strings.TrimPrefix(cmd, "/export terse show-sensitive file=")+".rsc",
				[]byte(`/interface/wifi/security set passphrase="old-secret"`))
			return "", 0
		case strings.HasPrefix(cmd, "/import "):
			// verbose=yes echoes every line the import ran, so the output
			// carries the script's own passwords straight back (spike S3).
			// Anything that shows this text has to mask it.
			script, _ := srv.File(importedFile(cmd))
			return string(script) + DryRunSuccessText + "\n", 0
		case strings.Contains(cmd, "/system/identity"):
			// Every router answers to a name, and this one is the name the
			// preflight records and a restore later confirms against.
			return "name: home-router\n", 0
		case strings.Contains(cmd, "aw-www-ssl fp="):
			// Step 5's question: the router names the certificate its web
			// service serves, and it is the one testJob's handshake shows.
			return "aw-www-ssl fp=" + testRESTFingerprint + " name=" + CertName + "\n", 0
		case strings.HasPrefix(cmd, "/file remove"):
			// [find name="x"] is the only form Amberwall issues, and the file
			// really goes: a test asserting what was left behind is worth
			// nothing against a fake that never removes anything.
			if _, rest, ok := strings.Cut(cmd, `name="`); ok {
				if name, _, ok := strings.Cut(rest, `"`); ok {
					srv.RemoveFile(name)
				}
			}
			return "", 0
		}
		return "", 0
	}
}

// importedFile is the file-name= argument of an /import command.
func importedFile(cmd string) string {
	_, rest, ok := strings.Cut(cmd, "file-name=")
	if !ok {
		return ""
	}
	name, _, _ := strings.Cut(rest, " ")
	return name
}

// routerConsole is a router that answers steps 2 and 3. The returned func
// reports every command the job issued, in order, so a test can assert on the
// exact wording of one — the /import dry-run's argument order is load-bearing
// (spike S3) — without a second recorder.
func routerConsole(t *testing.T) (*sshtest.Server, func() []string) {
	t.Helper()
	srv := sshtest.Start(t, "pw")
	var mu sync.Mutex
	var ran []string
	inner := routerConsoleExec(srv)
	srv.Exec = func(cmd string) (string, int) {
		mu.Lock()
		ran = append(ran, cmd)
		mu.Unlock()
		return inner(cmd)
	}
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), ran...)
	}
}

// hostReads is what a router answers to the three reads that tell which side
// of it Amberwall's computer is on (launch-safety spec T0): its addresses, its
// ARP entry for the computer, and its Wi-Fi clients with the computer's MAC
// address. Each is a whole terse answer as RouterOS prints it, CR LF line ends
// and closing empty line included; "" is a router that lists nothing. failing
// ends each of the three reads with exit status 1 instead.
type hostReads struct {
	addresses, arp, wifi string
	failing              bool
}

// withHostReads answers the three reads from r, each matched by the exact
// command the router is sent, and hands every other command to inner. The
// ARP read is answered only when it asks for the address the row itself
// names — the computer's — so the finder's gateway ARP read (Any MikroTik
// spec D2) reaches the setPrint overlay instead of reading the computer's
// MAC address as the gateway's.
func withHostReads(inner func(string) (string, int), r hostReads) func(string) (string, int) {
	return func(cmd string) (string, int) {
		answer, ok := "", true
		switch {
		case cmd == "/ip/address print terse":
			answer = r.addresses
		case strings.HasPrefix(cmd, "/ip/arp print terse where address="):
			if addr := strings.TrimPrefix(cmd, "/ip/arp print terse where address="); addr != "" && addr == arpRowAddress(r.arp) {
				answer = r.arp
			} else {
				ok = false
			}
		case strings.HasPrefix(cmd, "/interface/wifi/registration-table print terse where mac-address="):
			answer = r.wifi
		default:
			ok = false
		}
		if !ok {
			return inner(cmd)
		}
		if r.failing {
			return "", 1
		}
		return answer, 0
	}
}

// arpRowAddress is the address the ARP answer's row names, "" for an answer
// that names none.
func arpRowAddress(answer string) string {
	for _, row := range routeros.ParseTerse(answer) {
		if addr := row["address"]; addr != "" {
			return addr
		}
	}
	return ""
}

// isHostRead reports whether cmd is one of the reads whose commands a test
// can pin: the three reads hostReads answers, and the bridge-host read the
// side read makes of the setPrint overlay (Any MikroTik spec D2).
func isHostRead(cmd string) bool {
	return strings.HasPrefix(cmd, "/ip/address ") || strings.HasPrefix(cmd, "/ip/arp ") ||
		strings.HasPrefix(cmd, "/interface/bridge/host ") ||
		strings.HasPrefix(cmd, "/interface/wifi/registration-table ")
}

// hostSideConsole is routerConsole for a router that also answers the three
// reads from r. The consoleFacts is live, as ax3Server's is, and the func
// reports every command the job issued, in order.
func hostSideConsole(t *testing.T, r hostReads) (*sshtest.Server, *consoleFacts, func() []string) {
	t.Helper()
	srv := sshtest.Start(t, "pw")
	facts := ax3Facts()
	var mu sync.Mutex
	var ran []string
	inner := withHostReads(routerConsoleExecAs(srv, facts), r)
	srv.Exec = func(cmd string) (string, int) {
		mu.Lock()
		ran = append(ran, cmd)
		mu.Unlock()
		return inner(cmd)
	}
	return srv, facts, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), ran...)
	}
}

// wanDownAtSignIn is a router whose internet is configured on ether1 with no
// lease yet: no active default route, and an enabled DHCP client on the port.
func wanDownAtSignIn(facts *consoleFacts) {
	facts.setPrint(routePrintCmd, "Flags: D - dynamic\n\n")
	facts.setPrint(dhcpClientCmd, "0 name=client1 interface=ether1 add-default-route=yes\n")
}

// swapAddresses answers the router's address read from an atomic value: first
// until the returned func is called, then whatever it is given. Every other
// command goes to the Exec the server answered with before. It is called after
// hostSideConsole, so the router's addresses can change between Start and
// Review or Confirm without rebuilding the server.
func swapAddresses(srv *sshtest.Server, first string) func(next string) {
	inner := srv.Exec
	var cur atomic.Value
	cur.Store(first)
	srv.Exec = func(cmd string) (string, int) {
		if cmd == addressCommand {
			return cur.Load().(string), 0
		}
		return inner(cmd)
	}
	return func(next string) { cur.Store(next) }
}

// lanOnlyAddresses is the router's factory bridge address alone: the internet
// has no address and there is no upstream yet.
const lanOnlyAddresses = "0   comment=defconf address=192.168.88.1/24 network=192.168.88.0 interface=bridge actual-interface=bridge vrf=main\r\n\r\n"

// clashingLease is lanOnlyAddresses with a lease that arrived on the internet
// port in the same range the main network uses.
const clashingLease = "0   comment=defconf address=192.168.88.1/24 network=192.168.88.0 interface=bridge actual-interface=bridge vrf=main\r\n" +
	"1 D address=192.168.88.57/24 network=192.168.88.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n"

// hostAt is a Config tweak for a test whose router sees Amberwall's computer
// at ip, in place of testJobOn's fixed 10.73.31.204.
func hostAt(ip string) func(*Config) {
	return func(c *Config) {
		c.HostIP = func(context.Context, *routeros.SSH, string) (string, error) { return ip, nil }
	}
}

// customLAN is the launch-safety spec's T1 router: its own network is
// 10.10.0.0/24, at 10.10.0.1, its internet port is on 198.51.100.0/24, and
// Amberwall's computer is on its own network at 10.10.0.50, by cable. Tests
// that use it pass hostAt("10.10.0.50").
var customLAN = hostReads{
	addresses: "0 address=10.10.0.1/24 network=10.10.0.0 interface=bridge actual-interface=bridge vrf=main\r\n" +
		"1 D address=198.51.100.2/24 network=198.51.100.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n",
	arp: "0 DC address=10.10.0.50 mac-address=AA:BB:CC:DD:EE:50 interface=bridge published=no status=reachable vrf=main\r\n\r\n",
}

// warningsOf is the warnings in st, as JSON carries them.
func warningsOf(t *testing.T, st Status) []Problem {
	t.Helper()
	body, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Warnings []Problem `json:"warnings"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	return got.Warnings
}

// reviewWarningsOf is the warnings in Review's answer, as JSON carries them.
func reviewWarningsOf(t *testing.T, res ReviewResult) []string {
	t.Helper()
	body, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Warnings []string `json:"warnings"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	return got.Warnings
}

// sideFacts is preflight facts that say only which side of the router
// Amberwall's computer is on (launch-safety spec T0); "" is a side preflight
// could not read.
func sideFacts(t *testing.T, side string) []byte {
	t.Helper()
	facts, err := json.Marshal(Preflight{Host: HostSide{Side: side}})
	if err != nil {
		t.Fatal(err)
	}
	return facts
}

// onSide records in the latest job's preflight facts that Amberwall's
// computer is on the given side of the router and keeps every other fact. An
// unknown side looks for the router at the gateway first (launch-safety spec
// T1).
func onSide(t *testing.T, st *store.Store, side string) {
	t.Helper()
	job := jobIn(t, st)
	pf, _ := preflightOf(&job)
	pf.Host.Side = side
	facts, err := json.Marshal(pf)
	if err != nil {
		t.Fatal(err)
	}
	job.Facts = facts
	if _, err := st.Takeover.Put(context.Background(), job); err != nil {
		t.Fatal(err)
	}
}

// adminWasOn records in the latest job's preflight facts that the router's
// admin user was switched on before the take-over, as a preflight that read
// it would have, and keeps every other fact. routerConsole answers no admin
// read, so every job it preflighted reads as one whose admin was already off,
// and classify never calls such a job unchecked (launch-safety spec T1).
func adminWasOn(t *testing.T, st *store.Store) {
	t.Helper()
	job := jobIn(t, st)
	pf, _ := preflightOf(&job)
	pf.AdminOffBefore = false
	facts, err := json.Marshal(pf)
	if err != nil {
		t.Fatal(err)
	}
	job.Facts = facts
	if _, err := st.Takeover.Put(context.Background(), job); err != nil {
		t.Fatal(err)
	}
}

// silentDial is a dial to an address where nothing answers: it fails as a
// probe's bound running out does, with no refusal.
func silentDial(context.Context, routeros.SSHConfig) (*routeros.SSH, error) {
	return nil, &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}
}

// silentAt is a Config tweak for a router looked for at host that says
// nothing there (silentDial). Every other dial goes where it went. A test that
// holds a Job whose own goroutine is not running may apply it to j.cfg.
func silentAt(host string) func(*Config) {
	return func(c *Config) {
		dial := c.DialSSH
		c.DialSSH = func(ctx context.Context, sc routeros.SSHConfig) (*routeros.SSH, error) {
			if sc.Host == host {
				return silentDial(ctx, sc)
			}
			return dial(ctx, sc)
		}
	}
}

// routerCapture is one file of captured console output from
// internal/routeros/testdata/facts-ssh, byte for byte: RC-1's captures from
// a fresh CHR are in chr/, the CHR the take-over left in chr-managed/, and
// the answers nobody has captured yet in synthetic/.
func routerCapture(t *testing.T, name string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", "routeros", "testdata", "facts-ssh", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// reviewedJob is a job that has been through steps 1 to 3: preflighted,
// snapshotted, rendered, uploaded, and dry-run clean.
func reviewedJob(t *testing.T) (*Job, *sshtest.Server, ReviewResult) {
	t.Helper()
	j, srv, _, res := reviewedJobParts(t, nil)
	return j, srv, res
}

// reviewedJobParts is reviewedJob with a chance to change the Config first and
// the command reporter handed back, for the tests that assert on either.
func reviewedJobParts(t *testing.T, tweak func(*Config)) (*Job, *sshtest.Server, func() []string, ReviewResult) {
	t.Helper()
	ctx := context.Background()
	srv, ran := routerConsole(t)
	// takenOverFake, not ax3Fake: a reviewed job is one Confirm away from
	// running every step against this same router, and it answers the
	// preflight either way.
	j, _ := testJobWith(t, takenOverFake(), srv, tweak)
	startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	res, err := j.Review(ctx, "ajay", "")
	if err != nil {
		t.Fatal(err)
	}
	return j, srv, ran, res
}

// reviewedJobEditing is reviewedJobParts with the REST router and an optional
// edit to the settings made after Start and before Review, as the wizard's
// forms would.
func reviewedJobEditing(t *testing.T, f *routeros.Fake, edit func(*intent.Document)) (*Job, *sshtest.Server) {
	t.Helper()
	ctx := context.Background()
	srv, _ := routerConsole(t)
	j, _ := testJob(t, f, srv)
	startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if edit != nil {
		saveUnchecked(t, j, edit)
	}
	if _, err := j.Review(ctx, "ajay", ""); err != nil {
		t.Fatal(err)
	}
	return j, srv
}

// testCountry and testTimezone are the country and the time zone the
// household in these tests chooses (launch-safety spec T9). They are the two
// Defaults chose for every router before the household was asked, so every
// script these tests render is the one it was.
const (
	testCountry  = "United Kingdom"
	testTimezone = "Europe/London"
)

// choosePlace is the household's answer to the two questions the wizard asks
// of every set-up: testTimezone for the router, and testCountry for every
// radio it has.
func choosePlace(d *intent.Document) {
	d.Router.Timezone = testTimezone
	for band, r := range d.Wifi.Radios {
		r.Country = testCountry
		d.Wifi.Radios[band] = r
	}
}

// guestWifiOff is the wizard's unticked "Turn on guest Wi-Fi": the guest
// network's SSID is saved switched off.
func guestWifiOff(doc *intent.Document) {
	off := false
	for i := range doc.Wifi.SSIDs {
		if doc.Wifi.SSIDs[i].Key == "guest" {
			doc.Wifi.SSIDs[i].Enabled = &off
		}
	}
}

// startPlaced is Start as a household gets past the first screen: step 1, then
// the country and the time zone Defaults leaves empty (launch-safety spec T9)
// chosen in the settings the job holds, and nothing else. They go straight
// into the store, as saveUnchecked writes, so the job stays at its first
// screen holding the settings Start offered with those two chosen. A test of
// Review or PutIntent then meets its own refusal, or none, and never the
// strict tier's time-zone-required or country-required. The Status is
// Start's, with those settings in it, in clear, as Start shows them.
func startPlaced(t *testing.T, j *Job, req StartRequest) Status {
	t.Helper()
	st, err := j.Start(context.Background(), "ajay", req)
	if err != nil {
		t.Fatal(err)
	}
	if st.Intent == "" {
		t.Fatalf("Start offered no settings to choose a country and a time zone in: %+v", st.Facts)
	}
	saveUnchecked(t, j, choosePlace)
	doc, err := intent.Load([]byte(st.Intent))
	if err != nil {
		t.Fatal(err)
	}
	choosePlace(doc)
	y, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	st.Intent = string(y)
	return st
}

// mustSSHTest returns the sshtest server a job was wired against. testJob and
// its variants stash it on the Job — as an any, so sshtest's testing import
// stays out of the production binary — so a test that only holds the Job can
// still inspect the router's file store.
func mustSSHTest(t *testing.T, j *Job) *sshtest.Server {
	t.Helper()
	srv, ok := j.testSSH.(*sshtest.Server)
	if !ok {
		t.Fatal("this job was not built by testJob")
	}
	return srv
}

// takenOverFake is the ax3 answering as a router the take-over has just
// configured: everything ax3Fake answers for the preflight, plus the rows step
// 6 reads — an address handout that is up, an address on the internet port and
// both Wi-Fi interfaces enabled. One fake serves the whole job because one
// router does: a test that runs a take-over end to end preflights and verifies
// against the same device.
func takenOverFake() *routeros.Fake {
	f := ax3Fake()
	f.Tables["ip/dhcp-server"] = []routeros.Object{{".id": "*d1", "name": "aw-dhcp-main", "disabled": "false"}}
	f.Tables["ip/address"] = []routeros.Object{{".id": "*a1", "interface": "ether1", "address": "10.73.31.114/24"}}
	f.Tables["interface/wifi"] = wifiRows(map[string]string{"running": "true", "disabled": "false"})
	return f
}

// wifiOf renders the job's settings the way a take-over does, and returns the
// /interface/wifi rows the rendered settings leave on the air and the rows a
// router running the set would print for them.
func wifiOf(t *testing.T, j *Job, job store.TakeoverJob) (onAir []string, rows []routeros.Object) {
	t.Helper()
	doc, set, _, err := j.renderFor(&job, renderedCreds{
		ServicePassword: "aw-test-password", AdminPassword: "admin-test-password",
	})
	if err != nil {
		t.Fatal(err)
	}
	onAir = reconcile.ProbeSpecFor(doc, set, nil).WifiInterfaces
	i := 0
	for _, o := range set.Objects {
		if o.Menu != "/interface/wifi" {
			continue
		}
		name := o.Target
		if o.Op == "add" {
			name = o.Props["name"]
		}
		disabled := "false"
		if o.Props["disabled"] == "yes" {
			disabled = "true"
		}
		running := "true"
		if disabled == "true" {
			running = "false"
		}
		rows = append(rows, routeros.Object{
			".id": "*w" + strconv.Itoa(i), "name": name, "disabled": disabled, "running": running,
		})
		i++
	}
	return onAir, rows
}

// renderedWifi is wifiOf for a fresh ax3 job, with an optional edit to the
// default settings first.
func renderedWifi(t *testing.T, edit func(*intent.Document)) (onAir []string, rows []routeros.Object) {
	t.Helper()
	srv, _ := routerConsole(t)
	j, _ := testJob(t, takenOverFake(), srv)
	if _, err := j.Start(context.Background(), "ajay",
		StartRequest{Host: srv.Addr, User: "admin", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		saveUnchecked(t, j, edit)
	}
	return wifiOf(t, j, mustActive(t, j))
}

// radio5gOff switches the 5 GHz radio off.
func radio5gOff(doc *intent.Document) {
	r := doc.Wifi.Radios["5g"]
	r.Enabled = false
	doc.Wifi.Radios["5g"] = r
}

// band5gUnused leaves every network on the 2.4 GHz band, so no network uses
// the 5 GHz one.
func band5gUnused(doc *intent.Document) {
	for i := range doc.Wifi.SSIDs {
		doc.Wifi.SSIDs[i].Bands = []string{"2g"}
	}
}

// everyNetworkOff switches every Wi-Fi network off.
func everyNetworkOff(doc *intent.Document) {
	for i := range doc.Wifi.SSIDs {
		off := false
		doc.Wifi.SSIDs[i].Enabled = &off
	}
}

// wifiRows builds both radios and the guest network's row on each, with the
// same flags, so one test can break one flag across the whole radio set. The
// order is the render's; TestWifiRowsAreTheRowsTheDefaultSettingsRender pins it.
func wifiRows(flags map[string]string) []routeros.Object {
	rows := []routeros.Object{}
	for i, name := range []string{"wifi2", "wifi1", "wifi2-guest", "wifi1-guest"} {
		row := routeros.Object{".id": "*w" + strconv.Itoa(i), "name": name}
		for k, v := range flags {
			row[k] = v
		}
		rows = append(rows, row)
	}
	return rows
}

// afterResetConsole is the console of a router the script fully applied: the
// rendered identity, both users with admin disabled, an empty script log and
// an export to record. It keeps routerConsoleExec's file behaviour, so the
// /file remove step 7 issues really removes the file the test then looks for.
//
// The admin read classify makes (launch-safety spec T1) is answered as RC-1
// captured it on the CHR the take-over left, byte for byte: terse output,
// the disabled flag X in the flag column, CR LF line ends.
func afterResetConsole(srv *sshtest.Server) func(string) (string, int) {
	inner := routerConsoleExec(srv)
	return func(cmd string) (string, int) {
		switch {
		case cmd == adminCommand:
			return "0 X comment=system default user name=admin group=full " +
				"inactivity-timeout=10m inactivity-policy=none address=\r\n\r\n", 0
		case strings.Contains(cmd, "/system/identity"):
			return "name: amberwall-router\n", 0
		case strings.HasPrefix(cmd, "/export terse show-sensitive") && !strings.Contains(cmd, "file="):
			// Step 8's snapshot of the configuration the router ended up
			// with. Nothing in it is secret: the assertion is that it was
			// captured at all.
			return "# model = C53UiG+5HPaxD2HPaxD\n/system identity set name=amberwall-router\n", 0
		case strings.Contains(cmd, "/user/print") || strings.Contains(cmd, "/user print"):
			return "0 name=\"amberwall\" group=full\n1 X name=\"admin\" group=full\n", 0
		case strings.Contains(cmd, "/log print"):
			return "", 0
		}
		return inner(cmd)
	}
}

// reviewedJobWith is reviewedJob with a chance to change the Config first, for
// the tests that count a collector pause or move Amberwall's own address.
func reviewedJobWith(t *testing.T, tweak func(*Config)) (*Job, *sshtest.Server, ReviewResult) {
	t.Helper()
	j, srv, _, res := reviewedJobParts(t, tweak)
	return j, srv, res
}

// lastJob is the most recent job row, finished or not. A job that has ended is
// no longer active, and what it left behind — its state, its classification
// and whether it still holds credentials — is exactly what these tests read.
func lastJob(t *testing.T, j *Job) store.TakeoverJob {
	t.Helper()
	job, ok, err := j.cfg.Store.Takeover.Latest(context.Background())
	if err != nil || !ok {
		t.Fatalf("no take-over job: %v %v", ok, err)
	}
	return job
}

// currentID is the id the wizard would have on screen: the id j.current reads,
// or 0 when there is no current set-up. It fails the test on a read error so a
// call that names its set-up can pass it straight in.
func currentID(t *testing.T, j *Job) int64 {
	t.Helper()
	job, ok, err := j.current(context.Background())
	if err != nil {
		t.Fatalf("reading the current set-up: %v", err)
	}
	if !ok {
		return 0
	}
	return job.ID
}

// waitUntil polls cond until it holds, failing with what if it never does.
// Everything from Confirm onwards runs in the job's own goroutine, so every
// assertion about a finished job has to wait for one.
func waitUntil(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting until %s", timeout, what)
}

// waitForState waits for the job to reach one state, and says which one it
// reached (and what it last said) when it does not.
func waitForState(t *testing.T, j *Job, want State, timeout time.Duration) Status {
	t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(timeout)
	var st Status
	for time.Now().Before(deadline) {
		var err error
		if st, err = j.Status(ctx); err != nil {
			t.Fatal(err)
		}
		if st.State == want {
			return st
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("the set-up reached %s at step %s (%q), want %s", st.State, st.Step, lastMessage(st), want)
	return st
}

// lastMessage is the last thing the job said, so a missed state names what
// went wrong rather than only which state was missed. Every message a step
// records is either this package's own words or a router message fail has
// already masked, so none of them carries a secret.
func lastMessage(st Status) string {
	if len(st.Messages) == 0 {
		return ""
	}
	return st.Messages[len(st.Messages)-1].Message
}

// stepsSeen is the last status each step reported on the event stream.
func stepsSeen(msgs []Progress) map[Step]string {
	out := map[Step]string{}
	for _, p := range msgs {
		out[p.Step] = p.Status
	}
	return out
}

// advancingClock reads a step later every time it is called, for the tests
// that need one moment in a job to be distinguishable from the next. A frozen
// clock cannot tell "when the reset went out" from "when the row was last
// written", which is the whole of what one of them is asserting.
func advancingClock(base time.Time, step time.Duration) func() time.Time {
	var n atomic.Int64
	return func() time.Time { return base.Add(time.Duration(n.Add(1)-1) * step) }
}

// handClock is a clock the test moves by hand, for the tests of a review's
// expiry (launch-safety spec T3). It starts where testJob's clock stands,
// 2026-09-04 10:15 UTC, and reads the same until it is moved.
type handClock struct{ moved atomic.Int64 }

func (c *handClock) now() time.Time {
	return time.Date(2026, 9, 4, 10, 15, 0, 0, time.UTC).Add(time.Duration(c.moved.Load()))
}

// move puts the clock d later.
func (c *handClock) move(d time.Duration) { c.moved.Add(int64(d)) }

// shrinkProbeTimeout bounds one probe, for the tests that stall one.
func shrinkProbeTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	old := ProbeTimeout
	ProbeTimeout = d
	t.Cleanup(func() { ProbeTimeout = old })
}

// shrinkReconnect makes the five-minute reconnect window and Put back's
// ten-minute restore window a few milliseconds, for the tests that wait them
// out. ReconnectWait, RestoreWait and ProbeInterval are package variables for
// exactly this (plan decision P18), and no test in this package runs in
// parallel, so changing them for one test changes nothing for another.
func shrinkReconnect(t *testing.T, wait, interval time.Duration) {
	t.Helper()
	oldWait, oldRestore, oldInterval := ReconnectWait, RestoreWait, ProbeInterval
	ReconnectWait, RestoreWait, ProbeInterval = wait, wait, interval
	t.Cleanup(func() { ReconnectWait, RestoreWait, ProbeInterval = oldWait, oldRestore, oldInterval })
}

// shrinkRestore makes Put back's ten-minute restore window a few milliseconds,
// for the tests that wait it out, leaving ReconnectWait and ProbeInterval
// alone.
func shrinkRestore(t *testing.T, wait time.Duration) {
	t.Helper()
	old := RestoreWait
	RestoreWait = wait
	t.Cleanup(func() { RestoreWait = old })
}

// shrinkAddressWait makes check 3's sixty-second wait for an internet address
// (WANAddressWait) and the gap between its reads (ProbeInterval) a few
// milliseconds, for the tests whose router never shows one. Both are package
// variables for this (plan decision P18), as shrinkReconnect's are.
func shrinkAddressWait(t *testing.T, wait, interval time.Duration) {
	t.Helper()
	oldWait, oldInterval := WANAddressWait, ProbeInterval
	WANAddressWait, ProbeInterval = wait, interval
	t.Cleanup(func() { WANAddressWait, ProbeInterval = oldWait, oldInterval })
}

func drain(j *Job) []Progress {
	var out []Progress
	for {
		select {
		case ev := <-j.Events():
			if p, ok := ev.Data.(Progress); ok {
				out = append(out, p)
			}
		default:
			return out
		}
	}
}

// partialTakeoverConsole is the bench's own failure mode (spike S3, first
// apply): the script stopped part-way, so the router is networked, firewalled
// and answering SSH, its log says exactly where it stopped, and the rendered
// service user exists because the script got as far as creating it.
func partialTakeoverConsole(srv *sshtest.Server) func(string) (string, int) {
	inner := routerConsoleExec(srv)
	return func(cmd string) (string, int) {
		switch {
		case strings.Contains(cmd, "/log print"):
			return "22:04:31 system,error,critical error while running run-after-reset script: \n" +
				"22:04:31 system,error,critical failure: invalid private key " +
				"(/interface/wireguard/add; line 134)\n", 0
		case strings.Contains(cmd, "/user/print") || strings.Contains(cmd, "/user print"):
			return "0 name=\"amberwall\" group=full\n1 name=\"admin\" group=full\n", 0
		case strings.Contains(cmd, "/system/identity"):
			return "name: amberwall-router\n", 0
		}
		return inner(cmd)
	}
}

// factoryDefaultsConsole is a router the reset cleared and the script never
// touched: the stock identity, only the admin user, and nothing in the log.
func factoryDefaultsConsole() func(string) (string, int) {
	return func(cmd string) (string, int) {
		switch {
		case strings.Contains(cmd, "/log print"):
			return "", 0
		case strings.Contains(cmd, "/user/print") || strings.Contains(cmd, "/user print"):
			return "0 name=\"admin\" group=full\n", 0
		case strings.Contains(cmd, "/system/identity"):
			return "name: " + stockIdentity + "\n", 0
		case cmd == addressCommand:
			// The reset left the factory bridge address in place.
			return lanOnlyAddresses, 0
		}
		return "", 0
	}
}

// restFailsAsAmberwall makes every REST call as the service user fail the way
// a router whose script never created that user does: 401 on everything. It is
// a Config tweak rather than something a test assigns to a job it has already
// started, because the job's own goroutine reads these seams and swapping one
// under it is a data race.
//
// Only the service user is refused, which is who step 5 dials as. Nothing
// before the reset dials REST at all — step 1 reads the router over the
// console — so this is the first REST call a take-over makes, and refusing it
// is the whole of the failure being modelled.
func restFailsAsAmberwall(c *Config) {
	inner := c.DialREST
	c.DialREST = func(rc routeros.RESTConfig) (routeros.Client, error) {
		if rc.User == serviceUser {
			return nil, &routeros.Error{Status: 401, Message: "Unauthorized"}
		}
		return inner(rc)
	}
}

// failedTakeover runs a take-over that ends partial and waits for the job's
// own goroutine to finish, so what it hands back is a job nothing is still
// writing to: the starting point for the three recoveries a partial job offers.
func failedTakeover(t *testing.T) (*Job, *sshtest.Server, ReviewResult) {
	t.Helper()
	shrinkReconnect(t, 200*time.Millisecond, 20*time.Millisecond)
	j, srv, res := reviewedJobWith(t, restFailsAsAmberwall)
	srv.Exec = partialTakeoverConsole(srv)
	if err := j.Confirm(context.Background(), "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	waitForFinish(t, j, StateFailed)
	return j, srv, res
}

// waitForFinish waits for a job to reach a terminal state *and* for the
// goroutine that took it there to let the apply lock go, which finish does
// last of all. Every test that changes a seam on a finished job waits here
// first: the state is written before finish runs, so waitForState alone can
// hand back a job whose own goroutine is still working.
func waitForFinish(t *testing.T, j *Job, want State) Status {
	t.Helper()
	st := waitForState(t, j, want, 10*time.Second)
	waitUntil(t, 5*time.Second, "the job lets the apply lock go",
		func() bool { return !j.cfg.Manager.ApplyState().Running })
	return st
}

// mustSnapshot returns the latest job's stored before-Amberwall copy.
func mustSnapshot(t *testing.T, j *Job) store.TakeoverSnapshot {
	t.Helper()
	snap, ok, err := j.cfg.Store.Takeover.Snapshot(context.Background(), lastJob(t, j).ID)
	if err != nil || !ok {
		t.Fatalf("no snapshot for the take-over job: %v %v", ok, err)
	}
	return snap
}

// putBackWhen makes the fake router behave the way a real one does when the
// backup takes: it accepts the load command, reboots, and comes back running
// what it had before Amberwall — the identity the preflight recorded, no
// amberwall user, and the admin password the user typed. Until then it answers
// with partialTakeoverConsole, and from the moment the router is back with
// routerConsoleExec.
//
// On a command starting /system/backup load it calls loaded() once for the
// load and keeps the check that returns, answering ("", 0). Before each later
// command it asks the check, passing the command; the first yes is sticky, so
// the router stays back and that same command is answered by the restored
// console. Its state is safe for concurrent Exec calls: probes arrive on SSH
// sessions of their own.
//
// putBack, putBackAfter and putBackAfterReads are its three uses.
func putBackWhen(srv *sshtest.Server, loaded func() func(cmd string) bool) {
	broken, was := partialTakeoverConsole(srv), routerConsoleExec(srv)
	var mu sync.Mutex
	var check func(cmd string) bool
	restored := false
	srv.Exec = func(cmd string) (string, int) {
		mu.Lock()
		if strings.HasPrefix(cmd, "/system/backup load") {
			check = loaded()
			mu.Unlock()
			return "", 0
		}
		if !restored && check != nil && check(cmd) {
			restored = true
		}
		back := restored
		mu.Unlock()
		if back {
			return was(cmd)
		}
		return broken(cmd)
	}
}

// putBack is putBackWhen with a check that always says yes: the router is back
// before its next command.
func putBack(srv *sshtest.Server) {
	putBackWhen(srv, func() func(cmd string) bool {
		return func(string) bool { return true }
	})
}

// putBackAfter is putBack except the router answers as its old self only d
// after the load command, for the tests about a router that takes its time
// coming back.
func putBackAfter(srv *sshtest.Server, d time.Duration) {
	putBackWhen(srv, func() func(cmd string) bool {
		loadAt := time.Now()
		return func(string) bool { return time.Since(loadAt) >= d }
	})
}

// putBackAfterReads is putBack except the router comes back after n identity
// reads following the load rather than on a timer. The check counts the
// commands carrying identityCommand atomically and says yes from the (n+1)th
// read on; that read, and every command after it, is answered as restored.
func putBackAfterReads(srv *sshtest.Server, n int) {
	putBackWhen(srv, func() func(cmd string) bool {
		var reads atomic.Int32
		return func(cmd string) bool {
			if !strings.Contains(cmd, identityCommand) {
				return false
			}
			return int(reads.Add(1)) > n
		}
	})
}

// emptyStore is a store with no take-over job in it.
func emptyStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// storeWithJob is a store holding one job at the given step, with the intent,
// the rendered set and — from the render step onwards — the sealed credentials
// Review would have written. That last part is the whole fixture: it is what a
// resumed process finds, and what lets it finish.
//
// The router's address and login are columns too (RouterHost, RouterUser),
// because that is where a resumed job has to go looking: this host is on
// 10.73.31.204, outside the network the take-over builds, so the router keeps
// the lease it had rather than moving to the gateway.
//
// Nothing here writes the typed admin password: the point of the tests that
// use it is that it was never persisted at all.
//
// The intent holds a country and a time zone, the household's choice, as
// every intent that got past Review does (launch-safety spec T9).
func storeWithJob(t *testing.T, step Step, state State) *store.Store {
	t.Helper()
	ctx := context.Background()
	st := emptyStore(t)
	doc := intent.Defaults(intent.DefaultsInput{Hardware: intent.Hardware{Board: "hAP ax^3",
		Ports:  []string{"ether1", "ether2"},
		Radios: map[string]intent.HardwareRadio{"5g": {Interface: "wifi1", Band: "5ghz-ax"}}},
		WANInterface: "ether1", Guest: true,
		Country: testCountry, Timezone: testTimezone})
	raw, err := doc.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	set, err := render.Render(doc, render.Params{HostIP: "10.73.31.204", SyslogPort: 1514,
		AmberwallPassword: "service-password", AdminPassword: "admin-password",
		SSHPublicKeyFile: SSHPublicKeyName, CertName: CertName})
	if err != nil {
		t.Fatal(err)
	}
	rendered, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	job := store.TakeoverJob{
		State: string(state), Step: string(step), StartedAt: time.Now(), UpdatedAt: time.Now(),
		HostIP: "10.73.31.204", Gateway: mainGateway(doc),
		RouterHost: "10.73.31.114", RouterUser: "admin",
		RouterBackup: "aw-before-20260904-101500", Intent: raw, Rendered: rendered, User: "ajay",
	}
	switch step {
	case StepPreflight, StepSnapshot:
		// Review has not run, so there is nothing sealed yet.
	default:
		creds, err := generateCreds()
		if err != nil {
			t.Fatal(err)
		}
		job.Creds = creds
	}
	if _, err := st.Takeover.Put(ctx, job); err != nil {
		t.Fatal(err)
	}
	return st
}

// storeWithUncheckedJob is storeWithJob for a take-over that stopped at verify
// on a router that ran every line of the script: failed, unchecked, and its
// sentence the check that failed. It is where "Finish setting up" starts
// (launch-safety spec T1).
func storeWithUncheckedJob(t *testing.T) *store.Store {
	t.Helper()
	st := storeWithJob(t, StepVerify, StateFailed)
	job := jobIn(t, st)
	job.Classification, job.Error = string(ClassUnchecked), "addresses are being handed out"
	if _, err := st.Takeover.Put(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	return st
}

// jobIn reads the one job back out of a store, for the tests that check what a
// resume left behind.
func jobIn(t *testing.T, st *store.Store) store.TakeoverJob {
	t.Helper()
	job, ok, err := st.Takeover.Latest(context.Background())
	if err != nil || !ok {
		t.Fatalf("no take-over job in this store: %v %v", ok, err)
	}
	return job
}

// jobPublicKeyBefore captures the sealed public key before a resume clears it,
// so a test can assert the key that was actually offered was that one.
func jobPublicKeyBefore(t *testing.T, st *store.Store) string {
	t.Helper()
	return jobIn(t, st).Creds.SSHPublicKey
}

// jobOver builds a Job over an existing store, the way serve does at startup:
// no admin password in memory, because the process that had it is gone. The
// generated credentials are in the store, which is the point.
func jobOver(t *testing.T, st *store.Store) *Job {
	t.Helper()
	srv, _ := routerConsole(t)
	srv.Exec = afterResetConsole(srv)
	return jobOverWithSSH(t, st, srv)
}

// jobOverWithSSH is jobOver with a caller-supplied router.
func jobOverWithSSH(t *testing.T, st *store.Store, srv *sshtest.Server) *Job {
	t.Helper()
	j, _ := testJobOn(t, st, afterResetFake(), srv, nil)
	return j
}

// afterResetFake is the REST half of a router the take-over configured: the
// same tables step 6 reads on a router that verified.
func afterResetFake() *routeros.Fake { return takenOverFake() }

// blackholeConsole is a router that has stopped answering the way a real one
// can: the TCP flow is still open and the session is still there, but the
// commands matching hang never produce a byte and never end. Everything else
// answers as inner does.
//
// This is the shape of failure that strands a goroutine: SSH.ExecRaw returns
// only when the session ends or its context is done, so a read handed an
// uncancellable context here never comes back. The blocked handlers are
// released at the end of the test so the server's own goroutines can go.
func blackholeConsole(t *testing.T, inner func(string) (string, int),
	hang func(string) bool) func(string) (string, int) {

	t.Helper()
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	return func(cmd string) (string, int) {
		if hang(cmd) {
			<-done
			return "", 0
		}
		return inner(cmd)
	}
}
