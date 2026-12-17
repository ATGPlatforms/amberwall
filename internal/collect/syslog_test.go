package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// Real RouterOS 7.24.1 output, sanitised, from the Phase 0 captures (spike S7,
// the sanitised samples). These lines are the specification:
// every regex guessed without them turned out to match nothing real.
func TestClassifyRealLines(t *testing.T) {
	cases := []struct{ msg, class, event string }{
		// account — the exact payload captured with recvfrom during S7
		{"user amberwall logged in from 10.73.31.204 via ssh", "account", "router_login"},
		{"user admin logged in from 192.168.88.254 via winbox", "account", "router_login"},
		{"user amberwall logged out from 10.73.31.204 via ssh", "account", "router_logout"},
		{"login failure for user admin from 203.0.113.7 via ssh", "account", "router_login_failure"},
		// system
		{"system started", "system", "router_started"},
		{"router rebooted", "system", "router_started"},
		// dns — now classified (Task 11); still stored raw until Task 13 gives
		// it an owner (Event stays empty)
		{"query from 192.168.88.254: #1657 versioncheck-bg.addons.mozilla.org. A", "dns", ""},
		// firewall — the spike's own captured line (Task 10); no event,
		// because a blocked connection is a row in its own table.
		{"aw-threat:dshield:out: prerouting: in:bridge out:(unknown 0), connection-state:invalid src-mac AA:BB:CC:00:00:01, proto TCP (SYN), 192.168.88.254:59007->198.51.100.7:80, len 64", "firewall", ""},
		// other topics stay unclassified and are stored raw for M3
		{"AA:BB:CC:00:00:01@wifi1(MyHome) connected, signal strength -71", "", ""},
		{"aw-dhcp-main assigned 192.168.88.120 for AA:BB:CC:DD:EE:FF iphone", "", ""},
	}
	for _, c := range cases {
		class, event := Classify(c.msg)
		if class != c.class || event != c.event {
			t.Errorf("Classify(%q) = %q/%q, want %q/%q", c.msg, class, event, c.class, c.event)
		}
	}
}

func TestParseBSDFraming(t *testing.T) {
	now := time.Date(2026, 8, 28, 22, 35, 5, 0, time.UTC)
	line, ok := ParseSyslog("<30>Aug 28 22:35:01 home-router user amberwall logged in from 10.73.31.204 via ssh", now)
	if !ok {
		t.Fatal("a real captured line must parse")
	}
	if line.Facility != 3 || line.Severity != 6 {
		t.Errorf("facility/severity = %d/%d, want daemon/info (PRI 30 = 3*8+6)", line.Facility, line.Severity)
	}
	if line.Host != "home-router" {
		t.Errorf("host = %q", line.Host)
	}
	if line.Class != "account" || line.Event != "router_login" {
		t.Errorf("class/event = %q/%q", line.Class, line.Event)
	}
	if line.User != "amberwall" || line.From != "10.73.31.204" || line.Service != "ssh" {
		t.Errorf("fields = %+v", line)
	}
	// The header's time is read and thrown away: a line is dated when it
	// arrives (launch-safety spec S2).
	if !line.At.Equal(now) {
		t.Errorf("at = %v, want the arrival time %v, not the header's", line.At, now)
	}
	// a bare message with no PRI or timestamp still parses, dated now
	bare, ok := ParseSyslog("system started", now)
	if !ok || bare.Message != "system started" || !bare.At.Equal(now) {
		t.Errorf("bare line = %+v %v", bare, ok)
	}
}

// TestParsePRIAbove191IsTreatedAsNoPRI covers fix round 1, item 5: RFC 3164
// caps PRI at facility 23 * 8 + severity 7 = 191, so a header claiming a
// higher PRI is not really a PRI at all — treating it as one produces a
// nonsense facility/severity. The whole line, header included, is kept
// verbatim as the message instead, exactly like a bare line with no framing.
func TestParsePRIAbove191IsTreatedAsNoPRI(t *testing.T) {
	now := time.Date(2026, 8, 28, 22, 35, 5, 0, time.UTC)
	raw := "<999>Aug 28 22:35:01 home-router system started"
	line, ok := ParseSyslog(raw, now)
	if !ok {
		t.Fatal("a line with an out-of-range PRI must still parse, as a bare message")
	}
	if line.Facility != 0 || line.Severity != 0 {
		t.Errorf("facility/severity = %d/%d, want 0/0 for an invalid PRI", line.Facility, line.Severity)
	}
	if line.Host != "" {
		t.Errorf("host = %q, want none extracted from a header that was never valid", line.Host)
	}
	if line.Message != raw {
		t.Errorf("message = %q, want the whole raw line kept verbatim: %q", line.Message, raw)
	}
	if !line.At.Equal(now) {
		t.Errorf("at = %v, want now (%v): no valid timestamp was extracted", line.At, now)
	}
}

func TestParseCEFFraming(t *testing.T) {
	now := time.Now()
	line, ok := ParseSyslog(`CEF:0|Mikrotik|RouterOS|7.24.1|account|user amberwall logged in from 10.73.31.204 via ssh|6|`, now)
	if !ok {
		t.Fatal("CEF must parse")
	}
	if line.Message != "user amberwall logged in from 10.73.31.204 via ssh" || line.Class != "account" {
		t.Errorf("cef = %+v", line)
	}
	if line.Severity != 6 {
		t.Errorf("severity = %d", line.Severity)
	}
}

// TestParseSyslogDatesEveryLineByItsArrival is launch-safety spec S2's third
// change. The header still gives the host, the facility and the severity, but
// its time is never read: a router in another zone, a header from the future,
// the turn of the year and a day that does not exist all give the moment the
// line arrived.
func TestParseSyslogDatesEveryLineByItsArrival(t *testing.T) {
	cases := []struct {
		name, raw, message string
		now                time.Time
	}{
		{"a header four hours behind", "<30>Sep 10 10:00:00 home-router user amberwall logged in from 10.73.31.204 via ssh",
			"user amberwall logged in from 10.73.31.204 via ssh", time.Date(2026, 9, 10, 14, 0, 0, 0, time.UTC)},
		{"a header from the future", "<30>Dec 25 23:59:59 home-router system started",
			"system started", time.Date(2026, 9, 10, 14, 0, 0, 0, time.UTC)},
		{"Dec 31 received on 1 January", "<30>Dec 31 23:59:59 home-router system started",
			"system started", time.Date(2027, 1, 1, 0, 0, 1, 0, time.UTC)},
		{"day 99", "<30>Aug 99 22:35:01 home-router system started",
			"system started", time.Date(2026, 9, 10, 14, 0, 0, 0, time.UTC)},
	}
	for _, c := range cases {
		line, ok := ParseSyslog(c.raw, c.now)
		if !ok {
			t.Fatalf("%s: the line did not parse", c.name)
		}
		if !line.At.Equal(c.now) {
			t.Errorf("%s: at = %v, want the arrival time %v", c.name, line.At, c.now)
		}
		if line.Host != "home-router" || line.Facility != 3 || line.Severity != 6 || line.Message != c.message {
			t.Errorf("%s: host %q, facility %d, severity %d, message %q: the header must still be read and stripped",
				c.name, line.Host, line.Facility, line.Severity, line.Message)
		}
	}
}

// TestParseSyslogChecksTheAccountFields is launch-safety spec S2's field
// checks. Anyone on the LAN can send a line as the router, so "from" is kept
// only when it is an address or a MAC address (anything else is "", and no
// burst counts it), "via" only when it looks like a service name, and the
// user name is cut to 64 characters.
func TestParseSyslogChecksTheAccountFields(t *testing.T) {
	now := time.Date(2026, 9, 10, 14, 0, 0, 0, time.UTC)
	cases := []struct {
		name, msg, user, from, via string
	}{
		{"an address", "login failure for user admin from 203.0.113.7 via ssh", "admin", "203.0.113.7", "ssh"},
		{"a MAC address", "user admin logged in from AA:BB:CC:00:00:01 via winbox", "admin", "AA:BB:CC:00:00:01", "winbox"},
		{"garbage", "login failure for user admin from Kids-iPad via ssh", "admin", "", "ssh"},
		{"a 16-character via", "user admin logged out from 10.73.31.204 via abcdefghijklmnop", "admin", "10.73.31.204", "abcdefghijklmnop"},
		{"a 17-character via", "user admin logged out from 10.73.31.204 via abcdefghijklmnopq", "admin", "10.73.31.204", ""},
		{"a via with capitals", "user admin logged in from 10.73.31.204 via SSH", "admin", "10.73.31.204", ""},
		{"a 64-character user", "user " + strings.Repeat("u", 64) + " logged in from 10.73.31.204 via ssh",
			strings.Repeat("u", 64), "10.73.31.204", "ssh"},
		{"a long user", "user " + strings.Repeat("u", 300) + " logged in from 10.73.31.204 via ssh",
			strings.Repeat("u", 64), "10.73.31.204", "ssh"},
	}
	for _, c := range cases {
		line, ok := ParseSyslog("<30>Sep 10 14:00:00 home-router "+c.msg, now)
		if !ok || line.Class != "account" {
			t.Fatalf("%s: class %q, ok %v: not read as an account line", c.name, line.Class, ok)
		}
		if line.User != c.user || line.From != c.from || line.Service != c.via {
			t.Errorf("%s: a user of %d characters, from %q via %q; want %d characters, from %q via %q",
				c.name, len(line.User), line.From, line.Service, len(c.user), c.from, c.via)
		}
	}
}

// TestParseSyslogDropsADNSNameOver253Characters: no real name is longer than
// 253 characters, so a lookup line that names one is not a lookup (launch-
// safety spec S2). The line keeps its class and carries no lookup, which
// sends it to the raw ring with every other line nothing can read.
func TestParseSyslogDropsADNSNameOver253Characters(t *testing.T) {
	now := time.Date(2026, 9, 10, 14, 0, 0, 0, time.UTC)
	name253 := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	name254 := name253 + "d"
	if len(name253) != 253 {
		t.Fatalf("len(name253) = %d", len(name253))
	}
	line, _ := ParseSyslog("<30>Sep 10 14:00:00 home-router query from 192.168.88.20: #7 "+name253+". A", now)
	if line.DNS == nil || line.DNS.Name != name253 {
		t.Fatalf("a 253-character name: lookup = %+v, want it kept whole", line.DNS)
	}
	for _, msg := range []string{
		"query from 192.168.88.20: #7 " + name254 + ". A",
		"done query: #7 " + name254 + ". 192.0.2.1",
	} {
		line, ok := ParseSyslog("<30>Sep 10 14:00:00 home-router "+msg, now)
		if !ok || line.Class != "dns" {
			t.Fatalf("%.40s…: class %q, ok %v", msg, line.Class, ok)
		}
		if line.DNS != nil {
			t.Errorf("%.40s…: a 254-character name was kept as a lookup: %d characters", msg, len(line.DNS.Name))
		}
	}
}

func TestReceiverAcceptsOnlyTheRouterAndRateLimits(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := freeUDPPort(t)
	r := NewSyslogReceiver(SyslogConfig{Listen: addr,
		AllowFrom: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, RateLimit: 3})
	out := make(chan Observation, 32)
	go func() {
		if err := r.Run(ctx, out); err != nil && ctx.Err() == nil {
			t.Errorf("run: %v", err)
		}
	}()
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Run's UDP ListenPacket may not have bound yet the instant this goroutine
	// starts (a real startup race, reproduced deterministically under this
	// sandbox's scheduler): a plain "send once, then wait" loses that first
	// datagram for good, since nothing was listening to receive it. Resend on
	// every tick until the counters actually move, so the retry keeps going
	// past the startup window rather than short-circuiting on the first send.
	waitFor(t, 3*time.Second, func() bool {
		sendLine(conn, "<30>Aug 28 22:35:01 home-router system started")
		return r.Stats().Accepted+r.Stats().DroppedRate > 0
	})
	select {
	case obs := <-out:
		if obs.Kind != KindSyslog || obs.Syslog == nil || obs.Syslog.Event != "router_started" {
			t.Fatalf("observation = %+v", obs)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("accepted line never reached the pipeline")
	}
	// beyond the per-second budget, lines are dropped and counted, never queued
	for i := 0; i < 20; i++ {
		sendLine(conn, fmt.Sprintf("<30>Aug 28 22:35:0%d home-router query from 192.168.88.2: #%d x. A", i%10, i))
	}
	waitFor(t, 3*time.Second, func() bool { return r.Stats().DroppedRate > 0 })
	if r.Stats().DroppedRate == 0 {
		t.Error("the rate limit never engaged")
	}
}

func TestReceiverDropsLinesFromAnyoneElse(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := freeUDPPort(t)
	// the managed router is somewhere else entirely
	r := NewSyslogReceiver(SyslogConfig{Listen: addr, AllowFrom: []netip.Addr{netip.MustParseAddr("192.0.2.99")}})
	out := make(chan Observation, 4)
	go func() { _ = r.Run(ctx, out) }()
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Resend inside the wait condition, exactly like the rate-limit test
	// above: Run's UDP ListenPacket may not have bound yet when the very first
	// datagram goes out (a real startup race, reproduced deterministically
	// under this sandbox's scheduler), and a lost first datagram must not be
	// mistaken for "no line arrived from an unknown source" — the assertion
	// this test cares about is DroppedSource, not delivery of any one packet.
	waitFor(t, 3*time.Second, func() bool {
		sendLine(conn, "<30>Aug 28 22:35:01 attacker system started")
		return r.Stats().DroppedSource > 0
	})
	select {
	case obs := <-out:
		t.Fatalf("a line from an unknown source reached the pipeline: %+v", obs)
	default:
	}
}

// TestSetAllowFromRefreshesWhichSourceIsAcceptedWithoutARestart covers fix
// round 1, item 6: NewSyslogReceiver used to take AllowFrom once, at
// construction, with no way to update it afterward — so a receiver started
// before any router had ever connected would silently accept nothing,
// forever, and a fresh install needed a restart after its first Connect
// before syslog would ever be accepted. SetAllowFrom must let the allow-list
// change while Run is already active.
func TestSetAllowFromRefreshesWhichSourceIsAcceptedWithoutARestart(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := freeUDPPort(t)
	// constructed with nobody allowed yet — exactly as it would be before any
	// router has ever connected.
	r := NewSyslogReceiver(SyslogConfig{Listen: addr})
	out := make(chan Observation, 4)
	go func() { _ = r.Run(ctx, out) }()
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	waitFor(t, 3*time.Second, func() bool {
		sendLine(conn, "<30>Aug 28 22:35:01 home-router system started")
		return r.Stats().DroppedSource > 0
	})
	select {
	case obs := <-out:
		t.Fatalf("a line reached the pipeline before any address was ever allowed: %+v", obs)
	default:
	}
	// the router "connects": the allow-list is refreshed while Run is already
	// running — no restart.
	r.SetAllowFrom([]netip.Addr{netip.MustParseAddr("127.0.0.1")})
	waitFor(t, 3*time.Second, func() bool {
		sendLine(conn, "<30>Aug 28 22:35:01 home-router system started")
		return r.Stats().Accepted > 0
	})
	select {
	case obs := <-out:
		if obs.Kind != KindSyslog || obs.Syslog == nil || obs.Syslog.Event != "router_started" {
			t.Fatalf("observation = %+v", obs)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a line from the now-allowed address never reached the pipeline")
	}
}

func TestReceiverReadsTCPAsAStream(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := freeUDPPort(t)
	r := NewSyslogReceiver(SyslogConfig{Listen: addr, AllowFrom: []netip.Addr{netip.MustParseAddr("127.0.0.1")}})
	out := make(chan Observation, 8)
	go func() { _ = r.Run(ctx, out) }()
	var conn net.Conn
	waitFor(t, 3*time.Second, func() bool {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			return false
		}
		conn = c
		return true
	})
	defer conn.Close()
	// Spike S7: the connection is held open, so the receiver must read
	// line-at-a-time and never wait for the peer to close.
	if _, err := conn.Write([]byte("<30>Aug 28 22:35:01 home-router system started\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case obs := <-out:
		if obs.Syslog.Event != "router_started" {
			t.Fatalf("observation = %+v", obs.Syslog)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a line on a held-open TCP connection never arrived")
	}
}

// TestTCPConnectionFromAnUnknownSourceIsClosedAtAcceptTimeWithoutAReader is
// M7 (whole-branch review): the accept loop used to track every connection
// and spawn its reader goroutine before the allow-list was ever consulted —
// handle's own r.allowed check only runs per line, inside that reader — so
// any host that could reach the port could hold open unlimited connections
// and goroutines merely by connecting, never sending a byte. Checking the
// source at Accept time means a disallowed connection is refused
// immediately, before a byte is ever read from it and before any reader
// goroutine is spawned for it.
func TestTCPConnectionFromAnUnknownSourceIsClosedAtAcceptTimeWithoutAReader(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := freeUDPPort(t)
	// nobody is allowed: any TCP connection at all is from "someone else"
	r := NewSyslogReceiver(SyslogConfig{Listen: addr, AllowFrom: []netip.Addr{netip.MustParseAddr("192.0.2.99")}})
	out := make(chan Observation, 4)
	go func() { _ = r.Run(ctx, out) }()
	var conn net.Conn
	waitFor(t, 3*time.Second, func() bool {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			return false
		}
		conn = c
		return true
	})
	defer conn.Close()

	waitFor(t, 3*time.Second, func() bool { return r.Stats().DroppedSource > 0 })
	// The connection must be closed at accept time, before a single byte is
	// ever sent — proving the gate runs at Accept, not merely per line
	// inside handle (which this test never gives the chance to run: no data
	// is written).
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("a TCP connection from an unrecognised source must be closed at accept time")
	}
	select {
	case obs := <-out:
		t.Fatalf("nothing should ever reach the pipeline from a rejected connection: %+v", obs)
	default:
	}
}

// TestTheReceiverCountsLinesDroppedFromDockersOwnAddress: under Docker Desktop
// every line reaches Amberwall from the container's default gateway, Docker's
// own address, instead of the router's. Those drops are counted apart, so
// Amberwall can say why the router's log never arrives. A line from the
// router is accepted as before, even when the router is the gateway.
func TestTheReceiverCountsLinesDroppedFromDockersOwnAddress(t *testing.T) {
	router := []netip.Addr{netip.MustParseAddr("192.168.88.1")}
	for _, tc := range []struct {
		name         string
		allow        []netip.Addr
		gateway      string // "" leaves the gateway unknown
		from         net.IP
		wantAccepted int64
		wantSource   int64 // DroppedSource
		wantGateway  int64 // DroppedGateway
	}{
		{"a line from Docker's own address", router, "192.0.2.1", net.IPv4(192, 0, 2, 1), 0, 1, 1},
		{"a line from another address", router, "192.0.2.1", net.IPv4(192, 0, 2, 7), 0, 1, 0},
		{"a line from the router, which is also the gateway", router, "192.168.88.1", net.IPv4(192, 168, 88, 1), 1, 0, 0},
		{"a line from the gateway before Amberwall knows the router", nil, "192.0.2.1", net.IPv4(192, 0, 2, 1), 0, 1, 0},
		{"a line while the gateway is unknown", router, "", net.IPv4(192, 0, 2, 1), 0, 1, 0},
		{"a line from an address that can't be read, while the gateway is unknown", router, "", nil, 0, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := SyslogConfig{AllowFrom: tc.allow}
			if tc.gateway != "" {
				cfg.Gateway = netip.MustParseAddr(tc.gateway)
			}
			r := NewSyslogReceiver(cfg)
			out := make(chan Observation, 1)
			r.handle(context.Background(), &net.UDPAddr{IP: tc.from, Port: 514}, "<30>Sep 10 14:00:00 home-router system started", out)
			st := r.Stats()
			if st.Accepted != tc.wantAccepted || st.DroppedSource != tc.wantSource || st.DroppedGateway != tc.wantGateway {
				t.Fatalf("accepted %d, dropped %d, %d of them from the gateway; want %d, %d and %d",
					st.Accepted, st.DroppedSource, st.DroppedGateway, tc.wantAccepted, tc.wantSource, tc.wantGateway)
			}
		})
	}
}

// TestDroppedAsDockerOnlyWhileNothingIsAccepted: the router's log reaches
// Amberwall from Docker's own address when lines from the gateway are dropped
// and none is accepted. Once a line from the router is accepted, the log is
// arriving, whatever else was dropped.
func TestDroppedAsDockerOnlyWhileNothingIsAccepted(t *testing.T) {
	for _, tc := range []struct {
		st   SyslogStats
		want bool
	}{
		{SyslogStats{DroppedSource: 17, DroppedGateway: 17}, true},
		{SyslogStats{Accepted: 1200, DroppedSource: 3, DroppedGateway: 3}, false},
		{SyslogStats{DroppedSource: 17}, false},
		{SyslogStats{}, false},
	} {
		if got := tc.st.DroppedAsDocker(); got != tc.want {
			t.Errorf("%+v.DroppedAsDocker() = %v, want %v", tc.st, got, tc.want)
		}
	}
}

// TestATCPConnectionFromDockersOwnAddressIsCountedApart: a TCP connection
// refused at accept time counts as a drop from the gateway too, like a UDP
// line.
func TestATCPConnectionFromDockersOwnAddressIsCountedApart(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := freeUDPPort(t)
	// The router is another address, and this test's own is the gateway.
	r := NewSyslogReceiver(SyslogConfig{Listen: addr, AllowFrom: []netip.Addr{netip.MustParseAddr("192.0.2.99")},
		Gateway: netip.MustParseAddr("127.0.0.1")})
	out := make(chan Observation, 4)
	go func() { _ = r.Run(ctx, out) }()
	waitFor(t, 3*time.Second, func() bool {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	})
	waitFor(t, 3*time.Second, func() bool { return r.Stats().DroppedGateway > 0 })
}

// TestRunClosesHeldOpenTCPConnectionsOnShutdown covers fix round 1, item 2:
// per-connection TCP reader goroutines were neither tracked nor closed when
// ctx was cancelled, so a still-open connection's reader stayed blocked in
// conn.Read forever after Run returned — Run's own WaitGroup only ever
// counted the UDP loop and the Accept loop, never the readers it spawned, so
// nothing made it wait for them, and nothing closed their connections either.
// Cancelling ctx must now close every tracked connection so every reader can
// exit, and Run must wait for all of them before returning.
func TestRunClosesHeldOpenTCPConnectionsOnShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	addr := freeUDPPort(t)
	r := NewSyslogReceiver(SyslogConfig{Listen: addr, AllowFrom: []netip.Addr{netip.MustParseAddr("127.0.0.1")}})
	out := make(chan Observation, 8)
	runDone := make(chan error, 1)
	go func() { runDone <- r.Run(ctx, out) }()
	var conn net.Conn
	waitFor(t, 3*time.Second, func() bool {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			return false
		}
		conn = c
		return true
	})
	defer conn.Close()
	// prove the connection is actually accepted and being read before
	// cancelling, so this cannot pass merely because nothing was ever open.
	if _, err := conn.Write([]byte("<30>Aug 28 22:35:01 home-router system started\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-out:
	case <-time.After(3 * time.Second):
		t.Fatal("held-open connection's line never arrived; nothing to prove was open")
	}
	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("Run returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return within 2s of ctx cancellation — a reader goroutine is still blocked")
	}
	// The connection must actually have been torn down from the server side —
	// not merely have Run return for an unrelated reason (Run's own WaitGroup
	// used to only count the UDP and Accept loops, which do return promptly on
	// their own once the listeners close, regardless of this bug).
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	_, err := conn.Read(buf)
	if err == nil {
		t.Fatal("expected the held-open connection to be closed after shutdown, got no error")
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		t.Fatalf("connection was never closed by the server; read only failed because of this test's own deadline: %v", err)
	}
}

// safeBuffer lets a test capture slog output written from the receiver's own
// background goroutines while reading it from the test goroutine, without
// racing (bytes.Buffer alone is not safe for that).
type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// captureLogs points the default logger at a buffer, at debug level so that
// nothing the receiver writes is missed, until the test ends.
func captureLogs(t *testing.T) *safeBuffer {
	t.Helper()
	logs := &safeBuffer{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })
	return logs
}

// TestReceiverCountsOversizeTCPLinesWithoutLoggingContent covers fix round 1,
// item 3: a persistent TCP connection that sent a line longer than the
// scanner's buffer (64 KiB then), with no newline to end it, used to make the
// reader goroutine's bufio.Scanner give up silently — the connection was
// simply dropped, with nothing counted and nothing logged. A line over maxLine
// (4096 bytes) must instead be counted (SyslogStats.DroppedOversize) and
// logged content-free: the Warn carries the count and the latest sender's
// address, at once and then at most hourly, never the line itself.
func TestReceiverCountsOversizeTCPLinesWithoutLoggingContent(t *testing.T) {
	oldLogger := slog.Default()
	var logs safeBuffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(oldLogger)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := freeUDPPort(t)
	r := NewSyslogReceiver(SyslogConfig{Listen: addr, AllowFrom: []netip.Addr{netip.MustParseAddr("127.0.0.1")}})
	out := make(chan Observation, 8)
	go func() { _ = r.Run(ctx, out) }()
	var conn net.Conn
	waitFor(t, 3*time.Second, func() bool {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			return false
		}
		conn = c
		return true
	})
	defer conn.Close()
	// Far over the 4 KiB line limit, with no newline: the default
	// bufio.Scanner split function would have nothing to delimit a token
	// with, and would give up once it exceeded the buffer.
	huge := bytes.Repeat([]byte("A"), 70000)
	if _, err := conn.Write(huge); err != nil {
		t.Fatal(err)
	}
	// followed by a normal line — proves the receiver's own handling of the
	// oversize line (closing that reader) doesn't wedge the process, not that
	// this particular connection keeps working afterward.
	_, _ = conn.Write([]byte("<30>Aug 28 22:35:01 home-router system started\n"))
	waitFor(t, 3*time.Second, func() bool { return r.Stats().DroppedOversize > 0 })
	if strings.Contains(logs.String(), strings.Repeat("A", 200)) {
		t.Fatalf("log output contains line content: %s", logs.String())
	}
}

// TestOversizeTCPLineIsDroppedAndTheConnectionSurvives is Task 29, item 1:
// TestReceiverCountsOversizeTCPLinesWithoutLoggingContent above only proves
// the drop is counted and content-free, and says outright (in its own
// comment) that it does not prove the connection keeps working — because it
// didn't. The default bufio.Scanner split function (bufio.ScanLines) returns
// bufio.ErrTooLong and gives up for good once a token exceeds the buffer,
// ending the reader goroutine's "for sc.Scan()" loop and, with it, the
// deferred conn.Close(): the sender had to reconnect, and every line already
// in flight on that connection was lost too, not just the oversize one. This
// line — unlike the previous test's unterminated 70000 bytes — ends with its
// own newline, so a second, well-formed line follows it on the same
// connection: it must still arrive, proving the split function now resumes
// at the next newline instead of tearing the connection down.
func TestOversizeTCPLineIsDroppedAndTheConnectionSurvives(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := freeUDPPort(t)
	r := NewSyslogReceiver(SyslogConfig{Listen: addr, AllowFrom: []netip.Addr{netip.MustParseAddr("127.0.0.1")}})
	out := make(chan Observation, 8)
	go func() { _ = r.Run(ctx, out) }()
	var conn net.Conn
	waitFor(t, 3*time.Second, func() bool {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			return false
		}
		conn = c
		return true
	})
	defer conn.Close()
	oversize := "<30>" + strings.Repeat("x", 3*maxLine) + "\n"
	if _, err := conn.Write([]byte(oversize)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("<30>Aug 28 22:35:01 home-router system started\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case obs := <-out:
		if obs.Syslog.Event != "router_started" {
			t.Fatalf("observation = %+v, want the line after the oversize one", obs.Syslog)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the line after an oversize TCP line never arrived — the connection did not survive")
	}
	if got := r.Stats().DroppedOversize; got != 1 {
		t.Errorf("DroppedOversize = %d, want 1", got)
	}
}

// TestReceiverDropsATCPLineOver4096Bytes pins the limit itself, in bytes
// (launch-safety spec S2): on one held-open connection, a line of exactly
// 4 096 bytes arrives whole, one of 4 097 is dropped and counted, and the
// line after it still arrives.
func TestReceiverDropsATCPLineOver4096Bytes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := freeUDPPort(t)
	r := NewSyslogReceiver(SyslogConfig{Listen: addr, AllowFrom: []netip.Addr{netip.MustParseAddr("127.0.0.1")}})
	out := make(chan Observation, 8)
	go func() { _ = r.Run(ctx, out) }()
	var conn net.Conn
	waitFor(t, 3*time.Second, func() bool {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			return false
		}
		conn = c
		return true
	})
	defer conn.Close()
	header := "<30>Aug 28 22:35:01 home-router "
	fits := header + strings.Repeat("a", 4096-len(header))
	over := header + strings.Repeat("b", 4097-len(header))
	if _, err := conn.Write([]byte(fits + "\n" + over + "\n" + header + "system started\n")); err != nil {
		t.Fatal(err)
	}
	var before []int // the length of each line that arrived before the last one
	for {
		select {
		case obs := <-out:
			if obs.Syslog.Event != "router_started" {
				before = append(before, len(header)+len(obs.Syslog.Message))
				continue
			}
			if len(before) != 1 || before[0] != 4096 {
				t.Fatalf("lines of %v bytes arrived before the last one, want the 4 096-byte line alone", before)
			}
			if got := r.Stats().DroppedOversize; got != 1 {
				t.Fatalf("DroppedOversize = %d, want 1", got)
			}
			return
		case <-time.After(3 * time.Second):
			t.Fatalf("the line after the long ones never arrived; before it: %v", before)
		}
	}
}

// TestSprayingSourcePortsLeavesNoStatePerSource is launch-safety spec S2's
// first change. The receiver used to remember every address and port it had
// dropped a line from, for ever, so a LAN host sending from 10 000 source
// ports left 10 000 entries behind. Nothing is kept per sender now: a port
// first seen an hour ago is reported again like any other.
func TestSprayingSourcePortsLeavesNoStatePerSource(t *testing.T) {
	logs := captureLogs(t)
	ctx := context.Background()
	now := time.Date(2026, 9, 10, 14, 0, 0, 0, time.UTC)
	r := NewSyslogReceiver(SyslogConfig{AllowFrom: []netip.Addr{netip.MustParseAddr("192.0.2.99")},
		Now: func() time.Time { return now }})
	out := make(chan Observation, 1)
	for i := range 10000 {
		r.handle(ctx, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 1024 + i}, "<30>Sep 10 14:00:00 home-router system started", out)
	}
	before := strings.Count(logs.String(), "syslog: dropped line")
	now = now.Add(time.Hour)
	r.handle(ctx, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 1024}, "<30>Sep 10 15:00:00 home-router system started", out)
	if got := strings.Count(logs.String(), "syslog: dropped line") - before; got != 1 {
		t.Fatalf("a drop from port 1024, an hour after it was first seen, wrote %d log lines, want 1: the receiver still remembers every sender it dropped", got)
	}
	if got := r.Stats().DroppedSource; got != 10001 {
		t.Errorf("DroppedSource = %d, want 10001", got)
	}
}

// TestTheSourceDropLogWritesAtMostOneLineAnHour is the spray's log (launch-
// safety spec S2). The first drop is reported at once, so a router whose
// address changed shows up straight away. After that, one line an hour at
// most, with the count since the last line and the latest address, no port.
func TestTheSourceDropLogWritesAtMostOneLineAnHour(t *testing.T) {
	logs := captureLogs(t)
	ctx := context.Background()
	start := time.Date(2026, 9, 10, 14, 0, 0, 0, time.UTC)
	now := start
	r := NewSyslogReceiver(SyslogConfig{AllowFrom: []netip.Addr{netip.MustParseAddr("192.0.2.99")},
		Now: func() time.Time { return now }})
	out := make(chan Observation, 1)
	// 10 000 drops spread over 59 minutes and 50 seconds.
	for i := range 10000 {
		now = start.Add(time.Duration(i) * 359 * time.Millisecond)
		r.handle(ctx, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 1024 + i}, "<30>Sep 10 14:00:00 home-router system started", out)
	}
	if n := strings.Count(logs.String(), "syslog: dropped line"); n != 1 {
		t.Fatalf("%d log lines for 10 000 drops inside an hour, want 1", n)
	}
	// The hour turns: the next drop writes the second line.
	now = start.Add(time.Hour)
	r.handle(ctx, &net.UDPAddr{IP: net.IPv4(198, 51, 100, 9), Port: 5000}, "<30>Sep 10 15:00:00 home-router system started", out)
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("%d log lines after the hour turned, want 2:\n%s", len(lines), logs.String())
	}
	for i, want := range []string{
		`level=WARN msg="syslog: dropped lines from addresses that are not the router" count=1 latest=192.0.2.7`,
		`level=WARN msg="syslog: dropped lines from addresses that are not the router" count=10000 latest=198.51.100.9`,
	} {
		if !strings.HasSuffix(lines[i], want) {
			t.Errorf("line %d = %q, want it to end %q", i+1, lines[i], want)
		}
	}
}

// TestLinesOverTheLimitAreLoggedAtMostOnceAnHour: a UDP line over the limit
// may come from a forged router address, so its log is bounded the same way
// as the source drop log, and never holds the line (launch-safety spec S2).
func TestLinesOverTheLimitAreLoggedAtMostOnceAnHour(t *testing.T) {
	logs := captureLogs(t)
	ctx := context.Background()
	now := time.Date(2026, 9, 10, 14, 0, 0, 0, time.UTC)
	r := NewSyslogReceiver(SyslogConfig{AllowFrom: []netip.Addr{netip.MustParseAddr("192.0.2.7")},
		RateLimit: 100000, Now: func() time.Time { return now }})
	out := make(chan Observation, 1001)
	big := "<30>Sep 10 14:00:00 home-router " + strings.Repeat("x", 5*1024)
	for range 1000 {
		now = now.Add(time.Second)
		r.handle(ctx, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 514}, big, out)
	}
	if len(out) != 0 {
		t.Fatalf("%d lines over the limit reached the pipeline", len(out))
	}
	if got := r.Stats().DroppedOversize; got != 1000 {
		t.Errorf("DroppedOversize = %d, want 1000", got)
	}
	want := `level=WARN msg="syslog: dropped lines over the length limit" count=1 latest=192.0.2.7`
	if n := strings.Count(logs.String(), "syslog: dropped"); n != 1 || !strings.HasSuffix(logs.String(), want+"\n") {
		t.Fatalf("%d log lines for 1 000 lines over the limit in 17 minutes, want 1 ending %q:\n%.300s", n, want, logs.String())
	}
	if strings.Contains(logs.String(), "xxxx") {
		t.Fatal("the log holds the line's own text")
	}
}

// TestAUDPLineOf4096BytesIsKeptAndOneOf4097Dropped pins the UDP limit in
// bytes, as TestReceiverDropsATCPLineOver4096Bytes pins TCP's (launch-safety
// spec S2).
func TestAUDPLineOf4096BytesIsKeptAndOneOf4097Dropped(t *testing.T) {
	ctx := context.Background()
	r := NewSyslogReceiver(SyslogConfig{AllowFrom: []netip.Addr{netip.MustParseAddr("192.0.2.7")}})
	out := make(chan Observation, 2)
	from := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 514}
	header := "<30>Sep 10 14:00:00 home-router "
	r.handle(ctx, from, header+strings.Repeat("a", 4096-len(header)), out)
	r.handle(ctx, from, header+strings.Repeat("b", 4097-len(header)), out)
	if len(out) != 1 {
		t.Fatalf("%d of the two lines reached the pipeline, want the 4 096-byte one alone", len(out))
	}
	if got := len(header) + len((<-out).Syslog.Message); got != 4096 {
		t.Errorf("the line that arrived has %d bytes, want 4096", got)
	}
	if got := r.Stats().DroppedOversize; got != 1 {
		t.Errorf("DroppedOversize = %d, want 1", got)
	}
}

// TestReceiverDropsAndCountsAUDPDatagramOverTheLimit: UDP had no length check
// at all (launch-safety spec S2). A 5 KiB datagram from the router is dropped
// and counted in DroppedOversize, and the line after it still arrives.
func TestReceiverDropsAndCountsAUDPDatagramOverTheLimit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := freeUDPPort(t)
	r := NewSyslogReceiver(SyslogConfig{Listen: addr, AllowFrom: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, RateLimit: 1000})
	out := make(chan Observation, 256)
	go func() { _ = r.Run(ctx, out) }()
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Resend until the receiver is up, as the tests above do.
	waitFor(t, 3*time.Second, func() bool {
		sendLine(conn, "<30>Aug 28 22:35:01 home-router system started")
		return r.Stats().Accepted > 0
	})
	big := "<30>Aug 28 22:35:02 home-router " + strings.Repeat("x", 5*1024)
	if !sendLine(conn, big) || !sendLine(conn, "<30>Aug 28 22:35:03 home-router user amberwall logged out from 10.73.31.204 via ssh") {
		t.Fatal("send failed")
	}
	for {
		select {
		case obs := <-out:
			if len(obs.Syslog.Message) > 4096 {
				t.Fatalf("a %d-byte line reached the pipeline", len(obs.Syslog.Message))
			}
			if obs.Syslog.Event != "router_logout" {
				continue
			}
			if got := r.Stats().DroppedOversize; got != 1 {
				t.Fatalf("DroppedOversize = %d, want 1", got)
			}
			return
		case <-time.After(3 * time.Second):
			t.Fatal("the line after the 5 KiB datagram never arrived")
		}
	}
}

// TestWindowStateNeverReopensOnAStaleOrOutOfOrderSecond covers admit's pure
// window logic directly (fix round 1, item 4). admit used to read the clock
// before taking its lock, so two goroutines racing a second boundary could
// present that lock with seconds out of order — a stale, earlier "sec" must
// never reopen, let alone rewind, a window that has already moved on to a
// later second, or the rate limit's budget can be bypassed by exactly the
// race that lock exists to prevent.
func TestWindowStateNeverReopensOnAStaleOrOutOfOrderSecond(t *testing.T) {
	cases := []struct {
		name         string
		second       int64
		inSecond     int
		sec          int64
		limit        int
		wantSecond   int64
		wantInSecond int
		wantAdmitted bool
	}{
		{"first ever call opens the window", 0, 0, 100, 3, 100, 1, true},
		{"same second accumulates", 100, 1, 100, 3, 100, 2, true},
		{"same second at the limit is dropped, not reopened", 100, 3, 100, 3, 100, 3, false},
		{"a later second opens a fresh window", 100, 3, 101, 3, 101, 1, true},
		// the regression this item fixes: a second observed out of order (the
		// stale read a racing goroutine used to capture before admit's lock
		// existed) must never reopen, or rewind, a window that has already
		// moved on to a later second.
		{"an earlier (stale) second never reopens the window", 101, 1, 100, 3, 101, 2, true},
		{"an earlier (stale) second never revives a window already at its limit", 101, 3, 100, 3, 101, 3, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gotSecond, gotInSecond, gotAdmitted := windowState(c.second, c.inSecond, c.sec, c.limit)
			if gotSecond != c.wantSecond || gotInSecond != c.wantInSecond || gotAdmitted != c.wantAdmitted {
				t.Errorf("windowState(%d,%d,%d,%d) = (%d,%d,%v), want (%d,%d,%v)",
					c.second, c.inSecond, c.sec, c.limit, gotSecond, gotInSecond, gotAdmitted,
					c.wantSecond, c.wantInSecond, c.wantAdmitted)
			}
		})
	}
}

func sendLine(c net.Conn, s string) bool { _, err := c.Write([]byte(s)); return err == nil }

// waitFor is shared with runner_test.go (package collect); it takes an
// explicit timeout there, so every call site here passes one too.

// freeUDPPort returns a loopback address free on both UDP and TCP: Run (like
// the real receiver) listens on both, so proving only the UDP side is free
// can still make the TCP Listen fail spuriously if something else grabs the
// same port between the two checks. Retry a handful of times rather than
// loosening what Run itself requires.
func freeUDPPort(t *testing.T) string {
	t.Helper()
	for i := 0; i < 20; i++ {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := pc.LocalAddr().String()
		_ = pc.Close()
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			continue // grabbed by someone else between the two closes: retry with a fresh port
		}
		_ = ln.Close()
		if !strings.Contains(addr, ":") {
			t.Fatalf("addr = %q", addr)
		}
		return addr
	}
	t.Fatal("could not find a port free on both udp and tcp")
	return ""
}
