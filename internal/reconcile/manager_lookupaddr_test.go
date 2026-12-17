package reconcile

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// TestOnOwnNetworkMeansInsideAMainNetworksSubnet: Amberwall asks the router
// for a name only from inside one of the document's main networks, the ones
// the router's firewall lets manage it. A guest network, a network beyond the
// router, an IPv6 address and anything that isn't a bare address are not.
func TestOnOwnNetworkMeansInsideAMainNetworksSubnet(t *testing.T) {
	doc := loadDoc(t, "hap-ax3-home.yaml") // main 192.168.88.0/24, guest 192.168.20.0/24
	for _, tc := range []struct {
		addr string
		want bool
	}{
		{"192.168.88.10", true},
		{"192.168.88.0", true},   // the main network's first address
		{"192.168.88.255", true}, // and its last
		{"192.168.89.0", false},  // the first one past it
		{"192.168.20.10", false}, // the guest network
		{"192.168.1.77", false},  // a network beyond the router
		{"", false},
		{"fe80::1", false},
		{"not-an-ip", false},
		{"192.168.88.10:5000", false}, // hostAddress gives bare addresses; the rule doesn't guess
	} {
		if got := onOwnNetwork(doc, tc.addr); got != tc.want {
			t.Errorf("onOwnNetwork(%q) = %v, want %v", tc.addr, got, tc.want)
		}
	}
	if onOwnNetwork(nil, "192.168.88.10") {
		t.Error("onOwnNetwork with no document = true, want false")
	}
}

// TestLookupAddrFollowsAmberwallsOwnAddress: the lookup goes to the router's
// address only while Amberwall's own address is on one of the router's main
// networks. The address is AW_HOST_IP; else the router's last answer, however
// old, while render.host_ip is still the address it was read against; else
// render.host_ip. Finding it never asks the router: Protect's view is a page
// load, and must not wait on the router's console.
func TestLookupAddrFollowsAmberwallsOwnAddress(t *testing.T) {
	const router = "192.0.2.1:53"          // the router's resolver, as DNSAddr gives it
	doc := loadDoc(t, "hap-ax3-home.yaml") // main 192.168.88.0/24
	for _, tc := range []struct {
		name      string
		override  string        // AW_HOST_IP
		cached    string        // the router's last answer; "" is none
		cachedFor string        // render.host_ip when the router gave it
		age       time.Duration // how long ago it gave it
		hostIP    string        // render.host_ip now
		off       bool          // AW_PROBE_DNS=off: DNSAddr gives ""
		noDNSAddr bool          // no DNSAddr func at all
		want      string
	}{
		{name: "render.host_ip on the main network", hostIP: "192.168.88.10", want: router},
		{name: "render.host_ip on the guest network", hostIP: "192.168.20.10", want: ""},
		{name: "render.host_ip beyond the router", hostIP: "192.168.1.77", want: ""},
		{name: "AW_HOST_IP on the main network wins over render.host_ip",
			override: "192.168.88.70", hostIP: "192.168.1.77", want: router},
		{name: "AW_HOST_IP beyond the router wins over the router's answer",
			override: "192.168.1.77", cached: "192.168.88.61", cachedFor: "192.168.88.10", hostIP: "192.168.88.10", want: ""},
		{name: "the router's answer on the main network wins over render.host_ip",
			cached: "192.168.88.61", cachedFor: "192.168.1.77", hostIP: "192.168.1.77", want: router},
		{name: "the router's answer beyond the router wins over render.host_ip",
			cached: "192.168.1.77", cachedFor: "192.168.88.10", hostIP: "192.168.88.10", want: ""},
		{name: "the router's answer however old it is",
			cached: "192.168.88.61", cachedFor: "192.168.1.77", age: hostAddressCacheFor + time.Hour, hostIP: "192.168.1.77", want: router},
		{name: "an answer read against another render.host_ip is not used",
			cached: "192.168.88.61", cachedFor: "192.168.88.10", hostIP: "192.168.1.77", want: ""},
		{name: "AW_PROBE_DNS=off", hostIP: "192.168.88.10", off: true, want: ""},
		{name: "no DNSAddr at all", hostIP: "192.168.88.10", noDNSAddr: true, want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, st := testManager(t, routeros.NewFake())
			setSetting(t, st, SettingHostIP, tc.hostIP)
			m.cfg.HostIPOverride = tc.override
			if tc.cached != "" {
				m.hostAddr = hostAddrCache{addr: tc.cached, at: m.cfg.Now().Add(-tc.age), recorded: tc.cachedFor}
			}
			switch {
			case tc.noDNSAddr:
				m.cfg.DNSAddr = nil
			case tc.off:
				m.cfg.DNSAddr = func() string { return "" }
			default:
				m.cfg.DNSAddr = func() string { return router }
			}
			reads := 0
			m.cfg.SSH = func(context.Context) (*routeros.SSH, error) {
				reads++
				return nil, errors.New("the router's console was asked")
			}
			if got := m.lookupAddr(context.Background(), doc); got != tc.want {
				t.Errorf("lookupAddr = %q, want %q", got, tc.want)
			}
			if reads != 0 {
				t.Errorf("the router was asked for Amberwall's address %d times, want none", reads)
			}
		})
	}
}

// countingResolver is the router's resolver as the after-change check meets
// it: it counts every question it is sent, and answers each with SERVFAIL,
// or, when silent, not at all, as the router's firewall does.
func countingResolver(t *testing.T, silent bool) (addr string, asked func() int) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	var n atomic.Int64
	go func() {
		b := make([]byte, 512)
		for {
			k, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			n.Add(1)
			if silent || k < 12 {
				continue
			}
			reply := append([]byte(nil), b[:k]...)
			reply[2] |= 0x80    // QR: a reply
			reply[3] = 0x80 | 2 // RA, and SERVFAIL
			_, _ = pc.WriteTo(reply, from)
		}
	}()
	return pc.LocalAddr().String(), func() int { return int(n.Load()) }
}

// shrinkProbeTimeout keeps a lookup nobody answers from holding the test for
// the probe's full bound, and the probe's waits before it looks again from
// holding it at all.
func shrinkProbeTimeout(t *testing.T) {
	noProbeWaits(t)
	old := ProbeTimeout
	ProbeTimeout = 500 * time.Millisecond
	t.Cleanup(func() { ProbeTimeout = old })
}

// skipLines is what the log said about skipped lookups, each line without
// its time.
func skipLines(log string) []string {
	var got []string
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, "name lookup is skipped") {
			_, rest, _ := strings.Cut(line, " ") // without its time=…
			got = append(got, rest)
		}
	}
	return got
}

// TestDefaultProbeStillAsksFromTheRoutersOwnNetwork: Amberwall on the
// router's main network, the usual set-up, keeps the after-change check. It
// asks the router, and a router that can't look names up, whether it says so
// or says nothing, still fails the check, so safe mode puts the change back.
func TestDefaultProbeStillAsksFromTheRoutersOwnNetwork(t *testing.T) {
	shrinkProbeTimeout(t)
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		silent bool
	}{
		{"the router answers SERVFAIL", false},
		{"the router answers nothing", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _, _ := managedManager(t) // Amberwall at 192.168.88.10, on the main network
			addr, asked := countingResolver(t, tc.silent)
			m.cfg.DNSAddr = func() string { return addr }
			buf := captureSlog(t)
			probe, _ := m.defaultProbe(ctx, loadDoc(t, "hap-ax3-home.yaml"), Plan{})
			res := probe(ctx)
			if c := checkNamed(res, "name lookups"); c == nil || c.OK || c.Detail == "skipped" {
				t.Errorf("name lookups = %+v, want a lookup that failed", c)
			}
			if res.OK || res.Failed != "name lookups" {
				t.Errorf("probe = %+v, want it failed on name lookups", res)
			}
			for wait := time.Now().Add(2 * time.Second); asked() == 0 && time.Now().Before(wait); {
				time.Sleep(10 * time.Millisecond)
			}
			if asked() == 0 {
				t.Error("the router was asked no name, want at least one")
			}
			if got := skipLines(buf.String()); len(got) != 0 {
				t.Errorf("the log says %q, want nothing about a skipped lookup", got)
			}
		})
	}
}

// TestDefaultProbeSkipsTheLookupFromBeyondTheRoutersOwnNetworks: from the
// router's internet side, or from a network beyond the router, the router's
// own firewall drops a name lookup, so the after-change check would undo
// every change. It reads "skipped" there, asks nothing, and the log says why,
// once per apply, unless AW_PROBE_DNS=off had skipped it already.
func TestDefaultProbeSkipsTheLookupFromBeyondTheRoutersOwnNetworks(t *testing.T) {
	shrinkProbeTimeout(t)
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		dnsAddr func(resolver string) func() string
		wantLog []string
	}{
		{"the router's firewall drops the question",
			func(r string) func() string { return func() string { return r } },
			[]string{`level=INFO msg="the after-change name lookup is skipped: Amberwall is not on one of the router's own networks" address=192.168.1.77`}},
		{"AW_PROBE_DNS=off", func(string) func() string { return func() string { return "" } }, nil},
		{"no DNSAddr at all", func(string) func() string { return nil }, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, st, _ := managedManager(t)
			// What a take-over from the router's internet side records.
			setSetting(t, st, SettingHostIP, "192.168.1.77")
			addr, asked := countingResolver(t, true)
			m.cfg.DNSAddr = tc.dnsAddr(addr)
			buf := captureSlog(t)
			probe, _ := m.defaultProbe(ctx, loadDoc(t, "hap-ax3-home.yaml"), Plan{})
			res := probe(ctx)
			if c := checkNamed(res, "name lookups"); c == nil || !c.OK || c.Detail != "skipped" {
				t.Errorf("name lookups = %+v, want ok and skipped", c)
			}
			if !res.OK {
				t.Errorf("probe = %+v, want the change kept", res)
			}
			if n := asked(); n != 0 {
				t.Errorf("the router was asked %d names, want none", n)
			}
			if got := skipLines(buf.String()); !slices.Equal(got, tc.wantLog) {
				t.Errorf("the log says %q, want %q", got, tc.wantLog)
			}
		})
	}
}

// TestTheAfterChangeLookupFollowsTheAddressTheReviewRead: Amberwall's
// computer has moved since render.host_ip was recorded, and render.host_ip
// moves only when an apply succeeds. The review reads where the router sees
// Amberwall now, and the after-change check that follows asks for a name
// from there, or doesn't, without asking the router again. A computer moved
// off the router's own networks that still asked would see every change put
// back, and render.host_ip would never move.
func TestTheAfterChangeLookupFollowsTheAddressTheReviewRead(t *testing.T) {
	shrinkProbeTimeout(t)
	ctx := context.Background()
	for _, tc := range []struct {
		name     string
		recorded string // render.host_ip: where Amberwall was
		now      string // where the router sees it now
		asks     bool
	}{
		{"moved onto the router's own network", "192.168.1.77", "192.168.88.61", true},
		{"moved beyond the router", "192.168.88.10", "192.168.1.77", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, st, _ := managedManager(t)
			setSetting(t, st, SettingHostIP, tc.recorded)
			own := answerOwnSession(t, m, tc.now)
			dp, err := m.buildDraftPlan(ctx, false)
			if err != nil {
				t.Fatal(err)
			}
			addr, asked := countingResolver(t, false)
			m.cfg.DNSAddr = func() string { return addr }
			probe, _ := m.defaultProbe(ctx, dp.doc, dp.plan)
			res := probe(ctx)
			if c := checkNamed(res, "name lookups"); c == nil || (c.Detail == "skipped") == tc.asks || res.OK == tc.asks {
				t.Errorf("probe = %+v, want asks %v: a failed lookup and the change put back, or skipped and kept", res, tc.asks)
			}
			if n := asked(); (n > 0) != tc.asks {
				t.Errorf("the router was asked %d names, want asks %v", n, tc.asks)
			}
			if n := own.asked(); n != 1 {
				t.Errorf("the router was asked for Amberwall's address %d times, want once, by the review", n)
			}
		})
	}
}
