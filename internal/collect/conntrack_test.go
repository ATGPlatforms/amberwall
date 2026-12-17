package collect

import (
	"context"
	"fmt"
	"reflect"
	"strconv"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

func TestConntrackPollerReadsRealRows(t *testing.T) {
	c := routeros.NewFake()
	// The shapes RouterOS prints (spike S1/S6): over REST the addresses come
	// back bare and the ports are properties of their own; the joined
	// addr:port form is what the CLI prints, and a bare address with no port
	// property is a protocol without ports (ICMP).
	c.Tables["ip/firewall/connection"] = []routeros.Object{
		{".id": "*1", "protocol": "tcp", "src-address": "192.168.88.20:51234", "dst-address": "203.0.113.9:443",
			"orig-bytes": "1200", "repl-bytes": "88000"},
		{".id": "*2", "protocol": "udp", "src-address": "192.168.88.21:5353", "dst-address": "9.9.9.9:53",
			"orig-bytes": "60", "repl-bytes": "120"},
		{".id": "*3", "protocol": "icmp", "src-address": "192.168.88.20", "dst-address": "192.0.2.1",
			"orig-bytes": "84", "repl-bytes": "84"},
		// An address that does not parse is skipped and counted, never a
		// failed poll (spec §4).
		{".id": "*4", "protocol": "tcp", "src-address": "not-an-address:1", "dst-address": "203.0.113.9:443",
			"orig-bytes": "1", "repl-bytes": "1"},
		// A counter that does not parse, likewise.
		{".id": "*5", "protocol": "tcp", "src-address": "192.168.88.22:1", "dst-address": "203.0.113.9:443",
			"orig-bytes": "lots", "repl-bytes": "1"},
		// The REST shape, which is what the CHR rig answers with and the one
		// the ports have to survive: bare addresses beside their own
		// properties.
		{".id": "*6", "protocol": "tcp", "src-address": "192.168.88.23", "src-port": "51235",
			"dst-address": "203.0.113.9", "dst-port": "443", "orig-bytes": "900", "repl-bytes": "12000"},
		// A port property that is there but does not parse is a row this poll
		// cannot read, exactly like an address that does not.
		{".id": "*7", "protocol": "tcp", "src-address": "192.168.88.24", "src-port": "x",
			"dst-address": "203.0.113.9", "dst-port": "443", "orig-bytes": "1", "repl-bytes": "1"},
		// A port that parses but is not a port: the same bound splitAddrPort
		// applies to the joined form.
		{".id": "*8", "protocol": "tcp", "src-address": "192.168.88.25", "src-port": "51236",
			"dst-address": "203.0.113.9", "dst-port": "70000", "orig-bytes": "1", "repl-bytes": "1"},
	}
	c.Tables["system/resource"] = []routeros.Object{{"cpu-load": "12"}}
	p := NewConntrackPoller()
	if p.Name() != "conntrack" || p.Interval() != ConntrackInterval {
		t.Fatalf("poller = %q every %s, want conntrack every %s", p.Name(), p.Interval(), ConntrackInterval)
	}
	obs, err := p.Poll(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if obs.Kind != KindConntrack || obs.Conntrack == nil {
		t.Fatalf("kind = %q, conntrack = %v", obs.Kind, obs.Conntrack)
	}
	ct := obs.Conntrack
	if ct.Entries != 8 || ct.Unreadable != 4 || ct.CPULoad != 12 || ct.Interval != ConntrackInterval {
		t.Fatalf("conntrack = %+v, want 8 entries, 4 unreadable, cpu 12, interval %s", ct, ConntrackInterval)
	}
	want := []Connection{
		{Proto: "tcp", Src: "192.168.88.20", Dst: "203.0.113.9", SrcPort: 51234, DstPort: 443, OrigBytes: 1200, ReplBytes: 88000},
		{Proto: "udp", Src: "192.168.88.21", Dst: "9.9.9.9", SrcPort: 5353, DstPort: 53, OrigBytes: 60, ReplBytes: 120},
		{Proto: "icmp", Src: "192.168.88.20", Dst: "192.0.2.1", OrigBytes: 84, ReplBytes: 84},
		{Proto: "tcp", Src: "192.168.88.23", Dst: "203.0.113.9", SrcPort: 51235, DstPort: 443, OrigBytes: 900, ReplBytes: 12000},
	}
	if !reflect.DeepEqual(ct.Connections, want) {
		t.Fatalf("connections =\n%+v\nwant\n%+v", ct.Connections, want)
	}
}

func TestConntrackPollerStretchesUnderLoad(t *testing.T) {
	c := routeros.NewFake()
	rows := make([]routeros.Object, 0, ConntrackManyEntries+1)
	for i := range ConntrackManyEntries + 1 {
		rows = append(rows, routeros.Object{"protocol": "tcp",
			"src-address": fmt.Sprintf("192.168.%d.%d:1000", i/250+1, i%250+1), "dst-address": "203.0.113.9:443",
			"orig-bytes": "1", "repl-bytes": "1"})
	}
	c.Tables["ip/firewall/connection"] = rows
	c.Tables["system/resource"] = []routeros.Object{{"cpu-load": "3"}}
	p := NewConntrackPoller()
	obs, err := p.Poll(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	// The observation carries the interval it was TAKEN at; the stretch
	// applies from the next poll.
	if obs.Conntrack.Interval != ConntrackInterval || p.Interval() != ConntrackSlowInterval {
		t.Fatalf("after %d entries: taken at %s, next %s; want %s then %s",
			ConntrackManyEntries+1, obs.Conntrack.Interval, p.Interval(), ConntrackInterval, ConntrackSlowInterval)
	}
	// Back under both thresholds: back to ten seconds.
	c.Tables["ip/firewall/connection"] = rows[:10]
	if _, err := p.Poll(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if p.Interval() != ConntrackInterval {
		t.Fatalf("interval with 10 entries = %s, want %s", p.Interval(), ConntrackInterval)
	}
	// A busy router stretches it on its own.
	c.Tables["system/resource"] = []routeros.Object{{"cpu-load": strconv.Itoa(ConntrackBusyCPU + 1)}}
	obs, err = p.Poll(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if p.Interval() != ConntrackSlowInterval || obs.Conntrack.CPULoad != ConntrackBusyCPU+1 {
		t.Fatalf("interval at %d%% CPU = %s, cpu = %d", ConntrackBusyCPU+1, p.Interval(), obs.Conntrack.CPULoad)
	}
	// Exactly at both thresholds is not over them.
	c.Tables["system/resource"] = []routeros.Object{{"cpu-load": strconv.Itoa(ConntrackBusyCPU)}}
	c.Tables["ip/firewall/connection"] = rows[:ConntrackManyEntries]
	if _, err := p.Poll(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if p.Interval() != ConntrackInterval {
		t.Fatalf("interval at the thresholds = %s, want %s", p.Interval(), ConntrackInterval)
	}
}

func TestConntrackPollerSurvivesAFailedCPURead(t *testing.T) {
	c := routeros.NewFake()
	c.Tables["ip/firewall/connection"] = []routeros.Object{
		{"protocol": "tcp", "src-address": "192.168.88.20:1", "dst-address": "203.0.113.9:443", "orig-bytes": "1", "repl-bytes": "1"}}
	// No system/resource table: the CPU read is a 404 (P19).
	obs, err := NewConntrackPoller().Poll(context.Background(), c)
	if err != nil {
		t.Fatalf("a failed CPU read failed the poll: %v", err)
	}
	if obs.Conntrack.CPULoad != 0 || len(obs.Conntrack.Connections) != 1 {
		t.Fatalf("conntrack = %+v", obs.Conntrack)
	}
	// No connection table at all IS a failed poll: the runner backs off.
	if _, err := NewConntrackPoller().Poll(context.Background(), routeros.NewFake()); err == nil {
		t.Fatal("a router with no connection table answered with no error")
	}
}

func TestSplitAddrPort(t *testing.T) {
	cases := []struct {
		in   string
		addr string
		port int
		ok   bool
	}{
		{"192.168.88.20:51234", "192.168.88.20", 51234, true},
		{"192.168.88.20", "192.168.88.20", 0, true},
		{"[2606:4700:4700::1111]:443", "2606:4700:4700::1111", 443, true},
		{"2606:4700:4700::1111", "2606:4700:4700::1111", 0, true},
		{"::ffff:192.168.88.20:53", "192.168.88.20", 53, true},
		{"192.168.88.20:notaport", "", 0, false},
		{"192.168.88.20:70000", "", 0, false},
		{"", "", 0, false},
		{":443", "", 0, false},
	}
	for _, c := range cases {
		addr, port, ok := splitAddrPort(c.in)
		if ok != c.ok || port != c.port || (ok && addr.String() != c.addr) {
			t.Errorf("splitAddrPort(%q) = %v, %d, %v; want %s, %d, %v", c.in, addr, port, ok, c.addr, c.port, c.ok)
		}
	}
}
