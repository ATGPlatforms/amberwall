package collect

import (
	"context"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// The conntrack poller's cadence (spec §4, master §8.1): ten seconds, and
// thirty while the table is large or the router is busy.
const (
	ConntrackInterval     = 10 * time.Second
	ConntrackSlowInterval = 30 * time.Second
	ConntrackManyEntries  = 5000
	ConntrackBusyCPU      = 70
)

// conntrackProps is the whole proplist. Master §8.1's timeout is not read:
// nothing needs it. The ports are asked for as properties of their own
// because that is how RouterOS answers over REST: the addresses come back
// bare, with the port beside them (the joined "addr:port" form the CLI prints
// is still read, for routers that answer with it).
var conntrackProps = []string{"src-address", "src-port", "dst-address", "dst-port",
	"protocol", "orig-bytes", "repl-bytes"}

type conntrackPoller struct {
	mu   sync.Mutex
	slow bool
}

// NewConntrackPoller reads the router's IPv4 connection table (spec §4). The
// IPv6 table is not printed (D14): there is no IPv6 neighbour tracking to
// attribute against.
func NewConntrackPoller() Poller { return &conntrackPoller{} }

func (*conntrackPoller) Name() string { return "conntrack" }

// Interval answers from the last poll. The runner re-reads it after every
// poll (P8), so a stretch or a return is honoured within one poll.
func (p *conntrackPoller) Interval() time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.slow {
		return ConntrackSlowInterval
	}
	return ConntrackInterval
}

func (p *conntrackPoller) Poll(ctx context.Context, c routeros.Client) (Observation, error) {
	rows, err := c.Print(ctx, "ip/firewall/connection", &routeros.PrintOptions{PropList: conntrackProps})
	if err != nil {
		return Observation{}, err
	}
	ct := &Conntrack{Entries: len(rows), Interval: p.Interval()}
	for _, row := range rows {
		src, sport, ok1 := splitAddrPort(row["src-address"])
		dst, dport, ok2 := splitAddrPort(row["dst-address"])
		// The address may carry its port or not (over REST it does not): when
		// it does not, the port is its own property, and a property that is
		// there but is not a number makes the row as unreadable as a
		// malformed address does.
		if sport == 0 {
			var ok bool
			if sport, ok = portProperty(row["src-port"]); !ok {
				ok1 = false
			}
		}
		if dport == 0 {
			var ok bool
			if dport, ok = portProperty(row["dst-port"]); !ok {
				ok2 = false
			}
		}
		orig, err1 := parseUint(row["orig-bytes"])
		repl, err2 := parseUint(row["repl-bytes"])
		if !ok1 || !ok2 || err1 != nil || err2 != nil {
			// One row, not the poll: ten seconds of every device's bytes is
			// not the price of a row RouterOS printed strangely.
			ct.Unreadable++
			continue
		}
		ct.Connections = append(ct.Connections, Connection{Proto: row["protocol"],
			Src: src.String(), Dst: dst.String(), SrcPort: sport, DstPort: dport,
			OrigBytes: int64(orig), ReplBytes: int64(repl)})
	}
	if ct.Unreadable > 0 {
		slog.Warn("conntrack rows could not be read", "rows", ct.Unreadable, "entries", ct.Entries)
	}
	// Best-effort (P19): a failed CPU read leaves the figure at 0 and the
	// interval decision to the entry count. The resource poller already
	// reports this menu's health.
	if res, rerr := c.Print(ctx, "system/resource", &routeros.PrintOptions{PropList: []string{"cpu-load"}}); rerr == nil && len(res) > 0 {
		if cpu, cerr := parseInt(res[0]["cpu-load"]); cerr == nil {
			ct.CPULoad = cpu
		}
	}
	p.mu.Lock()
	p.slow = ct.Entries > ConntrackManyEntries || ct.CPULoad > ConntrackBusyCPU
	p.mu.Unlock()
	return Observation{Kind: KindConntrack, At: time.Now(), Conntrack: ct}, nil
}

// splitAddrPort reads RouterOS's "addr:port" (TCP, UDP) and bare "addr"
// (ICMP and the rest): the split is on the LAST colon, and only when what
// follows is a port number and what precedes is an address. A bracketed IPv6
// form is read the same way although the IPv4 table never carries one, and a
// 4-in-6 address is returned as its IPv4 self.
func splitAddrPort(s string) (netip.Addr, int, bool) {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap(), 0, true
	}
	i := strings.LastIndexByte(s, ':')
	if i <= 0 {
		return netip.Addr{}, 0, false
	}
	port, err := strconv.Atoi(s[i+1:])
	if err != nil || port < 0 || port > 65535 {
		return netip.Addr{}, 0, false
	}
	a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s[:i], "["), "]"))
	if err != nil {
		return netip.Addr{}, 0, false
	}
	return a.Unmap(), port, true
}

// portProperty reads a port from its own property (the REST shape, where the
// address comes back bare and the port travels beside it). No property at all
// — an absent one, or an empty one, as parseInt reads every other counter
// here — is port 0, which is what a protocol without ports (ICMP and the
// rest) has; anything else has to be a port, by the same bound splitAddrPort
// puts on the joined form, or the row cannot be read.
func portProperty(raw string) (int, bool) {
	p, err := parseInt(raw)
	if err != nil || p < 0 || p > 65535 {
		return 0, false
	}
	return p, true
}
