package collect

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// maxLine is the longest line the receiver takes, in bytes, on UDP and TCP
// alike (launch-safety spec S2). A longer one is dropped and counted in
// DroppedOversize. On TCP the count is of the bytes before the '\n'.
const maxLine = 4096

// dropLogEvery is how often a drop log writes, at most (launch-safety spec
// S2).
const dropLogEvery = time.Hour

// SyslogConfig configures the receiver (spec §7).
type SyslogConfig struct {
	Listen    string       // ":1514"
	AllowFrom []netip.Addr // the managed router; anything else is dropped and counted
	RateLimit int          // lines per second, default 50
	Now       func() time.Time
	// Gateway is this computer's default gateway (DefaultGateway). Docker
	// Desktop hands every line over from it, so a line dropped from it is
	// counted in DroppedGateway too. The zero Addr counts nothing.
	Gateway netip.Addr
}

// SyslogStats is surfaced in the collectors status.
type SyslogStats struct {
	Accepted        int64 `json:"accepted"`
	DroppedSource   int64 `json:"droppedSource"`
	DroppedRate     int64 `json:"droppedRate"`
	DroppedOversize int64 `json:"droppedOversize"`
	// DroppedGateway counts the drops in DroppedSource that came from the
	// gateway while the router's own address was known.
	DroppedGateway int64 `json:"droppedGateway"`
}

// DroppedAsDocker says the router's log reaches Amberwall from Docker's own
// address: lines from the gateway were dropped, and none was accepted.
func (s SyslogStats) DroppedAsDocker() bool {
	return s.Accepted == 0 && s.DroppedGateway > 0
}

// SyslogReceiver listens on UDP and TCP for one router's syslog.
type SyslogReceiver struct {
	cfg   SyslogConfig
	stats SyslogStats

	mu       sync.Mutex
	second   int64
	inSecond int

	// sourceDrops and oversizeDrops log the lines dropped for coming from an
	// address that is not the router's, and for being over maxLine: a count
	// and the latest address, at most once an hour, and never the line itself
	// (spec §7; launch-safety spec S2).
	sourceDrops   dropLog
	oversizeDrops dropLog

	// allowMu guards allow, which SetAllowFrom lets the router manager
	// refresh after a (re)connect — a fresh install must not need a restart
	// before the receiver accepts anything (fix round 1, item 6).
	allowMu sync.Mutex
	allow   []netip.Addr

	// connMu guards conns, the set of currently-open TCP connections. Run's
	// ctx-done shutdown goroutine closes every one of them so their reader
	// goroutines can exit (fix round 1, item 2); without this, cancelling ctx
	// only closed the shared listeners, leaving any already-accepted,
	// held-open connection's reader blocked in conn.Read forever.
	connMu sync.Mutex
	conns  map[net.Conn]struct{}
}

// NewSyslogReceiver builds a receiver; call Run to start it.
func NewSyslogReceiver(cfg SyslogConfig) *SyslogReceiver {
	if cfg.RateLimit == 0 {
		cfg.RateLimit = 50
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &SyslogReceiver{cfg: cfg, allow: cfg.AllowFrom,
		sourceDrops:   dropLog{msg: "syslog: dropped lines from addresses that are not the router"},
		oversizeDrops: dropLog{msg: "syslog: dropped lines over the length limit"}}
}

// dropLog counts dropped lines of one kind. It writes one Warn at the first
// drop, so a router whose address changed shows up at once, and then at most
// one every dropLogEvery, with the count since the last one and the latest
// sender's address. It keeps nothing per sender, so a host that sends from
// ever-changing ports or addresses grows nothing (launch-safety spec S2).
type dropLog struct {
	msg string

	mu      sync.Mutex
	count   int64     // dropped since the last Warn
	latest  string    // the latest sender's address, without its port
	written time.Time // when the last Warn was written; zero, long ago, before the first
}

// note counts one line dropped at now from from.
func (d *dropLog) note(now time.Time, from net.Addr) {
	d.mu.Lock()
	d.count++
	d.latest = ipOf(from)
	if now.Sub(d.written) < dropLogEvery {
		d.mu.Unlock()
		return
	}
	n, latest := d.count, d.latest
	d.count, d.written = 0, now
	d.mu.Unlock()
	slog.Warn(d.msg, "count", n, "latest", latest)
}

// ipOf is a sender's address without its port.
func ipOf(a net.Addr) string {
	if ap, err := netip.ParseAddrPort(a.String()); err == nil {
		return ap.Addr().Unmap().String()
	}
	return a.String()
}

// Stats returns the counters.
func (r *SyslogReceiver) Stats() SyslogStats {
	return SyslogStats{
		Accepted:        atomic.LoadInt64(&r.stats.Accepted),
		DroppedSource:   atomic.LoadInt64(&r.stats.DroppedSource),
		DroppedRate:     atomic.LoadInt64(&r.stats.DroppedRate),
		DroppedOversize: atomic.LoadInt64(&r.stats.DroppedOversize),
		DroppedGateway:  atomic.LoadInt64(&r.stats.DroppedGateway),
	}
}

// SetAllowFrom replaces the managed router's address(es) the receiver accepts
// from. Safe to call while Run is active — the router manager calls this on
// every (re)connect (Connect, a confirmed re-pin, and the initial start), so
// a fresh install's first Connect is accepted immediately rather than needing
// a restart first (fix round 1, item 6). An empty list accepts nothing, the
// same rule NewSyslogReceiver's own zero value already follows.
func (r *SyslogReceiver) SetAllowFrom(addrs []netip.Addr) {
	r.allowMu.Lock()
	defer r.allowMu.Unlock()
	r.allow = addrs
}

// allowed reports whether addr is the managed router. An empty allow-list
// accepts nothing: a receiver with no router configured must not ingest a
// stranger's syslog.
func (r *SyslogReceiver) allowed(addr net.Addr) bool {
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return false
	}
	r.allowMu.Lock()
	defer r.allowMu.Unlock()
	for _, a := range r.allow {
		if a == ap.Addr().Unmap() {
			return true
		}
	}
	return false
}

// windowState is admit's pure per-second budget, extracted so it can be
// table-tested without a clock, a receiver or goroutines. Given the window's
// current second/count and a newly observed second, it decides whether to
// admit and returns the window's next state. The window only ever advances
// when sec is strictly greater than the second it has already recorded — a
// second seen at or before that (equal, repeated, or stale/out-of-order) only
// ever accumulates against the existing window, never reopens or rewinds it
// (fix round 1, item 4: with the clock read now taken under admit's lock, the
// only way a caller can still present an out-of-order second is a genuinely
// non-monotonic clock, and this must be exactly as robust to that as to the
// two-goroutine race the lock now prevents outright).
func windowState(second int64, inSecond int, sec int64, limit int) (newSecond int64, newInSecond int, admitted bool) {
	if sec > second {
		second, inSecond = sec, 0
	}
	if inSecond >= limit {
		return second, inSecond, false
	}
	return second, inSecond + 1, true
}

// admit applies the per-second budget (spec §7: 50 lines/s). The clock is
// read only after the lock is held: reading it first (as this used to)
// let two goroutines racing a second boundary present windowState with
// seconds out of order, and — before item 4's stricter-than comparison —
// let a stale read reopen a window that had already moved on, bypassing the
// budget (fix round 1, item 4).
func (r *SyslogReceiver) admit() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	sec := r.cfg.Now().Unix()
	var admitted bool
	r.second, r.inSecond, admitted = windowState(r.second, r.inSecond, sec, r.cfg.RateLimit)
	if !admitted {
		atomic.AddInt64(&r.stats.DroppedRate, 1)
	}
	return admitted
}

// logDroppedSource notes a line from an address that is not the router's in
// the source drop log. Never the line itself, only the address (spec §7).
func (r *SyslogReceiver) logDroppedSource(from net.Addr) {
	r.sourceDrops.note(r.cfg.Now(), from)
}

// dropSource counts a line, or a TCP connection, from an address that is not
// the router's, counts it again when it came from the gateway, and notes it
// in the source drop log.
func (r *SyslogReceiver) dropSource(from net.Addr) {
	atomic.AddInt64(&r.stats.DroppedSource, 1)
	if r.fromGateway(from) {
		atomic.AddInt64(&r.stats.DroppedGateway, 1)
	}
	r.logDroppedSource(from)
}

// fromGateway reports whether addr is the gateway, while the router's own
// address is known. Before that every line is dropped, and one from the
// gateway may be the router's own.
func (r *SyslogReceiver) fromGateway(addr net.Addr) bool {
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return false
	}
	r.allowMu.Lock()
	known := len(r.allow) > 0
	r.allowMu.Unlock()
	return known && ap.Addr().Unmap() == r.cfg.Gateway
}

// logOversize counts a line over maxLine, from UDP or TCP, and notes it in
// the oversize drop log. Content-free, as every log call here must be (spec
// §7): the address and the count, never the line.
func (r *SyslogReceiver) logOversize(from net.Addr) {
	atomic.AddInt64(&r.stats.DroppedOversize, 1)
	r.oversizeDrops.note(r.cfg.Now(), from)
}

// dropCR is bufio.ScanLines' own trailing-\r trim, copied because it is not
// exported: splitDroppingOversizeLines must treat a legitimate line exactly
// the way the default split function does.
func dropCR(data []byte) []byte {
	if len(data) > 0 && data[len(data)-1] == '\r' {
		return data[:len(data)-1]
	}
	return data
}

// splitDroppingOversizeLines is bufio.ScanLines, plus one rule: a token that
// grows past maxLine bytes with no '\n' yet is dropped — oversize is called
// once — and scanning resumes at the byte after the next '\n', rather than
// continuing to accumulate. Left to the plain bufio.ScanLines the scanner
// used to run (bounded only by sc.Buffer's own hard cap), that accumulation
// ended in bufio.ErrTooLong, which stops Scan for good; the reader
// goroutine's own deferred conn.Close() then tore the whole TCP connection
// down over a single oversize line, and every line already in flight on it,
// or still to come on it, was lost with it (Task 29, item 1).
//
// The internal for loop is not cosmetic: bufio.Scanner does not retry a
// split function against data it has already buffered just because the
// previous call both advanced and returned a nil token (the documented
// "need more data" signal is unconditional (0, nil, nil) — Scan's own loop
// falls straight through to its next Read once the token comes back nil,
// even when bytes are still sitting unexamined right after the advance).
// A version of this function that returned as soon as it found the
// terminating '\n' for a dropped line — leaving the next, well-formed line
// sitting fully buffered right behind it — measurably reproduced exactly
// the bug this function exists to fix: Scan blocked in Read for a next
// line that had, in fact, already arrived, because nothing prompted it to
// look at what it had before asking the network for more. Looping here
// until either a real token is produced or the entire buffered slice is
// genuinely exhausted keeps that decision internal, where it belongs.
//
// The oversize check runs before the atEOF final-token branch below (not
// after it, as bufio.ScanLines orders them): the scanner's own buffer can
// never hold more than maxLine+1 bytes (lineScanner's sc.Buffer max), so the
// only way data could ever pass maxLine is the same oversize condition this
// function exists to catch, even if the connection happens to close in the
// same instant — that must still be dropped and counted, not accepted as a
// short final line merely because atEOF also became true on the same read.
//
// Split functions run on the one goroutine reading their connection, so the
// dropping flag this closure captures needs no lock.
func splitDroppingOversizeLines(oversize func()) bufio.SplitFunc {
	dropping := false
	return func(data []byte, atEOF bool) (advance int, token []byte, err error) {
		pos := 0
		for {
			rest := data[pos:]
			if dropping {
				i := bytes.IndexByte(rest, '\n')
				if i < 0 {
					// Nothing usable anywhere left in this buffer: only now
					// is asking Scan to read more data correct.
					return pos + len(rest), nil, nil
				}
				pos += i + 1
				dropping = false
				continue // more may already be sitting right behind it
			}
			if i := bytes.IndexByte(rest, '\n'); i >= 0 {
				return pos + i + 1, dropCR(rest[:i]), nil
			}
			if len(rest) > maxLine {
				oversize()
				dropping = true
				continue
			}
			if atEOF {
				if len(rest) == 0 {
					return pos, nil, nil
				}
				return pos + len(rest), dropCR(rest), nil
			}
			return pos, nil, nil // request more data, keeping what pos already dropped
		}
	}
}

// lineScanner reads one TCP connection a line at a time, as Run's reader
// does. Its buffer holds maxLine+1 bytes and never grows: a line of maxLine
// bytes fits with its '\n', and a longer one is dropped by
// splitDroppingOversizeLines, which calls oversize once for it.
func lineScanner(r io.Reader, oversize func()) *bufio.Scanner {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, maxLine+1), maxLine+1)
	sc.Split(splitDroppingOversizeLines(oversize))
	return sc
}

// trackConn registers an accepted TCP connection so Run's shutdown path can
// close it. It refuses (and the caller must close conn itself) once ctx is
// already done — checked under the same lock closeAllConns uses, so a
// connection accepted in the narrow window around shutdown can never be
// tracked-but-never-closed (fix round 1, item 2).
func (r *SyslogReceiver) trackConn(ctx context.Context, conn net.Conn) bool {
	r.connMu.Lock()
	defer r.connMu.Unlock()
	select {
	case <-ctx.Done():
		return false
	default:
	}
	if r.conns == nil {
		r.conns = map[net.Conn]struct{}{}
	}
	r.conns[conn] = struct{}{}
	return true
}

func (r *SyslogReceiver) untrackConn(conn net.Conn) {
	r.connMu.Lock()
	defer r.connMu.Unlock()
	delete(r.conns, conn)
}

// closeAllConns closes every currently-tracked connection, unblocking any
// reader stuck in conn.Read so it can exit (fix round 1, item 2).
func (r *SyslogReceiver) closeAllConns() {
	r.connMu.Lock()
	defer r.connMu.Unlock()
	for conn := range r.conns {
		_ = conn.Close()
	}
}

func (r *SyslogReceiver) handle(ctx context.Context, from net.Addr, raw string, out chan<- Observation) {
	if !r.allowed(from) {
		r.dropSource(from)
		return
	}
	// UDP's length check: a TCP line over maxLine never gets this far,
	// because lineScanner has already dropped it.
	if len(raw) > maxLine {
		r.logOversize(from)
		return
	}
	if !r.admit() {
		return
	}
	line, ok := ParseSyslog(raw, r.cfg.Now())
	if !ok {
		return
	}
	atomic.AddInt64(&r.stats.Accepted, 1)
	select {
	case out <- Observation{Kind: KindSyslog, At: line.At, Syslog: &line}:
	case <-ctx.Done():
	}
}

// Run listens until ctx is done. UDP and TCP share the same address.
func (r *SyslogReceiver) Run(ctx context.Context, out chan<- Observation) error {
	var lc net.ListenConfig
	udp, err := lc.ListenPacket(ctx, "udp", r.cfg.Listen)
	if err != nil {
		return err
	}
	defer func() { _ = udp.Close() }()
	tcp, err := lc.Listen(ctx, "tcp", r.cfg.Listen)
	if err != nil {
		return err
	}
	defer func() { _ = tcp.Close() }()
	go func() {
		<-ctx.Done()
		_ = udp.Close()
		_ = tcp.Close()
		// Closing the listeners only stops new connections; every
		// already-accepted, held-open connection's reader is still blocked in
		// conn.Read until its own connection is closed too (fix round 1,
		// item 2).
		r.closeAllConns()
	}()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 65535)
		for {
			n, from, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			r.handle(ctx, from, string(buf[:n]), out)
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			// The source is checked here, at accept time — before the
			// connection is tracked or a reader goroutine spawned for it —
			// rather than left solely to handle's own per-line check inside
			// that reader (M7, whole-branch review). Without this, any host
			// that can reach the port can hold open unlimited connections
			// (and their goroutines) merely by connecting, never sending a
			// byte.
			if !r.allowed(conn.RemoteAddr()) {
				r.dropSource(conn.RemoteAddr())
				_ = conn.Close()
				continue
			}
			if !r.trackConn(ctx, conn) {
				_ = conn.Close() // ctx is already done: nothing will ever read this
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer r.untrackConn(conn)
				defer func() { _ = conn.Close() }()
				// Spike S7: RouterOS holds the TCP connection open, so this
				// must read line-at-a-time. Waiting for the peer to close
				// would see nothing, ever.
				sc := lineScanner(conn, func() { r.logOversize(conn.RemoteAddr()) })
				for sc.Scan() {
					r.handle(ctx, conn.RemoteAddr(), sc.Text(), out)
				}
			}()
		}
	}()
	wg.Wait()
	return nil
}
