//go:build integration

package engine

import (
	"context"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/feeds"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

func chrEnv(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

const (
	// signInRetryEvery is how long a sign-in that must succeed waits between
	// attempts while the CHR refuses it; signInWaitAtMost is how long it goes
	// on for, from the first attempt.
	//
	// RouterOS 7.23.6 and later long-term, and 7.24.3 and later (7.25 among
	// them), slow every sign-in after a failed one and refuse even the right
	// credentials for a while after a few (CVE-2026-16347). The managed phase
	// runs this package's tests and none of them fails a sign-in on purpose,
	// so a wait here means some other sign-in failed first.
	signInRetryEvery = 10 * time.Second
	signInWaitAtMost = 2 * time.Minute
)

// signInWaitingOutRefusals signs in to the CHR for a test that must succeed.
//
// A refusal is waited out, because the delay a failed sign-in leaves behind is
// RouterOS's and not the test's: one attempt every signInRetryEvery until
// signInWaitAtMost has passed since the first, each attempt with a timeout of
// its own so a caller's context cannot cut the wait short. Any other failure,
// and the last refusal once the wait is over, goes back to the caller, which
// owns the message.
func signInWaitingOutRefusals(t *testing.T, cfg routeros.SSHConfig) (*routeros.SSH, error) {
	t.Helper()
	first := time.Now()
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		s, err := routeros.DialSSH(ctx, cfg)
		cancel()
		if err == nil {
			return s, nil
		}
		if routeros.ClassifySSHError(err) != routeros.SSHFailureAuthRefused {
			return nil, err
		}
		if time.Since(first) >= signInWaitAtMost {
			return nil, err
		}
		t.Logf("the CHR refused the sign-in as %s; waiting out RouterOS's failed-login delay: %v", cfg.User, err)
		time.Sleep(signInRetryEvery)
	}
}

// TestManagedIntegrationUsage proves the usage pipeline against real
// RouterOS (spec §15, P18): the conntrack poller reads the shapes 7.24
// actually prints, the unit attributes and counts them, the writer lands
// them, the WAN minute lands from two interface polls, and the scheduler
// folds an hour and leaves a mark. The rig's traffic is all private space
// (QEMU user networking), so CountReserved — the option that exists for this
// test alone — lets it count. Reboots, Wi-Fi and real rates stay on the
// bench (spec §16).
func TestManagedIntegrationUsage(t *testing.T) {
	if os.Getenv("AW_CHR_MANAGED") != "1" {
		t.Skip("AW_CHR_MANAGED is not 1: this phase needs the CHR the take-over left managed (make integration-managed)")
	}
	ctx := context.Background()
	client, err := routeros.NewREST(routeros.RESTConfig{Host: chrEnv("AW_CHR_HOST", "127.0.0.1:18443"),
		User: "amberwall", Password: os.Getenv("AW_CHR_AW_PASSWORD"), Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	st := testStore(t)

	// ── the poller reads real rows ───────────────────────────────────────
	poller := collect.NewConntrackPoller()
	first, err := poller.Poll(ctx, client)
	if err != nil {
		t.Fatalf("the conntrack poll against the CHR: %v", err)
	}
	ct := first.Conntrack
	if ct.Entries == 0 {
		logRouterState(ctx, t, client)
		t.Fatal("the CHR reports no connections at all; this test's own REST session should be one")
	}
	if ct.Unreadable != 0 {
		t.Fatalf("%d of %d rows could not be read: RouterOS prints a shape the parser does not know", ct.Unreadable, ct.Entries)
	}
	// The test host's address as the CHR sees it: the source of a TCP
	// connection to port 443 whose far end is the CHR itself — reserved space
	// under QEMU user networking (10.0.2.15), which is how it differs from the
	// CHR's own DoH sessions to public resolvers on the same port.
	host := ""
	for _, c := range ct.Connections {
		if dst, err := netip.ParseAddr(c.Dst); err == nil && c.Proto == "tcp" && c.DstPort == 443 && feeds.Reserved(dst) {
			host = c.Src
			break
		}
	}
	if host == "" {
		logRouterState(ctx, t, client)
		t.Fatalf("no connection to port 443 among %d rows: %+v", len(ct.Connections), ct.Connections)
	}
	t.Logf("the test host is %s to the CHR; %d connections in the table", host, ct.Entries)

	// ── a device that owns that address, and a unit that counts it ───────
	at := first.At
	dev, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:00:00:77", At: at.Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.RecordIP(ctx, dev.ID, host, at.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	eng := New(st, Config{})
	u := NewUsage(UsageConfig{Store: st, Attr: eng.Attribution(), CountReserved: true, Local: time.UTC})
	eng.SetUsage(u)
	if err := eng.Process(ctx, first); err != nil {
		t.Fatal(err)
	}
	ifaces := collect.NewInterfacePoller()
	for range 3 {
		// Some traffic of our own between polls, on the same kept-alive
		// session: a print is bytes both ways on the tuple the first poll saw.
		if _, err := client.Print(ctx, "system/resource", nil); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		io, err := ifaces.Poll(ctx, client)
		if err != nil {
			t.Fatal(err)
		}
		if err := eng.Process(ctx, io); err != nil {
			t.Fatal(err)
		}
		obs, err := poller.Poll(ctx, client)
		if err != nil {
			t.Fatal(err)
		}
		if err := eng.Process(ctx, obs); err != nil {
			t.Fatal(err)
		}
	}
	if err := eng.Tick(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}

	// ── the rows landed ──────────────────────────────────────────────────
	got, err := st.Usage.MinuteTotals(ctx, dev.ID, at.Add(-time.Minute), time.Now().Add(time.Minute))
	if err != nil || got.Up == 0 || got.Down == 0 {
		t.Fatalf("the host's minutes after four polls = %+v %v, want bytes both ways", got, err)
	}
	dests, err := st.Usage.Destinations(ctx, dev.ID, at.Add(-time.Hour), time.Now().Add(time.Hour), 10)
	if err != nil {
		t.Fatal(err)
	}
	rest := false
	for _, d := range dests {
		if d.Port == 443 && d.Proto == "tcp" && d.Conns > 0 {
			rest = true
		}
	}
	if !rest {
		t.Fatalf("no destination on 443/tcp for the host: %+v", dests)
	}
	wan, err := st.Usage.WANTotals(ctx, at.Add(-time.Minute), time.Now().Add(time.Minute))
	if err != nil || wan.Up+wan.Down == 0 {
		t.Fatalf("the WAN minutes after three interface polls = %+v %v, want bytes", wan, err)
	}
	if r, ok := u.Rate(dev.ID, time.Now()); !ok {
		t.Fatal("no fresh rate for the host after four polls")
	} else {
		t.Logf("the host's rate: up %d B/s, down %d B/s", r.UpBps, r.DownBps)
	}
	if last := u.Last(); last.Interval != collect.ConntrackInterval || last.Entries == 0 {
		t.Fatalf("last = %+v", last)
	}

	// ── the scheduler folds the hour and leaves a mark ───────────────────
	r := NewRollups(RollupsConfig{Store: st, Local: time.UTC})
	if err := r.Tick(ctx, time.Now().Add(time.Hour+RollupLag)); err != nil {
		t.Fatal(err)
	}
	mark, ok, err := st.Usage.RollupMark(ctx, "usage_1h")
	if err != nil || !ok {
		t.Fatalf("no mark after the tick: %v %v", ok, err)
	}
	hourStart := at.UTC().Truncate(time.Hour)
	folded, err := st.Usage.HourTotals(ctx, dev.ID, hourStart, hourStart.Add(time.Hour))
	if err != nil || folded.Up+folded.Down == 0 {
		t.Fatalf("the hour did not fold: %+v %v (mark %v)", folded, err, mark)
	}
	for _, s := range r.Status() {
		if s.LastError != "" {
			t.Fatalf("job %s: %s", s.Name, s.LastError)
		}
	}
}

// logRouterState records what the router says about its own connection
// tracking, and how long it has been up. The usage test has only ever failed
// a few seconds after a reboot, on an empty connection table, and this is the
// measurement that tells the next such failure apart. It never retries and
// never fails the test itself.
func logRouterState(ctx context.Context, t *testing.T, client routeros.Client) {
	t.Helper()
	for _, read := range []struct {
		path  string
		props []string
	}{
		{"ip/firewall/connection/tracking", []string{"enabled", "total-entries"}},
		{"system/resource", []string{"uptime"}},
	} {
		rows, err := client.Print(ctx, read.path, &routeros.PrintOptions{PropList: read.props})
		if err != nil {
			t.Logf("/%s: %v", read.path, err)
			continue
		}
		t.Logf("/%s: %v", read.path, rows)
	}
}

// chrREST signs in to the managed CHR over REST, as TestManagedIntegrationUsage does.
func chrREST(t *testing.T) *routeros.REST {
	t.Helper()
	client, err := routeros.NewREST(routeros.RESTConfig{Host: chrEnv("AW_CHR_HOST", "127.0.0.1:18443"),
		User: "amberwall", Password: os.Getenv("AW_CHR_AW_PASSWORD"), Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// chrSignIn signs in to the CHR over SSH as amberwall, with the key the
// take-over left, and signs out again: two account lines.
func chrSignIn(t *testing.T) {
	t.Helper()
	key, err := os.ReadFile(os.Getenv("AW_CHR_KEY"))
	if err != nil {
		t.Fatalf("the managed rig's key: %v", err)
	}
	s, err := signInWaitingOutRefusals(t, routeros.SSHConfig{Host: chrEnv("AW_CHR_SSH", "127.0.0.1:2222"),
		User: "amberwall", PrivateKey: key})
	if err != nil {
		t.Fatalf("ssh to the CHR: %v", err)
	}
	_ = s.Close()
}

// chrLine is one datagram the CHR sent, and the moment it arrived.
type chrLine struct {
	raw string
	at  time.Time
}

// chrSyslog points the CHR's remote log action at a UDP socket of this
// test's own, and hands every datagram that arrives to the channel it
// returns. The CHR reaches this host at 10.0.2.2 under QEMU user networking,
// so the socket listens on every interface. The action's source address is
// 0.0.0.0 while the test runs, so the router sends from whichever address
// reaches the host; the rendered one is the main network's gateway. The
// action's address, port and source address are put back when the test ends.
func chrSyslog(t *testing.T, client routeros.Client) <-chan chrLine {
	t.Helper()
	ctx := context.Background()
	pc, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	rows, err := client.Print(ctx, "system/logging/action", &routeros.PrintOptions{Query: []string{"name=awremote"}})
	if err != nil || len(rows) != 1 {
		t.Fatalf("the remote log action: %d rows, %v", len(rows), err)
	}
	id := rows[0][".id"]
	was := map[string]string{}
	for _, k := range []string{"remote", "remote-port", "src-address"} {
		if v, ok := rows[0][k]; ok {
			was[k] = v
		}
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	if err := client.Set(ctx, "system/logging/action", id, map[string]string{
		"remote": chrEnv("AW_CHR_HOST_ADDR", "10.0.2.2"), "remote-port": strconv.Itoa(port), "src-address": "0.0.0.0"}); err != nil {
		t.Fatalf("pointing the remote log action at this test: %v", err)
	}
	t.Cleanup(func() {
		if err := client.Set(context.Background(), "system/logging/action", id, was); err != nil {
			t.Errorf("the remote log action could not be put back to %v: %v", was, err)
		}
	})
	lines := make(chan chrLine, 4096)
	go func() {
		buf := make([]byte, 65535)
		for {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			select {
			case lines <- chrLine{raw: string(buf[:n]), at: time.Now()}:
			default: // the tests read as they go; a full channel drops rather than blocks
			}
		}
	}()
	return lines
}

// bsdHeaderTime is the time in a BSD syslog header.
var bsdHeaderTime = regexp.MustCompile(`^<\d{1,3}>([A-Z][a-z]{2} [ 0-9]\d \d{2}:\d{2}:\d{2}) `)

// headerBehind is how far a line's header time is behind the moment it
// arrived, both read as UTC, and false for a line with no header time.
func headerBehind(l chrLine) (time.Duration, bool) {
	m := bsdHeaderTime.FindStringSubmatch(l.raw)
	if m == nil {
		return 0, false
	}
	h, err := time.Parse("Jan _2 15:04:05", m[1])
	if err != nil {
		return 0, false
	}
	at := l.at.UTC()
	h = time.Date(at.Year(), h.Month(), h.Day(), h.Hour(), h.Minute(), h.Second(), 0, time.UTC)
	return at.Sub(h), true
}

// TestManagedIntegrationSyslogArrivalTimeAndTheZoneLoop is RC-5 (launch-
// safety spec §7, S2). The router's clock goes to New York's zone, at least
// four hours west of this test's, for two minutes, then back. Real lines keep
// arriving, each parses and is dated the moment it arrived, and the engine
// raises no telemetry_gap. Dated from their headers, the lines would have
// looked hours old, and each tick would have raised the alarm the next line
// acknowledged. The headers' offset is logged: it is RC-5's reading.
func TestManagedIntegrationSyslogArrivalTimeAndTheZoneLoop(t *testing.T) {
	if os.Getenv("AW_CHR_MANAGED") != "1" {
		t.Skip("AW_CHR_MANAGED is not 1: this phase needs the CHR the take-over left managed (make integration-managed)")
	}
	ctx := context.Background()
	newYork, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	_, here := time.Now().Zone()
	_, there := time.Now().In(newYork).Zone()
	if here-there < 4*3600 {
		t.Fatalf("this test runs in %s, less than four hours east of New York: run it with TZ=UTC", time.Local)
	}
	client := chrREST(t)
	clock, err := client.Print(ctx, "system/clock", nil)
	if err != nil || len(clock) != 1 {
		t.Fatalf("system/clock: %d rows, %v", len(clock), err)
	}
	zone := clock[0]["time-zone-name"]
	if _, err := client.Command(ctx, "system/clock/set", map[string]string{"time-zone-name": "America/New_York"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := client.Command(context.Background(), "system/clock/set", map[string]string{"time-zone-name": zone}); err != nil {
			t.Errorf("the router's time zone could not be put back to %s: %v", zone, err)
		}
	})
	lines := chrSyslog(t, client)
	st := testStore(t)
	eng := New(st, Config{})
	ifaces := collect.NewInterfacePoller()
	parsed := 0
	var behind []time.Duration
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	end := time.Now().Add(2 * time.Minute)
	for time.Now().Before(end) {
		chrSignIn(t)
		// The router answers its polls, so a silent log would be a real gap.
		obs, err := ifaces.Poll(ctx, client)
		if err != nil {
			t.Fatal(err)
		}
		if err := eng.Process(ctx, obs); err != nil {
			t.Fatal(err)
		}
		for more := true; more; {
			select {
			case l := <-lines:
				line, ok := collect.ParseSyslog(l.raw, l.at)
				if !ok {
					t.Fatalf("a line from the router did not parse: %q", l.raw)
				}
				if !line.At.Equal(l.at) {
					t.Fatalf("a line arrived at %v and is dated %v: %q", l.at, line.At, l.raw)
				}
				parsed++
				if d, ok := headerBehind(l); ok {
					behind = append(behind, d.Round(time.Minute))
				}
				if err := eng.Process(ctx, collect.Observation{Kind: collect.KindSyslog, At: line.At, Syslog: &line}); err != nil {
					t.Fatal(err)
				}
			default:
				more = false
			}
		}
		if err := eng.Tick(ctx, time.Now()); err != nil {
			t.Fatal(err)
		}
		<-tick.C
	}
	if parsed == 0 {
		t.Fatal("no line arrived from the router in two minutes")
	}
	t.Logf("RC-5: %d lines in two minutes; their headers were behind their arrival by %v", parsed, behind)
	alarms, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "telemetry_gap"})
	if err != nil {
		t.Fatal(err)
	}
	if len(alarms) != 0 {
		t.Fatalf("telemetry_gap was raised %d times: %+v", len(alarms), alarms)
	}
}

// TestManagedIntegrationSyslogLongestLine is RC-6 (launch-safety spec §7,
// S2): every line the router sends while this test runs fits the receiver's
// limit of 4 096 bytes, a lookup of a 253-character name among them, and
// that lookup still parses as one. So does every line in the router's own
// memory log, which holds what the earlier tests of this phase made the
// router say. The longest of each is logged: it is RC-6's reading.
func TestManagedIntegrationSyslogLongestLine(t *testing.T) {
	if os.Getenv("AW_CHR_MANAGED") != "1" {
		t.Skip("AW_CHR_MANAGED is not 1: this phase needs the CHR the take-over left managed (make integration-managed)")
	}
	ctx := context.Background()
	client := chrREST(t)
	lines := chrSyslog(t, client)
	name := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 56) + ".test"
	if len(name) != 253 {
		t.Fatalf("the name has %d characters", len(name))
	}
	key, err := os.ReadFile(os.Getenv("AW_CHR_KEY"))
	if err != nil {
		t.Fatalf("the managed rig's key: %v", err)
	}
	s, err := signInWaitingOutRefusals(t, routeros.SSHConfig{Host: chrEnv("AW_CHR_SSH", "127.0.0.1:2222"),
		User: "amberwall", PrivateKey: key})
	if err != nil {
		t.Fatalf("ssh to the CHR: %v", err)
	}
	defer func() { _ = s.Close() }()
	// The name does not exist: the lookup's own line is what this is for.
	out, err := s.ExecRaw(ctx, ":do { :resolve "+name+" } on-error={}")
	t.Logf(":resolve of the 253-character name: %q %v", strings.TrimSpace(out), err)
	longest, seen, lookup := 0, 0, false
	wait := time.After(20 * time.Second)
reading:
	for {
		select {
		case l := <-lines:
			seen++
			longest = max(longest, len(l.raw))
			if len(l.raw) > 4096 {
				t.Errorf("a line of %d bytes: %.200q", len(l.raw), l.raw)
			}
			if line, ok := collect.ParseSyslog(l.raw, l.at); ok && line.DNS != nil && line.DNS.Name == name {
				lookup = true
			}
		case <-wait:
			break reading
		}
	}
	t.Logf("RC-6: %d lines arrived while this test ran; the longest was %d bytes", seen, longest)
	if !lookup {
		t.Error("no line naming the 253-character lookup arrived and parsed as one")
	}
	// The memory log, as a syslog line: "<PRI>Mmm dd hh:mm:ss " is at most 21
	// bytes, then the router's name, a space and the message.
	id, err := client.Print(ctx, "system/identity", nil)
	if err != nil || len(id) != 1 {
		t.Fatalf("system/identity: %d rows, %v", len(id), err)
	}
	logged, err := client.Print(ctx, "log", nil)
	if err != nil {
		t.Fatal(err)
	}
	longestLogged := 0
	for _, row := range logged {
		n := 21 + len(id[0]["name"]) + 1 + len(row["message"])
		longestLogged = max(longestLogged, n)
		if n > 4096 {
			t.Errorf("the memory log holds a line of %d bytes: %.200q", n, row["message"])
		}
	}
	t.Logf("RC-6: the memory log holds %d lines; the longest would be %d bytes", len(logged), longestLogged)
}
