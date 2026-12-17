package api

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/engine"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

func conntrackObs(at time.Time, conns ...collect.Connection) collect.Observation {
	return collect.Observation{Kind: collect.KindConntrack, At: at,
		Conntrack: &collect.Conntrack{Connections: conns, Entries: len(conns), Interval: 10 * time.Second}}
}

func wanObs(at time.Time, rx, tx uint64) collect.Observation {
	return collect.Observation{Kind: collect.KindInterfaces, At: at,
		Interfaces: []collect.InterfaceStats{{Name: "ether1", RxBytes: rx, TxBytes: tx, Running: true}},
		WAN:        &collect.WANState{Interface: "ether1", Running: true, HasAddress: true, FromDHCPClient: true}}
}

func TestStatusCarriesTheTopTalkersAndToday(t *testing.T) {
	var eng *engine.Engine
	ts, c, st := testServerWithConfig(t, func(cfg *Config) {
		eng = cfg.Engine
		eng.SetUsage(engine.NewUsage(engine.UsageConfig{Store: cfg.Store, Attr: eng.Attribution(), Local: time.UTC}))
	})
	setupAndLogin(t, c, ts.URL)
	ctx := context.Background()
	// Two polls ending two seconds ago, so the rates are fresh when the
	// status is built.
	at := time.Now().UTC().Add(-12 * time.Second)
	dev, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:00:00:01", At: at.Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.RecordIP(ctx, dev.ID, "192.168.88.20", at.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.Rename(ctx, dev.ID, "Kids iPad"); err != nil {
		t.Fatal(err)
	}
	for _, o := range []collect.Observation{
		conntrackObs(at, collect.Connection{Proto: "tcp", Src: "192.168.88.20", SrcPort: 1, Dst: "203.0.113.9", DstPort: 443}),
		conntrackObs(at.Add(10*time.Second), collect.Connection{Proto: "tcp", Src: "192.168.88.20", SrcPort: 1, Dst: "203.0.113.9", DstPort: 443, OrigBytes: 100, ReplBytes: 200}),
		wanObs(at, 1000, 500),
		wanObs(at.Add(5*time.Second), 1300, 600),
	} {
		if err := eng.Process(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	_, body := doJSON(t, c, "GET", ts.URL+"/api/v1/status", "")
	usage, _ := body["usage"].(map[string]any)
	talkers, _ := usage["topTalkers"].([]any)
	if len(talkers) != 1 {
		t.Fatalf("topTalkers = %v", usage["topTalkers"])
	}
	tk := talkers[0].(map[string]any)
	if tk["deviceId"].(float64) != float64(dev.ID) || tk["name"] != "Kids iPad" || tk["upBps"].(float64) != 10 || tk["downBps"].(float64) != 20 {
		t.Fatalf("talker = %v, want Kids iPad at 10/20 B/s", tk)
	}
	today, _ := usage["today"].(map[string]any)
	if today["up"].(float64) != 100 || today["down"].(float64) != 200 || today["routerUp"].(float64) != 100 || today["routerDown"].(float64) != 300 {
		t.Fatalf("today = %v", today)
	}
}

func TestStatusUsageIsEmptyWithoutAUnit(t *testing.T) {
	ts, c, _ := testServer(t)
	setupAndLogin(t, c, ts.URL)
	_, body := doJSON(t, c, "GET", ts.URL+"/api/v1/status", "")
	usage, _ := body["usage"].(map[string]any)
	if talkers, ok := usage["topTalkers"].([]any); !ok || len(talkers) != 0 {
		t.Fatalf("topTalkers without a unit = %v, want []", usage["topTalkers"])
	}
	if today, _ := usage["today"].(map[string]any); today["up"].(float64) != 0 {
		t.Fatalf("today without a unit = %v", today)
	}
}

// TestTotalsSinceIncludesTheHourContainingTheWindowStart pins P4
// (m3c.md:355-357): before the fix, a from landing mid-hour excluded the
// usage_1h row for the hour it starts in (ts >= from failed it) and never
// read that hour's minutes directly either, since the minute sum starts at
// hoursEnd, not from.
func TestTotalsSinceIncludesTheHourContainingTheWindowStart(t *testing.T) {
	_, _, st, srv := newTestServer(t)
	ctx := context.Background()
	dev, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:00:00:01", At: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	hour := time.Now().UTC().Truncate(time.Hour)
	from := hour.Add(37 * time.Minute) // the nominal window start, mid-hour
	if err := st.Usage.AddBatch(ctx, []store.UsageMinute{
		{DeviceID: dev.ID, TS: hour.Add(10 * time.Minute), Up: 50, Down: 60}, // before from, inside from's hour
		{DeviceID: dev.ID, TS: hour.Add(45 * time.Minute), Up: 5, Down: 6},   // after from
	}, nil, nil); err != nil {
		t.Fatal(err)
	}
	got, err := srv.totalsSince(ctx, dev.ID, from, hour.Add(50*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if got.Up != 55 || got.Down != 66 {
		t.Fatalf("totalsSince(from mid-hour) = %+v, want 55/66 (both minutes, once from is truncated to the hour that contains it)", got)
	}
}

func TestDeviceDetailCarriesUsageAndDestinations(t *testing.T) {
	ts, c, st := testServer(t)
	setupAndLogin(t, c, ts.URL)
	ctx := context.Background()
	now := time.Now().UTC()
	dev, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:00:00:01", At: now.Add(-48 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	minute := now.Truncate(time.Minute)
	hour := now.Truncate(time.Hour)
	// The window the API measures "today" in: the server's own midnight (no
	// usage unit is wired here), which is the household's local one.
	y, m, d := time.Now().Date()
	midnight := time.Date(y, m, d, 0, 0, 0, 0, time.Local)
	// The hours job has folded through two hours ago; minutes carry the rest.
	if err := st.Usage.SetRollupMark(ctx, "usage_1h", hour.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.Usage.AddBatch(ctx, []store.UsageMinute{
		{DeviceID: dev.ID, TS: minute, Up: 10, Down: 20},
		{DeviceID: dev.ID, TS: hour.Add(-30 * time.Minute), Up: 1, Down: 2},     // inside the unfolded tail: minutes carry it
		{DeviceID: dev.ID, TS: hour.Add(-30 * time.Hour), Up: 1000, Down: 1000}, // folded below: hours carry it, minutes must not double it
		{DeviceID: 999, TS: minute, Up: 7, Down: 7},                             // somebody else
	}, []store.UsageDest{
		{DeviceID: dev.ID, TS: hour, IP: "203.0.113.10", Port: 443, Proto: "tcp", Name: "video.example", Up: 5, Down: 5000, Conns: 2},
		{DeviceID: dev.ID, TS: hour.Add(-time.Hour), IP: "203.0.113.11", Port: 443, Proto: "tcp", Name: "video.example", Up: 5, Down: 1000, Conns: 1},
		{DeviceID: dev.ID, TS: hour, IP: "198.51.100.7", Port: 22, Proto: "tcp", Up: 300, Down: 20, Conns: 1},
		{DeviceID: dev.ID, TS: hour.Add(-30 * time.Hour), IP: "192.0.2.1", Port: 0, Proto: "icmp", Up: 9999, Down: 9999, Conns: 9}, // outside the day
	}, nil); err != nil {
		t.Fatal(err)
	}
	// One folded hour, thirty hours ago — outside today wherever local
	// midnight falls — and one from twenty days ago (in the month, outside
	// the week).
	if err := st.Usage.RollupHours(ctx, hour.Add(-30*time.Hour), hour.Add(-29*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.Usage.AddBatch(ctx, []store.UsageMinute{{DeviceID: dev.ID, TS: hour.Add(-20 * 24 * time.Hour), Up: 400, Down: 400}}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.Usage.RollupHours(ctx, hour.Add(-20*24*time.Hour), hour.Add(-20*24*time.Hour).Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	_, body := doJSON(t, c, "GET", fmt.Sprintf("%s/api/v1/devices/%d", ts.URL, dev.ID), "")
	usage, _ := body["usage"].(map[string]any)
	if _, has := usage["now"]; has {
		t.Fatalf("now with no usage unit = %v, want absent", usage["now"])
	}
	// Today is the current minute (10/20) and, unless the test runs in the
	// first hour after local midnight, the tail minute (1/2) too: the tail
	// sits at hour.Add(-30*time.Minute) with hour := now.Truncate(time.Hour),
	// which stays pinned at midnight for the whole first hour of the day,
	// not just its first half.
	today, _ := usage["today"].(map[string]any)
	if up, down := today["up"].(float64), today["down"].(float64); up < 10 || up > 11 || down < 20 || down > 22 {
		t.Fatalf("today = %v, want 10–11 up and 20–22 down (since %v)", today, midnight)
	}
	week, _ := usage["week"].(map[string]any)
	if week["up"].(float64) != 1011 || week["down"].(float64) != 1022 {
		t.Fatalf("week = %v, want 1011/1022: the folded hour once, the two minutes once, nothing doubled", week)
	}
	month, _ := usage["month"].(map[string]any)
	if month["up"].(float64) != 1411 || month["down"].(float64) != 1422 {
		t.Fatalf("month = %v, want 1411/1422", month)
	}
	dests, _ := body["destinations"].([]any)
	if len(dests) != 2 {
		t.Fatalf("destinations = %v, want the named group and the address, not the row outside the day", dests)
	}
	first := dests[0].(map[string]any)
	if first["name"] != "video.example" || first["address"] != "" || first["port"].(float64) != 443 ||
		first["down"].(float64) != 6000 || first["conns"].(float64) != 3 {
		t.Fatalf("first destination = %v", first)
	}
	second := dests[1].(map[string]any)
	if second["name"] != "" || second["address"] != "198.51.100.7" || second["port"].(float64) != 22 || second["proto"] != "tcp" {
		t.Fatalf("second destination = %v", second)
	}
	if usage["lookupLogOff"] != false {
		t.Fatalf("lookupLogOff with the log on = %v", usage["lookupLogOff"])
	}
	// With the log off, the page can say why a row is unnamed.
	if err := st.Settings.Set(ctx, store.SettingDNSQueryLog, "off"); err != nil {
		t.Fatal(err)
	}
	_, body = doJSON(t, c, "GET", fmt.Sprintf("%s/api/v1/devices/%d", ts.URL, dev.ID), "")
	if usage, _ := body["usage"].(map[string]any); usage["lookupLogOff"] != true {
		t.Fatalf("lookupLogOff with the log off = %v", usage["lookupLogOff"])
	}
}

func TestDeviceDetailCarriesTheLiveRateWhenFresh(t *testing.T) {
	var eng *engine.Engine
	ts, c, st := testServerWithConfig(t, func(cfg *Config) {
		eng = cfg.Engine
		eng.SetUsage(engine.NewUsage(engine.UsageConfig{Store: cfg.Store, Attr: eng.Attribution(), Local: time.UTC}))
	})
	setupAndLogin(t, c, ts.URL)
	ctx := context.Background()
	at := time.Now().UTC().Add(-12 * time.Second)
	dev, _, err := st.Devices.UpsertSeen(ctx, store.SeenDevice{MAC: "AA:BB:CC:00:00:01", At: at.Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Devices.RecordIP(ctx, dev.ID, "192.168.88.20", at.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, o := range []collect.Observation{
		conntrackObs(at, collect.Connection{Proto: "tcp", Src: "192.168.88.20", SrcPort: 1, Dst: "203.0.113.9", DstPort: 443}),
		conntrackObs(at.Add(10*time.Second), collect.Connection{Proto: "tcp", Src: "192.168.88.20", SrcPort: 1, Dst: "203.0.113.9", DstPort: 443, OrigBytes: 500, ReplBytes: 5000}),
	} {
		if err := eng.Process(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	_, body := doJSON(t, c, "GET", fmt.Sprintf("%s/api/v1/devices/%d", ts.URL, dev.ID), "")
	usage, _ := body["usage"].(map[string]any)
	now, _ := usage["now"].(map[string]any)
	if now == nil || now["upBps"].(float64) != 50 || now["downBps"].(float64) != 500 {
		t.Fatalf("now = %v, want 50/500 B/s", usage["now"])
	}
}
