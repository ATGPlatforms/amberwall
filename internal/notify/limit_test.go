package notify

import (
	"context"
	"reflect"
	"testing"
	"time"
)

// limitStart is when every limiter test begins; at is a moment after it.
var limitStart = time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)

func at(d time.Duration) time.Time { return limitStart.Add(d) }

// tenTypes are ten types the limiter holds back, and every one of them has
// three pushes in ten minutes: thirty, the hour's total.
var tenTypes = []string{"new_device", "device_online", "device_offline", "wan_up", "router_reboot",
	"telemetry_gap", "config_drift", "unfinished_changes", "threat_hit", "port_scan"}

// spendTheHour gives each of tenTypes its three pushes at d, and fails the
// test unless all thirty go.
func spendTheHour(t *testing.T, l *Limiter, d time.Duration) {
	t.Helper()
	went := 0
	for _, typ := range tenTypes {
		for range 3 {
			if l.Allow(at(d), typ) {
				went++
			}
		}
	}
	if went != 30 {
		t.Fatalf("%d of the hour's first 30 pushes went, want 30", went)
	}
}

// TestEachTypeGetsThreePushesInTenMinutesThenASummary is launch-safety spec
// S2: per type, at most 3 pushes per 10 minutes, and when the window ends one
// summary push gives the count of the rest.
func TestEachTypeGetsThreePushesInTenMinutesThenASummary(t *testing.T) {
	l := NewLimiter()
	went := 0
	for i := range 20 {
		if l.Allow(at(time.Duration(i)*time.Second), "login_failure_burst") {
			went++
		}
	}
	if went != 3 {
		t.Fatalf("%d of 20 pushes went, want 3", went)
	}
	if l.Allow(at(10*time.Minute-time.Second), "login_failure_burst") {
		t.Fatal("a fourth push went a second before the window ended")
	}
	if got := l.Due(at(10*time.Minute - time.Second)); len(got) != 0 {
		t.Fatalf("summaries a second before the window ended: %+v", got)
	}
	want := []Summary{{AlarmType: "login_failure_burst", Held: 18}}
	if got := l.Due(at(10 * time.Minute)); !reflect.DeepEqual(got, want) {
		t.Fatalf("summaries when the window ended = %+v, want %+v", got, want)
	}
	if got := l.Due(at(10*time.Minute + time.Second)); len(got) != 0 {
		t.Fatalf("a second summary for the same window: %+v", got)
	}
	// The next window opens with the next push, and has three of its own.
	went = 0
	for i := range 5 {
		if l.Allow(at(10*time.Minute+time.Duration(i)*time.Second), "login_failure_burst") {
			went++
		}
	}
	if went != 3 {
		t.Fatalf("%d of 5 pushes went in the next window, want 3", went)
	}
}

// TestASummaryIsNotLostWhenTheNextPushComesFirst: a push of the type can
// arrive after its window ended but before anyone asked Due. It opens the
// next window, and the ended window's count still gets its summary.
func TestASummaryIsNotLostWhenTheNextPushComesFirst(t *testing.T) {
	l := NewLimiter()
	for range 5 {
		l.Allow(at(0), "port_scan")
	}
	if !l.Allow(at(10*time.Minute), "port_scan") {
		t.Fatal("the first push of the next window was held back")
	}
	want := []Summary{{AlarmType: "port_scan", Held: 2}}
	if got := l.Due(at(10 * time.Minute)); !reflect.DeepEqual(got, want) {
		t.Fatalf("summaries = %+v, want %+v", got, want)
	}
}

// TestSummariesComeInTypeOrder: two summaries due at once come in the order
// of their types' names, so the pushes are the same every time.
func TestSummariesComeInTypeOrder(t *testing.T) {
	l := NewLimiter()
	types := []string{"threat_hit", "port_scan", "new_device", "login_failure_burst", "device_online"}
	for i, typ := range types {
		for range 3 + i + 1 {
			l.Allow(at(0), typ)
		}
	}
	want := []Summary{{"device_online", 5}, {"login_failure_burst", 4}, {"new_device", 3},
		{"port_scan", 2}, {"threat_hit", 1}}
	if got := l.Due(at(10 * time.Minute)); !reflect.DeepEqual(got, want) {
		t.Fatalf("summaries = %+v, want %+v", got, want)
	}
}

// TestASummarySaysHowManyAndWhatInTheHouseholdsWords: the spec's sentence,
// with the type's name from Settings and the link to Alerts.
func TestASummarySaysHowManyAndWhatInTheHouseholdsWords(t *testing.T) {
	for _, c := range []struct {
		s     Summary
		title string
	}{
		{Summary{"login_failure_burst", 17}, "Amberwall held back 17 more 'Repeated failed sign-ins' alerts. See Alerts."},
		{Summary{"new_device", 1}, "Amberwall held back 1 more 'New device joins' alert. See Alerts."},
		{Summary{"a_type_from_later", 2}, "Amberwall held back 2 more 'a_type_from_later' alerts. See Alerts."},
	} {
		m := SummaryMessage(c.s, "https://aw.example/")
		want := Message{AlarmType: c.s.AlarmType, Title: c.title, Link: "https://aw.example/alerts"}
		if m != want {
			t.Errorf("SummaryMessage(%+v) = %+v, want %+v", c.s, m, want)
		}
	}
	if m := SummaryMessage(Summary{"port_scan", 2}, ""); m.Link != "" {
		t.Errorf("link = %q with no base URL, want none", m.Link)
	}
}

// TestEveryTypeTheLimiterCanHoldBackHasAName walks the routing table: a type
// that can be held back is summarised by the name Settings shows for it.
func TestEveryTypeTheLimiterCanHoldBackHasAName(t *testing.T) {
	named := 0
	for typ := range DefaultRouting() {
		if alwaysPush[typ] {
			continue
		}
		if summaryNames[typ] == "" {
			t.Errorf("%s has no name for its summary", typ)
		}
		named++
	}
	if named < 12 {
		t.Fatalf("checked %d types, want at least 12", named)
	}
}

// TestASummaryIsRoutedAsTheTypeItSummarises: a channel that mutes a type, or
// keeps it as an alarm only, gets no summary of it either.
func TestASummaryIsRoutedAsTheTypeItSummarises(t *testing.T) {
	f := &fakeSender{}
	r := NewRouter(f)
	r.SetChannels([]Channel{
		{ID: 1, Name: "muted", URL: "ntfy://ntfy.sh/muted", Routing: map[string]Mode{"port_scan": ModeMute}},
		{ID: 2, Name: "kept", URL: "ntfy://ntfy.sh/kept", Routing: map[string]Mode{"port_scan": ModeAlarmOnly}},
		{ID: 3, Name: "phone", URL: "ntfy://ntfy.sh/phone"},
		{ID: 4, Name: "tablet", URL: "ntfy://ntfy.sh/tablet", Routing: map[string]Mode{"new_device": ModeMute}},
	})
	if errs := r.Dispatch(context.Background(), SummaryMessage(Summary{"port_scan", 4}, "")); len(errs) != 0 {
		t.Fatalf("errs = %v", errs)
	}
	var urls []string
	for _, s := range f.sends {
		urls = append(urls, s.URL)
	}
	if want := []string{"ntfy://ntfy.sh/phone", "ntfy://ntfy.sh/tablet"}; !reflect.DeepEqual(urls, want) {
		t.Fatalf("the summary went to %v, want %v", urls, want)
	}
}

// TestThirtyPushesAnHourInTotal is launch-safety spec S2: in total, 30 pushes
// an hour. The hour opens with its first push.
func TestThirtyPushesAnHourInTotal(t *testing.T) {
	l := NewLimiter()
	went := 0
	for i, typ := range tenTypes {
		d := time.Duration(0)
		if i >= 5 {
			d = 30 * time.Minute
		}
		for range 3 {
			if l.Allow(at(d), typ) {
				went++
			}
		}
	}
	if went != 30 {
		t.Fatalf("%d of the hour's first 30 pushes went, want 30", went)
	}
	if l.Allow(at(time.Hour-time.Second), "update_available") {
		t.Fatal("a 31st push went inside the hour")
	}
	// The next hour opens at 1:00 and has thirty of its own.
	went = 0
	for _, typ := range append(tenTypes, "update_available") {
		for range 3 {
			if l.Allow(at(time.Hour), typ) {
				went++
			}
		}
	}
	if went != 30 {
		t.Fatalf("%d of 33 pushes went in the next hour, want 30", went)
	}
}

// TestASummaryWaitsForRoomInTheHour: a summary is a push, so it counts
// towards the 30 and waits while they are spent.
func TestASummaryWaitsForRoomInTheHour(t *testing.T) {
	l := NewLimiter()
	spendTheHour(t, l, 0)
	for range 5 {
		if l.Allow(at(time.Minute), "login_failure_burst") {
			t.Fatal("a push went with the hour's 30 spent")
		}
	}
	if got := l.Due(at(11 * time.Minute)); len(got) != 0 {
		t.Fatalf("summaries with the hour's 30 spent: %+v", got)
	}
	want := []Summary{{AlarmType: "login_failure_burst", Held: 5}}
	if got := l.Due(at(time.Hour)); !reflect.DeepEqual(got, want) {
		t.Fatalf("summaries once the hour had ended = %+v, want %+v", got, want)
	}
}

// TestASummaryCountsTowardsTheHour: 27 pushes and a summary leave room for
// two more in the hour, not three.
func TestASummaryCountsTowardsTheHour(t *testing.T) {
	l := NewLimiter()
	for range 4 {
		l.Allow(at(0), "port_scan")
	}
	for _, typ := range tenTypes[:8] {
		for range 3 {
			l.Allow(at(time.Minute), typ)
		}
	}
	if got := l.Due(at(10 * time.Minute)); len(got) != 1 {
		t.Fatalf("summaries = %+v, want port_scan's", got)
	}
	went := 0
	for range 3 {
		if l.Allow(at(11*time.Minute), "update_available") {
			went++
		}
	}
	if went != 2 {
		t.Fatalf("%d of 3 pushes went after 27 and a summary, want 2", went)
	}
}

// TestTheExemptTypesAlwaysGo is launch-safety spec S2: apply_failed,
// router_identity_unconfirmed, router_certificate_changed, wan_down and
// pause_stuck always go, and count towards nothing.
func TestTheExemptTypesAlwaysGo(t *testing.T) {
	exempt := []string{"apply_failed", "router_identity_unconfirmed", "router_certificate_changed",
		"wan_down", "pause_stuck"}
	l := NewLimiter()
	checked := 0
	for _, typ := range exempt {
		for i := range 50 {
			if !l.Allow(at(time.Duration(i)*time.Second), typ) {
				t.Fatalf("push %d of %s was held back", i+1, typ)
			}
		}
		checked++
	}
	if checked != 5 {
		t.Fatalf("checked %d types, want 5", checked)
	}
	// They counted towards nothing: the hour's thirty all go.
	spendTheHour(t, l, time.Minute)
	for _, typ := range exempt {
		if !l.Allow(at(2*time.Minute), typ) {
			t.Fatalf("%s was held back with the hour's 30 spent", typ)
		}
	}
	if got := l.Due(at(time.Hour)); len(got) != 0 {
		t.Fatalf("summaries = %+v, want none", got)
	}
}
