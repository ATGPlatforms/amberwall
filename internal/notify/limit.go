package notify

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// The push limiter (launch-safety spec S2). Anyone on the LAN can make
// Amberwall raise alarms, with a forged log line or a made-up MAC address,
// and each new alarm is a push to the household's phones. The limiter is
// pure: the caller passes the time in, and one goroutine calls it.
const (
	// typeLimit pushes of one type go in a window of typeWindow, which opens
	// with the type's first push. The pushes held back past that are
	// counted, and one summary push gives the count when the window ends.
	typeLimit  = 3
	typeWindow = 10 * time.Minute
	// totalLimit pushes of every type, summaries included, go in a window of
	// totalWindow, which opens with the first of them.
	totalLimit  = 30
	totalWindow = time.Hour
)

// alwaysPush are the types that always go and count towards nothing.
var alwaysPush = map[string]bool{
	"apply_failed":                true,
	"router_identity_unconfirmed": true,
	"router_certificate_changed":  true,
	"wan_down":                    true,
	"pause_stuck":                 true,
}

// AlwaysPushes reports whether alarmType is one of the types that always go
// and count towards nothing. The dispatcher queues them on their own.
func AlwaysPushes(alarmType string) bool { return alwaysPush[alarmType] }

// summaryNames is what a summary push calls each type it can be sent for:
// Settings' routing label (web/src/screens/Settings.tsx, alarmLabels), the
// words a household mutes the type by. login_failure_burst's is the spec's
// own (launch-safety spec S2).
var summaryNames = map[string]string{
	"new_device":          "New device joins",
	"device_online":       "Device comes online",
	"device_offline":      "Device goes offline",
	"wan_up":              "Internet comes back",
	"router_reboot":       "Router restarts",
	"telemetry_gap":       "Lost contact with router",
	"config_drift":        "Router changed outside Amberwall",
	"unfinished_changes":  "Earlier changes didn't fully reach the router",
	"threat_hit":          "A device tried to reach a dangerous address",
	"port_scan":           "A device scanned other devices",
	"login_failure_burst": "Repeated failed sign-ins",
	"update_available":    "A newer RouterOS is available",
	"radio_failed":        "A Wi-Fi radio stops working",
}

// Summary is the pushes of one type that were held back.
type Summary struct {
	AlarmType string
	Held      int
}

// Limiter decides which pushes go. It is not safe for concurrent use.
type Limiter struct {
	types      map[string]*typeCount // the open window of each type
	pending    map[string]int        // held back in windows that have ended, not yet summarised
	totalStart time.Time             // when the total's window opened; zero when none is open
	total      int
}

// typeCount is one type's window.
type typeCount struct {
	start time.Time
	sent  int
	held  int
}

// NewLimiter returns a Limiter with nothing counted.
func NewLimiter() *Limiter {
	return &Limiter{types: map[string]*typeCount{}, pending: map[string]int{}}
}

// Allow reports whether a push of alarmType may go at now, and counts it as
// sent or as held back. The exempt types always go, and are not counted.
func (l *Limiter) Allow(now time.Time, alarmType string) bool {
	if alwaysPush[alarmType] {
		return true
	}
	c := l.windowOf(now, alarmType)
	if c.sent >= typeLimit || !l.roomAt(now) {
		c.held++
		return false
	}
	c.sent++
	l.spend(now)
	return true
}

// Due returns the summaries to send at now: one for each type whose window
// has ended with pushes held back, in type order. A summary counts towards
// the total, and waits while the total is spent; its count grows meanwhile.
func (l *Limiter) Due(now time.Time) []Summary {
	for t, c := range l.types {
		if !now.Before(c.start.Add(typeWindow)) {
			l.close(t, c)
		}
	}
	types := make([]string, 0, len(l.pending))
	for t := range l.pending {
		types = append(types, t)
	}
	sort.Strings(types)
	var out []Summary
	for _, t := range types {
		if !l.roomAt(now) {
			break
		}
		out = append(out, Summary{AlarmType: t, Held: l.pending[t]})
		delete(l.pending, t)
		l.spend(now)
	}
	return out
}

// windowOf is alarmType's open window at now. A window that has ended is
// closed first, so its count waits for Due.
func (l *Limiter) windowOf(now time.Time, alarmType string) *typeCount {
	if c, ok := l.types[alarmType]; ok {
		if now.Before(c.start.Add(typeWindow)) {
			return c
		}
		l.close(alarmType, c)
	}
	c := &typeCount{start: now}
	l.types[alarmType] = c
	return c
}

// close ends alarmType's window, and keeps what it held back for a summary.
func (l *Limiter) close(alarmType string, c *typeCount) {
	if c.held > 0 {
		l.pending[alarmType] += c.held
	}
	delete(l.types, alarmType)
}

// roomAt reports whether the total has room for one more push at now. An
// hour that has ended is cleared first (with none open, nothing changes).
func (l *Limiter) roomAt(now time.Time) bool {
	if !now.Before(l.totalStart.Add(totalWindow)) {
		l.totalStart, l.total = time.Time{}, 0
	}
	return l.total < totalLimit
}

// spend counts one push towards the total.
func (l *Limiter) spend(now time.Time) {
	if l.totalStart.IsZero() {
		l.totalStart = now
	}
	l.total++
}

// SummaryMessage is the push that gives a Summary's count. It is routed as
// the type it summarises, so a channel that mutes the type gets nothing.
func SummaryMessage(s Summary, baseURL string) Message {
	name := summaryNames[s.AlarmType]
	if name == "" {
		name = s.AlarmType
	}
	noun := "alerts"
	if s.Held == 1 {
		noun = "alert"
	}
	link := ""
	if baseURL != "" {
		link = strings.TrimRight(baseURL, "/") + "/alerts"
	}
	return Message{AlarmType: s.AlarmType,
		Title: fmt.Sprintf("Amberwall held back %d more '%s' %s. See Alerts.", s.Held, name, noun), Link: link}
}
