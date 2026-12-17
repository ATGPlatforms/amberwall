package api

import (
	"context"
	"fmt"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/feeds"
)

// The daemon's own health (M3c spec §11, P13): what the router page's Health
// card reads, and what the Dashboard's one sentence is chosen from.

type syslogHealth struct {
	Accepted        int64     `json:"accepted"`
	DroppedSource   int64     `json:"droppedSource"`
	DroppedRate     int64     `json:"droppedRate"`
	DroppedOversize int64     `json:"droppedOversize"`
	DroppedGateway  int64     `json:"droppedGateway"`
	LastLineAt      time.Time `json:"lastLineAt"`
}

type logHealth struct {
	Buffered int `json:"buffered"`
	Dropped  int `json:"dropped"`
}

type usageHealth struct {
	Buffered        int       `json:"buffered"`
	Dropped         int       `json:"dropped"`
	Connections     int       `json:"connections"`
	Unreadable      int       `json:"unreadable"`
	IntervalSeconds int       `json:"intervalSeconds"`
	LastPollAt      time.Time `json:"lastPollAt"`

	// Stale: the last poll is at least the engine's GapAfter old, the gap
	// after which Amberwall says it lost contact. This computer's clock
	// decides, never the browser's.
	Stale bool `json:"stale"`
}

type rollupHealth struct {
	Name      string    `json:"name"`
	Through   time.Time `json:"through"`
	LastError string    `json:"lastError"`
}

type feedsHealth struct {
	Total        int      `json:"total"`
	FreshLastDay int      `json:"freshLastDay"`
	Failing      []string `json:"failing"`
}

type listHealth struct {
	Menu         string    `json:"menu"`
	List         string    `json:"list"`
	Wanted       int       `json:"wanted"`
	Present      int       `json:"present"`
	LastOK       time.Time `json:"lastOk"`
	Failures     int       `json:"failures"`
	FailingSince time.Time `json:"failingSince"`
	Error        string    `json:"error"`
}

// healthView is GET /router's health block. Syslog is null when the receiver
// is off; every other part answers with zeroes when its unit is not wired,
// which is what a test server without logs looks like.
type healthView struct {
	Syslog  *syslogHealth  `json:"syslog"`
	Lookups logHealth      `json:"lookups"`
	Blocked logHealth      `json:"blocked"`
	Usage   usageHealth    `json:"usage"`
	Rollups []rollupHealth `json:"rollups"`
	Feeds   feedsHealth    `json:"feeds"`
	Lists   []listHealth   `json:"lists"`
	Problem string         `json:"problem"`
}

// emptyHealth is the health block with nothing in it: what buildHealth starts
// from, and what GET /router answers with when the block cannot be assembled
// (spec §12). Its slices are empty rather than nil so the JSON carries [].
func emptyHealth() healthView {
	return healthView{Rollups: []rollupHealth{}, Feeds: feedsHealth{Failing: []string{}}, Lists: []listHealth{}}
}

// healthMemoTTL memoises the daemon's own health block for five seconds
// (P6): buildHealth costs two store reads (feeds, router lists) for what is
// ultimately one sentence, and both the status build (every five seconds,
// status.go) and GET /router (router.go) read it, often a moment apart. A
// build that returned an error is never stored, so the next caller simply
// tries again rather than being stuck behind a cached failure.
const healthMemoTTL = 5 * time.Second

// healthCached wraps buildHealth with that memo, held on the Server.
func (s *Server) healthCached(ctx context.Context, collectors []collect.PollerStatus) (healthView, error) {
	s.healthMu.Lock()
	if !s.healthMemoAt.IsZero() && time.Since(s.healthMemoAt) < healthMemoTTL {
		v := s.healthMemo
		s.healthMu.Unlock()
		return v, nil
	}
	s.healthMu.Unlock()
	v, err := s.buildHealth(ctx, collectors)
	if err != nil {
		return v, err
	}
	s.healthMu.Lock()
	s.healthMemo, s.healthMemoAt = v, time.Now()
	s.healthMu.Unlock()
	return v, nil
}

// buildHealth assembles the block from the engine, the store and the
// collectors the router manager reported.
func (s *Server) buildHealth(ctx context.Context, collectors []collect.PollerStatus) (healthView, error) {
	eng := s.cfg.Engine
	h := emptyHealth()
	if s.cfg.SyslogStats != nil {
		st := s.cfg.SyslogStats()
		h.Syslog = &syslogHealth{Accepted: st.Accepted, DroppedSource: st.DroppedSource, DroppedRate: st.DroppedRate,
			DroppedOversize: st.DroppedOversize, DroppedGateway: st.DroppedGateway, LastLineAt: eng.LastSyslogAt()}
	}
	lookups, blocked := eng.LookupStats(), eng.BlockedStats()
	h.Lookups = logHealth{Buffered: lookups.Buffered, Dropped: lookups.Dropped}
	h.Blocked = logHealth{Buffered: blocked.Buffered, Dropped: blocked.Dropped}
	if u := eng.Usage(); u != nil {
		st, last := u.Stats(), u.Last()
		h.Usage = usageHealth{Buffered: st.Buffered, Dropped: st.Dropped, Connections: last.Entries,
			Unreadable: last.Unreadable, IntervalSeconds: int(last.Interval / time.Second), LastPollAt: last.At,
			Stale: !last.At.IsZero() && time.Since(last.At) >= eng.GapAfter()}
	}
	if r := eng.Rollups(); r != nil {
		for _, j := range r.Status() {
			h.Rollups = append(h.Rollups, rollupHealth{Name: j.Name, Through: j.Through, LastError: j.LastError})
		}
	}
	rows, err := s.cfg.Store.Feeds.List(ctx)
	if err != nil {
		return h, err
	}
	dayAgo := time.Now().Add(-24 * time.Hour)
	for _, f := range rows {
		h.Feeds.Total++
		if !f.LastOK.IsZero() && f.LastOK.After(dayAgo) {
			h.Feeds.FreshLastDay++
		}
		if f.Error != "" {
			h.Feeds.Failing = append(h.Feeds.Failing, f.Key)
		}
	}
	lists, err := s.cfg.Store.RouterLists.List(ctx)
	if err != nil {
		return h, err
	}
	for _, l := range lists {
		h.Lists = append(h.Lists, listHealth{Menu: l.Menu, List: l.List, Wanted: l.Wanted, Present: l.Present,
			LastOK: l.LastOK, Failures: l.Failures, FailingSince: l.FailingSince, Error: l.Error})
	}
	h.Problem = worstProblem(h, eng.SyslogGapOpen(), eng.DroppedRecently(), collectors)
	return h, nil
}

// worstProblem is the Dashboard's one sentence (spec §11, P14), chosen in
// the order the spec gives; empty when nothing is wrong.
func worstProblem(h healthView, syslogGapOpen bool, droppedRecently int, collectors []collect.PollerStatus) string {
	if syslogGapOpen {
		return "The router has stopped sending its log."
	}
	if droppedRecently > 0 {
		return "Amberwall has recently dropped some of what the router sent."
	}
	for _, r := range h.Rollups {
		if r.LastError != "" {
			return "Amberwall's hourly bookkeeping is failing."
		}
	}
	for _, l := range h.Lists {
		if l.Failures > 0 {
			return fmt.Sprintf("The router's list %s is failing.", l.List)
		}
	}
	// The first failing feed names the sentence; List returns them in key
	// order, so this is stable between reads.
	if len(h.Feeds.Failing) > 0 {
		key := h.Feeds.Failing[0]
		name := key
		if e, ok := feeds.Curated(key); ok {
			name = e.Name
		}
		return name + " could not be fetched."
	}
	for _, c := range collectors {
		if c.State == "backoff" {
			return fmt.Sprintf("The %s collector is retrying.", c.Name)
		}
	}
	return ""
}
