package api

import (
	"context"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/store"
)

// The device page's usage and destinations (M3c spec §12). Every number is
// wire bytes as the router counted them (D3).

// usageWindow is "the last day" the destinations are read over, and
// topDestinations how many the page shows.
const (
	usageWindow     = 24 * time.Hour
	topDestinations = 10
)

type talkerView struct {
	DeviceID int64  `json:"deviceId"`
	Name     string `json:"name"`
	UpBps    int64  `json:"upBps"`
	DownBps  int64  `json:"downBps"`
}

type todayView struct {
	Up         int64 `json:"up"`
	Down       int64 `json:"down"`
	RouterUp   int64 `json:"routerUp"`
	RouterDown int64 `json:"routerDown"`
}

// usageStatus is GET /status's usage block: the five busiest devices right
// now, and the day so far — what Amberwall attributed and what the router
// counted on the internet link (spec §7, §10).
type usageStatus struct {
	TopTalkers []talkerView `json:"topTalkers"`
	Today      todayView    `json:"today"`
}

type rateView struct {
	UpBps   int64     `json:"upBps"`
	DownBps int64     `json:"downBps"`
	At      time.Time `json:"at"`
}

type totalsView struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

// deviceUsage is the device page's Usage section. Now is absent when the
// last poll is stale or there is no usage unit. LookupLogOff is what the
// Destinations section's "names are not shown" line reads (spec §13): the
// page has no other reason to read the Protect view.
type deviceUsage struct {
	Now          *rateView  `json:"now,omitempty"`
	Today        totalsView `json:"today"`
	Week         totalsView `json:"week"`
	Month        totalsView `json:"month"`
	LookupLogOff bool       `json:"lookupLogOff"`
}

// destinationView is one row of the device page's Destinations: exactly one
// of Name and Address is set (spec §6's grouping).
type destinationView struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	Proto   string `json:"proto"`
	Up      int64  `json:"up"`
	Down    int64  `json:"down"`
	Conns   int    `json:"conns"`
}

// dayStart is the household's midnight (D13): the usage unit's when there
// is one, the server's own otherwise.
func (s *Server) dayStart(now time.Time) time.Time {
	if u := s.cfg.Engine.Usage(); u != nil {
		return u.DayStart(now)
	}
	y, m, d := now.Date()
	return time.Date(y, m, d, 0, 0, 0, 0, now.Location())
}

// usageStatusView is the status block: empty rather than absent without a
// unit, so the card can always read it.
func (s *Server) usageStatusView(ctx context.Context) usageStatus {
	out := usageStatus{TopTalkers: []talkerView{}}
	u := s.cfg.Engine.Usage()
	if u == nil {
		return out
	}
	now := time.Now()
	t := u.Today(now)
	out.Today = todayView{Up: t.Up, Down: t.Down, RouterUp: t.RouterUp, RouterDown: t.RouterDown}
	for _, tk := range u.TopTalkers(5, now) {
		out.TopTalkers = append(out.TopTalkers, talkerView{DeviceID: tk.DeviceID, Name: s.deviceName(ctx, tk.DeviceID),
			UpBps: tk.UpBps, DownBps: tk.DownBps})
	}
	return out
}

// deviceName is the name a household reads — custom name, hostname, MAC —
// and "" for a device that is gone, which the card shows as unknown.
func (s *Server) deviceName(ctx context.Context, id int64) string {
	d, ok, err := s.cfg.Store.Devices.Get(ctx, id)
	if err != nil || !ok {
		return ""
	}
	switch {
	case d.Name != "":
		return d.Name
	case d.Hostname != "":
		return d.Hostname
	default:
		return d.MAC
	}
}

// totalsSince sums one device's bytes over [from, now): the folded hours up
// to the hours job's mark, then the minutes from there (spec §12) — never
// both for the same span. from is truncated to the hour (P4): usage_1h rows
// are keyed by UTC hour start (internal/engine/rollups.go's utcHour), so an
// untruncated from landing mid-hour would exclude the hour row that
// contains it (its ts fails ts >= from) while also never reading that
// hour's own minutes directly, since the minute sum below starts at
// hoursEnd, not from — silently dropping up to fifty-nine minutes at the
// window's old edge. The two callers below, the week and month windows,
// are the only callers; today's own total (deviceUsageView) never calls
// this and keeps its exact minute boundary, as the spec asks.
func (s *Server) totalsSince(ctx context.Context, device int64, from, now time.Time) (totalsView, error) {
	from = from.Truncate(time.Hour)
	repo := s.cfg.Store.Usage
	hoursEnd := from
	if mark, ok, err := repo.RollupMark(ctx, "usage_1h"); err != nil {
		return totalsView{}, err
	} else if ok && mark.Add(time.Hour).After(from) {
		hoursEnd = mark.Add(time.Hour)
	}
	var out totalsView
	if hoursEnd.After(from) {
		h, err := repo.HourTotals(ctx, device, from, hoursEnd)
		if err != nil {
			return totalsView{}, err
		}
		out.Up, out.Down = h.Up, h.Down
	}
	m, err := repo.MinuteTotals(ctx, device, hoursEnd, now.Add(time.Minute))
	if err != nil {
		return totalsView{}, err
	}
	out.Up += m.Up
	out.Down += m.Down
	return out, nil
}

// deviceUsageView is the device page's two blocks.
func (s *Server) deviceUsageView(ctx context.Context, id int64) (deviceUsage, []destinationView, error) {
	now := time.Now()
	var du deviceUsage
	if u := s.cfg.Engine.Usage(); u != nil {
		if r, ok := u.Rate(id, now); ok {
			du.Now = &rateView{UpBps: r.UpBps, DownBps: r.DownBps, At: r.At}
		}
	}
	repo := s.cfg.Store.Usage
	today, err := repo.MinuteTotals(ctx, id, s.dayStart(now), now.Add(time.Minute))
	if err != nil {
		return du, nil, err
	}
	du.Today = totalsView{Up: today.Up, Down: today.Down}
	if du.Week, err = s.totalsSince(ctx, id, now.Add(-7*24*time.Hour), now); err != nil {
		return du, nil, err
	}
	if du.Month, err = s.totalsSince(ctx, id, now.Add(-30*24*time.Hour), now); err != nil {
		return du, nil, err
	}
	if mode, ok, err := s.cfg.Store.Settings.Get(ctx, store.SettingDNSQueryLog); err != nil {
		return du, nil, err
	} else if ok && mode == "off" {
		du.LookupLogOff = true
	}
	rows, err := repo.Destinations(ctx, id, now.Add(-usageWindow).Truncate(time.Hour), now.Add(time.Hour), topDestinations)
	if err != nil {
		return du, nil, err
	}
	dests := make([]destinationView, 0, len(rows))
	for _, r := range rows {
		dests = append(dests, destinationView{Name: r.Name, Address: r.Address, Port: r.Port, Proto: r.Proto,
			Up: r.Up, Down: r.Down, Conns: r.Conns})
	}
	return du, dests, nil
}
