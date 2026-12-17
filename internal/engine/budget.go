package engine

import (
	"context"
	"log/slog"

	"github.com/ATGPlatforms/amberwall/internal/store"
)

// The alarm budget (launch-safety spec S2). Anyone on the LAN can send a
// line as the router, and a line alone can raise three alarm types:
// threat_hit, port_scan and login_failure_burst, each a push by default.
// Each of the three records at most alarmBudget new alarms in a clock hour.
// Past that, an alarm is counted and not stored, and when the hour turns one
// Warn per type gives the count.
const (
	alarmBudget = 12
	// maxBudgetKeys bounds the dedupe keys one type remembers in an hour, so
	// that an alarm held back is counted once however often its line
	// repeats. Past it, every raise held back is counted.
	maxBudgetKeys = 1024
)

// budgetedTypes are the types raiseBudgeted is for, in the order the hour's
// turn logs them.
var budgetedTypes = []string{"threat_hit", "port_scan", "login_failure_burst"}

// hourBudget is one budgeted type's count for the hour.
type hourBudget struct {
	raised int                 // new alarms stored
	held   int                 // alarms held back
	keys   map[string]struct{} // the dedupe keys raised or held back, up to maxBudgetKeys
}

func (b *hourBudget) remember(key string) {
	if b.keys == nil {
		b.keys = map[string]struct{}{}
	}
	if len(b.keys) < maxBudgetKeys {
		b.keys[key] = struct{}{}
	}
}

// heldBack is what one type's hour held back.
type heldBack struct {
	typ   string
	count int
}

// raiseBudgeted is raise for the budgeted types. The hour is the alarm's
// own, the moment its line arrived (launch-safety spec S2), so the budget
// reads no clock of its own. A raise the store dedupes spends nothing, and a
// repeat of an alarm already raised or held back this hour is not counted
// again. Process alone calls it, so two raises never race for the last
// alarm of an hour.
func (e *Engine) raiseBudgeted(ctx context.Context, a store.NewAlarm) error {
	e.mu.Lock()
	turned := e.turnBudgetLocked(hourBucket(a.At))
	b := e.budgetLocked(a.Type)
	spent := b.raised >= alarmBudget
	if spent {
		if _, known := b.keys[a.DedupeKey]; !known {
			b.held++
			b.remember(a.DedupeKey)
		}
	}
	e.mu.Unlock()
	logHeldBack(turned)
	if spent {
		return nil
	}
	raised, err := e.raiseNew(ctx, a)
	if raised {
		e.mu.Lock()
		b := e.budgetLocked(a.Type)
		b.raised++
		b.remember(a.DedupeKey)
		e.mu.Unlock()
	}
	return err
}

// budgetLocked is t's count for the hour being counted. Called with e.mu
// held.
func (e *Engine) budgetLocked(t string) *hourBudget {
	if e.budget == nil {
		e.budget = map[string]*hourBudget{}
	}
	b := e.budget[t]
	if b == nil {
		b = &hourBudget{}
		e.budget[t] = b
	}
	return b
}

// turnBudgetLocked moves the budget on to hour when hour is later than the
// one being counted, and returns what the hour before held back, for the
// caller to log once e.mu is released. Tick calls it as well as
// raiseBudgeted, so the line is written within a tick of the hour's turn.
// Called with e.mu held.
func (e *Engine) turnBudgetLocked(hour int64) []heldBack {
	if hour <= e.budgetHour {
		return nil
	}
	var held []heldBack
	for _, t := range budgetedTypes {
		if b := e.budget[t]; b != nil && b.held > 0 {
			held = append(held, heldBack{typ: t, count: b.held})
		}
	}
	e.budgetHour, e.budget = hour, nil
	return held
}

// logHeldBack writes the hour's line for each type it held alarms back for.
func logHeldBack(held []heldBack) {
	for _, h := range held {
		slog.Warn("alarms over the hourly limit were not recorded", "type", h.typ, "count", h.count)
	}
}
