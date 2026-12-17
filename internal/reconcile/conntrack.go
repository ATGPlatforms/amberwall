package reconcile

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// connMenu is the router's IPv4 connection table. The IPv6 table is not read:
// the pause row itself is IPv4 only (Task 1 of the 2026-09-19 bench round), so
// an IPv6 flow is not one a pause claims to stop.
const connMenu = "ip/firewall/connection"

// connFlushTimeout bounds the whole flush — the print and every remove. It is
// a duration rather than a cap on rows on purpose: what costs anything is the
// length of the apply's Running window, and a row cap would leave an arbitrary
// remainder of a device's connections open while still spending as long as it
// took to reach the cap.
//
// The flush's caller runs from an apply's completion hook on a
// context.WithoutCancel, with no deadline of its own, so without this the only
// bound would be the REST client's 55 s per-call timeout — once per remove.
// The cost is O(the paused device's open connections): the bench measured 92
// for a phone streaming, a busy desktop or a torrent client holds hundreds to
// thousands, and at 10-30 ms a round trip that is minutes of
// ApplyState.Running, during which every other pause, resume and apply fails
// with ErrApplyInProgress — including ResumeDue's tick, so a pause that was
// due to end is deferred. 15 s is well inside D1's budget for the whole flush
// and far below the per-call timeout.
//
// It is a package variable so tests can set it small: no test may sit through
// a real 15 s (the same reason bootstrapRouter is one).
var connFlushTimeout = 15 * time.Second

// flushOutOfTime is flushConnections' answer when its own deadline ran out
// with matching rows still untried. It carries how many, and it is a type of
// its own rather than a wrapped context.DeadlineExceeded because its caller
// has to tell it apart from a remove that failed: the two are different
// household sentences ("in time" versus the router's own error), and only this
// one says the ending was cut short rather than attempted and refused.
type flushOutOfTime struct{ left int }

func (e flushOutOfTime) Error() string {
	return fmt.Sprintf("reconcile: the connection flush ran out of time with %d row(s) left untried", e.left)
}

// flushConnections removes the router's connection entries whose source is one
// of addrs, and answers how many rows it removed.
//
// It exists for D1 (b) of the 2026-09-19 bench round. Task 1's reject rule
// stops every NEW connection the moment it is on the router, but the phone's
// already-open flow went on receiving megabytes for 80 s after the pause: an
// established connection is fasttracked, so its packets never reach the
// filter's forward chain and no rule there can see them. Removing the flow's
// entry is what ends it — a packet of a connection the table no longer knows
// is not "established", so nothing fasttracks it and it meets the pause row on
// the way through.
//
// The matching is done here rather than by a .query word on purpose: a
// server-side match on this menu was never measured on the bench, and a query
// that silently matched nothing would make the flush a no-op nobody would
// notice. So the table is printed once, with .id and src-address only, and a
// row goes when its src-address is EQUAL to one of addrs as a string — never a
// prefix, because 192.168.88.25 is a prefix of 192.168.88.253, and the
// household at .25 must not lose its connections because somebody paused .253.
//
// src-address is the bare address in RouterOS 7.24.1's REST answer, with the
// port beside it in src-port (read on the bench, 2026-09-19); it is not the
// "addr:port" form the console prints.
//
// A row that is already gone is not a failure: connections time out all the
// time, and one can vanish between the print and the remove. RouterOS answers
// 404 for that, which is the outcome this call wanted. Every other remove
// failure is joined and returned once all the removes have been tried, so one
// bad row does not leave the rest of the device connected.
//
// The whole flush runs under connFlushTimeout, counted from this call: the
// print and every remove share it, and once it has passed the loop stops, with
// the rows it has not tried counted in a flushOutOfTime. A caller sees the
// removals that did land, the failures that did happen, and how many rows the
// deadline left behind — never a flush that quietly did less than it said.
//
// No addresses at all means there is no row this could name: it returns 0
// without touching the router, so a caller with nothing to flush makes no
// call at all.
func flushConnections(ctx context.Context, c routeros.Client, addrs []string) (removed int, err error) {
	if len(addrs) == 0 {
		return 0, nil
	}
	ctx, cancel := context.WithTimeout(ctx, connFlushTimeout)
	defer cancel()
	rows, err := c.Print(ctx, connMenu, &routeros.PrintOptions{PropList: []string{".id", "src-address"}})
	if err != nil {
		return 0, err
	}
	// How many rows this flush is about, counted up front: the deadline can
	// only say how many it left untried if it knows how many there are.
	matched := 0
	for _, row := range rows {
		if slices.Contains(addrs, row["src-address"]) {
			matched++
		}
	}
	var errs []error
	tried := 0
	for _, row := range rows {
		if !slices.Contains(addrs, row["src-address"]) {
			continue
		}
		// Checked BEFORE each remove, never after: a remove that ran into the
		// deadline has already answered (its own error is joined below), and
		// what this guards is the NEXT round trip. One remove per connection,
		// serialised, is what made this call unbounded.
		if ctx.Err() != nil {
			errs = append(errs, flushOutOfTime{left: matched - tried})
			break
		}
		tried++
		if rerr := c.Remove(ctx, connMenu, row[".id"]); rerr != nil {
			if !routeros.IsNotFound(rerr) {
				errs = append(errs, rerr)
			}
			continue
		}
		removed++
	}
	return removed, errors.Join(errs...)
}
