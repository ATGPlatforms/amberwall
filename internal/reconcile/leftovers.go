package reconcile

import (
	"maps"
	"slices"

	"github.com/ATGPlatforms/amberwall/internal/render"
)

// Older reports whether this Amberwall renders a version's choices differently
// from the set that version stored (M5b spec §6.1). fresh is those choices
// rendered again from the inputs the version recorded. A version that
// recorded none was saved before M5b and is older without asking, so its
// caller never calls this.
//
// The two sets are compared object by object, in order, with write-only
// properties left out: fresh was rendered with today's secrets, and a
// password changed since is not a change in what Amberwall writes.
func Older(stored, fresh *render.ResourceSet) bool {
	return !slices.EqualFunc(stored.Objects, fresh.Objects, sameObject)
}

func sameObject(a, b render.Object) bool {
	m, _ := render.MenuFor(a.Menu)
	return a.Menu == b.Menu && a.Op == b.Op && a.Target == b.Target && a.Key == b.Key && a.Raw == b.Raw &&
		maps.Equal(dropWriteOnly(m, a.Props), dropWriteOnly(m, b.Props))
}

// Leftovers are the earlier changes that never reached the router (M5b spec
// §6.2): what an older Amberwall meant the router to hold, and never wrote
// because it rendered the change by leaving a property out.
//
// fresh is the current version's choices rendered by this Amberwall: from
// the inputs the version recorded when recorded is true, and from today's
// otherwise. stored is the set the version stored. Each operation of
// Diff(live, fresh, Options{Previous: stored}) is sorted:
//   - an add, or the take-over that stands in for one (WhyTakenOver), is a
//     leftover when stored lacks the row: the version never wrote it. A row
//     it did write is back on the router at the next apply, as it always
//     was;
//   - a remove always is: the router holds a row an Amberwall tagged, and
//     this Amberwall would not write it;
//   - a move never is. It rides along with whatever is applied next;
//   - a set keeps only its leftover properties, and goes when none are left.
//
// A property on a set is a leftover when the stored row did not state it at
// all, or when it did, the router still holds that, and recorded is true.
// That second case is fresh stating the value differently, because the set
// only carries a property the router holds differently from fresh. It needs
// the recorded inputs: a version without them was rendered from inputs
// nobody kept, so its values can differ from fresh for reasons that are not
// the renderer, such as a DNS cache sized from list counts refreshed since.
// comment is never a leftover, because it is a re-tag, and neither is a
// write-only property.
//
// Wherever the router no longer holds what the stored row stated, the drift
// check reports drift. Leftovers never lists it.
func Leftovers(live Live, fresh, stored *render.ResourceSet, recorded bool) []Op {
	prev := previousProps(stored)
	said := statements(live, stored)
	var out []Op
	for _, op := range Diff(live, fresh, Options{Previous: stored}).Ops {
		m, _ := render.MenuFor(op.Menu)
		switch {
		case op.Kind == OpRemove:
			out = append(out, op)
		case op.Kind == OpAdd, op.Why == WhyTakenOver, op.Kind == OpSet && op.ID == "" && m.Identity != render.Singleton:
			// A take-over is sorted as the add it stands in for: no stored
			// row states the row someone added. A set with no .id is the
			// trailing half of an add that deferLastProps split: the row did
			// not exist when the plan was built. It goes with its add. A
			// settings menu's set has no .id either, because RouterOS gives
			// that menu's one row none over REST (execOp, apply.go); it is a
			// set, judged below.
			if prev[op.Menu][op.Ref] == nil {
				out = append(out, op)
			}
		case op.Kind == OpSet:
			if props := leftoverProps(op, said[op.Menu][op.ID], recorded); len(props) > 0 {
				op.Props = props
				out = append(out, op)
			}
		}
	}
	return out
}

// statement is what a stored row stated for one live row, and which of those
// properties the router no longer holds: the drift check's own finding.
type statement struct {
	stated, drifted map[string]string
}

// statements maps each live row to the stored row the drift check compares
// it with, by menu and .id. That is the row its tag names, or failing that
// the row that targets it by name, exactly as Diff matches. So a row matched
// by name under a new key is compared with what its old tag said, and a live
// row no stored row claims states nothing.
func statements(live Live, stored *render.ResourceSet) map[string]map[string]statement {
	out := map[string]map[string]statement{}
	for _, m := range render.Managed() {
		st, ok := live.Menu(m.Script)
		if !ok {
			continue
		}
		claimed := map[int]bool{}
		rows := map[string]statement{}
		for _, d := range desiredMenu(m, stored) {
			if i := match(st, d, claimed); i >= 0 {
				claimed[i] = true
				rows[st.Rows[i].ID] = statement{stated: d.props, drifted: changedProps(m, d.props, st.Rows[i].Props, d.props)}
			}
		}
		out[m.Script] = rows
	}
	return out
}

// leftoverProps keeps the properties of a set that are leftovers, given what
// the stored row stated for its live row.
func leftoverProps(op Op, s statement, recorded bool) map[string]string {
	m, _ := render.MenuFor(op.Menu)
	out := map[string]string{}
	for k, v := range op.Props {
		if k == "comment" || m.IsWriteOnly(k) {
			continue
		}
		_, stated := s.stated[k]
		_, drifted := s.drifted[k]
		if !stated || recorded && !drifted {
			out[k] = v
		}
	}
	return out
}
