package reconcile

import (
	"maps"

	"github.com/ATGPlatforms/amberwall/internal/render"
)

// scopedTarget is what an instant change asks of the router: a pause, a
// resume, or a VPN peer added or removed (launch-safety spec O3). after is
// the document rendered with the change, before is the same document rendered
// without it, with the same parameters, and live is the router as read now.
//
// The change's own rows are the rows of the projection VersionDiff uses,
// before against after. In the result:
//   - each own row keeps its new value, and an own row after no longer has is
//     left out, so the diff removes it;
//   - every other Amberwall row takes its live value, so a hand edit to it
//     stays on the router, and stays drift against the new version;
//   - an Amberwall row missing from the router is left out, so the diff does
//     not add it back.
//
// Diffing live against the result therefore sets, adds and removes own rows
// only. In an ordered menu where an own row is added or moved, or where an
// own row is missing from the router, Amberwall's rows go back into after's
// order with moves only, so a pause's reject row lands in its place: a hand
// reorder in that one menu is undone [DS2]. Every other ordered menu keeps the
// router's order. Every row in the result is on the router or is an own row
// the diff adds, so every move the diff plans names a row on the router.
//
// One thing a target cannot say: a second router row carrying the same aw:
// comment as one in the result. A set holds a row once, so the diff removes
// the copy, as every apply does.
func scopedTarget(before, after *render.ResourceSet, live Live) *render.ResourceSet {
	own := map[ownRow]bool{}
	reorder := map[string]bool{}
	for _, op := range Diff(LiveFromRendered(before, "p"), after, Options{Previous: before, Projection: true}).Ops {
		own[ownRow{op.Menu, op.Ref}] = true
		if op.Kind == OpAdd || op.Kind == OpMove {
			reorder[op.Menu] = true
		}
	}
	out := &render.ResourceSet{}
	managed := map[string]bool{}
	for _, m := range render.Managed() {
		managed[m.Script] = true
		st, present := live.Menu(m.Script)
		if !present {
			// The router has no such menu, and the diff skips it.
			for _, o := range after.Objects {
				if o.Menu == m.Script {
					out.Objects = append(out.Objects, o)
				}
			}
			continue
		}
		st.Menu = m
		out.Objects = append(out.Objects, scopedMenu(st, desiredMenu(m, after), own, reorder[m.Script])...)
	}
	// Raw lines and menus Amberwall does not manage: nothing the diff reads.
	for _, o := range after.Objects {
		if !managed[o.Menu] {
			out.Objects = append(out.Objects, o)
		}
	}
	return out
}

// ownRow names one of an instant change's own rows: its menu, and its
// identity as an Op names it (Op.Ref).
type ownRow struct{ menu, ref string }

// scopedMenu is one menu of scopedTarget's result: want is the menu's rows in
// the new render, st the router's rows, and reorder whether the change adds or
// moves one of its own rows here.
func scopedMenu(st MenuState, want []*desired, own map[ownRow]bool, reorder bool) []render.Object {
	m := st.Menu
	// Each row of the render is paired with the router's row the way Diff
	// pairs them, so a row read here as on the router is one the diff finds.
	claimed := map[int]bool{}
	by := map[int]int{} // router row → the row of want that is on it
	at := make([]int, len(want))
	for j, d := range want {
		at[j] = match(st, d, claimed)
		if at[j] >= 0 {
			claimed[at[j]] = true
			by[at[j]] = j
		}
	}
	rows := make([][]render.Object, len(want))
	taken := map[Ref]bool{}
	for j, d := range want {
		switch {
		case own[ownRow{m.Script, d.ref.String()}]:
			rows[j] = d.objects
			taken[d.ref] = true
			if at[j] < 0 {
				// The diff adds it, and an added row lands at the end.
				reorder = true
			}
		case at[j] >= 0:
			row := st.Rows[at[j]]
			op := "set"
			if d.allowAdd {
				op = "add"
			}
			rows[j] = []render.Object{liveObject(m, row, op)}
			taken[row.Ref] = true
		}
	}
	// The Amberwall rows the render does not have: a row an apply that failed
	// partway left there. The change does not own one, so it stays.
	extra := map[int]render.Object{}
	for i, row := range st.Rows {
		if claimed[i] || row.Ref.Kind == RefAnon || (row.Ref.Kind != RefAW && !m.Owns(row.Props)) ||
			own[ownRow{m.Script, row.Ref.String()}] || taken[row.Ref] {
			continue
		}
		taken[row.Ref] = true
		extra[i] = liveObject(m, row, "add")
	}
	var out []render.Object
	if m.Ordered && !reorder {
		// The router's order, so the diff moves nothing in this menu.
		for i := range st.Rows {
			if j, ok := by[i]; ok {
				out = append(out, rows[j]...)
			} else if o, ok := extra[i]; ok {
				out = append(out, o)
			}
		}
		return out
	}
	// The render's order. A row the render does not have stays behind the row
	// it follows on the router.
	follow := map[int][]render.Object{}
	last := -1
	for i := range st.Rows {
		if j, ok := by[i]; ok {
			last = j
		} else if o, ok := extra[i]; ok {
			follow[last] = append(follow[last], o)
		}
	}
	out = append(out, follow[-1]...)
	for j := range want {
		out = append(out, rows[j]...)
		out = append(out, follow[j]...)
	}
	return out
}

// liveObject states a router row as the router holds it, for a row the change
// does not own: the row's identity, and every property the router reports. The
// diff finds the row by that identity and changes nothing on it.
func liveObject(m render.Menu, row Row, op string) render.Object {
	o := render.Object{Menu: m.Script, Op: op, Props: maps.Clone(row.Props)}
	switch row.Ref.Kind {
	case RefAW:
		o.Key = row.Ref.Value
	case RefName:
		o.Target = row.Ref.Value
	}
	return o
}
