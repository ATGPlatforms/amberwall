package reconcile

import (
	"net/netip"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// isTrue reads RouterOS's two spellings of yes. A live read normalises the
// REST one to the console one (live.go's normalizeRESTBool) but only for a
// menu's declared BoolProps, and the menus this audit reads through SSH-style
// prints are not normalised at all.
func isTrue(v string) bool { return v == "yes" || v == "true" }

// objectNamed finds one row of a raw print by its name property.
func objectNamed(objs []routeros.Object, name string) routeros.Object {
	for _, o := range objs {
		if o["name"] == name {
			return o
		}
	}
	return nil
}

// awRef is the identity of an Amberwall-owned object: comment=aw:<key>.
func awRef(key string) Ref { return Ref{Kind: RefAW, Value: key} }

// serviceRow finds one /ip/service row by the service's own name. A live read
// identifies it by its name property and a projection of a rendered set by the
// renderer's target; both end up in Ref.Value (live.go's RefOf/refOfLive).
func serviceRow(live Live, name string) (Row, bool) {
	st, ok := live.Menu("/ip/service")
	if !ok {
		return Row{}, false
	}
	for _, r := range st.Rows {
		if r.Ref.Value == name || r.Props["name"] == name {
			return r, true
		}
	}
	return Row{}, false
}

// serviceName is the service a row is for.
func serviceName(r Row) string {
	if n := r.Props["name"]; n != "" {
		return n
	}
	return r.Ref.Value
}

// serviceRestriction reads /ip/service's address restriction under either of
// its names: the renderer (and any projection of a rendered set) uses the
// console property "address", while RouterOS's REST API reports the same
// property as "available-from" (render.Menu.RESTAlias). Whichever key the row
// actually carries wins, even when its value is empty — a row that reports
// available-from with nothing in it is open to everyone, and must not fall
// through to a second key that says otherwise.
func serviceRestriction(props map[string]string) string {
	for _, k := range []string{"available-from", "address"} {
		if v, ok := props[k]; ok {
			return v
		}
	}
	return ""
}

// restrictedToNetwork is whether an address restriction restricts anything at
// all. Empty is everyone, and so is a prefix covering the whole internet.
func restrictedToNetwork(list string) bool {
	if strings.TrimSpace(list) == "" {
		return false
	}
	for _, part := range strings.Split(list, ",") {
		if p, err := netip.ParsePrefix(strings.TrimSpace(part)); err == nil && p.Bits() == 0 {
			return false
		}
	}
	return true
}

// addressListCovers is whether ip is inside an /ip/service address restriction
// — a comma-separated list of addresses, prefixes and ranges. An entry it
// cannot read at all means the answer is unknown, and an unknown answer never
// accuses anybody: it reads as covered.
func addressListCovers(list, ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return true
	}
	for _, part := range strings.Split(list, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if p, err := netip.ParsePrefix(part); err == nil {
			if p.Contains(addr) {
				return true
			}
			continue
		}
		if a, err := netip.ParseAddr(part); err == nil {
			if a == addr {
				return true
			}
			continue
		}
		if lo, hi, ok := strings.Cut(part, "-"); ok {
			from, err1 := netip.ParseAddr(strings.TrimSpace(lo))
			to, err2 := netip.ParseAddr(strings.TrimSpace(hi))
			if err1 == nil && err2 == nil {
				if addr.Compare(from) >= 0 && addr.Compare(to) <= 0 {
					return true
				}
				continue
			}
		}
		return true // unreadable: not something to accuse the household over
	}
	return false
}

// hasRows is whether the device has this menu and anything in it.
func hasRows(live Live, script string) bool {
	st, ok := live.Menu(script)
	return ok && len(st.Rows) > 0
}

// appendOnce keeps a list of names free of repeats: one SSID missing both its
// security and its datapath row is one thing that could not be checked, not
// two.
func appendOnce(list []string, s string) []string {
	for _, v := range list {
		if v == s {
			return list
		}
	}
	return append(list, s)
}

// singletonProp reads one property of a settings menu's single row, and
// reports whether the router said anything about it at all.
func singletonProp(live Live, script, prop string) (string, bool) {
	st, ok := live.Menu(script)
	if !ok || len(st.Rows) == 0 {
		return "", false
	}
	v, ok := st.Rows[0].Props[prop]
	return v, ok
}
