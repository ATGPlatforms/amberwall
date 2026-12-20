package reconcile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// RefKind is how a row is identified. Never by .id: RouterOS renumbers .id
// across restarts, so it is a handle for one connection, not an identity.
type RefKind string

// Ref kinds.
const (
	RefAW        RefKind = "aw"        // comment=aw:<key> — Amberwall's own objects
	RefName      RefKind = "name"      // the menu's NameProp (Kid-Control, /ip/service, admin …)
	RefSingleton RefKind = "singleton" // the menu's single settings row
	RefAnon      RefKind = "anon"      // live-only: neither, so Value is the fingerprint
)

// Ref identifies one row within one menu.
type Ref struct {
	Kind  RefKind
	Value string
}

func (r Ref) String() string {
	if r.Kind == RefSingleton {
		return "singleton"
	}
	return string(r.Kind) + ":" + r.Value
}

// Row is one live or desired object, reduced to what the differ compares.
//
// Contract: Props never contains a WriteOnly property (see Menu.IsWriteOnly).
// ReadLive enforces this on every row it builds; a caller constructing a Row
// by hand (a test, a future non-ReadLive source of Live) must uphold it too.
// Fingerprint, changedProps and prevOf each also guard IsWriteOnly directly —
// belt and braces, not a substitute for this contract — because a write-only
// value (a passphrase, a key) must have nowhere left to leak from once it
// reaches this type, regardless of which guard a future change happens to
// touch (P7).
type Row struct {
	Ref   Ref
	ID    string // live .id, used only as an operation handle within one apply
	Index int    // position among the menu's managed rows (ordered menus)
	Props map[string]string
	// Profiles carries this row's Menu.ProfileRefs values as the router
	// reported them, read for keepWifiProfilesInUse (launch-safety spec O4)
	// alone: never compared, fingerprinted, hashed or described. nil on
	// every menu that declares no ProfileRefs, and on the rows
	// LiveFromRendered builds.
	Profiles map[string]string
	// Inherited carries the menu's Inherited values as printed, non-empty
	// ones only. They are never in Props, so they are never compared or
	// fingerprinted with them. The differ and Live.Hash see a radio's only
	// through inlineChannel.
	Inherited map[string]string
}

// MenuState is one menu's rows.
type MenuState struct {
	Menu render.Menu
	Rows []Row
}

// Live is the managed configuration as the router currently reports it.
type Live struct{ Menus []MenuState }

// Menu returns the state of one menu by its renderer menu string.
func (l Live) Menu(script string) (MenuState, bool) {
	for _, m := range l.Menus {
		if m.Menu.Script == script {
			return m, true
		}
	}
	return MenuState{}, false
}

// Row returns one row of one menu.
func (l Live) Row(script string, ref Ref) (Row, bool) {
	st, ok := l.Menu(script)
	if !ok {
		return Row{}, false
	}
	for _, r := range st.Rows {
		if r.Ref == ref {
			return r, true
		}
	}
	return Row{}, false
}

// Fingerprint identifies an object that carries no aw: key and no name: a
// SHA-256 over its rendered-relevant properties, sorted, excluding write-only
// properties (RouterOS never returns them) and .id (it changes across restarts,
// so a fingerprint built from it could never match itself twice).
// A NotSet property is left out too: RouterOS reports an unset property as
// absent, so a clear must read the same as a row that never had it. So is a
// NotFingerprinted one: a property added to Props after hand-made rows were
// fingerprinted must not move them.
func Fingerprint(m render.Menu, props map[string]string) string { return digest(m, props, false) }

// rowDigest is what Hash records for one row: Fingerprint's properties plus
// the menu's NotFingerprinted ones.
func rowDigest(m render.Menu, props map[string]string) string { return digest(m, props, true) }

// digest is SHA-256 over the row's compared properties, sorted: .id, write-only
// properties, NotSet and anything outside Props never count, and a
// NotFingerprinted property counts only when withHeld is true.
func digest(m render.Menu, props map[string]string, withHeld bool) string {
	keys := make([]string, 0, len(props))
	for k, v := range props {
		if k == ".id" || m.IsWriteOnly(k) || !containsProp(m.Props, k) || v == render.NotSet {
			continue
		}
		if !withHeld && m.IsNotFingerprinted(k) {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		fmt.Fprintf(h, "%s=%s\n", k, props[k])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// fillAbsent gives each AbsentMeans property a row leaves out the value its
// absence stands for (M5b spec §3.4), so a row an older Amberwall wrote
// without stating it compares equal to one that states it. A write-only
// property is never filled: Row.Props never carries one.
func fillAbsent(m render.Menu, props map[string]string) {
	for k, v := range m.AbsentMeans {
		if m.IsWriteOnly(k) {
			continue
		}
		if _, ok := props[k]; !ok {
			props[k] = v
		}
	}
}

// pooledAddress is the part of a from-pool address the renderer writes: the
// interface ID and the prefix length, so the address with its first Bits()
// bits cleared, whatever the length (Menu.PooledAddress). Anything but an
// IPv6 prefix comes back unchanged.
func pooledAddress(v string) string {
	p, _ := netip.ParsePrefix(v) // the zero Prefix, which is not IPv6, when v is none
	if !p.Addr().Is6() {
		return v
	}
	a, n := p.Addr().As16(), p.Masked().Addr().As16()
	for i := range a {
		a[i] ^= n[i] // the prefix's bits cleared, the interface ID's kept
	}
	return netip.PrefixFrom(netip.AddrFrom16(a), p.Bits()).String()
}

func containsProp(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// RefOf derives the identity of a desired (rendered) object. Raw objects are
// take-over-only and have none.
func RefOf(m render.Menu, o render.Object) (Ref, bool) {
	if o.Op == "raw" {
		return Ref{}, false
	}
	if m.Identity == render.Singleton {
		return Ref{Kind: RefSingleton}, true
	}
	if o.Key != "" && m.Identity == render.ByComment {
		return Ref{Kind: RefAW, Value: o.Key}, true
	}
	if o.Target != "" {
		return Ref{Kind: RefName, Value: o.Target}, true
	}
	if m.NameProp != "" {
		if n := o.Props[m.NameProp]; n != "" {
			return Ref{Kind: RefName, Value: n}, true
		}
	}
	return Ref{}, false
}

// refOfLive derives the identity of a live row.
func refOfLive(m render.Menu, row routeros.Object) Ref {
	if m.Identity == render.Singleton {
		return Ref{Kind: RefSingleton}
	}
	if m.Identity == render.ByComment {
		// A Wi-Fi row that uses a profile reads with the profile's comment
		// when it has none of its own, and RouterOS gives no sign of it
		// (bench finding 31). A key outside the menu's own namespaces, or a
		// radio's key on a row with a master, is that profile's: the row is
		// the household's, read by its name like any row Amberwall did not
		// make.
		if key, ok := strings.CutPrefix(row["comment"], "aw:"); ok && key != "" && m.OwnsKey(key) && m.KeyFitsRow(key, row) {
			return Ref{Kind: RefAW, Value: key}
		}
	}
	if m.NameProp != "" {
		if n := row[m.NameProp]; n != "" {
			return Ref{Kind: RefName, Value: n}
		}
	}
	// normalizeRow: an anonymous row's identity is its own fingerprint, which
	// must be computed the same way Fingerprint(m, row.Props) is computed
	// everywhere else that row is later fingerprinted (Props always carries
	// normalizeRow's normalized keys and values) — otherwise the two could
	// disagree for a row carrying a REST-only "true"/"false" property or a
	// REST-only property name (see normalizeRESTBool and Menu.RESTAlias).
	return Ref{Kind: RefAnon, Value: Fingerprint(m, normalizeRow(m, row))}
}

// restAliases returns m.RESTAlias reversed (REST name → canonical name), or
// nil when m declares none.
func restAliases(m render.Menu) map[string]string {
	if len(m.RESTAlias) == 0 {
		return nil
	}
	out := make(map[string]string, len(m.RESTAlias))
	for canonical, rest := range m.RESTAlias {
		out[rest] = canonical
	}
	return out
}

// normalizeRow returns a copy of row with every key that names a REST-only
// property (Menu.RESTAlias) renamed to its canonical, console-syntax name,
// and every value passed through normalizeRESTBool.
func normalizeRow(m render.Menu, row routeros.Object) routeros.Object {
	aliases := restAliases(m)
	boolProps := boolPropSet(m)
	out := make(routeros.Object, len(row))
	for k, v := range row {
		if canonical, ok := aliases[k]; ok {
			k = canonical
		}
		if boolProps[k] {
			v = normalizeRESTBool(v)
		}
		out[k] = v
	}
	return out
}

// boolPropSet returns m.BoolProps as a lookup set, or nil when m declares
// none.
func boolPropSet(m render.Menu) map[string]bool {
	if len(m.BoolProps) == 0 {
		return nil
	}
	out := make(map[string]bool, len(m.BoolProps))
	for _, p := range m.BoolProps {
		out[p] = true
	}
	return out
}

// proplist is the menu's properties plus the metadata every read needs, with
// any Menu.RESTAlias property requested under the REST name RouterOS
// actually recognises. Unknown properties in a .proplist are a projection,
// not a filter: RouterOS simply omits the ones a menu does not have
// (asserted for real against the CHR in the integration rig, Task 22) — the
// same reason a property known only by its console name, never its REST
// one, would otherwise silently never come back at all.
func proplist(m render.Menu) []string {
	aliases := m.RESTAlias
	seen := map[string]bool{}
	fields := append([]string{".id", "comment"}, m.Props...)
	fields = append(fields, m.Inherited...)
	fields = append(fields, m.SkipFlags...)
	fields = append(fields, m.ProfileRefs...)
	var out []string
	for _, p := range fields {
		if p == "" {
			continue
		}
		if rest, ok := aliases[p]; ok {
			p = rest
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// normalizeRESTBool maps RouterOS's REST-only boolean spelling to the
// console "yes"/"no" syntax the renderer always uses as its desired value.
// RouterOS's console accepts only "yes"/"no" for a boolean-shaped property,
// but its REST API returns some of them (confirmed against a real CHR
// 7.24.1, Task 22: /interface/bridge's vlan-filtering, /ipv6/settings'
// disable-ipv6, /ip/dhcp-client's use-peer-dns/use-peer-ntp, and there is no
// reason to expect that list is exhaustive) as the Go/JSON-style
// "true"/"false" instead — apparently depending on how the property happens
// to be typed internally, not on anything the menu's own schema exposes.
// Left unnormalized, changedProps' plain string comparison (live[k] != v)
// sees every such property as permanently changed on every single apply, for
// every profile.
//
// normalizeRow only ever calls this for a property listed in the menu's own
// Menu.BoolProps (fix round 1, review item 4a) — never blindly on every
// value — precisely because it is not otherwise safe to assume: a name (an
// SSID, a device, a router identity) a household happens to spell "true" or
// "false" must survive a read unchanged, and only BoolProps can say a given
// property is boolean-shaped in the first place.
func normalizeRESTBool(v string) string {
	switch v {
	case "true":
		return "yes"
	case "false":
		return "no"
	default:
		return v
	}
}

// ReadLive prints every managed menu once. A menu the device does not have
// (Wi-Fi on an RB5009, Kid-Control on a CHR) is skipped, not an error.
func ReadLive(ctx context.Context, c routeros.Client, menus []render.Menu) (Live, error) {
	live := Live{}
	for _, m := range menus {
		st, err := readMenu(ctx, c, m)
		if err != nil {
			if routeros.IsNotFound(err) {
				continue
			}
			return Live{}, fmt.Errorf("reconcile: read %s: %w", m.Path, err)
		}
		live.Menus = append(live.Menus, st)
	}
	return live, nil
}

// readMenu prints one menu and returns its rows as the differ compares them.
// The error is the router's own.
func readMenu(ctx context.Context, c routeros.Client, m render.Menu) (MenuState, error) {
	rows, err := c.Print(ctx, m.Path, &routeros.PrintOptions{PropList: proplist(m), Query: m.ReadQuery})
	if err != nil {
		return MenuState{}, err
	}
	st := MenuState{Menu: m}
	for _, row := range rows {
		if m.Skipped(row) {
			continue
		}
		// The list sync owns every row in these lists and the renderer
		// emits none of them (spec §5). Checked before the row is
		// normalised at all, so a sixty-thousand-row list costs one map
		// lookup a row rather than a fingerprint.
		if m.SkipsList(row["list"]) {
			continue
		}
		nrow := normalizeRow(m, row)
		props := map[string]string{}
		var inherited map[string]string
		for k, v := range nrow {
			if containsProp(m.Inherited, k) {
				if v != "" {
					if inherited == nil {
						inherited = map[string]string{}
					}
					inherited[k] = v
				}
				continue
			}
			// A write-only property must never enter Props (Row's
			// contract, P7): RouterOS returns one for real to an account
			// with the "sensitive" policy — which the amberwall service
			// account has — so this cannot rely on the read simply
			// omitting it. Nor may a ProfileRefs value: it is read for
			// the keep rule alone (spec O4) and never compared.
			if k == ".id" || containsProp(m.SkipFlags, k) || m.IsWriteOnly(k) || containsProp(m.ProfileRefs, k) {
				continue
			}
			props[k] = v
		}
		var profiles map[string]string
		if len(m.ProfileRefs) > 0 {
			profiles = make(map[string]string, len(m.ProfileRefs))
			for _, p := range m.ProfileRefs {
				if v := nrow[p]; v != "" {
					profiles[p] = v
				}
			}
		}
		ref := refOfLive(m, row)
		// Only Amberwall's own rows (spec §3.4, "Fingerprints must not
		// move"). A hand-made row in an Exclusive menu is identified by
		// its fingerprint, for an ignore and for the alarm's dedupe key;
		// filling it would move both. A built-in row Amberwall sets by
		// name (/ip/service, /user admin) is left as read too: the
		// renderer states every property it compares on those rows.
		if ref.Kind == RefAW || ref.Kind == RefSingleton || m.Owns(props) {
			fillAbsent(m, props)
			// The same goes for a pooled address: only the renderer's
			// part of it, and only on these rows (Menu.PooledAddress).
			if p := m.PooledAddress; p != "" && props["from-pool"] != "" {
				props[p] = pooledAddress(props[p])
			}
		}
		st.Rows = append(st.Rows, Row{Ref: ref, ID: row[".id"], Index: len(st.Rows), Props: props, Profiles: profiles, Inherited: inherited})
	}
	return st, nil
}

// LiveFromRendered projects a rendered set into the shape ReadLive produces,
// so two stored versions can be diffed with no router in the room (spec §5's
// version diffs). idPrefix makes the synthetic .ids unique per projection;
// they are never used as identity, only as operation handles.
//
// Every menu render.Managed() lists is always present in the result, even
// with zero rows (fix round 1, item 1a). Diff's "menu absent → skip" rule
// exists for hardware the device genuinely lacks (Wi-Fi on an RB5009,
// Kid-Control on a CHR) — a rendered set has no such notion, since it is only
// ever a snapshot of what a version *configured*: a menu with nothing in it
// this time (no blocklists yet, VPN not enabled, no extra VLANs) is not "the
// router doesn't have this", it is "there was nothing here". Treating it as
// absent made Diff skip the whole menu, so a family of objects introduced for
// the first time in a later version silently never appeared as adds.
//
// Matching mirrors desiredMenu's own name-merge fallback (byName), not just
// exact Ref equality: the renderer emits /interface/bridge as an add (keyed
// "net:bridge", comment identity) followed by a later `set bridge
// vlan-filtering=yes` (unkeyed, name identity) — two commands against one
// physical object. A real router — and ReadLive — reports that as one row
// with every property either command set; without the same fallback here,
// this projection would split it into two rows, and even a version diffed
// against itself would show a phantom vlan-filtering change plus untagged
// drift for the orphaned second row. (This is the same logic the test-only
// liveOf used to carry directly; liveOf now delegates here.) The fallback
// goes no further than that one reuniting job: two objects that each carry
// their own, different aw: key are never folded into one row just because
// they happen to share a Target/name property (fix round 1, item 3) — that
// would silently drop one identity and mix its properties into the other's.
//
// A set-only object's row carries the name it targets, as the router's own
// row does. So a row a newer renderer keys differently, a physical radio
// (M5b spec §5.6), is matched by name here as it is on the router, and a
// version diff across the re-key shows the relabel alone.
func LiveFromRendered(set *render.ResourceSet, idPrefix string) Live {
	live := Live{}
	if set == nil {
		set = &render.ResourceSet{}
	}
	for _, m := range render.Managed() {
		st := MenuState{Menu: m}
		byName := map[string]int{}
		for _, o := range set.Objects {
			if o.Menu != m.Script || o.Op == "raw" {
				continue
			}
			ref, ok := RefOf(m, o)
			if !ok {
				continue
			}
			props := map[string]string{}
			for k, v := range o.Props {
				if m.IsWriteOnly(k) {
					continue // RouterOS never returns these, so a projection must not either
				}
				props[k] = v
			}
			if o.Key != "" && m.Identity == render.ByComment {
				props["comment"] = "aw:" + o.Key
			}
			if o.Op == "set" && o.Target != "" && m.NameProp != "" && props[m.NameProp] == "" {
				props[m.NameProp] = o.Target
			}
			idx := indexOfRow(st.Rows, ref)
			if idx < 0 && m.NameProp != "" {
				for _, n := range []string{o.Target, o.Props[m.NameProp]} {
					if n == "" {
						continue
					}
					j, ok := byName[n]
					if !ok {
						continue
					}
					// Guard (fix round 1, item 3): a candidate found only by
					// name is refused when both rows carry their own aw: key
					// and the keys differ — a name collision between two
					// distinct Amberwall-owned objects, not one object's
					// split add/set pair.
					if ref.Kind == RefAW && st.Rows[j].Ref.Kind == RefAW && st.Rows[j].Ref.Value != ref.Value {
						continue
					}
					idx = j
					break
				}
			}
			if idx >= 0 {
				for k, v := range props {
					if v == render.NotSet {
						delete(st.Rows[idx].Props, k) // a later object cleared it
						continue
					}
					st.Rows[idx].Props[k] = v
				}
			} else {
				idx = len(st.Rows)
				st.Rows = append(st.Rows, Row{Ref: ref, ID: fmt.Sprintf("*%s%d", idPrefix, idx+1), Index: idx, Props: dropNotSet(props)})
			}
			for _, n := range []string{o.Target, o.Props[m.NameProp]} {
				if n != "" && m.NameProp != "" {
					byName[n] = idx
				}
			}
		}
		// Once, after the menu's objects are merged: filling each object
		// first would let one that leaves a property out replace another's
		// "yes" with the filled "no".
		for i := range st.Rows {
			fillAbsent(m, st.Rows[i].Props)
		}
		live.Menus = append(live.Menus, st)
	}
	return live
}

// indexOfRow returns the index of the row identified by ref, or -1.
func indexOfRow(rows []Row, ref Ref) int {
	for i, r := range rows {
		if r.Ref == ref {
			return i
		}
	}
	return -1
}

// liveHashFormat names how Hash digests a row. It is written first, so no hash
// an earlier build computed equals one this build computes: a review page
// opened before an upgrade is refused once as out of date (ErrStaleHash), and
// the household reviews again, this time seeing everything the new build
// plans (M5b plan, Review Focus 1). Change it whenever what Hash digests
// changes, rowDigest or the inline lines.
const liveHashFormat = "live-hash inline-channel\n"

// Hash is the stale-preview check of spec §4.3: a SHA-256 over the canonical
// managed set. Row order contributes only for ordered menus, where order is
// itself part of the desired state; elsewhere rows are sorted by ref so a
// RouterOS response that comes back shuffled is not mistaken for a change.
func (l Live) Hash() string {
	h := sha256.New()
	h.Write([]byte(liveHashFormat))
	menus := append([]MenuState(nil), l.Menus...)
	sort.Slice(menus, func(i, j int) bool { return menus[i].Menu.Script < menus[j].Menu.Script })
	for _, st := range menus {
		fmt.Fprintf(h, "menu %s\n", st.Menu.Script)
		rows := append([]Row(nil), st.Rows...)
		if !st.Menu.Ordered {
			sort.Slice(rows, func(i, j int) bool { return rows[i].Ref.String() < rows[j].Ref.String() })
		}
		for i, r := range rows {
			if st.Menu.Ordered {
				fmt.Fprintf(h, "  %d ", i)
			}
			fmt.Fprintf(h, "  %s %s\n", r.Ref, rowDigest(st.Menu, r.Props))
			if isPhysicalRadio(st.Menu, r) {
				inline := inlineChannel(l, r)
				if len(inline) > 0 {
					keys := make([]string, 0, len(inline))
					for k := range inline {
						keys = append(keys, k)
					}
					sort.Strings(keys)
					for _, k := range keys {
						fmt.Fprintf(h, "    inline %s=%s\n", k, inline[k])
					}
				}
			}
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}
