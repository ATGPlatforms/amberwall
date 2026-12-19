package reconcile

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/render"
)

// OpKind is one RouterOS operation. Every op is exactly one safe-mode action,
// which is what the 80-op gate counts (spec §4.1).
type OpKind string

// Operation kinds.
//
// OpCommand is the odd one out: it is a menu command rather than a row edit
// (/certificate/sign, /certificate/import), and Diff never emits one. It
// exists for the hand-written op lists a hardening fix applies through the
// ordinary pipeline (Task 19's StartMaintenance) against the menus M2a
// deliberately left unmanaged — they carry neither an aw: comment nor a
// stable name, so there is no identity a diff could produce one from.
const (
	OpAdd     OpKind = "add"
	OpSet     OpKind = "set"
	OpRemove  OpKind = "remove"
	OpMove    OpKind = "move"
	OpCommand OpKind = "command"
)

// OpWhy says why Diff planned an op that nothing in the settings asked for
// (M5c spec §4.7, B3). Diff sets it only from Options.Previous, the set the
// router was last given, except WhySecondCopy and WhyTakenOver, which need
// none. Only Describe and Leftovers read it: the review says what happened on
// the router instead of "Add" or "Remove" alone, and Leftovers sorts a
// take-over as the add it stands in for.
type OpWhy string

// The ops the settings did not ask for.
const (
	// WhyRemovedByHand is an add for a row the previous set added and the
	// router no longer has: someone removed it there by hand.
	WhyRemovedByHand OpWhy = "removed-by-hand"
	// WhyLeftOnRouter is a remove for an Amberwall row that neither the
	// desired set nor the previous set has: the router kept a row no saved
	// settings ask for, as an apply that failed partway leaves one.
	WhyLeftOnRouter OpWhy = "left-on-router"
	// WhySecondCopy is a remove for an Amberwall row whose identity another
	// row on the router already answers to, the one the desired set keeps: a
	// second copy, as an apply run twice leaves one (launch-safety spec O4).
	// It needs no previous set.
	WhySecondCopy OpWhy = "second-copy"
	// WhyTakenOver is a set that makes a row someone added outside Amberwall
	// Amberwall's own, instead of an add RouterOS would refuse beside it
	// (takeOverRow). It needs no previous set.
	WhyTakenOver OpWhy = "taken-over"
)

// Op is one operation against one menu. Ref and BeforeRef are identities;
// ID/Before are RouterOS .id handles, filled by the differ where it already
// knows them (set, remove) and by the applier where it cannot (move, because
// the row being moved may not exist yet when the plan is built).
type Op struct {
	Kind      OpKind            `json:"kind"`
	Menu      string            `json:"menu"`
	Path      string            `json:"-"`
	Ref       string            `json:"ref"`
	BeforeRef string            `json:"beforeRef,omitempty"`
	ID        string            `json:"-"`
	Before    string            `json:"-"`
	Props     map[string]string `json:"props,omitempty"`
	// Prev holds, for a set op, the live value of each key in Props that
	// changed — descriptive only (Task 4's Describe uses it to phrase e.g. a
	// Wi-Fi rename's "devices on '<old>' will need to reconnect" warning,
	// since Props itself carries only the new value the applier writes). A
	// write-only property (a passphrase, a key) never appears here: prevOf
	// guards every key with Menu.IsWriteOnly, the same check dropWriteOnly
	// uses, independently of whatever the live row happens to carry (P7) —
	// RouterOS returns a write-only property's real value to an account with
	// the "sensitive" policy, which the amberwall service account has, so
	// this must not rely on live never having one. The applier must never
	// send this map.
	Prev map[string]string `json:"-"`
	// Expect, on a command op, names counters in RouterOS's own reply that
	// must come back greater than zero for the command to count as having
	// done anything. /certificate import answers HTTP 200 with a body of
	// counters even when it imported nothing at all — a file that never
	// arrived, a passphrase it could not use — so what the reply says it did
	// is the only honest proof it did any of it (Task 20's rig finding: a
	// zero exit status proves nothing on this menu). Empty everywhere else.
	Expect []string `json:"expect,omitempty"`
	// Why is set on an add or a remove the settings did not ask for, and on
	// the set that takes over a row someone added (WhyTakenOver); it is ""
	// on every other op. It is descriptive only, like Prev: the applier
	// never reads it, and it is not stored with a version's ops.
	Why OpWhy `json:"-"`
}

// secretProp matches "<secret property>=<value>" in a line of RouterOS-shaped
// free text that is on no menu of menuSecretProps.
var secretProp = secretPropPattern(nil)

// menuSecretProp holds, for each menu of menuSecretProps, the pattern for a
// line on that menu: secretPropNames and the menu's own names in one
// alternation (launch-safety spec S6d). One pattern, so the leftmost property
// wins: a scheduler's on-event that holds a password="" is one value, masked
// whole, and the properties after it keep their own values.
var menuSecretProp = func() map[string]*regexp.Regexp {
	out := make(map[string]*regexp.Regexp, len(menuSecretProps))
	for menu, names := range menuSecretProps {
		out[menu] = secretPropPattern(names)
	}
	return out
}()

// secretPropPattern matches "<name>=<value>" for every name in
// secretPropNames and in more.
//
// The alternation is built from secretPropNames and more, longest name first,
// so the key-level and text-level maskers can never come to disagree about
// what a secret is, and so a name that is a suffix of another can never shadow
// it.
//
// The quoted alternative understands RouterOS's own escaping — `\"` inside a
// quoted value, and `\\` — because the older `"[^"]*"` stopped dead at the
// first escaped quote and left the rest of the secret in clear (ruling R46).
//
// MaskSecrets matches one line at a time, so a quoted value with no closing
// quote runs to the end of its line, and so does one cut off straight after a
// backslash: an export a dropped session cut short ends exactly so, and `\S+`
// would mask only its first word (launch-safety spec S5). Masking too much of
// a cut-off text is the safe way to fail.
func secretPropPattern(more []string) *regexp.Regexp {
	return regexp.MustCompile(`\b(` + strings.Join(secretPropAlternation(more), "|") + `)=("(?:\\.|[^"\\])*(?:"|\\?\z)|\S+)`)
}

// secretPropAlternation orders secretPropNames and more longest-first (ties
// broken alphabetically, so the regexp is the same on every run). Go's regexp
// picks the first alternative that matches at the leftmost position, so a
// shorter name that is a prefix of a longer one would otherwise mask only part
// of the property name and leave the value untouched.
func secretPropAlternation(more []string) []string {
	names := make([]string, 0, len(secretPropNames)+len(more))
	for name := range secretPropNames {
		names = append(names, name)
	}
	names = append(names, more...)
	sort.Slice(names, func(i, j int) bool {
		if len(names[i]) != len(names[j]) {
			return len(names[i]) > len(names[j])
		}
		return names[i] < names[j]
	})
	return names
}

// MaskSecrets replaces secret property values in any RouterOS-shaped
// free-text — a rendered take-over script, an /export — with a fixed
// placeholder. Kept only for those text surfaces, where no key=value
// structure survives to mask by (I2, whole-branch review): Op.Line and
// everything describe.go derives from Op.Props mask by key instead, via
// maskProp, precisely because this regex-over-assembled-text approach only
// ever matches up to the first space in an unquoted value — a secret
// containing whitespace left everything after its first word in clear.
//
// The matching is line-oriented, and RouterOS's non-terse /export is not: it
// wraps long lines with a trailing backslash and indents what follows. Every
// caller in this project reads `/export terse show-sensitive`, which never
// wraps — but a masker whose failure mode is "looks masked, secret in clear on
// the next line" must not depend on the caller remembering that, so the
// continuations are joined before anything is matched (ruling R58). The joined
// text is what comes back: this is a copy made to be shown, and a copy that is
// safe to show matters more than one that is wrapped where the router wrapped
// it.
//
// The joined text is masked a line at a time, and each line is on a menu
// (launch-safety spec S6d). A line that starts with "/" names its menu: a
// terse line its own, and the header line of a non-terse section the
// section's. Every other line is on the menu the last such line named. A line
// on a menu of menuSecretProps has that menu's properties masked as well.
func MaskSecrets(s string) string {
	lines := strings.Split(joinContinuations(s), "\n")
	menu := ""
	for i, line := range lines {
		if strings.HasPrefix(line, "/") {
			menu = lineMenu(line)
		}
		pattern, ok := menuSecretProp[menu]
		if !ok {
			pattern = secretProp
		}
		lines[i] = pattern.ReplaceAllString(line, "$1=••••••••")
	}
	return strings.Join(lines, "\n")
}

// lineMenu returns the menu of menuSecretProps that line is on, or "" when it
// is on none of them. RouterOS reads a space between the words of a menu as it
// reads a slash, so "/system script add …", "/system/script add …" and the
// header line "/system script" are all on /system/script. A menu under one of
// the table's counts as it: no menu under them has a property of a name the
// table masks, and telling "/system script environment" from "/system script
// add" would take a list of RouterOS's commands.
func lineMenu(line string) string {
	path := strings.Join(strings.Fields(line), "/") + "/"
	for menu := range menuSecretProps {
		if strings.HasPrefix(path, menu+"/") {
			return menu
		}
	}
	return ""
}

var (
	// continuedAfterEquals is a line RouterOS broke immediately after a
	// property's "=", so the value itself starts the next line. Joining that
	// with a space would leave the property with no value for the matcher to
	// find and the value standing on its own in clear, which is the exact
	// shape this whole join exists to close.
	continuedAfterEquals = regexp.MustCompile(`=\\\r?\n[ \t]*`)
	// continuedLine is every other backslash continuation. Those stand where
	// a space between two properties was, so one space is what replaces them
	// — the space RouterOS leaves before the backslash included, or the join
	// would double it.
	continuedLine = regexp.MustCompile(`[ \t]*\\\r?\n[ \t]*`)
)

// joinContinuations puts a RouterOS line continuation back onto one line.
func joinContinuations(s string) string {
	return continuedLine.ReplaceAllString(continuedAfterEquals.ReplaceAllString(s, "="), " ")
}

// secretPropNames is the exact set of RouterOS property names diff.go and
// describe.go treat as secret — the one source of truth for both maskers:
// maskProp looks a key up here directly, and secretProp above is built from
// it, so the structured and free-text surfaces can never disagree.
//
// The first four are the ones Amberwall itself writes (render/managed.go's
// WriteOnly properties). The rest are RouterOS's, on menus Amberwall does not
// manage but whose text still reaches MaskSecrets through a whole-router
// /export or a take-over step message (ruling R46): "secret" is an IPsec
// identity's and a RADIUS server's, and the two "…pre-shared-key" spellings
// are the legacy /interface/wireless security profiles'.
//
// The last four lines are launch-safety spec S6d's: RoMON's secrets, OSPF's
// auth-key, BGP's tcp-md5-key, the legacy wireless static keys,
// management-protection key and access-list private-pre-shared-key, and
// SNMP's trap-community. In text, pre-shared-key catches every
// "…-pre-shared-key" by its suffix; private-pre-shared-key is named as well
// because maskProp looks a key up exactly.
var secretPropNames = map[string]bool{
	"password": true, "passphrase": true, "private-key": true, "preshared-key": true,
	"secret": true, "wpa-pre-shared-key": true, "wpa2-pre-shared-key": true,
	"secrets": true, "auth-key": true, "tcp-md5-key": true,
	"static-key-0": true, "static-key-1": true, "static-key-2": true, "static-key-3": true,
	"management-protection-key": true, "pre-shared-key": true, "private-pre-shared-key": true,
	"trap-community": true,
}

// menuSecretProps names the properties that are secret on one menu only, and
// ordinary everywhere else (launch-safety spec S6d). A script's body often
// holds a DDNS token or a /tool fetch password, and an SNMP community's name
// is its password; but every row has a name, and a value elsewhere is no
// secret. So these mask text only, and only on their own menu: maskProp, which
// looks a key up without its menu, never reads them.
// Amberwall's own guard writes a scheduler on-event (guard.go) that holds the
// password of its restore point, and masking keeps that out of a diff too.
var menuSecretProps = map[string][]string{
	"/snmp/community":   {"name"},
	"/system/script":    {"source"},
	"/system/scheduler": {"on-event"},
	"/tool/netwatch":    {"up-script", "down-script", "test-script"},
	"/ip/dhcp-server":   {"lease-script"},
	"/ip/dhcp-client":   {"script"},
	"/ipv6/dhcp-client": {"script"},
	"/ppp/profile":      {"on-up", "on-down"},
	"/container/envs":   {"value"},
	"/system/ntp/key":   {"key"},
}

// maskProp returns a fixed placeholder for value when key names a secret
// property, and value unchanged otherwise. Masking happens here, by key,
// before any text is ever assembled — unlike MaskSecrets' regex, which runs
// after formatting and so can only ever mask up to the first space in an
// unquoted value (I2, whole-branch review).
func maskProp(key, value string) string {
	if secretPropNames[key] {
		return "***"
	}
	return value
}

// Line renders the op the way RouterOS would, for the preview's collapsed
// "RouterOS operations" list. Secrets are always masked, by key
// (maskProp) — never by re-scanning the assembled text afterwards.
func (o Op) Line() string {
	var b strings.Builder
	b.WriteString(o.Menu)
	b.WriteByte(' ')
	b.WriteString(string(o.Kind))
	// A command op names a menu, not a row, so it carries no Ref; writing the
	// separator anyway would leave a double space in every logged line.
	if o.Ref != "" {
		b.WriteByte(' ')
		b.WriteString(o.Ref)
	}
	if o.Kind == OpMove {
		b.WriteString(" before ")
		b.WriteString(o.BeforeRef)
		return b.String()
	}
	keys := make([]string, 0, len(o.Props))
	for k := range o.Props {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if o.Props[k] == render.NotSet {
			fmt.Fprintf(&b, " !%s", k) // RouterOS's own spelling of an unset
			continue
		}
		fmt.Fprintf(&b, " %s=%s", k, maskProp(k, o.Props[k]))
	}
	return b.String()
}

// DriftKind classifies one drift finding (spec §6).
type DriftKind string

// Drift kinds.
const (
	DriftUntagged DriftKind = "untagged" // an object Amberwall did not create, in a menu it owns or under a row it sets up
	DriftChanged  DriftKind = "changed"  // a tagged object whose properties were edited
	DriftMissing  DriftKind = "missing"  // a tagged object that is gone
	DriftOrder    DriftKind = "order"    // an ordered menu whose managed rows are out of order
)

// DriftItem is one finding. Tagged items are identified by menu+key; untagged
// ones by menu+fingerprint (never .id, which changes across restarts).
//
// Summary is empty from Diff itself — it has no namer/intent.Document to
// phrase a sentence with (Describe does that, separately, after the fact).
// Task 20's Drift/CheckDrift populate it from the stored row's own summary
// (computed once, via Describe, at check time) purely so the drift card can
// render plain language without a second round-trip; a plan's own
// Preview.Drift items (built straight from Diff, e.g. in buildPreview) never
// carry one.
//
// Name is the row's own name on a menu whose rows are identified by a property
// rather than by an aw: key (a /ip/service row, a router account): the key is
// empty by construction there, so a summary would otherwise read "router
// service ()" (D24). It is a label only — Ident and DriftHash never read it, so
// no existing ignore and no alarm dedupe key moves.
type DriftItem struct {
	Menu        string            `json:"menu"`
	Kind        DriftKind         `json:"kind"`
	Key         string            `json:"key,omitempty"`
	Name        string            `json:"name,omitempty"`
	Fingerprint string            `json:"fingerprint"`
	Live        map[string]string `json:"live,omitempty"`
	Want        map[string]string `json:"want,omitempty"`
	Ignored     bool              `json:"ignored"`
	Summary     string            `json:"summary,omitempty"`
}

// Ident is the item's stable identity: what an ignore whitelists and what the
// alarm's dedupe hash is built from.
func (d DriftItem) Ident() string {
	if d.Key != "" {
		return d.Menu + "|" + d.Key
	}
	return d.Menu + "|" + d.Fingerprint
}

// DriftHash is the config_drift dedupe key: SHA-256 over the sorted identities
// of the items the user has not ignored (spec §6).
func DriftHash(items []DriftItem) string {
	var idents []string
	for _, d := range items {
		if !d.Ignored {
			idents = append(idents, string(d.Kind)+" "+d.Ident())
		}
	}
	sort.Strings(idents)
	h := sha256.New()
	for _, id := range idents {
		fmt.Fprintln(h, id)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Ignore whitelists one drift item until it changes again (spec §6).
type Ignore struct {
	ID          int64
	Menu        string
	Key         string
	Fingerprint string
	Note        string
}

// Options tunes a diff. Previous is the *current version's* rendered set: it
// enables write-only property comparison (P7) and separates "someone changed
// this behind our back" (drift) from "I want to change this" (an op).
//
// Projection is true only for a VersionDiff call (reconcile/manager_rollback.go):
// there is no router in the room, so a desired, non-addable row (a Singleton,
// or a set-only object like the physical Wi-Fi radio) that Diff cannot match
// against live is never "missing from the router" — that phrase only makes
// sense when live came from an actual read. It simply was not configured by
// the older version, so it is described as a Change instead (see the i < 0
// branch below), exactly like the empty-base path already describes a
// Singleton in opsForWholeSet. A matched row compares as any other:
// LiveFromRendered reads a property the older version never stated through
// the menu's AbsentMeans (M5b spec §3.5).
type Options struct {
	Previous       *render.ResourceSet
	Ignores        []Ignore
	RemoveUntagged bool
	Projection     bool
}

// Plan is the ordered work plus what the read found wrong.
type Plan struct {
	Ops   []Op        `json:"ops"`
	Drift []DriftItem `json:"drift"`
}

// OpCount is the number of safe-mode actions the plan costs.
func (p Plan) OpCount() int { return len(p.Ops) }

// desired is one object of the desired state, after name-merging.
type desired struct {
	ref      Ref
	names    []string // NameProp values / set targets this object also answers to
	props    map[string]string
	allowAdd bool // false for set-only objects (a physical radio, a service row)
	// objects are the rendered objects merged into this row, in render
	// order: scopedTarget keeps them whole for a row an instant change
	// makes its own.
	objects []render.Object
}

// desiredMenu collects a menu's desired rows in render order, merging the
// separate add and set objects the renderer emits for one row (e.g. the bridge
// is added, then has vlan-filtering set once its ports exist).
func desiredMenu(m render.Menu, set *render.ResourceSet) []*desired {
	var rows []*desired
	byRef := map[Ref]*desired{}
	byName := map[string]*desired{}
	for _, o := range set.Objects {
		if o.Menu != m.Script {
			continue
		}
		ref, ok := RefOf(m, o)
		if !ok {
			continue
		}
		var row *desired
		switch {
		case byRef[ref] != nil:
			row = byRef[ref]
		case ref.Kind == RefName && byName[ref.Value] != nil:
			row = byName[ref.Value]
		default:
			row = &desired{ref: ref, props: map[string]string{}}
			rows = append(rows, row)
			byRef[ref] = row
		}
		row.allowAdd = row.allowAdd || o.Op == "add"
		row.objects = append(row.objects, o)
		for k, v := range o.Props {
			row.props[k] = v
		}
		if o.Key != "" && m.Identity == render.ByComment {
			row.props["comment"] = "aw:" + o.Key
		}
		for _, n := range []string{o.Target, o.Props[m.NameProp]} {
			if n == "" || m.NameProp == "" {
				continue
			}
			if byName[n] == nil {
				byName[n] = row
				row.names = append(row.names, n)
			}
		}
	}
	return rows
}

// previousProps indexes the previous rendered set the same way, so a write-only
// property can be compared against what Amberwall last wrote.
func previousProps(set *render.ResourceSet) map[string]map[string]map[string]string {
	out := map[string]map[string]map[string]string{}
	if set == nil {
		return out
	}
	for _, m := range render.Managed() {
		rows := desiredMenu(m, set)
		if len(rows) == 0 {
			continue
		}
		byRef := map[string]map[string]string{}
		for _, r := range rows {
			byRef[r.ref.String()] = r.props
		}
		out[m.Script] = byRef
	}
	return out
}

// previouslyAdded records the rows the router was given as Amberwall's own,
// as opposed to rows it only sets (a singleton, a physical radio). Every ref
// it holds has a row in previousProps.
func previouslyAdded(set *render.ResourceSet) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	if set == nil {
		return out
	}
	for _, m := range render.Managed() {
		byRef := map[string]bool{}
		for _, r := range desiredMenu(m, set) {
			if r.allowAdd {
				byRef[r.ref.String()] = true
			}
		}
		if len(byRef) > 0 {
			out[m.Script] = byRef
		}
	}
	return out
}

// missingItem is the drift item for a desired row the router lacks.
func missingItem(m render.Menu, ref Ref, props map[string]string) DriftItem {
	return DriftItem{Menu: m.Script, Kind: DriftMissing, Key: awKey(ref),
		Name:        driftName(ref),
		Fingerprint: Fingerprint(m, props), Want: wantOf(m, props)}
}

// takesOver reports whether Diff takes over a row someone added outside
// Amberwall on m, instead of adding one beside it that RouterOS refuses: a
// menu where RouterOS lets only one row hold a value (heldAlone), whose rows
// carry Amberwall's comment and are all Amberwall's, and where Amberwall can
// read back and set everything a row holds. So not WireGuard peers, whose
// preshared key never reads back, and not Kid-Control devices, which carry
// no comment and are matched by name.
func takesOver(m render.Menu) bool {
	return len(heldAlone[m.Script]) > 0 && m.Identity == render.ByComment && m.Exclusive &&
		len(m.WriteOnly) == 0 && len(m.NeverSet) == 0
}

// takeOverRow is the live row Diff takes over for d, a row it would add, or
// -1: the first row nothing has claimed that someone added (it has no aw:
// key, and no row of these menus has a name), that holds one of d's held
// values, and that differs from d only in its comment and its on/off.
// RouterOS would refuse d's add beside it. A projection has no router in the
// room, so nothing is taken over in one.
func takeOverRow(m render.Menu, st MenuState, d *desired, claimed map[int]bool, opts Options) int {
	if opts.Projection || !takesOver(m) {
		return -1
	}
	want := dropNotSet(d.props)
	for i, row := range st.Rows {
		if claimed[i] || row.Ref.Kind != RefAnon || !sharesHeldValue(m.Script, row.Props, want) {
			continue
		}
		copied := true
		for k := range changedProps(m, d.props, row.Props, nil) {
			copied = copied && (k == "comment" || k == "disabled")
		}
		if copied {
			return i
		}
	}
	return -1
}

// match finds the live row for a desired row: by identity first, then by any
// name it answers to (a set-only object like "/interface/wifi wifi1" has no
// aw: comment until the first apply gives it one).
func match(st MenuState, d *desired, claimed map[int]bool) int {
	for i, r := range st.Rows {
		if !claimed[i] && r.Ref == d.ref {
			return i
		}
	}
	if st.Menu.NameProp == "" {
		return -1
	}
	for i, r := range st.Rows {
		if claimed[i] {
			continue
		}
		for _, n := range d.names {
			if r.Props[st.Menu.NameProp] == n {
				return i
			}
		}
	}
	return -1
}

// changedProps is the set half of a diff: the desired properties whose live
// value differs. Write-only properties are compared against prev instead of
// live (RouterOS never returns them); NeverSet properties are skipped entirely.
//
// A NotSet compares by presence: it is a change only while live still
// carries the property. A stored row read for a write-only property reads a
// key it leaves out as the menu's AbsentMeans value (M5b spec §3.4).
func changedProps(m render.Menu, want, live, prev map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range want {
		if m.IsNeverSet(k) {
			continue
		}
		if m.IsWriteOnly(k) {
			// Compared against the stored set, never live (P7). A stored row
			// from before the property was stated reads as what its absence
			// means (spec §3.4): without this, every plain-DNS household gets
			// a phantom verify-doh-cert=no at its first apply after upgrading.
			if prev != nil {
				was, ok := prev[k]
				if !ok {
					was = m.AbsentMeans[k]
				}
				if was != v {
					out[k] = v
				}
			}
			continue
		}
		if v == render.NotSet {
			// Spec §3.5: not set against absent is no change; against any
			// value that is there, even "", it is one. Presence, not value:
			// a row that reads time="" still carries the property.
			if _, present := live[k]; present {
				out[k] = v
			}
			continue
		}
		if live[k] == v {
			continue
		}
		out[k] = v
	}
	return out
}

// prevOf reads changed's keys back out of the live row, for Op.Prev. A
// write-only key (m.IsWriteOnly, the same check dropWriteOnly uses) is always
// skipped — belt to ReadLive's braces: Row.Props is documented to never carry
// one, but this must not depend on that holding. RouterOS returns a
// write-only property's real value to an account with the "sensitive"
// policy, which the amberwall service account (built-in "full" group) has, so
// "live never has it" was true only by chance, not by guarantee.
func prevOf(m render.Menu, changed, live map[string]string) map[string]string {
	var out map[string]string
	for k := range changed {
		if m.IsWriteOnly(k) {
			continue
		}
		if v, ok := live[k]; ok && v != "" {
			if out == nil {
				out = map[string]string{}
			}
			out[k] = v
		}
	}
	return out
}

// dropWriteOnly copies props without any write-only property. A DriftItem is
// a report of what the read found, never an instruction, so — unlike an Op's
// Props, which must carry a real write-only value for the applier to send it
// — it must never carry one at all (P7).
func dropWriteOnly(m render.Menu, props map[string]string) map[string]string {
	out := make(map[string]string, len(props))
	for k, v := range props {
		if !m.IsWriteOnly(k) {
			out[k] = v
		}
	}
	return out
}

// dropNotSet copies props without any NotSet: what an add, a projection's set
// and a whole-set description carry (spec §3.2). A row being created, or one an
// older version never configured, has nothing to clear.
func dropNotSet(props map[string]string) map[string]string {
	out := make(map[string]string, len(props))
	for k, v := range props {
		if v != render.NotSet {
			out[k] = v
		}
	}
	return out
}

// wantOf is what a DriftItem reports Amberwall wanted: never a write-only
// property (P7), and a NotSet shown as "" (spec §3.2), because people read a
// report, and the marker is not a value.
func wantOf(m render.Menu, props map[string]string) map[string]string {
	out := dropWriteOnly(m, props)
	for k, v := range out {
		if v == render.NotSet {
			out[k] = ""
		}
	}
	return out
}

// Change is one property moving from one value to another, for the review
// surface (spec §5.2: "Guest Wi-Fi off → on"). Derived from a plan's add and
// set ops.
//
// This is one of three paths carrying live router values outward, each
// guarded differently — none by an argument a reader has to re-derive:
//   - Preview.Ops and Preview.Lines: masked by key (maskProp, built from
//     secretPropNames) before any text is assembled.
//   - Preview.Drift: ReadLive strips write-only properties at read time
//     (Row's contract, P7), and dropWriteOnly guards what a DriftItem carries.
//   - Preview.Changes: the derivation below refuses any property that is
//     EITHER write-only on its menu OR named in secretPropNames — two
//     independent filters, kept in step by
//     TestEveryManagedSecretPropIsWriteOnly, both of which must fail before
//     a secret can move.
//
// Key is the row's identity — Op.Ref ("aw:<section>:<key>", "name:<value>",
// "singleton") — never RouterOS's .id. From absent ("" in Go, "from" omitted
// in JSON) means the property did not previously exist: a new row, or a
// property being set for the first time. It is deliberately the same shape as
// prevOf's other blind spot — a previous value of "" is dropped there too —
// because both render as "no previous value to show".
type Change struct {
	// Op is the change's join key to its sentence: the index of the plan op
	// it came from, which is the same index into Preview.Lines and
	// Preview.Ops. Without it a renderer can only group by (Menu, Key) —
	// ambiguous when two ops touch one row, as a deferred split does — and
	// an op with no Changes (a passphrase-only password change, a removal, a
	// move) would have no way to show its sentence in a diff view.
	Op   int    `json:"op"`
	Menu string `json:"menu"`
	Key  string `json:"key"`
	Prop string `json:"prop"`
	From string `json:"from,omitempty"` // absent means the property did not exist
	To   string `json:"to"`
	// Cleared is true when the change takes the property off the row
	// altogether (render.NotSet, M5b spec §3.2): RouterOS will report it
	// absent afterwards. To is then "", and From is the value it had.
	Cleared bool `json:"cleared,omitempty"`
}

// changesOf derives the review surface's before/after rows from a plan's ops,
// in plan order, one op's properties sorted by name so the API's order is
// stable for whoever renders it.
//
// The IsWriteOnly guard is NOT inherited from anywhere. Op.Prev is
// pre-guarded (prevOf skips every write-only key), but Op.Props is not and
// must not be: it carries the real write-only value for the applier to send.
// Every property is therefore checked here against the op's own menu — the
// same check dropWriteOnly applies to DriftItem — before either value is
// copied. A property whose previous value equals its new one is skipped: a
// property that does not change is not a change.
//
// Ops that are not property writes produce no Changes, and the review surface
// describes them another way — today through Preview.Lines (sentences) and
// Preview.Ops (command strings), tomorrow by Task 7's Diff component
// rendering alongside those:
//   - OpRemove: the row leaves the managed set as a whole; there is no
//     before/after to diff. A renderer says the row will be removed —
//     striking the row's name through or showing the removal sentence.
//   - OpMove: reordering; no value changes. A renderer says the row moves
//     before <BeforeRef>.
//   - OpCommand: /certificate/sign, /certificate/import — not row edits at
//     all: no aw: identity, and their Props are command arguments (an
//     import's file name, even a passphrase argument), never property writes.
//
// An op on a menu render.MenuFor does not know yields nothing rather than an
// unguarded row: without the menu there is no IsWriteOnly to consult, and
// emitting an unconsulted property would be trusting exactly what this path
// must never trust.
func changesOf(plan Plan) []Change {
	var out []Change
	for i, o := range plan.Ops {
		if o.Kind != OpAdd && o.Kind != OpSet {
			continue
		}
		m, ok := render.MenuFor(o.Menu)
		if !ok {
			continue
		}
		keys := make([]string, 0, len(o.Props))
		for k := range o.Props {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			// Two independent filters, two different sources of truth: the
			// menu's own WriteOnly table, and diff.go's menu-independent
			// secretPropNames (what the text maskers use). Either alone
			// would be one forgotten declaration away from a leak; the two
			// together must both fail, and their agreement is pinned by
			// TestEveryManagedSecretPropIsWriteOnly.
			if m.IsWriteOnly(k) || secretPropNames[k] {
				continue
			}
			to := o.Props[k]
			from := o.Prev[k]
			if to == render.NotSet {
				out = append(out, Change{Op: i, Menu: o.Menu, Key: o.Ref, Prop: k, From: from, Cleared: true})
				continue
			}
			if from == to {
				continue
			}
			out = append(out, Change{Op: i, Menu: o.Menu, Key: o.Ref, Prop: k, From: from, To: to})
		}
	}
	return out
}

func ignored(ignores []Ignore, d DriftItem) bool {
	for _, ig := range ignores {
		if ig.Menu != d.Menu {
			continue
		}
		if ig.Key != "" && ig.Key == d.Key {
			return true
		}
		if ig.Fingerprint != "" && ig.Fingerprint == d.Fingerprint {
			return true
		}
	}
	return false
}

// Diff compares the live managed set with the desired rendered set and returns
// the ordered operations plus the drift list.
//
// Op order (spec §4.2): every add and set first, in menu order; then the moves
// that fix rule order; then the removes, in reverse menu order, so nothing is
// deleted while something later still references it. Two passes then move a
// removal ahead of the op that waits on it: freeConfigurationsFirst for a
// Wi-Fi configuration, freeHeldValuesFirst for a value RouterOS lets only one
// row hold. Before that, keepWifiProfilesInUse takes back the removal of a
// Wi-Fi profile someone added that a Wi-Fi interface still uses.
func Diff(live Live, dsr *render.ResourceSet, opts Options) Plan {
	prev := previousProps(opts.Previous)
	prevAdded := previouslyAdded(opts.Previous)
	menus := render.Managed()
	var adds, moves, removes []Op
	var drift []DriftItem
	carried := map[menuRow]string{} // each removed row → the configuration it carries, if any
	added := map[menuRow]bool{}     // each removed row someone added outside Amberwall

	for _, m := range menus {
		st, present := live.Menu(m.Script)
		if !present {
			continue // the device does not have this menu (Wi-Fi on an RB5009)
		}
		st.Menu = m
		want := desiredMenu(m, dsr)
		claimed := map[int]bool{}
		// live row index → the desired row that owns it, for the ordering pass
		owner := map[int]*desired{}
		kept := map[string]bool{}   // the refs of the desired rows a live row answers
		takenOver := map[int]bool{} // live row index → taken over for a desired row (takeOverRow)

		for _, d := range want {
			i := match(st, d, claimed)
			if i < 0 {
				switch {
				case d.allowAdd:
					// The router was given this row as one Amberwall added,
					// and no longer has it: someone removed it by hand. The
					// add puts it back, and the drift check, which keeps
					// only the drift, reports it, measured against what the
					// router was given. A projection has no router in the
					// room, so nothing is missing from one.
					ref := d.ref.String()
					p := prev[m.Script][ref]
					byHand := prevAdded[m.Script][ref]
					if j := takeOverRow(m, st, d, claimed, opts); j >= 0 {
						// Someone added a copy of the row by hand, and
						// RouterOS would refuse the add beside it: the copy
						// becomes Amberwall's instead. The pass over the
						// unclaimed rows still reports it as added.
						row := st.Rows[j]
						claimed[j], owner[j], kept[ref], takenOver[j] = true, d, true, true
						changed := changedProps(m, d.props, row.Props, nil)
						adds = append(adds, Op{Kind: OpSet, Menu: m.Script, Path: m.Path, Ref: ref, ID: row.ID,
							Props: changed, Prev: prevOf(m, changed, row.Props), Why: WhyTakenOver})
					} else {
						add := Op{Kind: OpAdd, Menu: m.Script, Path: m.Path, Ref: ref, Props: dropNotSet(d.props)}
						if byHand {
							add.Why = WhyRemovedByHand
						}
						adds = append(adds, add)
					}
					if byHand && !opts.Projection {
						drift = append(drift, missingItem(m, d.ref, p))
					}
				case opts.Projection:
					// No router is in the room for a projection diff (spec
					// §5's VersionDiff), so a non-addable row Diff cannot
					// match — a Singleton, or a set-only object like the
					// physical Wi-Fi radio — was simply never configured by
					// the older side, not "missing from the router". Describe
					// it as a Change, carrying everything it wants, exactly
					// like a Singleton is described in the empty-base path
					// (manager_rollback.go's opsForWholeSet).
					adds = append(adds, Op{Kind: OpSet, Menu: m.Script, Path: m.Path, Ref: d.ref.String(),
						Props: dropNotSet(dropWriteOnly(m, d.props))})
				case opts.Previous != nil:
					drift = append(drift, missingItem(m, d.ref, d.props))
				}
				continue
			}
			claimed[i] = true
			owner[i] = d
			kept[d.ref.String()] = true
			row := st.Rows[i]
			radio := m.Script == "/interface/wifi" && strings.HasPrefix(awKey(d.ref), "wifi:radio:")
			var inline map[string]string
			if radio {
				inline = inlineChannel(live, row)
			}
			changed := changedProps(m, d.props, row.Props, prev[m.Script][d.ref.String()])
			if radio {
				for k := range inline {
					changed[k] = render.NotSet
				}
			}
			if len(changed) > 0 {
				prevVals := prevOf(m, changed, row.Props)
				if radio {
					for k, v := range inline {
						if prevVals == nil {
							prevVals = map[string]string{}
						}
						prevVals[k] = v
					}
				}
				adds = append(adds, Op{Kind: OpSet, Menu: m.Script, Path: m.Path, Ref: d.ref.String(), ID: row.ID,
					Props: changed, Prev: prevVals})
			}
			// Drift is measured against the *previous* rendered set, never the
			// new desired one, so an intended edit is not reported as someone
			// else's change.
			if p := prev[m.Script][d.ref.String()]; p != nil {
				foreign := changedProps(m, p, row.Props, p)
				if radio {
					for k := range inline {
						foreign[k] = render.NotSet
					}
				}
				if len(foreign) > 0 {
					liveVals := map[string]string{}
					for k := range foreign {
						liveVals[k] = row.Props[k]
						if radio {
							if v, ok := inline[k]; ok {
								liveVals[k] = v
							}
						}
					}
					fingerprint := Fingerprint(m, row.Props)
					if radio {
						fingerprint = radioFingerprint(m, row.Props, inline)
					}
					drift = append(drift, DriftItem{Menu: m.Script, Kind: DriftChanged, Key: awKey(d.ref),
						Name:        driftName(d.ref),
						Fingerprint: fingerprint, Live: liveVals, Want: wantOf(m, foreign)})
				}
			}
		}

		// setUp holds the names of the live rows a desired row claims: the
		// rows Amberwall sets up here, which a row someone added can hang
		// under (render.Menu's ExclusiveUnder).
		setUp := map[string]bool{}
		for i := range claimed {
			setUp[st.Rows[i].Props[m.NameProp]] = true
		}

		for i, row := range st.Rows {
			if claimed[i] && !takenOver[i] {
				continue
			}
			switch {
			case takenOver[i]:
				// A row Diff took over is still one someone added: the
				// drift check reports it as it did before, and nothing
				// removes it. The end of Diff marks it ignored when the
				// household chose to.
				drift = append(drift, DriftItem{Menu: m.Script, Kind: DriftUntagged, Name: driftName(row.Ref),
					Fingerprint: Fingerprint(m, row.Props), Live: row.Props})
			case row.Ref.Kind == RefAW, m.Owns(row.Props):
				// Amberwall's own tag — or, on a menu that can carry no
				// comment at all (Kid-Control), its own name-shaped marker —
				// no longer rendered: this is an intended removal, not drift
				// (master §7.2 step 3).
				remove := Op{Kind: OpRemove, Menu: m.Script, Path: m.Path, Ref: row.Ref.String(), ID: row.ID}
				switch {
				case kept[row.Ref.String()]:
					// Another row answers to this identity and stays: this
					// one is a second copy (launch-safety spec O4).
					remove.Why = WhySecondCopy
				case opts.Previous != nil && prev[m.Script][row.Ref.String()] == nil:
					// The router was never given this row by the version it
					// runs, and the settings do not ask for it: it was left
					// there (M5c spec §4.7). With no previous set, as when
					// Adopt diffs, nothing tells this apart from an ordinary
					// removal.
					remove.Why = WhyLeftOnRouter
				}
				removes = append(removes, remove)
				carried[menuRow{m.Script, row.ID}] = row.Props["configuration"]
			case m.Exclusive || m.HangsUnder(row.Props, setUp):
				item := DriftItem{Menu: m.Script, Kind: DriftUntagged, Name: driftName(row.Ref),
					Fingerprint: Fingerprint(m, row.Props), Live: row.Props}
				item.Ignored = ignored(opts.Ignores, item)
				drift = append(drift, item)
				if opts.RemoveUntagged && !item.Ignored {
					removes = append(removes, Op{Kind: OpRemove, Menu: m.Script, Path: m.Path, Ref: row.Ref.String(), ID: row.ID})
					added[menuRow{m.Script, row.ID}] = true
				}
			}
		}

		if m.Ordered {
			mv, out := orderOps(m, want, owner)
			moves = append(moves, mv...)
			if out && opts.Previous != nil {
				drift = append(drift, DriftItem{Menu: m.Script, Kind: DriftOrder,
					Fingerprint: Fingerprint(m, map[string]string{})})
			}
		}
	}

	removes = keepWifiProfilesInUse(removes, added, live)
	// removes run in reverse menu order
	sort.SliceStable(removes, func(i, j int) bool {
		return render.Order(removes[i].Menu) > render.Order(removes[j].Menu)
	})
	for i := range drift {
		if !drift[i].Ignored {
			drift[i].Ignored = ignored(opts.Ignores, drift[i])
		}
	}
	ops := append(append(deferLastProps(adds), moves...), removes...)
	return Plan{Ops: freeHeldValuesFirst(freeConfigurationsFirst(ops, carried), live), Drift: drift}
}

// menuRow names a live row. RouterOS numbers each menu's rows on its own, so
// an .id is unique only within its menu.
type menuRow struct{ menu, id string }

// wifiProfiles maps each Wi-Fi profile menu to the property a Wi-Fi
// configuration names its profile by.
var wifiProfiles = map[string]string{
	"/interface/wifi/channel":  "channel",
	"/interface/wifi/security": "security",
	"/interface/wifi/datapath": "datapath",
}

// keepWifiProfilesInUse takes back, from removes, the removal of each Wi-Fi
// configuration someone added (added) that a remaining /interface/wifi row
// names, then of each channel, security or datapath profile someone added that
// a remaining configuration names: removing it would break that interface
// (launch-safety spec O4). So does a remaining /interface/wifi row that names
// a profile itself, in its own security=, channel= or datapath= (O4):
// RouterOS allows the direct naming, and removing such a profile breaks the
// interface. The row stays drift only. A row remains when no
// removal takes it, and is read as the router has it now. An Amberwall row's
// removal is never taken back: the plan moves Amberwall's own interfaces off
// it in the same apply.
func keepWifiProfilesInUse(removes []Op, added map[menuRow]bool, live Live) []Op {
	gone := map[menuRow]bool{}
	for _, op := range removes {
		gone[menuRow{op.Menu, op.ID}] = true
	}
	// used is the set of values prop has on the rows of menu that remain.
	used := func(menu, prop string) map[string]bool {
		values := map[string]bool{}
		st, _ := live.Menu(menu)
		for _, row := range st.Rows {
			if v := row.Props[prop]; v != "" && !gone[menuRow{menu, row.ID}] {
				values[v] = true
			}
		}
		return values
	}
	// usedDirect is the same read over the properties an /interface/wifi
	// row carries itself (Row.Profiles, read aside for this rule alone):
	// RouterOS lets an interface name its security, channel or datapath
	// directly, with no configuration between them. A value the row merely
	// inherits — RouterOS 7.24.1 reports an inherited one as the row's own
	// (bench finding 31) — is harmless here: it can only keep a profile,
	// never remove one.
	usedDirect := func(prop string) map[string]bool {
		values := map[string]bool{}
		st, _ := live.Menu("/interface/wifi")
		for _, row := range st.Rows {
			if v := row.Profiles[prop]; v != "" && !gone[menuRow{"/interface/wifi", row.ID}] {
				values[v] = true
			}
		}
		return values
	}
	// keepNamed takes back the removal of each row on menu that someone added
	// and whose name is in names.
	keepNamed := func(menu string, names map[string]bool) {
		st, _ := live.Menu(menu)
		for _, row := range st.Rows {
			if r := (menuRow{menu, row.ID}); added[r] && names[row.Props["name"]] {
				delete(gone, r)
			}
		}
	}
	keepNamed("/interface/wifi/configuration", used("/interface/wifi", "configuration"))
	for menu, prop := range wifiProfiles {
		names := used("/interface/wifi/configuration", prop)
		for v := range usedDirect(prop) {
			names[v] = true
		}
		keepNamed(menu, names)
	}
	return slices.DeleteFunc(removes, func(op Op) bool { return !gone[menuRow{op.Menu, op.ID}] })
}

// freeConfigurationsFirst moves each removal ahead of the first op that hands
// the configuration its row carries to another row. A band's first network
// changing plans both (M5b spec §5.5): the radio takes the new first
// network's configuration, and that network's virtual interface goes. Sets
// run before removes, so between the two the radio and the virtual interface
// would carry one configuration, and whether wifi-qcom allows that is
// unproven (bench pre-read 3). Nothing names a virtual interface, so it can
// go first. Only a Wi-Fi interface carries a configuration, so no other
// removal moves. deferLastProps is the precedent for an order a menu's own
// rules need. carried maps each removed row to the configuration it carries,
// if any.
func freeConfigurationsFirst(ops []Op, carried map[menuRow]string) []Op {
	moved := make([]bool, len(ops))
	out := make([]Op, 0, len(ops))
	for i, op := range ops {
		if moved[i] {
			continue
		}
		if cfg := op.Props["configuration"]; cfg != "" {
			for j := i + 1; j < len(ops); j++ {
				if r := ops[j]; !moved[j] && carried[menuRow{r.Menu, r.ID}] == cfg {
					out = append(out, r)
					moved[j] = true
				}
			}
		}
		out = append(out, op)
	}
	return out
}

// heldAlone names, for each menu whose rows nothing else refers to, the sets
// of properties RouterOS lets only one row of the menu hold at a time: it
// refuses an add or a set that would give a row the values for one of them
// that another row holds. Each refusal below was measured on CHR 7.24.1 (M5c
// Task 40a), for an add and for a set, but for one: RouterOS took a set of a
// peer's public key to another peer's, and refused only the add.
var heldAlone = map[string][][]string{
	// "device already added as bridge port"
	"/interface/bridge/port": {{"interface"}},
	// "entry already exists", for an add alone
	"/interface/wireguard/peers": {{"public-key"}},
	// "such network already exists"
	"/ip/dhcp-server/network": {{"address"}},
	// "already have static lease with this IP address" and "already have
	// static lease for this client", each on one DHCP server.
	"/ip/dhcp-server/lease": {{"server", "address"}, {"server", "mac-address"}},
	// "entry already exists": RouterOS keys an entry by its name, its type
	// and its answer. The types Amberwall writes carry different answers
	// (an address, a cname, a forward-to, or none for a refusal), so the
	// name and the three answers are the same key.
	"/ip/dns/static": {{"name", "address", "cname", "forward-to"}},
	// "already have such entry"
	"/ip/firewall/address-list": {{"list", "address"}},
	// "already have device with this MAC address"
	"/ip/kid-control/device": {{"mac-address"}},
}

// freeHeldValuesFirst moves a menu's removals ahead of the first add or set on
// that menu that gives a row a value one of them holds (heldAlone), so the
// router never sees two rows holding it. A port moved to another network is
// the everyday case (M5c Task 40a): the add of its row on the new network and
// the removal of its row on the old one name the same port, and RouterOS
// refuses the add while the old row stands. RouterOS refuses a set the same
// way. Nothing refers to a row on these menus, so its removal can run early.
// The menu's removals move together, in the order Diff gave them, not only
// the ones an add waits for: whatever reads the removals in plan order, such
// as the review's port warnings, reads them as before. live is what the
// removed rows hold, since a removal carries only its .id, and what a set
// leaves unchanged.
func freeHeldValuesFirst(ops []Op, live Live) []Op {
	held := map[string]map[string]bool{} // menu → every value its removed rows hold
	for _, op := range ops {
		if op.Kind != OpRemove {
			continue
		}
		if held[op.Menu] == nil {
			held[op.Menu] = map[string]bool{}
		}
		for _, v := range heldValues(op.Menu, liveProps(live, op.Menu, op.ID)) {
			held[op.Menu][v] = true
		}
	}
	first := map[string]int{} // menu → its first add or set taking a value a removal holds
	for i, op := range ops {
		if _, found := first[op.Menu]; found || (op.Kind != OpAdd && op.Kind != OpSet) {
			continue
		}
		for _, v := range heldValues(op.Menu, propsAfter(op, live)) {
			if held[op.Menu][v] {
				first[op.Menu] = i
				break
			}
		}
	}
	out := make([]Op, 0, len(ops))
	for i, op := range ops {
		at, moving := first[op.Menu]
		if moving && op.Kind == OpRemove {
			continue // it runs ahead of the op at at
		}
		if moving && i == at {
			for _, r := range ops {
				if r.Kind == OpRemove && r.Menu == op.Menu {
					out = append(out, r)
				}
			}
		}
		out = append(out, op)
	}
	return out
}

// heldValues is props's values for each of menu's heldAlone sets, one string
// per set.
func heldValues(menu string, props map[string]string) []string {
	var out []string
	for _, set := range heldAlone[menu] {
		var b strings.Builder
		for _, k := range set {
			b.WriteString(k + "=" + props[k] + "\n")
		}
		out = append(out, b.String())
	}
	return out
}

// sharesHeldValue reports whether rows a and b of menu hold the same values
// for one of its heldAlone sets: RouterOS lets only one of them stand.
func sharesHeldValue(menu string, a, b map[string]string) bool {
	held := heldValues(menu, b)
	for i, v := range heldValues(menu, a) {
		if v == held[i] {
			return true
		}
	}
	return false
}

// propsAfter is what op's row holds once op has run, as RouterOS compares it
// with the other rows: an add's properties, or the live row's with a set's
// written over them. A set's NotSet stays in as a value no row holds, so an
// unset matches nothing. RouterOS does not count an unset either: it took a
// set that made a forward a refusal, unsetting its forward-to, beside a
// refusal for the same name, and refused the set that made a refusal a
// forward beside the same forward (both measured on CHR 7.24.1).
func propsAfter(op Op, live Live) map[string]string {
	if op.Kind == OpAdd {
		return op.Props
	}
	out := map[string]string{}
	for k, v := range liveProps(live, op.Menu, op.ID) {
		out[k] = v
	}
	for k, v := range op.Props {
		out[k] = v
	}
	return out
}

// liveProps is the properties of the live row id on menu, or nil. RouterOS
// numbers each menu's rows on its own, so an .id names a row only within its
// menu.
func liveProps(live Live, menu, id string) map[string]string {
	st, _ := live.Menu(menu)
	for _, r := range st.Rows {
		if r.ID == id {
			return r.Props
		}
	}
	return nil
}

// deferredProps are properties whose write must run after the rest of their
// menu's dependants exist.
//
// Only one so far: a bridge with vlan-filtering=yes and an empty VLAN table
// drops every frame on it, so the renderer emits it last (master §6.2 step 17,
// render/network.go's bridgeVLANFiltering) and the differ must not undo that
// by sorting on menu order alone — /interface/bridge sorts before
// /interface/bridge/vlan, so a from-scratch apply switched filtering on before
// a single VLAN row existed (M2a's first carry-forward). The rule
// is property-level, not menu-level, precisely so an ordinary bridge edit — a
// comment put back, a rename — is not reordered for no reason.
var deferredProps = map[string][]string{"/interface/bridge": {"vlan-filtering"}}

// deferLastProps moves every deferred property to the end of the add/set
// phase, splitting an op that carries one alongside ordinary properties so the
// rest still lands early.
//
// An add is split into the add itself and a trailing Set: the row has to exist
// before its ports and VLAN rows can name it, so only the property waits, not
// the bridge. That trailing Set carries no .id — the row does not exist when
// the plan is built — and execOp resolves its ref from the ids this apply
// recorded, exactly as a move already does.
func deferLastProps(ops []Op) []Op {
	kept := make([]Op, 0, len(ops))
	var deferred []Op
	for _, op := range ops {
		names := deferredProps[op.Menu]
		if len(names) == 0 || len(op.Props) == 0 || (op.Kind != OpAdd && op.Kind != OpSet) {
			kept = append(kept, op)
			continue
		}
		late, rest := map[string]string{}, map[string]string{}
		for k, v := range op.Props {
			if slices.Contains(names, k) {
				late[k] = v
			} else {
				rest[k] = v
			}
		}
		switch {
		case len(late) == 0:
			kept = append(kept, op)
		case len(rest) == 0 && op.Kind == OpSet:
			deferred = append(deferred, op) // nothing to do early: the whole op moves
		case len(rest) == 0:
			// An add whose only property is a deferred one has nothing to be
			// deferred behind: splitting it would leave an add with no
			// properties at all.
			kept = append(kept, op)
		default:
			early := op
			early.Props, early.Prev = rest, propSubset(op.Prev, rest)
			kept = append(kept, early)
			deferred = append(deferred, Op{Kind: OpSet, Menu: op.Menu, Path: op.Path, Ref: op.Ref, ID: op.ID,
				Props: late, Prev: propSubset(op.Prev, late)})
		}
	}
	return append(kept, deferred...)
}

// propSubset returns the entries of prev whose keys are in props, or nil.
// A split op must keep only the previous values of the properties it still
// carries: Op.Prev is read by key (describe.go's ssid rename), so a half
// holding the other half's previous values would describe a change it is not
// making.
func propSubset(prev, props map[string]string) map[string]string {
	var out map[string]string
	for k := range props {
		v, ok := prev[k]
		if !ok {
			continue
		}
		if out == nil {
			out = map[string]string{}
		}
		out[k] = v
	}
	return out
}

func awKey(r Ref) string {
	if r.Kind == RefAW {
		return r.Value
	}
	return ""
}

// driftName names a drifted row that has no aw: key to name it, on a menu whose
// rows are identified by a property — a /ip/service row, a router account.
// Without it the summary interpolates an empty key, which is the "router
// service () was edited outside Amberwall" the bench history kept (D24).
//
// A RefName's value IS that property, on both sides of the diff: RefOf builds
// it from the desired row's set target or from its NameProp, refOfLive from the
// live row's NameProp, and match only ever pairs rows whose name values are
// equal. So this one read answers for every case a drift item is built from —
// a live row the read found, a live row projected from a rendered set (which
// never carries the NameProp property at all: see fakeFromSet), and a row that
// is gone, whose desired identity is the only name left. Empty for a tagged
// row, whose key already names it.
func driftName(ref Ref) string {
	if ref.Kind == RefName {
		return ref.Value
	}
	return ""
}

// orderOps fixes an ordered menu by simulation (plan decision P8): start from
// the order the router will have once the adds have been appended, then
// selection-sort into the desired order, emitting one move per row that is out
// of place. owner maps a live row's index to the desired row that claimed it,
// so unclaimed (untagged/foreign) live rows are left out of the simulation —
// they carry no identity the applier could put in a "before" clause. Because
// every move is applied to the simulation, the emitted sequence provably ends
// in the desired order and every "before" names a row that exists.
func orderOps(m render.Menu, want []*desired, owner map[int]*desired) ([]Op, bool) {
	// iterate live rows in their original index order
	var have []string
	indices := make([]int, 0, len(owner))
	for i := range owner {
		indices = append(indices, i)
	}
	sort.Ints(indices)
	for _, i := range indices {
		have = append(have, owner[i].ref.String())
	}
	var target []string
	for _, d := range want {
		target = append(target, d.ref.String())
	}
	// rows that will be added land at the end, in render order
	present := map[string]bool{}
	for _, r := range have {
		present[r] = true
	}
	for _, r := range target {
		if !present[r] {
			have = append(have, r)
		}
	}
	outOfOrder := false
	var ops []Op
	for i := range target {
		if i < len(have) && have[i] == target[i] {
			continue
		}
		j := indexOfString(have, target[i])
		if j < 0 {
			continue
		}
		outOfOrder = true
		ops = append(ops, Op{Kind: OpMove, Menu: m.Script, Path: m.Path, Ref: target[i], BeforeRef: have[i]})
		row := have[j]
		have = append(have[:j], have[j+1:]...)
		have = append(have[:i], append([]string{row}, have[i:]...)...)
	}
	return ops, outOfOrder
}

func indexOfString(list []string, s string) int {
	for i, v := range list {
		if v == s {
			return i
		}
	}
	return -1
}
