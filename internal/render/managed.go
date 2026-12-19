package render

import "strings"

// MenuIdentity says how a live row in a managed menu is identified when it
// carries no aw: comment.
type MenuIdentity string

// Identity modes.
const (
	// ByComment: rows Amberwall owns carry comment=aw:<key>; other rows are
	// matched by NameProp when they have one, else treated as anonymous.
	ByComment MenuIdentity = "comment"
	// ByName: the menu cannot carry a comment at all. Confirmed on a real hAP
	// ax3 running 7.24.1 (Task 19 spike S3: "bad parameter comment") for
	// /ip/kid-control and /ip/kid-control/device — the only two such menus.
	ByName MenuIdentity = "name"
	// Singleton: the menu holds exactly one row (a settings object).
	Singleton MenuIdentity = "singleton"
)

// Menu is one RouterOS menu the renderer writes to, plus everything reconcile
// needs in order to read, compare and re-order it safely.
//
// Props is the complete set of properties the renderer may emit here — not the
// set it happens to emit for one document. It becomes the live reader's
// .proplist, so a property missing from this list is invisible to the differ
// and a change to it would silently never apply. managed_test.go enforces that
// it is a superset of what the committed intent fixtures actually render.
type Menu struct {
	Script    string       // "/ip/firewall/filter" — the renderer's menu string
	Path      string       // "ip/firewall/filter" — the REST path (filled by init)
	Identity  MenuIdentity //
	NameProp  string       // property naming a row ("name"); empty for singletons and comment-only menus
	Ordered   bool         // RouterOS evaluates this menu top-down: order is part of the desired state
	Exclusive bool         // Amberwall owns every non-flagged row here → an untagged row is drift
	SkipFlags []string     // live rows with any of these properties equal to "true" are ignored
	// SkipLists names address lists whose rows Amberwall renders none of and
	// the list sync owns entirely (spec §5): aw-doh-resolvers and every
	// aw-threat-* list. The live reader drops a row whose `list` matches
	// before the differ or the drift check ever sees it — dynamic or not,
	// because an M3a install's aw-doh-resolvers rows are permanent and would
	// otherwise be reported as untagged drift until somebody re-asserted them
	// out of existence.
	//
	// An entry ending in "-" is a prefix; every other entry is an exact list
	// name. Two forms rather than a regular expression, because the two real
	// cases are exactly one prefix and one name, and a pattern language here
	// would be a second thing to get wrong.
	SkipLists []string
	// ReadQuery is the .query the live reader sends with this menu's print, or
	// nil. Only the two address-list menus carry one, ["dynamic=false"] (D4):
	// their list-sync rows are dynamic and number in the tens of thousands, and
	// the reader drops every dynamic row anyway. NEVER set it on a menu without
	// a "dynamic" property: a query on a property a menu lacks matches no row at
	// all, the differ reads that as every row missing, and it adds them all again.
	ReadQuery []string
	Props     []string // every property the renderer may emit (sorted)
	// ProfileRefs lists properties that name a Wi-Fi profile directly: an
	// /interface/wifi row can carry its own security=, channel= or datapath=
	// beside the configuration= it usually names. They are fetched for one
	// rule only — reconcile's keepWifiProfilesInUse (launch-safety spec O4),
	// which keeps a profile a remaining interface names — and they never
	// enter Row.Props: never compared, fingerprinted, hashed or described,
	// never drift. RouterOS 7.24.1 reports a value a row merely inherits as
	// the row's own (bench finding 31), which is harmless exactly because of
	// that: the value can only keep a profile, never remove one. Their REST
	// names are unmeasured (the CHR runs no Wi-Fi package); the console
	// names are asked for, and the bench's RC-29 checks the real spelling.
	ProfileRefs []string
	// Inherited lists properties a live row prints from the profile it uses,
	// whether or not it sets them itself. RouterOS prints a radio's
	// channel.* from its channel profile when the radio sets none, and the
	// radio's own when it does (P6, bench 2). The live reader keeps them out
	// of Props, in Row.Inherited; reconcile compares a radio's against its
	// profile's.
	Inherited []string
	// WriteOnly lists properties RouterOS never returns — secrets (a
	// passphrase, a private key), and the rare property a build accepts on
	// a write but never reports back (see /ip/dns/forwarders below). They
	// are compared against the previous rendered set, never against live.
	WriteOnly []string
	NeverSet  []string // emitted on add only, never in a set
	// SystemComments lists the comments RouterOS itself writes on rows it
	// inserts on the household's behalf in a menu Amberwall otherwise owns.
	// Such a row is neither Amberwall's nor drift: the live reader skips it
	// exactly like a dynamic row, so it is never reported and never removed.
	// Confirmed on the bench ax3 (7.24.1): the moment Kid-Control has a
	// rule, RouterOS inserts a non-dynamic forward rule "jump to kid-control
	// rules" (action=jump jump-target=kid-control) that Kid-Control needs.
	SystemComments []string
	// OwnedBy marks Amberwall's own rows on a ByName menu that cannot carry
	// comment=aw:<key> at all (see ByName). nil everywhere else.
	OwnedBy *OwnedBy
	// RESTAlias maps a canonical property name (as the renderer stores it,
	// and the only form anywhere else in this package) to the different name
	// RouterOS itself uses, for the rare property RouterOS has renamed.
	// Confirmed against a real CHR 7.24.1 (Task 22): /ip/service's "address"
	// is RouterOS's own deprecated alias for "available-from" — a .proplist
	// asking for "address" silently gets nothing back (RouterOS treats an
	// unrecognised .proplist entry as a projection, the same as a property
	// the menu genuinely lacks), so the live reader asks for and translates
	// RouterOS's name itself, apply writes under it, and so does a script
	// line (Object.Line): RouterOS 7.24.1 and 7.24.5 log "address" as
	// deprecated, to be removed. The canonical name stays "address": stored
	// versions and every service row's drift fingerprint use it, so renaming
	// it would set each stored set against the router and drop every ignore
	// made on a service.
	RESTAlias map[string]string
	// BoolProps lists this menu's properties that are boolean-shaped: the
	// renderer's desired value for each is always the console "yes"/"no",
	// but RouterOS's REST API reports some of them as the Go/JSON-style
	// "true"/"false" instead (confirmed against a real CHR 7.24.1, Task 22).
	// The live reader normalizes only these — scoped deliberately, not a
	// blanket value-shaped rule over every property: a name (an SSID, a
	// device, a router identity) a household happens to spell "true" or
	// "false" must survive a read unchanged, and only a property this list
	// names can ever be boolean-shaped in RouterOS's own grammar in the
	// first place.
	BoolProps []string
	// Unsettable lists the properties that may be rendered as NotSet (M5b
	// spec §3.3). Each is a property whose clear, "!prop" inside a set, a CHR
	// has shown RouterOS honours; RouterOS ignores a clear it cannot do, so
	// Render refuses the marker on every other property.
	Unsettable []string
	// AbsentMeans gives the value a property has when a read leaves it out
	// (M5b spec §3.3, §3.4): RouterOS omits some properties while they are
	// off. An off value of "" needs no entry, because an absent key already
	// compares as "". It may name a WriteOnly property, which it then covers
	// on the stored side.
	AbsentMeans map[string]string
	// NotFingerprinted lists properties Fingerprint leaves out although Props
	// lists them (M5b spec §10), so an ignore made before a property joined
	// Props still matches the row it was made for.
	NotFingerprinted []string
	// KeyPrefixes lists the key namespaces this menu's own rows use, such as
	// "wifi:cfg:" and "wifi:idle:" on /interface/wifi/configuration. A live
	// row whose aw: comment is outside them is not Amberwall's, and the live
	// reader identifies it by its name instead (bench finding 31): RouterOS
	// reports a Wi-Fi row that uses a profile with the profile's comment when
	// the row has none of its own, and gives no sign that it did. nil, as on
	// every menu without profiles, accepts any key.
	KeyPrefixes []string
	// KeyNeverWith pairs a key prefix with a property that no row under such
	// a key ever has, so a live row that has it is not Amberwall's under that
	// key, whatever its comment says. On /interface/wifi only a physical
	// radio carries "wifi:radio:" (wifi.go sets it on the radio by name), and
	// a physical radio has no master-interface. The property must be in Props,
	// or the live reader never sees it.
	KeyNeverWith map[string]string
	// ExclusiveUnder names a property by which a row hangs under another row
	// of its menu, on a menu that is not Exclusive. A row someone added
	// outside Amberwall that hangs under a row Amberwall sets up (HangsUnder)
	// is drift, as if the menu were Exclusive: it is listed, it can be
	// ignored, and only "Also remove anything that was added" removes it. On
	// /interface/wifi it is master-interface: a virtual AP someone added on a
	// radio Amberwall sets up. A radio Amberwall leaves as it is, such as a
	// 6 GHz radio or a second radio on a band, and the virtual APs on it stay
	// silent, and so does a physical radio, which has no master-interface.
	// The property must be in Props, or the live reader never sees it. ""
	// everywhere else.
	ExclusiveUnder string
	// PooledAddress names a property whose value RouterOS completes from a
	// pool when the row's from-pool is set. The renderer writes the
	// interface ID and the prefix length alone (::1/64). RouterOS reports the
	// delegated prefix in front of them (2001:db8:200::1/64, CHR 7.24.1), or
	// the value as written while the pool is empty. The live reader keeps the
	// renderer's part on Amberwall's own rows. "" everywhere else.
	PooledAddress string
}

// OwnedBy is a ByName menu's substitute for the aw: comment: a live property
// and a prefix that, together, mark a row as Amberwall's own even though the
// menu can carry no comment. /ip/kid-control names its own rows
// "aw-kc-<key>"; /ip/kid-control/device sets "user" to the same, since its
// own "name" is the bare device key (firewall.go's Kid-Control loop).
type OwnedBy struct{ Prop, Prefix string }

// Owns reports whether a live row is Amberwall's own, by the ByName marker —
// the one identity signal available on a menu that cannot carry a comment.
// Always false on any other menu, and false when OwnedBy has not been set.
func (m Menu) Owns(props map[string]string) bool {
	if m.Identity != ByName || m.OwnedBy == nil {
		return false
	}
	return strings.HasPrefix(props[m.OwnedBy.Prop], m.OwnedBy.Prefix)
}

// OwnsKey reports whether key, an aw: comment without its "aw:", is in one of
// the menu's own namespaces (KeyPrefixes). Always true on a menu that
// declares none.
func (m Menu) OwnsKey(key string) bool {
	if len(m.KeyPrefixes) == 0 {
		return true
	}
	for _, p := range m.KeyPrefixes {
		if strings.HasPrefix(key, p) {
			return true
		}
	}
	return false
}

// HangsUnder reports whether a live row with these properties hangs under a
// row Amberwall sets up in the menu (setUp holds their names): its
// ExclusiveUnder property names one of them. A row that leaves the property
// empty hangs under nothing, and so does every row on a menu without
// ExclusiveUnder, since no row has a property named "".
func (m Menu) HangsUnder(row map[string]string, setUp map[string]bool) bool {
	v := row[m.ExclusiveUnder]
	return v != "" && setUp[v]
}

// KeyFitsRow reports whether a live row with these properties can carry key
// as its own: false when KeyNeverWith pairs one of key's prefixes with a
// property the row has.
func (m Menu) KeyFitsRow(key string, row map[string]string) bool {
	for prefix, prop := range m.KeyNeverWith {
		if strings.HasPrefix(key, prefix) && row[prop] != "" {
			return false
		}
	}
	return true
}

// takeoverOnly lists menus the renderer emits that reconcile deliberately does
// not manage (plan decision P4). /certificate rows are created and signed by a
// two-step raw sequence with no aw: comment; /system/logging rows have no name
// property at all and no comment, so neither has an identity a keyed diff could
// use. Both are written once by the take-over script; M2b's hardening audit
// covers their content.
var takeoverOnly = map[string]bool{
	"/certificate":           true,
	"/system/logging":        true,
	"/system/logging/action": true,
}

// TakeoverOnly reports whether a rendered menu is deliberately unmanaged.
func TakeoverOnly(script string) bool { return takeoverOnly[script] }

// managed is the catalogue, in apply order (spec §4.2): interface lists,
// bridge, VLANs, addresses, DHCP, DNS, address-lists, firewall raw/filter/nat,
// Kid-Control, Wi-Fi, then services and users last — so management access is
// the last thing an apply touches and nothing is referenced before it exists.
//
// Every menu whose rows RouterOS lets you switch off lists disabled, and
// builder.add states it on every row (M5b spec §10, Q1), so a row switched
// off by hand is drift. Fourteen menus gained it in M5b; their
// NotFingerprinted keeps it out of a hand-made row's fingerprint, so an
// ignore made before the upgrade still matches (spec §3.4).
var managed = []Menu{
	// ── interface lists and bridging ───────────────────────────────────────
	{Script: "/interface/list", Identity: ByComment, NameProp: "name",
		// Not exclusive: RouterOS ships built-in "all", "none" and "dynamic"
		// lists that Amberwall must never report as drift or remove.
		SkipFlags: []string{"dynamic", "builtin"},
		Props:     []string{"builtin", "comment", "name"}},
	{Script: "/interface/bridge", Identity: ByComment, NameProp: "name", Exclusive: true,
		Props: []string{"comment", "disabled", "name", "vlan-filtering"}, BoolProps: []string{"disabled", "vlan-filtering"},
		AbsentMeans: map[string]string{"disabled": "no"}, NotFingerprinted: []string{"disabled"}},
	{Script: "/interface/bridge/port", Identity: ByComment, Exclusive: true,
		Props: []string{"bridge", "comment", "disabled", "interface", "pvid"}, BoolProps: []string{"disabled"},
		AbsentMeans: map[string]string{"disabled": "no"}, NotFingerprinted: []string{"disabled"}},
	{Script: "/interface/vlan", Identity: ByComment, NameProp: "name", Exclusive: true,
		Props: []string{"comment", "disabled", "interface", "name", "vlan-id"}, BoolProps: []string{"disabled"},
		AbsentMeans: map[string]string{"disabled": "no"}, NotFingerprinted: []string{"disabled"}},
	{Script: "/interface/bridge/vlan", Identity: ByComment, Exclusive: true,
		Props: []string{"bridge", "comment", "disabled", "tagged", "vlan-ids"}, BoolProps: []string{"disabled"},
		AbsentMeans: map[string]string{"disabled": "no"}, NotFingerprinted: []string{"disabled"}},
	// ── WAN ────────────────────────────────────────────────────────────────
	{Script: "/interface/pppoe-client", Identity: ByComment, NameProp: "name", Exclusive: true,
		Props:     []string{"add-default-route", "comment", "disabled", "interface", "name", "password", "use-peer-dns", "user"},
		WriteOnly: []string{"password"}, BoolProps: []string{"add-default-route", "disabled", "use-peer-dns"}, AbsentMeans: map[string]string{"disabled": "no"}},
	// /interface/wireguard and its peers live here, not in the VPN section
	// below, and /interface/list/member comes after them: a from-scratch
	// bulk apply (an adopt-converge, or the reconcile engine's own
	// forced-converge fallback against a bare router) sends every add in
	// exactly this catalogue order, and list/member's VPN entry references
	// interface=wireguard1 — confirmed against a real CHR 7.24.1 (Task 22
	// fix round 1): with wireguard declared in the VPN section far below,
	// that add failed outright ("input does not match any value of
	// interface") because wireguard1 did not exist yet. /ip/address's own
	// vpn:address row carries the same interface=wireguard1 and needs the
	// same ordering, which this also satisfies (address.go remains after
	// this by wide margin).
	{Script: "/interface/wireguard", Identity: ByComment, NameProp: "name", Exclusive: true,
		Props:     []string{"comment", "disabled", "listen-port", "name", "private-key"},
		WriteOnly: []string{"private-key"}, BoolProps: []string{"disabled"}, AbsentMeans: map[string]string{"disabled": "no"}},
	{Script: "/interface/wireguard/peers", Identity: ByComment, NameProp: "name", Exclusive: true,
		Props:     []string{"allowed-address", "comment", "disabled", "interface", "name", "preshared-key", "public-key"},
		WriteOnly: []string{"preshared-key"}, BoolProps: []string{"disabled"}, AbsentMeans: map[string]string{"disabled": "no"}},
	{Script: "/interface/list/member", Identity: ByComment, Exclusive: true,
		Props: []string{"comment", "disabled", "interface", "list"}, BoolProps: []string{"disabled"},
		AbsentMeans: map[string]string{"disabled": "no"}, NotFingerprinted: []string{"disabled"}},
	{Script: "/ip/dhcp-client", Identity: ByComment, Exclusive: true,
		Props:     []string{"add-default-route", "comment", "disabled", "interface", "use-peer-dns", "use-peer-ntp"},
		BoolProps: []string{"add-default-route", "disabled", "use-peer-dns", "use-peer-ntp"}, AbsentMeans: map[string]string{"disabled": "no"}},
	// ── addressing ─────────────────────────────────────────────────────────
	{Script: "/ip/address", Identity: ByComment, Exclusive: true,
		Props: []string{"address", "comment", "disabled", "interface"}, BoolProps: []string{"disabled"}, AbsentMeans: map[string]string{"disabled": "no"}},
	{Script: "/ip/route", Identity: ByComment, Exclusive: true,
		Props: []string{"comment", "disabled", "dst-address", "gateway"}, BoolProps: []string{"disabled"}, AbsentMeans: map[string]string{"disabled": "no"}},
	{Script: "/ipv6/settings", Identity: Singleton, Props: []string{"disable-ipv6"}, BoolProps: []string{"disable-ipv6"}},
	{Script: "/ipv6/dhcp-client", Identity: ByComment, Exclusive: true,
		Props:     []string{"add-default-route", "comment", "disabled", "interface", "pool-name", "request", "use-peer-dns"},
		BoolProps: []string{"add-default-route", "disabled", "use-peer-dns"}, AbsentMeans: map[string]string{"disabled": "no"}},
	{Script: "/ipv6/address", Identity: ByComment, Exclusive: true,
		Props: []string{"address", "advertise", "comment", "disabled", "from-pool", "interface"}, BoolProps: []string{"advertise", "disabled"}, AbsentMeans: map[string]string{"disabled": "no"},
		PooledAddress: "address"},
	// ── DHCP ───────────────────────────────────────────────────────────────
	{Script: "/ip/pool", Identity: ByComment, NameProp: "name", Exclusive: true,
		Props: []string{"comment", "name", "ranges"}},
	{Script: "/ip/dhcp-server", Identity: ByComment, NameProp: "name", Exclusive: true,
		Props:     []string{"address-lists", "address-pool", "comment", "disabled", "interface", "lease-time", "name"},
		BoolProps: []string{"disabled"}, AbsentMeans: map[string]string{"disabled": "no"}},
	{Script: "/ip/dhcp-server/network", Identity: ByComment, Exclusive: true,
		Props: []string{"address", "comment", "dns-server", "gateway", "ntp-server"}},
	{Script: "/ip/dhcp-server/lease", Identity: ByComment, Exclusive: true,
		Props:     []string{"address", "address-lists", "comment", "disabled", "mac-address", "server"},
		BoolProps: []string{"disabled"}, AbsentMeans: map[string]string{"disabled": "no"}},
	// ── DNS ────────────────────────────────────────────────────────────────
	{Script: "/ip/dns", Identity: Singleton,
		Props:     []string{"address-list-extra-time", "allow-remote-requests", "cache-size", "mdns-repeat-ifaces", "servers", "use-doh-server", "verify-doh-cert"},
		BoolProps: []string{"allow-remote-requests", "verify-doh-cert"}, AbsentMeans: map[string]string{"verify-doh-cert": "no"}},
	// verify-doh-cert (forwarders) and ssl-verify (adlist) are accepted on a
	// write but never reported back by RouterOS 7.24.1 — not by REST, not by
	// "print detail", and ":put [... get 0 verify-doh-cert]" prints an empty
	// value (bench ax3, M2a acceptance). Compared against live they were two
	// phantom sets on every diff; WriteOnly compares them against the
	// previous rendered set instead.
	{Script: "/ip/dns/forwarders", Identity: ByComment, NameProp: "name", Exclusive: true,
		Props:     []string{"comment", "disabled", "dns-servers", "doh-servers", "name", "verify-doh-cert"},
		WriteOnly: []string{"verify-doh-cert"}, BoolProps: []string{"disabled"},
		AbsentMeans:      map[string]string{"disabled": "no", "verify-doh-cert": "no"},
		NotFingerprinted: []string{"disabled"}},
	{Script: "/ip/dns/adlist", Identity: ByComment, Exclusive: true,
		Props: []string{"comment", "disabled", "ssl-verify", "url"}, WriteOnly: []string{"ssl-verify"}, BoolProps: []string{"disabled"}, AbsentMeans: map[string]string{"disabled": "no"}},
	{Script: "/ip/dns/static", Identity: ByComment, Exclusive: true,
		Props:     []string{"address", "address-list", "cname", "comment", "disabled", "forward-to", "match-subdomain", "name", "type"},
		BoolProps: []string{"disabled", "match-subdomain"}, Unsettable: []string{"forward-to"},
		AbsentMeans: map[string]string{"disabled": "no", "match-subdomain": "no"}},
	// ── firewall ───────────────────────────────────────────────────────────
	// The one menu pair D4 narrows: their dynamic rows are the list sync's,
	// and read in the tens of thousands (spec §5). "dynamic" is this menu's
	// SkipFlag, so the query is the server-side half of the same rule — see
	// ReadQuery's own comment for the hazard in getting the scope wrong.
	{Script: "/ip/firewall/address-list", Identity: ByComment, Exclusive: true,
		Props:     []string{"address", "comment", "disabled", "list"},
		SkipLists: []string{"aw-threat-", "aw-doh-resolvers"},
		ReadQuery: []string{"dynamic=false"},
		BoolProps: []string{"disabled"}, AbsentMeans: map[string]string{"disabled": "no"},
		NotFingerprinted: []string{"disabled"}},
	{Script: "/ipv6/firewall/address-list", Identity: ByComment, Exclusive: true,
		Props:     []string{"address", "comment", "disabled", "list"},
		SkipLists: []string{"aw-threat-", "aw-doh-resolvers"},
		ReadQuery: []string{"dynamic=false"},
		BoolProps: []string{"disabled"}, AbsentMeans: map[string]string{"disabled": "no"},
		NotFingerprinted: []string{"disabled"}},
	{Script: "/ip/firewall/raw", Identity: ByComment, Ordered: true, Exclusive: true,
		Props:     []string{"action", "chain", "comment", "disabled", "dst-address-list", "in-interface-list", "log", "log-prefix", "src-address-list"},
		BoolProps: []string{"disabled", "log"}, AbsentMeans: map[string]string{"disabled": "no", "log": "no"}},
	// hop-limit is deliberately absent here: it is an IPv6-only matcher (see
	// /ipv6/firewall/filter below); RouterOS's IPv4 /ip/firewall/filter has no
	// such property, so it must never be requested in this menu's proplist.
	{Script: "/ip/firewall/filter", Identity: ByComment, Ordered: true, Exclusive: true,
		Props:          []string{"action", "address-list", "address-list-timeout", "chain", "comment", "connection-mark", "connection-nat-state", "connection-state", "disabled", "dst-address", "dst-address-list", "dst-port", "in-interface-list", "log", "log-prefix", "out-interface-list", "protocol", "psd", "reject-with", "src-address", "src-address-list", "src-mac-address", "time"},
		BoolProps:      []string{"disabled", "log"},
		SystemComments: []string{"jump to kid-control rules"},
		Unsettable:     []string{"dst-address", "dst-address-list", "dst-port", "in-interface-list", "protocol", "src-address-list", "time"},
		AbsentMeans:    map[string]string{"disabled": "no", "log": "no"}},
	// to-addresses is read so a port forward someone added is named by the
	// device it forwards to (launch-safety spec O4), and is left out of the
	// fingerprint so an ignore made before still matches.
	{Script: "/ip/firewall/nat", Identity: ByComment, Ordered: true, Exclusive: true,
		Props:     []string{"action", "chain", "comment", "disabled", "dst-address-type", "dst-port", "in-interface-list", "ipsec-policy", "out-interface-list", "protocol", "to-addresses", "to-ports"},
		BoolProps: []string{"disabled"}, AbsentMeans: map[string]string{"disabled": "no"},
		NotFingerprinted: []string{"to-addresses"}},
	{Script: "/ipv6/firewall/filter", Identity: ByComment, Ordered: true, Exclusive: true,
		Props:     []string{"action", "chain", "comment", "connection-state", "disabled", "dst-address-list", "dst-port", "hop-limit", "in-interface-list", "log", "log-prefix", "out-interface-list", "protocol", "src-address", "src-address-list", "time"},
		BoolProps: []string{"disabled", "log"}, AbsentMeans: map[string]string{"disabled": "no", "log": "no"},
		// A hand-made IPv6 filter row's fingerprint was taken before time was
		// read, and must not move (spec §3.4).
		NotFingerprinted: []string{"time"}},
	// ── Kid-Control (cannot carry comments — identified by name) ────────────
	{Script: "/ip/kid-control", Identity: ByName, NameProp: "name", Ordered: true, Exclusive: true,
		OwnedBy:   &OwnedBy{Prop: "name", Prefix: "aw-kc-"},
		Props:     []string{"disabled", "fri", "mon", "name", "sat", "sun", "thu", "tue", "wed"},
		BoolProps: []string{"disabled"}, AbsentMeans: map[string]string{"disabled": "no"},
		NotFingerprinted: []string{"disabled"}},
	{Script: "/ip/kid-control/device", Identity: ByName, NameProp: "name", Exclusive: true,
		OwnedBy:   &OwnedBy{Prop: "user", Prefix: "aw-kc-"},
		Props:     []string{"disabled", "mac-address", "name", "user"},
		BoolProps: []string{"disabled"}, AbsentMeans: map[string]string{"disabled": "no"},
		NotFingerprinted: []string{"disabled"}},
	// ── Wi-Fi ──────────────────────────────────────────────────────────────
	{Script: "/interface/wifi/channel", Identity: ByComment, NameProp: "name", Exclusive: true,
		KeyPrefixes: []string{"wifi:ch:"},
		Props:       []string{"band", "comment", "disabled", "frequency", "name", "width"},
		BoolProps:   []string{"disabled"}, Unsettable: []string{"frequency"},
		AbsentMeans: map[string]string{"disabled": "no"}, NotFingerprinted: []string{"disabled"}},
	{Script: "/interface/wifi/security", Identity: ByComment, NameProp: "name", Exclusive: true,
		KeyPrefixes: []string{"wifi:sec:"},
		Props:       []string{"authentication-types", "comment", "disabled", "ft", "ft-over-ds", "name", "passphrase", "wps"},
		WriteOnly:   []string{"passphrase"}, BoolProps: []string{"disabled", "ft", "ft-over-ds"},
		AbsentMeans: map[string]string{"disabled": "no"}, NotFingerprinted: []string{"disabled"}}, // wps is an enum ("disable", …), not boolean
	{Script: "/interface/wifi/datapath", Identity: ByComment, NameProp: "name", Exclusive: true,
		KeyPrefixes: []string{"wifi:dp:"},
		Props:       []string{"bridge", "client-isolation", "comment", "disabled", "name", "vlan-id"},
		BoolProps:   []string{"client-isolation", "disabled"}, Unsettable: []string{"vlan-id"},
		AbsentMeans: map[string]string{"disabled": "no"}, NotFingerprinted: []string{"disabled"}},
	{Script: "/interface/wifi/configuration", Identity: ByComment, NameProp: "name", Exclusive: true,
		KeyPrefixes: []string{"wifi:cfg:", "wifi:idle:"},
		Props:       []string{"channel", "comment", "country", "datapath", "disabled", "hide-ssid", "mode", "name", "security", "ssid", "tx-power"},
		BoolProps:   []string{"disabled", "hide-ssid"}, Unsettable: []string{"tx-power"},
		AbsentMeans: map[string]string{"disabled": "no", "hide-ssid": "no"}, NotFingerprinted: []string{"disabled"}},
	// Not exclusive: the physical radios exist whether or not Amberwall binds
	// a configuration to them, and a radio with no SSID on its band is not drift.
	// A virtual AP someone added on a radio Amberwall sets up is drift
	// (ExclusiveUnder).
	// wifi:radio: keys a physical radio and wifi:if: a virtual AP. Before M5b
	// a physical radio was keyed wifi:if: too, so it stays accepted on one.
	{Script: "/interface/wifi", Identity: ByComment, NameProp: "name", ExclusiveUnder: "master-interface",
		KeyPrefixes: []string{"wifi:radio:", "wifi:if:"}, KeyNeverWith: map[string]string{"wifi:radio:": "master-interface"},
		Props: []string{"comment", "configuration", "disabled", "master-interface", "name"}, BoolProps: []string{"disabled"}, AbsentMeans: map[string]string{"disabled": "no"},
		ProfileRefs: []string{"security", "channel", "datapath"},
		Inherited:   []string{"channel.band", "channel.frequency", "channel.width"}},
	// ── VPN ────────────────────────────────────────────────────────────────
	// /interface/wireguard and /interface/wireguard/peers moved up into the
	// interface block (just after /interface/pppoe-client) — see the comment
	// there.
	// ddns-enabled is deliberately not in BoolProps: it is a three-value
	// enum (yes | no-forced | auto — see vpn.go), and confirmed against a
	// real CHR 7.24.1 (Task 22) to always read back as "yes"/"auto", never
	// "true"/"false", unlike update-time.
	{Script: "/ip/cloud", Identity: Singleton, Props: []string{"ddns-enabled", "update-time"}, BoolProps: []string{"update-time"}},
	// ── services, hardening, users (last) ──────────────────────────────────
	// /ip/service is not exclusive: RouterOS ships a fixed row per service and
	// Amberwall only sets properties on them; they are never added or removed.
	{Script: "/ip/service", Identity: ByComment, NameProp: "name",
		Props:     []string{"address", "certificate", "disabled", "name"},
		RESTAlias: map[string]string{"address": "available-from"}, BoolProps: []string{"disabled"}, AbsentMeans: map[string]string{"disabled": "no"}},
	{Script: "/ip/ssh", Identity: Singleton, Props: []string{"strong-crypto"}, BoolProps: []string{"strong-crypto"}},
	{Script: "/tool/mac-server", Identity: Singleton, Props: []string{"allowed-interface-list"}},
	{Script: "/tool/mac-server/mac-winbox", Identity: Singleton, Props: []string{"allowed-interface-list"}},
	{Script: "/ip/neighbor/discovery-settings", Identity: Singleton, Props: []string{"discover-interface-list"}},
	{Script: "/tool/bandwidth-server", Identity: Singleton, Props: []string{"enabled"}, BoolProps: []string{"enabled"}},
	{Script: "/ip/upnp", Identity: Singleton, Props: []string{"enabled"}, BoolProps: []string{"enabled"}},
	{Script: "/system/identity", Identity: Singleton, Props: []string{"name"}},
	{Script: "/system/clock", Identity: Singleton, Props: []string{"time-zone-autodetect", "time-zone-name"}, BoolProps: []string{"time-zone-autodetect"}},
	{Script: "/system/ntp/client", Identity: Singleton, Props: []string{"enabled", "servers"}, BoolProps: []string{"enabled"}},
	// Not exclusive: a household may legitimately keep other RouterOS accounts.
	// password is both WriteOnly (RouterOS never returns it) and NeverSet: only
	// the take-over script ever writes a user password, so an incremental apply
	// can never overwrite the admin recovery password Amberwall does not know.
	{Script: "/user", Identity: ByComment, NameProp: "name",
		Props:     []string{"comment", "disabled", "group", "name", "password"},
		WriteOnly: []string{"password"},
		NeverSet:  []string{"password"}, BoolProps: []string{"disabled"}, AbsentMeans: map[string]string{"disabled": "no"}},
}

var menuIndex = map[string]int{}

func init() {
	for i := range managed {
		managed[i].Path = strings.TrimPrefix(managed[i].Script, "/")
		if managed[i].SkipFlags == nil {
			managed[i].SkipFlags = []string{"dynamic"}
		}
		menuIndex[managed[i].Script] = i
	}
}

func cloneStrings(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func (m Menu) clone() Menu {
	m.SkipFlags = cloneStrings(m.SkipFlags)
	m.SkipLists = cloneStrings(m.SkipLists)
	m.ReadQuery = cloneStrings(m.ReadQuery)
	m.SystemComments = cloneStrings(m.SystemComments)
	m.Props = cloneStrings(m.Props)
	m.WriteOnly = cloneStrings(m.WriteOnly)
	m.NeverSet = cloneStrings(m.NeverSet)
	m.BoolProps = cloneStrings(m.BoolProps)
	m.Unsettable = cloneStrings(m.Unsettable)
	m.NotFingerprinted = cloneStrings(m.NotFingerprinted)
	m.KeyPrefixes = cloneStrings(m.KeyPrefixes)
	m.Inherited = cloneStrings(m.Inherited)
	if m.KeyNeverWith != nil {
		never := make(map[string]string, len(m.KeyNeverWith))
		for k, v := range m.KeyNeverWith {
			never[k] = v
		}
		m.KeyNeverWith = never
	}
	if m.AbsentMeans != nil {
		absent := make(map[string]string, len(m.AbsentMeans))
		for k, v := range m.AbsentMeans {
			absent[k] = v
		}
		m.AbsentMeans = absent
	}
	if m.OwnedBy != nil {
		owned := *m.OwnedBy
		m.OwnedBy = &owned
	}
	if m.RESTAlias != nil {
		alias := make(map[string]string, len(m.RESTAlias))
		for k, v := range m.RESTAlias {
			alias[k] = v
		}
		m.RESTAlias = alias
	}
	return m
}

// Managed returns the managed-menu catalogue in apply order. The returned
// Menus are copies: callers may trim a proplist without corrupting the table.
func Managed() []Menu {
	out := make([]Menu, len(managed))
	for i, m := range managed {
		out[i] = m.clone()
	}
	return out
}

// MenuFor looks a menu up by its renderer menu string ("/ip/firewall/filter").
func MenuFor(script string) (Menu, bool) {
	i, ok := menuIndex[script]
	if !ok {
		return Menu{}, false
	}
	return managed[i].clone(), true
}

// Order is a menu's position in apply order, or -1 when it is not managed.
func Order(script string) int {
	if i, ok := menuIndex[script]; ok {
		return i
	}
	return -1
}

// IsWriteOnly reports whether prop is never returned by RouterOS on this menu.
func (m Menu) IsWriteOnly(prop string) bool { return containsString(m.WriteOnly, prop) }

// IsUnsettable reports whether prop may be rendered as NotSet.
func (m Menu) IsUnsettable(prop string) bool { return containsString(m.Unsettable, prop) }

// IsNotFingerprinted reports whether Fingerprint leaves prop out.
func (m Menu) IsNotFingerprinted(prop string) bool { return containsString(m.NotFingerprinted, prop) }

// IsNeverSet reports whether prop may only appear on an add.
func (m Menu) IsNeverSet(prop string) bool { return containsString(m.NeverSet, prop) }

// SkipsList reports whether rows in this address list are outside the
// differ's remit because the list sync owns them (spec §5).
func (m Menu) SkipsList(list string) bool {
	if list == "" {
		return false
	}
	for _, want := range m.SkipLists {
		if strings.HasSuffix(want, "-") {
			if strings.HasPrefix(list, want) {
				return true
			}
			continue
		}
		if list == want {
			return true
		}
	}
	return false
}

// Skipped reports whether a live row is outside Amberwall's remit: it carries
// a flag such as dynamic or built-in, or it is one RouterOS wrote itself
// (SystemComments).
func (m Menu) Skipped(row map[string]string) bool {
	for _, flag := range m.SkipFlags {
		if row[flag] == "true" {
			return true
		}
	}
	return containsString(m.SystemComments, row["comment"])
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
