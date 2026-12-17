package intent

import (
	"encoding/base64"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Problem is one broken rule in a document.
type Problem struct {
	// Path names the field by the keys on the way to it, never by position,
	// so deleting an earlier network cannot move a later network's problem
	// (spec §2.1): networks[guest].dhcp.leaseTime, wifi.radios[6g],
	// wifi.ssids[home].passphrase, dns.localRecords[nas.home].address.
	// A list entry is named by its key; a local record by its name; a
	// blocked or allowed name, a server, a port, a band, a day or a
	// management source by its own text; a map entry by its map key. An
	// entry with nothing to name it by (an empty key, say) falls back to its
	// position, marked with # so it can never read as a key: networks[#1].
	Path string
	// Rule is the rule's stable id, in kebab case: lease-time-required.
	Rule string
	// Message is the household sentence: the thing named the way the
	// household names it, what is wrong, and what is allowed.
	Message string
	// value is the offending value as text, exactly as the document holds
	// it: the field's own value, or, for a rule about a list or a count, what
	// the rule counted (empty when there is nothing there). Introduced
	// compares it, so a changed bad value reads as a new problem (spec §2.1
	// ⚑7). It is never shown — String and GoString leave it out, and
	// encoding/json cannot see an unexported field — because it can be a
	// secret: a Wi-Fi password, or the router's remote-access key.
	value string
}

// String is the path and the sentence, for logs and test output. It never
// includes the value.
func (p Problem) String() string { return p.Path + ": " + p.Message }

// GoString keeps %#v from printing the value, which can be a secret.
func (p Problem) GoString() string {
	return fmt.Sprintf("intent.Problem{Path:%q, Rule:%q, Message:%q}", p.Path, p.Rule, p.Message)
}

// KeyPattern constrains collection keys (they become RouterOS comment tags).
var KeyPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// CuratedURL reports the address Amberwall ships for a curated blocklist key.
// It is a variable, not an import, because internal/feeds owns the catalogue
// and imports this package — so this package cannot import it back (decision
// P1). internal/feeds' own init assigns feeds.CuratedURL to it, so every
// binary that links the catalogue gets the rule, and one that does not link
// it gets nil, which means no key is curated. Nil is safe to call through:
// every call site checks it first.
var CuratedURL func(key string) (string, bool)

// CatalogueKey reports whether key names a catalogue entry of a kind an
// adlists row can never legitimately represent — today, every catalogue entry
// that is not an adlist: the two DoH-resolver sources ("doh-resolvers-v4",
// "doh-resolvers-v6") and the threat feeds (spec §4, D2). A curated *adlist*
// key is deliberately not reported here: that collision is already refused by
// CuratedURL above when the URL disagrees, and allowed when it agrees, because
// agreement is exactly what enabling the curated entry looks like in the
// document. A key of a non-adlist kind has no such legitimate reading: an
// adlists row cannot stand for a resolver source or a threat feed, and for the
// two resolver keys it would also collide — feeds.Enabled
// (internal/feeds/service.go) always appends both resolver rows after
// whatever the adlists list produced, so a custom row that reuses one of
// those keys always yields two rows sharing one key in the feeds table,
// whatever URL it carries (carried from the Task 6 review into this task).
// Assigned by internal/feeds' init, alongside CuratedURL; nil means no
// catalogue is linked in, and no key is reserved.
var CatalogueKey func(key string) bool

// KnownThreatFeed reports whether key names an IP threat feed Amberwall
// ships. Like CuratedURL above it is a variable, not an import, because
// internal/feeds owns the catalogue and imports this package (decision P14).
// internal/feeds' own init assigns feeds.KnownThreatFeed to it, so every
// binary that links the catalogue gets the rule; nil means no catalogue is
// linked in and therefore no key is unknown — which is right for a unit test
// of the document schema and for a tool that reads a document without the
// catalogue present. Duplicate keys are refused either way, because that is a
// question about the document's own shape.
var KnownThreatFeed func(key string) bool

var (
	macPattern  = regexp.MustCompile(`^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$`)
	timePattern = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
	dayNames    = map[string]bool{"mon": true, "tue": true, "wed": true, "thu": true, "fri": true, "sat": true, "sun": true}
	dayRanges   = map[string]bool{"mon-fri": true, "sat-sun": true, "mon-sun": true}
	providers   = map[string]bool{"quad9": true, "cloudflare": true, "mullvad": true, "custom": true}
	// domainPattern is a DNS name as the Protect screen and the query log
	// mean it: lower case, labels of letters, digits and hyphens, no leading
	// or trailing dot, and no label that starts or ends with a hyphen. It is
	// deliberately stricter than the DNS wire format — a household types
	// names, not escapes — and it is what makes a logged name comparable to
	// an entry byte for byte (spec §4, §8).
	domainPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
	// serviceNames are the router's own services in the words the lockout
	// predictor uses for them (reconcile's friendlyService), keyed the way
	// the document keys them.
	serviceNames = map[string]string{
		"winbox": "Winbox app access", "ssh": "Secure shell access", "www": "Web access",
		"wwwSsl": "Secure web access", "api": "The programming interface",
		"apiSsl": "The secure programming interface", "ftp": "File transfer access",
		"telnet": "Old-style terminal access",
	}
)

type validator struct{ problems []Problem }

// addf records one problem: where it is, the rule it breaks, the offending
// value (compared, never shown) and the household sentence.
func (v *validator) addf(path, rule, value, format string, args ...any) {
	v.problems = append(v.problems, Problem{Path: path, Rule: rule, Message: fmt.Sprintf(format, args...), value: value})
}

// addr parses s as an IP address, and records the problem when it is not one.
func (v *validator) addr(path, rule, s, format string, args ...any) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		v.addf(path, rule, s, format, args...)
		return netip.Addr{}, false
	}
	return a, true
}

// prefix parses s as an address and a size, and records the problem when it
// is not one.
func (v *validator) prefix(path, rule, s, format string, args ...any) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		v.addf(path, rule, s, format, args...)
		return netip.Prefix{}, false
	}
	return p, true
}

// item is the path of one entry of a list, named by id: its key, its name or
// its own text. An entry with an empty id is named by its position, marked
// with # so it can never read as a key.
func item(list, id string, i int) string {
	if id == "" {
		return fmt.Sprintf("%s[#%d]", list, i)
	}
	return list + "[" + id + "]"
}

// called is what the household calls a thing: its name, or its key when it
// has no name. The name is taken readable, so a sentence never carries a
// hidden character to a screen; the every-string rule refuses the name itself.
// A name with nothing readable in it is no name.
func called(name, key string) string {
	if shown := readable(name); shown != "" {
		return shown
	}
	return key
}

// oneOf reports whether got is one of allowed.
func oneOf(got string, allowed ...string) bool { return slices.Contains(allowed, got) }

// bandName is a Wi-Fi band as a household reads it.
func bandName(band string) string {
	switch band {
	case "2g":
		return "2.4 GHz"
	case "5g":
		return "5 GHz"
	}
	return band
}

// key checks one collection key; noun is what the household calls the
// collection's entries.
func (v *validator) key(path, key string, seen map[string]bool, noun string) {
	switch {
	case key == "":
		v.addf(path, "key-required", key, "Every %s needs a key: 1 to 32 lower-case letters, digits and dashes, starting with a letter or a digit.", noun)
		return
	case !KeyPattern.MatchString(key):
		v.addf(path, "key-format", key, "The %s key '%s' must be 1 to 32 lower-case letters, digits and dashes, starting with a letter or a digit.", noun, key)
		return
	}
	if seen[key] {
		v.addf(path, "key-duplicate", key, "Another %s already has the key '%s'.", noun, key)
	}
	seen[key] = true
}

// domain checks one blocked or allowed name and records it, so a second
// mention of the same name in the same list is caught. list is "blocked" or
// "allowed".
func (v *validator) domain(path, name string, seen map[string]bool, list string) {
	switch {
	case name == "":
		v.addf(path, "domain-required", name, "A name on the %s list is empty: give a name like example.com.", list)
		return
	case len(name) > 253:
		v.addf(path, "domain-too-long", name, "A name on the %s list is longer than 253 characters, the most a name can have.", list)
		return
	case !domainPattern.MatchString(name):
		v.addf(path, "domain-format", name, "'%s' on the %s list must be a lower-case name like example.com, with no dot at the start or the end.", name, list)
		return
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) > 63 {
			v.addf(path, "domain-label-too-long", name, "'%s' on the %s list has a part longer than 63 characters, the most a part between dots can have.", name, list)
			return
		}
	}
	if seen[name] {
		v.addf(path, "domain-duplicate", name, "'%s' is on the %s list twice.", name, list)
	}
	seen[name] = true
}

// key32 checks that a required WireGuard/Curve25519 key field (public or
// private) is base64-encoded and decodes to exactly 32 raw bytes - the shape
// every such key has, whichever side of a keypair it is. RouterOS rejects a
// malformed key only once the object carrying it is actually created
// (/interface/wireguard/add for a private key; /interface/wireguard/peers/add
// for a public one), not at /import ... dry-run time - confirmed on a real
// hAP ax3 (Task 19 spike S3: the run-after-reset script aborted mid-apply on
// an under-sized private key that a full, clean dry-run had not caught).
// Catching the size mistake here, at validate time, is far cheaper than
// discovering it via a half-applied take-over. This checks shape only, not
// full Curve25519 clamping. whose names the key in the household's words.
func (v *validator) key32(path, value, whose string) {
	if value == "" {
		v.addf(path, "remote-access-key-required", value, "%s is missing.", whose)
		return
	}
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		v.addf(path, "remote-access-key-format", value, "%s is not a key Amberwall can use: it must be base64 text.", whose)
		return
	}
	if len(raw) != 32 {
		v.addf(path, "remote-access-key-length", value, "%s is not a key Amberwall can use: it must be 32 bytes, not %d.", whose, len(raw))
	}
}

// Network returns the network with the given key, or nil if none matches.
func (d *Document) Network(key string) *Network {
	for i := range d.Networks {
		if d.Networks[i].Key == key {
			return &d.Networks[i]
		}
	}
	return nil
}

// Device returns the device with the given key, or nil if none matches.
func (d *Document) Device(key string) *Device {
	for i := range d.Devices {
		if d.Devices[i].Key == key {
			return &d.Devices[i]
		}
	}
	return nil
}

// Group returns the group with the given key, or nil if none matches.
func (d *Document) Group(key string) *Group {
	for i := range d.Groups {
		if d.Groups[i].Key == key {
			return &d.Groups[i]
		}
	}
	return nil
}

// Validate checks the document against the rules in spec §5. It never mutates d.
func Validate(d *Document) []Problem {
	v := &validator{}
	v.router(d)
	v.wan(d)
	nets := v.networks(d)
	v.groups(d)
	v.wifi(d)
	v.dns(d)
	v.protect(d)
	v.devices(d, nets)
	v.rules(d)
	v.vpn(d)
	v.security(d)
	return v.problems
}

func (v *validator) router(d *Document) {
	hw := d.Router.Hardware
	if len(hw.Ports) == 0 {
		v.addf("router.hardware.ports", "hardware-ports-required", "",
			"These settings don't say which ports the router has. Amberwall reads them from the router when it sets the router up.")
	}
	seen := map[string]bool{}
	for i, port := range hw.Ports {
		pp := item("router.hardware.ports", port, i)
		if port == "" {
			v.addf(pp, "hardware-port", "", "One of the router's ports has no name.")
			continue
		}
		if seen[port] {
			v.addf(pp, "hardware-port", port, "'%s' is listed twice among the router's ports.", port)
		}
		seen[port] = true
	}
	for _, key := range slices.Sorted(maps.Keys(hw.Radios)) {
		rp := "router.hardware.radios[" + key + "]"
		r := hw.Radios[key]
		words := map[string]string{"2g": "2.4 GHz", "5g": "5 GHz"}[key]
		switch {
		case key != "2g" && key != "5g":
			v.addf(rp, "hardware-radio", key, "There is no '%s' radio: the radios are 2g and 5g.", key)
		case r.Interface == "" || r.Band == "":
			v.addf(rp, "hardware-radio", key, "The %s radio's line doesn't say which interface and band it uses.", words)
		case (key == "2g" && !strings.HasPrefix(r.Band, "2ghz-")) || (key == "5g" && !strings.HasPrefix(r.Band, "5ghz-")):
			v.addf(rp, "hardware-radio", r.Band, "The %s radio can't use the band '%s'.", words, r.Band)
		}
	}
	if d.Router.Identity == "" {
		v.addf("router.identity", "identity-required", "", "The router needs a name.")
	}
}

func (v *validator) wan(d *Document) {
	if d.WAN.Interface == "" {
		v.addf("wan.interface", "wan-interface-required", "", "Say which port the internet comes in on.")
	}
	switch d.WAN.Type {
	case "dhcp":
	case "pppoe":
		if d.WAN.PPPoE == nil || d.WAN.PPPoE.Username == "" || d.WAN.PPPoE.Password == "" {
			v.addf("wan.pppoe", "pppoe-credentials-required", "", "Signing in to your provider needs the username and password they gave you.")
		}
	case "static":
		if d.WAN.Static == nil {
			v.addf("wan.static", "static-wan-required", "", "A fixed address needs the address and gateway your provider gave you.")
		} else {
			s := d.WAN.Static
			v.prefix("wan.static.address", "static-wan-address", s.Address, "The fixed address from your provider must be an address and a size, like 203.0.113.5/24, not '%s'.", s.Address)
			v.addr("wan.static.gateway", "static-wan-gateway", s.Gateway, "The gateway from your provider must be an address, like 203.0.113.1, not '%s'.", s.Gateway)
		}
	default:
		v.addf("wan.type", "wan-type", d.WAN.Type, "The internet connection must be dhcp (automatic), static (a fixed address) or pppoe (a username and password), not '%s'.", d.WAN.Type)
	}
}

// netInfo is a network whose subnet parsed: what the overlap and the device
// checks need of it. Only the strict tier's fixed-address rules read the
// gateway (address.go), and only they fill it in.
type netInfo struct {
	name    string
	prefix  netip.Prefix
	gateway netip.Addr
}

func (v *validator) networks(d *Document) []netInfo {
	var infos []netInfo
	keys, vlans, ports := map[string]bool{}, map[int]string{}, map[string]string{}
	mains := 0
	for i, n := range d.Networks {
		p := item("networks", n.Key, i)
		name := called(n.Name, n.Key)
		v.key(p+".key", n.Key, keys, "network")
		if !oneOf(n.Kind, "main", "guest") {
			v.addf(p+".kind", "network-kind", n.Kind, "The network '%s' must be main or guest, not '%s'.", name, n.Kind)
			continue
		}
		vlan := strconv.Itoa(n.VLAN)
		if n.Kind == "main" {
			mains++
			if n.VLAN != 1 {
				v.addf(p+".vlan", "main-network-vlan", vlan, "The main network '%s' must use VLAN 1, not %d.", name, n.VLAN)
			}
		} else if n.VLAN < 2 || n.VLAN > 4094 {
			v.addf(p+".vlan", "guest-network-vlan", vlan, "The guest network '%s' needs a VLAN from 2 to 4094, not %d.", name, n.VLAN)
		}
		if other, dup := vlans[n.VLAN]; dup {
			v.addf(p+".vlan", "vlan-duplicate", vlan, "The network '%s' uses VLAN %d, and so does '%s'.", name, n.VLAN, other)
		}
		vlans[n.VLAN] = name
		prefix, ok := v.prefix(p+".subnet", "network-subnet", n.Subnet, "The subnet of '%s' must be an address and a size, like 192.168.88.0/24, not '%s'.", name, n.Subnet)
		if !ok {
			continue
		}
		prefix = prefix.Masked()
		if gw, ok := v.addr(p+".gateway", "network-gateway", n.Gateway, "The gateway of '%s' must be an address, like 192.168.88.1, not '%s'.", name, n.Gateway); ok && !prefix.Contains(gw) {
			v.addf(p+".gateway", "gateway-outside-subnet", n.Gateway, "The gateway of '%s' must be inside %s.", name, prefix)
		}
		start, ok1 := v.addr(p+".dhcp.rangeStart", "dhcp-range-start", n.DHCP.RangeStart, "The first address to hand out on '%s' must be an address, like 192.168.88.100, not '%s'.", name, n.DHCP.RangeStart)
		end, ok2 := v.addr(p+".dhcp.rangeEnd", "dhcp-range-end", n.DHCP.RangeEnd, "The last address to hand out on '%s' must be an address, like 192.168.88.254, not '%s'.", name, n.DHCP.RangeEnd)
		if ok1 && !prefix.Contains(start) {
			v.addf(p+".dhcp.rangeStart", "dhcp-range-start-outside", n.DHCP.RangeStart, "The first address to hand out on '%s' must be inside %s.", name, prefix)
		}
		if ok2 && !prefix.Contains(end) {
			v.addf(p+".dhcp.rangeEnd", "dhcp-range-end-outside", n.DHCP.RangeEnd, "The last address to hand out on '%s' must be inside %s.", name, prefix)
		}
		if ok1 && ok2 {
			if start.Compare(end) > 0 {
				v.addf(p+".dhcp", "dhcp-range-order", n.DHCP.RangeStart+"-"+n.DHCP.RangeEnd, "The first address to hand out on '%s' must come before the last one.", name)
			}
			if gw, err := netip.ParseAddr(n.Gateway); err == nil && gw.Compare(start) >= 0 && gw.Compare(end) <= 0 {
				v.addf(p+".gateway", "gateway-in-dhcp-range", n.Gateway, "The gateway of '%s' must be outside the addresses it hands out.", name)
			}
		}
		if n.DHCP.LeaseTime == "" {
			v.addf(p+".dhcp.leaseTime", "lease-time-required", "", "Say how long a device on '%s' keeps its address, like 1d or 4h.", name)
		}
		// Every earlier network, in document order, so two overlaps are
		// always reported in the same order.
		for _, o := range infos {
			if o.prefix.Overlaps(prefix) {
				v.addf(p+".subnet", "subnet-overlap", n.Subnet, "The subnet of '%s' overlaps '%s' (%s): two networks can't share addresses.", name, o.name, o.prefix)
			}
		}
		infos = append(infos, netInfo{name: name, prefix: prefix})
		for j, port := range n.Ports {
			pp := item(p+".ports", port, j)
			if other, dup := ports[port]; dup {
				v.addf(pp, "port-duplicate", port, "%s is already on '%s'.", port, other)
			}
			// Ruling R50: the WAN port is never assignable. A hand-edited
			// YAML through PUT /draft once reached the renderer unchallenged,
			// and putting the internet port on the bridge is how a take-over
			// ends with no way back in — so the invariant belongs to the
			// model. The Network screen leaves the refusal to this rule too,
			// so it is placed at the port whichever way the port arrived
			// (spec §2.4).
			if port != "" && port == d.WAN.Interface {
				v.addf(pp, "port-is-internet", port, "%s is the internet port and can never be part of a network.", port)
			}
			ports[port] = name
		}
	}
	if mains != 1 {
		v.addf("networks", "main-network-count", strconv.Itoa(mains), "There must be exactly one main network, not %d.", mains)
	}
	return infos
}

func (v *validator) groups(d *Document) {
	keys := map[string]bool{}
	for i, g := range d.Groups {
		v.key(item("groups", g.Key, i)+".key", g.Key, keys, "group")
	}
}

func (v *validator) wifi(d *Document) {
	for _, band := range slices.Sorted(maps.Keys(d.Wifi.Radios)) {
		if !oneOf(band, "2g", "5g") {
			v.addf("wifi.radios["+band+"]", "radio-band", band, "There is no '%s' radio: the radios are 2g and 5g.", band)
		}
	}
	keys := map[string]bool{}
	for i, s := range d.Wifi.SSIDs {
		p := item("wifi.ssids", s.Key, i)
		name := called(s.Name, s.Key)
		v.key(p+".key", s.Key, keys, "Wi-Fi network")
		// The rule counts bytes, not characters, and the sentence says so.
		switch l := len(s.Name); {
		case l < 1:
			v.addf(p+".name", "wifi-name-required", s.Name, "The Wi-Fi network '%s' needs a name.", s.Key)
		case l > 32:
			v.addf(p+".name", "wifi-name-length", s.Name, "A Wi-Fi name must be 1 to 32 bytes, and '%s' is %d. Letters and digits take 1 byte each; accented letters, other alphabets and emoji take 2 to 4.", s.Name, l)
		}
		if l := len(s.Passphrase); l < 8 || l > 63 {
			v.addf(p+".passphrase", "wifi-password-length", s.Passphrase, "The Wi-Fi password for '%s' must be 8 to 63 characters.", name)
		}
		if !oneOf(s.Security, "wpa2", "wpa3", "wpa2-wpa3") {
			v.addf(p+".security", "wifi-security", s.Security, "The Wi-Fi network '%s' must use wpa2, wpa3 or wpa2-wpa3 security, not '%s'.", name, s.Security)
		}
		if d.Network(s.Network) == nil {
			v.addf(p+".network", "wifi-network-unknown", s.Network, "The Wi-Fi network '%s' is for the network '%s', which doesn't exist.", name, s.Network)
		}
		if len(s.Bands) == 0 {
			v.addf(p+".bands", "wifi-bands-required", "", "The Wi-Fi network '%s' needs at least one band: 2g, 5g or both.", name)
		}
		for j, b := range s.Bands {
			bp := item(p+".bands", b, j)
			if b != "2g" && b != "5g" {
				v.addf(bp, "wifi-band-unknown", b, "The Wi-Fi network '%s' names the band '%s': the bands are 2g and 5g.", name, b)
			} else if _, ok := d.Wifi.Radios[b]; !ok {
				v.addf(bp, "wifi-band-no-radio", b, "The Wi-Fi network '%s' is on %s, but the %s radio has no settings.", name, bandName(b), bandName(b))
			}
		}
	}
}

func (v *validator) dns(d *Document) {
	u := d.DNS.Upstream
	switch u.Mode {
	case "doh":
		if !providers[u.Provider] {
			v.addf("dns.upstream.provider", "dns-provider", u.Provider, "Encrypted lookups must go to quad9, cloudflare, mullvad or custom, not '%s'.", u.Provider)
		}
		if u.Provider == "custom" {
			if !strings.HasPrefix(u.URL, "https://") {
				v.addf("dns.upstream.url", "dns-custom-url", u.URL, "Encrypted lookups to an address you give need an https:// address, not '%s'.", u.URL)
			}
			if len(u.Servers) == 0 {
				v.addf("dns.upstream.servers", "dns-custom-bootstrap", "", "Encrypted lookups to an address you give also need bootstrap addresses, like 9.9.9.9.")
			}
		}
	case "plain":
		if len(u.Servers) == 0 {
			v.addf("dns.upstream.servers", "dns-plain-servers", "", "Plain lookups need at least one server address, like 9.9.9.9.")
		}
	default:
		v.addf("dns.upstream.mode", "dns-mode", u.Mode, "Lookups must be doh (encrypted) or plain, not '%s'.", u.Mode)
	}
	for i, s := range u.Servers {
		v.addr(item("dns.upstream.servers", s, i), "dns-server-address", s, "Lookup servers must be addresses, like 9.9.9.9, not '%s'.", s)
	}
	keys, urls := map[string]bool{}, map[string]bool{}
	for i, a := range d.DNS.Adlists {
		p := item("dns.adlists", a.Key, i)
		v.key(p+".key", a.Key, keys, "blocklist")
		if !strings.HasPrefix(a.URL, "https://") {
			v.addf(p+".url", "blocklist-url-https", a.URL, "The blocklist '%s' needs an https:// address, not '%s'.", a.Key, a.URL)
		}
		switch {
		case CatalogueKey != nil && CatalogueKey(a.Key):
			// See CatalogueKey's doc comment: a non-adlist catalogue key has
			// no legitimate reading as an adlists row, whatever URL it carries.
			v.addf(p+".key", "blocklist-key-reserved", a.Key, "'%s' is the name of a list Amberwall keeps for something else: give this blocklist another key.", a.Key)
		case CuratedURL != nil:
			// A curated list's address is Amberwall's to choose: the API
			// never offers it for editing, so a document that disagrees
			// came from a hand-edited YAML and must be refused rather than
			// silently fetched.
			if want, curated := CuratedURL(a.Key); curated && a.URL != want {
				v.addf(p+".url", "blocklist-curated-url", a.URL, "The blocklist '%s' is one Amberwall ships, so its address stays the one Amberwall gives it (%s).", a.Key, want)
			}
		}
		if urls[a.URL] {
			v.addf(p+".url", "blocklist-url-duplicate", a.URL, "The blocklist '%s' has the same address as another blocklist.", a.Key)
		}
		urls[a.URL] = true
	}
	// The two domain lists: valid names, no duplicates within a list, and no
	// name in both — a name that is blocked and allowed at once has no
	// honest rendering, and the classifier's precedence would quietly pick
	// one (spec §6 rule 2 before rule 3).
	blocked := map[string]bool{}
	for i, dr := range d.DNS.BlockedDomains {
		v.domain(item("dns.blockedDomains", dr.Domain, i)+".domain", dr.Domain, blocked, "blocked")
	}
	allowed := map[string]bool{}
	for i, dr := range d.DNS.AllowedDomains {
		p := item("dns.allowedDomains", dr.Domain, i) + ".domain"
		v.domain(p, dr.Domain, allowed, "allowed")
		if blocked[dr.Domain] {
			v.addf(p, "domain-blocked-and-allowed", dr.Domain, "'%s' is on both the blocked and the allowed list: keep it on one.", dr.Domain)
		}
	}
	for i, r := range d.DNS.LocalRecords {
		p := item("dns.localRecords", r.Name, i)
		v.addr(p+".address", "local-record-address", r.Address, "The local name '%s' must point to an address, like 192.168.88.10, not '%s'.", r.Name, r.Address)
		if r.Name == "" {
			v.addf(p+".name", "local-record-name-required", "", "The local name for %s is empty: give it a name like nas.home.", r.Address)
		}
	}
}

// protect checks the threat-feed list (spec §6). Order is deliberately not
// enforced: Defaults and the Protect patch both write catalogue order, and a
// hand-edited document in another order only changes which list a shared
// address is attributed to (spec §6) — refusing it would refuse a document
// this repository itself ships.
func (v *validator) protect(d *Document) {
	seen := map[string]bool{}
	for i, f := range d.Protect.ThreatFeeds {
		p := item("protect.threatFeeds", f.Key, i) + ".key"
		if seen[f.Key] {
			v.addf(p, "threat-feed-duplicate", f.Key, "The threat list '%s' is listed twice.", f.Key)
			continue
		}
		seen[f.Key] = true
		if KnownThreatFeed != nil && !KnownThreatFeed(f.Key) {
			v.addf(p, "threat-feed-unknown", f.Key, "'%s' is not a threat list Amberwall ships.", f.Key)
		}
	}
}

// schedule checks a device's allowed times; who is the device as the
// household calls it. Days are checked in sorted order, so the problems
// always come out in the same order.
func (v *validator) schedule(path string, s *Schedule, who string) {
	if s == nil {
		return
	}
	for _, day := range slices.Sorted(maps.Keys(s.Allow)) {
		windows := s.Allow[day]
		p := path + ".allow[" + day + "]"
		if !dayNames[day] && !dayRanges[day] {
			v.addf(p, "schedule-day", day, "The schedule for '%s' names the day '%s': use mon, tue, wed, thu, fri, sat, sun, mon-fri, sat-sun or mon-sun.", who, day)
		}
		if len(windows) > 1 {
			v.addf(p, "schedule-one-window", strings.Join(windows, ","), "The schedule for '%s' gives %s more than one time: a day can have one.", who, day)
		}
		for _, w := range windows {
			from, to, ok := strings.Cut(w, "-")
			if !ok || !timePattern.MatchString(from) || !timePattern.MatchString(to) || from >= to {
				v.addf(p, "schedule-window-format", w, "The schedule for '%s' on %s must be a time like 07:00-20:00, starting before it ends, not '%s'.", who, day, w)
			}
		}
	}
}

func (v *validator) devices(d *Document, nets []netInfo) {
	keys, macs := map[string]bool{}, map[string]bool{}
	scoped := scopedDevices(d)
	for i, dev := range d.Devices {
		p := item("devices", dev.Key, i)
		name := called(dev.Name, dev.Key)
		v.key(p+".key", dev.Key, keys, "device")
		mac := strings.ToUpper(dev.MAC)
		if !macPattern.MatchString(mac) {
			v.addf(p+".mac", "device-mac", dev.MAC, "The device '%s' needs a hardware address like AA:BB:CC:DD:EE:FF, not '%s'.", name, dev.MAC)
		} else if macs[mac] {
			v.addf(p+".mac", "device-mac-duplicate", dev.MAC, "Another device already has the hardware address %s.", mac)
		}
		macs[mac] = true
		if dev.Group != "" && d.Group(dev.Group) == nil {
			v.addf(p+".group", "device-group-unknown", dev.Group, "The device '%s' is in the group '%s', which doesn't exist.", name, dev.Group)
		}
		if dev.ReservedIP != "" {
			if ip, ok := v.addr(p+".reservedIp", "device-address", dev.ReservedIP, "The fixed address of '%s' must be an address, like 192.168.88.50, not '%s'.", name, dev.ReservedIP); ok {
				// An address inside the network's DHCP range is ALLOWED
				// (2026-09-19 bench round, D2): a device a rule reaches keeps
				// the address the router already leases it, and that address
				// is usually one the pool handed out. RouterOS stops handing
				// an address out the moment a static lease holds it, so the
				// two do not fight — the reservation is the pool's own
				// address, pinned.
				found := false
				for _, n := range nets {
					if n.prefix.Contains(ip) {
						found = true
						break
					}
				}
				if !found {
					v.addf(p+".reservedIp", "device-address-outside", dev.ReservedIP, "The fixed address of '%s' must be inside one of the networks, and %s is not.", name, ip)
				}
			}
		} else if scoped[dev.Key] {
			v.addf(p+".reservedIp", "device-address-required", "", "'%s' needs a fixed address, because a rule applies to it.", name)
		}
		v.schedule(p+".schedule", dev.Schedule, name)
	}
}

// scopedDevices returns device keys that a rule targets directly or via a group.
func scopedDevices(d *Document) map[string]bool {
	out := map[string]bool{}
	for _, r := range d.Rules {
		switch r.Scope.Type {
		case "device":
			out[r.Scope.Ref] = true
		case "group":
			for _, dev := range d.Devices {
				if dev.Group == r.Scope.Ref {
					out[dev.Key] = true
				}
			}
		}
	}
	return out
}

func validPorts(s string) bool {
	for _, part := range strings.Split(s, ",") {
		lo, hi, isRange := strings.Cut(part, "-")
		if !isRange {
			hi = lo
		}
		a, err1 := strconv.Atoi(lo)
		b, err2 := strconv.Atoi(hi)
		if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
			return false
		}
	}
	return true
}

func (v *validator) rules(d *Document) {
	keys := map[string]bool{}
	for i, r := range d.Rules {
		p := item("rules", r.Key, i)
		name := called(r.Name, r.Key)
		v.key(p+".key", r.Key, keys, "rule")
		if !oneOf(r.Action, "block", "allow") {
			v.addf(p+".action", "rule-action", r.Action, "The rule '%s' must block or allow, not '%s'.", name, r.Action)
		}
		if r.Direction != "outbound" {
			v.addf(p+".direction", "rule-direction", r.Direction, "The rule '%s' can only act on traffic going out (outbound), not '%s'.", name, r.Direction)
		}
		tg := r.Target
		switch tg.Type {
		case "domain":
			if tg.Value == "" || strings.ContainsAny(tg.Value, " /") {
				v.addf(p+".target.value", "rule-domain", tg.Value, "The rule '%s' must name a website, like example.com, not '%s'.", name, tg.Value)
			}
		case "ip":
			v.addr(p+".target.value", "rule-address", tg.Value, "The rule '%s' must name an address, like 203.0.113.7, not '%s'.", name, tg.Value)
		case "cidr":
			v.prefix(p+".target.value", "rule-range", tg.Value, "The rule '%s' must name a range of addresses, like 203.0.113.0/24, not '%s'.", name, tg.Value)
		case "port":
			if !validPorts(tg.Value) {
				v.addf(p+".target.value", "rule-ports", tg.Value, "The rule '%s' must name ports from 1 to 65535, like 443 or 8000-8080, separated by commas, not '%s'.", name, tg.Value)
			}
			if !oneOf(tg.Protocol, "tcp", "udp") {
				v.addf(p+".target.protocol", "rule-protocol", tg.Protocol, "The rule '%s' must name tcp or udp for its ports, not '%s'.", name, tg.Protocol)
			}
		case "list":
			if !KeyPattern.MatchString(tg.Value) {
				v.addf(p+".target.value", "rule-list-key", tg.Value, "The rule '%s' must name a list by its key, lower-case letters, digits and dashes, not '%s'.", name, tg.Value)
			}
		default:
			v.addf(p+".target.type", "rule-target", tg.Type, "The rule '%s' must be about a website (domain), an address (ip), a range of addresses (cidr), a port or a list, not '%s'.", name, tg.Type)
		}
		switch r.Scope.Type {
		case "all":
		case "group":
			if d.Group(r.Scope.Ref) == nil {
				v.addf(p+".scope.ref", "rule-group-unknown", r.Scope.Ref, "The rule '%s' applies to the group '%s', which doesn't exist.", name, r.Scope.Ref)
			}
		case "device":
			if d.Device(r.Scope.Ref) == nil {
				v.addf(p+".scope.ref", "rule-device-unknown", r.Scope.Ref, "The rule '%s' applies to the device '%s', which doesn't exist.", name, r.Scope.Ref)
			}
		default:
			v.addf(p+".scope.type", "rule-scope", r.Scope.Type, "The rule '%s' must apply to everyone (all), a group or a device, not '%s'.", name, r.Scope.Type)
		}
		if s := r.Schedule; s != nil {
			if len(s.Days) == 0 {
				v.addf(p+".schedule.days", "rule-days-required", "", "The rule '%s' needs at least one day to apply on.", name)
			}
			for j, day := range s.Days {
				if !dayNames[day] {
					v.addf(item(p+".schedule.days", day, j), "rule-day", day, "The rule '%s' names the day '%s': use mon, tue, wed, thu, fri, sat or sun.", name, day)
				}
			}
			if !timePattern.MatchString(s.From) {
				v.addf(p+".schedule.from", "rule-time-from", s.From, "The rule '%s' must start at a time like 09:00, not '%s'.", name, s.From)
			}
			if !timePattern.MatchString(s.To) {
				v.addf(p+".schedule.to", "rule-time-to", s.To, "The rule '%s' must end at a time like 17:00, not '%s'.", name, s.To)
			}
			if s.From >= s.To {
				v.addf(p+".schedule", "rule-time-order", s.From+"-"+s.To, "The rule '%s' must start before it ends.", name)
			}
		}
	}
}

func (v *validator) vpn(d *Document) {
	wg := d.VPN.WireGuard
	if !wg.Enabled {
		return
	}
	if wg.ListenPort < 1 || wg.ListenPort > 65535 {
		v.addf("vpn.wireguard.listenPort", "remote-access-port", strconv.Itoa(wg.ListenPort), "Remote access must listen on a port from 1 to 65535, not %d.", wg.ListenPort)
	}
	v.key32("vpn.wireguard.privateKey", wg.PrivateKey, "The router's remote-access key")
	if !oneOf(wg.Endpoint.Mode, "mikrotik-cloud", "manual") {
		v.addf("vpn.wireguard.endpoint.mode", "remote-access-endpoint-mode", wg.Endpoint.Mode, "Remote access must be reached through MikroTik's free address service (mikrotik-cloud) or a name you own (manual), not '%s'.", wg.Endpoint.Mode)
	}
	if wg.Endpoint.Mode == "manual" && wg.Endpoint.Host == "" {
		v.addf("vpn.wireguard.endpoint.host", "remote-access-host-required", "", "Remote access through a name you own needs that name, like home.example.com.")
	}
	subnet, ok := v.prefix("vpn.wireguard.subnet", "remote-access-subnet", wg.Subnet, "The remote-access range must be an address and a size, like 10.44.0.0/24, not '%s'.", wg.Subnet)
	keys, addrs := map[string]bool{}, map[string]bool{}
	for i, peer := range wg.Peers {
		p := item("vpn.wireguard.peers", peer.Key, i)
		name := called(peer.Name, peer.Key)
		v.key(p+".key", peer.Key, keys, "remote-access device")
		v.key32(p+".publicKey", peer.PublicKey, fmt.Sprintf("The key of the remote-access device '%s'", name))
		a, err := netip.ParsePrefix(peer.Address)
		if err != nil || a.Bits() != 32 {
			v.addf(p+".address", "remote-access-device-address", peer.Address, "The remote-access device '%s' needs one address inside %s, written like 10.44.0.2/32, not '%s'.", name, wg.Subnet, peer.Address)
			continue
		}
		if ok && !subnet.Contains(a.Addr()) {
			v.addf(p+".address", "remote-access-device-outside", peer.Address, "The remote-access device '%s' must have an address inside %s.", name, subnet)
		}
		if addrs[a.Addr().String()] {
			v.addf(p+".address", "remote-access-device-duplicate", peer.Address, "Another remote-access device already has the address %s.", a.Addr())
		}
		addrs[a.Addr().String()] = true
	}
}

// security checks the router's own services, in sorted order so the problems
// always come out in the same order.
func (v *validator) security(d *Document) {
	for _, name := range slices.Sorted(maps.Keys(d.Security.Services)) {
		val := d.Security.Services[name]
		p := "security.services[" + name + "]"
		switch name {
		case "winbox", "ssh":
			if !oneOf(val, "lan", "off") {
				v.addf(p, "service-lan-or-off", val, "%s must be lan (from home only) or off, not '%s'.", serviceNames[name], val)
			}
		case "wwwSsl":
			if val != "lan" {
				v.addf(p, "service-lan", val, "%s is how Amberwall reaches the router, so it must be lan, not '%s'.", serviceNames[name], val)
			}
		case "www", "api", "apiSsl", "ftp", "telnet":
			if val != "off" {
				v.addf(p, "service-off", val, "%s must be off, not '%s'.", serviceNames[name], val)
			}
		default:
			v.addf(p, "service-unknown", val, "Amberwall doesn't know the service '%s'.", name)
		}
	}
	for i, src := range d.Security.ManagementSources {
		v.prefix(item("security.managementSources", src, i), "management-source", src, "Every place the router may be managed from must be an address and a size, like 192.168.88.0/24, not '%s'.", src)
	}
	if !oneOf(d.Security.NeighborDiscovery, "lan", "off") {
		v.addf("security.neighborDiscovery", "neighbor-discovery", d.Security.NeighborDiscovery, "Neighbor discovery, which lets MikroTik's tools find the router, must be lan or off, not '%s'.", d.Security.NeighborDiscovery)
	}
}
