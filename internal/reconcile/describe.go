package reconcile

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/feeds"
	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
)

// Line is one preview row: a plain-language sentence and, beneath it, the
// RouterOS-level detail for anyone who wants it (master §7.2 step 5).
type Line struct {
	Text   string `json:"text"`
	Detail string `json:"detail"`
	Kind   string `json:"kind"` // add|set|remove|move|untagged|changed|missing|order|note
}

// Summary is the Text column, stored with a version so the history reads as
// sentences and not as RouterOS commands (master §7.6). Two lines that read
// the same are one sentence to the household, kept where it first appears
// (bench 2026-09-27 finding 40c). Describe's own lines are never merged:
// each is joined to its op by index.
func Summary(lines []Line) []string {
	out := make([]string, 0, len(lines))
	seen := make(map[string]bool, len(lines))
	for _, l := range lines {
		if seen[l.Text] {
			continue
		}
		seen[l.Text] = true
		out = append(out, l.Text)
	}
	return out
}

// phrases maps a managed menu to the noun the UI uses for its objects. Every
// managed menu must appear here: describe_test.go fails the build otherwise,
// because a missing phrasing degrades to a raw RouterOS path in a primary label.
var phrases = map[string]string{
	"/interface/list":                 "network group",
	"/interface/list/member":          "network group membership",
	"/interface/bridge":               "internal switch",
	"/interface/bridge/port":          "network port",
	"/interface/vlan":                 "separate network",
	"/interface/bridge/vlan":          "separate network tagging",
	"/interface/pppoe-client":         "internet dial-up connection",
	"/ip/dhcp-client":                 "internet address setup",
	"/ip/address":                     "router address",
	"/ip/route":                       "internet route",
	"/ipv6/settings":                  "IPv6 setting",
	"/ipv6/dhcp-client":               "IPv6 internet address setup",
	"/ipv6/address":                   "IPv6 router address",
	"/ip/pool":                        "address range",
	"/ip/dhcp-server":                 "address handout",
	"/ip/dhcp-server/network":         "address handout settings",
	"/ip/dhcp-server/lease":           "fixed address",
	"/ip/dns":                         "name lookup setting",
	"/ip/dns/forwarders":              "name lookup provider",
	"/ip/dns/adlist":                  "blocklist",
	"/ip/dns/static":                  "name lookup entry",
	"/ip/firewall/address-list":       "address list entry",
	"/ipv6/firewall/address-list":     "IPv6 address list entry",
	"/ip/firewall/raw":                "early protection rule",
	"/ip/firewall/filter":             "protection rule",
	"/ip/firewall/nat":                "address translation rule",
	"/ipv6/firewall/filter":           "IPv6 protection rule",
	"/ip/kid-control":                 "screen-time schedule",
	"/ip/kid-control/device":          "screen-time device",
	"/interface/wifi/channel":         "Wi-Fi radio setting",
	"/interface/wifi/security":        "Wi-Fi password",
	"/interface/wifi/datapath":        "Wi-Fi network placement",
	"/interface/wifi/configuration":   "Wi-Fi network",
	"/interface/wifi":                 "Wi-Fi radio",
	"/interface/wireguard":            "remote access",
	"/interface/wireguard/peers":      "remote-access device",
	"/ip/cloud":                       "remote address service",
	"/ip/service":                     "router service",
	"/ip/ssh":                         "remote command-line access setting",
	"/tool/mac-server":                "recovery access setting",
	"/tool/mac-server/mac-winbox":     "recovery access setting",
	"/ip/neighbor/discovery-settings": "network discovery setting",
	"/tool/bandwidth-server":          "speed-test service",
	"/ip/upnp":                        "automatic port opening",
	"/system/identity":                "router name",
	"/system/clock":                   "clock setting",
	"/system/ntp/client":              "time sync setting",
	"/user":                           "router account",
}

func phraseFor(menu string) string { return phrases[menu] }

// namePart is one property that names a row someone added outside Amberwall,
// with the word its value follows ("on", "to", "in"), or none.
type namePart struct{ word, prop string }

// addedNames says, for each menu Amberwall owns outright (render.Menu's
// Exclusive), and for the Wi-Fi interfaces, where a virtual AP on a radio
// Amberwall sets up is reported (render.Menu's ExclusiveUnder), which of a
// row's own properties name it when someone added it outside Amberwall, in
// the order a line reads them (launch-safety spec O4):
// "the port forward someone added outside Amberwall: TCP 25565 to
// 192.168.88.20". A row whose menu gives it a name is named by it. A row with
// no name is named by its comment, when someone wrote one, then by what it
// holds: its address or list, a NAT rule's protocol, port and target, a
// lease's address and MAC. describe_test.go fails when an Exclusive menu has
// no entry.
var addedNames = map[string][]namePart{
	"/interface/bridge":             {{"", "name"}},
	"/interface/bridge/port":        {{"", "comment"}, {"", "interface"}, {"on", "bridge"}},
	"/interface/vlan":               {{"", "name"}},
	"/interface/bridge/vlan":        {{"", "comment"}, {"", "vlan-ids"}, {"on", "bridge"}},
	"/interface/pppoe-client":       {{"", "name"}},
	"/interface/wireguard":          {{"", "name"}},
	"/interface/wireguard/peers":    {{"", "name"}, {"at", "allowed-address"}},
	"/interface/list/member":        {{"", "comment"}, {"", "interface"}, {"in", "list"}},
	"/ip/dhcp-client":               {{"", "comment"}, {"on", "interface"}},
	"/ip/address":                   {{"", "comment"}, {"", "address"}, {"on", "interface"}},
	"/ip/route":                     {{"", "comment"}, {"", "dst-address"}, {"through", "gateway"}},
	"/ipv6/dhcp-client":             {{"", "comment"}, {"on", "interface"}},
	"/ipv6/address":                 {{"", "comment"}, {"", "address"}, {"on", "interface"}},
	"/ip/pool":                      {{"", "name"}},
	"/ip/dhcp-server":               {{"", "name"}},
	"/ip/dhcp-server/network":       {{"", "comment"}, {"", "address"}},
	"/ip/dhcp-server/lease":         {{"", "comment"}, {"", "address"}, {"for", "mac-address"}},
	"/ip/dns/forwarders":            {{"", "name"}},
	"/ip/dns/adlist":                {{"", "comment"}, {"", "url"}},
	"/ip/dns/static":                {{"", "name"}, {"to", "address"}, {"to", "cname"}},
	"/ip/firewall/address-list":     {{"", "comment"}, {"", "address"}, {"in", "list"}},
	"/ipv6/firewall/address-list":   {{"", "comment"}, {"", "address"}, {"in", "list"}},
	"/ip/firewall/raw":              {{"", "comment"}, {"from list", "src-address-list"}, {"to list", "dst-address-list"}},
	"/ip/firewall/filter":           {{"", "comment"}, {"", "protocol"}, {"", "dst-port"}, {"from", "src-address"}, {"to", "dst-address"}},
	"/ip/firewall/nat":              {{"", "comment"}, {"", "protocol"}, {"", "dst-port"}, {"to", "to-addresses"}},
	"/ipv6/firewall/filter":         {{"", "comment"}, {"", "protocol"}, {"", "dst-port"}, {"from", "src-address"}},
	"/ip/kid-control":               {{"", "name"}},
	"/ip/kid-control/device":        {{"", "name"}, {"with", "mac-address"}},
	"/interface/wifi/channel":       {{"", "name"}},
	"/interface/wifi/security":      {{"", "name"}},
	"/interface/wifi/datapath":      {{"", "name"}},
	"/interface/wifi/configuration": {{"", "name"}, {"called", "ssid"}},
	"/interface/wifi":               {{"", "name"}, {"on radio", "master-interface"}},
}

// addedWords is how a review line and the drift list name a row someone added
// outside Amberwall on menu, from live, the row's own properties as its drift
// item carries them. what is what the row is, and named is what follows the
// sentence: a colon and the row's name from addedNames, or "" when it has none
// of them. A name, a comment and a Wi-Fi network's ssid are quoted, a protocol
// is upper case, and a property the row leaves empty is skipped. A NAT rule
// that sends traffic on to a device is a port forward. A row someone added on
// the Wi-Fi interfaces hangs off a radio: a virtual AP, which puts an
// extra Wi-Fi network on it, or now and then a station, a connection to
// someone else's.
func addedWords(menu string, live map[string]string) (what, named string) {
	what = phraseFor(menu)
	if menu == "/ip/firewall/nat" && live["action"] == "dst-nat" {
		what = "port forward"
	}
	if menu == "/interface/wifi" {
		what = "extra Wi-Fi network or connection"
	}
	var words []string
	for _, p := range addedNames[menu] {
		v := live[p.prop]
		if v == "" {
			continue
		}
		switch p.prop {
		case "name", "comment", "ssid":
			v = "'" + v + "'"
		case "protocol":
			v = strings.ToUpper(v)
		}
		if p.word != "" {
			v = p.word + " " + v
		}
		words = append(words, v)
	}
	if len(words) == 0 {
		return what, ""
	}
	return what, ": " + strings.Join(words, " ")
}

// addedRef is the ref Diff gives the removal of the row an untagged drift item
// reports (refOfLive): its name on a menu that names rows, its fingerprint
// otherwise.
func addedRef(d DriftItem) string {
	if d.Name != "" {
		return Ref{Kind: RefName, Value: d.Name}.String()
	}
	return Ref{Kind: RefAnon, Value: d.Fingerprint}.String()
}

// fixedNames maps an aw: key whose household phrase is FIXED: Amberwall's own
// rows, which nothing in the intent document names. They are the firewall
// rules of both address families, the internet connection's rows, the
// network groups and the internal switch, remote access's own rows,
// Amberwall's router account, the name lookup provider, the safe-search and
// Private Relay entries, and the radio bands (fix round 1, item 2; Task 7 fix
// round 1; M5c spec §4.7). label returns the value verbatim, with no phrase
// around it, which is what a band wants: "the 2.4 GHz radio", not "Wi-Fi radio
// setting '…'". A key built from the household's data (a threat list's rule, a
// reserved IPv6 range, a pause) is worded by namer.keyed instead, and no key
// reaches a review line either way.
var fixedNames = map[string]string{
	"wifi:ch:2g":                   "the 2.4 GHz radio",
	"wifi:ch:5g":                   "the 5 GHz radio",
	"wifi:radio:2g":                "the 2.4 GHz radio",
	"wifi:radio:5g":                "the 5 GHz radio",
	"wifi:idle:2g":                 "the 2.4 GHz radio's idle setting",
	"wifi:idle:5g":                 "the 5 GHz radio's idle setting",
	"fw:mgmt:host":                 "Amberwall's management address",
	"fw:in:mgmt":                   "allow home network management access rule",
	"fw:in:mgmt-wan":               "allow remote management access rule",
	"fw:in:established":            "allow replies to the router rule",
	"fw:in:invalid":                "drop broken connections to the router rule",
	"fw:in:icmp":                   "allow network diagnostics rule",
	"fw:in:lan":                    "allow home network access to the router rule",
	"fw:in:vpn":                    "allow remote access to the router rule",
	"fw:in:guest-udp":              "allow guest devices basic services rule",
	"fw:in:guest-tcp":              "allow guest devices basic services rule",
	"fw:in:wireguard":              "allow incoming remote-access connections rule",
	"fw:in:drop":                   "block unwanted Internet traffic rule",
	"fw:fwd:fasttrack":             "speed up known connections rule",
	"fw:fwd:established":           "allow ongoing connections rule",
	"fw:fwd:invalid":               "drop broken connections rule",
	"fw:fwd:wan-nodstnat":          "block direct Internet access attempts rule",
	"fw:fwd:psd":                   "detect port scans rule",
	"fw:fwd:block-dot":             "block encrypted DNS bypass rule",
	"fw:fwd:block-doh":             "block encrypted DNS bypass rule",
	"fw:fwd:guest-isolation":       "guest network isolation rule",
	"fw6:fwd:bad-hop":              "drop expiring IPv6 diagnostics rule",
	"fw:nat:masquerade":            "Internet sharing rule",
	"fw:nat:dns-udp":               "force local DNS rule",
	"fw:nat:dns-tcp":               "force local DNS rule",
	"dns:relay:mask.icloud.com":    "iCloud Private Relay block (mask.icloud.com)",
	"dns:relay:mask-h2.icloud.com": "iCloud Private Relay block (mask-h2.icloud.com)",
	"fw6:in:established":           "allow IPv6 replies to the router rule",
	"fw6:in:invalid":               "drop broken IPv6 connections to the router rule",
	"fw6:in:icmpv6":                "allow IPv6 network diagnostics to the router rule",
	"fw6:in:traceroute":            "allow IPv6 route tracing to the router rule",
	"fw6:in:dhcpv6":                "allow the provider's IPv6 address setup rule",
	"fw6:in:lan":                   "allow home network access to the router over IPv6 rule",
	"fw6:in:guest-dns-udp":         "allow guest devices name lookups over IPv6 rule",
	"fw6:in:guest-dns-tcp":         "allow guest devices name lookups over IPv6 rule",
	"fw6:in:drop":                  "block unwanted IPv6 traffic to the router rule",
	"fw6:fwd:established":          "allow ongoing IPv6 connections rule",
	"fw6:fwd:invalid":              "drop broken IPv6 connections rule",
	"fw6:fwd:bad-src":              "drop traffic from reserved IPv6 addresses rule",
	"fw6:fwd:bad-dst":              "drop traffic to reserved IPv6 addresses rule",
	"fw6:fwd:block-dot":            "block encrypted DNS bypass over IPv6 rule",
	"fw6:fwd:block-doh":            "block encrypted DNS bypass over IPv6 rule",
	"fw6:fwd:icmpv6":               "allow IPv6 network diagnostics rule",
	"fw6:fwd:traceroute":           "allow IPv6 route tracing rule",
	"fw6:fwd:guest-isolation":      "guest network isolation over IPv6 rule",
	"fw6:fwd:wan-drop":             "block unwanted incoming IPv6 traffic rule",
	"wan:dhcp-client":              "the internet address setup",
	"wan:pppoe":                    "the internet dial-up connection",
	"wan:route":                    "the internet route",
	"wan:address":                  "the router's internet address",
	"wan:dhcpv6-client":            "the IPv6 internet address setup",
	"net:bridge":                   "the internal switch",
	"net:list:wan":                 "the Internet network group",
	"net:list:lan":                 "the home network group",
	"net:list:guest":               "the guest network group",
	"net:list:vpn":                 "the remote-access network group",
	"vpn:wg":                       "remote access",
	"vpn:address":                  "the router's remote-access address",
	"vpn:clients":                  "the remote-access address range",
	"user:amberwall":               "Amberwall's router account",
	"dns:forwarder:upstream":       "the name lookup provider",
	"dns:safesearch:google":        "safe search for Google (www.google.com)",
	"dns:safesearch:youtube-1":     "safe search for YouTube (www.youtube.com)",
	"dns:safesearch:youtube-2":     "safe search for YouTube (m.youtube.com)",
	"dns:safesearch:youtube-3":     "safe search for YouTube (youtubei.googleapis.com)",
	"dns:safesearch:youtube-4":     "safe search for YouTube (youtube.googleapis.com)",
	"dns:safesearch:youtube-5":     "safe search for YouTube (www.youtube-nocookie.com)",
	"dns:safesearch:bing":          "safe search for Bing (www.bing.com)",
	"dns:safesearch:ddg":           "safe search for DuckDuckGo (duckduckgo.com)",
}

// namer resolves an aw: key to the human name the user typed, so a line reads
// "Wi-Fi network 'Home'" and not "wifi:cfg:home:5g". leftOnRouter is set
// while it names a row left on the router that no saved settings have
// (WhyLeftOnRouter), whose sentence says so itself.
type namer struct {
	doc          *intent.Document
	leftOnRouter bool
}

// label names the row ref identifies on menu, in the household's words (M5c
// spec §4.7). A settings row is its phrase. A row the router names keeps its
// own name, unless the name carries Amberwall's marker: a Kid-Control row is
// named after the household's device. A row with neither is one someone added
// outside Amberwall. An Amberwall row is its fixed name, its keyed wording, or
// the phrase and the name the household gave the thing it was rendered from.
// A row whose thing the settings no longer have says so, and no branch
// returns the key.
func (n namer) label(menu, ref string) string {
	phrase := phraseFor(menu)
	if phrase == "" {
		phrase = strings.TrimPrefix(menu, "/")
	}
	kind, value, _ := strings.Cut(ref, ":")
	switch RefKind(kind) {
	case RefSingleton:
		return phrase
	case RefName:
		m, ok := render.MenuFor(menu)
		if !ok || m.OwnedBy == nil {
			return fmt.Sprintf("%s '%s'", phrase, value)
		}
		// A Kid-Control row the plan touches is Amberwall's own, and its name
		// carries the device's key (rowName), so it reads as the device, or
		// says the device is gone, like any other row.
		if device := n.name("dev:" + strings.TrimPrefix(value, m.OwnedBy.Prefix)); device != "" {
			return fmt.Sprintf("%s '%s'", phrase, device)
		}
		if n.unnamedDevice("dev:" + strings.TrimPrefix(value, m.OwnedBy.Prefix)) {
			return phrase + " for " + unnamedDeviceWords
		}
		return n.gone(phrase)
	case RefAnon:
		return "the " + phrase + " someone added outside Amberwall"
	}
	key := strings.TrimPrefix(ref, string(RefAW)+":")
	if fixed := fixedNames[key]; fixed != "" {
		return fixed
	}
	if keyed := n.keyed(phrase, key); keyed != "" {
		return keyed
	}
	if name := n.name(key); name != "" {
		return fmt.Sprintf("%s '%s'", phrase, name)
	}
	if n.unnamedDevice(key) {
		return phrase + " for " + unnamedDeviceWords
	}
	return n.gone(phrase)
}

// unnamedDeviceWords is how a line names a device the household has not
// named (bench 2026-09-27 finding 40b).
const unnamedDeviceWords = "a device you haven't named"

// unnamedDevice reports whether key is a device's row and the settings have
// that device without a name: a device promoted from a sighting keeps the
// empty name the household never gave it (bench 2026-09-27 finding 40b). The
// settings have it, so none of its rows reads as gone. It looks the device up
// as namer.name does, from a "dev:" key alone: a screen-time row carries no
// aw: key, and label hands its device over as "dev:<key>".
func (n namer) unnamedDevice(key string) bool {
	if n.doc == nil {
		return false
	}
	parts := strings.Split(key, ":")
	if parts[0] != "dev" {
		return false
	}
	for _, p := range parts[1:] {
		if dev := n.doc.Device(p); dev != nil {
			return dev.Name == ""
		}
	}
	return false
}

// gone is the label of a row whose thing the settings no longer have: a
// removal is the one line that meets it, and it says what goes rather than the
// key the row was tagged with. A row left on the router reads "a <what>"
// instead, because its sentence already says it is not in your settings (M5c
// spec §4.7, B3).
func (n namer) gone(what string) string {
	if n.leftOnRouter {
		return article(what) + " " + what
	}
	return "the " + what + " no longer in your settings"
}

// keyed words the Amberwall rows whose key carries more than the one name
// namer.name finds (render/*.go's b.add keys): a Wi-Fi network's band, a
// radio's extra network, a network's port, a network group's member, a name
// lookup row's domain, a blocklist, a threat list's rule, a reserved IPv6
// range, a place the router may be managed from and a device's pause. Returns
// "" for any other key.
func (n namer) keyed(phrase, key string) string {
	parts := strings.Split(key, ":")
	switch {
	case len(parts) == 4 && parts[0] == "wifi" && parts[1] == "cfg":
		band := bandWords(parts[3])
		if ssid := n.ssid(parts[2]); ssid != "" {
			return fmt.Sprintf("%s '%s' on %s", phrase, ssid, band)
		}
		return n.gone(phrase + " on " + band)
	case len(parts) == 4 && parts[0] == "wifi" && parts[1] == "if":
		band := bandWords(parts[3])
		if ssid := n.ssid(parts[2]); ssid != "" {
			return fmt.Sprintf("the %s radio's extra network '%s'", band, ssid)
		}
		return n.gone(band + " radio's extra network")
	case len(parts) == 4 && parts[0] == "net" && parts[2] == "port":
		return phrase + " " + parts[3] + " on " + n.networkWords(parts[1])
	case len(parts) == 4 && parts[0] == "net" && parts[1] == "member":
		return phrase + " for " + n.interfaceWords(parts[3])
	case len(parts) == 3 && parts[0] == "dns" && parts[1] == "block":
		return "blocked name '" + parts[2] + "'"
	case len(parts) == 3 && parts[0] == "dns" && parts[1] == "allow":
		return "allowed name '" + parts[2] + "'"
	case len(parts) == 3 && parts[0] == "dns" && parts[1] == "local":
		return "local name '" + parts[2] + "'"
	case len(parts) == 3 && parts[0] == "dns" && parts[1] == "adlist":
		// A curated list reads as the Protect screen names it. The key of a
		// list the household added was slugged from the name they typed, and
		// the screen shows it as that name (decision P24).
		if e, ok := feeds.Curated(parts[2]); ok {
			return "blocklist '" + e.Name + "'"
		}
		return "blocklist '" + parts[2] + "'"
	case len(parts) == 4 && parts[0] == "fw" && parts[1] == "raw" && (parts[2] == "threat-src" || parts[2] == "threat-dst"):
		way := "from"
		if parts[2] == "threat-dst" {
			way = "to"
		}
		return "block traffic " + way + " " + threatWords(parts[3]) + " addresses rule"
	case len(parts) == 3 && parts[0] == "fw6" && parts[1] == "bad":
		return "reserved IPv6 range " + parts[2]
	case len(parts) == 4 && parts[0] == "fw" && parts[1] == "mgmt" && parts[2] == "source":
		return "management access from " + parts[3]
	case len(parts) == 2 && parts[0] == "pause":
		if name := n.name("dev:" + parts[1]); name != "" {
			return "the pause on '" + name + "'"
		}
		if n.unnamedDevice("dev:" + parts[1]) {
			return "the pause on " + unnamedDeviceWords
		}
		return n.gone("pause")
	}
	return ""
}

// bandWords is a band as the Wi-Fi screens write it (RadioForm.tsx's
// bandLabel).
func bandWords(band string) string {
	switch band {
	case "2g":
		return "2.4 GHz"
	case "5g":
		return "5 GHz"
	}
	return band
}

// threatWords is a threat list as the Protect screen names it.
func threatWords(key string) string {
	if e, ok := feeds.Curated(key); ok {
		return e.Name
	}
	return "a threat list's"
}

// ssid is the name of the Wi-Fi network keyed key, or "".
func (n namer) ssid(key string) string {
	if n.doc == nil {
		return ""
	}
	for i := range n.doc.Wifi.SSIDs {
		if n.doc.Wifi.SSIDs[i].Key == key {
			return n.doc.Wifi.SSIDs[i].Name
		}
	}
	return ""
}

// networkWords names the network keyed key, quoted, or says the settings no
// longer have it.
func (n namer) networkWords(key string) string {
	if n.doc != nil {
		if net := n.doc.Network(key); net != nil {
			return "'" + net.Name + "'"
		}
	}
	return n.gone("network")
}

// networkOn names, quoted, the network whose interface the renderer calls
// iface. Returns "" for any other interface.
func (n namer) networkOn(iface string) string {
	if n.doc == nil {
		return ""
	}
	for i := range n.doc.Networks {
		if net := &n.doc.Networks[i]; interfaceOf(net) == iface {
			return "'" + net.Name + "'"
		}
	}
	return ""
}

// interfaceOf is the interface the renderer gives a network: the internal
// switch for the main network, vlan-<key> for any other (render/builder.go's
// networkInterface, which is not exported).
func interfaceOf(net *intent.Network) string {
	if net.Kind == "main" {
		return "bridge"
	}
	return "vlan-" + net.Key
}

// interfaceNames names the interfaces the renderer makes that belong to no
// network: the internal switch, the dial-up connection and remote access
// (render/network.go, render/vpn.go).
var interfaceNames = map[string]string{
	"bridge":     "the internal switch",
	"pppoe-wan":  "the internet dial-up connection",
	"wireguard1": "remote access",
}

// interfaceWords names an interface a network group holds: its network, the
// renderer's own interface, or the port itself.
func (n namer) interfaceWords(iface string) string {
	if net := n.networkOn(iface); net != "" {
		return net
	}
	if strings.HasPrefix(iface, "vlan-") {
		return n.gone("network")
	}
	if name, ok := interfaceNames[iface]; ok {
		return name
	}
	return iface
}

// name maps an aw: key onto the intent object it was rendered from. The
// key's namespace (its first segment, e.g. "wifi" or "net" — see the b.add
// call sites in internal/render/*.go) picks which collection to search, and
// only that one: a network and its Wi-Fi network routinely share one key
// (hap-ax3-home.yaml's guest network and guest SSID are both keyed "guest"),
// so searching every collection for every segment — the first cut of this
// function — would name a DHCP change after the SSID whenever a household's
// guest Wi-Fi and guest network happened to share a key. Namespaces with no
// user-named object (fw:, fw6:, dns: builtins, wan:, user:) are fixedNames'
// and keyed's; a key none of the three resolves is a row whose thing the
// settings no longer have, and label says so.
func (n namer) name(key string) string {
	if n.doc == nil {
		return ""
	}
	parts := strings.Split(key, ":")
	if len(parts) == 0 {
		return ""
	}
	rest := parts[1:]
	switch parts[0] {
	case "wifi":
		for _, p := range rest {
			for i := range n.doc.Wifi.SSIDs {
				if n.doc.Wifi.SSIDs[i].Key == p {
					return n.doc.Wifi.SSIDs[i].Name
				}
			}
		}
	case "net":
		for _, p := range rest {
			if net := n.doc.Network(p); net != nil {
				return net.Name
			}
		}
	case "dev", "kc":
		for _, p := range rest {
			if dev := n.doc.Device(p); dev != nil {
				return dev.Name
			}
		}
	case "rule":
		for _, p := range rest {
			for i := range n.doc.Rules {
				if n.doc.Rules[i].Key == p {
					return n.doc.Rules[i].Name
				}
			}
		}
	case "vpn":
		for _, p := range rest {
			for i := range n.doc.VPN.WireGuard.Peers {
				if n.doc.VPN.WireGuard.Peers[i].Key == p {
					return n.doc.VPN.WireGuard.Peers[i].Name
				}
			}
		}
	}
	return ""
}

// rowName is the name a drifted row with no aw: key is shown under, on a menu
// whose rows carry an Amberwall marker: /ip/kid-control names its rows
// "aw-kc-<device key>", and /ip/kid-control/device names them that same bare key
// with the marker on `user` instead. Either way the key behind the name resolves
// through the same namer every other device-scoped line uses, so the household
// reads "Kids iPad"; a document that does not know the device shows the bare key,
// and the marker itself never reaches a sentence (fix rounds 1 and 2). Every
// other menu's row name is the household's own and passes through untouched:
// /ip/service keeps saying "telnet".
func (n namer) rowName(menu, name string) string {
	m, ok := render.MenuFor(menu)
	if !ok || m.OwnedBy == nil {
		return name
	}
	key := strings.TrimPrefix(name, m.OwnedBy.Prefix)
	if device := n.name("dev:" + key); device != "" {
		return device
	}
	return key
}

func sortedProps(props map[string]string) string {
	keys := make([]string, 0, len(props))
	for k := range props {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+maskProp(k, props[k]))
	}
	return strings.Join(parts, " ")
}

// maskedValue masks value when key names a secret property (password,
// passphrase, private-key, preshared-key), and returns it unchanged
// otherwise. It defers to maskProp — diff.go's key-level source of truth for
// which property names are secret, applied before any text is assembled
// (I2, whole-branch review) — rather than a synthetic "key=value" round-trip
// through the free-text MaskSecrets regex, which only ever masked up to the
// first space in a value.
func maskedValue(key, value string) string {
	return maskProp(key, value)
}

// clearedPhrases says, in the household's words, what a property means once
// it is cleared (render.NotSet, M5b spec §3.8). Every Unsettable property of
// every managed menu has one; TestEveryUnsettablePropertyHasAHouseholdPhrase
// holds that as the table grows.
var clearedPhrases = map[string]string{
	"dst-address":       "any address",
	"dst-address-list":  "any address",
	"dst-port":          "any port",
	"forward-to":        "nowhere",
	"in-interface-list": "any network",
	"protocol":          "any protocol",
	"src-address-list":  "every device",
	"time":              "at any time",
	"tx-power":          "automatic power",
	"vlan-id":           "the main network",
}

// valueWords is how a value reads in a sentence: a cleared property as its
// phrase, an empty value as "none", a secret masked, and anything else as it
// is. The review never shows the marker, a "!" or an empty value.
func valueWords(menu, prop, value string) string {
	switch value {
	case render.NotSet:
		if prop == "frequency" {
			return channelName("auto")
		}
		return clearedPhrases[prop]
	case "":
		// A clear reads as "" in a drift report (DriftItem.Want never
		// carries the marker), so an Unsettable property's empty value is
		// its clear; any other empty value is an off value.
		if m, ok := render.MenuFor(menu); ok && m.IsUnsettable(prop) {
			return valueWords(menu, prop, render.NotSet)
		}
		return "none"
	default:
		return maskedValue(prop, value)
	}
}

// hiddenWords phrases hide-ssid for a household: the one wording renameText
// and namedSummary share.
func hiddenWords(v string) string {
	if v == "yes" {
		return "the network is now hidden"
	}
	return "the network is visible again"
}

// liveWantPairs phrases a changed drift item's detail as "key: live → want"
// pairs, sorted by key. Live and Want share exactly the same key set for a
// DriftChanged item (Diff records only the properties that actually differ,
// for both maps at once), so ranging over one and indexing the other is safe.
func liveWantPairs(menu string, live, want map[string]string) string {
	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+": "+valueWords(menu, k, live[k])+" → "+valueWords(menu, k, want[k]))
	}
	return strings.Join(parts, ", ")
}

// driftNow says what a row someone edited on the router is now, in the
// review's own words (changeSummary) applied to the router's values of the
// properties that differ: the keys liveWantPairs reports (bench 2026-09-27
// finding 40d). Nothing is put back until the household presses re-assert, so
// a property only a hand edit changes (putBack) goes unsaid, and a row's
// switch reads as the state it is in, never as the review's "turn on". A
// cleared value reads as its clear, and a name, a lease time, a country or a
// security type someone emptied reads as no longer set. Returns "" when
// nothing is left to say.
func driftNow(d DriftItem, n namer) string {
	ref := string(RefAW) + ":" + d.Key
	m, _ := render.MenuFor(d.Menu)
	live := make(map[string]string, len(d.Want))
	for k := range d.Want {
		if putBack(d.Menu, ref, k) {
			continue
		}
		v := d.Live[k]
		if v == "" && m.IsUnsettable(k) {
			v = render.NotSet
		}
		live[k] = v
	}
	var now []string
	if v, ok := live["disabled"]; ok {
		delete(live, "disabled")
		if v == "yes" {
			now = append(now, "it is now switched off")
		} else {
			now = append(now, "it is now switched on")
		}
	}
	// The remote address service's switch is ddns-enabled, and the review's
	// words for it are an instruction (namedSummary's /ip/cloud case: "turn
	// on", "turn off"). A drift line says the state it is in: on only as
	// "yes", off otherwise, as Amberwall writes off "auto" (finding 44).
	if v, ok := live["ddns-enabled"]; ok {
		delete(live, "ddns-enabled")
		if v == "yes" {
			now = append(now, "it is now switched on")
		} else {
			now = append(now, "it is now switched off")
		}
	}
	if v, ok := live["ssid"]; ok {
		delete(live, "ssid")
		if v == "" {
			now = append(now, "its name is no longer set")
		} else {
			now = append(now, "it is now called '"+v+"'")
		}
	}
	if words := changeSummary(Op{Kind: OpSet, Menu: d.Menu, Ref: ref, Props: live}, n); words != "" {
		now = append(now, words)
	}
	return strings.Join(now, ", ")
}

// Describe turns a plan into the preview the user reads. A removal of a row
// someone added outside Amberwall is named from the row's drift item, which
// the plan carries beside it (launch-safety spec O4).
func Describe(p Plan, doc *intent.Document) []Line {
	n := namer{doc: doc}
	added := map[string]DriftItem{} // menu and ref of each row someone added → its drift item
	for _, d := range p.Drift {
		if d.Kind == DriftUntagged {
			added[d.Menu+" "+addedRef(d)] = d
		}
	}
	var out []Line
	for _, op := range p.Ops {
		label := n.label(op.Menu, op.Ref)
		var text string
		switch op.Kind {
		case OpAdd:
			text = "Add " + label
			if op.Why == WhyRemovedByHand {
				text = "Put back " + label + ", which was removed on the router by hand"
			}
		case OpSet:
			if op.Menu == "/system/logging/action" {
				text = "Send the router's log to Amberwall at " + op.Props["remote"] + ", port " + op.Props["remote-port"]
			} else if op.Why == WhyTakenOver {
				text = "Take over " + label + ", which someone added on the router by hand"
				switch op.Props["disabled"] {
				case "no":
					text += ", and switch it on"
				case "yes":
					text += ", and switch it off"
				}
			} else if rename := renameText(op, n); rename != "" {
				text = rename
			} else if radio := radioText(op, n); radio != "" {
				text = radio
			} else if toggle := wifiToggleText(op, doc); toggle != "" {
				text = toggle
			} else if putsBack(op) {
				text = "Put back " + label + " as your settings have it"
			} else {
				text = "Change " + label
				if summary := changeSummary(op, n); summary != "" {
					text += ": " + summary
				}
			}
		case OpRemove:
			text = "Remove " + label
			switch op.Why {
			case WhyLeftOnRouter:
				left := namer{doc: doc, leftOnRouter: true}
				text = "Remove " + left.label(op.Menu, op.Ref) + ", left on the router and not in your settings"
			case WhySecondCopy:
				text = "Remove a second copy of " + label
			}
			if d, ok := added[op.Menu+" "+op.Ref]; ok {
				what, named := addedWords(d.Menu, d.Live)
				text = "Remove the " + what + " someone added outside Amberwall" + named
			}
		case OpMove:
			text = "Move " + label + " before " + n.label(op.Menu, op.BeforeRef)
		case OpCommand:
			// A command op only ever reaches here through a maintenance fix,
			// which supplies its own summary (draftPlan.summary) precisely
			// because the describer has no household phrase for these menus.
			// This is the fallback, and it exists so the line is never blank.
			text = "Ask the router to run " + strings.TrimPrefix(op.Menu, "/")
		}
		if own := amberwallLeaseText(op, doc); own != "" {
			text = own
		}
		out = append(out, Line{Text: text, Detail: op.Line(), Kind: string(op.Kind)})
	}
	for _, d := range p.Drift {
		var text string
		label := n.label(d.Menu, string(RefAW)+":"+d.Key)
		if m, ok := render.MenuFor(d.Menu); ok && m.Identity == render.Singleton {
			// A Singleton menu's row is that menu's one settings object: it has
			// no aw: key and no name property at all, so its label is the phrase
			// alone ("clock setting was edited outside Amberwall"), never the
			// empty parentheses a bare empty key renders as (fix round 2,
			// minor 1).
			label = n.label(d.Menu, string(RefSingleton))
		} else if d.Key == "" && d.Name != "" {
			// A row identified by a name property rather than by an aw: key has
			// no key for the label to resolve either, so its own name stands in
			// (D24) — after rowName has traded a menu's own marker for the
			// household's word: "screen-time schedule 'Kids iPad' was edited
			// outside Amberwall", never the "aw-kc-kids-ipad" it is called.
			label = phraseFor(d.Menu) + " '" + n.rowName(d.Menu, d.Name) + "'"
		}
		switch d.Kind {
		case DriftUntagged:
			what, named := addedWords(d.Menu, d.Live)
			text = "Someone added " + article(what) + " " + what + " outside Amberwall" + named
		case DriftChanged:
			text = label + " was edited outside Amberwall"
			if now := driftNow(d, n); now != "" {
				text += ": " + now
			}
		case DriftMissing:
			text = label + " is missing from the router"
		case DriftOrder:
			text = phraseFor(d.Menu) + "s are in a different order on the router"
		}
		if d.Ignored {
			text += " (ignored)"
		}
		detail := d.Menu + " " + string(d.Kind)
		if d.Kind == DriftChanged {
			if pairs := liveWantPairs(d.Menu, d.Live, d.Want); pairs != "" {
				detail += " " + pairs
			}
		} else if props := sortedProps(d.Live); props != "" {
			detail += " " + props
		}
		out = append(out, Line{Text: text, Detail: detail, Kind: string(d.Kind)})
	}
	return out
}

// amberwallLeaseText is the line for the fixed address of the computer
// running Amberwall, the device intent.AmberwallDevice, which the take-over
// offers to move with that computer: the address the computer keeps and the
// hardware address it keeps it by, from doc, or that it keeps none. It is ""
// for any other op, for a fixed address put back or left on the router (an
// op with a Why, or a set of only what a hand edit changes: putsBack), and
// for an add or a change doc holds no such device for.
func amberwallLeaseText(op Op, doc *intent.Document) string {
	if op.Ref != "aw:dev:"+intent.AmberwallDevice+":lease" || op.Why != "" || putsBack(op) {
		return ""
	}
	if op.Kind == OpRemove {
		return "Remove the fixed address of the computer running Amberwall"
	}
	if doc == nil {
		return ""
	}
	d := doc.Device(intent.AmberwallDevice)
	if d == nil {
		return ""
	}
	return "Give the computer running Amberwall the fixed address " + d.ReservedIP + " (hardware address " + d.MAC + ")"
}

// renameText phrases a Wi-Fi SSID rename as its own sentence — "Rename Wi-Fi
// network 'old' to 'new' on 5 GHz — devices on 'old' will need to reconnect",
// with the band the row's key names — rather than through Describe's usual
// "Change <label>: <summary>" shape. label alone can only ever carry the *new*
// name (namer resolves the document Describe was handed, which already has
// the rename applied), so a sentence that needs both names reads better built
// whole here than patched onto a label afterwards — "Change Wi-Fi network
// 'Home 2': rename to 'Home 2' — devices on 'MyHome' will need to reconnect"
// stutters on the new name. Returns "" for any op that is not this specific
// rename, and for a radio's idle setting, whose placeholder name is no
// network's: putting it back is a put-back (putBack), not a rename (PW-40).
//
// Wave D review: the rename no longer claims the Op whole — the guard is on
// the ssid property alone, so a household that renames and hides in one
// save (SSIDForm saves name and hidden together) read only the rename while
// the visibility change sat silently absent from the surface being approved.
// The remaining properties follow the sentence, with hide-ssid phrased (a
// household recognises "the network is now hidden"; "hide-ssid → yes" is
// the router's word) and anything else as changeSummary words it.
func renameText(op Op, n namer) string {
	if op.Menu != "/interface/wifi/configuration" || idleSetting(op.Ref) {
		return ""
	}
	ssid, ok := op.Props["ssid"]
	if !ok {
		return ""
	}
	// op.Prev carries the live "ssid" value the differ read before this
	// change: the intent document Describe was handed already has the *new*
	// name applied (that is what produced this op), so it is the only place
	// the old broadcast name still exists (see Op.Prev's doc comment in
	// diff.go). Falling back to the current name is a last resort for a row
	// the read never saw (e.g. a synthetic plan built outside Diff): still
	// correct today, never a leaked secret.
	old := op.Prev["ssid"]
	if old == "" {
		old = n.name(strings.TrimPrefix(op.Ref, string(RefAW)+":"))
	}
	// A network on both bands is a row for each band, and each row is its
	// own line: the band tells the two apart (bench 2026-09-27 finding 40c).
	on := ""
	if parts := strings.Split(strings.TrimPrefix(op.Ref, string(RefAW)+":"), ":"); len(parts) == 4 && parts[0] == "wifi" && parts[1] == "cfg" {
		on = " on " + bandWords(parts[3])
	}
	sentence := fmt.Sprintf("Rename %s '%s' to '%s'%s — devices on '%s' will need to reconnect", phraseFor(op.Menu), old, ssid, on, old)
	rest := map[string]string{}
	for k, v := range op.Props {
		if k != "ssid" {
			rest[k] = v
		}
	}
	if hidden, ok := rest["hide-ssid"]; ok {
		delete(rest, "hide-ssid")
		sentence += "; " + hiddenWords(hidden)
	}
	if more := changeSummary(Op{Menu: op.Menu, Props: rest}, n); more != "" {
		sentence += "; " + more
	}
	return sentence
}

// wifiInterfaceRef parses a /interface/wifi object's aw: key (render/wifi.go)
// and reports the SSID key and band it names: "wifi:if:<ssid key>:<band>" for
// a virtual interface, and "wifi:radio:<band>" for a physical radio, whose
// SSID key is empty. ok is false for any other shape.
func wifiInterfaceRef(ref string) (ssidKey, band string, ok bool) {
	key := strings.TrimPrefix(ref, string(RefAW)+":")
	parts := strings.Split(key, ":")
	switch {
	case len(parts) == 4 && parts[0] == "wifi" && parts[1] == "if":
		return parts[2], parts[3], true
	case len(parts) == 3 && parts[0] == "wifi" && parts[1] == "radio":
		return "", parts[2], true
	}
	return "", "", false
}

// radioText phrases a set on a physical radio's row (M5b spec §5.7) the way a
// household thinks of the radio: it is switched off or on, it now carries a
// network, or Amberwall relabels it, which is the new tag the first apply
// after an upgrade writes and nothing on the air notices. Returns "" for any
// other op, and for a set it cannot say whole: a property besides comment,
// configuration and disabled, or a configuration the document does not name.
// Describe's pairs then show every property.
func radioText(op Op, n namer) string {
	if op.Menu != "/interface/wifi" {
		return ""
	}
	ssidKey, band, ok := wifiInterfaceRef(op.Ref)
	if !ok || ssidKey != "" {
		return ""
	}
	for k := range op.Props {
		if k != "comment" && k != "configuration" && k != "disabled" {
			return ""
		}
	}
	var carries string
	if cfg, ok := op.Props["configuration"]; ok {
		if carries = radioCarries(n.doc, band, cfg); carries == "" {
			return ""
		}
	}
	radio := n.label(op.Menu, op.Ref)
	_, relabel := op.Props["comment"]
	var s string
	if d, ok := op.Props["disabled"]; ok {
		verb := "on"
		if d == "yes" {
			verb = "off"
		}
		s = "Switch " + verb + " " + radio
		if carries != "" {
			s += ", which now carries " + carries
		}
	} else if carries != "" {
		s = upperFirst(radio) + " now carries " + carries
	} else if relabel {
		return "Amberwall relabels " + radio + " — nothing on the air changes"
	}
	if relabel {
		s += "; Amberwall relabels it too"
	}
	return s
}

// radioCarries names what a radio's configuration puts on the air: the network
// it belongs to, quoted, or no Wi-Fi network for the band's idle
// configuration. Returns "" for a configuration the document does not name.
func radioCarries(doc *intent.Document, band, cfg string) string {
	if cfg == render.IdleConfigName(band) {
		return "no Wi-Fi network"
	}
	if doc == nil {
		return ""
	}
	for _, s := range doc.Wifi.SSIDs {
		if render.WifiConfigName(s.Key, band) == cfg {
			return "'" + s.Name + "'"
		}
	}
	return ""
}

// wifiToggleText phrases a lone enable/disable change on a virtual interface
// as "Switch off/on the Wi-Fi network 'X'" — the phrasing a parent actually
// recognises (Task 16 fix round 1, item 3). Every wifi:if: ref is a virtual
// interface (M5b spec §5.3). A radio's row, wifi:radio:<band>, names no
// network, so no network is found for it here: radioText phrases it. Returns
// "" for anything else.
func wifiToggleText(op Op, doc *intent.Document) string {
	if op.Menu != "/interface/wifi" || doc == nil {
		return ""
	}
	d, ok := op.Props["disabled"]
	if !ok || len(op.Props) != 1 {
		return ""
	}
	ssidKey, band, ok := wifiInterfaceRef(op.Ref)
	if !ok {
		return ""
	}
	var ssid *intent.SSID
	for i := range doc.Wifi.SSIDs {
		if doc.Wifi.SSIDs[i].Key == ssidKey && hasWifiBand(doc.Wifi.SSIDs[i].Bands, band) {
			ssid = &doc.Wifi.SSIDs[i]
			break
		}
	}
	if ssid == nil {
		return "" // not a network that carries this band
	}
	verb := "on"
	if d == "yes" {
		verb = "off"
	}
	return fmt.Sprintf("Switch %s the Wi-Fi network '%s'", verb, ssid.Name)
}

// changeSummary phrases the specific properties a set changes, for every
// OpSet except the Wi-Fi rename renameText already handles whole. Named
// cases come first because they are the ones a household actually
// recognises; the fallback covers everything else as "name → value" pairs,
// sorted by name and masked, so at minimum the reader sees what actually
// changed rather than just which property did (fix round 1, item 2).
// Wave D item 5: the named cases used to return early, so a set carrying a
// second property said only the named one — a two-property radio change
// read "now on channel 36" and the width change was silently absent from
// the review surface, and that surface is the branch's whole safety story:
// a household approves what it reads. The named phrasing now leads and
// every remaining property follows as a sorted, masked pair. An empty
// return means the label alone already says it all — Describe then skips
// the ": summary" suffix rather than restate the label back at the reader
// (a password change is the one case a bare label already fully explains:
// "Change Wi-Fi password 'Home'" needs no "new Wi-Fi password" tacked on —
// and it says so only while the passphrase is alone on the set). A property
// only a hand edit changes (putBack) is never a pair: the summary ends by
// saying the rest is put back as your settings have it (PW-40).
func changeSummary(op Op, n namer) string {
	if len(op.Props) == 1 && op.Menu == "/interface/wifi/security" {
		if _, ok := op.Props["passphrase"]; ok {
			return ""
		}
	}
	named, rest := namedSummary(op, n)
	back := false
	for k := range rest {
		if putBack(op.Menu, op.Ref, k) {
			delete(rest, k)
			back = true
		}
	}
	pairs := n.sortedPairs(op.Menu, rest)
	var summary string
	switch {
	case named == "":
		summary = pairs
	case len(rest) == 0:
		summary = named
	default:
		summary = named + ", " + pairs
	}
	if !back {
		return summary
	}
	if summary != "" {
		summary += "; "
	}
	return summary + "the rest is put back as your settings have it"
}

// putBackProps are, by menu and property, what the renderer writes from a
// row's own key or from the router model, and never from the household's
// settings: the names Amberwall gives its rows; the internal switch a port,
// a network's tagging or a Wi-Fi network's placement sits on; the interface
// a network's own rows sit on; a Wi-Fi network's radio setting, password
// profile, placement and mode; a radio's extra network's radio and network;
// a radio setting's band; a Wi-Fi password's roaming and quick-connect
// settings; a fixed address's handout; a rule's log prefix; a screen-time
// device's marker; and the certificate Amberwall's connection uses. Only a
// hand edit on the router changes one of them on its own, so the set that
// undoes it is a put-back (M5c spec §4.7, PW-40). Each is a property the
// walk found in the router's words when it read the property alone.
var putBackProps = map[string]bool{
	"/interface/bridge name":                 true,
	"/interface/bridge/port bridge":          true,
	"/interface/bridge/vlan bridge":          true,
	"/interface/bridge/vlan tagged":          true,
	"/interface/list name":                   true,
	"/interface/list/member interface":       true,
	"/interface/vlan interface":              true,
	"/interface/vlan name":                   true,
	"/interface/wifi configuration":          true,
	"/interface/wifi master-interface":       true,
	"/interface/wifi name":                   true,
	"/interface/wifi/channel band":           true,
	"/interface/wifi/channel name":           true,
	"/interface/wifi/configuration channel":  true,
	"/interface/wifi/configuration datapath": true,
	"/interface/wifi/configuration mode":     true,
	"/interface/wifi/configuration name":     true,
	"/interface/wifi/configuration security": true,
	"/interface/wifi/datapath bridge":        true,
	"/interface/wifi/datapath name":          true,
	"/interface/wifi/security ft":            true,
	"/interface/wifi/security ft-over-ds":    true,
	"/interface/wifi/security name":          true,
	"/interface/wifi/security wps":           true,
	"/ip/address interface":                  true,
	"/ip/dhcp-server address-pool":           true,
	"/ip/dhcp-server interface":              true,
	"/ip/dhcp-server name":                   true,
	"/ip/dhcp-server/lease server":           true,
	"/ip/dns/forwarders name":                true,
	"/ip/firewall/filter log-prefix":         true,
	"/ip/firewall/raw log-prefix":            true,
	"/ip/kid-control name":                   true,
	"/ip/kid-control/device user":            true,
	"/ip/pool name":                          true,
	"/ip/service certificate":                true,
	"/ipv6/address from-pool":                true,
	"/ipv6/address interface":                true,
	"/ipv6/firewall/filter log-prefix":       true,
}

// idleSetting reports whether ref is a radio's idle setting: the
// configuration a radio carries while no network uses its band
// (render.IdleConfigName).
func idleSetting(ref string) bool {
	return strings.HasPrefix(ref, string(RefAW)+":wifi:idle:")
}

// putBack reports whether prop, on the row ref names on menu, is a property
// only a hand edit changes (putBackProps). Every property of a radio's idle
// setting is, its placeholder name among them. No property of a radio's own
// row is: its configuration is the network the household put first
// (radioText). Nor is the internet address's port, which the household picks.
func putBack(menu, ref, prop string) bool {
	key := strings.TrimPrefix(ref, string(RefAW)+":")
	switch {
	case idleSetting(ref):
		return true
	case strings.HasPrefix(key, "wifi:radio:"), key == "wan:address":
		return false
	}
	return putBackProps[menu+" "+prop]
}

// putsBack reports whether op sets something and everything it sets is a
// property only a hand edit changes (putBack). Such a set is a put-back of
// the thing, and its line names neither the property nor the value.
func putsBack(op Op) bool {
	for k := range op.Props {
		if !putBack(op.Menu, op.Ref, k) {
			return false
		}
	}
	return len(op.Props) > 0
}

// namedSummary phrases every property a household recognises, in a fixed
// order, and returns the properties left over for the sorted pairs: the lease
// time, the channel and its width, a Wi-Fi network's visibility, power,
// country, security, password, isolation and placement, a rule's hit log,
// the provider's addresses for the whole house, the printer and speaker
// relay, the remote address service's switch (finding 44), who can reach a
// router service (finding 40h), and a plain on/off (M5c spec §4.7). A Wi-Fi
// property never reaches the pairs as its RouterOS name, and a fixed
// address's handout goes unsaid beside the address that decides it.
func namedSummary(op Op, n namer) (string, map[string]string) {
	rest := make(map[string]string, len(op.Props))
	for k, v := range op.Props {
		rest[k] = v
	}
	var named []string
	take := func(prop string) (string, bool) {
		v, ok := rest[prop]
		delete(rest, prop)
		return v, ok
	}
	// A value someone cleared on the router reads as no longer set, and the
	// words claim nothing about what RouterOS does without it.
	if lease, ok := take("lease-time"); ok {
		if lease == "" {
			named = append(named, "how long addresses last is no longer set")
		} else {
			named = append(named, "addresses now last "+lease)
		}
	}
	// A channel row is the whole content the review surface shows for a
	// radio change, so the fallback's "frequency → 2437" was the entire
	// sentence a household read (Task 7 fix round 1): the channel number
	// they can see on the router instead.
	if f, ok := take("frequency"); ok {
		if f == render.NotSet {
			named = append(named, "now on "+valueWords(op.Menu, "frequency", f))
		} else {
			named = append(named, "now on "+channelName(f))
		}
	}
	switch op.Menu {
	case "/interface/wifi":
		taken, inline := 0, false
		for _, key := range []string{"channel.band", "channel.frequency", "channel.width"} {
			v, ok := take(key)
			if !ok {
				continue
			}
			taken++
			if v != render.NotSet {
				inline = true
			}
		}
		if taken > 0 {
			if inline {
				named = append(named, "it has channel settings of its own, which override the channel Amberwall set")
			} else {
				named = append(named, "the channel settings made on the radio itself are cleared, so the channel Amberwall set applies again")
			}
		}
	case "/interface/wifi/channel":
		if w, ok := take("width"); ok {
			named = append(named, "channel width is now "+widthWords(w))
		}
	case "/interface/wifi/configuration":
		if h, ok := take("hide-ssid"); ok {
			named = append(named, hiddenWords(h))
		}
		if p, ok := take("tx-power"); ok {
			named = append(named, powerWords(p))
		}
		if c, ok := take("country"); ok {
			if c == "" {
				named = append(named, "the country is no longer set")
			} else {
				named = append(named, "the country is now "+c)
			}
		}
	case "/interface/wifi/security":
		if a, ok := take("authentication-types"); ok {
			if a == "" {
				named = append(named, "the security type is no longer set")
			} else {
				named = append(named, "security is now "+securityWords(a))
			}
		}
		if _, ok := take("passphrase"); ok {
			named = append(named, "the password changes")
		}
	case "/interface/wifi/datapath":
		if c, ok := take("client-isolation"); ok {
			named = append(named, isolationWords(c))
		}
		if v, ok := take("vlan-id"); ok {
			named = append(named, n.placementWords(v))
		}
	case "/ipv6/dhcp-client":
		if p, ok := take("pool-name"); ok {
			delete(rest, "request")
			named = append(named, delegationWords(p))
		}
	case "/ip/dns":
		if ifaces, ok := take("mdns-repeat-ifaces"); ok {
			named = append(named, n.relayWords(ifaces))
		}
	case "/ip/cloud":
		// The remote address service is on only as "yes". The router refuses
		// "no", so off is written "auto", which behaves as off in everything
		// Amberwall renders (render/vpn.go says why; finding 44).
		if d, ok := take("ddns-enabled"); ok {
			if d == "yes" {
				named = append(named, "turn on")
			} else {
				named = append(named, "turn off")
			}
		}
	case "/ip/dhcp-server/lease":
		// A fixed address's handout follows its address (render/network.go's
		// networkFor): a device given an address on another network changes
		// both, and the address says which. Alone, the handout is put back.
		if _, ok := rest["address"]; ok {
			delete(rest, "server")
		}
	case "/ip/service":
		// A service's address says who can reach it (render/system.go's
		// hardening). The router's words for it, "address" and its REST alias
		// "available-from", are not the household's (bench 2026-09-27 finding
		// 40h).
		if a, ok := take("address"); ok {
			named = append(named, reachWords(a))
		}
	}
	if l, ok := take("log"); ok {
		delete(rest, "log-prefix")
		if l == "yes" {
			named = append(named, "now tells you about hits")
		} else {
			named = append(named, "no longer tells you about hits")
		}
	}
	if d, ok := rest["disabled"]; ok && len(op.Props) == 1 {
		delete(rest, "disabled")
		if d == "yes" {
			named = append(named, "turn off")
		} else {
			named = append(named, "turn on")
		}
	}
	return strings.Join(named, ", "), rest
}

// widthWords is a channel width as the radio form writes it
// (RadioForm.tsx's widthLabel): a trailing "mhz" becomes " MHz", so
// "20/40mhz" is "20/40 MHz", and any other width keeps its own text. A width
// the settings leave empty is the radio's own choice.
func widthWords(w string) string {
	if w == "" {
		return "automatic"
	}
	if strings.HasSuffix(strings.ToLower(w), "mhz") {
		return w[:len(w)-len("mhz")] + " MHz"
	}
	return w
}

// powerWords is a Wi-Fi network's transmit power: a figure in dBm, or, when
// cleared, the radio form's own words for automatic power (render/wifi.go
// states tx-power as a figure or NotSet).
func powerWords(p string) string {
	if p == render.NotSet {
		return "transmit power is now as strong as the country allows"
	}
	return "transmit power is now " + p + " dBm"
}

// securityWords is a Wi-Fi network's security as the network form offers it.
func securityWords(types string) string {
	switch types {
	case "wpa2-psk":
		return "WPA2 only"
	case "wpa3-psk":
		return "WPA3 only"
	case "wpa2-psk,wpa3-psk":
		return "WPA2 and WPA3"
	}
	return types
}

// isolationWords is a Wi-Fi network's client isolation, after the network
// form's "Keep devices on this network from seeing each other".
func isolationWords(v string) string {
	if v == "yes" {
		return "devices on it are now kept from seeing each other"
	}
	return "devices on it can see each other again"
}

// placementWords says which network a Wi-Fi network's devices now join.
func (n namer) placementWords(vlan string) string {
	if n.doc != nil {
		for i := range n.doc.Networks {
			if net := &n.doc.Networks[i]; placementOf(net) == vlan {
				return "devices on it now join '" + net.Name + "'"
			}
		}
	}
	return "devices on it now join another network"
}

// placementOf is the vlan-id render/wifi.go gives the placement of a Wi-Fi
// network on net: cleared for the main network, the network's VLAN for any
// other (M5b spec §4.5).
func placementOf(net *intent.Network) string {
	if net.Kind == "main" {
		return render.NotSet
	}
	return strconv.Itoa(net.VLAN)
}

// delegationWords is the IPv6 client's pool: a pool name means the router asks
// the provider for addresses for every device, after the Internet screen's
// "Ask my provider for addresses for the whole house"; no delegation states
// the pool as "" (render/network.go).
func delegationWords(pool string) string {
	if pool == "" {
		return "no longer asks your provider for addresses for the whole house"
	}
	return "now asks your provider for addresses for the whole house"
}

// relayWords says which networks now find printers and speakers on the
// others: mdns-repeat-ifaces holds the interface of every network whose
// relay is on (render/dns.go), after the network form's "Let this network
// find printers and speakers on the others".
func (n namer) relayWords(ifaces string) string {
	var names []string
	for _, iface := range strings.Split(ifaces, ",") {
		if iface = strings.TrimSpace(iface); iface == "" {
			continue
		}
		name := n.networkOn(iface)
		if name == "" {
			name = "a network that has since been removed"
		}
		names = append(names, name)
	}
	switch len(names) {
	case 0:
		return "no network finds printers and speakers on the others any more"
	case 1:
		return names[0] + " now finds printers and speakers on the other networks"
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1] +
		" now find printers and speakers on the other networks"
}

// reachWords says who can reach a router service: only the addresses its
// address lists ("A", "A and B", "A, B and C"), or any address when the list
// is empty or cleared.
func reachWords(addresses string) string {
	var from []string
	for _, a := range strings.Split(addresses, ",") {
		if a = strings.TrimSpace(a); a != "" && a != render.NotSet {
			from = append(from, a)
		}
	}
	switch len(from) {
	case 0:
		return "can be reached from any address"
	case 1:
		return "can be reached only from " + from[0]
	}
	return "can be reached only from " + strings.Join(from[:len(from)-1], ", ") + " and " + from[len(from)-1]
}

// sortedPairs renders properties the fallback's way: "name → value", sorted
// by name, each value in words (valueText).
func (n namer) sortedPairs(menu string, props map[string]string) string {
	keys := make([]string, 0, len(props))
	for k := range props {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+" → "+n.valueText(menu, k, props[k]))
	}
	return strings.Join(parts, ", ")
}

// valueText is how a value reads in a review line (M5c spec §4.7): an
// interface list as the networks it covers, an address list as the device,
// group, rule or network it holds, Amberwall's own forwarder as the name
// lookup provider, and anything else in valueWords' words: masked, a clear as
// its phrase, and an empty value as "none". The Detail line keeps the
// router's own values.
func (n namer) valueText(menu, prop, value string) string {
	if value == render.NotSet || value == "" {
		return valueWords(menu, prop, value)
	}
	switch {
	case strings.HasSuffix(prop, "interface-list"), menu == "/interface/list/member" && prop == "list":
		return interfaceListWords(value)
	case strings.HasSuffix(prop, "address-list"), prop == "address-lists", prop == "list":
		parts := strings.Split(value, ",")
		for i, p := range parts {
			parts[i] = n.listWords(strings.TrimSpace(p))
		}
		return strings.Join(parts, " and ")
	case prop == "forward-to" && value == "aw-upstream":
		return "the name lookup provider"
	}
	return valueWords(menu, prop, value)
}

// interfaceListNames words the interface lists the renderer makes
// (render/network.go's WANList, LANList, GuestList and VPNList), and the one
// RouterOS keeps for no interface at all. The keys are spelled out rather
// than taken from render's constants: householdwords_test.go reads only a
// map entry whose key is a string literal.
var interfaceListNames = map[string]string{
	"WAN":   "the Internet",
	"LAN":   "the home network",
	"GUEST": "the guest networks",
	"VPN":   "remote access",
	"none":  "no network",
}

// interfaceListWords is an interface list in words; "!WAN" is every network
// but the Internet.
func interfaceListWords(v string) string {
	if rest, ok := strings.CutPrefix(v, "!"); ok {
		return "every network but " + interfaceListWords(rest)
	}
	if words, ok := interfaceListNames[v]; ok {
		return words
	}
	return v
}

// listNames words the address lists Amberwall keeps for itself
// (render/firewall.go, render/vpn.go).
var listNames = map[string]string{
	"aw-mgmt":          "Amberwall's management address",
	"aw-vpn-clients":   "the remote-access address range",
	"aw-bad-ipv6":      "the reserved IPv6 ranges",
	"aw-doh-resolvers": "the known encrypted DNS services",
	"aw-portscan":      "the addresses caught scanning ports",
}

// listWords names an address list after what it holds (M5c spec §4.7): a
// device's or a group's list after the device or group, a rule's after the
// rule, a network's after the network, a threat list's after the list, a
// list the household keeps by its own key, and Amberwall's own lists in
// words. A device, group, rule or network the settings no longer have reads
// as such, never as its key.
func (n namer) listWords(list string) string {
	if words, ok := listNames[list]; ok {
		return words
	}
	if key, ok := strings.CutPrefix(list, "aw-dev-"); ok {
		if name := n.name("dev:" + key); name != "" {
			return "the device '" + name + "'"
		}
		if n.unnamedDevice("dev:" + key) {
			return unnamedDeviceWords
		}
		return "a device or group that has since been removed"
	}
	if key, ok := strings.CutPrefix(list, "aw-grp-"); ok {
		if n.doc != nil {
			if g := n.doc.Group(key); g != nil {
				return "the group '" + g.Name + "'"
			}
		}
		return "a device or group that has since been removed"
	}
	if key, ok := strings.CutPrefix(list, "aw-dom-"); ok {
		if name := n.name("rule:" + key); name != "" {
			return "the addresses of the rule '" + name + "'"
		}
		return "the addresses of a rule that has since been removed"
	}
	if key, ok := strings.CutPrefix(list, "aw-net-"); ok {
		if n.doc != nil {
			if net := n.doc.Network(key); net != nil {
				return "the devices on '" + net.Name + "'"
			}
		}
		return "the devices on a network that has since been removed"
	}
	if key, ok := strings.CutPrefix(list, "aw-threat-"); ok {
		if e, ok := feeds.Curated(key); ok {
			return "the " + e.Name + " addresses"
		}
		return "a threat list's addresses"
	}
	if key, ok := strings.CutPrefix(list, "aw-list-"); ok {
		return "the list '" + key + "'"
	}
	return list
}

// article is "an" before a phrase that starts with a vowel ("an address
// list entry", "an IPv6 protection rule") and "a" before any other.
func article(phrase string) string {
	if phrase != "" && strings.ContainsRune("aeiouAEIOU", rune(phrase[0])) {
		return "an"
	}
	return "a"
}

// channelName renders what RouterOS calls a frequency as what a household
// reads: 2437 MHz is "channel 6", the number on the router's own wireless
// sheet. "auto" and the allowed-frequency lists RouterOS itself writes come
// out in words too. A figure that does not sit on a channel grid (2.4 GHz
// steps are 5 MHz off 2412; 5 GHz runs 5 MHz off 5000) is returned as
// megahertz rather than rounded to a wrong channel — Amberwall shows, it
// never guesses.
func channelName(v string) string {
	if v == "auto" {
		return "any channel the router picks (auto)"
	}
	parts := strings.Split(v, ",")
	names := make([]string, 0, len(parts))
	for _, p := range parts {
		mhz, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil {
			return v
		}
		switch {
		case mhz >= 2412 && mhz <= 2472 && (mhz-2412)%5 == 0:
			names = append(names, fmt.Sprintf("channel %d", (mhz-2412)/5+1))
		case mhz == 2484:
			names = append(names, "channel 14")
		case mhz >= 5160 && mhz <= 5885 && (mhz-5000)%5 == 0:
			names = append(names, fmt.Sprintf("channel %d", (mhz-5000)/5))
		default:
			return fmt.Sprintf("%d MHz", mhz)
		}
	}
	if len(names) == 1 {
		return names[0]
	}
	numbers := make([]string, len(names))
	for i, n := range names {
		numbers[i] = strings.TrimPrefix(n, "channel ")
	}
	return "channels " + strings.Join(numbers, ", ")
}
