package intent

import (
	"crypto/rand"
	"encoding/binary"
	"math/big"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// DefaultsInput is everything Defaults needs, in plain values. intent imports
// neither routeros nor render (master §4.3), so the take-over job — the only
// unit that holds both a routeros.Facts and the part hardware.FromFacts read
// from it — fills this in.
type DefaultsInput struct {
	// Hardware is the router the settings are for, read from the router
	// (Any MikroTik spec D1). Defaults copies it into the document.
	Hardware     Hardware
	WANInterface string // the port the internet comes in on: the suggested port until D2's finder names the found one
	Country      string // RouterOS country name, as the household chose it; no default
	Timezone     string // IANA zone, as the household chose it; no default
	Identity     string // /system/identity; default "amberwall-router"
	MainSSID     string // default "Amberwall"
	GuestSSID    string // default "Amberwall Guest"
	Guest        bool   // render the guest network and its SSID at all
	// MainSubnet and MainGateway are the range the router's own network has
	// now and the router's address on it, when Amberwall's computer is on
	// that network (launch-safety spec T1). The main network keeps them, so
	// the computer's address stays good through the reset. Empty gives the
	// first of mainCandidates clear of UpstreamSubnet.
	MainSubnet  string
	MainGateway string
	// UpstreamSubnet is the network on the router's internet port, the
	// household's other router's: no network Defaults chooses overlaps it.
	// Empty when the router has none.
	UpstreamSubnet string
	// HostMAC and HostIP are Amberwall's own computer, by its MAC address and
	// the address it has now, when it is on the router's own network
	// (launch-safety spec T4). The take-over leaves HostMAC empty for a
	// computer on any other side. With a MAC address the rules accept, and
	// HostIP inside the main network, the main network reserves that address
	// for the computer: the device AmberwallDevice.
	HostMAC string
	HostIP  string
	// HostOnWifi says that computer reaches the router over the router's own
	// Wi-Fi. On Wi-Fi by a locally administered MAC address, a private Wi-Fi
	// address, it gets a new one on the new Wi-Fi network the take-over
	// makes, so the main network reserves it nothing.
	HostOnWifi bool
	// ManagementFromWan and ManagementSources carry the wizard's preflight
	// finding that Amberwall itself sits outside every default network
	// (spec §4 step 1, deviation 6).
	ManagementFromWan bool
	ManagementSources []string
}

// passphraseWords is a small, deliberately boring word list: a generated
// Wi-Fi password has to be read off a screen and typed into a television
// remote, so it is words and digits rather than base64. Every word is
// unambiguous when spoken (no "to"/"two", no "four"/"for").
var passphraseWords = []string{
	"amber", "anchor", "basket", "beacon", "candle", "cedar", "copper", "cotton",
	"dahlia", "ember", "fable", "garnet", "harbour", "hazel", "indigo", "ivory",
	"jasmine", "kestrel", "lantern", "maple", "meadow", "nutmeg", "orchid", "pebble",
	"quartz", "ribbon", "saffron", "thistle", "umber", "velvet", "walnut", "yarrow",
}

// randomInt returns a uniform value in [0,n). crypto/rand cannot fail in any
// way a caller could act on here, so an exhausted entropy source falls back to
// the first element rather than panicking inside a pure function.
func randomInt(n int) int {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

// GeneratePassphrase returns a readable Wi-Fi password: four words and two
// digits, well inside RouterOS's 8–63 character range.
func GeneratePassphrase() string {
	parts := make([]string, 0, 5)
	for i := 0; i < 4; i++ {
		parts = append(parts, passphraseWords[randomInt(len(passphraseWords))])
	}
	digits := randomInt(90) + 10
	return strings.Join(parts, "-") + "-" + itoa(digits)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// Defaults builds master §6.2's baseline intent for a fresh router. It always
// returns a document that passes Validate; it never returns nil.
//
// The country and the time zone are the household's to choose, so Defaults
// makes neither up: they are in.Country and in.Timezone exactly, empty until
// someone has chosen. The country sets which channels and transmit power the
// radios may use, and a made-up one put every household that clicked through
// under the UK's rules (launch-safety spec T9). Empty ones still pass
// Validate: the strict tier is what requires them (time-zone-required,
// country-required), and the take-over's PutIntent and Review run it.
//
// A kept range (in.MainSubnet) goes through Check (launch-safety spec T1).
// When Check finds a problem in the settings with it that the settings
// without it don't have, such as a guest network with nowhere to go but on
// top of it, Defaults gives the settings without it. The problems both have,
// a country and a time zone not chosen yet among them, are not the kept
// range's.
func Defaults(in DefaultsInput) *Document {
	kept := defaults(in)
	if in.MainSubnet == "" {
		return kept
	}
	plain := in
	plain.MainSubnet, plain.MainGateway = "", ""
	chosen := defaults(plain)
	if len(Introduced(Check(chosen), Check(kept))) > 0 {
		return chosen
	}
	return kept
}

// defaults is Defaults without the check of a kept range.
func defaults(in DefaultsInput) *Document {
	mainSubnet, mainGateway := in.MainSubnet, in.MainGateway
	if mainSubnet == "" {
		mainSubnet = firstClear(mainCandidates, in.UpstreamSubnet)
		mainGateway = gatewayOf(mainSubnet)
	}
	mainStart, mainEnd := dhcpRange(mainSubnet, mainGateway)
	doc := &Document{
		SchemaVersion: SchemaVersion,
		Router: Router{
			Hardware: in.Hardware,
			Identity: or(in.Identity, "amberwall-router"),
			Timezone: in.Timezone,
		},
		WAN: WAN{
			Interface: in.WANInterface,
			Type:      "dhcp",
			// IPv6 starts off (launch-safety spec T10): pausing a device, the
			// device and group rules, keeping lookups on the router and the
			// threat lists hold over IPv4 only, so over IPv6 a device gets
			// around them. Prefix delegation stays ticked, so a household that
			// turns IPv6 on asks its provider for addresses for the whole house.
			IPv6: IPv6{Enabled: false, PrefixDelegation: true},
		},
		Networks: []Network{{
			Key: "main", Name: "Home", Kind: "main", VLAN: 1,
			// The router's own range when it is kept, and otherwise the first
			// of mainCandidates clear of the upstream network: RouterOS's own
			// defconf subnet, which a household that has ever seen a MikroTik
			// recognises, and where a device with a stale static lease still
			// lands somewhere sensible.
			Subnet: mainSubnet, Gateway: mainGateway,
			DHCP: DHCP{RangeStart: mainStart, RangeEnd: mainEnd, LeaseTime: "1d"},
			// Ruling R50's invariant, kept where the document is built and not
			// only where it is checked: the internet port is never part of a
			// network, whatever a caller lists among the LAN ports. Defaults
			// promises a document that passes Validate, and Validate refuses
			// exactly this.
			Ports: without(in.Hardware.Ports, in.WANInterface),
		}},
		DNS: DNS{
			// Plain lookups to Quad9's two addresses, the bootstrap
			// dohProviders gives its encrypted lookups (launch-safety spec
			// T10): encrypted lookups fail on the hAP ax3 with "SSL: internal
			// error (6)". Protect still offers them.
			Upstream:      Upstream{Mode: "plain", Servers: []string{"9.9.9.9", "149.112.112.112"}},
			Adlists:       []Adlist{},
			SafeSearch:    SafeSearch{Enabled: false},
			ForceLocalDNS: true,
			// blockDnsBypass stays off: it drops DoT and known DoH resolvers
			// for every client, which surprises a household on day one. The
			// audit and the Protect screen offer it deliberately instead.
			BlockDNSBypass: false,
			LocalRecords:   []LocalRecord{},
			BlockedDomains: []DomainRef{},
			AllowedDomains: []DomainRef{},
		},
		// D3: a new document has FireHOL level 1, Spamhaus DROP and Feodo on,
		// and logs hits. Written in catalogue order (feodo, spamhaus-drop,
		// firehol-level1), which is the order Assemble dedupes in and the
		// renderer emits the raw rules in. Existing documents are read as
		// they are — no schema bump, and the Threats card offers the feeds to
		// a household that has none. Port-scan detection stays on.
		Protect: Protect{ThreatFeeds: []ThreatFeed{
			{Key: "feodo", Enabled: true},
			{Key: "spamhaus-drop", Enabled: true},
			{Key: "firehol-level1", Enabled: true},
		}, LogHits: true, PortScanDetection: true},
		Devices: []Device{},
		Groups:  []Group{},
		Rules:   []Rule{},
		VPN: VPN{WireGuard: WireGuard{
			Enabled: false, ListenPort: 13231, Subnet: "10.44.0.0/24",
			Endpoint: Endpoint{Mode: "manual"}, Peers: []Peer{},
		}},
		Security: Security{
			Services: map[string]string{
				"winbox": "lan", "ssh": "lan", "wwwSsl": "lan",
				"www": "off", "api": "off", "apiSsl": "off", "ftp": "off", "telnet": "off",
			},
			ManagementSources: append([]string(nil), in.ManagementSources...),
			ManagementFromWan: in.ManagementFromWan,
			NeighborDiscovery: "lan",
		},
	}
	if doc.Security.ManagementSources == nil {
		doc.Security.ManagementSources = []string{}
	}
	// Amberwall's own computer keeps the address it has (launch-safety spec
	// T4): the main network reserves it for the computer's MAC address, as an
	// ordinary device the household sees in Devices.
	if host, ok := amberwallDevice(in.HostMAC, in.HostIP, mainSubnet, mainGateway, in.HostOnWifi); ok {
		doc.Devices = append(doc.Devices, host)
	}
	if in.Guest {
		subnet := firstClear(guestCandidates, mainSubnet, in.UpstreamSubnet)
		gateway := gatewayOf(subnet)
		start, end := dhcpRange(subnet, gateway)
		doc.Networks = append(doc.Networks, Network{
			Key: "guest", Name: "Guests", Kind: "guest", VLAN: 20,
			Subnet: subnet, Gateway: gateway,
			DHCP: DHCP{RangeStart: start, RangeEnd: end, LeaseTime: "4h"},
			// No ports: on a wired profile the wizard's port form is where a
			// guest port is chosen (spec §8), and on the ax3 the guest network
			// is reached over Wi-Fi.
			Ports: []string{},
		})
	}
	doc.Wifi = Wifi{Radios: map[string]Radio{}, SSIDs: []SSID{}}
	bands := make([]string, 0, 2)
	for band := range in.Hardware.Radios {
		// intent.Validate only ever accepts the bands "2g" and "5g" (see
		// validate.go's wifi check), and the wizard's preflight only ever
		// reports those two from real hardware. Anything else here is a
		// caller mistake, not a third radio, and Defaults must always
		// return a document that validates — so it is dropped rather than
		// handed to Validate only to be rejected.
		if band == "2g" || band == "5g" {
			bands = append(bands, band)
		}
	}
	sort.Strings(bands) // "2g" before "5g": a stable document for a stable diff
	for _, band := range bands {
		width := "20/40mhz"
		if band != "2g" {
			width = "20/40/80mhz"
		}
		doc.Wifi.Radios[band] = Radio{Enabled: true, ChannelWidth: width,
			Channel: "auto", TxPower: "auto", Country: in.Country}
	}
	if len(bands) > 0 {
		doc.Wifi.SSIDs = append(doc.Wifi.SSIDs, SSID{
			Key: "home", Name: ssidName(in.MainSSID, "Amberwall"), Passphrase: GeneratePassphrase(),
			// wpa2-wpa3 rather than wpa3 alone: a household has at least one
			// device that cannot do WPA3, and locking it out on day one is the
			// fastest way to lose trust in the wizard.
			Security: "wpa2-wpa3", Network: "main", Bands: append([]string(nil), bands...),
		})
		if in.Guest {
			doc.Wifi.SSIDs = append(doc.Wifi.SSIDs, SSID{
				Key: "guest", Name: ssidName(in.GuestSSID, "Amberwall Guest"), Passphrase: GeneratePassphrase(),
				Security: "wpa2", Network: "guest", Bands: append([]string(nil), bands...),
				ClientIsolation: true,
			})
		}
	}
	return doc
}

// DefaultMainSubnet and DefaultGuestSubnet are the networks Defaults gives a
// router when nothing is in their way: the first of each candidate list.
const (
	DefaultMainSubnet  = "192.168.88.0/24"
	DefaultGuestSubnet = "192.168.20.0/24"
)

// mainCandidates and guestCandidates are launch-safety spec T1's ⚑ fixed
// lists: Defaults takes the first that overlaps nothing in its way.
var (
	mainCandidates  = []string{DefaultMainSubnet, "192.168.89.0/24", "10.88.0.0/24"}
	guestCandidates = []string{DefaultGuestSubnet, "10.20.0.0/24"}
)

// AmberwallDevice is the key of the device that holds the address of
// Amberwall's own computer (launch-safety spec T4).
const AmberwallDevice = "amberwall"

// amberwallDevice is the device that reserves Amberwall's own computer's
// address on the main network, whose range is subnet and whose gateway is
// gateway, and whether there is one. There is when mac is a MAC address the
// rules accept and the main network holds ip: Defaults always returns a
// document that passes Validate, and a reservation outside every network
// does not. The address must be one a device may hold: not the network's
// gateway, and not its first or last address, which no device may use. And
// there is only when mac will last: a computer on Wi-Fi (onWifi) by a locally
// administered address, a private Wi-Fi address, gets a new one on the new
// Wi-Fi network, and a reservation for the old one would hold an address no
// device asks for. A universal address lasts, and so does any address on a
// cable.
func amberwallDevice(mac, ip, subnet, gateway string, onWifi bool) (Device, bool) {
	p, perr := netip.ParsePrefix(subnet)
	a, aerr := netip.ParseAddr(ip)
	if !macPattern.MatchString(mac) || perr != nil || aerr != nil || !p.Contains(a) || onWifi && LocallyAdministered(mac) {
		return Device{}, false
	}
	gw, _ := netip.ParseAddr(gateway)
	if a == gw || a.Is4() && endOf(p.Masked(), a) {
		return Device{}, false
	}
	return Device{Key: AmberwallDevice, Name: "Amberwall", MAC: mac, ReservedIP: ip}, true
}

// SetAmberwallDevice points the device AmberwallDevice at Amberwall's own
// computer as the router sees it now, by its MAC address mac and its address
// ip: the change the take-over offers once it has read that computer again
// over the settings it set up. The main network reserves ip for mac by
// amberwallDevice's rules, with one difference: a computer on Wi-Fi by a
// private address is reserved too, because the address that changed with the
// new Wi-Fi network stays the same on it unless the computer is set to
// rotate it. With no device, one is added. When ip can't be reserved, none
// is added, and the device that is there loses its reservation, as the
// take-over's own release of it does. A device keeps everything else it has:
// a restore may have brought back its name, its group, its notes, its
// schedule and its pause.
func SetAmberwallDevice(doc *Document, mac, ip string) {
	subnet, gateway := "", ""
	for _, n := range doc.Networks {
		if n.Kind == "main" {
			subnet, gateway = n.Subnet, n.Gateway
		}
	}
	want, ok := amberwallDevice(mac, ip, subnet, gateway, false)
	d := doc.Device(AmberwallDevice)
	if d == nil {
		if ok {
			doc.Devices = append(doc.Devices, want)
		}
		return
	}
	if !ok {
		d.ReservedIP = ""
		return
	}
	d.MAC, d.ReservedIP = want.MAC, want.ReservedIP
}

// LocallyAdministered reports whether mac, a MAC address the rules accept, is
// locally administered: the second-lowest bit of its first octet is set. A
// private Wi-Fi address is; a network card's own address is not. A MAC
// address the rules refuse is not.
func LocallyAdministered(mac string) bool {
	if !macPattern.MatchString(mac) {
		return false
	}
	first, err := strconv.ParseUint(mac[:2], 16, 8)
	return err == nil && first&0x02 != 0
}

// firstClear is the first of candidates that overlaps none of avoid, or the
// first candidate when each of them overlaps something. An entry of avoid
// that is empty, or not a range, is in no one's way.
func firstClear(candidates []string, avoid ...string) string {
	for _, c := range candidates {
		if !overlapsAny(c, avoid) {
			return c
		}
	}
	return candidates[0]
}

// overlapsAny reports whether the range subnet shares an address with any of
// others that is a range.
func overlapsAny(subnet string, others []string) bool {
	p, err := netip.ParsePrefix(subnet)
	if err != nil {
		return false
	}
	for _, o := range others {
		if q, err := netip.ParsePrefix(o); err == nil && p.Overlaps(q) {
			return true
		}
	}
	return false
}

// gatewayOf is a network's .1: the first address after the network's own.
func gatewayOf(subnet string) string {
	p, err := netip.ParsePrefix(subnet)
	if err != nil {
		return ""
	}
	return p.Masked().Addr().Next().String()
}

// dhcpRange is the addresses a network hands out (launch-safety spec T1):
// from 100/256 of the way into the network to its last usable address, which
// is .100 to .254 on a /24. A gateway among them would be refused
// (gateway-in-dhcp-range), so they then end just before a gateway in the
// upper half of the network, the middle address included, and start just
// after one in the lower half. A subnet that is not an IPv4 range hands out
// nothing, and the rules refuse it.
func dhcpRange(subnet, gateway string) (start, end string) {
	p, err := netip.ParsePrefix(subnet)
	if err != nil || !p.Addr().Is4() {
		return "", ""
	}
	base := uint64(v4Number(p.Masked().Addr()))
	size := uint64(1) << (32 - p.Bits())
	first, last := base+size*100/256, base+size-2
	if gw, err := netip.ParseAddr(gateway); err == nil && gw.Is4() {
		g := uint64(v4Number(gw))
		if g >= first && g <= last {
			if g-base >= size/2 {
				last = g - 1
			} else {
				first = g + 1
			}
		}
	}
	return v4Address(first), v4Address(last)
}

// v4Number is an IPv4 address as a number, and v4Address the address of one.
func v4Number(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

func v4Address(n uint64) string {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(n))
	return netip.AddrFrom4(b).String()
}

func or(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

// without copies vs with every occurrence of drop left out. It never returns
// nil: an empty port list is a network with no wired ports, which is a real
// configuration, and nil would render as an absent field instead.
func without(vs []string, drop string) []string {
	out := make([]string, 0, len(vs))
	for _, v := range vs {
		if v != drop {
			out = append(out, v)
		}
	}
	return out
}

// ssidName returns name if it fits inside RouterOS's 1-32 byte SSID limit
// (validate.go's wifi check), or def otherwise. An overlong name is a caller
// mistake Defaults must not forward to Validate only to have it rejected —
// Defaults always returns a document that validates.
func ssidName(name, def string) string {
	if len(name) > 32 {
		return def
	}
	return or(name, def)
}
