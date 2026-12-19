package reconcile

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
)

// Finding is one predictor result. Level is "fatal" (blocks the apply) or
// "risky" (warns) — master §7.4.
type Finding struct {
	Level   string `json:"level"`
	Rule    string `json:"rule"`
	Message string `json:"message"`
	// Devices are who is connected where the change lands, for the review to
	// list under the sentence: who is there now, not who will fail, which the
	// sentence says. With nobody known the key is left out (M5c spec §4.5).
	Devices []FindingDevice `json:"devices,omitempty"`
}

// FindingDevice is one device a finding names. ID is the device's own, for
// the review to link to; a device set up for remote access has none, and its
// key is left out.
type FindingDevice struct {
	ID   int64  `json:"id,omitempty"`
	Name string `json:"name"`
}

// PredictInput is everything the static checks need.
type PredictInput struct {
	Doc     *intent.Document
	Desired *render.ResourceSet
	Live    Live
	Plan    Plan
	HostIP  string
	// HostIPWas is the address Amberwall had for itself before this review
	// read a new one from the router (launch-safety spec T4). HostIP is the
	// new one, the plan carries the change, and host-address-changed says so.
	// "" when the address did not change.
	HostIPWas string
	// HostIPUnread is true when this review could not read Amberwall's own
	// address, and HostIP is the one it knew (host-address-unread).
	HostIPUnread bool
	// RouterHost is the router.host setting, where Amberwall dials the router:
	// an address or a name, with or without a port. Only router-address reads
	// it, and a name, or nothing, never blocks (M5c spec §4.3).
	RouterHost string
	Strict     bool // an unguarded apply: risky's findings become fatal, strand's stay risky (M5c spec §4.1)
	// Stations are the devices seen on Wi-Fi lately, each on the band and the
	// network its interface carries. The warnings about Wi-Fi name them, and
	// none known names nobody. The manager reads them (M5c spec §4.4, §4.5).
	Stations []Station
	// Host is where the Amberwall computer is attached to the router: the
	// band and the Wi-Fi network it was seen on lately, and the interface the
	// router sees it behind. What is not known is empty, and an unknown
	// attachment never blocks. The manager reads it (M5c spec §4.3, §4.4).
	Host HostAttachment
	// Wired are the devices the router sees behind its interfaces now, each
	// with its interface. The port warnings name them, and none known names
	// nobody. The manager reads them in the read that finds Host.Port, made
	// only when the plan adds or removes a network port (M5c spec §4.4, §4.5).
	Wired []WiredDevice
}

// Station is a device seen on Wi-Fi: its ID, its name as the Devices screen
// shows it, the band it was on, and the key of the Wi-Fi network it was on
// (intent.SSID.Key).
type Station struct {
	ID   int64
	Name string
	Band string
	SSID string
}

// HostAttachment is where the Amberwall computer is attached (M5c spec §4.4).
// Band and SSID are known together, or neither is. Iface is known whenever
// either is, and also for a Wi-Fi interface Amberwall didn't make.
type HostAttachment struct {
	Band  string // the Wi-Fi band it was seen on lately: "2g" or "5g"
	SSID  string // the Wi-Fi network it was on (intent.SSID.Key)
	Iface string // the router's Wi-Fi interface it was seen on lately, such as wifi2
	Port  string // the interface the router sees it behind, such as ether3
}

// WiredDevice is a device the router sees behind one of its interfaces now:
// its ID, its name as the Devices screen shows it, and the interface.
type WiredDevice struct {
	ID   int64
	Name string
	Port string
}

// HasFatal reports whether any finding blocks the apply.
func HasFatal(f []Finding) bool {
	for _, x := range f {
		if x.Level == "fatal" {
			return true
		}
	}
	return false
}

type predictor struct {
	in       PredictInput
	findings []Finding
}

// The three finding methods. A rule's class is the method that raises it, and
// warningcensus_test.go classes every rule by it: add a new rule's row there in
// the same commit. Its rule id and its sentence are each one string literal,
// or the census and the household-words scan fail.

// fatal raises a finding that blocks the apply ("Blocked"), guarded or not.
func (p *predictor) fatal(rule, format string, args ...any) {
	p.findings = append(p.findings, Finding{Level: "fatal", Rule: rule, Message: fmt.Sprintf(format, args...)})
}

// risky raises a warning ("Check this") that becomes fatal when the apply
// would run unguarded (Strict). It is kept for the rules that existed before
// M5c; a new rule about other devices raises through strand instead. It
// returns the finding, as strand does.
func (p *predictor) risky(rule, format string, args ...any) *Finding {
	level := "risky"
	if p.in.Strict {
		level = "fatal"
	}
	p.findings = append(p.findings, Finding{Level: level, Rule: rule, Message: fmt.Sprintf(format, args...)})
	return &p.findings[len(p.findings)-1]
}

// strand raises a warning ("Check this") that other devices will lose their
// connection. It stays a warning even when the apply would run unguarded:
// Strict exists to stop a change that locks Amberwall out when nothing can
// undo it, and a warning about other devices is not a lockout (M5c spec
// §4.1). Every rule M5c adds about other devices raises through strand.
//
// It returns the finding, for the rule to name the devices it is about in
// Devices (M5c spec §4.5). Name them in the same statement: the next finding
// raised may move p.findings, and a name set through the old pointer after
// that is lost.
func (p *predictor) strand(rule, format string, args ...any) *Finding {
	p.findings = append(p.findings, Finding{Level: "risky", Rule: rule, Message: fmt.Sprintf(format, args...)})
	return &p.findings[len(p.findings)-1]
}

// objects returns every rendered object of one menu.
func (p *predictor) objects(menu string) []render.Object {
	var out []render.Object
	for _, o := range p.in.Desired.Objects {
		if o.Menu == menu {
			out = append(out, o)
		}
	}
	return out
}

func (p *predictor) byKey(menu, key string) (render.Object, bool) {
	for _, o := range p.objects(menu) {
		if o.Key == key {
			return o, true
		}
	}
	return render.Object{}, false
}

func (p *predictor) byTarget(menu, target string) (render.Object, bool) {
	for _, o := range p.objects(menu) {
		if o.Target == target {
			return o, true
		}
	}
	return render.Object{}, false
}

// hostNetwork is the intent network whose subnet contains the Amberwall host.
func (p *predictor) hostNetwork() *intent.Network {
	host, err := netip.ParseAddr(p.in.HostIP)
	if err != nil {
		return nil
	}
	for i := range p.in.Doc.Networks {
		if pfx, err := netip.ParsePrefix(p.in.Doc.Networks[i].Subnet); err == nil && pfx.Contains(host) {
			return &p.in.Doc.Networks[i]
		}
	}
	return nil
}

// Predict runs master §7.4's static checks over the rendered set.
func Predict(in PredictInput) []Finding {
	p := &predictor{in: in}
	p.hostReachability()
	p.hostNetworkKind()
	p.routerAddress()
	p.hostWifi()
	p.hostPort()
	p.managementRule()
	p.managementServices()
	p.amberwallUser()
	p.dhcpServers()
	p.wanAddressing()
	p.managementVLAN()
	p.ssidNetworks()
	p.dhcpRangeAndSubnet()
	p.gatewayChange()
	p.portMoves()
	p.removesAdditions()
	p.heldValue()
	p.winbox()
	p.ssids()
	p.ssidMasterOff()
	p.radioOff()
	p.bandDropped()
	p.wifiOff()
	p.wifiReconnect()
	p.vpnOverlap()
	p.vpnReconnect()
	p.hostAddressRead()
	for i := range p.findings {
		sortFindingDevices(p.findings[i].Devices)
	}
	return p.findings
}

// sortFindingDevices puts a finding's devices in the order the review lists
// them: by name, then by ID, whatever order they were seen in.
func sortFindingDevices(d []FindingDevice) {
	sort.Slice(d, func(i, j int) bool {
		if d[i].Name != d[j].Name {
			return d[i].Name < d[j].Name
		}
		return d[i].ID < d[j].ID
	})
}

// CHECK THIS — "Amberwall's own address changed" (host-address-changed) and
// "Amberwall could not read its own address" (host-address-unread),
// launch-safety spec T4. Every review reads the address again from the router
// (Manager.hostAddress). When it changed, the plan carries the new address to
// the management list, and to the service limits when no main network or
// management source holds it. When the read failed, the plan was built with
// the address Amberwall knew. Neither is a lockout, so neither is promoted
// (p.strand): refusing an unguarded apply for it would hold back the change
// that lets Amberwall in at its new address.
func (p *predictor) hostAddressRead() {
	if p.in.HostIPUnread {
		p.strand("host-address-unread", "Amberwall couldn't check its own address this time, so it used the one it knew: %s.", p.in.HostIP)
	}
	if p.in.HostIPWas != "" {
		p.strand("host-address-changed", "Amberwall's own address changed from %s to %s. This change updates the router's records of it.", p.in.HostIPWas, p.in.HostIP)
	}
}

// FATAL — "the network containing the Amberwall host is removed or renumbered
// without a matching host address".
func (p *predictor) hostReachability() {
	if p.hostNetwork() != nil {
		return
	}
	// The host may legitimately sit outside every LAN (the bench is wired to
	// the router's WAN port); that is only safe when it is named explicitly as
	// a management source, which is what the renderer turns into aw-mgmt.
	host, err := netip.ParseAddr(p.in.HostIP)
	if err == nil {
		for _, src := range p.in.Doc.Security.ManagementSources {
			if pfx, perr := netip.ParsePrefix(src); perr == nil && pfx.Contains(host) {
				return
			}
		}
		// A host outside every LAN reaches the router over its WAN port when
		// managementFromWan is on: the renderer always lists the host itself
		// in aw-mgmt (fw:mgmt:host) and, with the flag, fw:in:mgmt-wan accepts
		// tcp/22,443 from aw-mgmt on WAN — the documented bench wiring, and
		// what the first M2a bench adoption tripped over. That path never
		// depended on a LAN subnet, so a change cannot take it away; but a
		// host that is on one of the router's networks today would lose its
		// LAN path to a renumbering, so it only counts when it was outside
		// every network before the change too.
		if p.in.Doc.Security.ManagementFromWan && !p.hostOnLiveNetwork(host) {
			return
		}
	}
	// An address that does not parse is on no network, before the change or
	// after it, so the change is not what cuts Amberwall off (F7, M5c spec
	// §2.7). Adopt checks the address before it saves it now, but an older
	// Amberwall saved whatever it was given (N14), and this is what the
	// household reads at every apply while that address stays saved.
	if err != nil {
		p.fatal("host-network", "Amberwall's own address is saved as '%s', which is not an address, so Amberwall cannot check that it could still reach the router after the change", p.in.HostIP)
		return
	}
	p.fatal("host-network", "Amberwall's own address %s would no longer be on any network this router serves, so Amberwall could not reach the router after the change", p.in.HostIP)
}

// hostOnLiveNetwork reports whether host lies inside any address the router
// serves today — its live /ip/address rows, before the change.
func (p *predictor) hostOnLiveNetwork(host netip.Addr) bool {
	st, ok := p.in.Live.Menu("/ip/address")
	if !ok {
		return false
	}
	for _, row := range st.Rows {
		if pfx, err := netip.ParsePrefix(row.Props["address"]); err == nil && pfx.Contains(host) {
			return true
		}
	}
	return false
}

// BLOCKED — "the Amberwall computer's network is no longer the main network"
// (host-network-kind, M5c spec §4.3; the lockout guard of the master spec's
// §5): before the change the Amberwall computer is on the main network, and
// after it the network holding its address is a guest network. The router lets
// Amberwall in only from the main network (fw:in:mgmt accepts it only from the
// LAN list), so the change would lock Amberwall out. A computer outside every
// network after the change is host-network's; one that is not on the main
// network before it is not known to be there, and never blocks here.
func (p *predictor) hostNetworkKind() {
	n := p.hostNetwork()
	if n == nil || n.Kind == "main" || !p.hostOnLiveMain() {
		return
	}
	p.fatal("host-network-kind", "this change is refused: Amberwall's own address %s would be on '%s', a guest network, and the router lets Amberwall in only from the main network", p.in.HostIP, n.Name)
}

// hostOnLiveMain reports whether the Amberwall computer is on the main network
// before the change: inside an address the router serves on the bridge, which
// is where the main network's address always is (render's networkInterface).
func (p *predictor) hostOnLiveMain() bool {
	host, err := netip.ParseAddr(p.in.HostIP)
	if err != nil {
		return false
	}
	st, _ := p.in.Live.Menu("/ip/address")
	for _, row := range st.Rows {
		if pfx, err := netip.ParsePrefix(row.Props["address"]); err == nil && row.Props["interface"] == "bridge" && pfx.Contains(host) {
			return true
		}
	}
	return false
}

// BLOCKED — "the router address Amberwall dials would move" (router-address,
// M5c spec §4.3): RouterHost is the address of an /ip/address row Amberwall
// owns on the router, and of no row the change renders. The router would stop
// answering where Amberwall dials it, so under safe mode the change could never
// finish, and unprotected it would lock Amberwall out. A row someone added
// outside Amberwall blocks the same way when the plan removes it, which only
// putting the router back with "Also remove anything that was added" ticked
// does: whoever made the row, the router stops answering there
// (launch-safety spec O4). A name, an address no row the change takes away
// holds, or an address that stays never blocks.
func (p *predictor) routerAddress() {
	host := routerHostAddr(p.in.RouterHost)
	if !host.IsValid() {
		return
	}
	for _, o := range p.objects("/ip/address") {
		if addressOf(o.Props["address"]) == host {
			return
		}
	}
	st, _ := p.in.Live.Menu("/ip/address")
	for _, row := range st.Rows {
		if row.Ref.Kind == RefAW && addressOf(row.Props["address"]) == host {
			p.fatal("router-address", "this change is refused: the router would no longer answer at %s, the address Amberwall uses to reach it", host)
			return
		}
	}
	for _, op := range p.in.Plan.Ops {
		if row, ok := p.removedAddition(op); ok && op.Menu == "/ip/address" && addressOf(row.Props["address"]) == host {
			p.fatal("router-address", "this change is refused: the router would no longer answer at %s, the address Amberwall uses to reach it", host)
			return
		}
	}
}

// routerHostAddr is the address router.host holds, with or without a port, or
// the zero Addr when it holds a name or nothing.
func routerHostAddr(host string) netip.Addr {
	if ap, err := netip.ParseAddrPort(host); err == nil {
		return ap.Addr()
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a
	}
	return netip.Addr{}
}

// BLOCKED — "the Amberwall computer's Wi-Fi goes" (host-wifi, M5c spec §4.3):
// the Amberwall computer is on Wi-Fi (PredictInput.Host), and the plan takes
// its network off the air on its band, or disconnects every device on it, or
// removes the extra Wi-Fi network someone added that it is on (hostWifiRemoved).
// Under safe mode such a change can never finish, because the link Amberwall
// applies it over goes and the router undoes it; unprotected, it locks
// Amberwall out. A computer not known to be on Wi-Fi never blocks here, and
// the warnings about the other devices still show.
//
// CHECK THIS — "the Amberwall computer's radio changes" (host-radio): when
// none of those refuses the change, the plan changes the radio the
// computer is connected through (hostRadioChanged). The computer may drop off
// its band for a moment, which is not a lockout, so it warns and is never
// promoted (p.strand).
func (p *predictor) hostWifi() {
	if row, ok := p.hostWifiRemoved(); ok {
		p.fatal("host-wifi", "this change is refused: the Amberwall computer is connected over the extra Wi-Fi network '%s' someone added on radio %s, which the change would remove, so Amberwall would lose its connection to the router. Plug the Amberwall computer in with a cable first, or choose Ignore this on that network under the router's changes.", row.Props["name"], row.Props["master-interface"])
		return
	}
	if p.in.Host.SSID == "" {
		return
	}
	if p.hostWifiOffAir() {
		p.fatal("host-wifi", "this change is refused: the Amberwall computer is connected over the Wi-Fi network '%s' on %s, which the change would take off the air, so Amberwall would lose its connection to the router. Plug the Amberwall computer in with a cable first.", p.hostWifiName(), wifiBandLabels[p.in.Host.Band])
		return
	}
	if p.hostWifiDisconnected() {
		p.fatal("host-wifi", "this change is refused: the Amberwall computer is connected over the Wi-Fi network '%s', and the change would disconnect it, so Amberwall would lose its connection to the router. Plug the Amberwall computer in with a cable first.", p.hostWifiName())
		return
	}
	if p.hostRadioChanged() {
		p.strand("host-radio", "the computer running Amberwall is connected through the %s radio, which this change alters; it may drop off %s for a moment, and if it is back within a few seconds, Amberwall still finishes the change when the router has already made it; if it stays off longer, the change may not finish", wifiBandLabels[p.in.Host.Band], wifiBandLabels[p.in.Host.Band])
	}
}

// hostWifiRemoved reports whether the plan removes the Wi-Fi interface the
// Amberwall computer was seen on, one someone added outside Amberwall
// (removedAddition), and that interface's row.
func (p *predictor) hostWifiRemoved() (Row, bool) {
	if p.in.Host.Iface == "" {
		return Row{}, false
	}
	for _, op := range p.in.Plan.Ops {
		if row, ok := p.removedAddition(op); ok && op.Menu == "/interface/wifi" && row.Props["name"] == p.in.Host.Iface {
			return row, true
		}
	}
	return Row{}, false
}

// hostRadioChanged reports whether the plan changes the radio the Amberwall
// computer is connected through: the width, channel or band of its band's
// channel row, a clear of its radio's own channel settings (P6), which moves
// the radio back to that row's channel, or the country or power of its
// network's configuration on that band. Every configuration on a band carries
// its radio's country and power.
func (p *predictor) hostRadioChanged() bool {
	h := p.in.Host
	channel := p.planSet("/interface/wifi/channel", "aw:wifi:ch:"+h.Band)
	for _, prop := range []string{"width", "frequency", "band"} {
		if _, ok := channel.Props[prop]; ok {
			return true
		}
	}
	for prop := range p.planSet("/interface/wifi", "aw:wifi:radio:"+h.Band).Props {
		if strings.HasPrefix(prop, "channel.") {
			return true
		}
	}
	cfg := p.planSet("/interface/wifi/configuration", "aw:wifi:cfg:"+h.SSID+":"+h.Band)
	for _, prop := range []string{"country", "tx-power"} {
		if _, ok := cfg.Props[prop]; ok {
			return true
		}
	}
	return false
}

// hostWifiOffAir reports whether the plan takes the Amberwall computer's
// Wi-Fi network off the air on its band: its radio switched off (which is
// also what switching off the band's first network, or leaving the band with
// no network on it, does to the radio's row); its network's configuration on
// the band removed (the network leaves the band, or is removed); or its
// network's own interface on the band switched off.
func (p *predictor) hostWifiOffAir() bool {
	h := p.in.Host
	if p.radioSwitchedOff(h.Band) {
		return true
	}
	for _, op := range p.in.Plan.Ops {
		if key, band, ok := removedWifiConfiguration(op); ok && key == h.SSID && band == h.Band {
			return true
		}
	}
	return p.planSet("/interface/wifi", "aw:wifi:if:"+h.SSID+":"+h.Band).Props["disabled"] == "yes"
}

// hostWifiDisconnected reports whether the plan disconnects every device on
// the Amberwall computer's Wi-Fi network: wifi-reconnect's triggers, any
// change to its security among them, widened as well as narrowed (M5c spec
// §4.3).
func (p *predictor) hostWifiDisconnected() bool {
	key := p.in.Host.SSID
	if _, renamed := p.wifiRenamed(key); renamed {
		return true
	}
	sec := p.planSet("/interface/wifi/security", "aw:wifi:sec:"+key)
	if _, ok := sec.Props["passphrase"]; ok {
		return true
	}
	if _, ok := sec.Props["authentication-types"]; ok {
		return true
	}
	s := ssidByKey(p.in.Doc, key)
	return s != nil && p.wifiMovedOnto(s) != nil
}

// hostWifiName is the name the Amberwall computer's Wi-Fi network broadcast
// before the change, from the router's own row: the name the computer knows,
// which the change may alter or remove.
func (p *predictor) hostWifiName() string {
	row, _ := p.in.Live.Row("/interface/wifi/configuration", Ref{Kind: RefAW, Value: "wifi:cfg:" + p.in.Host.SSID + ":" + p.in.Host.Band})
	return row.Props["ssid"]
}

// BLOCKED — "the Amberwall computer's port leaves its network" (host-port,
// M5c spec §4.3): the plan removes the network port row of the port the
// Amberwall computer is plugged into (PredictInput.Host.Port), Amberwall's own
// or one someone added outside Amberwall (removedPort). When the same
// change adds that port to another network, the port moves there. Either
// way the computer loses its link to the router, and the way out is another
// port on the network it is on. A computer outside every network after the
// change is host-network's to refuse, and a port not known never blocks. A
// port moved to a network the document does not have is left alone, as
// portMoves leaves it.
func (p *predictor) hostPort() {
	port := p.in.Host.Port
	n := p.hostNetwork()
	if n == nil {
		return
	}
	for _, op := range p.in.Plan.Ops {
		if removed, ok := p.removedPort(op); !ok || removed != port {
			continue
		}
		if to, moved := p.portAddedTo(port); moved {
			if to != nil {
				p.fatal("host-port", "this change is refused: the Amberwall computer is plugged into the network port %s, which would move to '%s', so Amberwall would lose its connection to the router. Plug it into another port on '%s' first.", port, to.Name, n.Name)
			}
			return
		}
		p.fatal("host-port", "this change is refused: the Amberwall computer is plugged into the network port %s, which would no longer be on any network, so Amberwall would lose its connection to the router. Plug it into another port on '%s' first.", port, n.Name)
		return
	}
}

// FATAL — "input rule #1 (aw-mgmt accept) missing".
func (p *predictor) managementRule() {
	first := ""
	for _, o := range p.objects("/ip/firewall/filter") {
		if o.Props["chain"] == "input" {
			first = o.Key
			break
		}
	}
	if first != "fw:in:mgmt" {
		p.fatal("mgmt-rule", "the rule that lets Amberwall talk to the router is missing or no longer first, so the router would stop answering Amberwall")
	}
}

// FATAL — "www-ssl or ssh disabled or not reachable from the host subnet".
func (p *predictor) managementServices() {
	host, hostErr := netip.ParseAddr(p.in.HostIP)
	for _, svc := range []string{"www-ssl", "ssh"} {
		o, ok := p.byTarget("/ip/service", svc)
		if !ok || o.Props["disabled"] == "yes" {
			p.fatal("management-services", "the router's %s service would be switched off, and Amberwall needs it to manage the router", friendlyService(svc))
			continue
		}
		if hostErr != nil {
			continue
		}
		reachable := false
		for _, cidr := range strings.Split(o.Props["address"], ",") {
			if pfx, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err == nil && pfx.Contains(host) {
				reachable = true
			}
		}
		if !reachable {
			p.fatal("management-services", "the router would only accept %s from addresses that do not include Amberwall's own (%s)", friendlyService(svc), p.in.HostIP)
		}
	}
}

// friendlyService phrases a RouterOS service the way the management-services
// sentences need: household words, never the raw identifier. The fallback
// exists for a future caller managementServices does not yet iterate; it
// quotes the identifier and calls it access rather than pass it through,
// because a raw RouterOS name in that sentence is exactly the jargon the
// household-prose rule (householdwords_test.go) bans — a quoted name reads
// as the router's own thing, never as vocabulary the household is expected
// to know.
func friendlyService(svc string) string {
	switch svc {
	case "www-ssl":
		return "secure web access"
	case "ssh":
		return "secure shell access"
	case "www":
		return "web access"
	case "api":
		return "the programming interface"
	case "api-ssl":
		return "the secure programming interface"
	case "winbox":
		return "Winbox app access"
	case "telnet":
		return "old-style terminal access"
	case "ftp":
		return "file transfer access"
	default:
		return "\"" + svc + "\" access"
	}
}

// FATAL — "amberwall user missing/disabled".
func (p *predictor) amberwallUser() {
	o, ok := p.byKey("/user", "user:amberwall")
	if !ok || o.Props["disabled"] == "yes" {
		p.fatal("amberwall-user", "Amberwall's own router account would be removed or switched off, so it could not manage the router afterwards")
	}
}

// FATAL — "no DHCP server on any main network"; RISKY — "guest VLAN without its own DHCP".
func (p *predictor) dhcpServers() {
	have := map[string]bool{}
	for _, o := range p.objects("/ip/dhcp-server") {
		if o.Props["disabled"] == "yes" {
			continue
		}
		have[o.Key] = true
	}
	for i := range p.in.Doc.Networks {
		n := &p.in.Doc.Networks[i]
		if have["net:"+n.Key+":dhcp"] {
			continue
		}
		if n.Kind == "main" {
			p.fatal("main-dhcp", "no device on '%s' would be given an address, so everything on your main network would drop off", n.Name)
		} else {
			p.risky("guest-dhcp", "devices on '%s' would not be given an address", n.Name)
		}
	}
}

// FATAL — "WAN interface has neither DHCP client nor static address".
func (p *predictor) wanAddressing() {
	switch p.in.Doc.WAN.Type {
	case "pppoe":
		if len(p.objects("/interface/pppoe-client")) > 0 {
			return
		}
	case "static":
		if _, ok := p.byKey("/ip/address", "wan:address"); ok {
			return
		}
	default:
		if len(p.objects("/ip/dhcp-client")) > 0 {
			return
		}
	}
	p.fatal("wan-addressing", "the router would have no way to get an internet address, so the internet connection would go down")
}

// FATAL — "bridge VLAN filtering enabled while the management VLAN is not a member".
func (p *predictor) managementVLAN() {
	filtering := false
	for _, o := range p.objects("/interface/bridge") {
		if o.Props["vlan-filtering"] == "yes" {
			filtering = true
		}
	}
	net := p.hostNetwork()
	if !filtering || net == nil || net.Kind == "main" {
		return // the main network is the bridge itself and needs no tagged member
	}
	want := fmt.Sprintf("%d", net.VLAN)
	for _, o := range p.objects("/interface/bridge/vlan") {
		if o.Props["vlan-ids"] == want && strings.Contains(o.Props["tagged"], "bridge") {
			return
		}
	}
	p.fatal("management-vlan", "VLAN separation is switched on, but '%s' — the network Amberwall is on — is not carried through the router's bridge, so Amberwall would lose access.", net.Name)
}

// FATAL — "a Wi-Fi SSID's network no longer exists".
func (p *predictor) ssidNetworks() {
	for i := range p.in.Doc.Wifi.SSIDs {
		s := &p.in.Doc.Wifi.SSIDs[i]
		if p.in.Doc.Network(s.Network) == nil {
			p.fatal("ssid-network", "the Wi-Fi network '%s' points at a network that no longer exists", s.Name)
		}
	}
}

// RISKY — "DHCP range change on the host's network" and "changing the main
// subnet (host must re-lease)". CHECK THIS — the same two checks on every
// other network (dhcp-range and network-renumber, M5c spec §4.2): the plan
// changes the network's pool (aw:net:<key>:pool), or its address range (an
// OpSet of address on aw:net:<key>:dhcp-net). The Amberwall computer's own
// network keeps its two rules and their promotion, and draws no second
// warning from the new ones.
func (p *predictor) dhcpRangeAndSubnet() {
	host := p.hostNetwork()
	for i := range p.in.Doc.Networks {
		n := &p.in.Doc.Networks[i]
		ranged := p.planSet("/ip/pool", "aw:net:"+n.Key+":pool").Kind == OpSet
		renumbered := p.renumbered(n.Key)
		if host != nil && n.Key == host.Key {
			if ranged {
				p.risky("host-dhcp-range", "the range of addresses handed out on '%s' changes; devices holding an address outside the new range have to ask for a new one", n.Name)
			}
			if renumbered {
				p.risky("main-subnet-change", "'%s' changes address range; every device — including the computer running Amberwall — has to re-lease its address before it works again", n.Name)
			}
			continue
		}
		if ranged {
			p.strand("dhcp-range", "the range of addresses handed out on '%s' would change; devices on it holding an address outside the new range would have to ask for a new one", n.Name)
		}
		if renumbered {
			p.strand("network-renumber", "'%s' would change address range; every device on it would have to ask for a new address before it works again", n.Name)
		}
	}
}

// renumbered reports whether the plan changes the address range of the
// network with key: an OpSet of address on its DHCP network row.
func (p *predictor) renumbered(key string) bool {
	_, ok := p.planSet("/ip/dhcp-server/network", "aw:net:"+key+":dhcp-net").Props["address"]
	return ok
}

// CHECK THIS — "the router's address on a network moves" (gateway-change,
// M5c spec §4.2), on every network: the plan sets the address of the
// network's own row (aw:net:<key>:address, gateway/prefix length). A network
// the plan renumbers, or only grows or shrinks, draws network-renumber or
// main-subnet-change instead, whose sentence already says every device has
// to ask for a new address; so when this fires the range is unchanged, and
// the gateway itself moved. Remote access's own address is vpn-reconnect's.
func (p *predictor) gatewayChange() {
	for i := range p.in.Doc.Networks {
		n := &p.in.Doc.Networks[i]
		op := p.planSet("/ip/address", "aw:net:"+n.Key+":address")
		if _, moved := op.Props["address"]; !moved || p.renumbered(n.Key) {
			continue
		}
		p.strand("gateway-change", "the router's address on '%s' would move from %s to %s; devices on it would lose the internet until they reconnect",
			n.Name, addressOf(op.Prev["address"]), addressOf(op.Props["address"]))
	}
}

// addressOf is the address an /ip/address row's address property holds
// (192.168.88.1/24 holds 192.168.88.1), or the zero Addr when it holds none.
func addressOf(cidr string) netip.Addr {
	pfx, err := netip.ParsePrefix(cidr)
	if err != nil {
		return netip.Addr{}
	}
	return pfx.Addr()
}

// CHECK THIS — "a network port leaves its network" (port-removed and
// port-moved, M5c spec §4.2): the plan removes a network's port row
// (aw:net:<key>:port:<port>), or a network port row someone added outside
// Amberwall (removedPort). When the same change adds that port to another
// network, the port moves there; otherwise it is left on no network. A
// network whose VLAN changes sets its ports' pvid and removes none, and a
// port added is new, so neither is warned.
func (p *predictor) portMoves() {
	for _, op := range p.in.Plan.Ops {
		port, ok := p.removedPort(op)
		if !ok {
			continue
		}
		if to, moved := p.portAddedTo(port); moved {
			if to != nil {
				p.strand("port-moved", "the network port %s would move to '%s'; anything plugged into it would drop off until it reconnects there", port, to.Name).Devices = p.wiredDevices(port)
			}
			continue
		}
		p.strand("port-removed", "the network port %s would no longer be on any network; anything plugged into it would drop off", port).Devices = p.wiredDevices(port)
	}
}

// bridgePort reports whether op is an op of kind on a network's port row,
// aw:net:<key>:port:<port>, with the network's key and the port.
func bridgePort(op Op, kind OpKind) (key, port string, ok bool) {
	if op.Kind != kind || op.Menu != "/interface/bridge/port" {
		return "", "", false
	}
	rest, ok := strings.CutPrefix(op.Ref, "aw:net:")
	if !ok {
		return "", "", false
	}
	return strings.Cut(rest, ":port:")
}

// removedPort reports whether op removes a network port row, and its port:
// from the ref of Amberwall's own row (bridgePort), or from the interface of
// a row someone added outside Amberwall, which has no such ref (launch-safety
// spec O4).
func (p *predictor) removedPort(op Op) (string, bool) {
	if _, port, ok := bridgePort(op, OpRemove); ok {
		return port, true
	}
	if row, ok := p.removedAddition(op); ok && op.Menu == "/interface/bridge/port" {
		return row.Props["interface"], true
	}
	return "", false
}

// removedAddition reports whether op removes a row someone added to the
// router outside Amberwall, and the row as the router has it now
// (launch-safety spec O4): a row with neither Amberwall's comment nor a name
// Amberwall owns. Only putting the router back with "Also remove anything that
// was added" ticked plans one (Options.RemoveUntagged). The removal of an
// Amberwall row, and every op that is not a removal, is not one.
func (p *predictor) removedAddition(op Op) (Row, bool) {
	if op.Kind != OpRemove {
		return Row{}, false
	}
	m, _ := render.MenuFor(op.Menu)
	st, _ := p.in.Live.Menu(op.Menu)
	for _, row := range st.Rows {
		if row.ID == op.ID {
			return row, row.Ref.Kind != RefAW && !m.Owns(row.Props)
		}
	}
	return Row{}, false
}

// CHECK THIS — "this removes things someone added" (removes-additions,
// launch-safety spec O4): the plan removes rows someone added to the router
// outside Amberwall (removedAddition). Amberwall has no copy of them, so it
// can't put them back, and Ignore this on a row keeps it out of the plan. It
// is not a lockout, so it is never promoted (p.strand): the guards above
// refuse the removals that would cut Amberwall off.
func (p *predictor) removesAdditions() {
	n := 0
	for _, op := range p.in.Plan.Ops {
		if _, ok := p.removedAddition(op); ok {
			n++
		}
	}
	switch {
	case n == 1:
		p.strand("removes-additions", "This removes one thing someone added to the router outside Amberwall. Amberwall didn't make it and can't put it back. To keep it, choose Ignore this on it under the router's changes first.")
	case n > 1:
		p.strand("removes-additions", "This removes %d things someone added to the router outside Amberwall. Amberwall didn't make them and can't put them back. To keep one, choose Ignore this on it under the router's changes first.", n)
	}
}

// BLOCKED — "a row someone added holds what an add needs" (held-value): the
// plan adds a row on a menu where RouterOS lets only one row hold a value
// (heldAlone), and the router has a row someone added outside Amberwall
// that holds one of the add's, which the plan neither removes nor sets.
// RouterOS refuses the add, so the apply would stop part-way. Diff takes
// over such a row when it copies Amberwall's (takeOverRow); this is the row
// that differs. One finding per row, however many adds it blocks.
func (p *predictor) heldValue() {
	touched := map[menuRow]bool{} // the rows the plan removes or sets
	for _, op := range p.in.Plan.Ops {
		if op.Kind == OpRemove || op.Kind == OpSet {
			touched[menuRow{op.Menu, op.ID}] = true
		}
	}
	raised := map[menuRow]bool{}
	for _, op := range p.in.Plan.Ops {
		if op.Kind != OpAdd {
			continue
		}
		m, _ := render.MenuFor(op.Menu)
		st, _ := p.in.Live.Menu(op.Menu)
		for _, row := range st.Rows {
			r := menuRow{op.Menu, row.ID}
			if row.Ref.Kind == RefAW || m.Owns(row.Props) || touched[r] || raised[r] ||
				!sharesHeldValue(op.Menu, row.Props, op.Props) {
				continue
			}
			raised[r] = true
			what, named := addedWords(op.Menu, row.Props)
			p.fatal("held-value", "this change is refused: the router already has %s %s someone added outside Amberwall%s, and it can't keep Amberwall's beside it. Remove that one on the router first, then review this change again.", article(what), what, named)
		}
	}
}

// portAddedTo reports whether the plan adds port to a network in the same
// change, and that network, or nil when the document does not have it (only
// an input built by hand; the renderer refuses such a document).
func (p *predictor) portAddedTo(port string) (*intent.Network, bool) {
	for _, op := range p.in.Plan.Ops {
		if key, added, ok := bridgePort(op, OpAdd); ok && added == port {
			return p.in.Doc.Network(key), true
		}
	}
	return nil, false
}

// wiredDevices names the devices the router sees behind port now
// (PredictInput.Wired).
func (p *predictor) wiredDevices(port string) []FindingDevice {
	var out []FindingDevice
	for _, w := range p.in.Wired {
		if w.Port == port {
			out = append(out, FindingDevice{ID: w.ID, Name: w.Name})
		}
	}
	return out
}

// RISKY — "disabling winbox (escape hatch)".
func (p *predictor) winbox() {
	if o, ok := p.byTarget("/ip/service", "winbox"); ok && o.Props["disabled"] == "yes" {
		p.risky("winbox-off", "the router's WinBox recovery access would be switched off; keep it on unless you are sure you have another way in")
	}
}

// RISKY — "removing all SSIDs", widened to "the plan switches off the last
// Wi-Fi" (M5c spec §4.2). Every network removed, every network switched off
// and every radio switched off all end with no enabled network on a radio
// that is on. The rule reads the plan as well as the document: before M5c it
// read the document alone, and so it repeated on every apply while Wi-Fi
// stayed off. When all Wi-Fi goes, this one finding speaks for every band, in
// place of radio-off's.
func (p *predictor) ssids() {
	if p.lastWifiGoesOff() {
		p.risky("no-ssids", "every Wi-Fi network would go off the air; anything connected over Wi-Fi would drop off").Devices = p.wifiDevices("", "")
	}
}

// lastWifiGoesOff reports whether the plan switches off the last Wi-Fi: it
// switches a radio off, and afterwards no enabled network is on a radio that
// is on.
func (p *predictor) lastWifiGoesOff() bool {
	switchedOff := false
	for _, band := range wifiBandOrder {
		switchedOff = switchedOff || p.radioSwitchedOff(band)
	}
	return switchedOff && !p.wifiOnAir()
}

// radioSwitchedOff reports whether the plan switches band's radio off: an
// OpSet of disabled=yes on its row. The row goes off when the document
// switches the radio off, and also when no enabled network is left on the
// band or the band's first network is switched off. A radio that was already
// off has no such op, whatever else the plan changes.
func (p *predictor) radioSwitchedOff(band string) bool {
	for _, op := range p.in.Plan.Ops {
		if op.Kind == OpSet && op.Menu == "/interface/wifi" && op.Ref == "aw:wifi:radio:"+band && op.Props["disabled"] == "yes" {
			return true
		}
	}
	return false
}

// wifiOnAir reports whether the document, after the plan, has an enabled
// network on a radio that is on.
func (p *predictor) wifiOnAir() bool {
	for _, band := range wifiBandOrder {
		if p.in.Doc.Wifi.Radios[band].Enabled && p.enabledNetworkOn(band) {
			return true
		}
	}
	return false
}

// enabledNetworkOn reports whether an enabled network carries band.
func (p *predictor) enabledNetworkOn(band string) bool {
	for i := range p.in.Doc.Wifi.SSIDs {
		s := &p.in.Doc.Wifi.SSIDs[i]
		if s.IsEnabled() && hasWifiBand(s.Bands, band) {
			return true
		}
	}
	return false
}

// wifiBandOrder mirrors render's own band order (unexported there), so a
// document that trips this rule on both bands reports them in a stable,
// deterministic sequence rather than whatever order ranging over
// render.MasterSSIDs's map would happen to produce.
var wifiBandOrder = []string{"2g", "5g"}

// wifiBandLabels renders each Wi-Fi band's plain-language name, for every
// sentence that names a band.
var wifiBandLabels = map[string]string{"2g": "2.4 GHz", "5g": "5 GHz"}

// wifiOtherBand is the band a device can move to when it loses one.
var wifiOtherBand = map[string]string{"2g": "5g", "5g": "2g"}

func ssidByKey(doc *intent.Document, key string) *intent.SSID {
	for i := range doc.Wifi.SSIDs {
		if doc.Wifi.SSIDs[i].Key == key {
			return &doc.Wifi.SSIDs[i]
		}
	}
	return nil
}

// wifiDevices names the devices seen on Wi-Fi (PredictInput.Stations) on the
// network with key, or on any network when key is empty, and on band, or on
// any band when band is empty.
func (p *predictor) wifiDevices(key, band string) []FindingDevice {
	var out []FindingDevice
	for _, s := range p.in.Stations {
		if (key == "" || s.SSID == key) && (band == "" || s.Band == band) {
			out = append(out, FindingDevice{ID: s.ID, Name: s.Name})
		}
	}
	return out
}

// RISKY — "a disabled SSID holds a band's master slot" (ssid-master-off).
// render.MasterSSIDs's binding is stable by design (the first SSID per band
// in document order, regardless of Enabled) precisely so that switching an
// SSID on or off never reassigns which network the physical radio carries —
// see that function's doc comment for what goes wrong if it did. The price
// of that stability is that switching off the SSID which happens to hold a
// band's master slot disables the physical radio itself, silently taking
// every other enabled SSID sharing that band off the air too; this warns
// about exactly that, once per affected band. A band whose radio is switched
// off is skipped: nothing on it is on the air anyway (M5b spec §5.3).
func (p *predictor) ssidMasterOff() {
	for _, band := range wifiBandOrder {
		if master, other := p.masterOffCase(band); master != nil {
			p.risky("ssid-master-off", "switching off '%s' also takes '%s' off the air on the %s band", master.Name, other.Name, wifiBandLabels[band])
		}
	}
}

// masterOffCase is ssid-master-off's case on band: the band's first network,
// switched off while the band's radio is on, and the first other enabled
// network on the band, which goes off the air with it. Both are nil when the
// rule does not speak for band.
func (p *predictor) masterOffCase(band string) (master, other *intent.SSID) {
	masterKey, ok := render.MasterSSIDs(p.in.Doc)[band]
	if !ok || !p.in.Doc.Wifi.Radios[band].Enabled {
		return nil, nil
	}
	master = ssidByKey(p.in.Doc, masterKey)
	if master == nil || master.IsEnabled() {
		return nil, nil
	}
	for i := range p.in.Doc.Wifi.SSIDs {
		s := &p.in.Doc.Wifi.SSIDs[i]
		if s.Key != masterKey && s.IsEnabled() && hasWifiBand(s.Bands, band) {
			return master, s
		}
	}
	return nil, nil
}

func hasWifiBand(bands []string, band string) bool {
	for _, b := range bands {
		if b == band {
			return true
		}
	}
	return false
}

// CHECK THIS — "a radio switched off" (radio-off, M5c spec §4.2): the plan
// switches band's radio off because the document switched it off, while an
// enabled network is on the band. The radio's row also goes off when no
// enabled network is left on the band, and when the band's first network is
// switched off, which is ssid-master-off's or wifi-off's to say. When all
// Wi-Fi goes off, no-ssids speaks for every band instead.
func (p *predictor) radioOff() {
	for _, band := range wifiBandOrder {
		if p.radioOffCase(band) {
			p.strand("radio-off", "the %s radio would be switched off; devices on %s that cannot move to %s would drop off",
				wifiBandLabels[band], wifiBandLabels[band], wifiBandLabels[wifiOtherBand[band]]).Devices = p.wifiDevices("", band)
		}
	}
}

// radioOffCase reports whether radio-off speaks for band.
func (p *predictor) radioOffCase(band string) bool {
	return p.radioSwitchedOff(band) && !p.in.Doc.Wifi.Radios[band].Enabled &&
		p.enabledNetworkOn(band) && !p.lastWifiGoesOff()
}

// CHECK THIS — "a network leaves a band" (band-dropped, M5c spec §4.2): the
// plan removes a network's configuration on a band that was on the air
// (aw:wifi:cfg:<key>:<band>), so its devices that cannot move to the other
// band drop off; or it removes the whole network, and everything on it drops
// off. Either names the network as its devices know it, from the router's
// row. A band whose radio the document switches off, with a network still on
// it, is radio-off's to say, and all Wi-Fi going off is no-ssids'. A network
// that is switched off is wifi-off's to say: all of its devices drop off, not
// only those on one band.
func (p *predictor) bandDropped() {
	if p.lastWifiGoesOff() {
		return
	}
	removed := map[string]bool{} // a removed network is named once, whatever bands it had
	for _, op := range p.in.Plan.Ops {
		key, band, ok := removedWifiConfiguration(op)
		if !ok || !p.radioWasOn(band) || p.radioOffCase(band) {
			continue
		}
		name := p.liveWifiName(op)
		if s := ssidByKey(p.in.Doc, key); s != nil {
			if s.IsEnabled() {
				p.strand("band-dropped", "the Wi-Fi network '%s' would no longer be on %s; devices on it that cannot move to %s would drop off",
					name, wifiBandLabels[band], wifiBandLabels[wifiOtherBand[band]]).Devices = p.wifiDevices(key, band)
			}
			continue
		}
		if !removed[key] {
			removed[key] = true
			p.strand("band-dropped", "the Wi-Fi network '%s' would be removed; every device on it would drop off", name).Devices = p.wifiDevices(key, "")
		}
	}
}

// removedWifiConfiguration reads the network key and band out of an OpRemove
// of a network's configuration, aw:wifi:cfg:<key>:<band>. A key never holds a
// colon (intent.KeyPattern). The idle configuration a band's radio carries
// while no network uses it is not a network's.
func removedWifiConfiguration(op Op) (key, band string, ok bool) {
	if op.Kind != OpRemove || op.Menu != "/interface/wifi/configuration" {
		return "", "", false
	}
	rest, ok := strings.CutPrefix(op.Ref, "aw:wifi:cfg:")
	if !ok {
		return "", "", false
	}
	return strings.Cut(rest, ":")
}

// radioWasOn reports whether band's radio was on the air before the plan. A
// plan that switches the radio off or on carries the router's value in
// Op.Prev; otherwise the router's row already reads as the rendered one.
func (p *predictor) radioWasOn(band string) bool {
	op := p.planSet("/interface/wifi", "aw:wifi:radio:"+band)
	if _, switched := op.Props["disabled"]; switched {
		return op.Prev["disabled"] != "yes"
	}
	o, ok := p.byKey("/interface/wifi", "wifi:radio:"+band)
	return ok && o.Props["disabled"] != "yes"
}

// liveWifiName is the name a removed configuration broadcast, from the
// router's own row: the name its devices know, which the document may have
// changed or no longer holds.
func (p *predictor) liveWifiName(op Op) string {
	row, _ := p.in.Live.Row(op.Menu, Ref{Kind: RefAW, Value: strings.TrimPrefix(op.Ref, string(RefAW)+":")})
	return row.Props["ssid"]
}

// CHECK THIS — "a Wi-Fi network switched off" (wifi-off, M5c final review
// F1): the plan switches off a network that was on the air, and every device
// on it drops off. It warns once for the network, whatever bands it is on,
// and names it as its devices know it: by the name it had, when the plan
// renames it. A network that was off the air strands nobody, so one the
// router already has switched off draws nothing, and nor does applying
// again. When all Wi-Fi goes off, no-ssids speaks for every network instead;
// and a band's first network, whose switching off takes another network off
// the air with it, is ssid-master-off's to say. A band's first network alone
// on its band warns here, as any other network does. A network removed is
// band-dropped's.
func (p *predictor) wifiOff() {
	if p.lastWifiGoesOff() {
		return
	}
	for i := range p.in.Doc.Wifi.SSIDs {
		s := &p.in.Doc.Wifi.SSIDs[i]
		if s.IsEnabled() || !p.wifiWasOnAir(s.Key) || p.masterOffNames(s.Key) {
			continue
		}
		name := s.Name
		if old, ok := p.wifiRenamed(s.Key); ok {
			name = old
		}
		p.strand("wifi-off", "the Wi-Fi network '%s' would be switched off; every device on it would drop off", name).Devices = p.wifiDevices(s.Key, "")
	}
}

// masterOffNames reports whether ssid-master-off names the network with key
// as a band's first network, switched off.
func (p *predictor) masterOffNames(key string) bool {
	for _, band := range wifiBandOrder {
		if master, _ := p.masterOffCase(band); master != nil && master.Key == key {
			return true
		}
	}
	return false
}

// CHECK THIS — "devices have to join a network again" (wifi-reconnect, M5c
// spec §4.2), on any one of four changes to a network that stays: its name
// (an OpSet of ssid on its configurations); its password (passphrase in an
// OpSet's Props: the property is write-only, so it is never in Op.Prev); its
// security (authentication-types in an OpSet's Props: every device on the
// network drops off when it changes); or the network moving onto another
// network (its datapath's VLAN changes, and not because its own network was
// renumbered). Security has four sentences: narrowed (the router's
// authentication-types lists wpa2-psk and the new value does not), where a
// device that cannot use WPA3 stays off; open (the router's
// authentication-types is empty, as it is on a network anyone can join),
// where a device that joined without a password stays off until it is given
// one; WPA3 offered beside WPA2 (both list wpa2-psk, and only the new value
// lists wpa3-psk); and any other change. Under the last two, devices rejoin
// by themselves. Beside a new name or password, whose own sentence says
// every device drops off until it is given that, only the narrowed one is
// said.
// Each change warns once for the network, whatever bands it is on, and names
// it as its devices know it: by the name it had, when the plan renames it.
// Hiding a network and its client isolation are not warned (M5c spec §4.6).
// Only a network that was on the air before the change and stays on the air
// after it warns: nobody is on a network that was off the air, and one that
// goes off the air loses its devices whatever it is called, which radio-off,
// no-ssids, ssid-master-off or wifi-off says.
func (p *predictor) wifiReconnect() {
	for i := range p.in.Doc.Wifi.SSIDs {
		s := &p.in.Doc.Wifi.SSIDs[i]
		if !p.wifiWasOnAir(s.Key) || !p.wifiStaysOnAir(s) {
			continue
		}
		name := s.Name
		if old, ok := p.wifiRenamed(s.Key); ok {
			name = old
			p.strand("wifi-reconnect", "the Wi-Fi network '%s' would be renamed '%s'; every device on it would drop off until it is connected to '%s'", old, s.Name, s.Name).Devices = p.wifiDevices(s.Key, "")
		}
		sec := p.planSet("/interface/wifi/security", "aw:wifi:sec:"+s.Key)
		if _, ok := sec.Props["passphrase"]; ok {
			p.strand("wifi-reconnect", "the Wi-Fi password for '%s' would change; every device on it would drop off until it is given the new password", name).Devices = p.wifiDevices(s.Key, "")
		}
		if now, changed := sec.Props["authentication-types"]; changed {
			was := sec.Prev["authentication-types"]
			// A new name or password says every device drops off until it is
			// given that, so beside one, a change of security says nothing of
			// devices rejoining by themselves.
			_, newPassword := sec.Props["passphrase"]
			_, renamed := p.wifiRenamed(s.Key)
			switch {
			case acceptsWPA2(was) && !acceptsWPA2(now):
				p.strand("wifi-reconnect", "the Wi-Fi network '%s' would stop accepting WPA2; devices on it that cannot use WPA3 would drop off", name).Devices = p.wifiDevices(s.Key, "")
			case newPassword || renamed:
				// The name's or the password's sentence says it.
			case was == "":
				// The network was open: the router shows one with no
				// authentication types, and Prev leaves out an empty value.
				// A device that joined it then was never given the password.
				p.strand("wifi-reconnect", "the Wi-Fi network '%s' would start asking for a password; devices that joined it without one would drop off until they are given the password", name).Devices = p.wifiDevices(s.Key, "")
			case acceptsWPA2(was) && !acceptsWPA3(was) && acceptsWPA3(now):
				p.strand("wifi-reconnect", "the Wi-Fi network '%s' would start offering WPA3 beside WPA2; devices on it drop off for a few seconds and rejoin by themselves", name).Devices = p.wifiDevices(s.Key, "")
			default:
				p.strand("wifi-reconnect", "the Wi-Fi network '%s' would change how devices join it; devices on it drop off for a few seconds and rejoin by themselves", name).Devices = p.wifiDevices(s.Key, "")
			}
		}
		if n := p.wifiMovedOnto(s); n != nil {
			p.strand("wifi-reconnect", "the Wi-Fi network '%s' would move onto the network '%s'; every device on it would drop off and reconnect there", name, n.Name).Devices = p.wifiDevices(s.Key, "")
		}
	}
}

// wifiWasOnAir reports whether the network with key was on the air before the
// plan: switched on on the router, on a band whose radio was on. A band's
// first network is its radio's own configuration, so the radio's row is off
// when either is; every other network on the band has a row of its own (M5b
// spec §5.2), read from the router because the plan may remove it.
func (p *predictor) wifiWasOnAir(key string) bool {
	for _, band := range wifiBandOrder {
		if !p.radioWasOn(band) {
			continue
		}
		if p.radioCarried(band) == render.WifiConfigName(key, band) {
			return true
		}
		if row, ok := p.in.Live.Row("/interface/wifi", Ref{Kind: RefAW, Value: "wifi:if:" + key + ":" + band}); ok && row.Props["disabled"] != "yes" {
			return true
		}
	}
	return false
}

// radioCarried is the configuration band's radio carried before the plan,
// read as radioWasOn reads its state: the op's Prev when the plan changes it,
// and otherwise the rendered row, which then reads as the router's.
func (p *predictor) radioCarried(band string) string {
	op := p.planSet("/interface/wifi", "aw:wifi:radio:"+band)
	if _, changed := op.Props["configuration"]; changed {
		return op.Prev["configuration"]
	}
	o, _ := p.byKey("/interface/wifi", "wifi:radio:"+band)
	return o.Props["configuration"]
}

// wifiStaysOnAir reports whether s is on the air after the plan: switched on
// in the document, on a band whose radio row is on as rendered. That row is
// off when the document switches the radio off, and also when it switches off
// the band's first network, whose configuration the radio carries: that takes
// every network on the band off the air, which ssid-master-off or wifi-off
// says.
func (p *predictor) wifiStaysOnAir(s *intent.SSID) bool {
	if !s.IsEnabled() {
		return false
	}
	for _, band := range s.Bands {
		if o, ok := p.byKey("/interface/wifi", "wifi:radio:"+band); ok && o.Props["disabled"] != "yes" {
			return true
		}
	}
	return false
}

// planSet is the plan's OpSet on one row, or the zero Op when the plan does
// not change the row. A row the plan adds is new, so nobody is on it yet.
func (p *predictor) planSet(menu, ref string) Op {
	for _, op := range p.in.Plan.Ops {
		if op.Kind == OpSet && op.Menu == menu && op.Ref == ref {
			return op
		}
	}
	return Op{}
}

// wifiRenamed reports whether the plan renames the network with key, and the
// name it broadcast before, from Op.Prev.
func (p *predictor) wifiRenamed(key string) (old string, ok bool) {
	for _, band := range wifiBandOrder {
		op := p.planSet("/interface/wifi/configuration", "aw:wifi:cfg:"+key+":"+band)
		if _, renamed := op.Props["ssid"]; renamed {
			return op.Prev["ssid"], true
		}
	}
	return "", false
}

// acceptsWPA2 reports whether an authentication-types value lists wpa2-psk.
func acceptsWPA2(types string) bool {
	return containsProp(strings.Split(types, ","), "wpa2-psk")
}

// acceptsWPA3 reports whether an authentication-types value lists wpa3-psk.
func acceptsWPA3(types string) bool {
	return containsProp(strings.Split(types, ","), "wpa3-psk")
}

// wifiMovedOnto is the network s moves onto, or nil when it stays where it
// was. The plan changes its datapath's VLAN (vlan-id on aw:wifi:dp:<key>)
// both when s moves and when its own network is renumbered, so s moved
// unless the VLAN it was on (Op.Prev; none on the untagged main network) is
// the one its network had on the router (its VLAN interface's vlan-id). The
// main network has no VLAN interface, and a network the plan adds has none
// yet, so moving onto either counts.
func (p *predictor) wifiMovedOnto(s *intent.SSID) *intent.Network {
	op := p.planSet("/interface/wifi/datapath", "aw:wifi:dp:"+s.Key)
	if _, changed := op.Props["vlan-id"]; !changed {
		return nil
	}
	n := p.in.Doc.Network(s.Network)
	if n == nil {
		return nil // its network is gone: ssid-network's to say, and fatal
	}
	if row, ok := p.in.Live.Row("/interface/vlan", Ref{Kind: RefAW, Value: "net:" + n.Key + ":vlan"}); ok && row.Props["vlan-id"] == op.Prev["vlan-id"] {
		return nil // its own network was renumbered, and it went along
	}
	return n
}

// RISKY — "WireGuard subnet overlapping a LAN".
func (p *predictor) vpnOverlap() {
	wg := p.in.Doc.VPN.WireGuard
	if !wg.Enabled {
		return
	}
	vpn, err := netip.ParsePrefix(wg.Subnet)
	if err != nil {
		return
	}
	for i := range p.in.Doc.Networks {
		lan, err := netip.ParsePrefix(p.in.Doc.Networks[i].Subnet)
		if err != nil {
			continue
		}
		if lan.Overlaps(vpn) {
			p.risky("vpn-overlap", "remote access uses the same addresses as '%s', which usually stops it from reaching anything at home", p.in.Doc.Networks[i].Name)
		}
	}
}

// CHECK THIS — "remote access moves" (vpn-reconnect, M5c spec §4.2): the plan
// changes the port remote access answers on (listen-port on aw:vpn:wg), or
// moves its range of addresses (the router's own remote-access address,
// aw:vpn:address, moves: a range that only grows or shrinks keeps it, and
// every device's code keeps working). Every device set up for remote access
// holds the old port and the old addresses in its code, so each change warns
// once, and only while a device set up before the change stays set up.
// Switching remote access on or off adds or removes these rows, and is not
// warned.
func (p *predictor) vpnReconnect() {
	if len(p.remoteAccessDevices()) == 0 {
		return
	}
	wg := p.planSet("/interface/wireguard", "aw:vpn:wg")
	if port, ok := wg.Props["listen-port"]; ok {
		p.strand("vpn-reconnect", "remote access would move from port %s to port %s; no device set up for remote access could reach your home until its code is replaced", wg.Prev["listen-port"], port).Devices = p.remoteAccessDevices()
	}
	addr := p.planSet("/ip/address", "aw:vpn:address")
	if was, now := addressOf(addr.Prev["address"]), addressOf(addr.Props["address"]); was.IsValid() && now.IsValid() && was != now {
		p.strand("vpn-reconnect", "remote access would use a different range of addresses; no device set up for remote access could reach your home until its code is replaced").Devices = p.remoteAccessDevices()
	}
}

// remoteAccessDevices names every device set up for remote access on the
// router (a peer row, aw:vpn:peer:<key>) that is still set up after the
// change: by its name, or by its key when it has none, so no entry is blank.
// None has a device ID.
func (p *predictor) remoteAccessDevices() []FindingDevice {
	st, ok := p.in.Live.Menu("/interface/wireguard/peers")
	if !ok {
		return nil
	}
	var out []FindingDevice
	for _, row := range st.Rows {
		if row.Ref.Kind != RefAW {
			continue
		}
		if _, kept := p.byKey("/interface/wireguard/peers", row.Ref.Value); kept {
			out = append(out, FindingDevice{Name: p.peerName(strings.TrimPrefix(row.Ref.Value, "vpn:peer:"))})
		}
	}
	return out
}

// peerName is the name of the device set up for remote access with key, or
// the key when it has no name.
func (p *predictor) peerName(key string) string {
	for _, peer := range p.in.Doc.VPN.WireGuard.Peers {
		if peer.Key == key && peer.Name != "" {
			return peer.Name
		}
	}
	return key
}
