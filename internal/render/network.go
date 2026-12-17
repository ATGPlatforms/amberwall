package render

import (
	"net/netip"
	"strconv"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

// The interface lists the renderer creates. WANList is the one the internet
// arrives on; every other name is LAN-side.
const (
	WANList   = "WAN"
	LANList   = "LAN"
	GuestList = "GUEST"
	VPNList   = "VPN"
)

// interfaceLists is the order lanCore() creates them in.
var interfaceLists = []string{WANList, LANList, GuestList, VPNList}

// InterfaceLists returns every interface list the renderer creates, in render
// order.
func InterfaceLists() []string { return append([]string(nil), interfaceLists...) }

// LANSideLists returns every interface list the renderer creates except the
// internet-facing one.
//
// Exported because reconcile's audit needs exactly this set and must not keep
// a second copy of it (ruling R46): item nine exempts a firewall rule pinned
// to a LAN-side list from "somebody opened a way in from the internet", and a
// fifth list added here that the audit did not know about would make it call a
// legitimate rule a way in. A list a household invented is never exempt —
// only the ones this renderer created, whose contents Amberwall decides — so
// this is a closed set on purpose, not a lookup of whatever the router holds.
func LANSideLists() []string {
	out := make([]string, 0, len(interfaceLists)-1)
	for _, l := range interfaceLists {
		if l != WANList {
			out = append(out, l)
		}
	}
	return out
}

// networkFor returns the network whose subnet contains ip, or nil.
func (b *builder) networkFor(ip string) *intent.Network {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return nil
	}
	for i := range b.doc.Networks {
		if p, err := netip.ParsePrefix(b.doc.Networks[i].Subnet); err == nil && p.Contains(addr) {
			return &b.doc.Networks[i]
		}
	}
	return nil
}

// lanCore renders what keeps the router reachable from the household's own
// network (M5c spec §2.6, step 2): the interface lists, the bridge, the LAN
// list member, the WAN port's list member, the main network's ports and
// address, its DHCP server straight after the address, which a device
// renewing its lease needs, and its reservations straight after the server.
// A device that asks for an address while the rest of the script runs, as a
// computer does when the reset drops its link, then gets its own and not the
// pool's next free one, which a reservation written later can't take back
// until that lease runs out. It runs straight after the service user and
// before the early guard and the WAN, so a script the router stops at any
// later line leaves a router Amberwall can reach from the LAN; the
// reservations are its last lines, so one the router refuses leaves the
// same. The WAN port's member sits beside the LAN's (launch-safety spec T2),
// so the early guard's in-interface-list=WAN rules match the port from their
// first line. Every other value here is Amberwall's own or pinned: the main
// network's subnet, gateway, DHCP range and lease time by the rules, its
// ports by the router's own facts (spec §2.6).
func (b *builder) lanCore() {
	for _, l := range interfaceLists {
		b.add("/interface/list", "net:list:"+lower(l), map[string]string{"name": l})
	}
	b.add("/interface/bridge", "net:bridge", map[string]string{"name": "bridge"})
	b.add("/interface/list/member", "net:member:lan:bridge", map[string]string{"interface": "bridge", "list": "LAN"})
	b.add("/interface/list/member", "net:member:wan:"+b.doc.WAN.Interface, map[string]string{"interface": b.doc.WAN.Interface, "list": "WAN"})
	main := b.mainNetwork()
	b.bridgePorts(main)
	b.addressAndDHCP(main)
	b.reservations(true)
}

// bridgePorts puts a network's wired ports on the bridge, in the network's
// VLAN.
func (b *builder) bridgePorts(n *intent.Network) {
	for _, port := range n.Ports {
		b.add("/interface/bridge/port", "net:"+n.Key+":port:"+port, map[string]string{"bridge": "bridge", "interface": port, "pvid": strconv.Itoa(n.VLAN)})
	}
}

// addressAndDHCP renders a network's gateway address and the DHCP server
// that hands out the rest of its subnet: the pool, the server, and the
// network row that tells a device its gateway, DNS server and NTP server.
func (b *builder) addressAndDHCP(n *intent.Network) {
	iface := networkInterface(n)
	b.add("/ip/address", "net:"+n.Key+":address", map[string]string{"address": n.Gateway + "/" + strconv.Itoa(prefixLen(n.Subnet)), "interface": iface})
	b.add("/ip/pool", "net:"+n.Key+":pool", map[string]string{"name": "aw-pool-" + n.Key, "ranges": n.DHCP.RangeStart + "-" + n.DHCP.RangeEnd})
	b.add("/ip/dhcp-server", "net:"+n.Key+":dhcp", map[string]string{
		"name": "aw-dhcp-" + n.Key, "interface": iface, "address-pool": "aw-pool-" + n.Key,
		"lease-time": n.DHCP.LeaseTime, "address-lists": "aw-net-" + n.Key,
	})
	b.add("/ip/dhcp-server/network", "net:"+n.Key+":dhcp-net", map[string]string{
		"address": n.Subnet, "gateway": n.Gateway, "dns-server": n.Gateway, "ntp-server": n.Gateway,
	})
}

// network renders the rest of the networks (M5c spec §2.6, step 5), after
// the LAN core and the WAN and in master §6.2's order: every other network's
// ports, VLAN and list member, then its address and DHCP server, then the
// reservations on those networks, and IPv6. The main network's reservations
// are in the LAN core. VLAN filtering itself is enabled by
// bridgeVLANFiltering.
func (b *builder) network() {
	for i := range b.doc.Networks {
		if n := &b.doc.Networks[i]; n.Kind != "main" {
			b.bridgePorts(n)
		}
	}
	for i := range b.doc.Networks {
		n := &b.doc.Networks[i]
		if n.Kind == "main" {
			continue
		}
		vlan := strconv.Itoa(n.VLAN)
		b.add("/interface/vlan", "net:"+n.Key+":vlan", map[string]string{"name": networkInterface(n), "interface": "bridge", "vlan-id": vlan})
		b.add("/interface/bridge/vlan", "net:"+n.Key+":bridge-vlan", map[string]string{"bridge": "bridge", "tagged": "bridge", "vlan-ids": vlan})
		b.add("/interface/list/member", "net:member:guest:"+networkInterface(n), map[string]string{"interface": networkInterface(n), "list": listForNetwork(n)})
	}
	for i := range b.doc.Networks {
		if n := &b.doc.Networks[i]; n.Kind != "main" {
			b.addressAndDHCP(n)
		}
	}
	b.reservations(false)
	b.ipv6()
}

// reservations renders a static lease for every device with a reserved
// address, in the document's order: the devices on the main network when
// onMain is true, and those on every other network when it is false. Each
// lease names its network's DHCP server, so it comes after that server.
func (b *builder) reservations(onMain bool) {
	for i := range b.doc.Devices {
		d := &b.doc.Devices[i]
		if d.ReservedIP == "" {
			continue
		}
		n := b.networkFor(d.ReservedIP)
		if n == nil {
			continue // validation rejects this; be defensive
		}
		if (n.Kind == "main") != onMain {
			continue
		}
		// Membership is not the lease's: RouterOS fills a lease's
		// address-lists only while the lease is bound, so a static lease made
		// for a device already on a dynamic one fills nothing until the device
		// next speaks DHCP (D2; bench 2026-09-19, probe 1). The lists are rows
		// of their own now (firewall()'s membership loop). Written empty
		// rather than omitted, because changedProps compares only the keys the
		// desired side has: an install from before this change holds
		// "aw-dev-…,aw-grp-…" on the lease, and only an explicit "" clears it.
		b.add("/ip/dhcp-server/lease", "dev:"+d.Key+":lease", map[string]string{
			"address": d.ReservedIP, "mac-address": upper(d.MAC), "server": "aw-dhcp-" + n.Key, "address-lists": "",
		})
	}
}

// wan renders the internet connection (M5c spec §2.6, step 3; step 4 since
// launch-safety spec T2's early guard). It runs after the LAN core: a static
// address or a PPPoE login is typed in the wizard, and one the router refuses
// when it runs still leaves the LAN reachable. The port's list member is in
// the LAN core; a PPPoE connection's own member comes last, because
// pppoe-wan is an interface the PPPoE client creates.
func (b *builder) wan() {
	w := b.doc.WAN
	switch w.Type {
	case "pppoe":
		b.add("/interface/pppoe-client", "wan:pppoe", map[string]string{
			"name": intent.PPPoEInterface, "interface": w.Interface, "user": w.PPPoE.Username, "password": w.PPPoE.Password,
			"add-default-route": "yes", "use-peer-dns": "no", "disabled": "no",
		})
	case "static":
		b.add("/ip/address", "wan:address", map[string]string{"address": w.Static.Address, "interface": w.Interface})
		b.add("/ip/route", "wan:route", map[string]string{"dst-address": "0.0.0.0/0", "gateway": w.Static.Gateway})
	default:
		// CHR creates its own DHCP client on the WAN interface within the first
		// few seconds of any fresh boot, before run-after-reset gets a chance to
		// run anything - confirmed against real RouterOS CHR 7.24.1 under QEMU
		// (Task 22's rig) and independent of no-defaults=yes. Without this, the
		// plain add below fails outright: "dhcp-client on that interface already
		// exists". This is a take-over-only, one-time tidy-up (raw: it never
		// becomes a managed object itself), so the add that follows stays a
		// completely ordinary, fully-managed one; it is a harmless no-op on a
		// hardware router that never had a client there to begin with.
		//
		// The interface is quoted like every other value (M5c spec §2.4): a
		// raw line reaches the router exactly as written, so a name that
		// closed the bracket would run as commands of its own. A plain name
		// stays bare.
		b.raw("/ip/dhcp-client remove [find interface=" + Quote(w.Interface) + "]")
		b.add("/ip/dhcp-client", "wan:dhcp-client", map[string]string{
			"interface": w.Interface, "add-default-route": "yes", "use-peer-dns": "no", "use-peer-ntp": "no",
		})
	}
	if w.Type == "pppoe" {
		b.add("/interface/list/member", "net:member:wan:"+intent.PPPoEInterface, map[string]string{"interface": intent.PPPoEInterface, "list": "WAN"})
	}
}

// ipv6 renders IPv6 for a household that has it on: the stack switched on,
// the DHCPv6 client, and with prefix delegation the LAN's address. With IPv6
// off it renders nothing, because the early guard has switched IPv6 off
// already.
func (b *builder) ipv6() {
	if !b.doc.WAN.IPv6.Enabled {
		return
	}
	b.setp("/ipv6/settings", "", "", map[string]string{"disable-ipv6": "no"})
	// The client asks on the interface the internet address arrives on:
	// pppoe-wan for a PPPoE WAN, the port otherwise (launch-safety spec T5).
	// pool-name is stated both ways (M5b spec §4.6): "" names no pool, and
	// a client that left it out would keep aw-pd on a router that used to
	// delegate. "!pool-name" does nothing on RouterOS 7.24.1.
	client := map[string]string{"interface": b.doc.WAN.InternetInterface(), "add-default-route": "yes", "use-peer-dns": "no",
		"request": "address", "pool-name": ""}
	if b.doc.WAN.IPv6.PrefixDelegation {
		client["request"] = "prefix"
		client["pool-name"] = "aw-pd"
	}
	b.add("/ipv6/dhcp-client", "wan:dhcpv6-client", client)
	if b.doc.WAN.IPv6.PrefixDelegation {
		// "::1/64", not "::1": RouterOS stores a from-pool address with its
		// /64 prefix length and reports it that way over REST, so the
		// short form is a phantom set on every diff (bench ax3, 7.24.1).
		// Once the pool holds a delegated prefix, RouterOS reports the whole
		// address, 2001:db8:200::1/64, and the live reader keeps this row's
		// part of it (Menu.PooledAddress).
		b.add("/ipv6/address", "net:main:address6", map[string]string{"address": "::1/64", "from-pool": "aw-pd", "interface": "bridge", "advertise": "yes"})
	}
}

// bridgeVLANFiltering is applied after every port and VLAN exists.
func (b *builder) bridgeVLANFiltering() {
	b.setp("/interface/bridge", "bridge", "", map[string]string{"vlan-filtering": "yes"})
}

func lower(s string) string {
	out := []byte(s)
	for i, c := range out {
		if c >= 'A' && c <= 'Z' {
			out[i] = c + 32
		}
	}
	return string(out)
}

func upper(s string) string {
	out := []byte(s)
	for i, c := range out {
		if c >= 'a' && c <= 'z' {
			out[i] = c - 32
		}
	}
	return string(out)
}
