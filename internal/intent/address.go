package intent

import (
	"encoding/binary"
	"net/netip"
)

// addresses holds the address rules of spec §2.3, which Validate does not.
// The router's menus these values reach take IPv4 only (the validation
// report's §1.4). So an address is IPv4: never IPv6, never the mapped
// ::ffff: form, which is IPv6 too, and never with a zone, which only IPv6
// has. A range is written from its first address, and the sentence gives
// that form. The remote-access range also holds the router and a device at
// least, and shares no address with a network, whose gateway would otherwise
// be put on the remote-access side (N10). A lookup server may be IPv6, but
// never with a zone: a zone is free text, and the servers are joined with
// commas.
//
// Nothing on a network can use its first or last address, so neither is a
// gateway, an end of the addresses a network hands out, or a device's fixed
// address, and a network holds at least 4 addresses (a /30): the router and
// a device between the two. The router has the remote-access range's next
// address after its first (render/vpn.go), so no remote-access device has
// it, and no two devices share a fixed address.
//
// A value Validate cannot read is Validate's problem, and no rule here
// repeats it. A setting the router is not given is not checked, as Validate
// does not check it: the fixed address while the connection is automatic,
// and remote access while it is off.
func (v *validator) addresses(d *Document) {
	if d.WAN.Type == "static" && d.WAN.Static != nil {
		s := d.WAN.Static
		// The fixed address is the router's own address with its network's
		// size, like 203.0.113.5/24, so it keeps its host bits.
		v.ipv4Range("wan.static.address", "static-wan-address-ipv4", s.Address, "The fixed address from your provider must be an IPv4 address and a size, like 203.0.113.5/24, not '%s'.", s.Address)
		v.ipv4("wan.static.gateway", "static-wan-gateway-ipv4", s.Gateway, "The gateway from your provider must be an IPv4 address, like 203.0.113.1, not '%s'.", s.Gateway)
	}
	var nets, lans []netInfo
	for i, n := range d.Networks {
		at := item("networks", n.Key, i)
		p := at + ".subnet"
		name := called(n.Name, n.Key)
		r, ok := v.ipv4Range(p, "network-subnet-ipv4", n.Subnet, "The subnet of '%s' must be an IPv4 address and a size, like 192.168.88.0/24, not '%s'.", name, n.Subnet)
		if !ok {
			continue
		}
		m := r.Masked()
		if m != r {
			v.addf(p, "network-subnet-host-bits", n.Subnet, "The subnet of '%s' must be written from its first address, as %s, not '%s'.", name, m, n.Subnet)
		}
		nets = append(nets, netInfo{name: name, prefix: m})
		if m.Bits() > 30 {
			v.addf(p, "network-subnet-size", n.Subnet, "The subnet of '%s' must hold at least 4 addresses (a /30), like 192.168.88.0/24, not '%s'.", name, n.Subnet)
			continue
		}
		// An address that doesn't parse is Validate's to refuse. Here it is
		// the zero address, which is no range's first or last.
		gw, _ := netip.ParseAddr(n.Gateway)
		first, _ := netip.ParseAddr(n.DHCP.RangeStart)
		last, _ := netip.ParseAddr(n.DHCP.RangeEnd)
		if endOf(m, gw) {
			v.addf(at+".gateway", "network-gateway-reserved", n.Gateway, "The gateway of '%s' can't be '%s': nothing on a network can use its first or last address.", name, n.Gateway)
		}
		if endOf(m, first) {
			v.addf(at+".dhcp.rangeStart", "dhcp-range-start-reserved", n.DHCP.RangeStart, "The first address to hand out on '%s' can't be '%s': nothing on a network can use its first or last address.", name, n.DHCP.RangeStart)
		}
		if endOf(m, last) {
			v.addf(at+".dhcp.rangeEnd", "dhcp-range-end-reserved", n.DHCP.RangeEnd, "The last address to hand out on '%s' can't be '%s': nothing on a network can use its first or last address.", name, n.DHCP.RangeEnd)
		}
		lans = append(lans, netInfo{name: name, prefix: m, gateway: gw})
	}
	v.fixedAddresses(d.Devices, lans)
	for i, r := range d.Rules {
		p := item("rules", r.Key, i) + ".target.value"
		name := called(r.Name, r.Key)
		switch tg := r.Target; tg.Type {
		case "ip":
			v.ipv4(p, "rule-address-ipv4", tg.Value, "The rule '%s' must name an IPv4 address, like 203.0.113.7, not '%s'.", name, tg.Value)
		case "cidr":
			if rng, ok := v.ipv4Range(p, "rule-range-ipv4", tg.Value, "The rule '%s' must name a range of IPv4 addresses, like 203.0.113.0/24, not '%s'.", name, tg.Value); ok {
				if m := rng.Masked(); m != rng {
					v.addf(p, "rule-range-host-bits", tg.Value, "The range the rule '%s' names must be written from its first address, as %s, not '%s'.", name, m, tg.Value)
				}
			}
		}
	}
	if d.VPN.WireGuard.Enabled {
		v.remoteAccessAddresses(d.VPN.WireGuard, nets)
	}
	for i, src := range d.Security.ManagementSources {
		p := item("security.managementSources", src, i)
		if r, ok := v.ipv4Range(p, "management-source-ipv4", src, "Every place the router may be managed from must be an IPv4 address and a size, like 192.168.88.0/24, not '%s'.", src); ok {
			if m := r.Masked(); m != r {
				v.addf(p, "management-source-host-bits", src, "A place the router may be managed from must be written from its first address, as %s, not '%s'.", m, src)
			}
		}
	}
	for i, s := range d.DNS.Upstream.Servers {
		if a, err := netip.ParseAddr(s); err == nil && a.Zone() != "" {
			v.addf(item("dns.upstream.servers", s, i), "dns-server-zone", s, "Lookup servers must be addresses with nothing after a %%, like 9.9.9.9 or 2620:fe::fe, not '%s'.", s)
		}
	}
}

// remoteAccessAddresses checks the remote-access range, against nets, the
// networks whose subnets are IPv4 ranges, and each remote-access device's
// address (M4b's A1).
func (v *validator) remoteAccessAddresses(wg WireGuard, nets []netInfo) {
	const p = "vpn.wireguard.subnet"
	var usable netip.Prefix // the range, when it is IPv4 and holds a device
	if r, ok := v.ipv4Range(p, "remote-access-subnet-ipv4", wg.Subnet, "The remote-access range must be an IPv4 address and a size, like 10.44.0.0/24, not '%s'.", wg.Subnet); ok {
		m := r.Masked()
		if m != r {
			v.addf(p, "remote-access-subnet-host-bits", wg.Subnet, "The remote-access range must be written from its first address, as %s, not '%s'.", m, wg.Subnet)
		}
		// The block's first and last addresses are no one's, the router
		// takes the next, and a device the one after: 4 addresses, a /30.
		if m.Bits() > 30 {
			v.addf(p, "remote-access-subnet-size", wg.Subnet, "The remote-access range must hold at least 4 addresses (a /30), like 10.44.0.0/24, not '%s'.", wg.Subnet)
		} else {
			usable = m
		}
		for _, n := range nets {
			if n.prefix.Overlaps(m) {
				v.addf(p, "remote-access-subnet-overlap", wg.Subnet, "The remote-access range overlaps '%s' (%s): remote access needs addresses of its own.", n.name, n.prefix)
			}
		}
	}
	for i, peer := range wg.Peers {
		at := item("vpn.wireguard.peers", peer.Key, i) + ".address"
		name := called(peer.Name, peer.Key)
		a, _ := v.ipv4Range(at, "remote-access-device-ipv4", peer.Address, "The remote-access device '%s' needs an IPv4 address, written like 10.44.0.2/32, not '%s'.", name, peer.Address)
		// An address ipv4Range refuses comes back as the zero range, and
		// Validate refuses one that is not a single address
		// (remote-access-device-address): neither is checked here, and no
		// device is while the range is too small to hold one.
		if a.Bits() != 32 || !usable.IsValid() {
			continue
		}
		switch {
		case endOf(usable, a.Addr()):
			v.addf(at, "remote-access-device-reserved", peer.Address, "The remote-access device '%s' can't have the address '%s': nothing can use the first or last address of the remote-access range.", name, peer.Address)
		case a.Addr() == usable.Addr().Next():
			v.addf(at, "remote-access-device-gateway", peer.Address, "The remote-access device '%s' can't have the address '%s': it is the router's own address for remote access.", name, peer.Address)
		}
	}
}

// fixedAddresses checks each device's fixed address against lans, the
// networks whose subnets are IPv4 ranges of at least 4 addresses: not its
// network's first or last address, not its network's gateway, and not
// another device's.
func (v *validator) fixedAddresses(devices []Device, lans []netInfo) {
	seen := map[netip.Addr]bool{}
	for i, dev := range devices {
		a, err := netip.ParseAddr(dev.ReservedIP)
		if err != nil {
			continue
		}
		p := item("devices", dev.Key, i) + ".reservedIp"
		name := called(dev.Name, dev.Key)
		for _, n := range lans {
			switch {
			case endOf(n.prefix, a):
				v.addf(p, "device-address-reserved", dev.ReservedIP, "The fixed address of '%s' can't be '%s': nothing on a network can use its first or last address.", name, dev.ReservedIP)
			case a == n.gateway:
				v.addf(p, "device-address-gateway", dev.ReservedIP, "The fixed address of '%s' can't be '%s': it is the router's own address on '%s'.", name, dev.ReservedIP, n.name)
			}
		}
		if seen[a] {
			v.addf(p, "device-address-duplicate", dev.ReservedIP, "Another device already has the fixed address %s.", a)
		}
		seen[a] = true
	}
}

// endOf reports whether a is the first or the last address of r, an IPv4
// range written from its first address.
func endOf(r netip.Prefix, a netip.Addr) bool {
	last := v4Number(r.Addr()) | uint32(uint64(1)<<(32-r.Bits())-1)
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], last)
	return a == r.Addr() || a == netip.AddrFrom4(b)
}

// ipv4 refuses an address that parses but is not IPv4: an IPv6 address, the
// mapped ::ffff: form, or an address with a zone.
func (v *validator) ipv4(path, rule, s, format string, args ...any) {
	if a, err := netip.ParseAddr(s); err == nil && !a.Is4() {
		v.addf(path, rule, s, format, args...)
	}
}

// ipv4Range refuses a range that parses but is not IPv4, and gives back one
// that is. No range parses with a zone.
func (v *validator) ipv4Range(path, rule, s, format string, args ...any) (netip.Prefix, bool) {
	r, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	if !r.Addr().Is4() {
		v.addf(path, rule, s, format, args...)
		return netip.Prefix{}, false
	}
	return r, true
}
