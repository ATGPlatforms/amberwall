package render

import (
	"net/netip"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

// builder accumulates objects for one render; each section file adds a method.
type builder struct {
	doc    *intent.Document
	params Params
	set    *ResourceSet
}

func newBuilder(doc *intent.Document, params Params) *builder {
	return &builder{doc: doc, params: params.withDefaults(), set: &ResourceSet{}}
}

// add appends an add object. A row in a menu that can be switched off says
// whether it is (M5b spec §10, Q1): disabled=no unless the section stated
// disabled itself, so a row someone switches off by hand is drift.
func (b *builder) add(menu, key string, props map[string]string) {
	b.set.Add(menu, key, props)
	if i, ok := menuIndex[menu]; ok && containsString(managed[i].Props, "disabled") {
		o := &b.set.Objects[len(b.set.Objects)-1]
		if _, stated := o.Props["disabled"]; !stated {
			o.Props["disabled"] = "no"
		}
	}
}

func (b *builder) setp(menu, target, key string, props map[string]string) {
	b.set.Set(menu, target, key, props)
}

// raw appends a line the router runs exactly as written. Nothing quotes a
// value spliced into it, so a value from the document goes through Quote
// first (M5c spec §2.4).
func (b *builder) raw(line string) { b.set.Raw(line) }

// mainNetwork returns the single network of kind main (validation guarantees one).
func (b *builder) mainNetwork() *intent.Network {
	for i := range b.doc.Networks {
		if b.doc.Networks[i].Kind == "main" {
			return &b.doc.Networks[i]
		}
	}
	return nil
}

// networkInterface is the L3 interface of a network: the bridge for main, vlan-<key> otherwise.
func networkInterface(n *intent.Network) string {
	if n.Kind == "main" {
		return "bridge"
	}
	return "vlan-" + n.Key
}

// listForNetwork is the interface list a network's traffic belongs to.
func listForNetwork(n *intent.Network) string {
	if n.Kind == "main" {
		return "LAN"
	}
	return "GUEST"
}

// prefixLen returns the mask length of a CIDR string (validation guarantees it parses).
func prefixLen(cidr string) int {
	p, _ := netip.ParsePrefix(cidr)
	return p.Bits()
}

// managementAddresses are the subnets allowed to reach router services: every main
// network, extra managementSources, and the host itself if no source already
// covers it. Each address appears once, in the order the document names it.
func (b *builder) managementAddresses() string {
	var out []string
	seen := map[string]bool{}
	add := func(addr string) {
		if seen[addr] {
			return
		}
		seen[addr] = true
		out = append(out, addr)
	}
	host, _ := netip.ParseAddr(b.params.HostIP)
	hostCovered := false
	covers := func(cidr string) bool {
		p, err := netip.ParsePrefix(cidr)
		return err == nil && host.IsValid() && p.Contains(host)
	}
	for _, n := range b.doc.Networks {
		if n.Kind != "main" {
			continue
		}
		add(n.Subnet)
		if covers(n.Subnet) {
			hostCovered = true
		}
	}
	for _, src := range b.doc.Security.ManagementSources {
		add(src)
		if covers(src) {
			hostCovered = true
		}
	}
	if host.IsValid() && !hostCovered {
		add(host.String() + "/32")
	}
	return join(out)
}

func join(parts []string) string {
	s := ""
	for i, p := range parts {
		if i > 0 {
			s += ","
		}
		s += p
	}
	return s
}

// bool renders a Go bool as RouterOS yes/no.
func yesno(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}
