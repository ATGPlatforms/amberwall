package reconcile

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// This file is the bridge between the store's discovered inventory — the
// devices and groups M1 found on the network and the Devices screen edits —
// and the intent's configured one (spec §5). Every function here is pure: it
// reads and writes an *intent.Document and nothing else, so it is testable
// against a hand-built document with no store and no router behind it.

// maxKeyLen is the longest key intent.KeyPattern admits: one leading
// [a-z0-9] plus up to 31 more.
const maxKeyLen = 32

// groupKeyFallback is what a group whose name mints to nothing falls back to.
const groupKeyFallback = "group"

// MintKey derives an immutable intent key from a user-visible name,
// uniquified against taken. Falls back to fallback when name yields nothing.
//
// The rule is master §5's: lower case, every run of characters outside
// [a-z0-9] collapsed to a single hyphen, no leading or trailing hyphen,
// clipped to 32 characters, then suffixed -2, -3 and so on against taken. The
// answer always matches intent.KeyPattern — which requires the FIRST
// character to be [a-z0-9], so "-hi" mints "hi", never "-hi": a key with a
// leading hyphen would be refused by validation the moment the document was
// saved, and a key is never changed afterwards.
//
// This is internal/feeds' SlugKey (service.go:838) with its hard-coded "list"
// fallback made an argument, because a device falls back to its MAC and a
// group to the word "group", and neither is an adlist.
// TestMintKeyAgreesWithSlugKey pins the two together so they cannot drift.
func MintKey(name, fallback string, taken map[string]bool) string {
	key := slugKey(name)
	if key == "" {
		key = slugKey(fallback)
	}
	if key == "" {
		// Neither the name nor the fallback left anything. A key is required
		// and must match the pattern, so there has to be a last resort.
		key = "item"
	}
	if !taken[key] {
		return key
	}
	// taken is a document's own key set, so a free candidate appears within
	// len(taken)+1 tries and the suffix stays short.
	for n := 2; ; n++ {
		suffix := "-" + strconv.Itoa(n)
		base := key
		if len(base)+len(suffix) > maxKeyLen {
			base = strings.Trim(base[:maxKeyLen-len(suffix)], "-")
		}
		if candidate := base + suffix; !taken[candidate] {
			return candidate
		}
	}
}

// slugKey is MintKey's normalisation on its own: no fallback, no collision
// suffix. It returns "" when nothing of name survives.
func slugKey(name string) string {
	var b strings.Builder
	lastDash := true // leading hyphens are trimmed by construction
	for _, r := range strings.ToLower(name) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			lastDash = false
		case !lastDash:
			b.WriteByte('-')
			lastDash = true
		}
	}
	key := strings.Trim(b.String(), "-")
	if len(key) > maxKeyLen {
		// Trimmed again: the clip can land on a hyphen, and a key may not end
		// on one. Everything in the builder is ASCII, so this cannot split a
		// rune.
		key = strings.Trim(key[:maxKeyLen], "-")
	}
	return key
}

// ErrNoFreeAddress reports that a network's fixed-address band — above the
// gateway and below the DHCP range — has nothing left. The API turns it into
// a sentence naming the network (spec §12).
var ErrNoFreeAddress = errors.New("reconcile: no free fixed address left")

// AllocateAddress gives devKey the lowest free address in ITS OWN network.
// observedIP is the address the device currently holds, from Observed; the
// network is resolved from it. An empty observedIP falls back to the main
// network, which is what a device nothing has ever seen gets.
//
// A reservation the device already carries outranks observedIP: that is the
// network the router has been told to serve it on, and the observation is
// only a lease it has not renewed yet. Both callers ask only about a device
// that has none, so in practice observedIP decides every time. Its own
// reservation counts as taken like everybody else's, so calling this for a
// device that already has one hands out a different address.
//
// A network whose gateway sits above its own DHCP range has no band at all
// and every allocation in it is refused; validation allows that shape, and
// there is nowhere else to put a fixed address that the DHCP server will not
// hand out to somebody else.
func AllocateAddress(doc *intent.Document, devKey, hostIP, observedIP string) (string, error) {
	dev := doc.Device(devKey)
	if dev == nil {
		return "", fmt.Errorf("reconcile: the document has no device %q", devKey)
	}
	n := networkOf(doc, firstNonEmpty(dev.ReservedIP, observedIP))
	if n == nil {
		return "", fmt.Errorf("reconcile: %q is on no network this router serves", devKey)
	}
	prefix, err := netip.ParsePrefix(n.Subnet)
	if err != nil {
		return "", fmt.Errorf("reconcile: network %q has an unreadable subnet %q", n.Key, n.Subnet)
	}
	prefix = prefix.Masked()
	gateway, err := netip.ParseAddr(n.Gateway)
	if err != nil {
		return "", fmt.Errorf("reconcile: network %q has an unreadable gateway %q", n.Key, n.Gateway)
	}
	first, err := netip.ParseAddr(n.DHCP.RangeStart)
	if err != nil {
		return "", fmt.Errorf("reconcile: network %q has an unreadable DHCP range start %q", n.Key, n.DHCP.RangeStart)
	}
	taken := map[netip.Addr]bool{}
	// The Amberwall host is on the LAN and answers on this address; handing
	// it to a device would take the household's own screen away.
	if host, err := netip.ParseAddr(hostIP); err == nil {
		taken[host] = true
	}
	for i := range doc.Devices {
		if a, err := netip.ParseAddr(doc.Devices[i].ReservedIP); err == nil {
			taken[a] = true
		}
	}
	for a := gateway.Next(); a.IsValid() && a.Compare(first) < 0; a = a.Next() {
		if prefix.Contains(a) && !taken[a] {
			return a.String(), nil
		}
	}
	return "", fmt.Errorf("%w: every address between %s and %s on %s is in use",
		ErrNoFreeAddress, gateway, first, n.Name)
}

// reserveFor picks the fixed address for the device named key (D2, 2026-09-19
// bench round): the address of the lease the router holds for its MAC when
// that address is usable, else the lowest free address in the fixed-address
// band. nextJoin is true when it had to fall back to the band: the device is
// not on that address yet, and a rule scoped to it reaches it only when it
// next speaks DHCP.
//
// A held address is usable when it lies inside one of the document's networks,
// is neither that network's first or last address nor its gateway, is not the
// Amberwall host's, and no other device in the document already reserves it.
// The first two terms are what make the reservation writable at all:
// intent.Validate refuses an address on no network this router serves, and
// intent.CheckChange refuses a change that brings in a fixed address on a
// network's first or last address or on its gateway. The other two are the
// addresses on those networks that are already spoken for.
//
// The device is expected to have no reservation of its own: every caller asks
// only about a device that has none. Its own key is skipped in the walk below
// so that a caller which did ask anyway would be told its own address is free.
func reserveFor(doc *intent.Document, key, hostIP string, obs Observed, held HeldLeases) (string, bool, error) {
	dev := doc.Device(key)
	if dev == nil {
		return "", false, fmt.Errorf("reconcile: the document has no device %q", key)
	}
	if addr := held[strings.ToUpper(dev.MAC)]; addr != "" && usableHeldAddress(doc, key, hostIP, addr) {
		return addr, false, nil
	}
	addr, err := AllocateAddress(doc, key, hostIP, obs[strings.ToUpper(dev.MAC)])
	if err != nil {
		return "", false, err
	}
	return addr, true, nil
}

// usableHeldAddress reports whether addr — the address of the lease the router
// holds for a device — can become that device's reservation. The first and
// the last address of the network it is on, and that network's gateway, are
// refused because a change that brings in a fixed address on one of them is
// refused: nothing on a network can use its first or last address, and the
// gateway is the router's own. Amberwall's own address is refused for the
// reason AllocateAddress skips it: the household's own screen answers there.
// An address another device in the document already reserves is refused
// because two reservations on one address is a state the apply cannot
// describe.
func usableHeldAddress(doc *intent.Document, key, hostIP, addr string) bool {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	var n *intent.Network
	var subnet netip.Prefix
	for i := range doc.Networks {
		if p, err := netip.ParsePrefix(doc.Networks[i].Subnet); err == nil && p.Contains(a) {
			n, subnet = &doc.Networks[i], p.Masked()
			break
		}
	}
	if n == nil {
		return false
	}
	// a is the subnet's last address when the next one is outside it.
	if a == subnet.Addr() || !subnet.Contains(a.Next()) {
		return false
	}
	if gw, err := netip.ParseAddr(n.Gateway); err == nil && gw == a {
		return false
	}
	if host, err := netip.ParseAddr(hostIP); err == nil && host == a {
		return false
	}
	for i := range doc.Devices {
		if doc.Devices[i].Key == key {
			continue
		}
		if r, err := netip.ParseAddr(doc.Devices[i].ReservedIP); err == nil && r == a {
			return false
		}
	}
	return true
}

// allocateIfScoped gives the device named key a fixed address when a rule in
// doc reaches it — directly or through the group it is filed under — and does
// nothing when no rule does.
//
// Validation insists on a reservedIp for every device a rule scope reaches
// (intent.Validate's scopedDevices), while the address itself is worth handing
// out only when something actually needs it (D10). So every path that can put
// a device under a group an existing rule scopes to has to ask, not only the
// one that sets the scope: promotion files a store device under its store
// group, which makes pausing a device that has just joined a scoped group just
// as capable of producing an invalid document as scoping a rule is.
//
// hostIP, obs and held are passed in rather than read here, because one caller
// runs this a second time inside finishApply's flip, against the
// pending draft, when the request's own context is long gone — the same reason
// storeGroupOf is resolved up front (manager_pause.go). obs is the whole
// reason Observed exists: the network this device is on is a store fact, and
// this function has no store to ask. held is the router's own lease table for
// the same reason and with the same lifetime: it answers which address the
// device already has, and the closures have no router to ask.
//
// nextJoin comes back from reserveFor and reports that the address handed out
// is a band one rather than the device's own, so the caller can say the
// device will not be on it until it next speaks DHCP.
func allocateIfScoped(doc *intent.Document, key, hostIP string, obs Observed, held HeldLeases) (bool, error) {
	d := doc.Device(key)
	if d == nil || d.ReservedIP != "" {
		return false, nil
	}
	if !scopedByARule(doc, d) {
		return false, nil
	}
	addr, nextJoin, err := reserveFor(doc, key, hostIP, obs, held)
	if err != nil {
		return false, err
	}
	d.ReservedIP = addr
	return nextJoin, nil
}

// leasesNeeded reports whether the router's lease table is worth reading for a
// request about to address the named devices (P3, D2): true when at least one
// of them is a device a rule already reaches — directly or through its group —
// and has no fixed address of its own. Reading it when nothing needs an
// address would put a router round trip in front of every bedtime and every
// pause, including the ones made while the router is unreachable.
func leasesNeeded(doc *intent.Document, keys ...string) bool {
	for _, key := range keys {
		if d := doc.Device(key); d != nil && d.ReservedIP == "" && scopedByARule(doc, d) {
			return true
		}
	}
	return false
}

// scopedByARule mirrors intent.Validate's own scopedDevices for one device: a
// rule reaches it when the rule names it, or names the group it is filed
// under. That predicate lives in another package and is unexported, so it is
// restated here; a divergence shows up as a document validation refuses, which
// is the failure this pair exists to prevent.
func scopedByARule(doc *intent.Document, d *intent.Device) bool {
	for _, r := range doc.Rules {
		switch r.Scope.Type {
		case "device":
			if r.Scope.Ref == d.Key {
				return true
			}
		case "group":
			if d.Group != "" && r.Scope.Ref == d.Group {
				return true
			}
		}
	}
	return false
}

// networkOf returns the network whose subnet contains addr, or the main
// network when addr is empty or unreadable. It is the renderer's own rule
// (render/network.go's networkFor): a device's network is a property of its
// address and of nothing else.
func networkOf(doc *intent.Document, addr string) *intent.Network {
	if a, err := netip.ParseAddr(addr); err == nil {
		for i := range doc.Networks {
			if p, err := netip.ParsePrefix(doc.Networks[i].Subnet); err == nil && p.Contains(a) {
				return &doc.Networks[i]
			}
		}
	}
	for i := range doc.Networks {
		if doc.Networks[i].Kind == "main" {
			return &doc.Networks[i]
		}
	}
	return nil
}

// PromoteGroup returns the intent key for a store group, adding the intent
// entry when it is missing. changed reports whether doc was modified.
//
// Store groups are mirrored into the intent, never replaced by it (D11): the
// Devices screen goes on assigning groups exactly as M1 built it, and a group
// a rule scopes to gets an intent counterpart minted from its name. The two
// are matched by name, exactly and then case-insensitively; a match that
// differed only in case has the store's spelling written back, because the
// name is what the household reads and the key is what the router holds.
//
// A store rename to a genuinely different name mints a new intent group: the
// intent has no field linking a store id to a key, and D2 forbids adding one.
// The old entry stays for whatever still references it, and the caller
// re-points the rule.
func PromoteGroup(doc *intent.Document, g store.Group) (key string, changed bool) {
	for i := range doc.Groups {
		if doc.Groups[i].Name == g.Name {
			return doc.Groups[i].Key, false
		}
	}
	for i := range doc.Groups {
		if strings.EqualFold(doc.Groups[i].Name, g.Name) {
			doc.Groups[i].Name = g.Name
			return doc.Groups[i].Key, true
		}
	}
	taken := map[string]bool{}
	for _, existing := range doc.Groups {
		taken[existing.Key] = true
	}
	key = MintKey(g.Name, groupKeyFallback, taken)
	doc.Groups = append(doc.Groups, intent.Group{Key: key, Name: g.Name})
	return key, true
}

// PromoteDevice returns the intent key for a store device, adding the intent
// entry when its MAC is unknown. groupKey is "" when the device has no group.
//
// Promotion is silent (D9): the household never meets the idea of an "intent
// device", and pausing one adds it by MAC alone, which is all the MAC-matched
// pause rule needs. No address is allocated here — only a rule's scope needs
// one, and only AllocateAddress hands one out (D10).
//
// The MAC is the identity, compared case-insensitively, because RouterOS
// reports one spelling and a household's own paste may carry another; the
// intent stores the upper-case form the renderer emits. The key is minted
// from the device's name, else its hostname, else "dev-" and the last three
// MAC octets, and is never changed afterwards — a rename moves the name only.
// Name, icon and notes are refreshed from the store row when the store has
// them: an empty store field means "never said", not "cleared", so it never
// wipes a label the intent already carries.
func PromoteDevice(doc *intent.Document, d store.Device, groupKey string) (key string, changed bool) {
	mac := strings.ToUpper(d.MAC)
	for i := range doc.Devices {
		if !strings.EqualFold(doc.Devices[i].MAC, mac) {
			continue
		}
		dev := &doc.Devices[i]
		before := *dev // every field is comparable, Schedule being a pointer
		if d.Name != "" {
			dev.Name = d.Name
		}
		if d.Icon != "" {
			dev.Icon = d.Icon
		}
		if d.Notes != "" {
			dev.Notes = d.Notes
		}
		if groupKey != "" {
			dev.Group = groupKey
		}
		return dev.Key, before != *dev
	}
	taken := map[string]bool{}
	for _, existing := range doc.Devices {
		taken[existing.Key] = true
	}
	name := d.Name
	if name == "" {
		name = d.Hostname
	}
	key = MintKey(name, deviceKeyFallback(mac), taken)
	doc.Devices = append(doc.Devices, intent.Device{
		Key:   key,
		MAC:   mac,
		Name:  d.Name,
		Icon:  d.Icon,
		Notes: d.Notes,
		Group: groupKey,
	})
	return key, true
}

// deviceKeyFallback names a device nobody has named: "dev-" and the last
// three octets of its MAC, which is what a household sees on a router's own
// client list when a device offers no hostname either.
func deviceKeyFallback(mac string) string {
	octets := strings.Split(mac, ":")
	if len(octets) > 3 {
		octets = octets[len(octets)-3:]
	}
	return "dev-" + strings.ToLower(strings.Join(octets, ""))
}
