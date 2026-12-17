package reconcile

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// WANView is the internet connection as the Network screen reads it. It has
// no PPPoE password field at all: the password is write-only (spec §7), and a
// field that does not exist cannot be filled in by accident later.
type WANView struct {
	Interface        string   `json:"interface"`
	Type             string   `json:"type"`
	Address          string   `json:"address"`
	Gateway          string   `json:"gateway"`
	DNS              []string `json:"dns"`
	PPPoEUser        string   `json:"pppoeUser"`
	IPv6             bool     `json:"ipv6"`
	PrefixDelegation bool     `json:"prefixDelegation"`
}

// NetworkSummary is one network, with everything its card edits.
type NetworkSummary struct {
	Key        string   `json:"key"`
	Name       string   `json:"name"`
	Kind       string   `json:"kind"`
	Subnet     string   `json:"subnet"`
	Gateway    string   `json:"gateway"`
	RangeStart string   `json:"rangeStart"`
	RangeEnd   string   `json:"rangeEnd"`
	LeaseTime  string   `json:"leaseTime"`
	Ports      []string `json:"ports"`
	MDNSRelay  bool     `json:"mdnsRelay"`
}

// RadioSummary is one wireless band, with everything its card edits.
type RadioSummary struct {
	Band         string `json:"band"`
	Enabled      bool   `json:"enabled"`
	ChannelWidth string `json:"channelWidth"`
	Channel      string `json:"channel"`
	TxPower      string `json:"txPower"`
	Country      string `json:"country"`
}

// PortChoice is one wired socket the router has. TakenBy is the *name* of the
// network that already has it ("" when it is free), so a card can say
// "ether3 is on Home" rather than the useless "ether3 is taken". The port the
// internet is on is never one of these.
type PortChoice struct {
	Name    string `json:"name"`
	TakenBy string `json:"takenBy"`
}

// SSIDSummary is one Wi-Fi network. It never carries a passphrase.
type SSIDSummary struct {
	Key             string   `json:"key"`
	Name            string   `json:"name"`
	Security        string   `json:"security"`
	Network         string   `json:"network"`
	NetworkKind     string   `json:"networkKind"`
	Bands           []string `json:"bands"`
	Hidden          bool     `json:"hidden"`
	ClientIsolation bool     `json:"clientIsolation"`
	Enabled         bool     `json:"enabled"`
	Guest           bool     `json:"guest"` // only guest SSIDs may be switched off
}

// NetworkView is GET /network: what the Network screen's four kinds of card
// render, and the ports they share.
type NetworkView struct {
	WAN      WANView          `json:"wan"`
	Networks []NetworkSummary `json:"networks"`
	Radios   []RadioSummary   `json:"radios"`
	Ports    []PortChoice     `json:"ports"`
	SSIDs    []SSIDSummary    `json:"ssids"`
	Pending  bool             `json:"pending"`
}

// NetworkPatch is PATCH /network. Exactly one section is present per request
// (spec §7) and, within it, only the fields that moved.
type NetworkPatch struct {
	WAN     *WANPatch    `json:"wan,omitempty"`
	Network *NetworkEdit `json:"network,omitempty"`
	Radio   *RadioPatch  `json:"radio,omitempty"`
	SSID    *SSIDPatch   `json:"ssid,omitempty"`
}

// WANPatch edits the internet connection. The interface itself is a hardware
// fact from the device profile, not something a form gets to move.
type WANPatch struct {
	Type             *string   `json:"type,omitempty"`
	Address          *string   `json:"address,omitempty"`
	Gateway          *string   `json:"gateway,omitempty"`
	DNS              *[]string `json:"dns,omitempty"`
	PPPoEUser        *string   `json:"pppoeUser,omitempty"`
	PPPoEPassword    *string   `json:"pppoePassword,omitempty"`
	IPv6             *bool     `json:"ipv6,omitempty"`
	PrefixDelegation *bool     `json:"prefixDelegation,omitempty"`
}

// NetworkEdit edits one existing network. Key names the row; kind and VLAN are
// structural and are not editable (design decision D3: this screen edits what
// the take-over created, it does not create).
type NetworkEdit struct {
	Key        string    `json:"key"`
	Name       *string   `json:"name,omitempty"`
	Subnet     *string   `json:"subnet,omitempty"`
	Gateway    *string   `json:"gateway,omitempty"`
	RangeStart *string   `json:"rangeStart,omitempty"`
	RangeEnd   *string   `json:"rangeEnd,omitempty"`
	LeaseTime  *string   `json:"leaseTime,omitempty"`
	Ports      *[]string `json:"ports,omitempty"`
	MDNSRelay  *bool     `json:"mdnsRelay,omitempty"`
}

// RadioPatch edits one wireless band. Band names the row.
type RadioPatch struct {
	Band         string  `json:"band"`
	Enabled      *bool   `json:"enabled,omitempty"`
	ChannelWidth *string `json:"channelWidth,omitempty"`
	Channel      *string `json:"channel,omitempty"`
	TxPower      *string `json:"txPower,omitempty"`
	Country      *string `json:"country,omitempty"`
}

// SSIDPatch edits one Wi-Fi network. Key names the row; which network an SSID
// is on is structural and stays where the take-over put it.
type SSIDPatch struct {
	Key             string    `json:"key"`
	Name            *string   `json:"name,omitempty"`
	Passphrase      *string   `json:"passphrase,omitempty"`
	Security        *string   `json:"security,omitempty"`
	Bands           *[]string `json:"bands,omitempty"`
	Hidden          *bool     `json:"hidden,omitempty"`
	ClientIsolation *bool     `json:"clientIsolation,omitempty"`
	Enabled         *bool     `json:"enabled,omitempty"`
}

// SSIDShare is what a Wi-Fi sharing QR code is built from: GET
// /network/ssids/{key}/share's view, with the passphrase masked unless the
// caller asked to reveal it (the handler's job, not this one's).
type SSIDShare struct {
	Key, Name, Security, Passphrase string
	Hidden                          bool
}

// workingDoc is the document edits apply to: the pending draft if there is one,
// otherwise the current version's, so two edits in a row build one change.
func (m *Manager) workingDoc(ctx context.Context) (*intent.Document, int64, bool, error) {
	if d, ok, err := m.cfg.Store.Drafts.Get(ctx); err != nil {
		return nil, 0, false, err
	} else if ok {
		doc, err := intent.Load(d.Intent)
		return doc, d.BaseVersion, true, err
	}
	doc, v, err := m.currentDoc(ctx)
	if err != nil {
		return nil, 0, false, err
	}
	return doc, v.ID, false, nil
}

// checkedChange is what a draft writer parks, as the bytes it stores, once
// doc is known to change something and to break no rule it did not already
// break. before is the canonical JSON of the working document, taken before
// the writer changed doc in place. The order matters:
//
//   - doc is normalised first (spec §2.2), so a write that sends "" for an
//     automatic channel is the "auto" the working document already says, not
//     a change that parks a draft with nothing in it once it is loaded;
//   - a document that comes out byte for byte as it started is
//     ErrNothingToChange. A save on a card nobody touched used to reach here
//     as an empty patch, park an empty draft, and crash the Maintain screen
//     on every client (the M2a bench run). Comparing the canonical document
//     is the honest check: it catches "changed A to A" as well as "sent no
//     fields";
//   - then the rules, on the change (refuseIntroduced).
func checkedChange(before []byte, doc *intent.Document) ([]byte, error) {
	intent.Normalise(doc)
	after, err := doc.CanonicalJSON()
	if err != nil {
		return nil, err
	}
	if bytes.Equal(before, after) {
		return nil, ErrNothingToChange
	}
	if err := refuseIntroduced(before, doc); err != nil {
		return nil, err
	}
	return after, nil
}

// refuseIntroduced is the strict tier on a change (spec §2.1): Validate's
// problems in doc refuse, as they always have, and the strict tier's refuse
// only when this write introduced them (⚑7). An edit beside a value saved
// before its rule existed still saves; changing that value to another one the
// rule refuses does not.
//
// before is the canonical JSON of the document the write started from, and
// the problems it started with are read from a document loaded from those
// bytes. Never from the document the writer holds: every writer changes that
// one in place, and compared with itself it would never have introduced
// anything.
func refuseIntroduced(before []byte, doc *intent.Document) error {
	start, err := intent.Load(before)
	if err != nil {
		return err
	}
	if problems := intent.CheckChange(start, doc); len(problems) > 0 {
		return refuse(problems)
	}
	return nil
}

// Network renders the read-only view the Network screen's forms start from.
func (m *Manager) Network(ctx context.Context) (NetworkView, error) {
	doc, _, pending, err := m.workingDoc(ctx)
	if err != nil {
		return NetworkView{}, err
	}
	return networkView(doc, pending), nil
}

// networkView is the whole view as a pure function of the document, so the
// shape four forms depend on can be tested against any document — including
// the ones intent.Validate would let past but no take-over would produce.
func networkView(doc *intent.Document, pending bool) NetworkView {
	view := NetworkView{
		Pending:  pending,
		Networks: []NetworkSummary{},
		Radios:   []RadioSummary{},
		Ports:    []PortChoice{},
		SSIDs:    []SSIDSummary{},
	}
	view.WAN = wanView(doc)
	// takenBy is by network *name*, so a port that is already spoken for can
	// say which card has it.
	takenBy := map[string]string{}
	for i := range doc.Networks {
		n := &doc.Networks[i]
		for _, port := range n.Ports {
			takenBy[port] = n.Name
		}
		view.Networks = append(view.Networks, NetworkSummary{
			Key: n.Key, Name: n.Name, Kind: n.Kind, Subnet: n.Subnet, Gateway: n.Gateway,
			RangeStart: n.DHCP.RangeStart, RangeEnd: n.DHCP.RangeEnd, LeaseTime: n.DHCP.LeaseTime,
			Ports: append([]string{}, n.Ports...), MDNSRelay: n.MDNSRelay})
	}
	// The document's part is the only honest source for "which sockets does
	// this router have" (Any MikroTik spec D1): the document only knows the
	// ones already assigned, so deriving the list from it would hide every
	// free port. The interface the internet is on comes off it too — the
	// part lists it, and offering it would offer a port applyNetworkPatch
	// then refuses through port-is-internet.
	for _, name := range doc.Router.Hardware.Ports {
		if name == doc.WAN.Interface {
			continue
		}
		view.Ports = append(view.Ports, PortChoice{Name: name, TakenBy: takenBy[name]})
	}
	for _, band := range sortedBands(doc) {
		r := doc.Wifi.Radios[band]
		view.Radios = append(view.Radios, RadioSummary{Band: band, Enabled: r.Enabled,
			ChannelWidth: r.ChannelWidth, Channel: r.Channel, TxPower: r.TxPower, Country: r.Country})
	}
	for i := range doc.Wifi.SSIDs {
		s := &doc.Wifi.SSIDs[i]
		kind := ""
		if n := doc.Network(s.Network); n != nil {
			kind = n.Kind
		}
		view.SSIDs = append(view.SSIDs, SSIDSummary{Key: s.Key, Name: s.Name, Security: s.Security,
			Network: s.Network, NetworkKind: kind, Bands: append([]string{}, s.Bands...), Hidden: s.Hidden,
			ClientIsolation: s.ClientIsolation, Enabled: s.IsEnabled(), Guest: kind == "guest"})
	}
	return view
}

// wanView reports only the block the current type actually means: a static
// address left over from a connection that is now DHCP is not what the router
// is doing, and showing it in the form would invite saving it back.
func wanView(doc *intent.Document) WANView {
	v := WANView{Interface: doc.WAN.Interface, Type: doc.WAN.Type, DNS: []string{},
		IPv6: doc.WAN.IPv6.Enabled, PrefixDelegation: doc.WAN.IPv6.PrefixDelegation}
	if doc.WAN.Type == "static" && doc.WAN.Static != nil {
		v.Address, v.Gateway = doc.WAN.Static.Address, doc.WAN.Static.Gateway
		v.DNS = append(v.DNS, doc.WAN.Static.DNS...)
	}
	if doc.WAN.Type == "pppoe" && doc.WAN.PPPoE != nil {
		v.PPPoEUser = doc.WAN.PPPoE.Username
	}
	return v
}

// sortedBands is the document's radio bands in a stable order — the view is a
// list and Go's map iteration is not.
func sortedBands(doc *intent.Document) []string {
	bands := make([]string, 0, len(doc.Wifi.Radios))
	for band := range doc.Wifi.Radios {
		bands = append(bands, band)
	}
	slices.Sort(bands)
	return bands
}

// PatchNetwork merges exactly one section into the working document — the
// pending draft if one exists, else the current version — validates it and
// parks it as the draft. Exactly one section per request (spec §7): a patch
// that carried two would have no honest error message when the second one is
// the invalid half.
func (m *Manager) PatchNetwork(ctx context.Context, user string, p NetworkPatch) (DraftInfo, error) {
	unlock := m.lockDraft()
	defer unlock()
	// I3, whole-branch review: the draft is frozen while an APPLY is
	// running (see PutDraft's doc comment in manager.go) — the Network
	// screen's Save button has no apply-awareness of its own, so this is
	// reachable from the product's own UI on a second tab or another
	// household member's phone. Not while the list sync holds the same lock
	// (decision P40): a sync writes no draft and reads no document, and a
	// three-minute first sync that refused every Save would be saying
	// something untrue.
	if err := m.applyBusy(); err != nil && !errors.Is(err, ErrListsSyncing) {
		return DraftInfo{}, err
	}
	sections := 0
	for _, present := range []bool{p.WAN != nil, p.Network != nil, p.Radio != nil, p.SSID != nil} {
		if present {
			sections++
		}
	}
	switch sections {
	case 0:
		return DraftInfo{}, ErrNothingToChange
	case 1:
	default:
		return DraftInfo{}, fmt.Errorf("%w: send one section at a time", ErrInvalidIntent)
	}
	doc, base, _, err := m.workingDoc(ctx)
	if err != nil {
		return DraftInfo{}, err
	}
	before, err := doc.CanonicalJSON()
	if err != nil {
		return DraftInfo{}, err
	}
	switch {
	case p.WAN != nil:
		err = applyWANPatch(doc, p.WAN)
	case p.Network != nil:
		err = applyNetworkPatch(doc, p.Network)
	case p.Radio != nil:
		err = applyRadioPatch(doc, p.Radio)
	case p.SSID != nil:
		err = applySSIDPatch(doc, p.SSID)
	}
	if err != nil {
		return DraftInfo{}, err
	}
	after, err := checkedChange(before, doc)
	if err != nil {
		return DraftInfo{}, err
	}
	if err := m.putDraft(ctx, store.Draft{At: m.cfg.Now(), User: user,
		Source: "network", BaseVersion: base, Intent: after}, false); err != nil {
		return DraftInfo{}, err
	}
	info, _, err := m.Draft(ctx)
	return info, err
}

// TakeoverJoinPort parks the change that puts the port the internet cable
// was in during the set-up back on the main network: the take-over's offer,
// once it sees the internet on the port the household picked. The change is
// built on the version the take-over recorded and waits for the household to
// review and apply it like any other change; nothing reaches the router here.
//
// It answers false, parking nothing, when some network already lists the
// port (the second ask, or a change the household made meanwhile), when the
// settings have no main network to put it on, when the port is the internet
// port, and when the router's part does not list it — which covers the empty
// port a finder that found no cable records.
//
// Precondition, and nothing in the signature can enforce it: the caller
// already holds the apply lock, as the take-over's own audit step does. That
// is why this goes round applyBusy, which would otherwise refuse the very
// job holding the lock.
func (m *Manager) TakeoverJoinPort(ctx context.Context, user, port string) (bool, error) {
	unlock := m.lockDraft()
	defer unlock()
	doc, base, _, err := m.workingDoc(ctx)
	if err != nil {
		return false, err
	}
	for _, n := range doc.Networks {
		if slices.Contains(n.Ports, port) {
			return false, nil
		}
	}
	mainAt := slices.IndexFunc(doc.Networks, func(n intent.Network) bool { return n.Kind == "main" })
	if mainAt < 0 || port == doc.WAN.Interface || !slices.Contains(doc.Router.Hardware.Ports, port) {
		return false, nil
	}
	was, err := doc.CanonicalJSON()
	if err != nil {
		return false, err
	}
	doc.Networks[mainAt].Ports = append(doc.Networks[mainAt].Ports, port)
	if err := refuseIntroduced(was, doc); err != nil {
		return false, err
	}
	raw, err := doc.CanonicalJSON()
	if err != nil {
		return false, err
	}
	if err := m.putDraft(ctx, store.Draft{At: m.cfg.Now(), User: user,
		Source: "network", BaseVersion: base, Intent: raw}, false); err != nil {
		return false, err
	}
	return true, nil
}

// TakeoverRelearnHost parks the change that points the device
// intent.AmberwallDevice at Amberwall's own computer as the router sees it
// after the set-up, by its MAC address mac and its address ip
// (intent.SetAmberwallDevice): the take-over's offer once it has read that
// computer again over the new settings. Like TakeoverJoinPort's, the change
// is built on the working document, so it joins the old port's change when
// that one is waiting, and it waits for the household to review and apply
// it; nothing reaches the router here.
//
// It parks one when the device changes, and when ip is not the address the
// take-over recorded (render.host_ip) even if the device does not: the
// review of that change says Amberwall's own address moved, and its apply
// records the new one. It answers false, parking nothing, when neither is
// so. A change the rules refuse is an error, and parks nothing.
//
// Precondition, as for TakeoverJoinPort: the caller already holds the apply
// lock.
func (m *Manager) TakeoverRelearnHost(ctx context.Context, user, mac, ip string) (bool, error) {
	unlock := m.lockDraft()
	defer unlock()
	doc, base, _, err := m.workingDoc(ctx)
	if err != nil {
		return false, err
	}
	recorded, _, err := m.cfg.Store.Settings.Get(ctx, SettingHostIP)
	if err != nil {
		return false, err
	}
	was, err := doc.CanonicalJSON()
	if err != nil {
		return false, err
	}
	intent.SetAmberwallDevice(doc, mac, ip)
	raw, err := doc.CanonicalJSON()
	if err != nil {
		return false, err
	}
	if bytes.Equal(was, raw) && ip == recorded {
		return false, nil
	}
	if err := refuseIntroduced(was, doc); err != nil {
		return false, err
	}
	if err := m.putDraft(ctx, store.Draft{At: m.cfg.Now(), User: user,
		Source: "network", BaseVersion: base, Intent: raw}, false); err != nil {
		return false, err
	}
	return true, nil
}

// applyWANPatch clears the type-specific block when the type changes: a
// document that still carries a static address after switching to DHCP would
// render an address the user no longer means, and intent.Validate has no
// reason to object to it.
func applyWANPatch(doc *intent.Document, p *WANPatch) error {
	w := &doc.WAN
	if p.Type != nil {
		switch *p.Type {
		case "dhcp", "static", "pppoe":
		default:
			return fmt.Errorf("%w: an internet connection is set up automatically, "+
				"with a fixed address, or with a provider username and password, not %q", ErrInvalidIntent, *p.Type)
		}
		w.Type = *p.Type
		if w.Type != "static" {
			w.Static = nil
		}
		if w.Type != "pppoe" {
			w.PPPoE = nil
		}
	}
	// The two type-specific blocks are refused rather than stashed for later:
	// writing them under the wrong type would park settings the person never
	// confirmed and hand them straight back the next time they switch.
	if p.Address != nil || p.Gateway != nil || p.DNS != nil {
		if w.Type != "static" {
			return fmt.Errorf("%w: an address, gateway and DNS servers only apply to a fixed-address connection", ErrInvalidIntent)
		}
		if w.Static == nil {
			w.Static = &intent.StaticWAN{}
		}
		if p.Address != nil {
			w.Static.Address = *p.Address
		}
		if p.Gateway != nil {
			w.Static.Gateway = *p.Gateway
		}
		if p.DNS != nil {
			w.Static.DNS = append([]string{}, (*p.DNS)...)
		}
	}
	if p.PPPoEUser != nil || p.PPPoEPassword != nil {
		if w.Type != "pppoe" {
			return fmt.Errorf("%w: a username and password only apply to a provider sign-in connection", ErrInvalidIntent)
		}
		if w.PPPoE == nil {
			w.PPPoE = &intent.PPPoE{}
		}
		if p.PPPoEUser != nil {
			w.PPPoE.Username = *p.PPPoEUser
		}
		// The password is write-only: GET /network never echoes it, so the
		// form has nothing to send back and an empty one means "leave it
		// alone" rather than "blank it". Clearing it is not offered here —
		// a connection with no password is not a connection.
		if p.PPPoEPassword != nil && *p.PPPoEPassword != "" {
			w.PPPoE.Password = *p.PPPoEPassword
		}
	}
	if p.IPv6 != nil {
		w.IPv6.Enabled = *p.IPv6
	}
	if p.PrefixDelegation != nil {
		w.IPv6.PrefixDelegation = *p.PrefixDelegation
	}
	return nil
}

// applyNetworkPatch takes a port off every other network before adding it
// here. intent.Validate refuses a port in two networks, so the alternative is
// a 400 telling the user to go and un-tick it somewhere else first — which is
// not what "move this port to the guest network" means.
func applyNetworkPatch(doc *intent.Document, p *NetworkEdit) error {
	n := doc.Network(p.Key)
	if n == nil {
		return fmt.Errorf("%w: there is no network called %q", ErrInvalidIntent, p.Key)
	}
	if p.Name != nil {
		if *p.Name == "" {
			return fmt.Errorf("%w: a network needs a name", ErrInvalidIntent)
		}
		n.Name = *p.Name
	}
	if p.Subnet != nil {
		n.Subnet = *p.Subnet
	}
	if p.Gateway != nil {
		n.Gateway = *p.Gateway
	}
	if p.RangeStart != nil {
		n.DHCP.RangeStart = *p.RangeStart
	}
	if p.RangeEnd != nil {
		n.DHCP.RangeEnd = *p.RangeEnd
	}
	if p.LeaseTime != nil {
		n.DHCP.LeaseTime = *p.LeaseTime
	}
	if p.MDNSRelay != nil {
		n.MDNSRelay = *p.MDNSRelay
	}
	if p.Ports == nil {
		return nil
	}
	ports := make([]string, len(*p.Ports))
	copy(ports, *p.Ports)
	for _, port := range ports {
		// A port outside the part is a port this router does not have. The
		// internet port is Validate's to refuse (port-is-internet, ruling
		// R50), which places the refusal at the port itself rather than
		// calling it a port this router lacks.
		if port != doc.WAN.Interface && !slices.Contains(doc.Router.Hardware.Ports, port) {
			return fmt.Errorf("%w: this router has no port called %q", ErrInvalidIntent, port)
		}
	}
	for i := range doc.Networks {
		if doc.Networks[i].Key == p.Key {
			continue
		}
		kept := make([]string, 0, len(doc.Networks[i].Ports))
		for _, port := range doc.Networks[i].Ports {
			if !slices.Contains(ports, port) {
				kept = append(kept, port)
			}
		}
		doc.Networks[i].Ports = kept
	}
	n.Ports = ports
	return nil
}

// applyRadioPatch edits one band. A band the document has no radio for is one
// this device does not have: the take-over wrote a radio per band the profile
// reports, so there is nothing here to create.
func applyRadioPatch(doc *intent.Document, p *RadioPatch) error {
	r, ok := doc.Wifi.Radios[p.Band]
	if !ok {
		return fmt.Errorf("%w: this router has no %q radio band", ErrInvalidIntent, p.Band)
	}
	if p.Enabled != nil {
		r.Enabled = *p.Enabled
	}
	if p.ChannelWidth != nil {
		r.ChannelWidth = *p.ChannelWidth
	}
	if p.Channel != nil {
		r.Channel = *p.Channel
	}
	if p.TxPower != nil {
		r.TxPower = *p.TxPower
	}
	if p.Country != nil {
		// A router is in one country (spec §2.3, D17), so the country sent
		// for one radio is every radio's, and the Network screen says so.
		for band, other := range doc.Wifi.Radios {
			other.Country = *p.Country
			doc.Wifi.Radios[band] = other
		}
		r.Country = *p.Country
	}
	doc.Wifi.Radios[p.Band] = r
	return nil
}

// applySSIDPatch edits one Wi-Fi network. The name and passphrase are
// intent.Validate's to refuse, not this function's: its sentences say what
// the rules count (a name is 1 to 32 bytes, not characters), and a refusal
// then carries every problem at its field's path, so a form can place each
// one (spec §2.4).
func applySSIDPatch(doc *intent.Document, p *SSIDPatch) error {
	var ssid *intent.SSID
	for i := range doc.Wifi.SSIDs {
		if doc.Wifi.SSIDs[i].Key == p.Key {
			ssid = &doc.Wifi.SSIDs[i]
		}
	}
	if ssid == nil {
		return fmt.Errorf("%w: there is no Wi-Fi network called %q", ErrInvalidIntent, p.Key)
	}
	if p.Name != nil {
		ssid.Name = *p.Name
	}
	if p.Passphrase != nil {
		ssid.Passphrase = *p.Passphrase
	}
	if p.Security != nil {
		ssid.Security = *p.Security
	}
	if p.Bands != nil {
		ssid.Bands = append([]string{}, (*p.Bands)...)
	}
	if p.Hidden != nil {
		ssid.Hidden = *p.Hidden
	}
	if p.ClientIsolation != nil {
		ssid.ClientIsolation = *p.ClientIsolation
	}
	// Only a guest network may be switched off (M2a): the main Wi-Fi is how
	// most of the household reaches the router at all. Re-sending the state
	// it is already in is not a switch, so it never trips this.
	if p.Enabled != nil && *p.Enabled != ssid.IsEnabled() {
		n := doc.Network(ssid.Network)
		if n == nil || n.Kind != "guest" {
			return fmt.Errorf("%w: only a guest Wi-Fi network can be switched off here", ErrInvalidIntent)
		}
		enabled := *p.Enabled
		ssid.Enabled = &enabled
	}
	return nil
}

// SSIDShare is what the sharing QR code is built from. It reads the
// **current version's** intent, never the pending draft: sharing what the
// router is actually broadcasting is the point, and a rename that has not
// been applied yet has not reached the air. The handler masks the passphrase
// and audits the reveal; nothing here decides that.
func (m *Manager) SSIDShare(ctx context.Context, key string) (SSIDShare, error) {
	doc, _, err := m.currentDoc(ctx)
	if err != nil {
		return SSIDShare{}, err
	}
	for i := range doc.Wifi.SSIDs {
		s := doc.Wifi.SSIDs[i]
		if s.Key == key {
			return SSIDShare{Key: s.Key, Name: s.Name, Security: s.Security,
				Passphrase: s.Passphrase, Hidden: s.Hidden}, nil
		}
	}
	return SSIDShare{}, fmt.Errorf("%w: there is no Wi-Fi network called %q", ErrInvalidIntent, key)
}
