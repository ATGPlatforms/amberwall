package reconcile

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/store"
	"github.com/ATGPlatforms/amberwall/internal/vpnkeys"
)

// PeerCreated is what AddPeer hands back exactly once, after the router has
// confirmed the peer. The private key lives only inside Config: nothing in
// Amberwall stores it (spec decision 2), so a config that was never shown is
// a config that can never be regenerated — which is why the ordering in
// AddPeer is load-bearing.
type PeerCreated struct {
	Key    string
	Name   string
	Config string // the client config text; the caller shows it once
}

// ErrVPNNotEnabled is returned when a peer is added before the VPN is on.
var ErrVPNNotEnabled = errors.New("reconcile: the VPN is not switched on yet")

// ErrNoEndpointYet is returned when the endpoint has no host: with MikroTik
// DDNS the router has not been given its name yet, and a config built with
// an empty endpoint is a config that cannot work.
var ErrNoEndpointYet = errors.New("reconcile: the router has not been given its internet name yet")

// ErrVPNSubnetFull is returned when every address in the VPN subnet is taken.
var ErrVPNSubnetFull = errors.New("reconcile: the VPN subnet is full")

// AddPeer generates a keypair, allocates the next free address, applies the
// change to the router immediately, and returns the config exactly once. The
// private key is not persisted anywhere (spec decision 2).
//
// THE ORDER IS THE DESIGN. The refusals come first, before any key exists;
// the config is built only after the apply has succeeded, because a config
// handed out for a peer the router does not hold is one that silently never
// works and cannot be regenerated (spec §6, §12).
//
// The document read here is the CURRENT version's — the same one StartInstant
// mutates — so the address allocation and the key's taken-set describe the
// peers that will actually be on the router, never a pending draft's.
func (m *Manager) AddPeer(ctx context.Context, user, name string, allowLAN bool) (PeerCreated, error) {
	doc, _, err := m.currentDoc(ctx)
	if err != nil {
		return PeerCreated{}, err
	}
	wg := doc.VPN.WireGuard
	if !wg.Enabled {
		return PeerCreated{}, ErrVPNNotEnabled
	}
	// One resolution for both readers: the same host this config will name
	// is the one the screen's card names (endpointHost below). A cloud mode
	// with no discovered name yet is the ErrNoEndpointYet refusal — no
	// config with an empty endpoint is ever produced.
	host := m.endpointHost(wg)
	if strings.TrimSpace(host) == "" {
		return PeerCreated{}, ErrNoEndpointYet
	}
	address, err := nextPeerAddress(wg.Subnet, wg.Peers)
	if err != nil {
		// A current document's range always parses (intent.Validate), and
		// every write that brings a range that is not IPv4 is refused
		// (intent.Check's address rules). So the allocator's reachable
		// failure is a full range, unless a document stored before those
		// rules holds one that is not IPv4, which reads as full too.
		return PeerCreated{}, fmt.Errorf("%w: %v", ErrVPNSubnetFull, err)
	}
	taken := make(map[string]bool, len(wg.Peers))
	for _, p := range wg.Peers {
		taken[p.Key] = true
	}
	key := MintKey(name, "peer", taken)
	priv, pub, err := vpnkeys.GenerateKeypair()
	if err != nil {
		return PeerCreated{}, err
	}
	routerPub, err := vpnkeys.PublicKeyOf(wg.PrivateKey)
	if err != nil {
		return PeerCreated{}, err
	}
	peer := intent.Peer{Key: key, Name: name, PublicKey: pub, Address: address,
		AllowLAN: allowLAN, CreatedAt: m.cfg.Now().UTC().Format(time.RFC3339)}
	// Captured by value, never re-derived inside the closure: the same
	// mutate runs a second time against the pending draft (§4.3, D5), where
	// re-allocating could pick a different address and re-minting a
	// different key.
	mutate := func(d *intent.Document) error {
		d.VPN.WireGuard.Peers = append(d.VPN.WireGuard.Peers, peer)
		return nil
	}
	// The config exists only after THIS apply's own completion hook reports
	// the outcome: startInstant calls onFinish with this apply's ok, inside
	// finishApply and before the apply slot is released, so a concurrent
	// apply — possible the moment Running flips false, and ResumeDue seizes
	// the same slot — can never be mistaken for this one. Polling
	// ApplyState() had no such correlation; the hook has it by construction.
	// The channel is buffered so the pipeline goroutine never blocks if this
	// caller has gone away.
	finished := make(chan bool, 1)
	if err := m.startInstant(ctx, user, mutate, "vpn", "added peer "+name,
		func(_ context.Context, ok bool) []Warning {
			finished <- ok
			return nil
		}); err != nil {
		return PeerCreated{}, err
	}
	// A wedged apply must not hang the request for ever, and the safe
	// direction is no config: a peer that lands late holds a key nobody was
	// shown, which is exactly the state Replace exists for (§12).
	if err := m.awaitInstant(ctx, finished, fmt.Sprintf("adding peer %q", name), "; no config was shown"); err != nil {
		return PeerCreated{}, err
	}
	allowed := make([]string, 0, len(doc.Networks)+1)
	if allowLAN {
		for _, n := range doc.Networks {
			allowed = append(allowed, n.Subnet)
		}
		allowed = append(allowed, wg.Subnet)
	} else {
		allowed = append(allowed, "0.0.0.0/0")
	}
	return PeerCreated{Key: key, Name: name, Config: vpnkeys.ClientConfig{
		PrivateKey:      priv,
		Address:         address,
		DNS:             vpnGateway(wg.Subnet),
		RouterPublicKey: routerPub,
		Endpoint:        net.JoinHostPort(host, strconv.Itoa(wg.ListenPort)),
		AllowedIPs:      allowed,
	}.Render()}, nil
}

// RemovePeer applies the removal immediately, then prunes the removed peer's
// status row: DeleteMissing's keep is the remaining peers' public keys, read
// from the same document the apply records. The prune is deliberately here
// and not in the poller — DisableVPN keeps peers in the document while the
// renderer stops drawing the WireGuard tree, so a poll of a switched-off VPN
// legitimately sees zero peers and pruning to the observed set would erase
// every peer's history on a routine toggle.
//
// The prune is best effort: by the time it runs the peer is already off the
// router, and an orphan row is never displayed (the view lists peers from
// the document and looks status up by key), so a failed prune is a logged
// warning, never a failure of a removal that has already succeeded.
func (m *Manager) RemovePeer(ctx context.Context, user, key string) error {
	doc, _, err := m.currentDoc(ctx)
	if err != nil {
		return err
	}
	name := ""
	found := false
	for _, p := range doc.VPN.WireGuard.Peers {
		if p.Key == key {
			name, found = p.Name, true
			break
		}
	}
	if !found {
		return fmt.Errorf("reconcile: no peer with key %q", key)
	}
	keep := make([]string, 0, len(doc.VPN.WireGuard.Peers)-1)
	for _, p := range doc.VPN.WireGuard.Peers {
		if p.Key != key {
			keep = append(keep, p.PublicKey)
		}
	}
	// Same discipline as AddPeer's closure: values captured once, the second
	// run against the pending draft removes exactly the same key.
	mutate := func(d *intent.Document) error {
		peers := make([]intent.Peer, 0, len(d.VPN.WireGuard.Peers)-1)
		for _, p := range d.VPN.WireGuard.Peers {
			if p.Key != key {
				peers = append(peers, p)
			}
		}
		d.VPN.WireGuard.Peers = peers
		return nil
	}
	// The same hook discipline as AddPeer: this apply's own ok, delivered
	// before the slot is released, so an unrelated apply can never be read
	// as this removal's outcome.
	finished := make(chan bool, 1)
	if err := m.startInstant(ctx, user, mutate, "vpn", "removed peer "+name,
		func(_ context.Context, ok bool) []Warning {
			finished <- ok
			return nil
		}); err != nil {
		return err
	}
	// No prune unless the removal is confirmed: one that did not finish in
	// time may still be under way, and a stale status row harms nothing (see
	// below).
	if err := m.awaitInstant(ctx, finished, fmt.Sprintf("removing peer %q", key), ""); err != nil {
		return err
	}
	// Best effort, by the ruling: the peer is already off the router, and an
	// orphan row is never displayed (the view lists peers from the document
	// and looks status up by key). A failure is logged and the removal still
	// succeeds.
	if err := m.cfg.Store.VPNStatus.DeleteMissing(ctx, keep); err != nil {
		slog.Warn("a removed peer's status row could not be pruned", "key", key, "err", err)
	}
	return nil
}

// vpnGateway returns the VPN subnet's first host, bare — the address
// /ip/address occupies on the router and the client config's DNS. It is
// internal/render's unexported gatewayOf (render/vpn.go) without the /prefix
// the renderer needs, duplicated here on purpose rather than exported. The
// router holds gatewayOf's answer and every client config names this one, so
// the two must agree: a change to one is a change to both.
func vpnGateway(subnet string) string {
	p, err := netip.ParsePrefix(subnet)
	if err != nil {
		// Unreachable for a document intent.Validate accepted; an empty DNS
		// says so louder than a silently wrong address.
		return ""
	}
	return p.Masked().Addr().Next().String()
}

// endpointHost is THE endpoint resolution (M4b spec §7), the one rule both
// readers — VPNView's card and AddPeer's client config — must answer
// identically, so it lives here and nowhere else: the document's host when
// the household chose manual; otherwise the cloud name the engine discovered
// from /ip/cloud; otherwise empty, and a cloud-mode VPN whose name has not
// arrived yet has no endpoint at all. A nil closure reads as no name yet.
func (m *Manager) endpointHost(wg intent.WireGuard) string {
	if wg.Endpoint.Mode == "manual" {
		return wg.Endpoint.Host
	}
	if m.cfg.CloudName == nil {
		return ""
	}
	return m.cfg.CloudName()
}

// applyWaitLimit bounds how long AddPeer and RemovePeer block on their
// apply's own completion hook. The bound exists so a wedged apply cannot hang
// an HTTP request for ever; tests shorten it to keep deterministic.
var applyWaitLimit = 30 * time.Second

// slotFreeLimit bounds awaitSlotFree on its own, because it guards a
// different thing than applyWaitLimit: not an answer, which the hook has
// already delivered, but the pipeline's post-hook bookkeeping releasing the
// apply slot. Expiring costs only that a caller's next operation may meet
// the API's own "an apply is already running" refusal.
var slotFreeLimit = 10 * time.Second

// finishedError reads the failure the apply that just called our completion
// hook published. The hook runs BEFORE finishApply publishes the Result —
// the two are consecutive statements in finishApply — so the caller gives
// that same call stack a moment to land it; with the apply slot still held,
// the first Result published after our hook is necessarily ours, never a
// concurrent apply's. If it has not landed within the bound, the wording
// stays generic rather than wrong.
func (m *Manager) finishedError() string {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if res := m.ApplyState().Result; res != nil {
			return res.Error
		}
		time.Sleep(time.Millisecond)
	}
	return "see the version list for what went wrong"
}

// awaitSlotFree waits, bounded, for the apply pipeline's bookkeeping to
// finish. The completion hook fires after finishApply's drift check but
// before the post-apply audit and the list refresh, which still run inside
// runApply with the slot held, so returning on the hook alone would let a
// caller's next operation — Replace is remove-then-add in one action — be
// refused with ErrApplyInProgress. The outcome is already in hand by the
// time this runs, so the wait cannot misattribute anything; if the bound
// expires the outcome stands anyway, and a busy pipeline is the transient
// the API's own refusal already speaks.
func (m *Manager) awaitSlotFree() {
	deadline := time.Now().Add(slotFreeLimit)
	for m.ApplyState().Running && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
}

// awaitInstant is the wait AddPeer and RemovePeer share (M5c spec §5.3, A3).
// It waits for this apply's own outcome on finished, which the completion
// hook they gave startInstant sends before the apply slot is released, and
// then for the slot itself (awaitSlotFree). It answers nil only for an apply
// that succeeded. what names the change in the errors, as in
// fmt.Sprintf("adding peer %q", name); late ends the error for an apply that
// did not finish within applyWaitLimit.
func (m *Manager) awaitInstant(ctx context.Context, finished <-chan bool, what, late string) error {
	select {
	case ok := <-finished:
		if !ok {
			return fmt.Errorf("%s failed: %s", what, m.finishedError())
		}
	case <-time.After(applyWaitLimit):
		return fmt.Errorf("%s did not finish in %s%s", what, applyWaitLimit, late)
	case <-ctx.Done():
		return ctx.Err()
	}
	m.awaitSlotFree()
	return nil
}

// EnableVPNInput is what the VPN screen's "on" toggle sends. The endpoint
// mode has no default (decision 3): a household that never chose one must be
// asked, not guessed for.
type EnableVPNInput struct {
	EndpointMode string // "mikrotik-cloud" | "manual" — required
	EndpointHost string // required when mode is "manual"
	ListenPort   int    // 0 keeps the document's value
	Subnet       string // "" keeps the document's value
}

// EnableVPN turns WireGuard on in the working document and parks a draft,
// exactly as a rule change does. It never applies.
//
// It generates the router's keypair when the document has no private key, so
// re-enabling a previously configured VPN keeps its identity and every peer
// config already handed out stays valid.
func (m *Manager) EnableVPN(ctx context.Context, user string, in EnableVPNInput) (DraftInfo, error) {
	unlock := m.lockDraft()
	defer unlock()
	// The draft is frozen while an APPLY runs, but not while the list sync
	// holds the same lock — the P40 exemption PatchRules works under, for the
	// same reason: a sync writes no draft and reads no document, and a
	// three-minute first sync that refused the toggle would be telling the
	// household something untrue.
	if err := m.applyBusy(); err != nil && !errors.Is(err, ErrListsSyncing) {
		return DraftInfo{}, err
	}
	switch in.EndpointMode {
	case "mikrotik-cloud", "manual":
	default:
		return DraftInfo{}, fmt.Errorf("%w: an endpoint mode is required: mikrotik-cloud or manual", ErrInvalidIntent)
	}
	host := strings.TrimSpace(in.EndpointHost)
	if in.EndpointMode == "manual" && host == "" {
		return DraftInfo{}, fmt.Errorf("%w: a manual endpoint needs a host", ErrInvalidIntent)
	}
	doc, base, _, err := m.workingDoc(ctx)
	if err != nil {
		return DraftInfo{}, err
	}
	before, err := doc.CanonicalJSON()
	if err != nil {
		return DraftInfo{}, err
	}
	wg := &doc.VPN.WireGuard
	wg.Enabled = true
	wg.Endpoint = intent.Endpoint{Mode: in.EndpointMode, Host: host}
	if in.ListenPort != 0 {
		wg.ListenPort = in.ListenPort
	}
	if in.Subnet != "" {
		wg.Subnet = in.Subnet
	}
	// The key is minted once. A VPN that was configured before already has a
	// key, and regenerating it would silently invalidate every peer config
	// already handed out.
	if wg.PrivateKey == "" {
		priv, _, err := vpnkeys.GenerateKeypair()
		if err != nil {
			return DraftInfo{}, err
		}
		wg.PrivateKey = priv
	}
	after, err := checkedChange(before, doc)
	if err != nil {
		return DraftInfo{}, err
	}
	if err := m.putDraft(ctx, store.Draft{At: m.cfg.Now(), User: user,
		Source: "vpn", BaseVersion: base, Intent: after}, false); err != nil {
		return DraftInfo{}, err
	}
	info, _, err := m.Draft(ctx)
	return info, err
}

// DisableVPN parks a draft turning WireGuard off. Peers stay in the document,
// and so does the router's key: re-enabling then restores the VPN the
// household had, with every peer config still valid.
func (m *Manager) DisableVPN(ctx context.Context, user string) (DraftInfo, error) {
	unlock := m.lockDraft()
	defer unlock()
	if err := m.applyBusy(); err != nil && !errors.Is(err, ErrListsSyncing) {
		return DraftInfo{}, err
	}
	doc, base, _, err := m.workingDoc(ctx)
	if err != nil {
		return DraftInfo{}, err
	}
	before, err := doc.CanonicalJSON()
	if err != nil {
		return DraftInfo{}, err
	}
	doc.VPN.WireGuard.Enabled = false
	after, err := checkedChange(before, doc)
	if err != nil {
		return DraftInfo{}, err
	}
	if err := m.putDraft(ctx, store.Draft{At: m.cfg.Now(), User: user,
		Source: "vpn", BaseVersion: base, Intent: after}, false); err != nil {
		return DraftInfo{}, err
	}
	info, _, err := m.Draft(ctx)
	return info, err
}

// VPNView is the VPN screen's read model (spec §10, §11): the document's
// WireGuard block, the NAT verdict on the WAN address, and each peer's last
// known status. It is a read path: it makes no router call of its own.
type VPNView struct {
	Enabled      bool   `json:"enabled"`
	EndpointMode string `json:"endpointMode"`
	EndpointHost string `json:"endpointHost"`
	ListenPort   int    `json:"listenPort"`
	Subnet       string `json:"subnet"`
	// NATKind is the kind of NAT the WAN address sits behind (launch-safety
	// spec O6): "carrier" for carrier-grade NAT, "private" for an RFC 1918
	// address behind another router or modem, and "" for a public address
	// and for none found. CarrierNATKnown says whether any address was found
	// at all: an unknown WAN address must never render as the reassuring
	// answer. WANAddress is the address found, without its prefix, and ""
	// when none was; the private message names it.
	NATKind         string     `json:"natKind"`
	CarrierNATKnown bool       `json:"carrierNatKnown"`
	WANAddress      string     `json:"wanAddress"`
	Peers           []PeerView `json:"peers"`
	// EnablePending reports that the working document's Enabled has not
	// reached the current document — an enable draft is parked while the
	// router still holds the VPN off. The view reads the working document
	// (deliberately), but peer actions read the current one, so a screen that
	// showed only Enabled would offer "Add a device" and have every action
	// answer "switch the VPN on before adding a device" — telling the
	// household to do the thing they just did. When the current document
	// cannot be read it is true (M5c spec §5.3, A9): the screen then offers
	// nothing, rather than an add that would refuse.
	EnablePending bool `json:"enablePending"`
}

// PeerView is one peer as the screen draws it: who the document says it is,
// plus what the status poller last observed — spec §11's three states,
// connected now, last connected, and never.
type PeerView struct {
	Key           string     `json:"key"`
	Name          string     `json:"name"`
	Address       string     `json:"address"`
	AllowLAN      bool       `json:"allowLan"`
	LastHandshake *time.Time `json:"lastHandshake,omitempty"` // absent means never
	RX            int64      `json:"rx"`
	TX            int64      `json:"tx"`
	StatusAge     int        `json:"statusAge"` // seconds since the poller last wrote, -1 when never
	// CreatedAt is when AddPeer added the peer, so the screen can say a new
	// device is still waiting for its first connection (finding 37). Absent
	// when the document's value is empty or not an RFC 3339 time.
	CreatedAt *time.Time `json:"createdAt,omitempty"`
}

// VPNView assembles what the VPN screen needs from the intent document and
// the status table — in that order of authority. The peers are the
// document's, in document order, each looked up in the status table by
// public key; a status row whose peer has been removed can therefore never
// appear, which is the property RemovePeer's best-effort prune rests on.
// The document read is the working document, the same one Network shows, so
// a parked enable draft reads as an enabled VPN.
//
// The WAN address has two sources, live first, and this read path makes no
// router call of its own. The live source is the engine's last observed WAN
// address, reached through ManagerConfig.WANAddress — a func, so reconcile
// still does not import the engine (decisions P27/P41), the same device
// QueryLog and RuleCounters use. When the closure is nil or empty, the
// document's configured address answers; with neither, there is no verdict.
//
// EndpointHost is endpointHost's answer, not the document's raw field: for
// MikroTik DDNS the host is router-derived state (the name discovered from
// /ip/cloud), so the card names the host a client config would name, and a
// name that has not arrived yet reads as empty rather than as a stale one.
func (m *Manager) VPNView(ctx context.Context) (VPNView, error) {
	doc, _, _, err := m.workingDoc(ctx)
	if err != nil {
		return VPNView{}, err
	}
	wg := doc.VPN.WireGuard
	view := VPNView{
		Enabled:      wg.Enabled,
		EndpointMode: wg.Endpoint.Mode,
		EndpointHost: m.endpointHost(wg),
		ListenPort:   wg.ListenPort,
		Subnet:       wg.Subnet,
		Peers:        make([]PeerView, 0, len(wg.Peers)),
	}
	status, err := m.cfg.Store.VPNStatus.List(ctx)
	if err != nil {
		// §12's shape on the read side: who the peers are lives in the
		// document, so one unreadable table costs the status, never the
		// screen. Every peer reads as never connected and the log says why.
		slog.Warn("the VPN status table could not be read; peers are shown as never connected", "err", err)
		status = nil
	}
	now := m.cfg.Now()
	for _, p := range wg.Peers {
		pv := PeerView{Key: p.Key, Name: p.Name, Address: p.Address,
			AllowLAN: p.AllowLAN, StatusAge: -1}
		if at, perr := time.Parse(time.RFC3339, p.CreatedAt); perr == nil {
			pv.CreatedAt = &at
		}
		if row, ok := status[p.PublicKey]; ok {
			// The store maps the column's 0 back to a zero time, so
			// IsZero means exactly what the column meant: never.
			if !row.LastHandshake.IsZero() {
				hs := row.LastHandshake
				pv.LastHandshake = &hs
			}
			pv.RX, pv.TX = row.RX, row.TX
			// The poller's write and this read can straddle a second or two
			// of clock skew. A negative age must not pass: -1 is the
			// reserved "no status row" value, and a peer that has status
			// must never read as one that has none — so clamp to 0, the
			// honest "the poller wrote within the last second".
			if age := int(now.Sub(row.UpdatedAt).Seconds()); age > 0 {
				pv.StatusAge = age
			} else {
				pv.StatusAge = 0
			}
		}
		view.Peers = append(view.Peers, pv)
	}
	// The live address is source 1; the document's configured address is
	// source 2. A nil closure, or one with nothing to report, is "no live
	// answer" — never a verdict of its own.
	live := ""
	if m.cfg.WANAddress != nil {
		live = m.cfg.WANAddress()
	}
	view.NATKind, view.WANAddress, view.CarrierNATKnown = natVerdict(live, wanView(doc).Address)
	// The pending flag needs the CURRENT document — the one the router was
	// last told to hold. A read that fails here never costs the screen (the
	// same shape the status read above has), and the flag fails toward
	// "waiting to apply" (M5c spec §5.3, A9). This branch is reached only
	// with a draft parked, because workingDoc falls back to currentDoc when
	// there is none, so a change is waiting. A false flag would show Add a
	// device, and every add reads the same current document and refuses.
	// The log says why.
	cur, _, err := m.currentDoc(ctx)
	if err != nil {
		slog.Warn("the current document could not be read; the VPN screen shows the enable as still waiting", "err", err)
		view.EnablePending = true
	} else {
		view.EnablePending = wg.Enabled && !cur.VPN.WireGuard.Enabled
	}
	return view, nil
}

// natVerdict resolves the WAN address — the live observation first, the
// document's configured address second — and classifies it with wanNATKind.
// Either source's address may carry a /prefix, as WANState.Address and a
// static document address both do, so the prefix is stripped before the
// parse. An address in 169.254.0.0/16 or 0.0.0.0/8 is skipped like an empty
// one (noWANAddress, M5c spec §5.2): it means the WAN has no address, which
// is no kind of NAT. Known is true the moment either source yields a
// parseable address that is not skipped, and address is that address without
// its prefix; when neither does, kind and address are empty and known is
// false.
func natVerdict(live, configured string) (kind, address string, known bool) {
	for _, candidate := range []string{live, configured} {
		if candidate == "" {
			continue
		}
		var addr netip.Addr
		if p, perr := netip.ParsePrefix(candidate); perr == nil {
			addr = p.Addr()
		} else if a, aerr := netip.ParseAddr(candidate); aerr == nil {
			addr = a
		} else {
			continue
		}
		if noWANAddress(addr) {
			continue
		}
		return wanNATKind(addr), addr.String(), true
	}
	return "", "", false
}
