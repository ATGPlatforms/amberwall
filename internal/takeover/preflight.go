package takeover

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/hardware"
	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// Preflight is everything step 1 learned about the router, and the only thing
// the wizard's first screen shows. Blocker is empty when the wizard may carry
// on; when it is not, BlockerHelp is the whole message the user reads — copy,
// not a stack trace.
type Preflight struct {
	Board      string `json:"board"`
	Model      string `json:"model"`
	Serial     string `json:"serial,omitempty"` // the router's ID is made from it (O1); a CHR has none
	Version    string `json:"version"`
	Channel    string `json:"channel"`
	DeviceMode string `json:"deviceMode"`
	// Hardware is the router itself, as hardware.FromFacts read it (Any
	// MikroTik spec D1): the part the offered settings carry and PutIntent
	// fits what it is given against.
	Hardware intent.Hardware `json:"hardware"`
	// Internet is where the router's internet comes in now, as the router
	// answered before the reset (Any MikroTik spec D2): the found port, the
	// state, and the path the computer's side is read against.
	Internet Internet `json:"internet"`
	// Links is each port's link, by default name, from the interface list's
	// running flag (spec D2): the first screen's "couldn't tell" line lists
	// the ports with a cable in.
	Links  map[string]bool `json:"links,omitempty"`
	HostIP string          `json:"hostIp"`
	// Host is which side of the router the computer at HostIP is on, as the
	// router itself answered (readHostSide). Its Side is "" when the router
	// would not say, and on a preflight that stopped on a blocker.
	Host HostSide `json:"host"`
	// AdminOffBefore is true when the router's admin user was already
	// disabled before Amberwall touched it, or was missing, or could not be
	// read. A disabled admin after the reset then proves nothing, so classify
	// never calls such a job unchecked (launch-safety spec T1). A job saved
	// before this field existed reads as one whose admin was on.
	AdminOffBefore bool `json:"adminOffBefore,omitempty"`
	// UntestedAccepted is the household's tick on the first screen: they
	// understand this model is untested and want the set-up anyway (Any
	// MikroTik spec D3). It is kept here, in the job's facts, so it belongs
	// to this one look at the router: a new take-over starts without it, and
	// there is no store migration.
	UntestedAccepted bool `json:"untestedAccepted,omitempty"`
	// HostReadFailed is true when the last look at the computer's side,
	// Review's or Confirm's, failed in any read. Host then holds what an
	// earlier look read, or what this look read without the port (B2), so
	// Confirm looks again before the reset even when sign-in knew the
	// upstream (G1). It is kept here, in the job's facts, like
	// UntestedAccepted, so there is no store migration.
	HostReadFailed bool `json:"hostReadFailed,omitempty"`
	// Identity is the name the router answered to before Amberwall touched
	// it. It is here for one reason: after "Put back what you had" it is what
	// confirms the copy really took (spec §4). Empty when the router would
	// not say, which costs the restore its stronger confirmation and nothing
	// else.
	Identity          string `json:"identity,omitempty"`
	ManagementFromWan bool   `json:"managementFromWan"`
	// Notes and Warnings are the found card's lines beside the settings
	// offered, written here and shown as they come (launch-safety spec T1): a
	// note muted, a warning in the warning style. The notes say where
	// Amberwall is and which network Defaults moved out of the way
	// (foundCardNotes), and name each radio left alone (Any MikroTik spec
	// D4). T7's Wi-Fi warning and T11's version warning go in Warnings.
	Notes       []string `json:"notes,omitempty"`
	Warnings    []string `json:"warnings,omitempty"`
	Blocker     string   `json:"blocker,omitempty"`     // "" when the wizard may continue
	BlockerHelp string   `json:"blockerHelp,omitempty"` // what to do about it, in plain words
}

// Start is step 1: SSH with the user's admin credentials, read the router and
// offer a default configuration. It is synchronous
// and takes about five seconds; nothing on the router is changed.
//
// A router that cannot be taken over yet is a normal answer, not an error: the
// job is still written down (with its Blocker and the words to show), because
// a browser that never comes back must not leave the server with no record of
// what happened. Calling Start again then looks at the router a second time
// and overwrites that record — the wizard's "Check again", which the user
// presses after unlocking device mode or updating RouterOS. Only a preflight
// that got as far as offering a configuration refuses a second start.
func (j *Job) Start(ctx context.Context, user string, req StartRequest) (Status, error) {
	existing, ok, err := j.cfg.Store.Takeover.Active(ctx)
	if err != nil {
		return Status{}, err
	}
	if ok && !BlockedPreflight(existing) {
		return Status{}, ErrJobActive
	}
	if strings.TrimSpace(req.Host) == "" {
		// An empty address would be dialled as ":22", the computer running
		// Amberwall itself. Asked before the password, because the address
		// comes first on the form.
		return Status{}, ErrNoRouterAddress
	}
	if req.Password == "" {
		// A router with no admin password got past Start and no further
		// (spec D3): every step after this one needs it. The household sets
		// one in WinBox or WebFig and signs in with it.
		return Status{}, ErrNoAdminPassword
	}
	cfg := routeros.SSHConfig{Host: req.Host, User: req.User, Password: req.Password, Timeout: 30 * time.Second}
	s, err := j.dialAt(ctx, cfg)
	if err != nil {
		return Status{}, fmt.Errorf("takeover: could not sign in to the router: %w", err)
	}
	defer func() { _ = s.Close() }()
	// Amberwall's own address **as the router sees it** — never the local end
	// of this connection, which behind Docker's bridge NAT is a 172.x address
	// the router has never heard of. It is what aw-mgmt is rendered with, and
	// the log's target unless AW_BIND_ADDR names one, so getting it wrong
	// locks Amberwall out of the router it just set up.
	hostIP, err := j.cfg.HostIP(ctx, s, req.User)
	if err != nil {
		return Status{}, err
	}
	// Over the console, on the session already open, and not over REST: a
	// router Amberwall has never connected to serves no REST at all — www-ssl
	// is disabled with no certificate to enable it with — so a preflight that
	// needed REST could never read a virgin router (spec §4 step 1, master
	// §7.1 step 1). REST first appears at step 5, once the rendered script has
	// created the certificate.
	facts, err := routeros.GetFactsSSH(ctx, s)
	if err != nil {
		return Status{}, fmt.Errorf("takeover: could not read the router: %w", err)
	}
	pf := preflightFrom(facts, hostIP)
	// Not part of the facts: the menus GetFactsSSH walks do not carry it, and
	// this is the one moment the router is still the user's own.
	pf.Identity = identityOf(ctx, s)
	// And whether its admin user is on, by the read classify makes after the
	// reset: a disabled admin then means the script ran its last line only if
	// admin was on before it (launch-safety spec T1).
	off, found := adminDisabled(ctx, s)
	pf.AdminOffBefore = off || !found
	if pf.Blocker == "" {
		// Where the internet comes in (Any MikroTik spec D2), on this
		// session, before the side is read against it. Only the two gates
		// stop Start (Task 13); a read that fails leaves "unknown".
		in, blocker, help := findInternet(ctx, s, facts)
		if blocker != "" {
			pf.Blocker, pf.BlockerHelp = blocker, help
		} else {
			pf.Internet = in
		}
		pf.Links = portLinks(facts)
		// Which side of the router the computer is on, from the router's own
		// answers on this session, against the path the internet was
		// followed through. A router that won't say leaves the side
		// unknown, which every user of it answers as it did before the side
		// was read, so it is logged and the preflight carries on.
		path := pf.internetPath(facts)
		host, err := readHostSide(ctx, s, hostIP, path, pf.Internet.Gateway, facts)
		if err != nil {
			slog.Warn("could not tell which side of the router Amberwall is on", "err", err)
		}
		pf.Host = host
		if pf.Internet.Port == "" {
			// Nothing was found: the path the side was read against — the
			// suggested port's current name — is what Internet stores, so
			// that Review's re-read reads against what Start read against
			// (Any MikroTik spec D2).
			pf.Internet.Path = path
			if host.Side == sideWAN && len(path) == 1 {
				// The computer's network is on the suggested port: as far as
				// anyone can tell, the internet comes in there, so that port
				// is the found one (spec D2 ⚑).
				pf.Internet.Port = suggestedPort(pf.Hardware)
			}
		}
		pf.ManagementFromWan = managementFromWan(host.Side, hostIP)
		// A computer on the router's own Wi-Fi loses its link part-way
		// through the set-up (launch-safety spec T7). The warning follows
		// whatever the version check put in the list.
		pf.Warnings = withWifiWarning(pf.Warnings, host)
	}
	job := store.TakeoverJob{
		State: string(StatePreflight), Step: string(StepPreflight),
		StartedAt: j.cfg.Now(), UpdatedAt: j.cfg.Now(),
		RouterHost: req.Host, RouterUser: req.User,
		HostIP: hostIP, User: user,
	}
	if ok {
		// A second look at the same router: the same row, and the same moment
		// the user first typed the address. Every other column is rewritten
		// from what the router says now, blocker included, because Put writes
		// whole rows and a stale one would outlive what it described.
		job.ID, job.StartedAt = existing.ID, existing.StartedAt
	}
	if pf.Blocker == "" {
		in := intent.DefaultsInput{
			Hardware:          pf.Hardware,
			WANInterface:      or(pf.Internet.Port, suggestedPort(pf.Hardware)),
			Guest:             true,
			UpstreamSubnet:    pf.Host.UpstreamSubnet,
			ManagementFromWan: pf.ManagementFromWan,
			ManagementSources: managementSourcesFor(pf.Host, hostIP),
		}
		// A computer on the router's own network keeps its address through
		// the reset when the network keeps its range (launch-safety spec T1) —
		// but not when its network is also the upstream one (Any MikroTik
		// spec D2 ⚑): the internet arrives on a bridge the computer sits on,
		// so no range of the router's own is that one, and T1's renumber
		// warning applies instead.
		if pf.Host.Side == sideLAN && pf.Host.Subnet != pf.Host.UpstreamSubnet {
			in.MainSubnet, in.MainGateway = pf.Host.Subnet, pf.Host.RouterAddress
			in.HostMAC, in.HostIP, in.HostOnWifi = pf.Host.MAC, hostIP, pf.Host.OnWifi
		}
		doc := intent.Defaults(in)
		pf.Notes = append(pf.Notes, foundCardNotes(pf, in, doc)...)
		if job.Intent, err = doc.CanonicalJSON(); err != nil {
			return Status{}, err
		}
		job.Gateway = mainGateway(doc)
	}
	if job.Facts, err = json.Marshal(pf); err != nil {
		return Status{}, err
	}
	saved, err := j.cfg.Store.Takeover.Put(ctx, job)
	if err != nil {
		return Status{}, err
	}
	j.mu.Lock()
	j.admin = cfg
	j.mu.Unlock()
	// A second look at the same router is the same set-up looked at again
	// (BlockedPreflight), and its progress list belongs to this preflight
	// rather than to the one a blocker stopped. The row is the list now, so
	// starting it again is a write.
	if err := j.cfg.Store.Takeover.ResetMessages(ctx, saved.ID); err != nil {
		return Status{}, err
	}
	status, message := "ok", ""
	if pf.Blocker != "" {
		status, message = "failed", pf.BlockerHelp
	}
	if err := j.step(ctx, &saved, StepPreflight, status, message); err != nil {
		return Status{}, err
	}
	// offeredStatus, not statusOf: this one answer carries the Wi-Fi passwords
	// it has just generated in clear, because spec §5 step 2 shows them on
	// this step and no other. See offeredStatus for why that is safe here and
	// nowhere else.
	st := j.offeredStatus(saved)
	// And, beside the settings offered, the offer to restore the ones
	// Amberwall kept when it last disconnected (spec §3.9).
	st.Restore = j.restoreOffer(ctx, saved)
	return st, nil
}

// BlockedPreflight reports whether a job is a look at a router that Amberwall
// refused, and nothing more: step 1, still at step 1, with a blocker to show.
// Nothing has been sent to the router in that state and no configuration has
// been offered, so looking again is not a second set-up — it is the same one,
// asked again.
//
// Exported for cmd/amberwalld's disconnect gate (D21), which reads the same
// rule rather than a second copy of it: such a row is "active" in the store
// only in the sense that nothing has retired it, and a household whose
// take-over stopped on a blocker still has to be able to forget the router
// and start again — telling them to wait for a set-up that has no next step
// would strand them.
func BlockedPreflight(job store.TakeoverJob) bool {
	if State(job.State) != StatePreflight || Step(job.Step) != StepPreflight {
		return false
	}
	var pf Preflight
	if err := json.Unmarshal(job.Facts, &pf); err != nil {
		return false
	}
	return pf.Blocker != ""
}

// MinMemory is the memory floor's tolerance (Any MikroTik spec D3): a 1 GB
// router reports a little under 1024 MiB, and no MIPS router has 1 GB, so
// there is no separate architecture check.
const MinMemory = 900 << 20

// preflightFrom turns routeros.Facts into what the wizard needs. It is pure:
// every blocker decision is visible in one place and testable without a router.
func preflightFrom(f *routeros.Facts, hostIP string) Preflight {
	pf := Preflight{
		Board: f.BoardName, Model: f.Model, Serial: f.Serial, Version: f.Version, Channel: f.Channel,
		DeviceMode: f.DeviceMode, HostIP: hostIP,
	}
	// The router's own hardware, ports and radios, with a note for each
	// radio Amberwall leaves alone (Any MikroTik spec D1, D4). It is filled
	// before the gates so a blocked board still shows what was read.
	pf.Hardware, pf.Notes = hardware.FromFacts(f)
	// The floor and the ceiling (launch-safety spec T11, routeros.MinVersion
	// and routeros.TestedVersion). Below the floor the wizard stops. Above the
	// ceiling it only warns, because newer versions usually work and a failed
	// set-up can put the old settings back. The warning is built here, before
	// any of Start's own checks add theirs, so it comes first on the card.
	if routeros.CompareVersions(f.Version, routeros.MinVersion) < 0 {
		pf.Blocker = "routeros-too-old"
		pf.BlockerHelp = (&routeros.VersionError{Have: f.Version, Need: routeros.MinVersion, Arch: f.Architecture}).
			Sentence("check again")
		return pf
	}
	if routeros.CompareVersions(f.Version, routeros.TestedVersion) > 0 {
		pf.Warnings = append(pf.Warnings, "This router runs RouterOS "+f.Version+
			". Amberwall has been tested with versions up to "+routeros.TestedVersion+
			". Newer versions usually work. If the set-up fails, Amberwall can put your old settings back.")
	}
	// Device mode "home" locks the scheduler, which is the guard a large apply
	// falls back to. The copy is spike S8's, captured verbatim from the router,
	// and is shared with the hardening audit's device-mode-guard item (Task 18)
	// through one constant so the wizard and the security card cannot drift
	// apart. It lives in reconcile because reconcile cannot import this package.
	if f.DeviceMode == "home" {
		pf.Blocker = "device-mode-home"
		pf.BlockerHelp = reconcile.DeviceModeUnlockHelp
		return pf
	}
	// The memory floor (Any MikroTik spec D3): the gate's tolerance for a
	// 1 GB router that reports a little under.
	if f.TotalMemory < MinMemory {
		pf.Blocker = "not-enough-memory"
		pf.BlockerHelp = fmt.Sprintf("This router has %d MiB of memory. Amberwall needs a router with 1 GB or more.", f.TotalMemory>>20)
		return pf
	}
	// The old Wi-Fi (spec D3): an interface of the old kind, not the package
	// — wired routers carry the wireless package. The two ways forward are
	// answer 2's.
	for _, i := range f.Interfaces {
		if i.Type == "wlan" {
			pf.Blocker = "old-wifi"
			pf.BlockerHelp = "This router's Wi-Fi uses MikroTik's older Wi-Fi software, which Amberwall can't set up. If MikroTik's newer Wi-Fi package (wifi-qcom or wifi-qcom-ac) supports this model, install it in place of the old one. If you don't use this router's Wi-Fi, uninstall the old 'wireless' package. Then check again."
			return pf
		}
	}
	// No Ethernet port at all: the internet cannot come in on one (spec D3).
	if len(pf.Hardware.Ports) == 0 {
		pf.Blocker = "internet-not-ethernet"
		pf.BlockerHelp = "This router has no Ethernet port, so the internet can't come in on one. Amberwall needs it to."
		return pf
	}
	// Nothing left for the home once the internet has its port (spec D3).
	if len(pf.Hardware.Ports) == 1 && len(pf.Hardware.Radios) == 0 {
		pf.Blocker = "nothing-for-home"
		pf.BlockerHelp = "This router has one Ethernet port and no Wi-Fi Amberwall can set up, so once the internet has that port, there's nothing left for your home."
		return pf
	}
	return pf
}

// internetPath is the path the computer's side is read against (Any MikroTik
// spec D2): the path the finder followed, or, when it found no port, the
// suggested port's current name. f is what the router says about itself; a
// caller that holds no facts passes an empty set, and the port then answers
// its default name.
func (pf Preflight) internetPath(f *routeros.Facts) []string {
	path := pf.Internet.Path
	if pf.Internet.Port == "" {
		path = []string{currentName(f, suggestedPort(pf.Hardware))}
	}
	return path
}

// currentName is the name an interface has now, for a port named by its
// default name: a port nobody renamed answers its default, and one somebody
// did keeps its new name until the reset gives the default back.
func currentName(f *routeros.Facts, defaultName string) string {
	for _, i := range f.Interfaces {
		if i.DefaultName == defaultName && i.Name != "" {
			return i.Name
		}
	}
	return defaultName
}

// suggestedPort is where the internet is presumed to come in until the
// finder (D2) reads where it does: ether1 when the router has one, and
// otherwise its first port. On today's three models it is ether1, as now.
func suggestedPort(hw intent.Hardware) string {
	if len(hw.Ports) == 0 {
		return ""
	}
	if slices.Contains(hw.Ports, "ether1") {
		return "ether1"
	}
	return hw.Ports[0]
}

// or is b when a is empty: the found port when the finder found one, the
// suggested one when it did not.
func or(a, b string) string {
	if a == "" {
		return b
	}
	return a
}

// hardwareOf is the part the router's facts carry, as hardware.FromFacts
// read it. The finder's unknown path reuses its ports, so a router the
// finder could not read still suggests a port the router really has.
func hardwareOf(f *routeros.Facts) intent.Hardware {
	hw, _ := hardware.FromFacts(f)
	return hw
}

// portLinks is each port's link, by default name, from the running flag. A
// disabled port isn't running, cable or not, so its link says nothing about
// the cable, and it is left out.
func portLinks(f *routeros.Facts) map[string]bool {
	out := map[string]bool{}
	for _, i := range f.Interfaces {
		if i.Type != "ether" || i.Disabled {
			continue
		}
		name := i.DefaultName
		if name == "" {
			name = i.Name
		}
		out[name] = i.Running
	}
	return out
}

// managementFromWan is whether the router must let Amberwall in from its
// internet side (launch-safety spec T1): yes when the computer is beside the
// router on that side or beyond another router, no when it is on one of the
// router's own networks. A side the router would not tell keeps the guess
// made before the side was read (hostInDefaultNetworks).
func managementFromWan(side, hostIP string) bool {
	switch side {
	case sideLAN:
		return false
	case sideWAN, sideRouted:
		return true
	}
	return !hostInDefaultNetworks(hostIP)
}

// hostInDefaultNetworks reports whether Amberwall's own address falls inside
// one of the subnets intent.Defaults hands out when nothing is in their way.
// When it does not, and the router would not say which side the computer is
// on, the computer is taken to be outside the router: security.managementFromWan
// is set and the wizard shows a one-line note (spec deviation 6).
func hostInDefaultNetworks(hostIP string) bool {
	ip := net.ParseIP(hostIP)
	if ip == nil {
		return false
	}
	for _, cidr := range []string{"192.168.88.0/24", "192.168.20.0/24"} {
		if _, n, err := net.ParseCIDR(cidr); err == nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

// managementSourcesFor is where the router lets Amberwall in from on its
// internet side, when the computer's side calls for a way in at all
// (managementFromWan): the whole upstream network, when it is a private one
// that holds both the router's address there and the computer
// (privateUpstream, launch-safety spec T4), so the router still lets
// Amberwall in after the computer's address changes inside it; otherwise the
// computer's own address.
func managementSourcesFor(host HostSide, hostIP string) []string {
	if !managementFromWan(host.Side, hostIP) || net.ParseIP(hostIP) == nil {
		return nil
	}
	if upstream, ok := privateUpstream(host, hostIP); ok {
		return []string{upstream}
	}
	return []string{hostIP + "/32"}
}

// privateUpstream is the upstream network, written from its first address,
// when the router may let in the whole of it (launch-safety spec T4): the
// computer is beside the router on its internet side (side wan), and that
// network is private, all of it inside RFC 1918's ranges, and holds both the
// router's own address there and the computer. Facts that can't be read are
// not. readHostSide reads the upstream network from the address on the
// internet's path that holds the gateway (with no gateway, the path's first)
// and the router's address from the first address whose network holds the
// computer, so an upstream network that holds the computer holds the router's
// address too: that condition guards facts read any other way.
func privateUpstream(host HostSide, hostIP string) (string, bool) {
	upstream, uerr := netip.ParsePrefix(host.UpstreamSubnet)
	router, rerr := netip.ParseAddr(host.RouterAddress)
	computer, cerr := netip.ParseAddr(hostIP)
	if host.Side != sideWAN || uerr != nil || rerr != nil || cerr != nil {
		return "", false
	}
	upstream = upstream.Masked()
	if !isPrivate(upstream) || !upstream.Contains(router) || !upstream.Contains(computer) {
		return "", false
	}
	return upstream.String(), true
}

// privateRanges are RFC 1918's three ranges.
var privateRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

// isPrivate reports whether all of p is inside one of RFC 1918's ranges. p is
// written from its first address.
func isPrivate(p netip.Prefix) bool {
	for _, r := range privateRanges {
		if r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// foundCardNotes is what the found card says beside the settings offered
// (launch-safety spec T1), in the order it shows them: where Amberwall is,
// then each network Defaults moved out of the way of one already in use.
//
// Where Amberwall is says what the router will let in: the whole of a private
// upstream network that holds the computer (privateUpstream, T4), as
// managementSourcesFor offers it; the computer's own address beside the
// router behind any other upstream network, or beyond another router. A
// computer on the router's own network needs no note, and side lan never sets
// ManagementFromWan, so the last case is a side the router would not tell,
// for a computer outside the networks Defaults hands out.
func foundCardNotes(pf Preflight, in intent.DefaultsInput, doc *intent.Document) []string {
	var notes []string
	upstream, private := privateUpstream(pf.Host, pf.HostIP)
	switch {
	case private:
		notes = append(notes, "Amberwall is not on this router's own network. The router will accept sign-in attempts from your other network, "+
			upstream+", so Amberwall can still reach it if the address of the computer running Amberwall changes. Nothing else is opened. "+
			"Giving that computer a fixed address on your other router is still the safest choice.")
	case pf.Host.Side == sideWAN || pf.Host.Side == sideRouted:
		notes = append(notes, "Amberwall is not on this router's own network, so the router will let in only the address of the computer running Amberwall, "+
			pf.HostIP+". Give that computer a fixed address on your other router: if its address changes, Amberwall can no longer reach this router.")
	case pf.ManagementFromWan:
		notes = append(notes, "Amberwall is not on this router's own network, so it will keep its own way in. Nothing else is opened.")
	}
	for _, n := range doc.Networks {
		switch {
		case n.Kind == "main" && n.Subnet != in.MainSubnet && n.Subnet != intent.DefaultMainSubnet:
			notes = append(notes, fmt.Sprintf("Amberwall chose %s for this router's own network, because your other router already uses %s.",
				n.Subnet, in.UpstreamSubnet))
		case n.Kind == "guest" && n.Subnet != intent.DefaultGuestSubnet:
			notes = append(notes, fmt.Sprintf("Amberwall chose %s for the guest network, because %s is already in use.",
				n.Subnet, intent.DefaultGuestSubnet))
		}
	}
	return notes
}
