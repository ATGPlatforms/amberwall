package reconcile

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// ProbeTimeout bounds the whole probe (master §7.2 step 7: ≤ 20 s). It is a
// var only so tests can shrink it; production never changes it.
var ProbeTimeout = 20 * time.Second

// probeRetryWaits are the pauses before each new look at a check that failed:
// about 1, 2, 4 and 8 s, 15 s in all, so that the last look still comes
// inside ProbeTimeout.
var probeRetryWaits = []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}

// probeRetrySleep waits d, or until ctx ends, when it returns ctx's error. It
// is safeModeHeldSleep's wait, in a variable of its own so that tests can
// replace it, and no test waits for real.
var probeRetrySleep = safeModeHeldSleep

// probeLookupBound bounds one look's name lookup, so that a lookup that
// cannot pass while the internet is down leaves time to look at the
// internet route again.
var probeLookupBound = 4 * time.Second

// probeWifiLooks is the look from which the Wi-Fi check can pass after a
// change that writes under /interface/wifi: the fourth, after the 1, 2 and
// 4 s waits. A radio that RouterOS reports failed only some seconds after
// such a write would pass an earlier look. It counts looks, not time, so
// the tests that skip the waits still reach it.
const probeWifiLooks = 4

// ProbeCheck is one health check, named the way the UI shows it.
type ProbeCheck struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
	// refusal is the refusal on one of the router's pins that failed the
	// check, when one did. Unexported, so the JSON never carries it.
	refusal error
}

// ProbeResult is the whole probe. Failed names the first check that failed.
// Warnings holds anything worth telling the owner about that did not fail
// the probe outright; Apply copies these into the apply Result's own
// Warnings once the probe passes.
type ProbeResult struct {
	OK       bool         `json:"ok"`
	Checks   []ProbeCheck `json:"checks"`
	Failed   string       `json:"failed,omitempty"`
	Warnings []string     `json:"warnings,omitempty"`
}

// ProbeFailure names the check that failed p and, in brackets, what it found,
// when it found anything to say: "internet route (the router has no route to
// the internet)". The take-over's step 6 writes its failure with it too.
func ProbeFailure(p ProbeResult) string {
	for _, c := range p.Checks {
		if c.Name == p.Failed && c.Detail != "" {
			return c.Name + " (" + c.Detail + ")"
		}
	}
	return p.Failed
}

// failedCheck is the check name, failed with err: its detail says the pin's
// sentence for a refusal on one of the router's pins, and err's own words for
// every other error. A pin refusal is also kept on the check, so that an apply
// it fails can say that sentence as its own error.
func failedCheck(name string, err error) ProbeCheck {
	check := ProbeCheck{Name: name, Detail: routerErrorText(err)}
	if _, ok := MismatchWords(err); ok {
		check.refusal = err
	}
	return check
}

// probeRefusal is the refusal on one of the router's pins that failed the
// check named by p.Failed, or nil when that check was not refused on a pin.
func probeRefusal(p ProbeResult) error {
	for _, check := range p.Checks {
		if check.Name == p.Failed {
			return check.refusal
		}
	}
	return nil
}

// ProbeSpec is what "healthy" means for this router, derived from the intent.
type ProbeSpec struct {
	MainDHCPServers []string
	ExpectWifi      bool
	WifiInterfaces  []string // every /interface/wifi name the render would create; all must be up
	Radios          []string // the radios among them; none may report itself failed
	DNSAddr         string   // "host:53"; empty skips the check (AW_PROBE_DNS=off)
	DNSName         string   // default "example.com"
	Resolve         func(ctx context.Context, addr, name string) error
	// FailedBefore holds the radios that reported themselves failed before
	// the change's first write: the change did not fail them.
	FailedBefore map[string]bool
	// WritesWifi is set when the change writes anything under
	// /interface/wifi; its Wi-Fi check then cannot pass before the
	// probeWifiLooks-th look.
	WritesWifi bool
}

// ProbeSpecFor derives the spec from an intent document and its rendered set.
// The rendered set — not the document's wifi.radios/ssids — is the source of
// truth for which /interface/wifi rows must be up: it is what render/wifi.go
// actually binds (a master interface per band, plus a virtual interface per
// additional SSID on that band), which is the shape the live router will
// carry after an apply.
//
// dnsAddr is called once, here, rather than resolved by the caller and
// handed in as a plain value (I5, whole-branch review): the daemon's own
// router address can become known well after start-up — a fresh install's
// first apply may run before the first Connect ever happened — so the DNS
// probe target must be read fresh on every apply rather than frozen at
// ManagerConfig construction time. A nil func behaves exactly like one that
// always returns "" (the check stays off).
func ProbeSpecFor(doc *intent.Document, set *render.ResourceSet, dnsAddr func() string) ProbeSpec {
	addr := ""
	if dnsAddr != nil {
		addr = dnsAddr()
	}
	spec := ProbeSpec{DNSAddr: addr}
	for i := range doc.Networks {
		if doc.Networks[i].Kind == "main" {
			spec.MainDHCPServers = append(spec.MainDHCPServers, "aw-dhcp-"+doc.Networks[i].Key)
		}
	}
	spec.WifiInterfaces = wifiInterfaceNames(set)
	spec.Radios = wifiRadioNames(set)
	spec.ExpectWifi = len(spec.WifiInterfaces) > 0
	return spec
}

// wifiRadioNames lists the radios a render.ResourceSet leaves switched on:
// the /interface/wifi rows it sets by name, which are the physical radios,
// rather than adds, which are virtual interfaces on them.
func wifiRadioNames(set *render.ResourceSet) []string {
	var names []string
	for _, o := range set.Objects {
		if o.Menu == "/interface/wifi" && o.Target != "" && o.Props["disabled"] != "yes" {
			names = append(names, o.Target)
		}
	}
	return names
}

// failedRadios lists the radios that report themselves failed, read with
// routeros.ReadRadio. A radio that cannot be read is left out. No radios, no
// requests.
func failedRadios(ctx context.Context, c routeros.Client, radios []string) map[string]bool {
	failed := map[string]bool{}
	for _, name := range radios {
		if state, _, err := routeros.ReadRadio(ctx, c, name); err == nil && state == "failed" {
			failed[name] = true
		}
	}
	return failed
}

// writesWifi reports whether any of plan's operations writes under
// /interface/wifi: the radios, their channels or their configurations.
func writesWifi(plan Plan) bool {
	for _, op := range plan.Ops {
		if strings.HasPrefix(op.Path, "interface/wifi") {
			return true
		}
	}
	return false
}

// wifiInterfaceNames lists the /interface/wifi object names a
// render.ResourceSet leaves on the air. A "set" op (a physical radio) carries
// its name in Target; an "add" op (a virtual interface for another network on
// that radio's band) carries it in Props["name"]. An interface the render
// switches off is left out, and so is every interface on a radio it switches
// off (M5b spec §5.7, ⚑3): a virtual interface stays enabled while its radio
// is off, so the radio comes back as one change, but it is not on the air.
// A radio switched off because its first network is off falls under the same
// rule; predict.go's ssid-master-off finding warns about that at review time.
func wifiInterfaceNames(set *render.ResourceSet) []string {
	off := map[string]bool{}
	for _, o := range set.Objects {
		if o.Menu == "/interface/wifi" && o.Target != "" && o.Props["disabled"] == "yes" {
			off[o.Target] = true
		}
	}
	var names []string
	for _, o := range set.Objects {
		if o.Menu != "/interface/wifi" || o.Props["disabled"] == "yes" || off[o.Props["master-interface"]] {
			continue
		}
		name := o.Target
		if name == "" {
			name = o.Props["name"]
		}
		if name != "" {
			names = append(names, name)
		}
	}
	return names
}

// boolTrue reports whether v is a RouterOS boolean reading "true": either
// the console spelling ("yes") or the REST-only spelling some menus report
// instead ("true" — render.Menu.BoolProps and live.go's normalizeRESTBool
// exist for exactly this split on the read path). Probe reads
// routeros.Object rows directly, never through ReadLive/normalizeRow, so it
// needs its own copy of the same rule (C1, whole-branch review) — applied to
// every boolean-shaped property Probe reads, rather than comparing each one
// against a single literal spelling, which is what let the DHCP-server
// disabled check fail open on "yes" while the Wi-Fi one failed closed.
func boolTrue(v string) bool { return v == "yes" || v == "true" }

// ResolveThroughRouter asks the router itself to resolve a name (M2a plan
// decision P11): RouterOS exposes :resolve on the console only, and resolving
// *through* the router from this host is the stronger check anyway — it proves
// the path a device on the network will take.
//
// It is exported for internal/takeover's step 6, which runs the same check
// against a router this Manager does not know about yet. One resolver, so the
// wizard's "name lookups" check and every post-apply probe mean the same
// thing by it.
func ResolveThroughRouter(ctx context.Context, addr, name string) error {
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "udp", addr)
		},
	}
	addrs, err := r.LookupHost(ctx, name)
	if err != nil {
		return err
	}
	if len(addrs) == 0 {
		return errors.New("the router answered with no addresses")
	}
	return nil
}

// Probe runs master §7.2 step 7's checks, in the order a failure matters most.
// A check that fails is looked at again after each of probeRetryWaits in
// turn, until it passes or the waits run out, so that an internet link that
// drops for a few seconds does not undo a change that did not cause it. A
// check that passed is not looked at again, except the Wi-Fi check after a
// change that writes under /interface/wifi: that one cannot pass before the
// probeWifiLooks-th look, and a look before then that finds no radio failed
// leaves it to be looked at again without failing it. If the probe's time
// runs out first, it keeps what its last look found. While the router does
// not answer, nothing else is looked at, since nothing else can be trusted.
func Probe(ctx context.Context, c routeros.Client, spec ProbeSpec) ProbeResult {
	ctx, cancel := context.WithTimeout(ctx, ProbeTimeout)
	defer cancel()
	checks := []func(context.Context, routeros.Client, ProbeSpec) ProbeCheck{
		probeRouterAnswers, probeAddressHandout, probeInternetRoute, probeNameLookups}
	wifi := -1 // the Wi-Fi check, when it cannot pass before probeWifiLooks
	if spec.ExpectWifi {
		checks = append(checks, probeWifi)
		if spec.WritesWifi {
			wifi = len(checks) - 1
		}
	}
	found := make([]ProbeCheck, len(checks)) // a check not looked at yet has no name
	done := make([]bool, len(checks))        // passed, and not to be looked at again
	looks := 0
	look := func() (ok bool) {
		looks++
		ok = true
		for i, check := range checks {
			if done[i] {
				continue
			}
			found[i] = check(ctx, c, spec)
			done[i] = found[i].OK && (i != wifi || looks >= probeWifiLooks)
			if !done[i] {
				ok = false
				if i == 0 {
					return false // the router does not answer
				}
			}
		}
		return ok
	}
	ok := look()
	for _, wait := range probeRetryWaits {
		if ok || probeRetrySleep(ctx, wait) != nil {
			break
		}
		ok = look()
	}
	res := ProbeResult{OK: true}
	for _, check := range found {
		if check.Name == "" {
			break
		}
		res.Checks = append(res.Checks, check)
		if !check.OK && res.Failed == "" {
			res.OK, res.Failed = false, check.Name
		}
	}
	return res
}

// probeRouterAnswers is the first check: REST reachable and the amberwall
// credentials authenticate — a REST print is both at once, since REST
// authenticates every request.
func probeRouterAnswers(ctx context.Context, c routeros.Client, _ ProbeSpec) ProbeCheck {
	const name = "router answers"
	rows, err := c.Print(ctx, "system/resource", &routeros.PrintOptions{PropList: []string{"uptime", "version"}})
	if err != nil {
		return failedCheck(name, err)
	}
	if len(rows) == 0 {
		return ProbeCheck{Name: name, Detail: "the router did not answer"}
	}
	return ProbeCheck{Name: name, OK: true, Detail: "uptime " + rows[0]["uptime"]}
}

// probeAddressHandout: a DHCP server present and enabled on every main
// network.
func probeAddressHandout(ctx context.Context, c routeros.Client, spec ProbeSpec) ProbeCheck {
	const name = "addresses are being handed out"
	servers, err := c.Print(ctx, "ip/dhcp-server", &routeros.PrintOptions{PropList: []string{"name", "disabled"}})
	if err != nil {
		return failedCheck(name, err)
	}
	for _, want := range spec.MainDHCPServers {
		ok := false
		for _, row := range servers {
			if row["name"] == want && !boolTrue(row["disabled"]) {
				ok = true
			}
		}
		if !ok {
			return ProbeCheck{Name: name, Detail: "no working address handout named " + want}
		}
	}
	return ProbeCheck{Name: name, OK: true}
}

// probeInternetRoute: a WAN default route, enabled and active.
func probeInternetRoute(ctx context.Context, c routeros.Client, _ ProbeSpec) ProbeCheck {
	const name = "internet route"
	routes, err := c.Print(ctx, "ip/route", &routeros.PrintOptions{
		PropList: []string{"dst-address", "gateway", "active", "disabled"},
		Query:    []string{"dst-address=0.0.0.0/0"}})
	switch {
	case err != nil:
		return failedCheck(name, err)
	case len(routes) == 0:
		return ProbeCheck{Name: name, Detail: "the router has no route to the internet"}
	}
	gw, enabledExists, activeExists := "", false, false
	for _, r := range routes {
		if boolTrue(r["disabled"]) {
			continue
		}
		enabledExists = true
		if boolTrue(r["active"]) {
			activeExists = true
			gw = r["gateway"]
		}
	}
	switch {
	case activeExists:
		return ProbeCheck{Name: name, OK: true, Detail: "via " + gw}
	case enabledExists:
		return ProbeCheck{Name: name, Detail: "the route to the internet exists but is not active"}
	default:
		return ProbeCheck{Name: name, Detail: "the only route to the internet is switched off"}
	}
}

// probeNameLookups: DNS resolves a known name, through the router, from this
// host. With no resolver address it passes, skipped.
func probeNameLookups(ctx context.Context, _ routeros.Client, spec ProbeSpec) ProbeCheck {
	const name = "name lookups"
	if spec.DNSAddr == "" {
		return ProbeCheck{Name: name, OK: true, Detail: "skipped"}
	}
	resolve := spec.Resolve
	if resolve == nil {
		resolve = ResolveThroughRouter
	}
	host := spec.DNSName
	if host == "" {
		host = "example.com"
	}
	lookupCtx, cancel := context.WithTimeout(ctx, probeLookupBound)
	defer cancel()
	if err := resolve(lookupCtx, spec.DNSAddr, host); err != nil {
		return failedCheck(name, err)
	}
	return ProbeCheck{Name: name, OK: true, Detail: host}
}

// probeWifi: every Wi-Fi interface the render would create exists and is not
// disabled, from /interface/wifi's own rows, and no radio reports itself
// failed, from its own monitor: a radio with no channel it may use stops,
// and takes every network on its band off the air, while its rows still read
// enabled. The rows' "running" flag is not read: on RouterOS 7.24.5 it is
// true only while a device is connected. An ax3 profile can render up to
// four rows (a master and a virtual interface per band); a dead (missing or
// disabled) band must not be hidden by another band still being up, so every
// listed interface is required, naming the first one that is not.
func probeWifi(ctx context.Context, c routeros.Client, spec ProbeSpec) ProbeCheck {
	const name = "Wi-Fi is on the air"
	ifaces, err := c.Print(ctx, "interface/wifi", &routeros.PrintOptions{PropList: []string{"name", "disabled"}})
	if err != nil {
		return failedCheck(name, err)
	}
	byName := map[string]routeros.Object{}
	for _, row := range ifaces {
		byName[row["name"]] = row
	}
	for _, iface := range spec.WifiInterfaces {
		if row, ok := byName[iface]; !ok || boolTrue(row["disabled"]) {
			return ProbeCheck{Name: name, Detail: iface + " is not broadcasting"}
		}
	}
	ok, detail := radioStates(ctx, c, spec)
	return ProbeCheck{Name: name, OK: ok, Detail: detail}
}

// radioStates reads each radio's own state for the Wi-Fi check, and names
// each one's in the check's detail. A radio that reports itself failed fails
// the check, unless it had failed before the change, which did not fail it.
// One that cannot be read says nothing either way, and does not fail it: a
// router whose radios cannot be asked must still take changes.
func radioStates(ctx context.Context, c routeros.Client, spec ProbeSpec) (ok bool, detail string) {
	ok = true
	var states []string
	for _, name := range spec.Radios {
		state, about, err := routeros.ReadRadio(ctx, c, name)
		if about != "" {
			about = ": " + about
		}
		switch {
		case err != nil:
			states = append(states, name+" (its state could not be read)")
		case state == "failed" && spec.FailedBefore[name]:
			states = append(states, name+" (failed before the change"+about+")")
		case state == "failed":
			ok = false
			states = append(states, name+" (failed"+about+")")
		default:
			states = append(states, name+" ("+state+about+")")
		}
	}
	return ok, strings.Join(states, ", ")
}
