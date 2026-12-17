package reconcile

import (
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// AuditItem is one hardening check's result (spec §6). Title is what the
// screen says — plain words, never a RouterOS path — and Reason names the
// offending thing in the same voice. FixKind is what can be done about it:
//
//	apply       — a draft the user reviews and applies on Maintain (Task 19)
//	maintenance — a fixed command list applied through the ordinary pipeline
//	instruction — text only; Instruction is then never empty
//	none        — nothing to do (a pass, or a check with no answer)
//
// The JSON keys are lower-case with no omitempty: the security card renders
// every field, and a missing key is harder to read than an empty one.
type AuditItem struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Level       string `json:"level"`
	Reason      string `json:"reason"`
	FixKind     string `json:"fixKind"`
	Instruction string `json:"instruction"`
}

// AuditReport is one run of the audit: the items in spec §6's order and the
// counts the card's dots add up to. The four counts partition the items, one
// for each word the card shows beside a row: Pass reads "Fine", Warn "Worth
// fixing", NotChecked "Not checked" (a warn the audit could not check, see
// notChecked) and Fail "Needs fixing".
type AuditReport struct {
	CheckedAt  time.Time   `json:"checkedAt"`
	Items      []AuditItem `json:"items"`
	Pass       int         `json:"pass"`
	Warn       int         `json:"warn"`
	NotChecked int         `json:"notChecked"`
	Fail       int         `json:"fail"`
	Error      string      `json:"error,omitempty"`
}

// AuditInput is everything the checks read, gathered once. Live comes from
// ReadLive over REST; the rest are the menus the differ deliberately cannot
// see (M2a decision P4: /certificate and /system/logging carry neither an aw:
// comment nor a stable name, so they have no identity to diff by) plus the
// platform's own state.
//
// A device that lacks a menu — a CHR has no routerboard and no Wi-Fi package
// — leaves the zero value here, and the checks that read it say "could not
// check" rather than passing.
type AuditInput struct {
	Live     Live
	Users    []routeros.Object // /user
	Certs    []routeros.Object // /certificate
	Logging  []routeros.Object // /system/logging + /system/logging/action
	Packages []routeros.Object // /system/package + /system/package/update
	Board    routeros.Object   // /system/routerboard
	Mode     routeros.Object   // /system/device-mode
	Drift    DriftReport
	Self     SelfFacts
	// SyslogPort is the remote-port the renderer writes into the router's
	// logging action (ManagerConfig.SyslogPort, render.Params' own). Zero
	// reads as 514, RouterOS's and render.Params' default alike: item eleven
	// compares it against what the router holds, so a router logging to the
	// wrong port is a definite failure rather than a check with no answer
	// (D27, afternoon finding 10).
	SyslogPort int
	// SyslogTarget is where the router sends its log when that is not
	// Amberwall's own address (ManagerConfig.SyslogTarget, render.Params'
	// own). Item eleven compares the router's actions with
	// render.Params.LogTarget, the address the renderer writes; empty
	// compares them with Amberwall's own address.
	SyslogTarget string
	// DoHFailing is whether the router's own log says its encrypted-DNS
	// client is failing (D28, afternoon finding 11). auditNow fills it from
	// the syslog ring, which is why this check stays pure; a caller that
	// never read the ring leaves false, and that is not a pass — item
	// eighteen says "could not check" until a log line has arrived at all
	// (Self.LastSyslogAt).
	DoHFailing bool
	// DoHLookups is what a real lookup through the router said, asked only
	// while DoHFailing: an answer is the fallback to plain DNS, and no
	// answer at all is a router that can't look names up.
	DoHLookups LookupResult
	// CertName is the name this router's REST certificate was adopted under
	// (SettingCertName). Empty means the default. Adopt takes it from the
	// caller, so it is not always "aw-rest": item thirteen needs it to know
	// which certificates are Amberwall's own. Item twelve fails when the
	// router lists certificates and none has this name, and otherwise judges
	// the certificate www-ssl actually serves, which is not always this one
	// (fix round 1, important 2).
	CertName string
	// PrevCertName is a certificate Amberwall itself put on the router and
	// then superseded: the hardening fix for item twelve creates a fresh one
	// and leaves the old one in place, because removing the certificate
	// www-ssl is serving, in the same apply that replaces it, is how you lose
	// REST mid-apply. It is still Amberwall's own certificate, so item
	// thirteen must not count it as a certificate authority — that would turn
	// a household with no bundle at all from a warning into a pass the moment
	// it ran the certificate fix (fix round 1, important 2). Empty whenever
	// nothing has been superseded.
	PrevCertName string
	// Addresses is every row of /ip/address, read straight rather than
	// through Live: ReadLive skips dynamic rows, and the internet port's
	// address is one whenever a lease or a PPPoE connection gave it. Item
	// nineteen reads the internet port's rows from here.
	Addresses []routeros.Object
}

// certName is the REST certificate's name for this router.
func (in AuditInput) certName() string {
	if in.CertName != "" {
		return in.CertName
	}
	return restCertName
}

// syslogPort is the remote-port the renderer writes, with zero read as 514.
// It mirrors render.Params.withDefaults' own rule, which is what actually
// fills the property in: an input that does not say gets RouterOS's default,
// not a comparison against nothing.
func (in AuditInput) syslogPort() int {
	if in.SyslogPort == 0 {
		return 514
	}
	return in.SyslogPort
}

// ownCert is whether a certificate on the router is one of Amberwall's own.
// None of them is a certificate authority, and item thirteen counts everything
// that is not one of these.
//
// The rule is the name, not a remembered list, and that is the whole of the
// fix. Item twelve's repair leaves every certificate it supersedes on the
// router — removing the one www-ssl is serving, in the apply that replaces it,
// is how you lose REST mid-apply — while SettingPrevCertName is a single slot
// that only ever holds the last one. A router fixed twice would therefore have
// its first superseded certificate counted as a stranger's certificate
// authority, and a household with no bundle at all would read as a pass. Every
// name that fix can produce is the adopted base name or that name with a date
// appended (newCertName, certRenewalSuffix), so recognising the shape
// recognises all of them, however many times it has run.
//
// PrevCertName is still honoured beside it. It cannot name anything the
// pattern misses today, but being wrong in that direction only ever
// under-counts certificate authorities, which is a warning the household can
// act on rather than the false pass this exists to prevent.
//
// The aw-rest family is Amberwall's whatever render.cert_name names: an
// adopted name moves the setting, not what the family is. And so is the
// certificate www-ssl serves, whatever it is called: pointing the web service
// at a certificate by hand must not make it read as one the household
// installed.
func (in AuditInput) ownCert(name string) bool {
	if name == "" {
		return false
	}
	if in.PrevCertName != "" && name == in.PrevCertName {
		return true
	}
	if served, _ := in.servedCertName(); name == served {
		return true
	}
	base := certRenewalSuffix.ReplaceAllString(in.certName(), "")
	if base == "" {
		base = restCertName
	}
	stripped := certRenewalSuffix.ReplaceAllString(name, "")
	return stripped == base || stripped == restCertName
}

// servedCertName is the certificate www-ssl serves, from the read's
// /ip/service row, with RouterOS's "none" read as no certificate. known is
// false when the read has no www-ssl row.
func (in AuditInput) servedCertName() (name string, known bool) {
	row, ok := serviceRow(in.Live, amberwallService)
	if !ok {
		return "", false
	}
	if name = row.Props["certificate"]; name == "none" {
		name = ""
	}
	return name, true
}

// SelfFacts is Amberwall's own posture, which no router read can answer.
// Manager.selfFacts (Task 26) fills it in on every audit; a caller that never
// ran it — an older stored report, or a hand-built test fixture — leaves the
// zero value, and the audit reports item seventeen as "could not check"
// rather than accusing a household that has done nothing wrong.
type SelfFacts struct {
	// Populated is true whenever Manager.selfFacts actually ran, set
	// unconditionally before anything it read (Task 18 review hand-off): a
	// household that has hardened nothing at all — no operator certificate,
	// the default listen address, two-step sign-in still off, and (on an
	// install too fresh for any syslog line to have arrived) LastSyslogAt
	// still zero — has every other field in this struct false or zero,
	// which is bit for bit the same as an unpopulated SelfFacts{}. Without
	// its own signal, reported() below cannot tell that real, entirely bad
	// posture from having asked nobody at all, and would report it as
	// "could not check" instead of the three warnings the household
	// actually needs to see.
	Populated                                bool
	TOTPOnEveryUser, TLSProvided, BoundToLAN bool
	// BindAddrUnspecific is AW_BIND_ADDR set to a wildcard (docs spec §6.7
	// N1): the listen address is a bare port under the compose file, so the
	// binding address is the one to fix, and item seventeen's advice says so
	// instead of the AW_LISTEN advice, which would stop the container.
	BindAddrUnspecific bool
	LastSyslogAt       time.Time
	// LogDroppedAsDocker is the receiver dropping lines from Docker's own
	// address and accepting none: the router's log reaches Amberwall the way
	// it does under Docker Desktop, and under rootless Docker as it is set up
	// by default.
	LogDroppedAsDocker bool
}

// reported is whether Amberwall has said anything about itself at all.
// Populated alone answers that once Manager.selfFacts is wired: the other
// four terms are kept so any SelfFacts built directly — every test fixture
// that predates Populated, and TestAuditWithNothingReadReportsCouldNotCheck's
// deliberate AuditInput{} — keeps reading exactly as it always has.
func (s SelfFacts) reported() bool {
	return s.Populated || s.TOTPOnEveryUser || s.TLSProvided || s.BoundToLAN || !s.LastSyslogAt.IsZero()
}

// Levels and fix kinds. Spec §6 allows exactly these; there is no fourth fix
// kind (deviation 12: the two firewall items are instructions that point at
// the drift card, where the re-assert already lives).
const (
	levelPass = "pass"
	levelWarn = "warn"
	levelFail = "fail"

	fixApply       = "apply"
	fixMaintenance = "maintenance"
	fixInstruction = "instruction"
	fixNone        = "none"
)

// restCertName is the default name of the certificate the REST session is
// pinned to, matching paramsFor's own default for SettingCertName. A router
// adopted under another name carries it in AuditInput.CertName; this is only
// the fallback for an input that does not say.
const restCertName = routeros.DefaultCertName

// lanList is the interface list the renderer writes into the settings items 6
// and 7 read (render/system.go's hardening). A router answering on some other
// list is a finding even when that list is not literally "all", because
// Amberwall cannot resolve a list it did not create.
const lanList = render.LANList

// lanSideLists are all the interface lists the renderer creates that are not
// the internet. Item nine exempts a firewall rule pinned to one of these, and
// to nothing else — see cannotReachTheInternet.
//
// Read from render rather than restated here (ruling R46): the renderer owns
// which lists exist, and a fifth one added there and not copied here would
// make this audit call a legitimate rule a way in from the internet.
var lanSideLists = func() map[string]bool {
	out := map[string]bool{}
	for _, l := range render.LANSideLists() {
		out[l] = true
	}
	return out
}()

// amberwallUser and amberwallService are Amberwall's own account and the
// service it reaches the router through. Both are excluded from the checks
// that look for *other* people's access, so one problem never moves two items.
const (
	amberwallUser    = "amberwall"
	amberwallService = "www-ssl"
)

// DeviceModeUnlockHelp is spike S8's wording, captured from a real router, for
// unlocking one that sits in RouterOS's most restricted device mode. Two
// places say it — the wizard's device-mode-home blocker
// (internal/takeover/preflight.go) and this audit's device-mode-guard item —
// and they share this one constant so the two can never drift apart. It lives
// here rather than in takeover because reconcile cannot import takeover
// (takeover imports reconcile).
const DeviceModeUnlockHelp = "This router is locked to its most restricted mode, which stops Amberwall from " +
	"protecting a large change. To unlock it, run `/system/device-mode/update mode=advanced` " +
	"over SSH and then, within 5m, press the reset or mode button on the router — it will " +
	"reboot to confirm. Then check again."

// driftCardInstruction is what items one, five, six, eight and nine tell the
// user to do. The drift card is on the same screen and already knows how to
// put the router back, so the audit points at it rather than growing a second
// way to do it.
//
// All five read menus the differ owns, and properties it compares, so a
// failure means the router has moved away from the rendered set and the
// re-assert behind that card is exactly the repair (ruling R44). The three
// that used to be apply-kind had nothing in the document to change —
// RouterOS's admin account, /ip/ssh's strong-crypto and the four discovery
// settings are all rendered unconditionally — so a draft built from the
// document would have been a pending change with nothing readable in it.
const driftCardInstruction = "Open “Changes made outside Amberwall” below and choose “Put the router back”."

// The remaining instruction-kind items' own wording. They are constants
// rather than literals at the add() call sites because audit_fix.go's
// instructionFixes table hands exactly these words back when a stored row
// carries none of its own (a report written before this item ever failed), and
// one item must never have two different answers to "what should I do".
const (
	otherFullUsersInstruction = "If you do not recognise one of these accounts, sign in to the router with WinBox and remove it. " +
		"Amberwall never changes accounts it did not create."
	routerboardFirmwareInstruction = "Run `/system/routerboard upgrade` over SSH and then restart the router. " +
		"It comes back in a minute or two."
	// Item eighteen's two: a router that can't look names up, and one that
	// may not be able to.
	dohPlainInstruction = "On Protect, under “Where lookups go”, choose “Plain, to Quad9”, save, then review and apply the change. " +
		"Websites open again straight away, and you can go back to encrypted lookups later."
	dohPlainIfNeededInstruction = "If websites won't open, open Protect, choose “Plain, to Quad9” under “Where lookups go”, " +
		"save, then review and apply the change."
	// Item nineteen's three: a network's range is chosen on the Network
	// screen, but Amberwall reaches the router on the main network and can't
	// move it, and no screen chooses the remote-access range.
	internetAddressInstruction = "This happens when the router's internet cable goes to another router that uses the same addresses. " +
		"On the Network screen, choose another range for that network, save, then review and apply the change."
	internetAddressMainInstruction = "This happens when the router's internet cable goes to another router that uses the same addresses. " +
		"Amberwall reaches the router on your main network, so it can't move that network to another range: change the addresses the other router uses."
	internetAddressRemoteAccessInstruction = "This happens when the router's internet cable goes to another router that uses the same addresses. " +
		"Amberwall can't move remote access to another range, so change the addresses the other router uses, " +
		"or turn off remote access on the Remote access screen."
)

// routerosUpdateInstruction is item sixteen's own lead-in, then the steps the
// version refusals give (routeros.UpdateSteps). The audit doesn't read the
// router's architecture, so the steps say where WinBox shows it. A variable,
// not a constant, because the steps are built.
var routerosUpdateInstruction = "Install it when you have a few minutes: the router restarts, and the internet is off while it does. " +
	routeros.UpdateSteps("")

// routerosUpdateInstructionFor is item sixteen's instruction for the version
// the router offers (launch-safety spec T11). For a version newer than any
// Amberwall has been tested with, it says so after routerosUpdateInstruction,
// and where to look once the router is updated. It never advises waiting:
// RouterOS updates carry security fixes. For any other version it is
// routerosUpdateInstruction alone, the words audit_fix.go's fallback hands
// back for a stored row that has none.
func routerosUpdateInstructionFor(offered string) string {
	if routeros.CompareVersions(offered, routeros.TestedVersion) <= 0 {
		return routerosUpdateInstruction
	}
	return routerosUpdateInstruction + " Amberwall has been tested with versions up to " + routeros.TestedVersion +
		". Newer versions usually work. After updating, check Overview."
}

// amberwallHardeningSteps is item seventeen's instruction: one step for each
// fact s says is missing, in the order the reason names them, joined by a
// space (bench 2026-09-27 finding 42). SelfFacts{} gives every step, which is
// audit_fix.go's fallback for a stored row with no words of its own.
func amberwallHardeningSteps(s SelfFacts) string {
	var steps []string
	if !s.TOTPOnEveryUser {
		steps = append(steps, "Turn on two-step sign-in for everyone from Settings.")
	}
	if !s.TLSProvided {
		steps = append(steps, "Give Amberwall your own certificate with AW_TLS_CERT and AW_TLS_KEY.")
	}
	if !s.BoundToLAN {
		if s.BindAddrUnspecific {
			steps = append(steps, "Set AW_BIND_ADDR in .env to this computer's own address.")
		} else {
			steps = append(steps, "Set AW_LISTEN to this computer's own address rather than a bare port.")
		}
	}
	return strings.Join(steps, " ")
}

// addItem is how a section reports one check. Every item is one call, so the
// nineteen read as a list rather than as nineteen struct literals.
type addItem func(id, title, level, reason, fixKind, instruction string)

// AuditChecks is design §6's hardening audit over already-gathered state. It
// is pure, so every check is a table case rather than a router.
//
// Order matters only for the screen: the items come back in the order of spec
// §6's table, which runs from "who can get in" through "what is exposed" to
// "what the platform itself is doing" — with D28's encrypted-DNS check
// directly after the ca-bundle item it is the other half of.
//
// Every check is independent: one broken thing moves exactly one item, with
// one deliberate exception — a log that has never arrived leaves items eleven
// and eighteen both unable to answer (D28) — and where two checks could both
// fire on the same fact, the narrower one owns it (the admin account is item
// one's, not item three's; Amberwall's own service is item two's, not item
// four's; an untagged accept from the internet is item nine's, not item
// eight's).
func AuditChecks(in AuditInput, doc *intent.Document, hostIP string) []AuditItem {
	if doc == nil {
		doc = &intent.Document{}
	}
	items := make([]AuditItem, 0, 19)
	add := func(id, title, level, reason, fixKind, instruction string) {
		items = append(items, AuditItem{ID: id, Title: title, Level: level,
			Reason: reason, FixKind: fixKind, Instruction: instruction})
	}
	auditUsers(in, hostIP, add)         // items 1-3: who can get in
	auditServices(in, doc, add)         // items 4-7: what is exposed
	auditFirewall(in, add)              // items 8-9: what the firewall says
	auditWifi(in, doc, add)             // item 10: what the Wi-Fi says
	auditPlatform(in, doc, hostIP, add) // items 11-16 and 18: what the platform says
	auditAmberwall(in, add)             // item 17: what Amberwall itself is doing
	auditInternetAddress(in, doc, add)  // item 19: what the internet port was given
	return items
}

// auditUsers covers who can sign in to the router: the built-in account, the
// account Amberwall uses, and anybody else with full rights.
func auditUsers(in AuditInput, hostIP string, add addItem) {
	const (
		adminTitle = "The router's built-in admin account is switched off"
		selfTitle  = "Amberwall's own router account can only be used from your network"
		otherTitle = "Nobody else has full control of the router"
	)
	noUsers := len(in.Users) == 0
	unreadUsers := cannotCheck("the router did not report its accounts")

	// 1. admin-disabled. An account that has been removed outright is better
	// than one switched off, so both pass.
	admin := objectNamed(in.Users, "admin")
	switch {
	case noUsers:
		add("admin-disabled", adminTitle, levelWarn, unreadUsers, fixNone, "")
	case admin == nil || isTrue(admin["disabled"]):
		add("admin-disabled", adminTitle, levelPass, "", fixNone, "")
	default:
		// Instruction, not apply (ruling R44): /user is a menu the differ
		// owns, and the account's own "disabled" is a property it compares
		// (render/managed.go's proplist for /user; only "password" is
		// NeverSet), so an admin somebody switched back on is already sitting
		// on the drift card. There is nothing in the document to change —
		// render/system.go's adminDisable writes disabled=yes on every apply
		// — so putting the router back is the repair.
		add("admin-disabled", adminTitle, levelFail,
			"The router's built-in admin account is still switched on, so anybody who knows its password can sign in to the router.",
			fixInstruction, driftCardInstruction)
	}

	// 2. service-user-restricted. Amberwall reaches the router through one
	// service; restricting that service is what stops the account it signs in
	// with being usable from anywhere else. Item four covers the others.
	row, ok := serviceRow(in.Live, amberwallService)
	restriction := serviceRestriction(row.Props)
	switch {
	case !ok:
		add("service-user-restricted", selfTitle, levelWarn,
			cannotCheck("the router did not report which services are switched on"), fixNone, "")
	case !restrictedToNetwork(restriction):
		add("service-user-restricted", selfTitle, levelFail,
			"The account Amberwall signs in to the router with can be used from anywhere, not just from your own network.",
			fixApply, "")
	case hostIP == "":
		// The service is restricted to *some* network, and without Amberwall's
		// own address there is no telling whether it is this one's. Passing on
		// the half that could be checked would report a router Amberwall may
		// well not be allowed to reach as fully in order.
		add("service-user-restricted", selfTitle, levelWarn,
			cannotCheck("Amberwall does not know its own address on your network"), fixNone, "")
	case !addressListCovers(restriction, hostIP):
		add("service-user-restricted", selfTitle, levelFail,
			"Amberwall's own address ("+hostIP+") is not one of the addresses allowed to reach the router.",
			fixApply, "")
	default:
		add("service-user-restricted", selfTitle, levelPass, "", fixNone, "")
	}

	// 3. no-other-full-users. admin is item one's business and amberwall is
	// item two's, so neither is counted here: one enabled admin account must
	// not move two items.
	var others []string
	for _, u := range in.Users {
		name := u["name"]
		if name == "" || name == "admin" || name == amberwallUser {
			continue
		}
		if u["group"] != "full" || isTrue(u["disabled"]) {
			continue
		}
		others = append(others, name)
	}
	switch {
	case noUsers:
		add("no-other-full-users", otherTitle, levelWarn, unreadUsers, fixNone, "")
	case len(others) > 0:
		add("no-other-full-users", otherTitle, levelWarn,
			joinPhrases(others)+" can also change anything on the router.", fixInstruction,
			otherFullUsersInstruction)
	default:
		add("no-other-full-users", otherTitle, levelPass, "", fixNone, "")
	}
}

// optionalServices is the renderer's own list of the services the household
// may switch on, read from render rather than restated here (ruling R46):
// everything else — telnet, ftp, www, api, api-ssl, reverse-proxy — Amberwall
// renders disabled on every apply, and a service moved between the renderer's
// two lists must not need a second edit here to keep this item honest.
var optionalServices = func() map[string]bool {
	out := map[string]bool{}
	for _, s := range render.OptionalServices() {
		out[s] = true
	}
	return out
}()

// serviceMayBeOn mirrors the renderer's own rule (render/system.go's
// hardening): only the optional services may be switched on, and only while
// the household has not asked for them to be off. Finding any other one on
// means somebody switched it on outside Amberwall.
//
// It mirrors the renderer rather than reading the intent's own value, so the
// audit can never accuse a router of exactly what Amberwall itself just wrote
// to it. Amberwall's own service (www-ssl) is item two's and never reaches
// here.
func serviceMayBeOn(doc *intent.Document, name string) bool {
	return optionalServices[name] && doc.Security.Services[name] != "off"
}

// auditServices covers what the router exposes: its own services, the
// encryption it accepts, the discovery it answers, and who it announces
// itself to.
func auditServices(in AuditInput, doc *intent.Document, add addItem) {
	// 4. services-restricted. Amberwall's own service is item two's, so it is
	// skipped here.
	//
	// Principle (fix round 1, minor 6): this item measures the router against
	// the household's own document. Which management services are wanted is a
	// choice spec §6 leaves to them ("only intended services enabled"), so
	// switching ssh off is respected rather than second-guessed, and the item
	// reports only the gap between what they asked for and what the router
	// does. Item ten takes the opposite stance for the opposite reason — see
	// auditWifi.
	const servicesTitle = "Only the services you need are switched on, and only from your network"
	st, ok := in.Live.Menu("/ip/service")
	switch {
	case !ok || len(st.Rows) == 0:
		add("services-restricted", servicesTitle, levelWarn,
			cannotCheck("the router did not report which services are switched on"), fixNone, "")
	default:
		var problems []string
		for _, row := range st.Rows {
			name := serviceName(row)
			if name == "" || name == amberwallService || isTrue(row.Props["disabled"]) {
				continue
			}
			switch {
			case !serviceMayBeOn(doc, name):
				problems = append(problems, "the "+name+" service is switched on")
			case !restrictedToNetwork(serviceRestriction(row.Props)):
				problems = append(problems, "the "+name+" service can be reached from anywhere")
			}
		}
		if len(problems) > 0 {
			add("services-restricted", servicesTitle, levelFail,
				"The router is more exposed than your settings ask for: "+joinPhrases(problems)+".", fixApply, "")
		} else {
			add("services-restricted", servicesTitle, levelPass, "", fixNone, "")
		}
	}

	// 5. ssh-strong-crypto.
	const sshTitle = "The router refuses weak encryption for remote access"
	strong, ok := singletonProp(in.Live, "/ip/ssh", "strong-crypto")
	switch {
	case !ok:
		add("ssh-strong-crypto", sshTitle, levelWarn,
			cannotCheck("the router did not report its remote-access settings"), fixNone, "")
	case !isTrue(strong):
		// Instruction, not apply (ruling R44): /ip/ssh is the differ's, and
		// strong-crypto is the only property it has, so this reading came
		// from the same live row the drift check compares. The renderer
		// writes strong-crypto=yes unconditionally, so the document has
		// nothing to say and the repair is putting the router back.
		add("ssh-strong-crypto", sshTitle, levelWarn,
			"The router still accepts the older, weaker ciphers for remote access.",
			fixInstruction, driftCardInstruction)
	default:
		add("ssh-strong-crypto", sshTitle, levelPass, "", fixNone, "")
	}

	// 6. discovery-services-off. Four separate settings, one item: they are
	// the same question — what does the router answer to that nobody asked
	// it? "all" is RouterOS's own default for the two MAC-server lists and is
	// the dangerous value; the LAN-only list Amberwall renders is not.
	const discoveryTitle = "The router's discovery and speed-test services are off"
	var problems, unread []string
	if v, ok := singletonProp(in.Live, "/tool/bandwidth-server", "enabled"); !ok {
		unread = append(unread, "its speed test service")
	} else if isTrue(v) {
		problems = append(problems, "the speed test service is switched on")
	}
	if v, ok := singletonProp(in.Live, "/ip/upnp", "enabled"); !ok {
		unread = append(unread, "UPnP")
	} else if isTrue(v) {
		problems = append(problems, "UPnP is switched on, so a program on your network can open a door from the internet by itself")
	}
	for _, m := range []struct{ script, what string }{
		{"/tool/mac-server", "MAC-address logins"},
		{"/tool/mac-server/mac-winbox", "MAC-address WinBox logins"},
	} {
		v, ok := singletonProp(in.Live, m.script, "allowed-interface-list")
		switch {
		case !ok:
			unread = append(unread, m.what)
		case v == "all":
			problems = append(problems, m.what+" are answered on every network, including the internet")
		case v != "none" && v != lanList:
			// Not only "all": a list naming the WAN interface answers the
			// internet just as surely, and Amberwall cannot resolve a list it
			// did not create, so any list but its own is a finding (fix round
			// 1, minor 5) — named, so the household can see which it is.
			problems = append(problems, m.what+" are answered on the interfaces in the "+quoted(v)+
				" list rather than only on your own network")
		}
	}
	switch {
	case len(problems) > 0:
		// Instruction, not apply (ruling R44): all four settings this item
		// reads — /tool/bandwidth-server and /ip/upnp's "enabled", and the
		// two MAC-server lists' "allowed-interface-list" — are the whole of
		// their menus' Props, so every one of them is a property the differ
		// compares. The renderer writes all four unconditionally, so the
		// document has nothing to change and the drift card is the repair.
		add("discovery-services-off", discoveryTitle, levelFail,
			"The router answers things nobody asked it: "+joinPhrases(problems)+".",
			fixInstruction, driftCardInstruction)
	case len(unread) > 0:
		add("discovery-services-off", discoveryTitle, levelWarn,
			cannotCheck("the router did not report "+joinPhrases(unread)), fixNone, "")
	default:
		add("discovery-services-off", discoveryTitle, levelPass, "", fixNone, "")
	}

	// 7. neighbour-discovery-lan. The renderer writes LAN or none, so any other
	// list — "WAN", or one a household made that may well contain the WAN
	// interface — is a finding rather than only the literal "all" (fix round 1,
	// minor 5). Amberwall cannot resolve a list it did not create, and the safe
	// side of "we cannot tell" is the loud one.
	const neighbourTitle = "The router only announces itself on your own network"
	discover, ok := singletonProp(in.Live, "/ip/neighbor/discovery-settings", "discover-interface-list")
	switch {
	case !ok:
		add("neighbour-discovery-lan", neighbourTitle, levelWarn,
			cannotCheck("the router did not report its discovery settings"), fixNone, "")
	case discover == "all":
		add("neighbour-discovery-lan", neighbourTitle, levelWarn,
			"The router announces itself on every network it is connected to, including the internet.", fixApply, "")
	case discover != "none" && discover != lanList:
		add("neighbour-discovery-lan", neighbourTitle, levelWarn,
			"The router announces itself on the interfaces in the "+quoted(discover)+
				" list, which is not the one Amberwall keeps to your own network.", fixApply, "")
	default:
		add("neighbour-discovery-lan", neighbourTitle, levelPass, "", fixNone, "")
	}
}

// auditFirewall reads the LAST DRIFT CHECK's stored result rather than
// re-reading the router. Two reasons: the differ is the only thing that knows
// what "matches" means, and re-reading here would give a second, possibly
// disagreeing answer to a question the drift card already answers on the same
// screen.
//
// An item the user has ignored on that card is not repeated here: ignoring is
// their own recorded decision, and the audit would otherwise raise a finding
// whose instruction points at a card that no longer shows it.
func auditFirewall(in AuditInput, add addItem) {
	const (
		matchTitle = "The firewall matches what Amberwall set up"
		wanTitle   = "Nothing has been let in from the internet behind Amberwall's back"
	)
	if in.Drift.CheckedAt.IsZero() && len(in.Drift.Items) == 0 {
		reason := cannotCheck("no check for changes made outside Amberwall has run yet")
		add("firewall-matches", matchTitle, levelWarn, reason, fixNone, "")
		add("no-untagged-wan-accept", wanTitle, levelWarn, reason, fixNone, "")
		return
	}
	var changed, wan []DriftItem
	ignoredWAN := false
	for _, d := range in.Drift.Items {
		if !isFirewallMenu(d.Menu) {
			continue
		}
		// Ruling R36: an ignore silences item eight but never item nine.
		// "Somebody changed a rule" is a judgement the household is entitled to
		// make from the drift card; "something is being let in from the
		// internet" is not, so an ignored way in is still reported here — and
		// the reason says the row was ignored, so the finding does not look
		// like the card is broken.
		if letsInFromInternet(d) {
			wan = append(wan, d) // item nine's, so item eight leaves it alone
			ignoredWAN = ignoredWAN || d.Ignored
			continue
		}
		if d.Ignored {
			continue
		}
		changed = append(changed, d)
	}

	// 8. firewall-matches.
	if len(changed) > 0 {
		add("firewall-matches", matchTitle, levelFail,
			plural(len(changed), "rule")+" changed outside Amberwall: "+driftDetail(changed[0])+".",
			fixInstruction, driftCardInstruction)
	} else {
		add("firewall-matches", matchTitle, levelPass, "", fixNone, "")
	}

	// 9. no-untagged-wan-accept.
	if len(wan) > 0 {
		reason := plural(len(wan), "rule") + " that Amberwall did not create accepts traffic arriving from the internet"
		if s := wan[0].Summary; s != "" {
			reason += ": " + s
		}
		reason += "."
		if ignoredWAN {
			reason += " Ignoring it on the list of changes does not close the door, so it is still reported here."
		}
		add("no-untagged-wan-accept", wanTitle, levelFail, reason, fixInstruction, driftCardInstruction)
	} else {
		add("no-untagged-wan-accept", wanTitle, levelPass, "", fixNone, "")
	}
}

// isFirewallMenu is every menu whose contents are firewall rules, v4 and v6.
func isFirewallMenu(menu string) bool {
	return strings.HasPrefix(menu, "/ip/firewall/") || strings.HasPrefix(menu, "/ipv6/firewall/")
}

// letsInFromInternet is the drift item item nine owns: a rule nobody tagged,
// switched on, in the input chain, accepting — unless it is demonstrably
// LAN-only. The default is deliberately the accusing one (fix round 1,
// important 3): the commonest hand-made way in is "accept tcp 8291" with no
// interface matcher at all, and an item titled "Nothing has been let in from
// the internet behind Amberwall's back" that passes while that rule sits in the
// input chain is worse than one that asks about a rule which turns out to be
// harmless. A disabled rule is still a change to explain, so it stays with item
// eight rather than being counted twice.
//
// It reads in-interface-list and src-address, both of which are in
// /ip/firewall/filter's proplist and so really do reach DriftItem.Live.
// in-interface is not (render/managed.go), which is why matching on it would be
// dead code.
func letsInFromInternet(d DriftItem) bool {
	if d.Kind != DriftUntagged || isTrue(d.Live["disabled"]) {
		return false
	}
	if d.Menu != "/ip/firewall/filter" && d.Menu != "/ipv6/firewall/filter" {
		return false
	}
	if d.Live["chain"] != "input" || d.Live["action"] != "accept" {
		return false
	}
	return !cannotReachTheInternet(d.Live)
}

// cannotReachTheInternet is when a rule demonstrably cannot match traffic
// arriving from the internet: it is pinned to one of Amberwall's own LAN-side
// interface lists, or to a source address that only exists inside a household.
//
// Only Amberwall's own lists earn the exemption (fix round 2, minor 2). A list
// this audit did not create says nothing about what is in it — "ISP", "WAN2"
// and "uplink" are all names a household might give the very port the internet
// arrives on — and RouterOS also accepts a negated list ("!LAN"), which means
// the opposite of the name it carries. Neither is exempt.
//
// An address list (src-address-list) is not resolvable from a drift item
// either, so a rule qualified only by one is still reported: the safe side of
// "we cannot tell" is the loud side.
func cannotReachTheInternet(live map[string]string) bool {
	if lanSideLists[live["in-interface-list"]] {
		return true
	}
	return isPrivatePrefix(live["src-address"])
}

// isPrivatePrefix is whether an address or prefix is one a household uses
// inside its own network: RFC 1918 and IPv6's unique-local fc00::/7, and
// nothing else (fix round 2, minor 3). Loopback and link-local do not count —
// fe80::/10 is on-link with the ISP's own router on a /ipv6/firewall/filter
// rule, so exempting it would wave through a real way in.
func isPrivatePrefix(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		p, perr := netip.ParsePrefix(s)
		if perr != nil {
			return false
		}
		addr = p.Addr()
	}
	return addr.IsPrivate()
}

// driftDetail is the plain-language summary the drift check stored, or the
// rule's own Amberwall key when a report was built without one (Diff itself
// has no namer, so a plan's drift items carry no summary).
func driftDetail(d DriftItem) string {
	switch {
	case d.Summary != "":
		return d.Summary
	case d.Key != "":
		return d.Key
	}
	return "a rule Amberwall did not create"
}

// auditWifi covers the Wi-Fi: modern encryption on the household's own
// network, and guests kept apart from each other. A guest network stays on
// WPA2 by design (some guests' devices are old), so WPA3 is asked of the main
// network only — exactly what spec §6's row says.
//
// A network the router runs with no authentication types at all is open,
// whatever its password: anyone nearby can join it. That is asked of every
// network, and it fails the item. An open main network whose document lacks
// WPA3 is said in the same phrase not to offer it: the fix drafts WPA3 too.
//
// Principle (fix round 1, minor 6): unlike item four, this item measures the
// router against spec §6's standard rather than against the household's own
// document — a main network set to WPA2 in the document is reported even
// though the router matches what was asked for. That is deliberate and is why
// its fix kind is "apply": the fix changes the intent (Task 19 builds a draft
// that sets the SSID to wpa2-wpa3), where item four's would only put the
// router back to what the document already says. An item that took item four's
// stance here could never raise the finding spec §6 asks for, since a weak
// Wi-Fi setting is weak precisely because somebody chose it.
func auditWifi(in AuditInput, doc *intent.Document, add addItem) {
	const title = "Your Wi-Fi uses modern encryption and guests are kept apart"
	var ssids []intent.SSID
	for _, s := range doc.Wifi.SSIDs {
		if s.IsEnabled() {
			ssids = append(ssids, s)
		}
	}
	if len(ssids) == 0 {
		add("wifi-security", title, levelPass, "There is no Wi-Fi on this router.", fixNone, "")
		return
	}
	// A device with no Wi-Fi package at all has neither menu, and naming every
	// SSID the household planned would be a list of things that are simply not
	// there. One sentence says it better.
	if !hasRows(in.Live, "/interface/wifi/security") && !hasRows(in.Live, "/interface/wifi/datapath") {
		add("wifi-security", title, levelWarn,
			cannotCheck("the router reported no Wi-Fi settings at all — this device may have no Wi-Fi"), fixNone, "")
		return
	}
	var problems, unread []string
	level := levelWarn
	for _, s := range ssids {
		net := doc.Network(s.Network)
		guest := net != nil && net.Kind != "main"
		if row, ok := in.Live.Row("/interface/wifi/security", awRef("wifi:sec:"+s.Key)); !ok {
			unread = appendOnce(unread, quoted(s.Name))
		} else if row.Props["authentication-types"] == "" {
			phrase := quoted(s.Name) + " lets anyone nearby join without a password"
			if !guest && !strings.Contains(s.Security, "wpa3") {
				phrase += " and does not offer WPA3"
			}
			problems = append(problems, phrase)
			level = levelFail
		} else if !guest && !strings.Contains(row.Props["authentication-types"], "wpa3") {
			problems = append(problems, quoted(s.Name)+" does not offer WPA3")
		}
		if !guest {
			continue
		}
		if row, ok := in.Live.Row("/interface/wifi/datapath", awRef("wifi:dp:"+s.Key)); !ok {
			unread = appendOnce(unread, quoted(s.Name))
		} else if !isTrue(row.Props["client-isolation"]) {
			problems = append(problems, "guests on "+quoted(s.Name)+" can reach each other")
		}
	}
	switch {
	case len(problems) > 0:
		add("wifi-security", title, level, joinPhrases(problems)+".", fixApply, "")
	case len(unread) > 0:
		add("wifi-security", title, levelWarn,
			cannotCheck("the router did not report the settings for "+joinPhrases(unread)), fixNone, "")
	default:
		add("wifi-security", title, levelPass, "", fixNone, "")
	}
}

// auditPlatform covers what the router itself is doing: talking to Amberwall,
// trusting Amberwall's certificate, being able to check anyone else's, and
// keeping its own software and firmware current.
func auditPlatform(in AuditInput, doc *intent.Document, hostIP string, add addItem) {
	// The log's target, as the renderer writes it: item eleven compares the
	// router's actions with it.
	target := render.Params{HostIP: hostIP, SyslogTarget: in.SyslogTarget}.LogTarget()
	auditSyslog(in, target, add)    // 11
	auditCertificates(in, doc, add) // 12-13
	auditDeviceMode(in, add)        // 14
	auditFirmwareAndUpdate(in, add) // 15-16
}

// auditSyslog is item eleven: the router is set up to send its log to
// Amberwall, and lines are actually arriving. target is the address the
// renderer sends the log to (render.Params.LogTarget).
//
// An action is Amberwall's when both the address and the port are what the
// renderer wrote; the address alone is not enough (D27, afternoon finding 10:
// the bench router held remote-port=514 while the receiver listened on 5514,
// the audit matched the address and was satisfied, and the item then read
// "could not check" for ever because nothing ever arrived). RouterOS leaves
// remote-port off an action whose port is the default, so an absent property
// reads as 514.
func auditSyslog(in AuditInput, target string, add addItem) {
	const title = "The router is telling Amberwall what it is doing"
	if len(in.Logging) == 0 {
		add("syslog-arriving", title, levelWarn,
			cannotCheck("the router did not report where it sends its log"), fixNone, "")
		return
	}
	if target == "" {
		// The whole item is "is the router's log coming *here*", and without
		// this address there is no here to compare against. Treating any
		// remote target as Amberwall's would pass a router quietly sending
		// everything it does to somebody else.
		add("syslog-arriving", title, levelWarn,
			cannotCheck("Amberwall does not know its own address on your network"), fixNone, "")
		return
	}
	want := strconv.Itoa(in.syslogPort())
	action, elsewhere, wrongPort := "", "", ""
	for _, row := range in.Logging {
		if row["target"] != "remote" {
			continue
		}
		if row["remote"] == target {
			// RouterOS reports no remote-port at all for an action on its
			// default, and 514 is that default: the property is read, not
			// exempted, so an absent one still has to match.
			port := row["remote-port"]
			if port == "" {
				port = "514"
			}
			if port == want {
				action = row["name"]
			} else if wrongPort == "" {
				wrongPort = port
			}
		} else if elsewhere == "" && !sendsNowhere(row["remote"]) {
			elsewhere = row["remote"]
		}
	}
	forwarded := false
	for _, row := range in.Logging {
		if row["topics"] != "" && row["action"] == action {
			forwarded = true
		}
	}
	switch {
	// Before the "elsewhere" case, and before "not set up": an action aimed
	// at Amberwall on another port is the one definite answer here — the
	// router is logging where nobody is listening — and it is the only
	// failing branch that can name the port the fix would change.
	//
	// Only while no action matches on both, though. A second, hand-made
	// action to Amberwall on another port does not fail an item whose own
	// action is right and forwarding: the syslog fix rebuilds Amberwall's own
	// logging rows and nothing else (staleSyslogRemovals), so a warning that
	// row caused could never be cleared by "Fix this" — and a permanent
	// warning with a button that cannot clear it reads worse than saying
	// nothing about somebody else's row.
	case wrongPort != "" && action == "":
		add("syslog-arriving", title, levelWarn,
			"The router sends its log to Amberwall on port "+wrongPort+
				", but Amberwall expects it on port "+want+".", fixMaintenance, "")
	case action == "" && elsewhere != "":
		add("syslog-arriving", title, levelWarn,
			"The router sends its log to "+elsewhere+" rather than to Amberwall.", fixMaintenance, "")
	case action == "":
		add("syslog-arriving", title, levelWarn,
			"The router is not set up to send its log to Amberwall.", fixMaintenance, "")
	case !forwarded:
		add("syslog-arriving", title, levelWarn,
			"The router knows where to send its log but is not sending any of it.", fixMaintenance, "")
	case in.Self.LogDroppedAsDocker:
		// The lines arrive, from Docker's own address, which Amberwall can't
		// tell from a device pretending to be the router. Telling the router
		// again where to send its log can't change where they seem to come
		// from, so this case has no fix to offer.
		add("syslog-arriving", title, levelWarn,
			"The router's log reaches Amberwall from Docker's own address, not the router's. "+
				"Amberwall can't tell those lines from another device pretending to be the router, so it drops them. "+
				"On Docker Desktop, and on rootless Docker as it is set up by default, Amberwall goes without the router's log.", fixNone, "")
	case in.Self.LastSyslogAt.IsZero():
		// The maintenance fix belongs here too (D26, afternoon finding 9):
		// this is the one state that means the feed has never worked, and
		// re-rendering the logging rows is the only self-service repair
		// there is — harmless when they are already right, and refused by
		// nothing. The reason still says the check has no answer, because
		// that is what it is: configuration is not evidence of arrival.
		add("syslog-arriving", title, levelWarn,
			cannotCheck("Amberwall has not recorded when it last heard from the router"), fixMaintenance, "")
	case time.Since(in.Self.LastSyslogAt) > 24*time.Hour:
		add("syslog-arriving", title, levelWarn,
			"Nothing has arrived from the router in the last 24 hours.", fixMaintenance, "")
	default:
		add("syslog-arriving", title, levelPass, "", fixNone, "")
	}
}

// sendsNowhere is a remote log action whose address is the unspecified one,
// as RouterOS's own action named remote is until somebody sets it. It sends
// nothing, so it is not somewhere else the log goes either.
func sendsNowhere(remote string) bool {
	a, _ := netip.ParseAddr(remote)
	return a.IsUnspecified()
}

// auditCertificates is items twelve and thirteen: Amberwall's own certificate,
// and whether the router can check anybody else's.
func auditCertificates(in AuditInput, doc *intent.Document, add addItem) {
	const (
		restTitle = "Amberwall's connection to the router is still trusted"
		caTitle   = "The router has the certificates encrypted DNS needs"
		dohTitle  = "Lookups leave the router encrypted"
	)
	unread := cannotCheck("the router did not report its certificates")

	// 12. rest-certificate is a fail, not a warn: the pin is what stops
	// Amberwall from talking to something that is not the router. "More than a
	// year from expiry" is deliberately generous — a certificate that expires
	// while nobody is looking takes the whole product offline, and a year is
	// long enough that the daily audit will have said so for months first.
	//
	// An empty certificate list is a read that came back with nothing, not a
	// router that has thrown its certificates away: the audit reached it over
	// the very connection that certificate secures. So it is "could not
	// check", while a list that has certificates in it but not this one is the
	// real finding.
	//
	// Two certificate names matter here, and on a managed router they are the
	// same. The certificate the settings name (render.cert_name) must be on
	// the router, because every render and the drift check name it. A hand
	// rename leaves www-ssl serving it under its new name while the setting
	// still names the old one, which is gone, so every change fails on the
	// www-ssl set. The maintenance fix is the way out: it makes a fresh
	// certificate, serves it and names it in the settings. The certificate
	// www-ssl serves is the one judged for health and expiry, because it is
	// the one the pin checks. render.cert_name follows it on a managed router,
	// but a store an older build re-pinned can still name the one it replaced.
	served, known := in.servedCertName()
	cert := objectNamed(in.Certs, served)
	left, parsed := parseRouterOSDuration(cert["expires-after"])
	switch {
	case !known:
		add("rest-certificate", restTitle, levelWarn,
			cannotCheck("the router did not say which certificate its web service uses"), fixNone, "")
	case len(in.Certs) == 0:
		add("rest-certificate", restTitle, levelWarn, unread, fixNone, "")
	case objectNamed(in.Certs, in.certName()) == nil || cert == nil:
		add("rest-certificate", restTitle, levelFail,
			"The certificate Amberwall uses to recognise your router is not on the router any more.",
			fixMaintenance, "")
	case !parsed:
		add("rest-certificate", restTitle, levelWarn,
			cannotCheck("the router reported an expiry date Amberwall cannot read"), fixNone, "")
	case left <= 0:
		add("rest-certificate", restTitle, levelFail,
			"The certificate Amberwall uses to recognise your router has expired.", fixMaintenance, "")
	case left < 365*24*time.Hour:
		add("rest-certificate", restTitle, levelFail,
			"The certificate Amberwall uses to recognise your router will expire in "+days(left)+".",
			fixMaintenance, "")
	default:
		add("rest-certificate", restTitle, levelPass, "", fixNone, "")
	}

	// 13. ca-bundle. Encrypted DNS is the only thing on a household router
	// that needs a list of certificate authorities, so a router that does not
	// use it does not need one. Any certificate other than Amberwall's own is
	// the bundle: /certificate import names them cert_1, cert_2 …
	//
	// "Amberwall's own" is both of them: the one www-ssl serves and the one
	// item twelve's fix superseded and left in place on purpose. Counting the
	// superseded one would flip a household with no bundle at all from a
	// warning to a pass the moment it ran that fix (fix round 1, important 2).
	cas := 0
	for _, c := range in.Certs {
		if !in.ownCert(c["name"]) {
			cas++
		}
	}
	switch {
	case doc.DNS.Upstream.Mode != "doh":
		add("ca-bundle", caTitle, levelPass, "This router does not use encrypted DNS, so it does not need to.", fixNone, "")
	case len(in.Certs) == 0:
		add("ca-bundle", caTitle, levelWarn, unread, fixNone, "")
	case cas == 0:
		add("ca-bundle", caTitle, levelWarn,
			"The router has no certificate authorities installed, so it cannot check who it is talking to when it looks up a name over encrypted DNS.",
			fixMaintenance, "")
	default:
		add("ca-bundle", caTitle, levelPass, "", fixNone, "")
	}

	// 18. encrypted-dns-working (D28, afternoon finding 11). RouterOS logs
	// its DoH failures and then quietly answers from the plain servers the
	// renderer wrote beside use-doh-server, so the household's lookups keep
	// working while the encryption they chose is gone — items twelve and
	// thirteen pass, because the configuration really is intact. The log is
	// the only evidence there is, and DoHFailing is that evidence, gathered
	// from the ring by auditNow.
	//
	// The fallback is the rule, not a law: a router whose clock is behind
	// its provider's certificate gets no answers at all, so a real lookup
	// through it (DoHLookups) tells the one from the other. Only the
	// fallback has no fix — D28 kept it deliberately, so there is nothing a
	// button could change. A router that can't look names up, or may not be
	// able to, is told the way out, and never reads "could not check": the
	// log was read.
	//
	// The item sits directly after ca-bundle, which it is the second half of:
	// that one counts the certificates a DoH client needs, this one says
	// whether the client is actually managing to use them.
	switch {
	case doc.DNS.Upstream.Mode != "doh":
		add("encrypted-dns-working", dohTitle, levelPass, "This router does not use encrypted DNS.", fixNone, "")
	case in.Self.LastSyslogAt.IsZero():
		// Without a single line ever arriving there is nothing to count, and
		// silence must not read as "encrypted DNS is working".
		add("encrypted-dns-working", dohTitle, levelWarn,
			cannotCheck("Amberwall has not heard from the router's log yet"), fixNone, "")
	case !in.DoHFailing:
		add("encrypted-dns-working", dohTitle, levelPass, "", fixNone, "")
	case in.DoHLookups == LookupAnswered:
		add("encrypted-dns-working", dohTitle, levelWarn,
			"Encrypted lookups are failing, so the router is using plain DNS.", fixNone, "")
	case in.DoHLookups == LookupFailed:
		add("encrypted-dns-working", dohTitle, levelFail,
			"Encrypted lookups are failing, and the router can't look up names, so websites won't open.",
			fixInstruction, dohPlainInstruction)
	default:
		add("encrypted-dns-working", dohTitle, levelWarn,
			"Encrypted lookups are failing. Amberwall could not ask the router for a name, so it can't tell whether lookups still work.",
			fixInstruction, dohPlainIfNeededInstruction)
	}
}

// auditDeviceMode is item fourteen: RouterOS's device mode has to allow the
// scheduler, which is the guard a large apply falls back to when safe mode
// cannot carry it. The rule is SchedulerAvailable (guard.go), the same one
// SelectGuard's own callers use — unified so the audit and a real apply's
// guard choice can never disagree about what "available" means.
func auditDeviceMode(in AuditInput, add addItem) {
	const title = "The router allows Amberwall to protect a large change"
	switch {
	case len(in.Mode) == 0:
		add("device-mode-guard", title, levelWarn,
			cannotCheck("the router did not report its device mode"), fixNone, "")
	case !SchedulerAvailable(in.Mode):
		add("device-mode-guard", title, levelWarn,
			"The router is locked to its most restricted mode, so Amberwall cannot arm the safety net that "+
				"puts a large change back on its own. Unlocking it needs somebody at the router to press "+
				"the reset or mode button.", fixInstruction, DeviceModeUnlockHelp)
	default:
		add("device-mode-guard", title, levelPass, "", fixNone, "")
	}
}

// auditFirmwareAndUpdate is items fifteen and sixteen: the platform's own
// versions. Neither is ever fixed from here — a firmware upgrade and a
// RouterOS upgrade both reboot the router, which is the household's decision
// to make and not a button the audit presses.
func auditFirmwareAndUpdate(in AuditInput, add addItem) {
	const (
		fwTitle = "The router's firmware matches its software"
		// R38 (controller ruling): retitled from "A newer version of the
		// router's software is available" — that phrasing described the
		// failing case, but the row is a pass/warn item like every other
		// one, and the warn reason (below) already names the newer version
		// once one is known.
		verTitle = "The router's software is up to date"
	)

	// 15. routerboard-firmware. A virtual router (the CHR the tests run on)
	// has no routerboard at all, which is why an absent menu says so instead
	// of passing.
	current, upgrade := in.Board["current-firmware"], in.Board["upgrade-firmware"]
	switch {
	case current == "" || upgrade == "":
		add("routerboard-firmware", fwTitle, levelWarn,
			cannotCheck("the router did not report its firmware — a virtual router has none"), fixNone, "")
	case current != upgrade:
		add("routerboard-firmware", fwTitle, levelWarn,
			"The router's own firmware is version "+current+", but the software it runs comes with "+upgrade+".",
			fixInstruction, routerboardFirmwareInstruction)
	default:
		add("routerboard-firmware", fwTitle, levelPass, "", fixNone, "")
	}

	// 16. routeros-update. The update menu only knows about a newer version once
	// something has asked it to look, and the audit — being read-only — never
	// asks. So the question this item can actually answer is "has anything
	// looked, and what did it find?", and anything short of an answer is "could
	// not check", never a pass (fix round 1, important 1; fix round 2, finding
	// 1). Passing there would mean the card said "a newer version is available
	// ✓" for as long as nothing looks. The one thing in Amberwall that looks is
	// the daily check the household switches on in Settings (engine/updates.go's
	// CheckForUpdates, off until then), so the reason says how the router
	// comes to look, in that switch's own words (bench 2026-09-27 finding 42).
	//
	// The row's mere presence proves nothing: RouterOS answers this menu with
	// its channel and the installed version before anybody has run a check at
	// all. Only latest-version, or a status that says a check finished, does.
	var update routeros.Object
	pkgVersion := ""
	for _, p := range in.Packages {
		if isUpdateRow(p) {
			update = p // the last one wins: a later read is a fresher answer
		}
		if p["name"] == "routeros" && p["version"] != "" {
			pkgVersion = p["version"]
		}
	}
	installed := update["installed-version"]
	if installed == "" {
		installed = pkgVersion
	}
	latest := update["latest-version"]
	newer := "Version " + latest + " of the router's software is available"
	if installed != "" {
		newer += "; this router runs " + installed
	}
	switch {
	case len(in.Packages) == 0:
		add("routeros-update", verTitle, levelWarn,
			cannotCheck("the router did not report the software it has installed"), fixNone, "")
	case !updateChecked(update):
		add("routeros-update", verTitle, levelWarn,
			cannotCheck("the router has not looked for newer software yet. "+
				"It looks once a day while “Check for RouterOS updates daily” is on in Settings"), fixNone, "")
	case latest != "" && latest != installed:
		add("routeros-update", verTitle, levelWarn, newer+".", fixInstruction, routerosUpdateInstructionFor(latest))
	default:
		add("routeros-update", verTitle, levelPass, "", fixNone, "")
	}
}

// isUpdateRow tells /system/package/update's single row from an installed
// package's. The update row carries the channel it follows and the versions it
// compares; an installed package carries a name and its own version.
func isUpdateRow(o routeros.Object) bool {
	return o["channel"] != "" || o["installed-version"] != "" || o["latest-version"] != ""
}

// updateChecked is whether anything has actually asked the router whether
// newer software exists. RouterOS answers /system/package/update from the
// moment it boots — with the channel it follows and the version it is running,
// and no latest-version at all — and the REST client wraps that single object
// into a one-row slice, so finding the row proves only that the menu exists
// (fix round 2, finding 1).
//
// A finished check leaves either a latest-version or a status saying so
// ("New version is available", "System is already up to date"). Anything else —
// no status, a check still running, an error — is not an answer, and the item
// says it could not check rather than passing.
func updateChecked(o routeros.Object) bool {
	if o == nil {
		return false
	}
	if o["latest-version"] != "" {
		return true
	}
	status := strings.ToLower(o["status"])
	return strings.Contains(status, "new version is available") || strings.Contains(status, "up to date")
}

// auditAmberwall is item seventeen: spec §6 writes Amberwall's own posture as
// one row covering three facts, and this is that row. Task 26 supplies the
// readings behind it.
func auditAmberwall(in AuditInput, add addItem) {
	const title = "Amberwall itself is set up safely"
	if !in.Self.reported() {
		add("amberwall-hardening", title, levelWarn,
			cannotCheck("Amberwall has not reported its own settings yet"), fixNone, "")
		return
	}
	var problems []string
	if !in.Self.TOTPOnEveryUser {
		problems = append(problems, "not everyone who signs in to Amberwall uses two-step sign-in")
	}
	if !in.Self.TLSProvided {
		problems = append(problems, "Amberwall is using a certificate it made for itself, so your browser warns about it")
	}
	if !in.Self.BoundToLAN {
		problems = append(problems, "Amberwall is listening on any network it can reach, not just yours")
	}
	if len(problems) == 0 {
		add("amberwall-hardening", title, levelPass, "", fixNone, "")
		return
	}
	add("amberwall-hardening", title, levelWarn, upperFirst(strings.Join(problems, "; "))+".",
		fixInstruction, amberwallHardeningSteps(in.Self))
}

// auditInternetAddress is item nineteen: the router's address on its internet
// port lies outside every network it serves. When the internet cable goes to
// another router that uses the same addresses, the router has two ways to one
// range, and the internet or that network stops working.
//
// The port is the one the address arrives on (intent.WAN.InternetInterface):
// pppoe-wan for PPPoE, the port itself for a lease or a fixed address. The
// remote-access range counts only while remote access is on, because only
// then does the router hold an address in it. A port with no address at all
// (no cable, or no lease yet) is a check that could not run, never a pass. A
// row RouterOS doesn't use (disabled or invalid), or an address that doesn't
// parse, counts as no address; dynamic rows count, since a lease and a PPPoE
// address are dynamic.
func auditInternetAddress(in AuditInput, doc *intent.Document, add addItem) {
	const (
		id    = "internet-address-outside-networks"
		title = "The router's internet address is outside your own networks"
	)
	port := doc.WAN.InternetInterface()
	wg := doc.VPN.WireGuard
	remote, _ := netip.ParsePrefix(wg.Subnet)
	found := false
	inMain := false
	var inNetwork, inRemote []string
	for _, row := range in.Addresses {
		if row["interface"] != port || isTrue(row["disabled"]) || isTrue(row["invalid"]) {
			continue
		}
		p, err := netip.ParsePrefix(row["address"])
		if err != nil {
			continue
		}
		found = true
		said := "the router's internet address, " + p.Addr().String() + ", is inside "
		for _, n := range doc.Networks {
			if subnet, _ := netip.ParsePrefix(n.Subnet); subnet.Contains(p.Addr()) {
				inNetwork = append(inNetwork, said+quoted(n.Name)+" ("+n.Subnet+")")
				if n.Kind == "main" {
					inMain = true
				}
			}
		}
		if wg.Enabled && remote.Contains(p.Addr()) {
			inRemote = append(inRemote, said+"the remote-access range ("+wg.Subnet+")")
		}
	}
	switch {
	case !found:
		add(id, title, levelWarn, cannotCheck("the router has no internet address right now"), fixNone, "")
	case inMain:
		add(id, title, levelFail, upperFirst(joinPhrases(append(inNetwork, inRemote...)))+".",
			fixInstruction, internetAddressMainInstruction)
	case len(inNetwork) > 0:
		add(id, title, levelFail, upperFirst(joinPhrases(append(inNetwork, inRemote...)))+".",
			fixInstruction, internetAddressInstruction)
	case len(inRemote) > 0:
		add(id, title, levelFail, upperFirst(joinPhrases(inRemote))+".",
			fixInstruction, internetAddressRemoteAccessInstruction)
	default:
		add(id, title, levelPass, "", fixNone, "")
	}
}

// cannotCheckPrefix starts every reason cannotCheck builds. The security card
// keeps its own copy (NOT_CHECKED_PREFIX in AuditCard.tsx), and a test reads
// that file to keep the two spelled alike.
const cannotCheckPrefix = "Amberwall could not check this: "

// cannotCheck is the one phrase every "the router did not say" reason is built
// from, so the screen — and the tests — can tell a check with no answer from
// one that passed. It is never a pass: a device that lacks a menu, or a read
// that came back empty, must not read as a clean bill of health.
func cannotCheck(why string) string { return cannotCheckPrefix + why + "." }

// notChecked is whether an item is a check that could not run: a warn whose
// reason cannotCheck built. The summary counts these apart and the card
// labels them "Not checked", both by this one rule. A fail is never one, so
// a failure is never quietened, whatever its reason says.
func notChecked(it AuditItem) bool {
	return it.Level == levelWarn && strings.HasPrefix(it.Reason, cannotCheckPrefix)
}

// days is a duration in the unit a household thinks in.
func days(d time.Duration) string {
	n := int(d.Hours() / 24)
	switch {
	case n < 1:
		return "less than a day"
	case n == 1:
		return "1 day"
	}
	return strconv.Itoa(n) + " days"
}

// plural counts a thing without saying "1 rules".
func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return strconv.Itoa(n) + " " + word + "s"
}

// joinPhrases writes a list the way a person would.
func joinPhrases(parts []string) string {
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return parts[0]
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
}

// quoted names a thing the household chose the name of.
func quoted(s string) string { return "“" + s + "”" }

// upperFirst starts a sentence, by rune rather than by byte: an SSID or an
// account name may well begin with one that is more than a byte wide.
func upperFirst(s string) string {
	for i, r := range s {
		return string(unicode.ToUpper(r)) + s[i+utf8.RuneLen(r):]
	}
	return ""
}
