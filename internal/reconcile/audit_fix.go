package reconcile

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/render/cacerts"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// Sentinel errors the API maps to status codes.
var (
	// ErrNoSuchAuditItem is returned for an id that is not one of the
	// nineteen checks.
	ErrNoSuchAuditItem = errors.New("reconcile: there is no such security check")
	// ErrNothingToFix is returned when the stored report says the item passes
	// (there is nothing to put right), or when a fix's own op list comes out
	// empty. StartMaintenance returns it for an empty op list for the same
	// reason: an apply with no operations is not a fix.
	ErrNothingToFix = errors.New("reconcile: there is nothing to fix")
	// ErrCertificateRepinUnavailable is the rest-certificate fix's own
	// refusal (maintenanceFix, case "rest-certificate") when Config.RepinREST
	// is nil: named here (Task 21) so the API can map it to 409 rather than
	// falling through reconcileError's default 502 — it is a conflict with
	// this server's own configuration, not the router failing to answer.
	ErrCertificateRepinUnavailable = errors.New("reconcile: Amberwall cannot re-learn the router's certificate, " +
		"so it will not replace the one its own connection depends on")
)

// alreadyRightInstruction is what an apply-kind fix says when the document
// already says what the fix would write, while the item still fails: the
// router was changed behind Amberwall's back, and the drift card's
// re-assert is the repair (D23, afternoon finding 6).
const alreadyRightInstruction = "Your settings already say this, so the router was changed outside Amberwall. " + driftCardInstruction

// AuditFixResult is what POST /audit/fix/{id} answers with. Exactly one of
// Draft, Started and Text is meaningful, chosen by Kind:
//
//	apply       — Draft is the pending change the user reviews on Maintain
//	maintenance — Started is true and an apply is running; watch the SSE events
//	instruction — Text is what to do by hand; nothing was changed
type AuditFixResult struct {
	Kind    string     `json:"kind"`
	Draft   *DraftInfo `json:"draft,omitempty"`
	Started bool       `json:"started,omitempty"`
	Text    string     `json:"text,omitempty"`
}

// auditFixKinds pairs every one of the nineteen items with the one kind of
// fix it has. audit.go reports a *per-outcome* fix kind — "none" when the
// item passes, "none" again when the check could not read what it needed,
// and for item eighteen when the router's log says it has fallen back and a
// real lookup still answers — and the stored row is what AuditFix
// dispatches on, because it is what the card rendered its button from. This
// table is what that row is checked against, so a report written by an
// older Amberwall can never send an item down a path this build has no fix
// for; audit_fix_test.go walks AuditChecks' own output to prove the two
// agree over all nineteen.
var auditFixKinds = map[string]string{
	// 1, 5 and 6 are instruction-kind by ruling R44, not spec §6's "apply":
	// they read menus the differ owns and properties it compares, and the
	// renderer writes all of them unconditionally, so there is nothing in the
	// document for a draft to carry and the drift card's re-assert is the
	// repair. See driftCardInstruction.
	"admin-disabled":          fixInstruction, // 1
	"service-user-restricted": fixApply,       // 2
	"no-other-full-users":     fixInstruction, // 3
	"services-restricted":     fixApply,       // 4
	"ssh-strong-crypto":       fixInstruction, // 5
	"discovery-services-off":  fixInstruction, // 6
	"neighbour-discovery-lan": fixApply,       // 7
	"firewall-matches":        fixInstruction, // 8
	"no-untagged-wan-accept":  fixInstruction, // 9
	"wifi-security":           fixApply,       // 10
	"syslog-arriving":         fixMaintenance, // 11
	"rest-certificate":        fixMaintenance, // 12
	"ca-bundle":               fixMaintenance, // 13
	"device-mode-guard":       fixInstruction, // 14
	"routerboard-firmware":    fixInstruction, // 15
	"routeros-update":         fixInstruction, // 16
	"amberwall-hardening":     fixInstruction, // 17
	// 18, encrypted-dns-working: the instruction is for a router whose
	// lookups fail, or may fail. The fallback to plain DNS gets no fix at
	// all: D28 decided to keep it rather than take it away, so there is
	// nothing a button could change.
	"encrypted-dns-working": fixInstruction, // 18
	// 19: a network's range is the household's to change, and no fix can
	// know which other range suits them.
	"internet-address-outside-networks": fixInstruction, // 19
}

// applyFixes are the intent edits an apply-kind item asks for. Each one moves
// exactly the fields spec §6's table names, and nothing else: an audit fix
// that quietly changed a second setting would be worse than no fix at all.
//
// Every entry moves a real field. An item whose repair is a property the
// renderer already writes unconditionally has nothing here at all: there
// would be nothing for a draft to carry, and since ruling R43 a fix that
// moves nothing refuses rather than parking a pending change with nothing
// readable in it. Those items point at the drift card instead (ruling R44,
// items one, five and six — see driftCardInstruction), because a menu the
// differ owns having moved is exactly what the re-assert behind that card
// puts back.
var applyFixes = map[string]func(*intent.Document){
	// 2. Amberwall's own service and the console it shares the router with,
	// each reachable from the household's own network only.
	"service-user-restricted": func(d *intent.Document) {
		services(d)["wwwSsl"] = "lan"
		if services(d)["ssh"] != "off" {
			services(d)["ssh"] = "lan"
		}
	},

	// 4. render/system.go's hardening is the rule this mirrors, exactly as
	// the audit's own serviceMayBeOn does: telnet, ftp, www, api, api-ssl and
	// reverse-proxy are rendered disabled whatever the document says, and ssh
	// and winbox may be on — but only from the household's own network, and
	// only while the household has not asked for them to be off. "off" is
	// their choice, and a fix that switched a service back on would be a
	// second change nobody asked for.
	//
	// Only the services the document can speak about are written here.
	// reverse-proxy has no document key at all (intent.Validate calls any
	// other key an unknown service), and needs none: the renderer disables it
	// unconditionally, so the apply this fix parks a draft for switches it off
	// whatever the draft happens to say.
	"services-restricted": func(d *intent.Document) {
		for _, s := range []string{"www", "api", "apiSsl", "ftp", "telnet"} {
			services(d)[s] = "off"
		}
		for _, s := range []string{"winbox", "ssh"} {
			if services(d)[s] != "off" {
				services(d)[s] = "lan"
			}
		}
	},

	// 7. The one setting item seven reads.
	"neighbour-discovery-lan": func(d *intent.Document) { d.Security.NeighborDiscovery = "lan" },

	// 10. Unlike item four, this one changes what the household asked for —
	// that is the whole point of its being apply-kind (auditWifi's own doc
	// comment). The two halves mirror auditWifi exactly, including its idea
	// of a guest network: any network that is not the main one.
	"wifi-security": func(d *intent.Document) {
		for i := range d.Wifi.SSIDs {
			s := &d.Wifi.SSIDs[i]
			// auditWifi looks only at the SSIDs that are on the air, so this
			// moves only those: a switched-off guest network is not what the
			// item found, and changing it would put something in the draft
			// the card never mentioned (fix round 1, minor 8).
			if !s.IsEnabled() {
				continue
			}
			if n := d.Network(s.Network); n != nil && n.Kind != "main" {
				s.ClientIsolation = true
				continue // a guest network's encryption is not this item's finding
			}
			if !strings.Contains(s.Security, "wpa3") {
				s.Security = "wpa2-wpa3"
			}
		}
	},
}

// instructionFixes is what an instruction-kind item tells the household to do
// when the stored row carries no wording of its own — a report written while
// the item was still passing, which is exactly what a fix arriving after a
// stale audit would find. The words are audit.go's own constants, and item
// seventeen's own steps with every fact missing, so the card and the fix can
// never say two different things.
var instructionFixes = map[string]string{
	// The five that point at the drift card: one, five and six by ruling R44,
	// eight and nine since Task 18.
	"admin-disabled":         driftCardInstruction,
	"ssh-strong-crypto":      driftCardInstruction,
	"discovery-services-off": driftCardInstruction,
	"no-other-full-users":    otherFullUsersInstruction,
	"firewall-matches":       driftCardInstruction,
	"no-untagged-wan-accept": driftCardInstruction,
	"device-mode-guard":      DeviceModeUnlockHelp,
	"routerboard-firmware":   routerboardFirmwareInstruction,
	"routeros-update":        routerosUpdateInstruction,
	"amberwall-hardening":    amberwallHardeningSteps(SelfFacts{}),
	"encrypted-dns-working":  dohPlainInstruction,
	// Item nineteen's words for the main network, the likeliest of its three.
	"internet-address-outside-networks": internetAddressMainInstruction,
}

// maintenanceIDs are the items whose fix is a rendered op list rather than a
// change to the intent. maintenanceFix is the switch that builds each one;
// this is the set audit_fix_test.go pairs against auditFixKinds.
var maintenanceIDs = map[string]bool{
	"syslog-arriving": true, "rest-certificate": true, "ca-bundle": true,
}

// AuditFix acts on one item of the *stored* hardening report — what the
// security card actually showed the person who clicked — and never on a fresh
// check. Re-reading the router here would mean the button did something other
// than what the screen said it would.
//
// Every fix goes through the ordinary guarded pipeline (design decision D5),
// in one of three shapes: an apply-kind fix builds a draft the user reviews
// and applies like any other pending change (nothing reaches the router
// here); a maintenance-kind fix starts a guarded apply of a fixed op list
// with no draft behind it; an instruction-kind fix returns words and changes
// nothing at all. An apply-kind item answers with words too when its own fix
// finds the document already saying what it would write: the router is what
// moved then, and the drift card's re-assert is the repair (D23).
func (m *Manager) AuditFix(ctx context.Context, user, id string) (AuditFixResult, error) {
	if _, known := auditFixKinds[id]; !known {
		return AuditFixResult{}, fmt.Errorf("%w: %q", ErrNoSuchAuditItem, id)
	}
	rep, err := m.AuditReport(ctx)
	if err != nil {
		return AuditFixResult{}, err
	}
	item, found := AuditItem{}, false
	for _, it := range rep.Items {
		if it.ID == id {
			item, found = it, true
		}
	}
	// The stored row decides whether there is anything to do, and it is the
	// row the card rendered its button from. A passing item, an item no
	// stored report mentions, and an item whose row names no fix — which is
	// both a pass and a check that could not read what it needed — are all
	// nothing to act on.
	if !found || item.Level == levelPass || item.FixKind == "" || item.FixKind == fixNone {
		return AuditFixResult{}, fmt.Errorf("%w: %q", ErrNothingToFix, id)
	}
	// auditFixKinds is the cross-check, not the source: a row stored by an
	// older Amberwall must never send an item down a path this build has no
	// fix for. The two are proved identical over all nineteen items in
	// audit_fix_test.go.
	if item.FixKind != auditFixKinds[id] {
		return AuditFixResult{}, fmt.Errorf("%w: %q was recorded with a fix this version does not know", ErrNoSuchAuditItem, id)
	}

	switch item.FixKind {
	case fixInstruction:
		// The stored row's own words first: they are what the card showed.
		text := item.Instruction
		if text == "" {
			text = instructionFixes[id]
		}
		return AuditFixResult{Kind: "instruction", Text: text}, nil

	case fixApply:
		draft, err := m.applyFix(ctx, user, id)
		// A fix that found the document already saying what it would write is
		// not a dead end while the item is failing (D23): the router is the
		// thing that moved, and the drift card's re-assert is the repair.
		// This is the one error that becomes words instead; every other one
		// is handed back unchanged.
		if errors.Is(err, ErrNothingToFix) {
			return AuditFixResult{Kind: "instruction", Text: alreadyRightInstruction}, nil
		}
		if err != nil {
			return AuditFixResult{}, err
		}
		return AuditFixResult{Kind: "apply", Draft: &draft}, nil

	case fixMaintenance:
		// Refuse before the fix does any work of its own: the CA-bundle fix
		// puts a file on the router while building its op list, and doing
		// that only to be turned away by startMaintenance's own check would
		// be work nobody asked for. A list sync holds the same lock, so this
		// refuses for it too — in its own words, exactly as startMaintenance
		// would a moment later (spec §5).
		if err := m.applyBusy(); err != nil {
			return AuditFixResult{}, err
		}
		// O1, before the fix's own upload: only the router Amberwall manages
		// is written to.
		if err := m.ownsRouter(ctx); err != nil {
			return AuditFixResult{}, err
		}
		ops, summary, certPin, err := m.maintenanceFix(ctx, id)
		if err != nil {
			return AuditFixResult{}, err
		}
		if err := m.startMaintenance(ctx, user, ops, summary, certPin); err != nil {
			return AuditFixResult{}, err
		}
		return AuditFixResult{Kind: "maintenance", Started: true}, nil
	}
	return AuditFixResult{}, fmt.Errorf("%w: %q", ErrNoSuchAuditItem, id)
}

// applyFix edits the working document and parks it as an ordinary pending
// change, exactly as the Network screen's own Save does: source "network",
// merged into whatever draft is already there so two edits build one change
// rather than one silently discarding the other. Nothing reaches the router —
// the user reviews it on Maintain and applies it under the usual guard.
func (m *Manager) applyFix(ctx context.Context, user, id string) (DraftInfo, error) {
	unlock := m.lockDraft()
	defer unlock()
	fix := applyFixes[id]
	if fix == nil {
		return DraftInfo{}, fmt.Errorf("%w: %q", ErrNoSuchAuditItem, id)
	}
	// The draft is frozen while an APPLY is running (I3, and PutDraft's own
	// doc comment): this is reachable from the product's UI on a second tab.
	// Not while the list sync holds the lock — it drafts no change of its
	// own and freezes nobody else's (decision P40).
	if err := m.applyBusy(); err != nil && !errors.Is(err, ErrListsSyncing) {
		return DraftInfo{}, err
	}
	doc, base, _, err := m.workingDoc(ctx)
	if err != nil {
		return DraftInfo{}, err
	}
	was, err := doc.CanonicalJSON()
	if err != nil {
		return DraftInfo{}, err
	}
	fix(doc)
	if err := refuseIntroduced(was, doc); err != nil {
		return DraftInfo{}, err
	}
	raw, err := doc.CanonicalJSON()
	if err != nil {
		return DraftInfo{}, err
	}
	// A fix that moved nothing must not park a pending change with nothing in
	// it (ruling R43, and the same M2a bench finding PatchNetwork's own guard
	// came from: every Maintain screen then shows a pending change the user
	// cannot read). The document already says what this item would have it
	// say, which is the honest answer when the stored report has gone stale.
	if bytes.Equal(was, raw) {
		return DraftInfo{}, fmt.Errorf("%w: the configuration already says what this would change", ErrNothingToFix)
	}
	if err := m.putDraft(ctx, store.Draft{At: m.cfg.Now(), User: user,
		Source: "network", BaseVersion: base, Intent: raw}, false); err != nil {
		return DraftInfo{}, err
	}
	info, _, err := m.Draft(ctx)
	return info, err
}

// services is d.Security.Services, created if the document does not carry one.
// A document loaded straight from YAML has only what was written in it, so a
// fix must not assume the map exists before it writes to it.
func services(d *intent.Document) map[string]string {
	if d.Security.Services == nil {
		d.Security.Services = map[string]string{}
	}
	return d.Security.Services
}

// maintenanceFix builds the rendered op list for one maintenance-kind item,
// the caller's own summary words for the version row, and — for the
// certificate fix alone — the name of the certificate the ops leave
// /ip/service www-ssl serving (draftPlan.certPin).
//
// These are menus the differ never manages (M2a deviation 11): they carry
// neither an aw: comment nor a stable name, so there is no diff that could
// produce these ops, and the take-over script is the only other place they
// are written.
func (m *Manager) maintenanceFix(ctx context.Context, id string) ([]Op, []string, string, error) {
	doc, cur, err := m.currentDoc(ctx)
	if err != nil {
		return nil, nil, "", err
	}
	c, err := m.cfg.Client()
	if err != nil {
		return nil, nil, "", err
	}
	switch id {
	case "syslog-arriving":
		// Rendered fresh from today's parameters, not replayed from the
		// current version's stored set (fix round 1, important 3): the
		// address in that set was frozen when the version was rendered, and
		// item eleven's "sends its log to somewhere else" fires exactly when
		// Amberwall's own address has moved since. Replaying it would rewrite
		// the same wrong address and call it a fix. Nothing else refreshes
		// these rows, because no diff can reach a menu with no identity.
		//
		// The rows Amberwall already put there are removed first. RouterOS
		// identifies a logging action by name and refuses a second one under
		// the same name, and the router this fix runs on is a live one that
		// has been through a take-over — unlike the freshly reset router the
		// rendered script's own adds run against. The bindings go before the
		// action they name, so nothing is removed while something still
		// refers to it.
		params, perr := m.paramsFor(ctx, doc)
		if perr != nil {
			return nil, nil, "", perr
		}
		set, rerr := render.Render(doc, params)
		if rerr != nil {
			return nil, nil, "", rerr
		}
		ops := staleSyslogRemovals(ctx, c, set)
		ops = append(ops, opsForMenus(set, "/system/logging/action", "/system/logging")...)
		if len(ops) == 0 {
			return nil, nil, "", ErrNothingToFix
		}
		return ops, []string{"Told the router where to send its log again"}, "", nil

	case "rest-certificate":
		// Create and sign a fresh certificate and point www-ssl at it. The
		// re-pin of the new fingerprint happens between the last operation
		// and the probe (draftPlan.certPin / repinBeforeProbe): it is only
		// knowable once the router is serving it, and every read after this
		// op list goes over the connection it re-keys.
		//
		// Without a way to re-learn it, this fix refuses outright (fix round
		// 1, critical 1). REST pinning is per connection: once the last op
		// lands, every new connection fails the pin, while a probe served
		// over one that happened to still be open passes — so the guard would
		// commit a change that leaves Amberwall unable to reach the router
		// ever again. The same shape as the CA-bundle fix's refusal without
		// SSH: a fix that cannot be verified is not attempted.
		if m.cfg.RepinREST == nil {
			return nil, nil, "", ErrCertificateRepinUnavailable
		}
		// The old certificate is deliberately left in place: removing the one
		// www-ssl is currently using, in the same apply that replaces it, is
		// how you lose REST mid-apply. It stays Amberwall's own — the name is
		// remembered in SettingPrevCertName so the audit's CA-bundle item
		// does not mistake it for somebody's certificate authority — and the
		// operator removes it by hand when they are ready.
		name, err := m.newCertName(ctx, c, cur)
		if err != nil {
			return nil, nil, "", err
		}
		return []Op{
			{Kind: OpAdd, Menu: "/certificate", Path: "certificate", Ref: "name:" + name,
				Props: map[string]string{"name": name, "common-name": doc.Router.Identity,
					"days-valid": "3650", "key-size": "2048",
					// key-cert-sign is required: RouterOS 7 refuses to
					// self-sign without it (render/system.go says the same).
					"key-usage": "key-cert-sign,digital-signature,key-encipherment,tls-server"}},
			{Kind: OpCommand, Menu: "/certificate/sign", Path: "certificate/sign",
				Props: map[string]string{"number": name}},
			// No .id: the ref is what names the row, and apply resolves it
			// against the router at the moment it writes (resolveRef), the
			// way every other identity in this project is resolved. Reading
			// the id here instead would capture it before the two operations
			// above have even run and hand a stale number to a PATCH.
			{Kind: OpSet, Menu: "/ip/service", Path: "ip/service", Ref: "name:" + amberwallService,
				Props: map[string]string{"certificate": name}},
		}, []string{"Gave the router a fresh certificate for Amberwall's connection"}, name, nil

	case "ca-bundle":
		// Upload the vendored bundle and import it. This is the one
		// maintenance fix that needs SSH as well as REST, because
		// /certificate import takes a file (plan decision P3), so it happens
		// before the op list rather than inside it. An upload that fails
		// stops here: no apply starts, and nothing is recorded — a fix that
		// imported a file the router never received would report success for
		// work it did not do.
		if m.cfg.SSH == nil {
			return nil, nil, "", errors.New("reconcile: this fix needs an SSH connection to the router, and none is configured")
		}
		s, err := m.cfg.SSH(ctx)
		if err != nil {
			return nil, nil, "", fmt.Errorf("reconcile: this fix needs an SSH connection to the router: %w", err)
		}
		defer func() { _ = s.Close() }()
		if err := s.Upload(ctx, cacerts.FileName, cacerts.Bundle()); err != nil {
			return nil, nil, "", fmt.Errorf("reconcile: the certificate bundle could not be put on the router: %w", err)
		}
		return []Op{
			{Kind: OpCommand, Menu: "/certificate/import", Path: "certificate/import",
				Props: map[string]string{"file-name": cacerts.FileName, "passphrase": ""},
				// The count of certificates the router says it took in is the
				// proof, not the status code: /certificate import answers 200
				// and reports zero when the file is not there or cannot be
				// read (Task 20's rig finding).
				Expect: []string{"certificates-imported"}},
		}, []string{"Gave the router the certificates it needs to check who it asks for DNS"}, "", nil
	}
	return nil, nil, "", fmt.Errorf("%w: %q", ErrNoSuchAuditItem, id)
}

// certRenewalSuffix matches a name this fix has already produced: the base
// name, a dash, the day it was made, and an ordinal if more than one was made
// that day.
var certRenewalSuffix = regexp.MustCompile(`-[0-9]{8}(-[0-9]+)?$`)

// newCertName is the name the certificate fix creates its new certificate
// under: the one this router was adopted with (SettingCertName, read the way
// Manager.Audit reads it, because an adopted router may have been given a
// different one), or the rendered set's own, or the default.
//
// When a certificate already answers to that name — item twelve's "expires
// soon" and "has expired" cases, where the old one is still there and still in
// use — the new one is dated, since RouterOS will not hold two certificates
// under one name. The date is always appended to the *base* name, with any
// previous date stripped first, so a router fixed once a year carries
// aw-rest-20260905 and then aw-rest-20270903 rather than a name that grows a
// suffix on a suffix for as long as the household owns it (fix round 1,
// minor 4).
func (m *Manager) newCertName(ctx context.Context, c routeros.Client, cur store.Version) (string, error) {
	base := certRenewalSuffix.ReplaceAllString(m.certName(ctx, cur), "")
	if base == "" {
		base = restCertName
	}
	rows, err := c.Print(ctx, "certificate", &routeros.PrintOptions{PropList: []string{"name"}})
	if err != nil && !routeros.IsNotFound(err) {
		return "", err
	}
	taken := map[string]bool{}
	for _, r := range rows {
		taken[r["name"]] = true
	}
	if !taken[base] {
		return base, nil
	}
	dated := base + "-" + m.cfg.Now().Format("20060102")
	if !taken[dated] {
		return dated, nil
	}
	for n := 2; n <= 9; n++ {
		if candidate := dated + "-" + strconv.Itoa(n); !taken[candidate] {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("reconcile: the router already holds a certificate under %s and every name today's fix would use "+
		"(%s, and -2 through -9); remove the ones it no longer serves and try again", base, dated)
}

// certName is the certificate this router's REST session is pinned to. It
// comes from settings first, because an adopted router may have been given a
// different name at adopt time and only the setting knows it; the rendered set
// is the fallback for a store that has lost it, and "aw-rest" the last resort.
func (m *Manager) certName(ctx context.Context, v store.Version) string {
	if name, _, err := m.cfg.Store.Settings.Get(ctx, SettingCertName); err == nil && name != "" {
		return name
	}
	set, err := renderedOf(v)
	if err != nil {
		return restCertName
	}
	for _, o := range set.Objects {
		if o.Menu == "/certificate" && o.Op == "add" {
			if n := o.Props["name"]; n != "" {
				return n
			}
		}
	}
	return restCertName
}

// renderedLogAction is the set's own log action: the /system/logging/action
// add that carries a name.
func renderedLogAction(set *render.ResourceSet) (render.Object, bool) {
	for _, o := range set.Objects {
		if o.Menu == "/system/logging/action" && o.Props["name"] != "" {
			return o, true
		}
	}
	return render.Object{}, false
}

// logTargetOps points Amberwall's own log action back at Amberwall. Diff
// never walks the logging menus, so without it the router would go on
// sending its log to an old address, an old port or an old source after the
// plan renders new ones. It reads the action under the name the set gives
// it and compares the three properties that say where the log goes; when
// any of them differs, it returns one set, by the .id this read found.
//
// It never adds an action: a missing one is the security check's to report
// and put back. Actions under any other name, RouterOS's own included, are
// never touched. A read that fails leaves the action as it is and never
// fails the review: the next review reads again.
func logTargetOps(ctx context.Context, c routeros.Client, set *render.ResourceSet) []Op {
	want, ok := renderedLogAction(set)
	if !ok {
		return nil
	}
	path := pathFor("/system/logging/action")
	rows, err := c.Print(ctx, path, &routeros.PrintOptions{PropList: []string{".id", "name", "remote", "remote-port", "src-address"}})
	if err != nil {
		if !routeros.IsNotFound(err) {
			slog.Warn("the router's log destination could not be read; the review leaves it as it is", "err", err)
		}
		return nil
	}
	name := want.Props["name"]
	for _, row := range rows {
		if row["name"] != name {
			continue
		}
		port := row["remote-port"]
		if port == "" {
			port = "514" // RouterOS leaves the port out when it is the default
		}
		if row["remote"] == want.Props["remote"] && port == want.Props["remote-port"] &&
			row["src-address"] == want.Props["src-address"] {
			return nil
		}
		return []Op{{Kind: OpSet, Menu: "/system/logging/action", Path: path, Ref: "name:" + name, ID: row[".id"],
			Props: map[string]string{
				"remote":      want.Props["remote"],
				"remote-port": want.Props["remote-port"],
				"src-address": want.Props["src-address"],
			}}}
	}
	return nil
}

// staleSyslogRemovals are the removes that make room for the syslog fix's own
// adds: the rows Amberwall itself put on the two logging menus, identified by
// the action name the rendered set uses. Anything somebody else put there is
// left alone — this fix restores Amberwall's own row, it does not tidy the
// household's logging.
//
// A read that fails is not an error: these menus may be empty (nothing to
// remove) or absent on this device, and the adds that follow are the fix
// either way.
func staleSyslogRemovals(ctx context.Context, c routeros.Client, set *render.ResourceSet) []Op {
	o, ok := renderedLogAction(set)
	if !ok {
		return nil
	}
	action := o.Props["name"]
	var ops []Op
	// The bindings first: RouterOS will not let an action go while a logging
	// rule still names it.
	for _, menu := range []struct{ script, prop string }{
		{"/system/logging", "action"}, {"/system/logging/action", "name"},
	} {
		path := pathFor(menu.script)
		rows, err := c.Print(ctx, path, &routeros.PrintOptions{PropList: []string{".id", menu.prop, "topics"}})
		if err != nil {
			continue
		}
		for _, r := range rows {
			if r[menu.prop] != action || r[".id"] == "" {
				continue
			}
			// A binding's own topics, not the action's name: eight bindings
			// all naming one action would otherwise print eight identical
			// lines in the log and on the failed-operation card (fix round 1,
			// minor 5). refForRendered says the same thing from the other
			// side, for the adds.
			ref := "name:" + action
			if topics := r["topics"]; topics != "" {
				ref = "topics:" + topics
			}
			ops = append(ops, Op{Kind: OpRemove, Menu: menu.script, Path: path, Ref: ref, ID: r[".id"]})
		}
	}
	return ops
}

// opsForMenus projects a rendered set's "add" objects for the named menus
// back into ops. It exists because these menus have no aw: identity, so Diff
// can never produce them — they are take-over-only, and a maintenance fix is
// the only other place they are written.
//
// Only adds. Both logging menus render as adds, and a set on a menu with no
// identity could not be executed anyway: RouterOS's REST API needs an .id to
// PATCH, and there is nothing here to look one up by (fix round 1, minor 6).
// A menu that ever renders a set has to be given a way to find its row before
// it can be named here.
func opsForMenus(set *render.ResourceSet, menus ...string) []Op {
	want := map[string]bool{}
	for _, m := range menus {
		want[m] = true
	}
	var ops []Op
	for _, o := range set.Objects {
		if !want[o.Menu] || o.Op != "add" {
			continue
		}
		ops = append(ops, Op{Kind: OpAdd, Menu: o.Menu, Path: pathFor(o.Menu),
			Ref: refForRendered(o), Props: o.Props})
	}
	return ops
}

// refForRendered is the best identity a take-over-only row has: the name it
// answers to, or — for a logging binding, which has no name at all — the
// topics it covers. It never reaches the router: an add needs no identity,
// and these menus have none a set could use, which is exactly why they are
// unmanaged. It is only what the op's own line says, in the log and on the
// failed-operation card, so telling one of eight topic bindings from another
// is the whole job. Anything with neither gets no ref, and Op.Line leaves the
// field out rather than printing an empty one.
func refForRendered(o render.Object) string {
	if name := o.Target; name != "" {
		return "name:" + name
	}
	if name := o.Props["name"]; name != "" {
		return "name:" + name
	}
	if topics := o.Props["topics"]; topics != "" {
		return "topics:" + topics
	}
	return ""
}

// pathFor is a menu's REST path. render.MenuFor answers only for the menus
// the differ manages, and every menu a maintenance fix writes to is one it
// deliberately does not (render.TakeoverOnly), so the path is derived the same
// way managed.go's own init derives it: the leading slash dropped.
func pathFor(menu string) string {
	if m, ok := render.MenuFor(menu); ok {
		return m.Path
	}
	return strings.TrimPrefix(menu, "/")
}
