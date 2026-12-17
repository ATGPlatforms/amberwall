package reconcile

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// Audit reads the live router, runs spec §6's nineteen checks and stores the
// result. It writes nothing to the router (design decision D5): every call it
// makes is a print.
//
// The managed menus come through ReadLive; /user, /certificate,
// /system/logging, /system/package, /system/routerboard and /system/device-mode
// are read straight, because M2a deliberately left three of those unmanaged —
// they carry neither an aw: comment nor a stable name, so they have no
// identity to diff by (P4). The audit covers their content instead. A menu the
// device does not have is not an error: it leaves the zero value, and the
// checks that read it say "could not check" rather than passing. /ip/address
// is read straight as well, though it is managed: the internet port's address
// is a dynamic row whenever a lease or a PPPoE connection gave it, and
// ReadLive skips dynamic rows.
//
// The firewall items read the stored drift report rather than the router, so
// the audit and the drift card on the same screen can never disagree.
//
// It refuses while an apply is running, from inside the manager, for the
// reason CheckDrift gates itself in the same place: an audit is a full read of
// the live router, and one taken halfway through an apply describes a router
// that is half-changed — then stores that as the household's security
// standing. The API's own 409 stays where it is, but it was a check-then-act
// (ask the manager, then call it) with room for an apply to start in between,
// and this closes it at the state itself. A list sync holds the same lock, and
// the refusal then says the lists are being updated, as applyBusy's does.
func (m *Manager) Audit(ctx context.Context) (AuditReport, error) {
	if err := m.applyBusy(); err != nil {
		return AuditReport{}, err
	}
	return m.auditNow(ctx)
}

// auditNow is Audit's real work, without the running-apply gate — the same
// split, for the same reason, that checkDriftNow is to CheckDrift.
//
// Two callers hold the apply lock deliberately and still have to read the
// router: finishApply, whose Result is already decided by the time it runs
// (Running is not cleared until runApply's deferred cleanup, strictly later),
// and the take-over's step nine, which holds the lock across all six of its
// router steps by design (ruling R45). Gating those the way Audit gates
// everybody else would make spec §6's "after every apply" permanently a no-op
// and lose the take-over its security check.
func (m *Manager) auditNow(ctx context.Context) (AuditReport, error) {
	// O1: the audit compares the router with the current version, so it
	// refuses a router Amberwall does not manage.
	if err := m.comparesRouter(ctx); err != nil {
		return AuditReport{}, err
	}
	doc, _, err := m.currentDoc(ctx)
	if err != nil {
		return AuditReport{}, err
	}
	c, err := m.cfg.Client()
	if err != nil {
		return AuditReport{}, err
	}
	in := AuditInput{}
	if in.Live, err = ReadLive(ctx, c, render.Managed()); err != nil {
		return AuditReport{}, err
	}
	if in.Drift, err = m.Drift(ctx); err != nil {
		return AuditReport{}, err
	}
	in.Self = m.selfFacts(ctx)

	// The port the renderer writes into the router's logging action, from the
	// same config Render itself reads, so item eleven and the rendered set can
	// never disagree about what Amberwall asked the router for (D27,
	// afternoon finding 10).
	in.SyslogPort = m.cfg.SyslogPort
	// The log's own target, when it is not Amberwall's address, from the
	// same config: item eleven asks render.Params.LogTarget, as the renderer
	// does, so the two never disagree about where the log should go.
	in.SyslogTarget = m.cfg.SyslogTarget
	// D28: whether the router's own log says its encrypted-DNS client is
	// failing, and — only once it does — what a real lookup through the
	// router says. The mode is the current version's, the one the router
	// holds, so the audit and the Protect screen's card — the other reader
	// of this rule — cannot disagree about what the router was asked for.
	doh, err := m.dohStatus(ctx, doc)
	if err != nil {
		return AuditReport{}, err
	}
	in.DoHFailing, in.DoHLookups = doh.Failing, doh.Lookups
	// Two menus are read into one slice each: a logging rule and the action it
	// names live in different menus but answer one question, and so do an
	// installed package and the update channel's view of it.
	for _, r := range []struct {
		path string
		into *[]routeros.Object
	}{
		{"user", &in.Users}, {"certificate", &in.Certs},
		{"system/logging", &in.Logging}, {"system/logging/action", &in.Logging},
		{"system/package", &in.Packages}, {"system/package/update", &in.Packages},
		{"ip/address", &in.Addresses},
	} {
		rows, err := c.Print(ctx, r.path, nil)
		if err != nil && !routeros.IsNotFound(err) {
			return AuditReport{}, err
		}
		*r.into = append(*r.into, rows...)
	}
	// The two settings menus come back as one row each, so they are read
	// separately rather than through the loop above. A device without them (a
	// CHR has no routerboard) leaves the zero value.
	for _, r := range []struct {
		path string
		into *routeros.Object
	}{
		{"system/routerboard", &in.Board}, {"system/device-mode", &in.Mode},
	} {
		rows, err := c.Print(ctx, r.path, nil)
		if err != nil && !routeros.IsNotFound(err) {
			return AuditReport{}, err
		}
		if len(rows) > 0 {
			*r.into = rows[0]
		}
	}
	hostIP, _, err := m.cfg.Store.Settings.Get(ctx, SettingHostIP)
	if err != nil {
		return AuditReport{}, err
	}
	// The certificate's name is whatever this router was adopted under, not
	// always the default: the checks that read it would otherwise look for a
	// certificate that is not there and count the one that is as somebody
	// else's certificate authority (fix round 1, important 2).
	if in.CertName, _, err = m.cfg.Store.Settings.Get(ctx, SettingCertName); err != nil {
		return AuditReport{}, err
	}
	// The certificate item twelve's fix superseded, if it has ever run. It is
	// still Amberwall's own, so item thirteen must not count it as somebody
	// else's certificate authority (fix round 1, important 2).
	if in.PrevCertName, _, err = m.cfg.Store.Settings.Get(ctx, SettingPrevCertName); err != nil {
		return AuditReport{}, err
	}
	rep := reportOf(m.cfg.Now(), AuditChecks(in, doc, hostIP))
	rows := make([]store.AuditRow, len(rep.Items))
	for i, it := range rep.Items {
		rows[i] = store.AuditRow{ID: it.ID, Title: it.Title, Level: it.Level,
			Reason: it.Reason, FixKind: it.FixKind, Instruction: it.Instruction}
	}
	if err := m.cfg.Store.Hardening.Replace(ctx, rep.CheckedAt, rows); err != nil {
		return AuditReport{}, err
	}
	m.emit(Event{Name: "audit", Data: rep})
	return rep, nil
}

// dohFailurePrefixes are the two shapes RouterOS 7.24.1 logs when its DoH
// client fails and it falls back to the plain servers (afternoon finding 11;
// the bench ring also holds them suffixed " [ignoring repeated messages]").
var dohFailurePrefixes = []string{"DoH server connection error", "DoH server response not OK"}

// dohFailureWindow and dohFailureThreshold are D28's "sustained": three lines
// in the last hour. The failures are bursty — they follow lookups — so the
// window bounds what "now" means and the threshold keeps one stumble, or one
// look-up on a quiet evening, from reading as a router in trouble.
const (
	dohFailureWindow    = time.Hour
	dohFailureThreshold = 3
)

// dohFailures is D28's rule: whether the router's log says its encrypted
// lookups are failing, and the newest such line inside the window (the zero
// time when there is none in it).
//
// A router whose upstream is not DoH has not fallen back to anything, whatever
// its log says — including the lines it left there while it still was — so the
// mode is answered first, before the ring is read at all. Both the audit's
// item eighteen and the Protect screen's card come through here, so the two
// can never disagree about what the router is doing.
func (m *Manager) dohFailures(ctx context.Context, mode string) (bool, time.Time, error) {
	if mode != "doh" {
		return false, time.Time{}, nil
	}
	count, last, err := m.cfg.Store.Syslog.MatchSince(ctx,
		m.cfg.Now().Add(-dohFailureWindow), dohFailurePrefixes...)
	if err != nil {
		return false, time.Time{}, err
	}
	return count >= dohFailureThreshold, last, nil
}

// dohState is what D28's rule says about the router: whether its log says
// its encrypted lookups are failing, the newest failure line inside the
// window, and — once it is failing — what a real lookup through the router
// said.
type dohState struct {
	Failing     bool
	LastFailure time.Time
	Lookups     LookupResult
}

// dohStatus reads the ring and, only while it says the router's encrypted
// lookups are failing, asks the router's resolver for a fresh name: an
// answer is the fallback to the plain servers, and no answer at all is a
// router that can't look names up. Nothing is asked for an upstream that
// isn't encrypted or for a log that doesn't say failing, and Lookups is then
// LookupNotRun; with no address to ask, or from a computer the router won't
// answer (lookupAddr), it is LookupUnknown, never a guess. doc is the
// version the router holds; nil, with none applied, has no upstream to judge.
func (m *Manager) dohStatus(ctx context.Context, doc *intent.Document) (dohState, error) {
	mode := ""
	if doc != nil {
		mode = doc.DNS.Upstream.Mode
	}
	failing, last, err := m.dohFailures(ctx, mode)
	if err != nil || !failing {
		return dohState{LastFailure: last}, err
	}
	s := dohState{Failing: true, LastFailure: last, Lookups: LookupUnknown}
	addr := m.lookupAddr(ctx, doc)
	if addr == "" {
		return s, nil
	}
	check := m.cfg.CheckLookup
	if check == nil {
		check = CheckLookup
	}
	lctx, cancel := context.WithTimeout(ctx, lookupBound)
	defer cancel()
	s.Lookups = check(lctx, addr)
	return s, nil
}

// AuditReport is the stored result of the last audit: what the security card
// shows when it opens, with no router in the room. CheckedAt is zero when no
// audit has run yet.
func (m *Manager) AuditReport(ctx context.Context) (AuditReport, error) {
	rows, checkedAt, err := m.cfg.Store.Hardening.List(ctx)
	if err != nil {
		return AuditReport{}, err
	}
	items := make([]AuditItem, 0, len(rows))
	for _, r := range rows {
		items = append(items, AuditItem{ID: r.ID, Title: r.Title, Level: r.Level,
			Reason: r.Reason, FixKind: r.FixKind, Instruction: r.Instruction})
	}
	return reportOf(checkedAt, items), nil
}

// TakeoverAuditStep is the take-over's step 9 (Task 21 fix round 1, ruling
// R45): a drift check that ignores the running-apply gate, then the audit,
// returning the wizard's one-line summary.
//
// The take-over itself holds the apply lock (HoldApply) from the reset until
// after this step — Confirm's own job releases it in its finish, which runs
// strictly after step 9 — so a caller that went through the ordinary
// CheckDrift here would hit its own "an apply is running" gate
// (CheckDrift's doc comment) and get back whatever was already stored: on a
// take-over that is nothing at all, which is exactly the silent no-op fix
// round 1 found. checkDriftNow is the same ungated call finishApply itself
// uses for the identical reason (its own doc comment: "this is the one call
// that must not be gated by that"), so this is step 9 joining that same,
// already-established exception rather than inventing a new one.
//
// cmd/amberwalld's production wiring and the CHR rig both call this one
// helper — neither keeps its own closure any more — so there is exactly one
// place that decides how step 9 reads the router.
//
// Precondition, and nothing in the signature can enforce it: the caller must
// already hold the apply lock. Both gates this goes round are the manager's
// own serialisation, so a caller that did not hold it would be reading the
// router alongside whatever else is writing to it. Today there is exactly one
// caller and it holds the lock across all six of its router steps; a second
// one must take HoldApply before it calls this.
func (m *Manager) TakeoverAuditStep() func(ctx context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		if _, err := m.checkDriftNow(ctx); err != nil {
			slog.Warn("the take-over's drift check before the security check failed", "err", err)
		}
		// auditNow, not Audit: the caller is holding the apply lock for the
		// whole of the take-over by design (ruling R45), so the gate Audit
		// puts in front of everybody else would refuse the one step this
		// exists to run.
		rep, err := m.auditNow(ctx)
		if err != nil {
			return "", err
		}
		return takeoverSummary(rep), nil
	}
}

// takeoverSummary is the take-over's one-line summary of an audit. The rows
// the audit could not check get their own count at the end, and only when
// there are some, so a report with none reads as it always has.
func takeoverSummary(rep AuditReport) string {
	s := fmt.Sprintf("%d checks passed, %d worth fixing, %d need fixing", rep.Pass, rep.Warn, rep.Fail)
	if rep.NotChecked > 0 {
		s += fmt.Sprintf(", %d not checked", rep.NotChecked)
	}
	return s
}

// reportOf counts the levels. An item with a level nothing recognises counts
// as a failure: the counts have to add up to the item list either way, and the
// safe side of an unreadable level is the loud one. A warn the audit could not
// check is counted apart from the others (notChecked), so Warn is the rows
// that read "Worth fixing". The stored report is counted again on every read,
// so a report an older build stored comes out the same way.
func reportOf(at time.Time, items []AuditItem) AuditReport {
	rep := AuditReport{CheckedAt: at, Items: items}
	if rep.Items == nil {
		rep.Items = []AuditItem{}
	}
	for _, it := range rep.Items {
		switch it.Level {
		case levelPass:
			rep.Pass++
		case levelWarn:
			if notChecked(it) {
				rep.NotChecked++
			} else {
				rep.Warn++
			}
		default:
			rep.Fail++
		}
	}
	return rep
}

// selfFacts is Amberwall's own posture: two-step sign-in, whose certificate it
// serves, whether its screen is reachable from outside, and when its syslog
// receiver last heard from the router. None of it can be read from the
// router — it reads the store and m.cfg instead.
//
// Populated is set unconditionally, before any of the three readings below,
// so reported() can tell a real posture — however bad — from never having
// run at all (Task 18 review hand-off; SelfFacts.Populated's own comment).
func (m *Manager) selfFacts(ctx context.Context) SelfFacts {
	f := SelfFacts{Populated: true, TLSProvided: m.cfg.TLSProvided, BoundToLAN: m.cfg.BoundToLAN,
		BindAddrUnspecific: m.cfg.BindAddrUnspecific}
	// A router with no local users yet cannot answer "every account" either
	// way, so it is left false rather than vacuously true — the household is
	// still mid-setup, not hardened. A store error fails the same way
	// (closed, review round 1, minor 3): the reading must not turn a broken
	// store into an accusation that nobody uses two-step sign-in, but unlike
	// "no users yet" a broken store is a real problem worth a line in the
	// log — the error itself names no secret, only the store operation.
	users, err := m.cfg.Store.Users.List(ctx)
	switch {
	case err != nil:
		slog.Warn("selfFacts: could not list users; item seventeen will read two-step sign-in as off", "err", err)
	case len(users) > 0:
		f.TOTPOnEveryUser = true
		for _, u := range users {
			if !u.TOTPEnabled {
				f.TOTPOnEveryUser = false
			}
		}
	}
	// LastSyslogAt is optional, like ApplyStarted/ApplyFinished (ManagerConfig's
	// own doc comment): every test that builds a Manager without wiring it
	// gets the zero time, exactly what a store with no rows yet would answer.
	if m.cfg.LastSyslogAt != nil {
		f.LastSyslogAt = m.cfg.LastSyslogAt()
	}
	if m.cfg.LogDroppedAsDocker != nil {
		f.LogDroppedAsDocker = m.cfg.LogDroppedAsDocker()
	}
	return f
}
