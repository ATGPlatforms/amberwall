package reconcile

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// TestSelfFactsLogsAUsersListErrorButFailsClosed is review round 1, minor 3:
// a broken store must not let item seventeen accuse a household of skipping
// two-step sign-in when the truth is Amberwall could not even ask. The
// reading stays false either way (fail closed — the same posture a store
// with zero users already reads), but a store error is a real operational
// problem the log should say something about, where "no users yet" is not.
func TestSelfFactsLogsAUsersListErrorButFailsClosed(t *testing.T) {
	m, st := testManager(t, routeros.NewFake())
	buf := captureSlog(t)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	f := m.selfFacts(context.Background())
	if f.TOTPOnEveryUser {
		t.Error("a store that cannot be read must not read as fully hardened")
	}
	if !f.Populated {
		t.Error("Populated must still be set: selfFacts really did run")
	}
	if !strings.Contains(buf.String(), "level=WARN") {
		t.Errorf("log = %q, want a warning about the failed read", buf.String())
	}
}

// TestSelfFactsCopiesBindAddrUnspecific: serve's reading of AW_BIND_ADDR
// reaches item seventeen only through selfFacts (docs spec §6.7 N1). It is
// a plain field, so a forgotten line is not a compile error and not a test
// failure anywhere else: it is a compose household told to change
// AW_LISTEN, which stops the container. Both values are checked, so a
// fixed value fails as surely as a dropped one.
func TestSelfFactsCopiesBindAddrUnspecific(t *testing.T) {
	m, _ := testManager(t, routeros.NewFake())
	for _, want := range []bool{true, false} {
		m.cfg.BindAddrUnspecific = want
		if got := m.selfFacts(context.Background()).BindAddrUnspecific; got != want {
			t.Errorf("cfg.BindAddrUnspecific = %v → selfFacts %v, want it copied", want, got)
		}
	}
}

// TestTheSecurityCheckReportsAFirewallRuleRemovedByHand: the firewall item
// reads the drift check, so a rule removed on the router by hand fails it in
// the drift card's words. Before, the item named only the different order
// that putting the rule back would need.
func TestTheSecurityCheckReportsAFirewallRuleRemovedByHand(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	dropRow(t, f, "ip/firewall/filter", "aw:fw:in:drop")
	if _, err := m.CheckDrift(ctx); err != nil {
		t.Fatal(err)
	}
	rep, err := m.Audit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := itemOf(rep.Items, "firewall-matches")
	if want := "2 rules changed outside Amberwall: block unwanted Internet traffic rule is missing from the router."; got.Level != levelFail || got.Reason != want {
		t.Errorf("firewall-matches = %s: %q, want %s: %q", got.Level, got.Reason, levelFail, want)
	}
}

// TestTheSecurityCheckReadsTheInternetAddressTheRouterWasGiven: a lease on
// the internet port is a dynamic row, which ReadLive skips, so the audit
// reads /ip/address itself. Here the router upstream hands out the main
// network's own range.
func TestTheSecurityCheckReadsTheInternetAddressTheRouterWasGiven(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	f.Tables["ip/address"] = append(f.Tables["ip/address"],
		routeros.Object{".id": "*a9", "address": "192.168.88.23/24", "interface": "ether1", "dynamic": "true"})
	rep, err := m.Audit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := itemOf(rep.Items, "internet-address-outside-networks")
	if want := "The router's internet address, 192.168.88.23, is inside “Home” (192.168.88.0/24)."; got.Level != levelFail || got.Reason != want {
		t.Errorf("internet-address-outside-networks = %s: %q, want %s: %q", got.Level, got.Reason, levelFail, want)
	}
}

// TestAuditRefusesWhileAnApplyIsRunning: the audit reads the whole live
// router, and reading it in the middle of an apply produces a torn picture —
// half a change applied — reported to the household as the state of their
// router. The API answered 409 by asking the manager whether an apply was
// running and then calling it anyway, which is two steps an apply can start
// between; the refusal belongs where the state is.
func TestAuditRefusesWhileAnApplyIsRunning(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	release, err := m.HoldApply("setting the router up from scratch")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Audit(ctx); !errors.Is(err, ErrApplyInProgress) {
		t.Fatalf("Audit = %v, want ErrApplyInProgress", err)
	}
	// The take-over's own step nine is the one caller that holds this lock
	// deliberately and still has to read the router (ruling R45), so it goes
	// round the gate rather than through it.
	if _, err := m.TakeoverAuditStep()(ctx); err != nil {
		t.Fatalf("the take-over's security check must still run under the lock it holds: %v", err)
	}
	release(Result{OK: true})
	if _, err := m.Audit(ctx); err != nil {
		t.Fatalf("Audit after the apply = %v, want it to run", err)
	}
}

// TestAuditDuringAListSyncSaysTheListsAreBeingUpdated: a list sync holds the
// apply lock too, and "a change is already being applied" is not true of it.
// "Check again" pressed during a sync is told what is really happening, and
// the audit runs once the sync lets go.
func TestAuditDuringAListSyncSaysTheListsAreBeingUpdated(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	release, err := m.holdApply("updating the router's lists", "lists") // SyncLists's own hold
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Audit(ctx); !errors.Is(err, ErrListsSyncing) {
		t.Fatalf("Audit during a list sync = %v, want ErrListsSyncing", err)
	}
	release(Result{OK: true, Guard: GuardNone})
	if _, err := m.Audit(ctx); err != nil {
		t.Fatalf("Audit after the sync = %v, want it to run", err)
	}
}

// TestDoHFailuresCountsTheLastHour is D28's rule against the real ring:
// three or more lines in the last hour, and only those lines. The router's
// DoH failures are bursty — they follow lookups — so a window that reached
// past the hour would read a router that failed once this morning as failing
// now, and one that counted every line in the ring would call the whole
// history of a repaired router a current failure.
func TestDoHFailuresCountsTheLastHour(t *testing.T) {
	ctx := context.Background()
	m, st := testManager(t, routeros.NewFake())
	now := m.cfg.Now()
	line := func(off time.Duration, message string) {
		t.Helper()
		if err := st.Syslog.Append(ctx, store.SyslogRow{At: now.Add(off), Facility: 3,
			Severity: 6, Host: "home-router", Message: message}); err != nil {
			t.Fatal(err)
		}
	}

	// Three DoH lines, all older than the hour: history, not a failure now.
	line(-4*time.Hour, "DoH server connection error: SSL: internal error (6)")
	line(-2*time.Hour, "DoH server response not OK: 0:")
	line(-90*time.Minute, "DoH server connection error: SSL: internal error (6)")
	// And lines inside the window that are not this failure: another
	// subsystem's, and one that merely mentions a DoH error in its text.
	line(-40*time.Minute, "firewall,info forward: in:ether1 out:bridge")
	line(-30*time.Minute, "dns,error DoH server connection error: SSL: internal error (6)")

	failing, last, err := m.dohFailures(ctx, "doh")
	if err != nil {
		t.Fatal(err)
	}
	if failing || !last.IsZero() {
		t.Fatalf("= %v, last %v; want nothing: no DoH line is inside the hour", failing, last)
	}
	// One in the window: a router in use logs a stray failure now and then,
	// and one line is not a router that has fallen back.
	line(-50*time.Minute, "DoH server connection error: resolving error [ignoring repeated messages]")
	if failing, last, err = m.dohFailures(ctx, "doh"); err != nil || failing ||
		!last.Equal(now.Add(-50*time.Minute)) {
		t.Fatalf("one line in the window = %v, last %v, %v", failing, last, err)
	}
	// Two: still not.
	line(-5*time.Minute, "DoH server response not OK: 0:")
	if failing, last, err = m.dohFailures(ctx, "doh"); err != nil || failing ||
		!last.Equal(now.Add(-5*time.Minute)) {
		t.Fatalf("two lines in the window = %v, last %v, %v", failing, last, err)
	}
	// Three: the router has given up on its encrypted server and is using the
	// plain ones, and the newest line's time is what the card has to show.
	line(-time.Minute, "DoH server connection error: SSL: internal error (6)")
	if failing, last, err = m.dohFailures(ctx, "doh"); err != nil || !failing ||
		!last.Equal(now.Add(-time.Minute)) {
		t.Fatalf("three lines in the window = %v, last %v, %v", failing, last, err)
	}
}

// TestDoHFailuresSaysNothingForAPlainUpstream: a router that was never asked
// for encrypted DNS cannot have fallen back to plain, whatever its log says —
// and a household that switches DoH off keeps the lines from when it was on.
// The mode is the working document's, which is read before the ring is.
func TestDoHFailuresSaysNothingForAPlainUpstream(t *testing.T) {
	ctx := context.Background()
	m, st := testManager(t, routeros.NewFake())
	now := m.cfg.Now()
	for _, off := range []time.Duration{-time.Minute, -2 * time.Minute, -3 * time.Minute} {
		if err := st.Syslog.Append(ctx, store.SyslogRow{At: now.Add(off), Facility: 3,
			Severity: 6, Host: "home-router",
			Message: "DoH server connection error: SSL: internal error (6)"}); err != nil {
			t.Fatal(err)
		}
	}
	failing, last, err := m.dohFailures(ctx, "plain")
	if err != nil || failing || !last.IsZero() {
		t.Fatalf("a plain upstream = %v, last %v, %v; want nothing said", failing, last, err)
	}
}

// TestAuditReadsTheRingForEncryptedDNS is auditNow's own wiring: DoHFailing is
// the only thing the pure check can see, so a check that compiles but is
// never filled in would pass on a router that is falling back to plain DNS.
// Two lines in the hour is a pass, three is the warning — D28's threshold,
// this time through the whole pipeline.
func TestAuditReadsTheRingForEncryptedDNS(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	now := m.cfg.Now()
	// The syslog receiver's own reading, which is what tells item eighteen
	// whether anything has ever arrived (ManagerConfig.LastSyslogAt).
	m.cfg.LastSyslogAt = func() time.Time { return now }
	// A router that has fallen back still answers a real lookup, which is
	// what makes the third line's warning the fallback's own words.
	m.cfg.DNSAddr = func() string { return "192.0.2.1:53" }
	m.cfg.CheckLookup = func(context.Context, string) LookupResult { return LookupAnswered }
	line := func(off time.Duration) {
		t.Helper()
		if err := st.Syslog.Append(ctx, store.SyslogRow{At: now.Add(off), Facility: 3,
			Severity: 6, Host: "home-router",
			Message: "DoH server connection error: SSL: internal error (6)"}); err != nil {
			t.Fatal(err)
		}
	}
	item := func() AuditItem {
		t.Helper()
		rep, err := m.Audit(ctx)
		if err != nil {
			t.Fatal(err)
		}
		got := itemOf(rep.Items, "encrypted-dns-working")
		if got.ID == "" {
			t.Fatal("no encrypted-dns-working item in the report")
		}
		return got
	}

	if got := item(); got.Level != levelPass || got.Reason != "" {
		t.Fatalf("no failure in the ring = %s %q, want a pass", got.Level, got.Reason)
	}
	line(-40 * time.Minute)
	line(-10 * time.Minute)
	if got := item(); got.Level != levelPass || got.Reason != "" {
		t.Fatalf("two lines in the hour = %s %q, want a pass", got.Level, got.Reason)
	}
	line(-time.Minute)
	if got := item(); got.Level != levelWarn ||
		got.Reason != "Encrypted lookups are failing, so the router is using plain DNS." {
		t.Fatalf("three lines in the hour = %s %q, want the fallback warning", got.Level, got.Reason)
	}
}

// appendDoHFailure stores one of the router's DoH failure lines, at at.
func appendDoHFailure(t *testing.T, st *store.Store, at time.Time) {
	t.Helper()
	if err := st.Syslog.Append(context.Background(), store.SyslogRow{At: at, Facility: 3, Severity: 6,
		Host: "home-router", Message: "DoH server connection error: SSL: internal error (6)"}); err != nil {
		t.Fatal(err)
	}
}

// TestAuditAsksTheRouterOnlyWhenTheLogSaysFailing: no lookup is sent while
// the log is clean, nor on fewer than D28's three failures in the hour. Once
// the log says failing, the audit asks the router's resolver, at the probe's
// own address and inside lookupBound, and a lookup that fails makes item 18 a
// fail that names the way out.
func TestAuditAsksTheRouterOnlyWhenTheLogSaysFailing(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	now := m.cfg.Now()
	m.cfg.LastSyslogAt = func() time.Time { return now }
	m.cfg.DNSAddr = func() string { return "192.0.2.1:53" }
	calls := 0
	m.cfg.CheckLookup = func(ctx context.Context, addr string) LookupResult {
		calls++
		if addr != "192.0.2.1:53" {
			t.Errorf("the lookup asked %q, want the probe's own address", addr)
		}
		if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > lookupBound {
			t.Error("the lookup ran without lookupBound's deadline")
		}
		return LookupFailed
	}
	item := func() AuditItem {
		t.Helper()
		rep, err := m.Audit(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return itemOf(rep.Items, "encrypted-dns-working")
	}

	if got := item(); calls != 0 || got.Level != levelPass || got.Reason != "" || got.FixKind != fixNone {
		t.Fatalf("a clean log: %d lookups, item = %s %q %s; want none, and a pass", calls, got.Level, got.Reason, got.FixKind)
	}
	appendDoHFailure(t, st, now.Add(-40*time.Minute))
	appendDoHFailure(t, st, now.Add(-10*time.Minute))
	if got := item(); calls != 0 || got.Level != levelPass {
		t.Fatalf("two lines in the hour: %d lookups, item = %s; want none, and a pass", calls, got.Level)
	}
	appendDoHFailure(t, st, now.Add(-time.Minute))
	got := item()
	if calls != 1 {
		t.Fatalf("three lines in the hour: %d lookups, want 1", calls)
	}
	if got.Level != levelFail || got.FixKind != fixInstruction || got.Instruction != dohPlainInstruction {
		t.Fatalf("a lookup that failed: item = %s %s %q; want a fail with the way out", got.Level, got.FixKind, got.Instruction)
	}
}

// TestDoHStatusWithNoRouterAddressIsUnknown: with no address to ask
// (AW_PROBE_DNS=off, or no router known yet) the verdict is unknown, and no
// lookup is sent.
func TestDoHStatusWithNoRouterAddressIsUnknown(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	now := m.cfg.Now()
	for _, off := range []time.Duration{-40 * time.Minute, -10 * time.Minute, -time.Minute} {
		appendDoHFailure(t, st, now.Add(off))
	}
	m.cfg.CheckLookup = func(context.Context, string) LookupResult {
		t.Error("a lookup was sent with no address to send it to")
		return LookupAnswered
	}
	for name, addr := range map[string]func() string{"no func": nil, "an empty address": func() string { return "" }} {
		m.cfg.DNSAddr = addr
		got, err := m.dohStatus(ctx, loadDoc(t, "hap-ax3-home.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		if !got.Failing || got.Lookups != LookupUnknown {
			t.Errorf("%s: dohStatus = %+v, want failing and unknown", name, got)
		}
	}
}

// TestDoHStatusFailsWithTheRing: a ring that will not read is an error, as
// it was before the lookup, and nothing is asked.
func TestDoHStatusFailsWithTheRing(t *testing.T) {
	m, st := testManager(t, routeros.NewFake())
	m.cfg.DNSAddr = func() string { return "192.0.2.1:53" }
	calls := 0
	m.cfg.CheckLookup = func(context.Context, string) LookupResult { calls++; return LookupFailed }
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.dohStatus(context.Background(), loadDoc(t, "hap-ax3-home.yaml")); err == nil {
		t.Error("dohStatus over a ring that will not read: no error")
	}
	if calls != 0 {
		t.Errorf("%d lookups, want none", calls)
	}
}

// TestDoHStatusAsksTheRealResolverByDefault: with no CheckLookup set, which is
// how amberwalld runs, the lookup really goes to the router's address.
func TestDoHStatusAsksTheRealResolverByDefault(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	now := m.cfg.Now()
	for _, off := range []time.Duration{-40 * time.Minute, -10 * time.Minute, -time.Minute} {
		appendDoHFailure(t, st, now.Add(off))
	}
	addr, queries := fakeResolver(t, dnsReply{rcode: 0})
	m.cfg.DNSAddr = func() string { return addr }
	got, err := m.dohStatus(ctx, loadDoc(t, "hap-ax3-home.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(queries()); got.Lookups != LookupAnswered || n != 1 {
		t.Errorf("dohStatus = %+v after %d queries, want answered after one", got, n)
	}
}

// TestAPlainUpstreamSendsNoLookup: a router told to look names up in plain
// has no encrypted lookups to fail, so neither the security check nor the
// Protect card asks it anything, whatever its log still holds from before.
func TestAPlainUpstreamSendsNoLookup(t *testing.T) {
	ctx := context.Background()
	m, st, _, _ := protectManager(t)
	if _, err := m.PatchProtect(ctx, "ajay", ProtectPatch{Upstream: &UpstreamPatch{
		Mode: strptr("plain"), Servers: &[]string{"9.9.9.9", "149.112.112.112"}}}); err != nil {
		t.Fatal(err)
	}
	applyDraft(t, m)
	now := m.cfg.Now()
	m.cfg.LastSyslogAt = func() time.Time { return now }
	m.cfg.DNSAddr = func() string { return "192.0.2.1:53" }
	calls := 0
	m.cfg.CheckLookup = func(context.Context, string) LookupResult { calls++; return LookupFailed }
	for _, off := range []time.Duration{-40 * time.Minute, -10 * time.Minute, -time.Minute} {
		appendDoHFailure(t, st, now.Add(off))
	}
	rep, err := m.Audit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := itemOf(rep.Items, "encrypted-dns-working"); got.Level != levelPass ||
		got.Reason != "This router does not use encrypted DNS." {
		t.Errorf("item 18 = %s %q, want the plain upstream's pass", got.Level, got.Reason)
	}
	v, err := m.Protect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if v.Upstream.Failing || v.Upstream.Lookups != LookupNotRun {
		t.Errorf("upstream = %+v, want nothing said", v.Upstream)
	}
	if calls != 0 {
		t.Errorf("%d lookups were sent for a plain upstream, want none", calls)
	}
}

// TestDoHStatusAsksOnlyFromTheRoutersOwnNetwork: while encrypted lookups are
// failing, the security check and Protect ask the router for a name only from
// one of its main networks. From anywhere else the router's firewall drops
// the question, so they can't tell, and say so rather than that lookups don't
// work. With no applied version there is no upstream to judge, and nothing is
// asked.
func TestDoHStatusAsksOnlyFromTheRoutersOwnNetwork(t *testing.T) {
	for _, tc := range []struct {
		name        string
		hostIP      string // render.host_ip
		noDoc       bool   // no applied version
		wantFailing bool
		want        LookupResult
		wantCalls   int
	}{
		{"on the main network", "192.168.88.10", false, true, LookupFailed, 1},
		{"beyond the router", "192.168.1.77", false, true, LookupUnknown, 0},
		{"on the guest network", "192.168.20.10", false, true, LookupUnknown, 0},
		{"no applied version", "192.168.88.10", true, false, LookupNotRun, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, st := testManager(t, routeros.NewFake())
			setSetting(t, st, SettingHostIP, tc.hostIP)
			now := m.cfg.Now()
			for _, off := range []time.Duration{-40 * time.Minute, -10 * time.Minute, -time.Minute} {
				appendDoHFailure(t, st, now.Add(off))
			}
			m.cfg.DNSAddr = func() string { return "192.0.2.1:53" }
			calls := 0
			m.cfg.CheckLookup = func(context.Context, string) LookupResult { calls++; return LookupFailed }
			doc := loadDoc(t, "hap-ax3-home.yaml") // upstream doh, main 192.168.88.0/24
			if tc.noDoc {
				doc = nil
			}
			got, err := m.dohStatus(context.Background(), doc)
			if err != nil {
				t.Fatal(err)
			}
			if got.Failing != tc.wantFailing || got.Lookups != tc.want || calls != tc.wantCalls {
				t.Errorf("dohStatus = %+v after %d lookups, want failing %v and %q after %d",
					got, calls, tc.wantFailing, tc.want, tc.wantCalls)
			}
		})
	}
}
