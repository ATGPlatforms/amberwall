package store

import (
	"context"
	"testing"
	"time"
)

// MatchSince is how the hardening audit and the Protect screen see the
// router's own DoH failures (D28): those lines live in this ring and nowhere
// else, so a count and the newest one's time are the whole of the evidence.
func TestMatchSince(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	t0 := time.Date(2026, 9, 18, 23, 0, 0, 0, time.UTC)
	line := func(at time.Time, message string) {
		t.Helper()
		if err := st.Syslog.Append(ctx, SyslogRow{At: at, Facility: 3, Severity: 6,
			Host: "home-router", Message: message}); err != nil {
			t.Fatal(err)
		}
	}
	prefixes := []string{"DoH server connection error", "DoH server response not OK"}

	// A line one second before the window: a `since` off by a second, or by
	// one line, has to show up in the count as well as in the time.
	line(t0.Add(-time.Second), "DoH server connection error: SSL: internal error (6)")
	line(t0, "DoH server connection error: resolving error [ignoring repeated messages]")
	line(t0.Add(30*time.Second), "DoH server response not OK: 0:")
	line(t0.Add(time.Minute), "firewall,info forward: in:ether1 out:bridge")
	// Contains the prefix but does not begin with it. The router's own lines
	// nest their subjects, and a message that merely mentions a DoH error is
	// not the DoH client failing.
	line(t0.Add(2*time.Minute), "dns,error DoH server connection error: SSL: internal error (6)")
	line(t0.Add(3*time.Minute), "DoH server connection error: SSL: internal error (6)")

	count, last, err := st.Syslog.MatchSince(ctx, t0, prefixes...)
	if err != nil {
		t.Fatal(err)
	}
	if count != 3 || !last.Equal(t0.Add(3*time.Minute)) {
		t.Fatalf("MatchSince = %d lines, last %v; want 3 and %v",
			count, last, t0.Add(3*time.Minute))
	}
	// The boundary is inclusive: a line at exactly `since` counts.
	count, last, err = st.Syslog.MatchSince(ctx, t0.Add(30*time.Second), prefixes...)
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 || !last.Equal(t0.Add(3*time.Minute)) {
		t.Fatalf("MatchSince from the boundary = %d lines, last %v; want 2 and %v",
			count, last, t0.Add(3*time.Minute))
	}
	// Nothing in the window is nothing, and not the zero Unix time.
	count, last, err = st.Syslog.MatchSince(ctx, t0.Add(4*time.Minute), prefixes...)
	if err != nil {
		t.Fatal(err)
	}
	if count != 0 || !last.IsZero() {
		t.Fatalf("MatchSince with none in the window = %d lines, last %v; want none and the zero time",
			count, last)
	}
	// No prefixes is not "every line": a caller that asked for nothing gets
	// nothing.
	if count, last, err = st.Syslog.MatchSince(ctx, t0); err != nil || count != 0 || !last.IsZero() {
		t.Fatalf("MatchSince with no prefixes = %d lines, last %v, %v", count, last, err)
	}
}
