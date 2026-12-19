package reconcile

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/store"
)

// TestAMovedAddressQueuesTheUpdate: the router reports Amberwall at a new
// address, so the check queues the current version for review, and that
// review says the address moved (P8, bench 2).
func TestAMovedAddressQueuesTheUpdate(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	setSetting(t, st, SettingHostIP, "192.168.88.10")
	if err := m.DeleteDraft(ctx); err != nil {
		t.Fatal(err)
	}
	o := answerOwnSession(t, m, "192.168.88.20")
	m.checkHostAddress(ctx)
	d, ok, err := st.Drafts.Get(ctx)
	if err != nil || !ok || d.Source != "finish" {
		t.Fatalf("pending change = %+v, %v, want a finish draft", d, err)
	}
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := "risky: Amberwall's own address changed from 192.168.88.10 to 192.168.88.20. This change updates the router's records of it."
	if got := ruleFindings(p.Findings, "host-address-changed"); len(got) != 1 || got[0] != want {
		t.Errorf("host-address-changed = %q, want %q", got, want)
	}
	if n := o.asked(); n != 1 {
		t.Errorf("the router was asked %d times, want 1", n)
	}
}

// TestAnUnmovedAddressQueuesNothing: the address the router reports is the
// one already recorded, so there is nothing to queue.
func TestAnUnmovedAddressQueuesNothing(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	setSetting(t, st, SettingHostIP, "192.168.88.10")
	if err := m.DeleteDraft(ctx); err != nil {
		t.Fatal(err)
	}
	o := answerOwnSession(t, m, "192.168.88.10")
	m.checkHostAddress(ctx)
	if n := o.asked(); n != 1 {
		t.Errorf("the router was asked %d times, want 1", n)
	}
	if d, ok, err := st.Drafts.Get(ctx); err != nil || ok {
		t.Errorf("pending change = %+v, %v, want none", d, err)
	}
}

// TestTheAddressCheckLeavesAPendingChangeAlone: a change waiting for review
// is the household's, and the check neither asks the router for it nor
// replaces it (P8 review focus).
func TestTheAddressCheckLeavesAPendingChangeAlone(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	setSetting(t, st, SettingHostIP, "192.168.88.10")
	putUnchangedDraft(t, m)
	before, ok, err := st.Drafts.Get(ctx)
	if err != nil || !ok {
		t.Fatalf("no pending change: %v", err)
	}
	o := answerOwnSession(t, m, "192.168.88.20")
	m.checkHostAddress(ctx)
	after, ok, err := st.Drafts.Get(ctx)
	if err != nil || !ok {
		t.Fatalf("the pending change is gone: %v", err)
	}
	if after.Source != before.Source || !bytes.Equal(after.Intent, before.Intent) {
		t.Errorf("pending change = source %q, intent %s; want source %q, intent %s",
			after.Source, after.Intent, before.Source, before.Intent)
	}
	if n := o.asked(); n != 0 {
		t.Errorf("the router was asked %d times, want 0", n)
	}
}

// TestADiscardedAddressUpdateIsNotQueuedAgain: a change queued for a moved
// address stays discarded once the household discards it; only a move to
// another address queues one again (P8 review focus).
func TestADiscardedAddressUpdateIsNotQueuedAgain(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	setSetting(t, st, SettingHostIP, "192.168.88.10")
	if err := m.DeleteDraft(ctx); err != nil {
		t.Fatal(err)
	}
	o := answerOwnSession(t, m, "192.168.88.20")
	m.checkHostAddress(ctx)
	if d, ok, err := st.Drafts.Get(ctx); err != nil || !ok || d.Source != "finish" {
		t.Fatalf("pending change = %+v, %v, want a finish draft", d, err)
	}
	if err := m.DeleteDraft(ctx); err != nil {
		t.Fatal(err)
	}
	m.checkHostAddress(ctx)
	if d, ok, err := st.Drafts.Get(ctx); err != nil || ok {
		t.Fatalf("pending change = %+v, %v, want none: the discarded update is not queued again", d, err)
	}
	o.addr.Store("192.168.88.30")
	m.checkHostAddress(ctx)
	if d, ok, err := st.Drafts.Get(ctx); err != nil || !ok || d.Source != "finish" {
		t.Errorf("pending change = %+v, %v, want a finish draft for the new address", d, err)
	}
}

// TestTheAddressCheckAsksNothingItNeedNot: an operator-given address and an
// unmanaged router are each passed over without asking the router; a Manager
// with no SSH connection configured does not panic.
func TestTheAddressCheckAsksNothingItNeedNot(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, m *Manager, st *store.Store)
	}{
		{"an operator-given address", func(_ *testing.T, m *Manager, _ *store.Store) {
			m.cfg.HostIPOverride = "192.168.88.30"
		}},
		{"an unmanaged router", func(t *testing.T, _ *Manager, st *store.Store) {
			setSetting(t, st, SettingManaged, "")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			m, st, _ := managedManager(t)
			setSetting(t, st, SettingHostIP, "192.168.88.10")
			if err := m.DeleteDraft(ctx); err != nil {
				t.Fatal(err)
			}
			o := answerOwnSession(t, m, "192.168.88.20")
			tc.setup(t, m, st)
			m.checkHostAddress(ctx)
			if n := o.asked(); n != 0 {
				t.Errorf("the router was asked %d times, want 0", n)
			}
			if d, ok, err := st.Drafts.Get(ctx); err != nil || ok {
				t.Errorf("pending change = %+v, %v, want none", d, err)
			}
		})
	}
	t.Run("no SSH connection configured", func(t *testing.T) {
		ctx := context.Background()
		m, st, _ := managedManager(t)
		setSetting(t, st, SettingHostIP, "192.168.88.10")
		if err := m.DeleteDraft(ctx); err != nil {
			t.Fatal(err)
		}
		m.cfg.SSH = nil
		m.checkHostAddress(ctx)
		if d, ok, err := st.Drafts.Get(ctx); err != nil || ok {
			t.Errorf("pending change = %+v, %v, want none", d, err)
		}
	})
}

// TestAFailedReadQueuesNothing: a read of Amberwall's own address that fails
// queues no change.
func TestAFailedReadQueuesNothing(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	setSetting(t, st, SettingHostIP, "192.168.88.10")
	if err := m.DeleteDraft(ctx); err != nil {
		t.Fatal(err)
	}
	wireSSH(t, m).Exec = func(string) (string, int) { return "", 1 }
	m.checkHostAddress(ctx)
	if d, ok, err := st.Drafts.Get(ctx); err != nil || ok {
		t.Errorf("pending change = %+v, %v, want none", d, err)
	}
}

// TestRunChecksTheAddressEveryQuarterHour: Run asks the router for
// Amberwall's own address once 15 minutes have passed on its drift clock
// (P8, bench 2).
func TestRunChecksTheAddressEveryQuarterHour(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	setSetting(t, st, SettingHostIP, "192.168.88.10")
	if err := m.DeleteDraft(ctx); err != nil {
		t.Fatal(err)
	}
	answerOwnSession(t, m, "192.168.88.20")
	start := time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	now := start
	m.driftClock = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		m.Run(runCtx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	time.Sleep(2 * time.Second)
	if d, ok, err := st.Drafts.Get(ctx); err != nil || ok {
		t.Fatalf("pending change after 2 s = %+v, %v, want none", d, err)
	}
	mu.Lock()
	now = start.Add(15 * time.Minute)
	mu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for {
		d, ok, err := st.Drafts.Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			if d.Source != "finish" {
				t.Fatalf("pending change source = %q, want finish", d.Source)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no change was queued within 5 s of the address check falling due")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
