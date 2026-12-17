package store

import (
	"context"
	"testing"
	"time"
)

// alarmsTestAt is when every alarm in this file is raised.
var alarmsTestAt = time.Unix(1_756_000_000, 0)

// raiseAlarm raises a "new" alarm through Raise and fails the test unless it
// was inserted.
func raiseAlarm(t *testing.T, s *Store, alarmType, key string) Alarm {
	t.Helper()
	a, raised, err := s.Alarms.Raise(context.Background(), NewAlarm{Type: alarmType, DedupeKey: key, At: alarmsTestAt})
	if err != nil || !raised {
		t.Fatalf("Raise(%s, %q) = raised %v, err %v", alarmType, key, raised, err)
	}
	return a
}

// setAlarmState puts an alarm straight into state. Nothing in the store
// archives an alarm yet, but the lasting acknowledgement must leave an
// archived one alone.
func setAlarmState(t *testing.T, s *Store, id int64, state string) {
	t.Helper()
	if _, err := s.db.ExecContext(context.Background(), `UPDATE alarms SET state = ? WHERE id = ?`, state, id); err != nil {
		t.Fatal(err)
	}
}

// wantAlarm fails unless alarm id is in state under the dedupe key key.
func wantAlarm(t *testing.T, s *Store, id int64, state, key string) {
	t.Helper()
	a, ok, err := s.Alarms.Get(context.Background(), id)
	if err != nil || !ok {
		t.Fatalf("Get(%d) = found %v, err %v", id, ok, err)
	}
	if a.State != state || a.DedupeKey != key {
		t.Fatalf("alarm %d (%s) is %q under key %q, want %q under key %q", id, a.Type, a.State, a.DedupeKey, state, key)
	}
}

// TestRaiseUnlessSeen pins each term of RaiseUnlessSeen's guard (spec §5.1):
// an alarm with the same type and key blocks the raise while it is "new" and
// while it is "acknowledged"; an archived one does not, and neither does one
// of another type or under another key.
func TestRaiseUnlessSeen(t *testing.T) {
	cases := []struct {
		name            string
		typ, key, state string
		wantRaised      bool
	}{
		{"a new alarm blocks", "config_drift", "k1", "new", false},
		{"an acknowledged alarm blocks", "config_drift", "k1", "acknowledged", false},
		{"an archived alarm does not block", "config_drift", "k1", "archived", true},
		{"another type does not block", "unfinished_changes", "k1", "new", true},
		{"another key does not block", "config_drift", "k2", "new", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			s := testStore(t)
			prior := raiseAlarm(t, s, c.typ, c.key)
			setAlarmState(t, s, prior.ID, c.state)
			at := alarmsTestAt.Add(time.Minute)
			got, raised, err := s.Alarms.RaiseUnlessSeen(ctx, NewAlarm{Type: "config_drift", DedupeKey: "k1", At: at,
				Payload: map[string]string{"count": "1"}})
			if err != nil {
				t.Fatal(err)
			}
			if raised != c.wantRaised {
				t.Fatalf("RaiseUnlessSeen(config_drift, k1) beside a %s alarm keyed %q in state %q: raised = %v, want %v",
					c.typ, c.key, c.state, raised, c.wantRaised)
			}
			all, err := s.Alarms.List(ctx, AlarmFilter{})
			if err != nil {
				t.Fatal(err)
			}
			if !raised {
				if len(all) != 1 || got.ID != 0 {
					t.Fatalf("a blocked raise returned %+v and left %d alarms, want nothing and 1", got, len(all))
				}
				wantAlarm(t, s, prior.ID, c.state, c.key)
				return
			}
			if len(all) != 2 || got.ID == prior.ID || got.Type != "config_drift" || got.State != "new" ||
				got.DedupeKey != "k1" || !got.At.Equal(at) || string(got.Payload) != `{"count":"1"}` {
				t.Fatalf("RaiseUnlessSeen returned %+v and left %d alarms, want a new config_drift alarm keyed k1 beside the prior one", got, len(all))
			}
			wantAlarm(t, s, got.ID, "new", "k1")
			wantAlarm(t, s, prior.ID, c.state, c.key)
		})
	}
}

// TestRetireExceptKeepsTheKeptKey: the alarms under keepKey, new or
// acknowledged, keep their state and their key.
func TestRetireExceptKeepsTheKeptKey(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	keptSeen := raiseAlarm(t, s, "config_drift", "k1")
	setAlarmState(t, s, keptSeen.ID, "acknowledged")
	keptNew := raiseAlarm(t, s, "config_drift", "k1")
	other := raiseAlarm(t, s, "config_drift", "k2")
	n, err := s.Alarms.RetireExcept(ctx, "config_drift", "k1")
	if err != nil || n != 1 {
		t.Fatalf("RetireExcept(config_drift, k1) = %d, %v; want 1 (k2's alarm), nil", n, err)
	}
	wantAlarm(t, s, keptNew.ID, "new", "k1")
	wantAlarm(t, s, keptSeen.ID, "acknowledged", "k1")
	wantAlarm(t, s, other.ID, "acknowledged", "retired:k2")
}

// TestRetireExceptAcknowledgesEveryOtherNewAlarm: every "new" alarm of the
// type under another key is acknowledged, and the count says how many.
func TestRetireExceptAcknowledgesEveryOtherNewAlarm(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	a1 := raiseAlarm(t, s, "config_drift", "k1")
	a2 := raiseAlarm(t, s, "config_drift", "k2")
	n, err := s.Alarms.RetireExcept(ctx, "config_drift", "k3")
	if err != nil || n != 2 {
		t.Fatalf("RetireExcept(config_drift, k3) = %d, %v; want 2, nil", n, err)
	}
	wantAlarm(t, s, a1.ID, "acknowledged", "retired:k1")
	wantAlarm(t, s, a2.ID, "acknowledged", "retired:k2")
	if open, err := s.Alarms.CountNew(ctx); err != nil || open != 0 {
		t.Fatalf("CountNew after RetireExcept = %d, %v; want 0", open, err)
	}
}

// TestRetireExceptRetiresAcknowledgedAlarmsToo: an acknowledged alarm under
// an old key has its key rewritten as well, or it would swallow the cause's
// return. It stays acknowledged and is not counted.
func TestRetireExceptRetiresAcknowledgedAlarmsToo(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	fresh := raiseAlarm(t, s, "config_drift", "k1")
	seen := raiseAlarm(t, s, "config_drift", "k2")
	setAlarmState(t, s, seen.ID, "acknowledged")
	n, err := s.Alarms.RetireExcept(ctx, "config_drift", "k3")
	if err != nil || n != 1 {
		t.Fatalf("RetireExcept(config_drift, k3) = %d, %v; want 1 (only k1's alarm was new), nil", n, err)
	}
	wantAlarm(t, s, fresh.ID, "acknowledged", "retired:k1")
	wantAlarm(t, s, seen.ID, "acknowledged", "retired:k2")
}

// TestRetireExceptLeavesArchivedAlarmsAlone: an archived alarm keeps its
// state and its key.
func TestRetireExceptLeavesArchivedAlarmsAlone(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	old := raiseAlarm(t, s, "config_drift", "k1")
	setAlarmState(t, s, old.ID, "archived")
	n, err := s.Alarms.RetireExcept(ctx, "config_drift", "k2")
	if err != nil || n != 0 {
		t.Fatalf("RetireExcept(config_drift, k2) = %d, %v; want 0, nil", n, err)
	}
	wantAlarm(t, s, old.ID, "archived", "k1")
}

// TestRetireExceptWithAnEmptyKeepKeyRetiresAll: a clear passes an empty
// keepKey, and every new or acknowledged alarm of the type is retired, even
// one whose own key is empty.
func TestRetireExceptWithAnEmptyKeepKeyRetiresAll(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	fresh := raiseAlarm(t, s, "config_drift", "k1")
	seen := raiseAlarm(t, s, "config_drift", "k2")
	setAlarmState(t, s, seen.ID, "acknowledged")
	blank := raiseAlarm(t, s, "config_drift", "")
	n, err := s.Alarms.RetireExcept(ctx, "config_drift", "")
	if err != nil || n != 2 {
		t.Fatalf("RetireExcept(config_drift, \"\") = %d, %v; want 2 (k1's alarm and the blank key's), nil", n, err)
	}
	wantAlarm(t, s, fresh.ID, "acknowledged", "retired:k1")
	wantAlarm(t, s, seen.ID, "acknowledged", "retired:k2")
	wantAlarm(t, s, blank.ID, "acknowledged", "retired:")
}

// TestRetireExceptLeavesOtherTypesAlone: RetireExcept touches only its own
// type, even with an empty keepKey.
func TestRetireExceptLeavesOtherTypesAlone(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	fresh := raiseAlarm(t, s, "unfinished_changes", "k1")
	seen := raiseAlarm(t, s, "unfinished_changes", "k2")
	setAlarmState(t, s, seen.ID, "acknowledged")
	n, err := s.Alarms.RetireExcept(ctx, "config_drift", "")
	if err != nil || n != 0 {
		t.Fatalf("RetireExcept(config_drift, \"\") = %d, %v; want 0, nil", n, err)
	}
	wantAlarm(t, s, fresh.ID, "new", "k1")
	wantAlarm(t, s, seen.ID, "acknowledged", "k2")
}

// TestRetireExceptARetiredKeyNeverMatchesAgain walks one cause through the
// lasting acknowledgement: acknowledged, it holds its own raise back; retired
// by a clear, it no longer does, so its return raises afresh; and a retired
// key is never retired a second time.
func TestRetireExceptARetiredKeyNeverMatchesAgain(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	cause := NewAlarm{Type: "config_drift", DedupeKey: "k1", At: alarmsTestAt}
	first, raised, err := s.Alarms.RaiseUnlessSeen(ctx, cause)
	if err != nil || !raised {
		t.Fatalf("first RaiseUnlessSeen = raised %v, err %v", raised, err)
	}
	if _, err := s.Alarms.Ack(ctx, first.ID); err != nil {
		t.Fatal(err)
	}
	if _, raised, err := s.Alarms.RaiseUnlessSeen(ctx, cause); err != nil || raised {
		t.Fatalf("RaiseUnlessSeen of the acknowledged cause = raised %v, err %v; want held back", raised, err)
	}
	if _, err := s.Alarms.RetireExcept(ctx, "config_drift", ""); err != nil {
		t.Fatal(err)
	}
	again, raised, err := s.Alarms.RaiseUnlessSeen(ctx, cause)
	if err != nil || !raised {
		t.Fatalf("RaiseUnlessSeen of the cause's return after a clear = raised %v, err %v; want a new alarm", raised, err)
	}
	if _, err := s.Alarms.RetireExcept(ctx, "config_drift", "k1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Alarms.RetireExcept(ctx, "config_drift", ""); err != nil {
		t.Fatal(err)
	}
	wantAlarm(t, s, first.ID, "acknowledged", "retired:k1")
	wantAlarm(t, s, again.ID, "acknowledged", "retired:k1")
}

// TestRetiredTellsARetiredKeyFromALiveOne: Retired is true of each key
// RetireExcept rewrote, the blank key's included, and of no live key, one
// that holds the prefix further in among them.
func TestRetiredTellsARetiredKeyFromALiveOne(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	kept := raiseAlarm(t, s, "config_drift", "k1:retired:")
	gone := raiseAlarm(t, s, "config_drift", "k2")
	blank := raiseAlarm(t, s, "config_drift", "")
	if _, err := s.Alarms.RetireExcept(ctx, "config_drift", "k1:retired:"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id   int64
		want bool
	}{{kept.ID, false}, {gone.ID, true}, {blank.ID, true}} {
		a, _, err := s.Alarms.Get(ctx, tc.id)
		if err != nil {
			t.Fatal(err)
		}
		if got := Retired(a.DedupeKey); got != tc.want {
			t.Errorf("Retired(%q) = %v, want %v", a.DedupeKey, got, tc.want)
		}
	}
}

// TestAlarmsPruneDeletesOldAlarmsThatAreNotNew is launch-safety spec S2:
// alarms that are not "new" and are older than 90 days go, except the
// acknowledged alarms of the four types raised with RaiseUnlessSeen, unless
// their key is retired. Deleting one of those would raise, and push again, a
// cause the household had already acknowledged.
func TestAlarmsPruneDeletesOldAlarmsThatAreNotNew(t *testing.T) {
	const day = 24 * time.Hour
	cases := []struct {
		name, typ, state, key string
		age                   time.Duration
		kept                  bool
	}{
		{"a new alarm stays, however old", "new_device", "new", "k1", 400 * day, true},
		{"an acknowledged alarm 90 days old stays", "new_device", "acknowledged", "k2", 90 * day, true},
		{"an acknowledged alarm a second past 90 days goes", "new_device", "acknowledged", "k3", 90*day + time.Second, false},
		{"an archived alarm past 90 days goes", "port_scan", "archived", "k4", 91 * day, false},
		{"an acknowledged config_drift stays", "config_drift", "acknowledged", "k5", 400 * day, true},
		{"an acknowledged unfinished_changes stays", "unfinished_changes", "acknowledged", "k6", 400 * day, true},
		{"an acknowledged update_available stays", "update_available", "acknowledged", "k7", 400 * day, true},
		{"an acknowledged router_identity_unconfirmed stays", "router_identity_unconfirmed", "acknowledged", "k8", 400 * day, true},
		{"a retired config_drift goes", "config_drift", "acknowledged", "retired:k9", 400 * day, false},
		{"an archived config_drift goes", "config_drift", "archived", "k10", 400 * day, false},
	}
	ctx := context.Background()
	s := testStore(t)
	smallChunks(t)
	ids := make([]int64, len(cases))
	for i, c := range cases {
		a, raised, err := s.Alarms.Raise(ctx, NewAlarm{Type: c.typ, DedupeKey: c.key, At: retentionNow.Add(-c.age)})
		if err != nil || !raised {
			t.Fatalf("%s: raised %v, err %v", c.name, raised, err)
		}
		setAlarmState(t, s, a.ID, c.state)
		ids[i] = a.ID
	}
	if err := s.Alarms.Prune(ctx, retentionNow); err != nil {
		t.Fatal(err)
	}
	for i, c := range cases {
		_, found, err := s.Alarms.Get(ctx, ids[i])
		if err != nil {
			t.Fatal(err)
		}
		if found != c.kept {
			t.Errorf("%s: still there = %v, want %v", c.name, found, c.kept)
		}
	}
}
