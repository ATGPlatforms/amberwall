package store

import (
	"context"
	"testing"
	"time"
)

func TestDriftReplaceIgnoresAndSyslogRing(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	at := time.Now().Truncate(time.Second)
	rows := []DriftRow{
		{Menu: "/ip/firewall/filter", Kind: "untagged", Fingerprint: "abc", Summary: "Someone added a protection rule", Detail: []byte(`{"chain":"forward"}`)},
		{Menu: "/ip/dns/static", Kind: "changed", Key: "dns:local:nas.home", Fingerprint: "def", Summary: "edited"},
	}
	if err := st.Drift.Replace(ctx, at, "hash-1", rows); err != nil {
		t.Fatal(err)
	}
	got, checkedAt, hash, err := st.Drift.List(ctx)
	if err != nil || len(got) != 2 || hash != "hash-1" || !checkedAt.Equal(at.UTC()) {
		t.Fatalf("list = %+v %v %q %v", got, checkedAt, hash, err)
	}
	if got[0].Summary != "Someone added a protection rule" || string(got[0].Detail) != `{"chain":"forward"}` {
		t.Errorf("row = %+v", got[0])
	}
	// Replace is a replace, not an append.
	if err := st.Drift.Replace(ctx, at.Add(time.Minute), "hash-2", rows[:1]); err != nil {
		t.Fatal(err)
	}
	if got, _, hash, _ := st.Drift.List(ctx); len(got) != 1 || hash != "hash-2" {
		t.Fatalf("after replace = %d rows, hash %q", len(got), hash)
	}
	id, err := st.Drift.AddIgnore(ctx, DriftIgnore{Menu: "/ip/firewall/filter", Fingerprint: "abc", Note: "my VPN box", At: at})
	if err != nil || id == 0 {
		t.Fatalf("AddIgnore = %d %v", id, err)
	}
	// the same target twice is one ignore, with the newer note
	if _, err := st.Drift.AddIgnore(ctx, DriftIgnore{Menu: "/ip/firewall/filter", Fingerprint: "abc", Note: "still mine", At: at}); err != nil {
		t.Fatal(err)
	}
	igs, err := st.Drift.Ignores(ctx)
	if err != nil || len(igs) != 1 || igs[0].Note != "still mine" {
		t.Fatalf("ignores = %+v %v", igs, err)
	}
	if err := st.Drift.DeleteIgnore(ctx, igs[0].ID); err != nil {
		t.Fatal(err)
	}
	if igs, _ := st.Drift.Ignores(ctx); len(igs) != 0 {
		t.Error("ignore survived deletion")
	}
}

func TestSyslogRingKeepsTheNewestLines(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	for i := 0; i < 25; i++ {
		if err := st.Syslog.Append(ctx, SyslogRow{At: time.Now(), Facility: 3, Severity: 6,
			Host: "home-router", Message: "line " + string(rune('a'+i%26))}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Syslog.Prune(ctx, 10); err != nil {
		t.Fatal(err)
	}
	rows, err := st.Syslog.List(ctx, 100)
	if err != nil || len(rows) != 10 {
		t.Fatalf("rows = %d %v", len(rows), err)
	}
	if rows[0].Message != "line y" {
		t.Errorf("newest kept = %q, want the last line appended", rows[0].Message)
	}
	if rows[0].Host != "home-router" || rows[0].Facility != 3 {
		t.Errorf("row = %+v", rows[0])
	}
}
