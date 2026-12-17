package reconcile

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// connRows is the connection table the bench read on the iPhone's own router
// on 2026-09-19, in the shape RouterOS 7.24.1 answers REST with: the addresses
// come back BARE and the ports travel beside them in src-port/dst-port, never
// in the "addr:port" form the console prints. *1 and *2 are that phone at
// 192.168.88.253; *3 is 192.168.88.25, whose address is a PREFIX of the
// phone's, which is the trap a prefix or substring match falls into; *4 is
// neither device.
func connRows() []routeros.Object {
	return []routeros.Object{
		{".id": "*1", "src-address": "192.168.88.253", "src-port": "50961",
			"dst-address": "172.217.141.200", "dst-port": "443", "protocol": "tcp",
			"fasttrack": "true", "tcp-state": "established", "timeout": "23h59m58s"},
		{".id": "*2", "src-address": "192.168.88.253", "src-port": "63963",
			"dst-address": "216.239.38.119", "dst-port": "443", "protocol": "tcp",
			"fasttrack": "true", "tcp-state": "established", "timeout": "23h59m59s"},
		{".id": "*3", "src-address": "192.168.88.25", "src-port": "40000",
			"dst-address": "140.82.121.4", "dst-port": "443", "protocol": "tcp",
			"tcp-state": "established", "timeout": "23h59m55s"},
		{".id": "*4", "src-address": "10.0.0.9", "src-port": "1",
			"dst-address": "8.8.8.8", "dst-port": "53", "protocol": "udp", "timeout": "9s"},
	}
}

// connFake is a Fake holding exactly connRows.
func connFake() *routeros.Fake {
	f := routeros.NewFake()
	f.Tables["ip/firewall/connection"] = connRows()
	return f
}

// connIDs lists the ids of the rows still in the connection table, in the
// order the Fake holds them.
func connIDs(f *routeros.Fake) []string {
	var ids []string
	for _, r := range f.Tables["ip/firewall/connection"] {
		ids = append(ids, r[".id"])
	}
	return ids
}

// TestFlushConnectionsRemovesTheDevicesOwnRows is D1 (b) of the 2026-09-19
// bench round. The pause's reject rule stops every NEW connection at once, but
// the flow the phone already held open stayed fasttracked and went on
// receiving megabytes 80 s after the pause — those packets never reach the
// forward chain, so no rule there can see them. Removing the flow's entry from
// the table is what ends it.
func TestFlushConnectionsRemovesTheDevicesOwnRows(t *testing.T) {
	f := connFake()
	removed, err := flushConnections(context.Background(), f, []string{"192.168.88.253"})
	if err != nil {
		t.Fatalf("flush = %v", err)
	}
	if removed != 2 {
		t.Errorf("removed = %d, want 2 — the phone's two flows", removed)
	}
	if got := strings.Join(connIDs(f), ","); got != "*3,*4" {
		t.Errorf("surviving rows = %q, want *3,*4: only the named device's flows may go", got)
	}
}

// TestFlushConnectionsDoesNotMatchAnAddressPrefix is the trap in the brief:
// 192.168.88.25 is a prefix of 192.168.88.253 as a string, so a match that is
// not exact ends a different device's connections.
func TestFlushConnectionsDoesNotMatchAnAddressPrefix(t *testing.T) {
	f := connFake()
	removed, err := flushConnections(context.Background(), f, []string{"192.168.88.25"})
	if err != nil {
		t.Fatalf("flush = %v", err)
	}
	if removed != 1 {
		t.Errorf("removed = %d, want 1 — only the row whose src-address IS 192.168.88.25", removed)
	}
	if got := strings.Join(connIDs(f), ","); got != "*1,*2,*4" {
		t.Errorf("surviving rows = %q, want *1,*2,*4: .25 is a prefix of .253, not .253", got)
	}
}

// TestFlushConnectionsTakesEveryAddressItIsGiven is the merged-alias half: the
// pause's reject rules reach every address the physical device holds, so the
// flush has to name every one of them too.
func TestFlushConnectionsTakesEveryAddressItIsGiven(t *testing.T) {
	f := connFake()
	removed, err := flushConnections(context.Background(), f,
		[]string{"192.168.88.253", "10.0.0.9"})
	if err != nil {
		t.Fatalf("flush = %v", err)
	}
	if removed != 3 {
		t.Errorf("removed = %d, want 3", removed)
	}
	if got := strings.Join(connIDs(f), ","); got != "*3" {
		t.Errorf("surviving rows = %q, want *3: every address handed in is a device's own", got)
	}
}

// TestFlushConnectionsMakesNoCallWithNoAddresses: a device nothing has seen on
// an address has nothing that could be named, and the flush is a device
// pause's, so it must not even read the table.
func TestFlushConnectionsMakesNoCallWithNoAddresses(t *testing.T) {
	f := connFake()
	removed, err := flushConnections(context.Background(), f, []string{})
	if err != nil || removed != 0 {
		t.Fatalf("flush = %d, %v; want 0, nil", removed, err)
	}
	if len(f.Calls) != 0 {
		t.Fatalf("calls = %q, want none at all", f.Calls)
	}
}

// goneBeforeRemove answers one id's Remove the way the router answers for a
// connection that timed out between the print and the remove.
type goneBeforeRemove struct {
	*routeros.Fake
	id string
}

func (c goneBeforeRemove) Remove(ctx context.Context, path, id string) error {
	if id == c.id {
		return &routeros.Error{Status: 404, Message: "Not Found", Detail: "no such item"}
	}
	return c.Fake.Remove(ctx, path, id)
}

// TestFlushConnectionsIgnoresAFlowThatHadAlreadyGone: connections time out all
// the time, and one can vanish between the print and the remove. That is the
// outcome the flush wanted, so it is not a failure — and it must not stop the
// device's other flows from going.
func TestFlushConnectionsIgnoresAFlowThatHadAlreadyGone(t *testing.T) {
	f := connFake()
	removed, err := flushConnections(context.Background(),
		goneBeforeRemove{Fake: f, id: "*1"}, []string{"192.168.88.253"})
	if err != nil {
		t.Fatalf("flush = %v, want nil: a flow that had already gone is not a failure", err)
	}
	if removed != 1 {
		t.Errorf("removed = %d, want 1 — the row this call actually removed", removed)
	}
	if got := strings.Join(connIDs(f), ","); got != "*1,*3,*4" {
		t.Errorf("surviving rows = %q, want *1,*3,*4: only *1's remove was refused", got)
	}
}

// TestFlushConnectionsReportsAFailedPrint: a router that cannot answer the
// print at all is reported, and nothing is removed. NewFake has no
// ip/firewall/connection table, which is the 404 the Fake answers for every
// path it was never seeded with.
func TestFlushConnectionsReportsAFailedPrint(t *testing.T) {
	f := routeros.NewFake()
	removed, err := flushConnections(context.Background(), f, []string{"192.168.88.253"})
	if err == nil {
		t.Fatal("a print that failed must come back as an error")
	}
	if !routeros.IsNotFound(err) {
		t.Errorf("err = %v, want the print's own 404", err)
	}
	if removed != 0 {
		t.Errorf("removed = %d, want 0", removed)
	}
}

// blockingRemoves answers the first removes from the Fake and then waits for
// the flush's own deadline to pass before answering the next one — a router
// that has stopped answering, which is the shape of the hazard the flush's
// deadline exists for. from is the 1-based remove that starts waiting, so a
// test can let some of them land first and watch where the flush stopped.
type blockingRemoves struct {
	*routeros.Fake
	from int
	n    int
}

func (c *blockingRemoves) Remove(ctx context.Context, path, id string) error {
	c.n++
	if c.n >= c.from {
		<-ctx.Done()
		return ctx.Err()
	}
	return c.Fake.Remove(ctx, path, id)
}

// TestFlushConnectionsStopsAtItsOwnDeadline is the bound on the flush, and the
// reason it is a duration rather than a count of rows: what the household
// feels is the length of the apply's Running window, not how many rows were
// left. The flush used to issue one serial REST remove per matching row with
// nothing bounding it but the REST client's 55 s per-call timeout, inside an
// apply whose context.WithoutCancel has stripped the request's own deadline. A
// phone streaming held 92 rows on the bench; a busy desktop or a torrent
// client holds hundreds to thousands, and at 10-30 ms a round trip that is
// minutes of ApplyState.Running — during which every other pause, resume and
// apply fails with ErrApplyInProgress, including the tick that was going to
// end a pause that was due.
//
// What it removed before the deadline stands: those connections are already
// ended, and reconnecting for them is a change nobody asked for. What the
// deadline left is reported, not swallowed, so the pause's own hook can say
// so in household words.
func TestFlushConnectionsStopsAtItsOwnDeadline(t *testing.T) {
	old := connFlushTimeout
	connFlushTimeout = 20 * time.Millisecond
	defer func() { connFlushTimeout = old }()
	f := connFake()
	// *1 goes and *2 never answers: the deadline passes while its remove is in
	// flight, and *4 — a matching row after it — is never tried at all.
	c := &blockingRemoves{Fake: f, from: 2}
	removed, err := flushConnections(context.Background(), c,
		[]string{"192.168.88.253", "10.0.0.9"})
	var out flushOutOfTime
	if !errors.As(err, &out) {
		t.Fatalf("flush = %v, want it to report the rows its deadline left untried", err)
	}
	if out.left != 1 {
		t.Errorf("left = %d, want 1 — *4, the matching row the deadline left untried", out.left)
	}
	if removed != 1 {
		t.Errorf("removed = %d, want 1 — what it ended before the deadline stands", removed)
	}
	if got := strings.Join(connIDs(f), ","); got != "*2,*3,*4" {
		t.Errorf("surviving rows = %q, want *2,*3,*4: the deadline stops the flush, "+
			"it does not undo what already went", got)
	}
}
