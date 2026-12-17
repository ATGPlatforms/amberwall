package reconcile

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/feeds"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// The golden for a three-row list. It is written out here rather than in a
// testdata file because it is three lines and a reviewer has to see them in
// the diff that introduces them: every one is a command that will run on a
// household's router, and the :do … on-error wrapper is the whole reason an
// /import of sixty thousand rows does not abort on the first duplicate
// (spike S3: /import stops at the first error).
const listScriptGolden = `:do { /ip/firewall/address-list add list=aw-threat-feodo address=203.0.113.9/32 timeout=1w } on-error={}
:do { /ip/firewall/address-list add list=aw-threat-feodo address=198.51.100.0/24 timeout=1w } on-error={}
:do { /ip/firewall/address-list add list=aw-threat-feodo address=192.0.2.0/24 timeout=1w } on-error={}
`

func TestBuildListScript(t *testing.T) {
	got := string(BuildListScript(feeds.ListMenuV4, "aw-threat-feodo",
		[]string{"203.0.113.9/32", "198.51.100.0/24", "192.0.2.0/24"}))
	if got != listScriptGolden {
		t.Fatalf("script =\n%s\nwant\n%s", got, listScriptGolden)
	}
	// The IPv6 resolver list gets the /ipv6 menu, and nothing else changes.
	v6 := string(BuildListScript(feeds.ListMenuV6, "aw-doh-resolvers", []string{"2606:4700:4700::1111/128"}))
	want := ":do { /ipv6/firewall/address-list add list=aw-doh-resolvers address=2606:4700:4700::1111/128 timeout=1w } on-error={}\n"
	if v6 != want {
		t.Fatalf("v6 script = %q, want %q", v6, want)
	}
	if n := len(BuildListScript(feeds.ListMenuV4, "aw-threat-feodo", nil)); n != 0 {
		t.Fatalf("an empty list produced %d bytes; there is nothing to import", n)
	}
}

func TestCanonicalAddress(t *testing.T) {
	// Both sides of the delta go through this (P22). RouterOS was measured to
	// report an IPv6 address-list row back with its prefix length and an IPv4
	// one as written (M3a ruling R25); the range form is defensive, and the
	// rig's "a second sync is a no-op" assertion is what proves which form
	// actually arrives.
	for _, c := range []struct{ in, want string }{
		{"203.0.113.9", "203.0.113.9/32"},
		{"203.0.113.9/32", "203.0.113.9/32"},
		{"198.51.100.0/24", "198.51.100.0/24"},
		{"198.51.100.7/24", "198.51.100.0/24"},
		{"2606:4700:4700::1111", "2606:4700:4700::1111/128"},
		{"2606:4700:4700::1111/128", "2606:4700:4700::1111/128"},
		{"198.51.100.0-198.51.100.255", "198.51.100.0/24"},
		{" 203.0.113.9 ", "203.0.113.9/32"},
		// A range that is not one prefix, and anything else, is left exactly
		// as it came: an address the sync cannot read is one it must not
		// silently rewrite, and the delta will simply want to remove it.
		{"198.51.100.1-198.51.100.9", "198.51.100.1-198.51.100.9"},
		{"not-an-address", "not-an-address"},
		{"", ""},
	} {
		if got := canonicalAddress(c.in); got != c.want {
			t.Errorf("canonicalAddress(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// listRig is a ListSync over a fake REST client and an in-process SSH
// server, with a real store behind it.
type listRig struct {
	sync *ListSync
	rest *routeros.Fake
	ssh  *sshtest.Server
	st   *store.Store
	now  time.Time
}

func newListRig(t *testing.T) *listRig {
	t.Helper()
	rest := routeros.NewFake()
	// testManager (helpers_test.go:122) is the package's own "a store and a
	// manager over this client"; the manager itself is unused here, and Task
	// 8's tests are where it comes in.
	_, st := testManager(t, rest)
	rest.Tables["ip/firewall/address-list"] = []routeros.Object{}
	rest.Tables["ipv6/firewall/address-list"] = []routeros.Object{}
	srv := sshtest.Start(t, "aw-test-password")
	rig := &listRig{rest: rest, ssh: srv, st: st, now: time.Unix(1_757_000_000, 0).UTC()}
	rig.sync = NewListSync(ListSyncConfig{
		Store:  st,
		Client: func() (routeros.Client, error) { return dynamicFake{rest}, nil },
		SSH: func(ctx context.Context) (*routeros.SSH, error) {
			return routeros.DialSSH(ctx, routeros.SSHConfig{Host: srv.Addr, User: "amberwall",
				Password: "aw-test-password", HostKeyFingerprint: srv.HostKeyFingerprint})
		},
		Now: func() time.Time { return rig.now },
	})
	return rig
}

// oneList is an Assembly with a single IPv4 threat list in it.
func oneList(rows ...string) *feeds.Assembly {
	a := &feeds.Assembly{Lists: []feeds.RouterList{{Menu: feeds.ListMenuV4,
		Name: "aw-threat-feodo", Feed: "feodo", Rows: rows}}}
	a.Budget.Max = feeds.MaxThreatEntries
	a.Budget.Used = len(rows)
	return a
}

// dynamicFake is routeros.Fake with the one behaviour of a real router this
// sync's tests depend on and the fake does not model: a row added to an
// address list *with a timeout* comes back dynamic. The sync never sends a
// `dynamic` property — RouterOS's own dynamic flag is read-only, so a real
// router refuses the parameter and the script path's :do … on-error would
// swallow that refusal line by line — so without this the delta would read
// every row the sync itself just added as a permanent row, remove it and add
// it again on every sync, and "a second sync is a no-op" could not be
// asserted here at all.
type dynamicFake struct{ *routeros.Fake }

func (f dynamicFake) Add(ctx context.Context, path string, props map[string]string) (string, error) {
	if props["timeout"] == "" || props["dynamic"] != "" {
		return f.Fake.Add(ctx, path, props)
	}
	with := make(map[string]string, len(props)+1)
	for k, v := range props {
		with[k] = v
	}
	with["dynamic"] = "true"
	return f.Fake.Add(ctx, path, with)
}

func (r *listRig) addresses() []string {
	var out []string
	for _, row := range r.rest.Tables["ip/firewall/address-list"] {
		if row["list"] == "aw-threat-feodo" {
			out = append(out, row["address"]+"|"+row["dynamic"]+"|"+row["timeout"])
		}
	}
	return out
}

func (r *listRig) state(t *testing.T, list string) ListState {
	t.Helper()
	states, err := r.sync.States(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range states {
		if s.List == list {
			return s
		}
	}
	t.Fatalf("no state for %q: %+v", list, states)
	return ListState{}
}

func TestSyncAddsOverRESTUnderTheThreshold(t *testing.T) {
	rig := newListRig(t)
	rig.sync.SetAssembly(oneList("203.0.113.9/32", "198.51.100.0/24"))
	if err := rig.sync.Sync(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	got := rig.addresses()
	if len(got) != 2 {
		t.Fatalf("rows = %v", got)
	}
	for _, row := range got {
		if !strings.HasSuffix(row, "|"+ListTimeout) {
			t.Errorf("row %q has no one-week timeout: sixty thousand rows must never enter the configuration store", row)
		}
	}
	st := rig.state(t, "aw-threat-feodo")
	if st.Method != "rest" || st.Wanted != 2 || st.Present != 2 || st.Error != "" {
		t.Fatalf("state = %+v", st)
	}
	if !st.LastOK.Equal(rig.now) || !st.LastSync.Equal(rig.now) {
		t.Fatalf("timestamps = %+v", st)
	}
	// Nothing went over SSH but the timeout refresh, which runs on every sync
	// (P5) — including one that changed nothing, which is what makes the week
	// a rolling week rather than a countdown from the last edit.
	cmds := rig.ssh.Commands()
	if len(cmds) != 1 || !strings.Contains(cmds[0], `/ip/firewall/address-list set [find list=aw-threat-feodo] timeout=1w`) {
		t.Fatalf("ssh commands = %v", cmds)
	}
}

func TestSyncIsANoOpTheSecondTimeAndStillRefreshesTheTimeout(t *testing.T) {
	rig := newListRig(t)
	rig.sync.SetAssembly(oneList("203.0.113.9/32"))
	if err := rig.sync.Sync(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	before := len(rig.rest.Calls)
	rig.now = rig.now.Add(6 * time.Hour)
	if err := rig.sync.Sync(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	// P23 and spec §5: a no-op sync is ONE print for this list, and no
	// second read of what is present.
	prints := 0
	for _, c := range rig.rest.Calls[before:] {
		if strings.HasPrefix(c, "print ") {
			prints++
		}
		if strings.HasPrefix(c, "add ") || strings.HasPrefix(c, "remove ") {
			t.Errorf("a no-op sync wrote: %s", c)
		}
	}
	if prints != 1 {
		t.Fatalf("a no-op sync made %d prints, want one", prints)
	}
	st := rig.state(t, "aw-threat-feodo")
	if st.Method != "none" || st.Present != 1 {
		t.Fatalf("state = %+v", st)
	}
	if !st.LastOK.Equal(rig.now) {
		t.Fatalf("a no-op sync must still be a success: %+v", st)
	}
	if n := len(rig.ssh.Commands()); n != 2 {
		t.Fatalf("%d ssh commands over two syncs, want the timeout refresh on both", n)
	}
}

func TestSyncRemovesWhatIsNotWantedAndReplacesAPermanentRow(t *testing.T) {
	rig := newListRig(t)
	rig.rest.Tables["ip/firewall/address-list"] = []routeros.Object{
		// M3a left this one permanent, and it is still wanted: it has to
		// become dynamic, which is a remove and an add (spec §5 step 2).
		{".id": "*1", "list": "aw-threat-feodo", "address": "203.0.113.9", "dynamic": "false"},
		// Not wanted any more.
		{".id": "*2", "list": "aw-threat-feodo", "address": "45.0.0.0/8", "dynamic": "true"},
		// A duplicate of a wanted address: one row is kept, the other goes.
		{".id": "*3", "list": "aw-threat-feodo", "address": "198.51.100.0/24", "dynamic": "true"},
		{".id": "*4", "list": "aw-threat-feodo", "address": "198.51.100.0/24", "dynamic": "true"},
		// Another list entirely, which this sync must not touch.
		{".id": "*5", "list": "aw-mgmt", "address": "192.168.88.10"},
	}
	rig.sync.SetAssembly(oneList("203.0.113.9/32", "198.51.100.0/24"))
	if err := rig.sync.Sync(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	got := rig.addresses()
	if len(got) != 2 {
		t.Fatalf("rows = %v, want exactly the two wanted", got)
	}
	for _, row := range got {
		if !strings.Contains(row, "|true|") {
			t.Errorf("row %q is not dynamic: the permanent one had to be replaced", row)
		}
	}
	found := false
	for _, row := range rig.rest.Tables["ip/firewall/address-list"] {
		if row["list"] == "aw-mgmt" {
			found = true
		}
	}
	if !found {
		t.Error("the sync removed a row in a list it does not own")
	}
}

func TestSyncUsesTheImportPathAtAndAboveTheThreshold(t *testing.T) {
	rig := newListRig(t)
	rows := make([]string, 0, ImportAbove)
	for i := range ImportAbove {
		rows = append(rows, fmtPrefix(i))
	}
	rig.sync.SetAssembly(oneList(rows...))
	// The fake SSH server records the file it was given and every command it
	// ran; the import itself does nothing, so the fake REST table stays
	// empty and `present` is honestly zero afterwards.
	if err := rig.sync.Sync(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	file, ok := rig.ssh.File("aw-lists-aw-threat-feodo.rsc")
	if !ok {
		t.Fatalf("exactly %d rows did not go over SSH; the boundary belongs to the script", ImportAbove)
	}
	if lines := strings.Count(string(file), "\n"); lines != len(rows) {
		t.Fatalf("the script has %d lines, want one per row (%d)", lines, len(rows))
	}
	cmds := strings.Join(rig.ssh.Commands(), "\n")
	for _, want := range []string{
		// P3 as amended: no verbose=yes. It echoes every script line back
		// over the session, so a sixty-thousand-line import would be
		// megabytes of console output and a failure's own message would
		// carry all of it onto the card.
		"/import file-name=aw-lists-aw-threat-feodo.rsc",
		"/file remove aw-lists-aw-threat-feodo.rsc",
		"/ip/firewall/address-list set [find list=aw-threat-feodo] timeout=1w",
	} {
		if !strings.Contains(cmds, want) {
			t.Errorf("the sync never ran %q; it ran:\n%s", want, cmds)
		}
	}
	if strings.Contains(cmds, "verbose") {
		t.Errorf("the import asked for verbose output:\n%s", cmds)
	}
	if st := rig.state(t, "aw-threat-feodo"); st.Method != "import" || st.Wanted != len(rows) {
		t.Fatalf("state = %+v", st)
	}

	// One below the threshold is REST.
	rig2 := newListRig(t)
	rig2.sync.SetAssembly(oneList(rows[:ImportAbove-1]...))
	if err := rig2.sync.Sync(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := rig2.ssh.File("aw-lists-aw-threat-feodo.rsc"); ok {
		t.Fatalf("%d rows went over SSH; ImportAbove is %d and everything below it belongs to REST",
			ImportAbove-1, ImportAbove)
	}
	if st := rig2.state(t, "aw-threat-feodo"); st.Method != "rest" {
		t.Fatalf("state = %+v", st)
	}
}

func TestALargeRemovalIsOneConsoleCommand(t *testing.T) {
	// Decision P49. Switching a feed off is fifteen thousand removes at the
	// ~180 ms an operation M2a measured — forty-five minutes, past
	// ListSyncBound — so at or above ImportAbove the whole list goes in one
	// command and every wanted row comes back as an add.
	rig := newListRig(t)
	present := make([]routeros.Object, 0, 250)
	for i := range 250 {
		present = append(present, routeros.Object{".id": fmt.Sprintf("*%d", i+1),
			"list": "aw-threat-feodo", "address": fmtPrefix(1000 + i), "dynamic": "true"})
	}
	// A row in another list, which the command must not touch.
	present = append(present, routeros.Object{".id": "*999", "list": "aw-mgmt", "address": "192.168.88.10"})
	rig.rest.Tables["ip/firewall/address-list"] = present
	wanted := []string{"203.0.113.1/32", "203.0.113.2/32", "203.0.113.3/32", "203.0.113.4/32", "203.0.113.5/32"}
	rig.sync.SetAssembly(oneList(wanted...))
	if err := rig.sync.Sync(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	cmds := strings.Join(rig.ssh.Commands(), "\n")
	if !strings.Contains(cmds, "/ip/firewall/address-list remove [find list=aw-threat-feodo]") {
		t.Fatalf("the sync removed two hundred and fifty rows one at a time; it ran:\n%s", cmds)
	}
	removes, adds := 0, 0
	for _, c := range rig.rest.Calls {
		switch {
		case strings.HasPrefix(c, "remove "):
			removes++
		case strings.HasPrefix(c, "add "):
			adds++
		}
	}
	if removes != 0 {
		t.Fatalf("%d REST removes, want none: the console command did the whole list", removes)
	}
	// Five adds is below the threshold, so they go over REST and no script is
	// uploaded at all.
	if adds != len(wanted) {
		t.Fatalf("%d REST adds, want %d", adds, len(wanted))
	}
	if _, ok := rig.ssh.File("aw-lists-aw-threat-feodo.rsc"); ok {
		t.Fatal("five adds went over SSH; only the removal was large")
	}
	// method is import whenever a console command ran (P49).
	if st := rig.state(t, "aw-threat-feodo"); st.Method != "import" {
		t.Fatalf("state = %+v, want method import", st)
	}
	// The other list is untouched.
	for _, row := range rig.rest.Tables["ip/firewall/address-list"] {
		if row["list"] == "aw-mgmt" {
			return
		}
	}
	t.Fatal("the removal command took a row in a list the sync does not own")
}

func TestAListWantedEmptyIsClearedInOneCommandWithNoAdds(t *testing.T) {
	// Switching bypass blocking off empties 3 379 resolver rows (P39); this
	// is the same shape with three hundred.
	rig := newListRig(t)
	present := make([]routeros.Object, 0, 300)
	for i := range 300 {
		present = append(present, routeros.Object{".id": fmt.Sprintf("*%d", i+1),
			"list": "aw-threat-feodo", "address": fmtPrefix(2000 + i), "dynamic": "true"})
	}
	rig.rest.Tables["ip/firewall/address-list"] = present
	rig.sync.SetAssembly(oneList())
	if err := rig.sync.Sync(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(rig.ssh.Commands(), "\n"),
		"/ip/firewall/address-list remove [find list=aw-threat-feodo]") {
		t.Fatalf("the clear-out was not one command: %v", rig.ssh.Commands())
	}
	for _, c := range rig.rest.Calls {
		if strings.HasPrefix(c, "add ") || strings.HasPrefix(c, "remove ") {
			t.Errorf("a list wanted empty wrote over REST: %s", c)
		}
	}
	st := rig.state(t, "aw-threat-feodo")
	if st.Method != "import" || st.Wanted != 0 {
		t.Fatalf("state = %+v", st)
	}
}

// fmtPrefix is a distinct /32 per index, out of a range the strip list keeps.
func fmtPrefix(i int) string {
	return fmt.Sprintf("45.%d.%d.1/32", i/256, i%256)
}

func TestAScriptErrorBecomesTheListsOwnSentence(t *testing.T) {
	rig := newListRig(t)
	// RouterOS prints a console error and exits ZERO (internal/routeros's
	// ScriptError, spike S3), so a caller that only checks the exit status
	// believes every import succeeded. The output here is what a real import
	// prints: a line of its own before the error, which is why
	// listErrorSentence takes the LAST non-empty line rather than all of it.
	rig.ssh.Exec = func(cmd string) (string, int) {
		if strings.HasPrefix(cmd, "/import") {
			return "opening script file\nsyntax error (line 1 column 3)\n\n", 0
		}
		return "", 0
	}
	rows := make([]string, 0, ImportAbove)
	for i := range ImportAbove {
		rows = append(rows, fmtPrefix(i))
	}
	rig.sync.SetAssembly(oneList(rows...))
	// A list that fails is recorded, not returned: the other lists still get
	// their turn (spec §12).
	if err := rig.sync.Sync(context.Background(), nil); err != nil {
		t.Fatalf("Sync = %v, want the failure recorded on the list rather than returned", err)
	}
	st := rig.state(t, "aw-threat-feodo")
	if st.Error != "syntax error (line 1 column 3)" {
		t.Fatalf("state error = %q, want the router's own last line and nothing else", st.Error)
	}
	if !st.LastOK.IsZero() {
		t.Fatalf("a failed sync moved last_ok: %+v", st)
	}
	if !st.LastSync.Equal(rig.now) {
		t.Fatalf("a failed sync must still record that it ran: %+v", st)
	}
	// The file is removed whatever the import's outcome: a sixty-thousand
	// line file left in the router's store is the household's flash.
	if !strings.Contains(strings.Join(rig.ssh.Commands(), "\n"), "/file remove") {
		t.Error("the script was left on the router after a failed import")
	}
}

func TestAnEnormousRouterMessageIsClippedToASentence(t *testing.T) {
	// P3 as amended: the card shows a sentence, so the output is taken as its
	// last non-empty line and clipped to 200 characters. Without verbose the
	// output is short — this is the belt for a build that is chattier than
	// the one this was measured against.
	long := strings.Repeat("x", 500)
	if got := listErrorSentence(&routeros.ScriptError{Marker: "failure:", Output: "fine\n" + long}); len(got) != 200 {
		t.Fatalf("clipped to %d characters, want 200", len(got))
	}
	if got := listErrorSentence(&routeros.ScriptError{Marker: "failure:", Output: "  \n\n"}); got != "the router refused the import" {
		t.Fatalf("an empty output = %q, want a sentence rather than nothing", got)
	}
	// Anything that is not a console error is a transport problem and says so
	// without an address in it.
	if got := listErrorSentence(errors.New("no route to host")); got != "no route to host" {
		t.Fatalf("a transport error = %q", got)
	}
}

func TestSyncRecordsAnUnreachableRouterOnEveryList(t *testing.T) {
	rig := newListRig(t)
	rig.sync = NewListSync(ListSyncConfig{Store: rig.st, Now: func() time.Time { return rig.now },
		Client: func() (routeros.Client, error) { return nil, errors.New("no route to host") }})
	rig.sync.SetAssembly(oneList("203.0.113.9/32"))
	if err := rig.sync.Sync(context.Background(), nil); err == nil {
		t.Fatal("Sync = nil, want the failure that stopped everything")
	}
	st := rig.state(t, "aw-threat-feodo")
	if st.Error == "" || st.LastSync.IsZero() {
		t.Fatalf("state = %+v, want the sentence on the card and the attempt recorded", st)
	}
}

func TestAFailedSyncKeepsTheLastSuccess(t *testing.T) {
	// last_ok is the last SUCCESS, not the last run (store.RouterListRow's own
	// doc comment, spec §5 step 6): rows the earlier sync put on the router
	// are still dropping packets, so a router that goes quiet must not leave
	// the card reading "never succeeded".
	rig := newListRig(t)
	rig.sync.SetAssembly(oneList("203.0.113.9/32"))
	if err := rig.sync.Sync(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	succeeded := rig.state(t, "aw-threat-feodo").LastOK
	if succeeded.IsZero() {
		t.Fatal("the first sync recorded no success at all")
	}

	// The same store, a router that cannot be reached: this sync writes its
	// own row and that row carries no success.
	rig.now = rig.now.Add(time.Hour)
	broken := NewListSync(ListSyncConfig{Store: rig.st, Now: func() time.Time { return rig.now },
		Client: func() (routeros.Client, error) { return nil, errors.New("no route to host") }})
	broken.SetAssembly(oneList("203.0.113.9/32"))
	if err := broken.Sync(context.Background(), nil); err == nil {
		t.Fatal("Sync = nil, want the failure that stopped everything")
	}
	st := rig.state(t, "aw-threat-feodo")
	if !st.LastOK.Equal(succeeded) {
		t.Fatalf("last_ok = %v, want the earlier success %v kept", st.LastOK, succeeded)
	}
	if !st.LastSync.Equal(rig.now) {
		t.Fatalf("last_sync = %v, want the failure's own time %v", st.LastSync, rig.now)
	}
	if st.Error == "" {
		t.Fatalf("state = %+v, want the failure's sentence", st)
	}

	// And the next success moves it again: the old value survived because the
	// failed row carried none, not because last_ok has stopped tracking.
	rig.now = rig.now.Add(time.Hour)
	if err := rig.sync.Sync(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if st := rig.state(t, "aw-threat-feodo"); !st.LastOK.Equal(rig.now) {
		t.Fatalf("last_ok = %v, want the new success %v", st.LastOK, rig.now)
	}
}

func TestSyncReportsProgress(t *testing.T) {
	rig := newListRig(t)
	a := oneList("203.0.113.9/32")
	a.Lists = append(a.Lists, feeds.RouterList{Menu: feeds.ListMenuV4, Name: feeds.ResolverListName})
	rig.sync.SetAssembly(a)
	var seen []Progress
	if err := rig.sync.Sync(context.Background(), func(p Progress) { seen = append(seen, p) }); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2 {
		t.Fatalf("progress = %+v, want one per list", seen)
	}
	for i, p := range seen {
		if p.Phase != "lists" || p.Message != "updating the router's lists" || p.Total != 2 || p.Index != i+1 {
			t.Fatalf("progress[%d] = %+v", i, p)
		}
	}
}

// TestSyncLogsTheListsItChanged pins D3's list line. The bench session pushed
// ~15 500 rows into the router's lists and the log said nothing (finding 14);
// the line names the list, the rows on the router when the sync finished, the
// method and how long that list took. A list the sync left alone is not a
// change to the router and says nothing at all.
func TestSyncLogsTheListsItChanged(t *testing.T) {
	rig := newListRig(t)
	buf := captureSlog(t)
	rig.sync.SetAssembly(oneList("203.0.113.9/32", "198.51.100.0/24"))
	if err := rig.sync.Sync(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	lines := logLines(buf, "a router list was updated")
	if len(lines) != 1 {
		t.Fatalf("%d list lines after a sync that added two rows, want one: %q", len(lines), buf.String())
	}
	for _, want := range []struct{ key, value string }{
		{"list", "aw-threat-feodo"},
		{"rows", "2"},
		{"method", "rest"},
	} {
		if got := logAttr(t, lines[0], want.key); got != want.value {
			t.Errorf("%s = %q, want %q in %q", want.key, got, want.value, lines[0])
		}
	}
	logDuration(t, lines[0])
	// The second sync changes nothing (P5's timeout refresh is the only
	// command it runs) and must not read as an update to the router.
	rig.now = rig.now.Add(6 * time.Hour)
	if err := rig.sync.Sync(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if n := len(logLines(buf, "a router list was updated")); n != 1 {
		t.Errorf("%d list lines after a sync that changed nothing, want the first sync's one: %q", n, buf.String())
	}
}

// TestAFailedListSyncIsWarnedAboutAndNotSaidToBeUpdated pins the other term of
// the list line's condition. A list whose sync FAILED gets its warning and
// nothing else: a line saying the list was updated, printed above the warning
// saying it was not, is worse than either alone. method is already "import" by
// the time an import fails, so only the error can keep this line quiet.
func TestAFailedListSyncIsWarnedAboutAndNotSaidToBeUpdated(t *testing.T) {
	rig := newListRig(t)
	rig.ssh.Exec = func(cmd string) (string, int) {
		if strings.HasPrefix(cmd, "/import") {
			return "opening script file\nsyntax error (line 1 column 3)\n\n", 0
		}
		return "", 0
	}
	rows := make([]string, 0, ImportAbove)
	for i := range ImportAbove {
		rows = append(rows, fmtPrefix(i))
	}
	rig.sync.SetAssembly(oneList(rows...))
	buf := captureSlog(t)
	if err := rig.sync.Sync(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "a router list could not be updated") {
		t.Errorf("the failure's warning is gone: %q", buf.String())
	}
	if lines := logLines(buf, "a router list was updated"); len(lines) != 0 {
		t.Errorf("a list whose sync failed was logged as updated: %q", lines)
	}
}
