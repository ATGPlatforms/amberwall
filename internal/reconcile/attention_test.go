package reconcile

import (
	"bytes"
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

// attentionMsg is spec §2.5's log line, in the daemon's own words.
const attentionMsg = "some settings need attention"

// attentionSettings is what each of the captured log's attention lines lists,
// unquoted, in order. logAttr splits a line on spaces, and this attribute is
// sentences, so it is read as the one quoted value it is.
func attentionSettings(t *testing.T, buf *bytes.Buffer) []string {
	t.Helper()
	var out []string
	for _, line := range logLines(buf, attentionMsg) {
		_, rest, ok := strings.Cut(line, " settings=")
		if !ok {
			t.Fatalf("no settings= in %q", line)
		}
		quoted, err := strconv.QuotedPrefix(rest)
		if err != nil {
			t.Fatalf("settings= is not one quoted value in %q: %v", line, err)
		}
		s, err := strconv.Unquote(quoted)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

// listed is one setting as the log line lists it: its path and its sentence,
// the two things GET /intent/attention answers for it.
func listed(p intent.Problem) string { return p.Path + ": " + p.Message }

// tabbedNotes gives both devices' notes a tab. Neither note is rendered, so
// grandfather can put the result straight into the store.
func tabbedNotes(d *intent.Document) {
	tabbedNote(d)
	d.Device("kids-ipad").Notes = "behind\tthe sofa"
}

// theKidsNote is the problem tabbedNotes adds beside theTabbedNote. The
// devices are listed in document order, so it comes first.
var theKidsNote = hiddenCharacter("devices[kids-ipad].notes", "The note on 'Kids iPad'")

// besideTheNote is PUT draft of a change beside the grandfathered note (⚑7):
// the note stays as it is, and the main network's lease time changes. The
// pending change managedManager parked goes first, so the change starts from
// the current version, which has the note.
func besideTheNote(t *testing.T, m *Manager) {
	t.Helper()
	if err := m.DeleteDraft(context.Background()); err != nil {
		t.Fatal(err)
	}
	doc := loadDoc(t, "hap-ax3-home.yaml")
	tabbedNote(doc)
	doc.Networks[0].DHCP.LeaseTime = "12h"
	if err := putDoc(t, m, doc); err != nil {
		t.Fatalf("a change beside the note = %v, want it saved", err)
	}
}

// TestAttentionIsTheCurrentVersionsStrictProblems is spec §2.5's list: the
// strict tier's problems in the current version, which a version saved
// before M5c can carry. A pending change is not the current version: its
// problems are its writer's to refuse, so a planted one with a problem of its
// own must not reach the list (ruling PW-29: intent.Check on the current
// version's document).
func TestAttentionIsTheCurrentVersionsStrictProblems(t *testing.T) {
	m, st, _ := managedManager(t)
	grandfather(t, m, st, tabbedNote)
	plantDraft(t, m, st, tabbedNotes)
	got, err := m.Attention(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !hasProblem(got, theTabbedNote) {
		t.Fatalf("Attention = %v, want only the current version's %v", got, theTabbedNote)
	}
}

// TestAttentionIsEmptyWhenNothingNeedsIt: a clean current version needs
// nothing, and so does a router with nothing applied yet. The Maintain screen
// reads the list on mount, before it knows whether the router is managed, so
// no version is an empty list and not ErrNotManaged.
func TestAttentionIsEmptyWhenNothingNeedsIt(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	if got, err := m.Attention(ctx); err != nil || len(got) != 0 {
		t.Fatalf("a clean version: Attention = %v, %v; want nothing", got, err)
	}
	m, _, _ = unmanaged(t)
	if got, err := m.Attention(ctx); err != nil || len(got) != 0 {
		t.Fatalf("nothing applied yet: Attention = %v, %v; want nothing and no error", got, err)
	}
}

// TestLogAttentionListsThemOnOneLine is spec §2.5's log line: one warning
// that lists every setting needing attention by its path and its sentence,
// in the list's order, so a reader of the log can find each one.
func TestLogAttentionListsThemOnOneLine(t *testing.T) {
	m, st, _ := managedManager(t)
	grandfather(t, m, st, tabbedNotes)
	buf := captureSlog(t)
	m.LogAttention(context.Background())
	lines := logLines(buf, attentionMsg)
	if len(lines) != 1 {
		t.Fatalf("%d attention lines, want exactly one: %q", len(lines), buf.String())
	}
	if !strings.Contains(lines[0], "level=WARN") {
		t.Errorf("the line is not a warning: %q", lines[0])
	}
	want := listed(theKidsNote) + " | " + listed(theTabbedNote)
	if got := attentionSettings(t, buf); got[0] != want {
		t.Errorf("settings = %q\nwant       %q", got[0], want)
	}
}

// TestLogAttentionSaysNothingWhenNothingNeedsIt: no line for a clean version,
// and none for a router with nothing applied yet, whose daemon starts with
// nothing to read: not the list, and not a failure to read it either.
func TestLogAttentionSaysNothingWhenNothingNeedsIt(t *testing.T) {
	ctx := context.Background()
	clean, _, _ := managedManager(t)
	fresh, _, _ := unmanaged(t)
	buf := captureSlog(t)
	clean.LogAttention(ctx)
	fresh.LogAttention(ctx)
	for _, msg := range []string{attentionMsg, "the settings that need attention could not be read"} {
		if lines := logLines(buf, msg); len(lines) != 0 {
			t.Fatalf("logged with nothing to attend to: %q", lines)
		}
	}
}

// TestLogAttentionSaysWhenItCannotRead: a store that cannot be read is not a
// version that needs nothing, so the log says the read failed rather than
// staying quiet.
func TestLogAttentionSaysWhenItCannotRead(t *testing.T) {
	m, st, _ := managedManager(t)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	buf := captureSlog(t)
	m.LogAttention(context.Background())
	if lines := logLines(buf, "the settings that need attention could not be read"); len(lines) != 1 {
		t.Fatalf("want one line saying the read failed, got: %q", buf.String())
	}
}

// TestAnApplyLogsTheSettingsThatNeedAttention is the line's second trigger
// (spec §2.5): a version that becomes current through an apply. The current
// version has two notes with a tab in them. The change keeps Old TV's (⚑7)
// and types the Kids iPad's again, so the line must be the new version's, read
// once it is current: Old TV's note alone.
func TestAnApplyLogsTheSettingsThatNeedAttention(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	grandfather(t, m, st, tabbedNotes)
	besideTheNote(t, m)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	buf := captureSlog(t)
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	got := attentionSettings(t, buf)
	if len(got) != 1 || got[0] != listed(theTabbedNote) {
		t.Fatalf("attention lines = %q, want one listing %q", got, listed(theTabbedNote))
	}
}

// TestATakeOverLogsTheSettingsThatNeedAttention is the line's third trigger:
// the take-over's version 1 becomes current through RecordTakeover, not
// through recordVersion.
func TestATakeOverLogsTheSettingsThatNeedAttention(t *testing.T) {
	m, _ := testManager(t, nil)
	doc := loadDoc(t, "hap-ax3-home.yaml")
	tabbedNote(doc)
	buf := captureSlog(t)
	if _, err := m.RecordTakeover(context.Background(), "ajay", TakeoverRecord{Doc: doc, Set: mustRender(t, doc)}); err != nil {
		t.Fatal(err)
	}
	got := attentionSettings(t, buf)
	if len(got) != 1 || got[0] != listed(theTabbedNote) {
		t.Fatalf("attention lines = %q, want one listing %q", got, listed(theTabbedNote))
	}
}

// TestSavingAChangeDoesNotLogAttention: the line is for a version becoming
// current, and a saved change is not one. It waits for review, and the
// version it may become says its own.
func TestSavingAChangeDoesNotLogAttention(t *testing.T) {
	m, st, _ := managedManager(t)
	grandfather(t, m, st, tabbedNote)
	buf := captureSlog(t)
	besideTheNote(t, m)
	if lines := logLines(buf, attentionMsg); len(lines) != 0 {
		t.Fatalf("a saved change logged: %q", lines)
	}
}

// TestReadingAttentionDoesNotLogIt: the Maintain screen reads the list on
// every visit and every "versions" event, so a read must not repeat the line.
func TestReadingAttentionDoesNotLogIt(t *testing.T) {
	m, st, _ := managedManager(t)
	grandfather(t, m, st, tabbedNote)
	buf := captureSlog(t)
	if _, err := m.Attention(context.Background()); err != nil {
		t.Fatal(err)
	}
	if lines := logLines(buf, attentionMsg); len(lines) != 0 {
		t.Fatalf("a read logged: %q", lines)
	}
}

// TestAnApplyThatDidNotLandDoesNotLogAttention: an aborted apply records a
// version too, but it never becomes current, so the current version has not
// changed and there is no line.
func TestAnApplyThatDidNotLandDoesNotLogAttention(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	grandfather(t, m, st, tabbedNote)
	besideTheNote(t, m)
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	m.probeFor = func(context.Context, *intentDocForProbe, Plan) (func(context.Context) ProbeResult, func(context.Context)) {
		return func(context.Context) ProbeResult {
			return ProbeResult{OK: false, Failed: "addresses are being handed out"}
		}, nil
	}
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	buf := captureSlog(t)
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	if state := waitForApply(t, m); state.Result.OK {
		t.Fatal("a failed probe must fail the apply")
	}
	if lines := logLines(buf, attentionMsg); len(lines) != 0 {
		t.Fatalf("an aborted apply logged: %q", lines)
	}
}
