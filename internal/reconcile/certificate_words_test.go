package reconcile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/notify"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// certificateWords is what an apply stopped by the router's certificate says
// in the push and on the screens, word for word (M5c ruling PW-49).
const certificateWords = "Amberwall was shown a different web certificate from the one it trusts for your router. It will check with the router over its secure connection before sending anything more."

// hostKeyWords is its twin for the router's host key, word for word (M5c
// ruling PW-65).
const hostKeyWords = "Amberwall couldn't confirm your router's identity. Its secure connection answered with a different key from the one Amberwall trusts, as if the router was reset or replaced."

// pinRefusal is a call refused on one of the router's pins: err is what the
// call returned, and leaks are the pieces of its own words that must never
// reach the household.
type pinRefusal struct {
	err   error
	leaks []struct{ what, text string }
}

// assertWords fails unless got is want, and names each leak that reached
// where.
func (r pinRefusal) assertWords(t *testing.T, where, got, want string) {
	t.Helper()
	var leaked []string
	for _, l := range r.leaks {
		if strings.Contains(got, l.text) && !slices.Contains(leaked, l.what) {
			leaked = append(leaked, l.what)
		}
	}
	if len(leaked) > 0 {
		t.Errorf("%s carries %s: %q", where, strings.Join(leaked, ", "), got)
		return
	}
	if got != want {
		t.Errorf("%s = %q, want %q", where, got, want)
	}
}

// assertPushedWords formats the apply_failed alarm's payload as the server's
// dispatch does (internal/api/server.go's dispatchAlarm) and checks that the
// push's body is want: the outcome's own sentence, then the words.
func (r pinRefusal) assertPushedWords(t *testing.T, payload json.RawMessage, want string) {
	t.Helper()
	fields := map[string]string{}
	if err := json.Unmarshal(payload, &fields); err != nil {
		t.Fatal(err)
	}
	msg := notify.Format("apply_failed", fields, "")
	r.assertWords(t, "the push", msg.Body, want)
}

// pinnedRouter is a router whose certificate is not the one pinned, reached
// through a real routeros.REST: every call fails the pin check, as a call to
// a router whose certificate changed does. Its error's own words carry both
// fingerprints, the request's URL and a menu path.
type pinnedRouter struct {
	pinRefusal
	client routeros.Client
}

func routerPinnedElsewhere(t *testing.T) pinnedRouter {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `[]`)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // each refused handshake logs a line
	srv.StartTLS()
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "https://")
	c, err := routeros.NewREST(routeros.RESTConfig{Host: host, User: "amberwall", Password: "pw",
		Fingerprint: strings.Repeat("a", 64)})
	if err != nil {
		t.Fatal(err)
	}
	r := pinnedRouter{client: c}
	_, r.err = c.Print(context.Background(), "system/scheduler", nil)
	var mismatch *routeros.CertificateMismatchError
	if !errors.As(r.err, &mismatch) {
		t.Fatalf("a call to the router = %v, want it refused on the pin", r.err)
	}
	r.leaks = []struct{ what, text string }{
		{"the fingerprint presented", mismatch.Presented},
		{"the fingerprint pinned", mismatch.Pinned},
		{"a URL", "https://" + host},
		{"a menu path", "/ip/"},
		{"a menu path", "/system/"},
	}
	return r
}

// hostKeyRouter is a router whose secure shell presents a host key that is
// not the one pinned, reached through a real routeros.DialSSH: dial is the
// connection safe mode opens, and every dial fails the pin check. Its error's
// own words carry both host keys' fingerprints and the secure shell's own
// words.
type hostKeyRouter struct {
	pinRefusal
	dial func(context.Context) (*routeros.SSH, error)
}

func routerWithAnotherHostKey(t *testing.T) hostKeyRouter {
	t.Helper()
	srv := sshtest.Start(t, "pw")
	r := hostKeyRouter{dial: func(ctx context.Context) (*routeros.SSH, error) {
		return routeros.DialSSH(ctx, routeros.SSHConfig{Host: srv.Addr, User: "amberwall", Password: "pw",
			HostKeyFingerprint: strings.Repeat("b", 64)})
	}}
	s, err := r.dial(context.Background())
	var mismatch *routeros.HostKeyMismatchError
	if !errors.As(err, &mismatch) {
		if s != nil {
			_ = s.Close()
		}
		t.Fatalf("a dial to the router = %v, want it refused on the pin", err)
	}
	r.err = err
	r.leaks = []struct{ what, text string }{
		{"the host key presented", mismatch.Presented},
		{"the host key pinned", mismatch.Pinned},
		{"the secure shell's own words", "ssh:"},
	}
	return r
}

// writesTo reads from the fake an apply planned against and sends every write
// to the router: its certificate changed after the apply's read, before its
// first write.
type writesTo struct {
	routeros.Client
	router routeros.Client
}

func (c writesTo) Add(ctx context.Context, path string, props map[string]string) (string, error) {
	return c.router.Add(ctx, path, props)
}

func (c writesTo) Set(ctx context.Context, path, id string, props map[string]string) error {
	return c.router.Set(ctx, path, id, props)
}

func (c writesTo) Remove(ctx context.Context, path, id string) error {
	return c.router.Remove(ctx, path, id)
}

func (c writesTo) Move(ctx context.Context, path, id, before string) error {
	return c.router.Move(ctx, path, id, before)
}

// TestAnApplyStoppedByTheRoutersCertificateSaysSoInPlainWords is ruling PW-49
// at an operation: the router's certificate changed under an apply, and its
// first write failed on the pin. The push, every progress message the screens
// show and the result GET /apply/current answers with read the copy, not the
// error's own words, and the result and the events that end the apply carry
// the copy as their words, which the screens show in the open.
func TestAnApplyStoppedByTheRoutersCertificateSaysSoInPlainWords(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r := routerPinnedElsewhere(t)
	m.cfg.Client = func() (routeros.Client, error) { return writesTo{Client: f, router: r.client}, nil }
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	drainEvents(m)
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if state.Result.OK || state.Result.FailedOp == nil {
		t.Fatalf("result = %+v, want the write refused on the pin to stop the apply", state.Result)
	}
	r.assertWords(t, "the result's error", state.Result.Error, certificateWords)
	r.assertWords(t, "the progress GET /apply/current answers with", state.Progress.Message, certificateWords)
	r.assertWords(t, "the result's words", state.Result.Words, certificateWords)
	r.assertWords(t, "the words of the progress GET /apply/current answers with", state.Progress.Words, certificateWords)

	var messages, words []string
	var raised []store.Alarm
	for drained := false; !drained; {
		select {
		case ev := <-m.Events():
			switch d := ev.Data.(type) {
			case Progress:
				if ev.Name == "apply" && (d.Phase == "aborted" || d.Phase == "failed") {
					messages = append(messages, d.Message)
					words = append(words, d.Words)
				}
			case store.Alarm:
				if ev.Name == "alarms" && d.Type == "apply_failed" && d.State == "new" {
					raised = append(raised, d)
				}
			}
		default:
			drained = true
		}
	}
	if len(messages) < 2 {
		t.Fatalf("%d terminal apply events, want Apply's own and finishApply's", len(messages))
	}
	for i, msg := range messages {
		r.assertWords(t, fmt.Sprintf("terminal apply event %d's message", i+1), msg, certificateWords)
		r.assertWords(t, fmt.Sprintf("terminal apply event %d's words", i+1), words[i], certificateWords)
	}
	if len(raised) != 1 {
		t.Fatalf("%d apply_failed alarms raised, want 1", len(raised))
	}
	r.assertPushedWords(t, raised[0].Payload, "Amberwall undid it. "+certificateWords)
}

// TestAGuardThatCannotOpenForTheRoutersCertificateSaysSoInPlainWords is ruling
// PW-49 where the guard opens: the scheduler guard's first call, its look for
// an armed restore, fails on the pin before anything is written.
func TestAGuardThatCannotOpenForTheRoutersCertificateSaysSoInPlainWords(t *testing.T) {
	r := routerPinnedElsewhere(t)
	var last Progress
	res := Apply(context.Background(), r.client, samplePlan(), NewSchedulerGuard(r.client, "aw-test", nil), okProbe,
		func(p Progress) { last = p })
	if res.OK || last.Phase != "failed" {
		t.Fatalf("result %+v, last progress %+v: want the guard that could not open to stop the apply", res, last)
	}
	r.assertWords(t, "the result's error", res.Error, certificateWords)
	r.assertWords(t, "the last progress message", last.Message, certificateWords)
	r.assertWords(t, "the result's words", res.Words, certificateWords)
	r.assertWords(t, "the last progress words", last.Words, certificateWords)
	payload, err := json.Marshal(map[string]string{"error": res.Error, "outcome": string(res.Outcome)})
	if err != nil {
		t.Fatal(err)
	}
	r.assertPushedWords(t, payload, "Nothing was changed. "+certificateWords)
}

// TestAGuardThatCannotCommitForTheRoutersCertificateSaysSoInPlainWords is
// ruling PW-49 where the guard commits: the probe passed, and the scheduler
// guard's disarming call failed on the pin, as its Commit returns it.
func TestAGuardThatCannotCommitForTheRoutersCertificateSaysSoInPlainWords(t *testing.T) {
	r := routerPinnedElsewhere(t)
	g := &recordingGuard{kind: GuardScheduler, commitErr: r.err}
	var last Progress
	res := Apply(context.Background(), applyFake(), samplePlan(), g, okProbe, func(p Progress) { last = p })
	if res.OK || last.Phase != "failed" || strings.Join(g.calls, ",") != "open,commit" {
		t.Fatalf("result %+v, last progress %+v, guard calls %v: want the commit refused on the pin to fail the apply",
			res, last, g.calls)
	}
	r.assertWords(t, "the result's error", res.Error, certificateWords)
	r.assertWords(t, "the last progress message", last.Message, certificateWords)
	r.assertWords(t, "the result's words", res.Words, certificateWords)
	r.assertWords(t, "the last progress words", last.Words, certificateWords)
	payload, err := json.Marshal(map[string]string{"error": res.Error, "outcome": string(res.Outcome)})
	if err != nil {
		t.Fatal(err)
	}
	r.assertPushedWords(t, payload,
		"It passed its checks, but Amberwall could not finish keeping it, so your router may undo it by itself. "+certificateWords)
}

// TestAGuardThatCannotOpenForTheRoutersHostKeySaysSoInPlainWords is ruling
// PW-65: safe mode's own connection met a host key that is not the one
// pinned, so the guard could not open and nothing was written. The result,
// the last progress message and the push read the host key's copy, not the
// error's own words. It is the one place a host key can stop an apply: every
// operation is REST, Commit and Abort use the connection Open made, and the
// takes that confirm a put-back come only once the change has failed.
func TestAGuardThatCannotOpenForTheRoutersHostKeySaysSoInPlainWords(t *testing.T) {
	r := routerWithAnotherHostKey(t)
	var last Progress
	res := Apply(context.Background(), applyFake(), samplePlan(), NewSafeModeGuard(r.dial), okProbe,
		func(p Progress) { last = p })
	if res.OK || last.Phase != "failed" {
		t.Fatalf("result %+v, last progress %+v: want the guard that could not open to stop the apply", res, last)
	}
	r.assertWords(t, "the result's error", res.Error, hostKeyWords)
	r.assertWords(t, "the last progress message", last.Message, hostKeyWords)
	r.assertWords(t, "the result's words", res.Words, hostKeyWords)
	r.assertWords(t, "the last progress words", last.Words, hostKeyWords)
	payload, err := json.Marshal(map[string]string{"error": res.Error, "outcome": string(res.Outcome)})
	if err != nil {
		t.Fatal(err)
	}
	r.assertPushedWords(t, payload, "Nothing was changed. "+hostKeyWords)
}

// TestASafeModePutBackRefusedOnTheHostKeyWarnsInPlainWords: safe mode's Abort
// is refused on the router's host key, so the warning that the protection
// could not be released cleanly says the pin's sentence, not the refusal's
// own words, which carry both host keys' fingerprints and the secure shell's
// own words.
func TestASafeModePutBackRefusedOnTheHostKeyWarnsInPlainWords(t *testing.T) {
	r := routerWithAnotherHostKey(t)
	g := &recordingGuard{kind: GuardSafeMode,
		abortErr: errors.Join(errors.New("closing the connection: broken pipe"),
			fmt.Errorf("%w: %w", errPutBackUnconfirmed, r.err))}
	res := Apply(context.Background(), &failingClient{Client: applyFake(), failOn: 2}, samplePlan(), g, okProbe,
		func(Progress) {})
	if res.OK || res.FailedOp == nil {
		t.Fatalf("result = %+v, want the write refused on the host key to fail the apply", res)
	}
	var released []Warning
	for _, w := range res.Warnings {
		if strings.HasPrefix(w.Words, "Amberwall could not release the change's protection cleanly.") {
			released = append(released, w)
		}
	}
	if len(released) != 1 {
		t.Fatalf("warnings = %+v, want exactly one about the protection", res.Warnings)
	}
	r.assertWords(t, "the warning", released[0].Words,
		"Amberwall could not release the change's protection cleanly. "+hostKeyWords)
	if released[0].Detail != "" {
		t.Errorf("the warning's detail = %q, want none", released[0].Detail)
	}
}

// TestAPanicWhosePutBackIsRefusedOnTheHostKeyWarnsInPlainWords: a panic is
// recovered into a failed result, and the Abort it still runs is refused on
// the host key. The published warning says the pin's sentence.
func TestAPanicWhosePutBackIsRefusedOnTheHostKeyWarnsInPlainWords(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r := routerWithAnotherHostKey(t)
	g := &panicGuard{recordingGuard{kind: GuardSafeMode,
		abortErr: errors.Join(errors.New("closing the connection: broken pipe"),
			fmt.Errorf("%w: %w", errPutBackUnconfirmed, r.err))}}
	m.newGuard = func(GuardKind, int64) Guard { return g }
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if state.Result == nil || state.Result.OK {
		t.Fatalf("result = %+v, want a recovered failure", state.Result)
	}
	var released []Warning
	for _, w := range state.Result.Warnings {
		if strings.HasPrefix(w.Words, "Amberwall could not release the change's protection cleanly.") {
			released = append(released, w)
		}
	}
	if len(released) != 1 {
		t.Fatalf("warnings = %+v, want exactly one about the protection", state.Result.Warnings)
	}
	r.assertWords(t, "the published warning", released[0].Words,
		"Amberwall could not release the change's protection cleanly. "+hostKeyWords)
	if released[0].Detail != "" {
		t.Errorf("the published warning's detail = %q, want none", released[0].Detail)
	}
}

// pinnedAfterProbe answers from a fake until refused is set, then every call
// is refused on the router's pin: an apply that works, whose re-read after it
// meets a certificate that is not the one pinned.
type pinnedAfterProbe struct {
	routeros.Client
	refused *bool
	err     error
}

func (c pinnedAfterProbe) Print(ctx context.Context, path string, opts *routeros.PrintOptions) ([]routeros.Object, error) {
	if *c.refused {
		return nil, c.err
	}
	return c.Client.Print(ctx, path, opts)
}

func (c pinnedAfterProbe) Add(ctx context.Context, path string, props map[string]string) (string, error) {
	if *c.refused {
		return "", c.err
	}
	return c.Client.Add(ctx, path, props)
}

func (c pinnedAfterProbe) Set(ctx context.Context, path, id string, props map[string]string) error {
	if *c.refused {
		return c.err
	}
	return c.Client.Set(ctx, path, id, props)
}

func (c pinnedAfterProbe) Remove(ctx context.Context, path, id string) error {
	if *c.refused {
		return c.err
	}
	return c.Client.Remove(ctx, path, id)
}

func (c pinnedAfterProbe) Move(ctx context.Context, path, id, before string) error {
	if *c.refused {
		return c.err
	}
	return c.Client.Move(ctx, path, id, before)
}

func (c pinnedAfterProbe) Command(ctx context.Context, path string, args map[string]string) ([]routeros.Object, error) {
	if *c.refused {
		return nil, c.err
	}
	return c.Client.Command(ctx, path, args)
}

// TestARouterNotReReadForItsCertificateAfterAChangeWarnsInPlainWords: a
// change works, and the drift re-read after it is refused on the
// certificate. The warning that the router could not be re-read says the
// pin's sentence, in the published result and in the last apply event.
func TestARouterNotReReadForItsCertificateAfterAChangeWarnsInPlainWords(t *testing.T) {
	ctx := context.Background()
	m, _, f := managedManager(t)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r := routerPinnedElsewhere(t)
	refused := false
	m.cfg.Client = func() (routeros.Client, error) {
		return pinnedAfterProbe{Client: f, refused: &refused, err: r.err}, nil
	}
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	m.probeFor = func(context.Context, *intentDocForProbe, Plan) (func(context.Context) ProbeResult, func(context.Context)) {
		return func(context.Context) ProbeResult {
			refused = true
			return ProbeResult{OK: true}
		}, nil
	}
	drainEvents(m)
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if !state.Result.OK {
		t.Fatalf("apply = %+v, want the change to work", state.Result)
	}
	want := Warning{Words: "Amberwall could not check that your router matches the configuration after the change. " +
		certificateWords}
	reRead := func(warnings []Warning) []Warning {
		var found []Warning
		for _, w := range warnings {
			if strings.HasPrefix(w.Words, "Amberwall could not check that your router matches the configuration") {
				found = append(found, w)
			}
		}
		return found
	}
	found := reRead(state.Result.Warnings)
	if len(found) != 1 {
		t.Fatalf("warnings = %+v, want exactly one about the re-read", state.Result.Warnings)
	}
	r.assertWords(t, "the published warning", found[0].Words, want.Words)
	if found[0] != want {
		t.Errorf("the published warning = %+v, want %+v", found[0], want)
	}

	var last Progress
	var saw bool
	for drained := false; !drained; {
		select {
		case ev := <-m.Events():
			if d, ok := ev.Data.(Progress); ok && ev.Name == "apply" {
				last, saw = d, true
			}
		default:
			drained = true
		}
	}
	if !saw {
		t.Fatal("no apply event was emitted")
	}
	found = reRead(last.Warnings)
	if len(found) != 1 {
		t.Fatalf("the last apply event's warnings = %+v, want exactly one about the re-read", last.Warnings)
	}
	r.assertWords(t, "the last apply event's warning", found[0].Words, want.Words)
	if found[0] != want {
		t.Errorf("the last apply event's warning = %+v, want %+v", found[0], want)
	}
}

// TestACertificateNotReLearntAfterAPutBackWarnsInPlainWords: the certificate
// fix's rollback cannot re-learn the router's certificate because the pin
// refuses it. The warning says the pin's sentence.
func TestACertificateNotReLearntAfterAPutBackWarnsInPlainWords(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	r := routerPinnedElsewhere(t)
	calls := 0
	m.cfg.RepinREST = func(context.Context, string, string) error {
		calls++
		if calls == 2 {
			return r.err
		}
		return nil
	}
	probe, after := m.repinBeforeProbe(ctx, "aw-rest-20260903",
		func(context.Context) ProbeResult { return ProbeResult{OK: true} })
	if res := probe(ctx); !res.OK {
		t.Fatalf("probe = %+v, want it to pass", res)
	}
	warnings := after(false)
	if len(warnings) != 1 {
		t.Fatalf("warnings = %+v, want one about the certificate", warnings)
	}
	r.assertWords(t, "the warning", warnings[0].Words,
		"Amberwall could not re-learn your router's certificate after the change was put back. "+certificateWords)
	if warnings[0].Detail != "" {
		t.Errorf("the warning's detail = %q, want none", warnings[0].Detail)
	}
}

// TestRouterErrorTextSaysThePinsSentenceForAPinRefusalOnly: a refusal on
// either pin reads as its sentence, and every other error keeps its own
// words.
func TestRouterErrorTextSaysThePinsSentenceForAPinRefusalOnly(t *testing.T) {
	certificate := routerPinnedElsewhere(t)
	hostKey := routerWithAnotherHostKey(t)
	for _, c := range []struct {
		name string
		err  error
		want string
	}{
		{"a certificate refusal", certificate.err, certificateWords},
		{"a host-key refusal", hostKey.err, hostKeyWords},
		{"another error", errors.New("closing the connection: broken pipe"), "closing the connection: broken pipe"},
	} {
		if got := routerErrorText(c.err); got != c.want {
			t.Errorf("%s: routerErrorText = %q, want %q", c.name, got, c.want)
		}
	}
}

// TestAnAfterChangeCheckRefusedOnTheCertificateSaysSoInPlainWords: the check
// after a change is refused on the router's certificate. The failed check's
// detail says the pin's sentence, the apply's error and words are that
// sentence, and no check's detail carries the refusal's own words.
func TestAnAfterChangeCheckRefusedOnTheCertificateSaysSoInPlainWords(t *testing.T) {
	noProbeWaits(t)
	r := routerPinnedElsewhere(t)
	var aborted []Progress
	res := Apply(context.Background(), applyFake(), samplePlan(), &recordingGuard{kind: GuardSafeMode},
		func(ctx context.Context) ProbeResult { return Probe(ctx, r.client, healthySpec()) },
		func(p Progress) {
			if p.Phase == "aborted" {
				aborted = append(aborted, p)
			}
		})
	if res.OK {
		t.Fatalf("result = %+v, want the refused check to fail the apply", res)
	}
	r.assertWords(t, "the result's error", res.Error, certificateWords)
	r.assertWords(t, "the result's words", res.Words, certificateWords)
	if len(aborted) != 1 {
		t.Fatalf("%d aborted events, want 1", len(aborted))
	}
	r.assertWords(t, "the aborted event's message", aborted[0].Message, certificateWords)
	r.assertWords(t, "the aborted event's words", aborted[0].Words, certificateWords)
	if res.Probe.Failed != "router answers" {
		t.Fatalf("probe failed = %q, want the router answers check", res.Probe.Failed)
	}
	check := checkNamed(res.Probe, "router answers")
	if check == nil {
		t.Fatalf("probe = %+v, want a router answers check", res.Probe)
	}
	r.assertWords(t, "the failed check's detail", check.Detail, certificateWords)
	for _, c := range res.Probe.Checks {
		for _, l := range r.leaks {
			if strings.Contains(c.Detail, l.text) {
				t.Errorf("the %q check's detail carries %s: %q", c.Name, l.what, c.Detail)
			}
		}
	}
}

// TestAnAfterChangeCheckRefusedOnTheCertificateSaysSoThroughTheManager: the
// same refused check, through the manager. The published result, the progress
// and every terminal apply event read the pin's sentence, and the push says
// it after the outcome's own sentence.
func TestAnAfterChangeCheckRefusedOnTheCertificateSaysSoThroughTheManager(t *testing.T) {
	noProbeWaits(t)
	ctx := context.Background()
	m, _, f := managedManager(t)
	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r := routerPinnedElsewhere(t)
	m.cfg.Client = func() (routeros.Client, error) { return f, nil }
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	m.probeFor = func(context.Context, *intentDocForProbe, Plan) (func(context.Context) ProbeResult, func(context.Context)) {
		return func(ctx context.Context) ProbeResult { return Probe(ctx, r.client, healthySpec()) }, nil
	}
	drainEvents(m)
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if state.Result.OK {
		t.Fatalf("result = %+v, want the refused check to fail the apply", state.Result)
	}
	r.assertWords(t, "the result's error", state.Result.Error, certificateWords)
	r.assertWords(t, "the result's words", state.Result.Words, certificateWords)
	r.assertWords(t, "the progress's message", state.Progress.Message, certificateWords)
	r.assertWords(t, "the progress's words", state.Progress.Words, certificateWords)

	var messages, words []string
	var raised []store.Alarm
	for drained := false; !drained; {
		select {
		case ev := <-m.Events():
			switch d := ev.Data.(type) {
			case Progress:
				if ev.Name == "apply" && (d.Phase == "aborted" || d.Phase == "failed") {
					messages = append(messages, d.Message)
					words = append(words, d.Words)
				}
			case store.Alarm:
				if ev.Name == "alarms" && d.Type == "apply_failed" && d.State == "new" {
					raised = append(raised, d)
				}
			}
		default:
			drained = true
		}
	}
	if len(messages) < 2 {
		t.Fatalf("%d terminal apply events, want Apply's own and finishApply's", len(messages))
	}
	for i, msg := range messages {
		r.assertWords(t, fmt.Sprintf("terminal apply event %d's message", i+1), msg, certificateWords)
		r.assertWords(t, fmt.Sprintf("terminal apply event %d's words", i+1), words[i], certificateWords)
	}
	if len(raised) != 1 {
		t.Fatalf("%d apply_failed alarms raised, want 1", len(raised))
	}
	r.assertPushedWords(t, raised[0].Payload, "Amberwall undid it. "+certificateWords)
}

// TestACertificateFixsReLearnRefusedOnThePinSaysSoInPlainWords: the
// certificate fix's own re-learn is refused on the pin. The check it fails
// says the pin's sentence, after the sentence naming what could not be done.
func TestACertificateFixsReLearnRefusedOnThePinSaysSoInPlainWords(t *testing.T) {
	ctx := context.Background()
	m, _, _ := managedManager(t)
	r := routerPinnedElsewhere(t)
	m.cfg.RepinREST = func(context.Context, string, string) error { return r.err }
	probe, _ := m.repinBeforeProbe(ctx, "aw-rest-20260903",
		func(context.Context) ProbeResult { return ProbeResult{OK: true} })
	res := probe(ctx)
	if res.OK || res.Failed != "router answers" {
		t.Fatalf("probe = %+v, want the re-learn's check to fail it", res)
	}
	check := checkNamed(res, "router answers")
	if check == nil {
		t.Fatalf("probe = %+v, want a router answers check", res)
	}
	r.assertWords(t, "the check's detail", check.Detail,
		"could not re-learn the router's new certificate: "+certificateWords)
}

// TestAFailedCheckKeepsOnlyAPinRefusal: a failed check says the pin's
// sentence for a refusal on either pin, keeps the refusal for the apply to
// name, keeps an ordinary error's own words with no refusal, and never
// serialises the refusal.
func TestAFailedCheckKeepsOnlyAPinRefusal(t *testing.T) {
	certificate := routerPinnedElsewhere(t)
	hostKey := routerWithAnotherHostKey(t)

	check := failedCheck("router answers", certificate.err)
	certificate.assertWords(t, "the check's detail", check.Detail, certificateWords)
	var mismatch *routeros.CertificateMismatchError
	if refusal := probeRefusal(ProbeResult{Failed: "router answers", Checks: []ProbeCheck{check}}); !errors.As(refusal, &mismatch) {
		t.Errorf("the kept refusal = %v, want the certificate refusal", refusal)
	}

	host := failedCheck("router answers", hostKey.err)
	hostKey.assertWords(t, "the check's detail", host.Detail, hostKeyWords)
	var hostMismatch *routeros.HostKeyMismatchError
	if refusal := probeRefusal(ProbeResult{Failed: "router answers", Checks: []ProbeCheck{host}}); !errors.As(refusal, &hostMismatch) {
		t.Errorf("the kept refusal = %v, want the host-key refusal", refusal)
	}

	plain := failedCheck("router answers", errors.New("the router took too long"))
	if plain.Detail != "the router took too long" {
		t.Errorf("the check's detail = %q, want the error's own words", plain.Detail)
	}
	if refusal := probeRefusal(ProbeResult{Failed: "router answers", Checks: []ProbeCheck{plain}}); refusal != nil {
		t.Errorf("the kept refusal = %v, want none", refusal)
	}

	raw, err := json.Marshal(check)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "refusal") {
		t.Errorf("the check's JSON = %s, want no refusal key", raw)
	}
	for _, l := range certificate.leaks {
		if strings.Contains(string(raw), l.text) {
			t.Errorf("the check's JSON carries %s: %s", l.what, raw)
		}
	}
}
