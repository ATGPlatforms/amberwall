package notify

import (
	"context"
	"strings"
	"sync"
	"testing"
)

type fakeSender struct {
	mu    sync.Mutex
	sends []struct {
		URL string
		Msg Message
	}
}

func (f *fakeSender) Send(_ context.Context, url string, m Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sends = append(f.sends, struct {
		URL string
		Msg Message
	}{url, m})
	return nil
}

func TestRouterDispatchRespectsRouting(t *testing.T) {
	f := &fakeSender{}
	r := NewRouter(f)
	r.SetChannels([]Channel{
		{ID: 1, Name: "phone", URL: "ntfy://ntfy.sh/aw"}, // defaults
		{ID: 2, Name: "muted", URL: "discord://t@i", Routing: map[string]Mode{"new_device": ModeMute}},
	})
	if errs := r.Dispatch(context.Background(), Message{AlarmType: "new_device", Title: "t"}); len(errs) != 0 {
		t.Fatalf("errs = %v", errs)
	}
	if len(f.sends) != 1 || f.sends[0].URL != "ntfy://ntfy.sh/aw" {
		t.Fatalf("sends = %+v", f.sends)
	}
	// device_online defaults to alarm_only → no send anywhere.
	f.sends = nil
	if errs := r.Dispatch(context.Background(), Message{AlarmType: "device_online", Title: "t"}); len(errs) != 0 {
		t.Fatalf("errs = %v", errs)
	}
	if len(f.sends) != 0 {
		t.Fatalf("device_online must not notify by default, sent %+v", f.sends)
	}
}

// TestDefaultRoutingCoversEveryAlarmTypeAndNothingElse pins the map's key set
// in both directions: every type named here has the mode §8.6's default column
// gives it, and the map holds no key this test does not name.
//
// The form this replaced iterated its own expectation, so it said nothing at
// all about the types it did not name — which is how five of them
// (config_drift, pause_stuck, threat_hit, port_scan, login_failure_burst) went
// unchecked here while a test called "covers all six types" passed. A new alarm
// type now fails this test until somebody names it, which is the deliberate
// step that was missing.
//
// The routing list in web/src/screens/Settings.tsx (`alarmTypes`) is the other
// half of that step: this map is written in Go and that list in TypeScript,
// with no artifact between them, so a type is added to both by hand or a
// household can neither mute it nor send it elsewhere.
func TestDefaultRoutingCoversEveryAlarmTypeAndNothingElse(t *testing.T) {
	want := map[string]Mode{
		"new_device":          ModeNotify,
		"device_online":       ModeAlarmOnly,
		"device_offline":      ModeAlarmOnly,
		"wan_down":            ModeNotify,
		"wan_up":              ModeNotify,
		"router_reboot":       ModeNotify,
		"telemetry_gap":       ModeNotify,
		"config_drift":        ModeNotify,
		"apply_failed":        ModeNotify,
		"pause_stuck":         ModeNotify,
		"threat_hit":          ModeNotify,
		"port_scan":           ModeNotify,
		"login_failure_burst": ModeNotify,
		// M4b (spec §9): the check is opt-in, so the push is the whole point
		// of turning it on — a household who switched it on wants to hear.
		"update_available": ModeNotify,
		// M5b (spec §6.4): earlier changes that never reached the router.
		"unfinished_changes": ModeNotify,
		// M5c (spec §3.4): the router's identity.
		"router_certificate_changed":  ModeNotify,
		"router_identity_unconfirmed": ModeNotify,
		// A radio that has stopped working.
		"radio_failed": ModeNotify,
	}
	got := DefaultRouting()
	for typ, mode := range want {
		gotMode, ok := got[typ]
		if !ok {
			t.Errorf("DefaultRouting() has no %s: every alarm type the server accepts needs a default mode here", typ)
			continue
		}
		if gotMode != mode {
			t.Errorf("DefaultRouting()[%s] = %s, want %s", typ, gotMode, mode)
		}
	}
	for typ := range got {
		if _, named := want[typ]; !named {
			t.Errorf("DefaultRouting() names %s, which this test does not: name it here, and add it to the routing list in web/src/screens/Settings.tsx, or say why it is gone", typ)
		}
	}
}

func TestFormatIsPlainLanguage(t *testing.T) {
	m := Format("new_device", map[string]string{"mac": "AA:BB:CC:DD:EE:01", "hostname": "ajay-laptop",
		"vendor": "Apple, Inc.", "ip": "192.168.88.253"}, "https://aw.local:8443")
	if m.Title != "New device joined: ajay-laptop" {
		t.Fatalf("title = %q", m.Title)
	}
	if !strings.Contains(m.Body, "Apple, Inc.") || !strings.Contains(m.Body, "192.168.88.253") {
		t.Fatalf("body = %q", m.Body)
	}
	if m.Link != "https://aw.local:8443/alerts" {
		t.Fatalf("link = %q", m.Link)
	}
	if m2 := Format("wan_down", map[string]string{"interface": "ether1"}, ""); m2.Title != "Internet connection is down" {
		t.Fatalf("wan_down title = %q (no RouterOS jargon in primary copy)", m2.Title)
	}
	// apply_failed: the title must read like something a non-technical owner
	// wrote (no RouterOS jargon), and the body must repeat the router's own
	// error message verbatim so the detail is not lost.
	m3 := Format("apply_failed", map[string]string{"error": "the router was not healthy after the change: default route missing"}, "")
	if m3.Title != "A change to your router did not work" {
		t.Fatalf("apply_failed title = %q, want plain language", m3.Title)
	}
	if !strings.Contains(m3.Body, "default route missing") {
		t.Fatalf("apply_failed body = %q, want it to repeat the router's own message", m3.Body)
	}
}

// TestTheApplyFailedPushSaysOnlyWhatIsKnown: a change that did not work is
// worded by what is known of the router afterwards, the payload's outcome.
// Only a change safe mode was seen to put back says Amberwall undid it. The
// error follows the sentence, as it always has, and an outcome this build does
// not know gets the error alone. The scheduler guard's restore time is said as
// the server recorded it, in the household's own time, also when keeping the
// change failed and the restore may still be armed.
func TestTheApplyFailedPushSaysOnlyWhatIsKnown(t *testing.T) {
	const didNotWork = "A change to your router did not work"
	const said = "the router was not healthy after the change: router answers (the router did not answer)"
	const saidInBody = "The router was not healthy after the change: router answers (the router did not answer)"
	for _, c := range []struct {
		name, outcome, restoreAt string
		title, body              string
	}{
		{"put back", "put-back", "", didNotWork, "Amberwall undid it. " + saidInBody},
		{"restarted", "restarted", "", "Your router restarted during a change",
			"It may have kept part of the change. Try the change again in Amberwall to finish it. " + saidInBody},
		{"unconfirmed", "unconfirmed", "", didNotWork, "Amberwall could not confirm your router was put back. " + saidInBody},
		{"scheduled", "scheduled", "2026-11-08T21:30:00+05:30", didNotWork,
			"Your router will put it back at 21:30 by restarting with the settings it had before. " + saidInBody},
		{"scheduled with no time", "scheduled", "", didNotWork,
			"Your router will put it back by restarting with the settings it had before. " + saidInBody},
		{"unprotected", "unprotected", "", didNotWork,
			"It was made without protection, so your router keeps whatever part of it went through. " + saidInBody},
		{"not started", "not-started", "", "A change to your router could not start", "Nothing was changed. " + saidInBody},
		{"release failed", "release-failed", "", didNotWork,
			"It passed its checks, but Amberwall could not finish keeping it, so your router may undo it by itself. " + saidInBody},
		{"release failed with the restore still armed", "release-failed", "2026-11-08T21:30:00+05:30", didNotWork,
			"It passed its checks, but Amberwall could not finish keeping it, so your router may put it back at 21:30 " +
				"by restarting with the settings it had before. " + saidInBody},
		{"nothing sent", "nothing-sent", "", didNotWork, "Nothing was sent; your router failed its health check. " + saidInBody},
		{"no outcome", "", "", didNotWork, saidInBody},
	} {
		t.Run(c.name, func(t *testing.T) {
			fields := map[string]string{"outcome": c.outcome, "error": said}
			if c.restoreAt != "" {
				fields["restoreAt"] = c.restoreAt
			}
			m := Format("apply_failed", fields, "")
			if m.Title != c.title || m.Body != c.body {
				t.Errorf("push = %q / %q, want %q / %q", m.Title, m.Body, c.title, c.body)
			}
			if c.outcome != "put-back" && strings.Contains(m.Body, "undid") {
				t.Errorf("the push for %q claims an undo: %q", c.outcome, m.Body)
			}
		})
	}
}

// TestFormatConfigDriftIsPlainLanguage is Task 20: the title carries no
// RouterOS vocabulary, and the body repeats the alarm payload's count and
// summary verbatim, the same way apply_failed's body repeats the router's
// own error rather than paraphrasing it away.
func TestFormatConfigDriftIsPlainLanguage(t *testing.T) {
	m := Format("config_drift", map[string]string{"count": "2",
		"summary": "Someone added a protection rule outside Amberwall; Wi-Fi network 'Home' was edited outside Amberwall"}, "")
	if m.Title != "Someone changed your router outside Amberwall" {
		t.Fatalf("config_drift title = %q, want plain language", m.Title)
	}
	if !strings.Contains(m.Body, "2") || !strings.Contains(m.Body, "Someone added a protection rule outside Amberwall") {
		t.Fatalf("config_drift body = %q, want the count and the summary", m.Body)
	}
}

// TestDefaultRoutingIncludesConfigDrift extends the coverage table
// alongside apply_failed: config_drift defaults to notify, like every other
// alarm a household actually needs to hear about.
func TestDefaultRoutingIncludesConfigDrift(t *testing.T) {
	if d := DefaultRouting(); d["config_drift"] != ModeNotify {
		t.Errorf("DefaultRouting[config_drift] = %s, want %s", d["config_drift"], ModeNotify)
	}
}

func TestFormatTheThreeM3bAlarms(t *testing.T) {
	// Spec §7's sentences, verbatim. They are the primary copy a household
	// reads on its phone, so they are asserted character for character.
	cases := []struct {
		typ    string
		fields map[string]string
		want   string
	}{
		{"threat_hit", map[string]string{"name": "Kids iPad", "src": "192.168.88.20",
			"dst": "203.0.113.9", "dstPort": "443", "proto": "TCP",
			"feed": "feodo", "feedName": "Feodo"},
			"Kids iPad tried to reach a known malicious address (203.0.113.9, on the Feodo list) and was blocked."},
		// P27: no device, so the source address is the subject.
		{"threat_hit", map[string]string{"name": "", "src": "192.168.88.99",
			"dst": "203.0.113.9", "feedName": "Feodo"},
			"192.168.88.99 tried to reach a known malicious address (203.0.113.9, on the Feodo list) and was blocked."},
		{"port_scan", map[string]string{"name": "Kids iPad", "src": "192.168.88.20"},
			"Kids iPad is scanning other devices' ports."},
		{"login_failure_burst", map[string]string{"from": "203.0.113.9", "via": "ssh", "count": "5"},
			"Five failed logins to the router from 203.0.113.9 in ten minutes."},
	}
	for _, c := range cases {
		m := Format(c.typ, c.fields, "https://amberwall.example")
		if m.Title != c.want {
			t.Errorf("Format(%s).Title = %q, want %q", c.typ, m.Title, c.want)
		}
		if m.Link != "https://amberwall.example/alerts" {
			t.Errorf("Format(%s).Link = %q", c.typ, m.Link)
		}
	}
}

// D8 (finding 20): the burst's push named only the address, even once the
// engine could resolve that address to a device it knows. When it does, the
// phone reads the device's name — with the address beside it, so the sentence
// still says where the attempts came from (a household reading a notification
// at 3 a.m. needs the name; the address is what a router's own log shows). A
// burst from an address no device holds keeps the sentence it always had.
func TestFormatLoginBurstNamesTheDeviceWhenThePayloadHasOne(t *testing.T) {
	named := Format("login_failure_burst", map[string]string{
		"name": "Ajays-MBP", "from": "192.168.88.2", "via": "ssh", "count": "5"}, "")
	if want := "Five failed logins to the router from Ajays-MBP (192.168.88.2) in ten minutes."; named.Title != want {
		t.Errorf("the named burst's title = %q, want %q", named.Title, want)
	}
	bare := Format("login_failure_burst", map[string]string{
		"from": "203.0.113.9", "via": "ssh", "count": "5"}, "")
	if want := "Five failed logins to the router from 203.0.113.9 in ten minutes."; bare.Title != want {
		t.Errorf("the unnamed burst's title = %q, want %q", bare.Title, want)
	}
}

func TestTheThreeM3bAlarmsNotifyByDefault(t *testing.T) {
	r := DefaultRouting()
	for _, typ := range []string{"threat_hit", "port_scan", "login_failure_burst"} {
		if r[typ] != ModeNotify {
			t.Errorf("DefaultRouting()[%q] = %q, want %q", typ, r[typ], ModeNotify)
		}
	}
}

// M3c (P15): telemetry_gap has a REST half and a syslog half, told apart by
// the payload's source, and the phone must read the right sentence for each.
func TestFormatTelemetryGapBySource(t *testing.T) {
	rest := Format("telemetry_gap", map[string]string{"lastPollAt": "2026-09-10T10:00:00Z"}, "")
	if rest.Title != "Lost contact with the router" {
		t.Fatalf("the REST half's title = %q", rest.Title)
	}
	syslog := Format("telemetry_gap", map[string]string{"source": "syslog", "lastLineAt": "2026-09-10T10:00:00Z"}, "")
	if syslog.Title != "The router has stopped sending its log" {
		t.Fatalf("the syslog half's title = %q", syslog.Title)
	}
	if syslog.Body != "Amberwall has not received a line from the router's log for more than 15 minutes, while the router itself is still answering." {
		t.Fatalf("the syslog half's body = %q", syslog.Body)
	}
}

// A radio that has stopped working pushes by default, as the router's other
// alerts do. The title names the band as a household reads it, and the body
// says what that means for their Wi-Fi, with the router's reason when it gave
// one. Without a case in Format the push would carry the raw type as its
// title and nothing else.
func TestAFailedRadioNotifiesInPlainLanguage(t *testing.T) {
	if got := DefaultRouting()["radio_failed"]; got != ModeNotify {
		t.Errorf("DefaultRouting[radio_failed] = %s, want %s", got, ModeNotify)
	}
	m := Format("radio_failed", map[string]string{"radio": "wifi1", "band": "5g", "reason": "no available channels"},
		"https://aw.local:8443")
	if want := "The 5 GHz radio has stopped working"; m.Title != want {
		t.Errorf("title = %q, want %q", m.Title, want)
	}
	if want := "Your Wi-Fi is off the air on 5 GHz. The router says: no available channels."; m.Body != want {
		t.Errorf("body = %q, want %q", m.Body, want)
	}
	n := Format("radio_failed", map[string]string{"radio": "wifi2", "band": "2g", "reason": ""}, "")
	if n.Title != "The 2.4 GHz radio has stopped working" || n.Body != "Your Wi-Fi is off the air on 2.4 GHz." {
		t.Errorf("with no reason the push reads %q / %q, want the band's two sentences alone", n.Title, n.Body)
	}
}

// TestUpdateAvailableProducesANotificationMessage is the test that catches the
// switch omission (spec §9's warning): update_available raises through the
// engine whether or not notify.go knows about it, and a thirteenth kind with
// no case in Format's switch notifies nobody with anything worth reading — the
// default branch would push the raw type as the title and an empty body. The
// message also carries the product's promise: Amberwall says a newer version
// exists and does not install it.
func TestUpdateAvailableProducesANotificationMessage(t *testing.T) {
	m := Format("update_available", map[string]string{
		"installed": "7.24.1", "latest": "7.25", "channel": "stable"}, "https://amberwall.example")
	if want := "A newer RouterOS is available for your router: 7.25 (you have 7.24.1)."; m.Title != want {
		t.Errorf("title = %q, want %q", m.Title, want)
	}
	if want := "Amberwall does not install updates."; m.Body != want {
		t.Errorf("body = %q, want %q", m.Body, want)
	}
	if got := DefaultRouting()["update_available"]; got != ModeNotify {
		t.Errorf("update_available routes as %s, want notify: the check is opt-in, so the push is the point", got)
	}
}

// M4a sweep (decision 5, fix round 1): pause_stuck must reach a phone, because
// the state it reports is one a household cannot see any other way — the device
// is simply off the internet. An alarm type missing from DefaultRouting is
// never sent at all, and Format's default branch would push the raw type as the
// title. A push has no bold subject in front of it the way the Alerts row does,
// so the title has to name the subject itself.
func TestPauseStuckNotifiesAndReadsAsPlainLanguage(t *testing.T) {
	if got := DefaultRouting()["pause_stuck"]; got != ModeNotify {
		t.Errorf("DefaultRouting[pause_stuck] = %s, want %s", got, ModeNotify)
	}
	m := Format("pause_stuck", map[string]string{"kind": "device", "key": "kids-ipad",
		"name": "Kids iPad", "write": "clear", "error": "context canceled"}, "https://aw.local:8443")
	if m.Title != "Kids iPad has a stuck pause" {
		t.Errorf("title = %q, want the subject's own name: a phone has nothing else to "+
			"say which device is stuck", m.Title)
	}
	if !strings.Contains(m.Body, "press Resume") {
		t.Errorf("body = %q, want the one thing the household can do about it", m.Body)
	}
	if strings.Contains(m.Title, "_") || strings.Contains(m.Body, "context canceled") {
		t.Errorf("the push carried the raw type or the raw error: %q / %q", m.Title, m.Body)
	}
	// The key is the manager's fallback when nothing could resolve a display
	// name; the sentence still has to read as one.
	k := Format("pause_stuck", map[string]string{"kind": "rule", "key": "no-tiktok-kids"}, "")
	if k.Title != "no-tiktok-kids has a stuck pause" {
		t.Errorf("title without a resolved name = %q, want the key standing in", k.Title)
	}
}

// M5b (spec §6.4): unfinished_changes pushes by default, and reads as the
// spec's title, with the count and the first three changes in the review's
// words, the way config_drift's body does. Without a case in Format the push
// would carry the raw type as its title and nothing else.
func TestUnfinishedChangesNotifiesInPlainLanguage(t *testing.T) {
	if got := DefaultRouting()["unfinished_changes"]; got != ModeNotify {
		t.Errorf("DefaultRouting[unfinished_changes] = %s, want %s", got, ModeNotify)
	}
	m := Format("unfinished_changes", map[string]string{"count": "4",
		"summary": "Change block unwanted Internet traffic rule: turn on; " +
			"Change protection rule 'No TikTok for kids': time → at any time; " +
			"Change Wi-Fi network 'MyHome': tx-power → automatic power"}, "https://aw.local:8443")
	if want := "Some earlier changes didn't fully reach the router"; m.Title != want {
		t.Errorf("title = %q, want %q", m.Title, want)
	}
	if want := "4 change(s): Change block unwanted Internet traffic rule: turn on; " +
		"Change protection rule 'No TikTok for kids': time → at any time; " +
		"Change Wi-Fi network 'MyHome': tx-power → automatic power"; m.Body != want {
		t.Errorf("body = %q, want %q", m.Body, want)
	}
}

// M5c (spec §3.3, §3.4): both router trust alarms push by default. The
// certificate Amberwall now trusts reads as §3.3's "Confirmed" sentence,
// whole, as its title. The identity alarm has a title of its own, and its
// body is the cause's sentence from §3.3, word for word. A cause this build
// does not know gets the title and no body, never the raw cause. A refused
// password has a title of its own: the router is there, and only Amberwall's
// sign-in fails.
func TestTheRouterTrustAlarmsNotifyInPlainLanguage(t *testing.T) {
	for _, typ := range []string{"router_certificate_changed", "router_identity_unconfirmed"} {
		if got := DefaultRouting()[typ]; got != ModeNotify {
			t.Errorf("DefaultRouting[%s] = %s, want %s", typ, got, ModeNotify)
		}
	}
	fp := strings.Repeat("b", 64)
	m := Format("router_certificate_changed", map[string]string{"previous": strings.Repeat("a", 64),
		"current": fp, "certificate": "aw-rest", "confirmedBy": "ssh"}, "https://aw.local:8443")
	if want := "Your router started using a new web certificate, and confirmed it over its secure connection. " +
		"Amberwall now trusts the new one."; m.Title != want || m.Body != "" {
		t.Errorf("router_certificate_changed = %q / %q, want %q and no body", m.Title, m.Body, want)
	}
	const title = "Amberwall couldn't confirm your router's identity"
	causes := []struct{ cause, title, body string }{
		{"disagrees", title, "Your router says it is using a different certificate from the one Amberwall was shown. " +
			"Something on your network may be answering in its place. Amberwall has stopped sending anything " +
			"to it. Check again once your network is back to normal."},
		{"hostkey_changed", title, "Your router's identity changed completely, as if it was reset or replaced."},
		{"auth_refused", title, "The router no longer accepts Amberwall's key."},
		{"password_refused", "Amberwall can't sign in to your router", "The router no longer accepts Amberwall's " +
			"password, though it still accepts its key. Someone may have changed the password of the amberwall " +
			"account on the router."},
		{"ssh_unreachable", title, "Amberwall couldn't reach the router's secure shell to check. If someone switched it " +
			"off, switch it back on and press Check again."},
		{"answer_unreadable", title, "The router's answer couldn't be read. Press Check again."},
		{"env_configured", title, "This router's connection is set in the server's environment, so Amberwall can't " +
			"check it. Update AW_ROUTER_FINGERPRINT."},
	}
	for _, c := range causes {
		m := Format("router_identity_unconfirmed", map[string]string{"cause": c.cause, "presented": fp,
			"pinned": strings.Repeat("a", 64), "host": "192.0.2.1"}, "")
		if m.Title != c.title || m.Body != c.body {
			t.Errorf("cause %s = %q / %q, want %q / %q", c.cause, m.Title, m.Body, c.title, c.body)
		}
	}
	m = Format("router_identity_unconfirmed", map[string]string{"cause": "some_future_cause", "presented": fp}, "")
	if m.Title != title || m.Body != "" {
		t.Errorf("an unknown cause = %q / %q, want the title and no body", m.Title, m.Body)
	}
}

// TestRoutedAnswersAsDispatchSends: the push dispatcher asks Routed before it
// counts a push (launch-safety spec S2), so that a type no channel takes
// spends none of the pushes. Routed says yes when Dispatch sends the type
// somewhere, and only then.
func TestRoutedAnswersAsDispatchSends(t *testing.T) {
	phone := Channel{ID: 1, Name: "phone", URL: "ntfy://ntfy.sh/phone"}
	tablet := Channel{ID: 2, Name: "tablet", URL: "ntfy://ntfy.sh/tablet",
		Routing: map[string]Mode{"new_device": ModeMute, "device_online": ModeNotify}}
	for i, c := range []struct {
		chs       []Channel
		alarmType string
		want      bool
	}{
		{nil, "new_device", false},                        // no channel at all
		{[]Channel{phone}, "new_device", true},            // notify by default
		{[]Channel{phone}, "device_online", false},        // an alarm only, by default
		{[]Channel{phone}, "a_type_from_later", true},     // a type with no default is loud
		{[]Channel{tablet}, "new_device", false},          // the channel's own routing comes first
		{[]Channel{tablet}, "device_online", true},        // and the other way
		{[]Channel{tablet, phone}, "new_device", true},    // one channel is enough
		{[]Channel{phone, tablet}, "device_online", true}, // first or not
	} {
		f := &fakeSender{}
		r := NewRouter(f)
		r.SetChannels(c.chs)
		if got := r.Routed(c.alarmType); got != c.want {
			t.Errorf("case %d: Routed(%q) = %v, want %v", i, c.alarmType, got, c.want)
		}
		if errs := r.Dispatch(context.Background(), Message{AlarmType: c.alarmType, Title: "t"}); len(errs) != 0 {
			t.Fatalf("case %d: errs = %v", i, errs)
		}
		if sent := len(f.sends) > 0; sent != c.want {
			t.Errorf("case %d: Dispatch(%q) sent = %v, want %v", i, c.alarmType, sent, c.want)
		}
	}
}
