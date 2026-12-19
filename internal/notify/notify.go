// Package notify delivers alarms to user-configured channels (shoutrrr URLs)
// with per-alarm-type routing (master §11; M1 design D3). Routing decisions
// live here, not in the shoutrrr library.
package notify

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// Mode says what a channel does with an alarm type.
type Mode string

// Routing modes.
const (
	ModeNotify    Mode = "notify"
	ModeAlarmOnly Mode = "alarm_only"
	ModeMute      Mode = "mute"
)

// Channel is one notification destination. URL is a shoutrrr URL and is a
// secret (tokens); the store keeps the channel list encrypted.
type Channel struct {
	ID      int64           `json:"id"`
	Name    string          `json:"name"`
	URL     string          `json:"url"`
	Routing map[string]Mode `json:"routing,omitempty"`
}

// Message is one rendered notification.
type Message struct {
	AlarmType string
	Title     string
	Body      string
	Link      string
}

// Sender delivers one message to one service URL.
type Sender interface {
	Send(ctx context.Context, serviceURL string, m Message) error
}

// DefaultRouting is the master §8.6 default column and the canonical set of
// alarm types: the M1 set it started with, plus every type a later milestone
// has added. The API's accepted set for channel routing is derived from its
// keys.
func DefaultRouting() map[string]Mode {
	return map[string]Mode{
		"new_device":     ModeNotify,
		"device_online":  ModeAlarmOnly,
		"device_offline": ModeAlarmOnly,
		"wan_down":       ModeNotify,
		"wan_up":         ModeNotify,
		"router_reboot":  ModeNotify,
		"telemetry_gap":  ModeNotify,
		"apply_failed":   ModeNotify,
		"config_drift":   ModeNotify,
		// M4a sweep (decision 5): a stuck pause is invisible on every screen
		// except Alerts — the device is simply off the internet — so it pushes.
		"pause_stuck": ModeNotify,
		// M3b (spec §7): an outbound threat hit, a scan of other devices and a
		// burst of failed sign-ins to the router raise these three. A bypass
		// attempt raises nothing at all (engine/threat_alarms.go), which is why
		// it has no row here, and an inbound hit is counted rather than pushed.
		// The Settings routing list carries all three, so a household can mute
		// them or send them to a different phone.
		"threat_hit":          ModeNotify,
		"port_scan":           ModeNotify,
		"login_failure_burst": ModeNotify,
		// M4b (spec §9): the check is opt-in, so the push is the whole point
		// of turning it on — a household who switched it on wants to hear.
		"update_available": ModeNotify,
		// M5b (spec §6.4): earlier changes that never reached the router.
		// Finishing them is the household's click, so they need to hear.
		"unfinished_changes": ModeNotify,
		// M5c (spec §3.4): the router's identity. A certificate Amberwall
		// now trusts on the router's word, and one it could not confirm,
		// which may mean something else is answering in the router's place.
		"router_certificate_changed":  ModeNotify,
		"router_identity_unconfirmed": ModeNotify,
		// A radio that has stopped working takes the Wi-Fi off the air on its
		// band, so it pushes, as the router's other alerts do.
		"radio_failed": ModeNotify,
	}
}

// trustCauseSentences is M5c spec §3.3's sentence for each cause of
// router_identity_unconfirmed, word for word. web/src/format.ts carries the
// same sentences (trustCauseSentence), so a phone and the Alerts row say the
// same thing.
var trustCauseSentences = map[string]string{
	"disagrees": "Your router says it is using a different certificate from the one Amberwall was shown. " +
		"Something on your network may be answering in its place. Amberwall has stopped sending anything to it. " +
		"Check again once your network is back to normal.",
	"hostkey_changed": "Your router's identity changed completely, as if it was reset or replaced.",
	"auth_refused":    "The router no longer accepts Amberwall's key.",
	"password_refused": "The router no longer accepts Amberwall's password, though it still accepts its key. " +
		"Someone may have changed the password of the amberwall account on the router.",
	"ssh_unreachable": "Amberwall couldn't reach the router's secure shell to check. " +
		"If someone switched it off, switch it back on and press Check again.",
	"answer_unreadable": "The router's answer couldn't be read. Press Check again.",
	"env_configured": "This router's connection is set in the server's environment, so Amberwall can't check it. " +
		"Update AW_ROUTER_FINGERPRINT.",
}

// bandWords is each radio band as a household reads it, as
// intent.BandWords says: notify imports nothing of Amberwall's own.
var bandWords = map[string]string{"2g": "2.4 GHz", "5g": "5 GHz"}

// Format renders an alarm into plain language (no RouterOS jargon in primary
// copy). fields comes from the alarm payload; baseURL builds the deep link.
func Format(alarmType string, fields map[string]string, baseURL string) Message {
	name := fields["name"]
	if name == "" {
		name = fields["hostname"]
	}
	if name == "" {
		name = fields["mac"]
	}
	var title, body string
	switch alarmType {
	case "new_device":
		title = "New device joined: " + name
		var parts []string
		if v := fields["vendor"]; v != "" {
			parts = append(parts, v)
		}
		if v := fields["ip"]; v != "" {
			parts = append(parts, v)
		}
		if v := fields["mac"]; v != "" {
			parts = append(parts, v)
		}
		body = strings.Join(parts, " · ")
	case "device_online":
		title = name + " is back online"
	case "device_offline":
		title = name + " went offline"
	case "wan_down":
		title = "Internet connection is down"
		body = "The router's internet link (" + fields["interface"] + ") stopped working."
	case "wan_up":
		title = "Internet connection restored"
	case "router_reboot":
		title = "Router rebooted"
		body = "The router restarted; Amberwall reconnected and is watching it again."
	case "telemetry_gap":
		// One alarm type, two sources (M3c, P15): the router answered REST
		// but stopped forwarding its log, or Amberwall lost the router
		// entirely. The payload says which.
		if fields["source"] == "syslog" {
			title = "The router has stopped sending its log"
			body = "Amberwall has not received a line from the router's log for more than 15 minutes, while the router itself is still answering."
		} else {
			title = "Lost contact with the router"
			body = "Amberwall could not reach the router for more than 2 minutes."
		}
	case "apply_failed":
		title, body = applyFailedWords(fields)
	case "config_drift":
		title = "Someone changed your router outside Amberwall"
		body = fields["count"] + " change(s): " + fields["summary"]
	case "unfinished_changes":
		// M5b (spec §6.4): the summary is the first three leftovers in the
		// review's own words, and count is all of them.
		title = "Some earlier changes didn't fully reach the router"
		body = fields["count"] + " change(s): " + fields["summary"]
	case "router_certificate_changed":
		// M5c (spec §3.3, "Confirmed"): the whole sentence is the title, as
		// threat_hit's is. It says what changed, who vouched for it and what
		// Amberwall did. The fingerprints stay in the payload.
		title = "Your router started using a new web certificate, and confirmed it over its secure connection. " +
			"Amberwall now trusts the new one."
	case "router_identity_unconfirmed":
		// M5c (spec §3.3): the cause's own sentence is the body. A cause this
		// build does not know gets the title alone.
		title = "Amberwall couldn't confirm your router's identity"
		if fields["cause"] == "password_refused" {
			// The router is there, and only Amberwall's sign-in fails.
			title = "Amberwall can't sign in to your router"
		}
		body = trustCauseSentences[fields["cause"]]
	case "pause_stuck":
		// A push has no bold subject in front of it the way the Alerts row
		// does (Alerts.tsx renders payload.name first), so the sentence names
		// the subject itself — the same split the M3b alarms make. "name" is
		// the manager's resolved display name; "key" is what it falls back to
		// when nothing could give the subject a name, and is never empty. The
		// stored error is deliberately left out: it is a store or context
		// failure and says nothing a household can act on.
		who := fields["name"]
		if who == "" {
			who = fields["key"]
		}
		title = who + " has a stuck pause"
		body = "Amberwall could not tidy up after a pause that failed. Open it " +
			"in Amberwall and press Resume — until then it may still be blocked."
	case "threat_hit":
		// Spec §7's sentence, whole, as the title: it names the device, what
		// it tried to reach and which list said so, and a household reading a
		// push notification reads the title.
		who := name
		if who == "" {
			// Decision P27: an outbound hit from an address no device owns.
			who = fields["src"]
		}
		title = fmt.Sprintf("%s tried to reach a known malicious address (%s, on the %s list) and was blocked.",
			who, fields["dst"], fields["feedName"])
	case "port_scan":
		who := name
		if who == "" {
			who = fields["src"]
		}
		title = who + " is scanning other devices' ports."
	case "login_failure_burst":
		// "Five" is a literal because the alarm is raised on exactly the
		// fifth failure and the window is cleared there (decision P10); the
		// payload carries the count for anything that wants the number.
		//
		// D8 (finding 20): the engine resolves the source address to a device
		// when one held it and puts that device's name in the payload, so the
		// push names it. The address stays in brackets: a household reads the
		// name, and the router's own log speaks the address.
		if name != "" {
			title = fmt.Sprintf("Five failed logins to the router from %s (%s) in ten minutes.", name, fields["from"])
		} else {
			title = fmt.Sprintf("Five failed logins to the router from %s in ten minutes.", fields["from"])
		}
	case "update_available":
		// M4b (spec §9). The promise is the message's own second sentence,
		// not a settings footnote: the alarm says a newer RouterOS exists
		// and that Amberwall does not install it — upgrading stays the
		// household's deliberate act.
		title = fmt.Sprintf("A newer RouterOS is available for your router: %s (you have %s).", fields["latest"], fields["installed"])
		body = "Amberwall does not install updates."
	case "radio_failed":
		// The band as a household reads it, what that means for their Wi-Fi,
		// and the router's own reason when it gave one. web/src/format.ts's
		// radioFailedLine says the same sentences on the Router screen and
		// the Alerts row.
		band := bandWords[fields["band"]]
		title = "The " + band + " radio has stopped working"
		body = "Your Wi-Fi is off the air on " + band + "."
		if reason := fields["reason"]; reason != "" {
			body += " The router says: " + reason + "."
		}
	default:
		title = alarmType
	}
	link := ""
	if baseURL != "" {
		link = strings.TrimRight(baseURL, "/") + "/alerts"
	}
	return Message{AlarmType: alarmType, Title: title, Body: body, Link: link}
}

// applyFailedWords is the push for a change that did not work, worded by what
// is known of the router afterwards: the payload's outcome. Only a change safe
// mode was seen to put back says Amberwall undid it. The error follows the
// sentence, as it always has, and an outcome this build does not know gets the
// error alone. The scheduler guard's restore time is said in the zone the
// server recorded it in, the household's own, both when the change failed and
// when keeping it did, since the restore may still be armed then.
func applyFailedWords(fields map[string]string) (title, body string) {
	title = "A change to your router did not work"
	var said string
	switch fields["outcome"] {
	case "put-back":
		said = "Amberwall undid it."
	case "restarted":
		title = "Your router restarted during a change"
		said = "It may have kept part of the change. Try the change again in Amberwall to finish it."
	case "unconfirmed":
		said = "Amberwall could not confirm your router was put back."
	case "scheduled":
		at := ""
		if t, err := time.Parse(time.RFC3339, fields["restoreAt"]); err == nil {
			at = " at " + t.Format("15:04")
		}
		said = "Your router will put it back" + at + " by restarting with the settings it had before."
	case "unprotected":
		said = "It was made without protection, so your router keeps whatever part of it went through."
	case "not-started":
		title = "A change to your router could not start"
		said = "Nothing was changed."
	case "nothing-sent":
		said = "Nothing was sent; your router failed its health check."
	case "release-failed":
		said = "It passed its checks, but Amberwall could not finish keeping it, so your router may undo it by itself."
		if t, err := time.Parse(time.RFC3339, fields["restoreAt"]); err == nil {
			said = "It passed its checks, but Amberwall could not finish keeping it, so your router may put it back at " +
				t.Format("15:04") + " by restarting with the settings it had before."
		}
	}
	return title, strings.TrimSpace(said + " " + capitalFirst(fields["error"]))
}

// capitalFirst upper-cases the first rune of s: an error from below starts in
// lower case, and the push puts it after a full stop (P10, bench 2).
func capitalFirst(s string) string {
	if s == "" {
		return ""
	}
	r, n := utf8.DecodeRuneInString(s)
	return string(unicode.ToUpper(r)) + s[n:]
}

// minFragmentLen is the shortest userinfo/path fragment redactionNeedles
// will treat as secret-shaped (scoped re-review follow-up to I2). Below it
// sit fixed scheme words a shoutrrr URL routinely carries -- "hook",
// "https", "token" -- which must never become needles, or they mangle an
// unrelated, non-secret hostname that happens to share a prefix (a bare
// "hook" needle turns "hooks.slack.com" into "<redacted>s.slack.com").
const minFragmentLen = 6

// splitFragments splits s on "-" and ":" -- the delimiters shoutrrr is
// known to rewrite a multi-part secret across (Slack's userinfo password is
// "T0-B0-X0", joined by hyphens; shoutrrr's slack service turns that into a
// slash-joined REST path, so the whole hyphenated string is never a
// substring of the real request) -- and returns the fragments at least
// minFragmentLen long. A value with no delimiter degenerates to one
// fragment (the whole value), so this also covers an undelimited token.
func splitFragments(s string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == '-' || r == ':' }) {
		if len(part) >= minFragmentLen {
			out = append(out, part)
		}
	}
	return out
}

// redactionNeedles returns every substring derived from a channel URL that
// must never survive into an error message returned to a caller or written
// to the event log (I2, whole-branch review). A channel URL is secret by
// design (Task 8: the API never returns it), but the underlying transport
// error embeds pieces of it verbatim -- and shoutrrr's own services rewrite
// some pieces before making the real request (the generic service consumes
// the "template" query parameter as configuration rather than forwarding
// it; the slack service turns a hyphen-joined userinfo secret into
// slash-joined REST path segments), so the real request is not always a
// byte-for-byte match of the channel URL. Redacting the individual
// secret-bearing pieces (host, host+path, userinfo/path fragments, each
// query value) is robust to that rewriting in a way that matching only the
// URL as a whole is not.
func redactionNeedles(chURL string) []string {
	needles := []string{chURL}
	u, err := url.Parse(chURL)
	if err != nil {
		return needles
	}
	// shoutrrr's "<wrapper>+<realscheme>://…" convention (e.g.
	// "generic+http://…"): the real outbound request goes out under the
	// scheme after the last "+", so that literal variant is worth trying
	// too, for services that forward the query string unchanged.
	if i := strings.LastIndex(u.Scheme, "+"); i >= 0 {
		needles = append(needles, u.Scheme[i+1:]+strings.TrimPrefix(chURL, u.Scheme))
	}
	if u.Host != "" {
		needles = append(needles, u.Host) // dial errors report the bare host alone
		if u.Path != "" {
			needles = append(needles, u.Host+u.Path)
		}
	}
	if u.User != nil {
		needles = append(needles, splitFragments(u.User.Username())...)
		if pw, ok := u.User.Password(); ok {
			needles = append(needles, splitFragments(pw)...)
		}
	}
	// A path-embedded secret (e.g. ntfy's topic) is already covered by the
	// host+path needle above when the request URL isn't rewritten, but a
	// per-segment needle is robust to a service prepending/appending its
	// own path elements around it.
	//
	// Each path segment and query value goes in decoded and encoded
	// (launch-safety spec S5). A service that rebuilds the request URL
	// writes them encoded: shoutrrr's generic service sends a token given
	// as "abc%2Bdef%2Fghi" out as just that, and the decoded "abc+def/ghi"
	// never matches it.
	for _, seg := range strings.Split(u.Path, "/") {
		if len(seg) >= minFragmentLen {
			needles = append(needles, seg, url.PathEscape(seg))
		}
	}
	// Each path segment as written too, for a service that forwards it
	// unchanged: PathEscape writes an escape upper-case, so a segment written
	// with "%3b" matches neither form above (final review, M5).
	for _, seg := range strings.Split(u.EscapedPath(), "/") {
		if len(seg) >= minFragmentLen {
			needles = append(needles, seg)
		}
	}
	// The query string as written, for a service that forwards it unchanged.
	// With no query it is "", which sanitizeSendError skips.
	needles = append(needles, u.RawQuery)
	for _, vs := range u.Query() {
		for _, v := range vs {
			if v != "" {
				needles = append(needles, v, url.QueryEscape(v))
			}
		}
	}
	// Longest-first: a shorter needle contained within a longer one (e.g.
	// the bare host inside host+path) must not be applied first, or it
	// consumes part of the text the longer needle needs and the longer
	// needle can never match again. This is exactly how an ntfy topic
	// leaked past the original append-order needle list: the host needle
	// redacted "ntfy.sh" before the host+path needle "ntfy.sh/<topic>" got
	// a turn, leaving "<redacted>/<topic>" in the error.
	sort.SliceStable(needles, func(i, j int) bool { return len(needles[i]) > len(needles[j]) })
	return needles
}

// sanitizeSendError scrubs chURL (and the pieces redactionNeedles derives
// from it) out of err's message. Returns nil for a nil err so callers can
// use it unconditionally.
func sanitizeSendError(chURL string, err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	for _, n := range redactionNeedles(chURL) {
		if n == "" {
			continue
		}
		msg = strings.ReplaceAll(msg, n, "<redacted>")
	}
	return errors.New(msg)
}

// Router fans a message out to every channel whose routing says notify.
type Router struct {
	mu       sync.RWMutex
	sender   Sender
	channels []Channel
}

// NewRouter builds a Router over a Sender.
func NewRouter(s Sender) *Router { return &Router{sender: s} }

// SetChannels replaces the channel list (called on CRUD).
func (r *Router) SetChannels(chs []Channel) {
	cp := make([]Channel, len(chs))
	copy(cp, chs)
	r.mu.Lock()
	r.channels = cp
	r.mu.Unlock()
}

// Channels returns a copy of the channel list.
func (r *Router) Channels() []Channel {
	r.mu.RLock()
	defer r.mu.RUnlock()
	cp := make([]Channel, len(r.channels))
	copy(cp, r.channels)
	return cp
}

// Dispatch sends m to every channel routed to notify for m.AlarmType.
func (r *Router) Dispatch(ctx context.Context, m Message) []error {
	r.mu.RLock()
	chs := make([]Channel, len(r.channels))
	copy(chs, r.channels)
	s := r.sender
	r.mu.RUnlock()
	defaults := DefaultRouting()
	var errs []error
	for _, ch := range chs {
		if modeOf(ch, m.AlarmType, defaults) != ModeNotify {
			continue
		}
		if err := s.Send(ctx, ch.URL, m); err != nil {
			errs = append(errs, fmt.Errorf("channel %s: %w", ch.Name, sanitizeSendError(ch.URL, err)))
		}
	}
	return errs
}

// Routed reports whether Dispatch would send a message of alarmType to any
// channel. The push dispatcher asks it before it counts a push.
func (r *Router) Routed(alarmType string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	defaults := DefaultRouting()
	for _, ch := range r.channels {
		if modeOf(ch, alarmType, defaults) == ModeNotify {
			return true
		}
	}
	return false
}

// modeOf is what ch does with alarmType: the channel's own routing, else the
// default routing, else notify.
func modeOf(ch Channel, alarmType string, defaults map[string]Mode) Mode {
	mode, ok := ch.Routing[alarmType]
	if !ok {
		mode = defaults[alarmType]
	}
	if mode == "" {
		mode = ModeNotify // unknown future types default loud
	}
	return mode
}

// Test sends a test message to one channel (the Settings "send test" button).
func (r *Router) Test(ctx context.Context, ch Channel) error {
	r.mu.RLock()
	s := r.sender
	r.mu.RUnlock()
	err := s.Send(ctx, ch.URL, Message{AlarmType: "test",
		Title: "Amberwall test notification", Body: "Channel " + ch.Name + " works."})
	return sanitizeSendError(ch.URL, err)
}
