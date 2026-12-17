package collect

import (
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Line formats are confirmed against real RouterOS 7.24.1 output (spike S7,
// bench hAP ax3; the samples live in syslog_test.go). Every regex that was
// guessed rather than captured turned out to match nothing real, so no pattern
// here may be changed without a captured line to justify it.
var (
	// bsdHeader matches "<PRI>MMM dd HH:MM:SS host " — RouterOS emits this once
	// remote-log-format=syslog is set (which is what the renderer sets).
	bsdHeader = regexp.MustCompile(`^<(\d{1,3})>([A-Z][a-z]{2}) {1,2}(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) (\S+) `)

	// accountLogin / accountLogout / accountFailure: the account topic. The
	// login form is the exact payload captured with recvfrom during spike S7.
	accountLogin   = regexp.MustCompile(`^user (\S+) logged in from (\S+) via (\S+)$`)
	accountLogout  = regexp.MustCompile(`^user (\S+) logged out from (\S+) via (\S+)$`)
	accountFailure = regexp.MustCompile(`^login failure for user (\S+) from (\S+) via (\S+)$`)

	// systemStarted: the system topic's reboot markers.
	systemStarted = regexp.MustCompile(`^(system started|router rebooted)$`)

	// accountVia is what an account line's "via" must look like to be kept:
	// a short service name, such as ssh, winbox or web (launch-safety spec
	// S2).
	accountVia = regexp.MustCompile(`^[a-z0-9-]{1,16}$`)
)

// The field checks' limits (launch-safety spec S2): an account line's user
// name is cut to maxUser characters, and a DNS line that names something
// longer than maxDNSName characters carries no lookup.
const (
	maxUser    = 64
	maxDNSName = 253
)

// Classify returns the syslog topic Amberwall parses ("account", "system",
// "dns" or "firewall") and the timeline event it maps to. Everything else
// returns "", "" and is stored raw for M3's remaining parsers (design D3).
func Classify(msg string) (class, event string) {
	switch {
	case accountLogin.MatchString(msg):
		return "account", "router_login"
	case accountLogout.MatchString(msg):
		return "account", "router_logout"
	case accountFailure.MatchString(msg):
		return "account", "router_login_failure"
	case systemStarted.MatchString(msg):
		return "system", "router_started"
	case dnsQuery.MatchString(msg), dnsDone.MatchString(msg):
		// No event: a lookup is a row in its own table, not a timeline entry.
		// The class is what tells processSyslog this line has an owner.
		return "dns", ""
	case firewallLog.MatchString(msg):
		// No event: a blocked connection is a row in its own table, not a
		// timeline entry. The class is what tells processSyslog this line has
		// an owner.
		return "firewall", ""
	}
	return "", ""
}

// ParseSyslog decodes one datagram or stream line. It accepts BSD framing,
// CEF framing (RouterOS ≥ 7.18) and a bare message with neither. Every line
// is dated now, the moment it arrived: the header's time is never read, so
// a router in another time zone, a wrong clock or a forged header can't move
// a line in time (launch-safety spec S2).
func ParseSyslog(raw string, now time.Time) (SyslogLine, bool) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "\x00")
	if raw == "" {
		return SyslogLine{}, false
	}
	line := SyslogLine{At: now, Message: raw}
	if strings.HasPrefix(raw, "CEF:") {
		return parseCEF(raw, now)
	}
	if m := bsdHeader.FindStringSubmatch(raw); m != nil {
		pri, _ := strconv.Atoi(m[1])
		// RFC 3164 caps PRI at facility 23 * 8 + severity 7 = 191; the regex
		// allows up to 3 digits (so it can accept every real PRI), but a
		// higher value is not a real PRI at all — decoding it anyway produces
		// a nonsense facility/severity (fix round 1, item 5). Treat the whole
		// line as if the header never matched: kept verbatim as the message,
		// like any other bare line.
		if pri <= 191 {
			line.Facility, line.Severity = pri/8, pri%8
			line.Host = m[7]
			line.Message = raw[len(m[0]):]
		}
	}
	fill(&line)
	return line, true
}

// parseCEF decodes "CEF:0|vendor|product|version|signature|name|severity|ext".
// RouterOS ≥ 7.18 can emit this; it has not yet been captured from real
// hardware (the Task 24 bench runbook records a sample), so the structure is
// parsed conservatively and the payload is kept verbatim.
func parseCEF(raw string, now time.Time) (SyslogLine, bool) {
	parts := strings.SplitN(raw, "|", 8)
	if len(parts) < 7 {
		return SyslogLine{At: now, Message: raw}, true
	}
	line := SyslogLine{At: now, Host: parts[2], Message: parts[5]}
	line.Severity, _ = strconv.Atoi(parts[6])
	fill(&line)
	return line, true
}

// fill classifies the message and pulls out the account fields, with the
// field checks of launch-safety spec S2: anyone on the LAN can send a line as
// the router, so nothing it says is kept unchecked.
func fill(line *SyslogLine) {
	line.Class, line.Event = Classify(line.Message)
	if line.Class == "dns" {
		if obs, ok := ParseDNSLine(line.Message); ok && len(obs.Name) <= maxDNSName {
			line.DNS = &obs
		}
	}
	if line.Class == "firewall" {
		if obs, ok := ParseFirewallLine(line.Message); ok {
			line.Firewall = &obs
		}
	}
	for _, re := range []*regexp.Regexp{accountLogin, accountLogout, accountFailure} {
		if m := re.FindStringSubmatch(line.Message); m != nil {
			line.User, line.From, line.Service = cutUser(m[1]), checkedFrom(m[2]), checkedVia(m[3])
			return
		}
	}
}

// cutUser cuts a user name to maxUser characters.
func cutUser(user string) string {
	if utf8.RuneCountInString(user) <= maxUser {
		return user
	}
	return string([]rune(user)[:maxUser])
}

// checkedFrom keeps an account line's "from" when it is an address or a MAC
// address. Anything else is "", and no login-failure burst counts it.
func checkedFrom(from string) string {
	if _, err := netip.ParseAddr(from); err == nil {
		return from
	}
	if _, err := net.ParseMAC(from); err == nil {
		return from
	}
	return ""
}

// checkedVia keeps an account line's "via" when it matches accountVia, and
// is "" otherwise.
func checkedVia(via string) string {
	if accountVia.MatchString(via) {
		return via
	}
	return ""
}
