package collect

import (
	"regexp"
	"strconv"
	"strings"
)

// The three shapes RouterOS 7.24.1 was captured emitting on the dns topic
// (spike S7; the samples are in internal/spike/syslog_test.go). These
// patterns are the spike's own, with the query id captured — no pattern here
// may be changed without a captured line to justify it, because every regex
// in this file that was guessed rather than captured turned out to match
// nothing real.
var (
	// dnsQuery matches both request forms: a client's, which names the
	// address it came from, and the router's own, which does not. Group 1 is
	// the client address (empty for a local query), 2 the id, 3 the name with
	// its trailing dot removed, 4 the record type — which is either a bare
	// type or the literal "UNKNOWN (65)" form RouterOS uses for a type it
	// does not name.
	//
	// The address may carry an IPv6 zone ("fe80::1%bridge"). No capture shows
	// one — the final review asked for it because the alternative is that a
	// link-local client's every lookup goes to the raw ring — and stripZone
	// takes it off again, because the zone is the router's interface and
	// device_ips stores the address alone.
	dnsQuery = regexp.MustCompile(`^(?:query from ([0-9a-fA-F.:]+(?:%[0-9a-zA-Z._-]+)?)|local query): #(\d+) (\S+?)\.? (\S+(?: \(\d+\))?)$`)

	// dnsDone matches the paired response: either a name and an address, or
	// one of the two fixed failure phrases RouterOS prints instead.
	dnsDone = regexp.MustCompile(`^done query: #(\d+) (?:(\S+?)\.? ([0-9a-fA-F.:]+)|(dns name exists, but no appropriate record|dns server failure))$`)
)

// The three line kinds.
const (
	DNSKindQuery = "query" // a client asked
	DNSKindLocal = "local" // the router asked, for itself
	DNSKindDone  = "done"  // the answer, paired by id
)

// DNSObservation is one parsed dns line. A query carries the client, the name
// and the type; a done line carries the id it answers and the outcome, and
// the name only when RouterOS printed one.
type DNSObservation struct {
	Kind     string
	ID       int
	ClientIP string
	Name     string
	QType    string
	Outcome  string // resolved | no-record | failed (done lines only)
	Address  string
}

// stripZone drops an IPv6 zone from a client address: "fe80::1%bridge" is the
// router's own name for the interface the query arrived on, and the address
// alone is what device_ips holds and what the log's rows show.
func stripZone(ip string) string {
	if i := strings.IndexByte(ip, '%'); i >= 0 {
		return ip[:i]
	}
	return ip
}

// ParseDNSLine reads one dns-topic message. Anything else returns false and
// goes to the raw ring exactly as it does today (spec §6).
func ParseDNSLine(msg string) (DNSObservation, bool) {
	if m := dnsQuery.FindStringSubmatch(msg); m != nil {
		id, err := strconv.Atoi(m[2])
		if err != nil {
			return DNSObservation{}, false
		}
		kind := DNSKindLocal
		if m[1] != "" {
			kind = DNSKindQuery
		}
		// The name is kept exactly as the router logged it (decision P6):
		// Matcher.Match compares it byte for byte against a list whose own
		// names are equally verbatim, which is the router's rule.
		return DNSObservation{Kind: kind, ID: id, ClientIP: stripZone(m[1]),
			Name: m[3], QType: m[4]}, true
	}
	if m := dnsDone.FindStringSubmatch(msg); m != nil {
		id, err := strconv.Atoi(m[1])
		if err != nil {
			return DNSObservation{}, false
		}
		obs := DNSObservation{Kind: DNSKindDone, ID: id, Name: m[2], Address: m[3]}
		switch m[4] {
		case "":
			obs.Outcome = "resolved"
		case "dns server failure":
			obs.Outcome = "failed"
		default:
			obs.Outcome = "no-record"
		}
		return obs, true
	}
	return DNSObservation{}, false
}
