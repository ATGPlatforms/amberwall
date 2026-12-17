package intent

// privateRelayNames are the two names Apple documents for a network that
// needs Private Relay switched off: a resolver answering NXDOMAIN for them
// makes iOS stop relaying Safari's lookups through Apple (bench-2026-09-19
// finding 29 — the phone refused mask.icloud.com on the bench's v20 run and
// took the router's SafeSearch rewrite). Only these two: the same finding
// records mask.apple-dns.net, mask-api.icloud.com and other bootstrap names
// iOS also looks up, and none of them is the documented opt-out. Two limits
// the bench observed and this cannot fix: a phone already relaying carries
// on until it re-resolves (a rejoin, an Airplane Mode cycle, or the cached
// answer expiring), and iOS showed no notice.
var privateRelayNames = []string{"mask.icloud.com", "mask-h2.icloud.com"}

// PrivateRelayRows is the relay names the renderer writes a refusal row for
// under d: none while "Send every lookup through the router" is off;
// otherwise each of the two names, in order, except one the household has
// already ruled on. Such a name keeps its own row: blocked, it already
// renders an NXDOMAIN entry of its own; allowed, an NXDOMAIN row beside
// their FWD row would be a conflict on the router, and the household's
// explicit allow is their choice to make. Only an exact name counts; the
// IncludeSubdomains flag plays no part, because it is the name the router
// matches either way. Both the renderer (render/dns.go) and the lookup log
// (engine.Verdict, finding 33) read this one answer, so the log cannot say
// something the router no longer does.
func (d *DNS) PrivateRelayRows() []string {
	if !d.ForceLocalDNS {
		return nil
	}
	listed := func(name string) bool {
		for _, refs := range [][]DomainRef{d.BlockedDomains, d.AllowedDomains} {
			for _, ref := range refs {
				if ref.Domain == name {
					return true
				}
			}
		}
		return false
	}
	rows := make([]string, 0, len(privateRelayNames))
	for _, name := range privateRelayNames {
		if !listed(name) {
			rows = append(rows, name)
		}
	}
	return rows
}

// A rule's lookup row, as LookupRow answers it.
const (
	// LookupRefuse is an NXDOMAIN row: the name stops resolving for every
	// device, and there is no filter row behind it.
	LookupRefuse = "refuse"
	// LookupForward is a FWD row to the upstream forwarder, which resolves
	// the name past any adlist; a block's row also fills its address list.
	LookupForward = "forward"
)

// LookupRow is the DNS row the renderer writes for this rule
// (render/firewall.go's rule, M5b spec §4.1, §4.2): LookupRefuse for an
// unscheduled block for everyone, LookupForward for any other rule on a
// domain, and "" for a rule on anything but a domain, which has no lookup
// row. Enabled is not part of the answer: a switched-off rule renders no row
// at all, and both callers check that themselves.
func (r *Rule) LookupRow() string {
	switch {
	case r.Target.Type != "domain":
		return ""
	case r.Action == "allow":
		return LookupForward
	case r.Scope.Type == "all" && r.Schedule == nil:
		return LookupRefuse
	default:
		return LookupForward
	}
}
