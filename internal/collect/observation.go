// Package collect polls a RouterOS router over REST and emits normalised
// Observations (master §8.1 M1 rows; poll-only per M1 design D1).
package collect

import "time"

// Kind identifies an Observation's source.
type Kind string

// Observation kinds.
const (
	KindResource   Kind = "resource"
	KindInterfaces Kind = "interfaces"
	KindLeases     Kind = "leases"
	KindARP        Kind = "arp"
	KindWifi       Kind = "wifi"
	KindPollError  Kind = "poll_error"
	KindSyslog     Kind = "syslog"
	// KindCounters is the router's own rule counters (spec §7). No table
	// behind it: the router owns the numbers, and their reset on reboot is
	// what "since the rule was loaded" means.
	KindCounters Kind = "counters"
	// KindConntrack is the router's IPv4 connection table (M3c spec §4):
	// every connection's cumulative byte counters, from which the engine's
	// usage unit takes deltas.
	KindConntrack Kind = "conntrack"
	// KindWGPeers is one poll of /interface/wireguard/peers (M4b spec §8):
	// each Amberwall peer's last handshake and traffic.
	KindWGPeers Kind = "wgpeers"
	// KindCloud is one poll of /ip/cloud (M4b spec §7): the router's
	// MikroTik DDNS name, the endpoint a cloud-mode VPN is reached at.
	KindCloud Kind = "cloud"
	// KindRouterTrust is a report of the router trust watch (M5c §3.4): a
	// check that concluded, or an unconfirmed episode that ended without
	// one. routerManager sends it, never a poller.
	KindRouterTrust Kind = "router_trust"
	// KindRESTFailure says the kind of the latest failed REST call changed
	// (M5c §3.4, ⚑6). routerManager's decorator sends it, never a poller.
	KindRESTFailure Kind = "rest_failure"
	// KindRadios is one read of the radios Amberwall sets up: each one's own
	// state, as /interface/wifi/monitor says it.
	KindRadios Kind = "radios"
)

// InterfaceStats is one /interface row with exact counters.
type InterfaceStats struct {
	Name      string
	RxBytes   uint64
	TxBytes   uint64
	Running   bool
	LinkDowns int
}

// WANState describes the WAN link as seen via /ip/dhcp-client (authoritative
// when present; routers with a static WAN get interface-running detection only).
type WANState struct {
	Interface      string
	Running        bool
	HasAddress     bool
	Address        string // the address itself, as the router reports it (e.g. "203.0.113.4/24"); empty when HasAddress is false
	FromDHCPClient bool
}

// ResourceStats is /system/resource (+ /system/health where present).
type ResourceStats struct {
	UptimeSeconds int64
	CPULoad       int
	FreeMemory    int64
	TotalMemory   int64
	Version       string
	BoardName     string
	Temperature   *int
}

// Lease is one DHCP lease row.
//
// LastSeen is the router's own view of how long ago the device last spoke
// DHCP, and LastSeenOK says whether that figure was readable at all. The
// engine counts a lease as a sighting at obs.At − LastSeen rather than at
// obs.At: RouterOS keeps a dynamic lease bound until it expires, one day on
// the main network, so a bound row is not by itself evidence that the device
// is still there (finding 28, D16). A dropped or unreadable value must not
// read as "seen just now" — hence the flag beside it.
type Lease struct {
	MAC           string
	Address       string
	ActiveAddress string
	Hostname      string
	Status        string
	Server        string
	Dynamic       bool
	LastSeen      time.Duration // RouterOS's own last-seen: how long ago the device last spoke DHCP
	LastSeenOK    bool          // false for "never", "" or anything unreadable
}

// ARPEntry is one /ip/arp row.
type ARPEntry struct {
	Address   string
	MAC       string
	Interface string
	Complete  bool
}

// WifiReg is one Wi-Fi registration-table row (wifi-qcom).
type WifiReg struct {
	MAC       string
	Interface string
	SSID      string
	Signal    int
	TxRate    string
	RxRate    string
}

// RadioState is one radio Amberwall sets up and the household leaves on, as
// the router last said it was: State is "running", "cac" while it listens
// for radar, or "failed", with About the router's reason. Both are empty
// when the radio could not be read.
type RadioState struct {
	Name  string // the radio's interface, e.g. "wifi1"
	Band  string // the band its comment names, e.g. "5g"
	State string
	About string
}

// PollError reports a failed poll so the engine can log/track reachability.
type PollError struct {
	Source  string `json:"source"`
	Message string `json:"message"`
}

// SyslogLine is one received syslog line, parsed as far as ParseSyslog and
// Classify can take it. Class/Event are set only for the topics Amberwall
// understands ("account", "system", "dns" — the dns topic via ParseDNSLine,
// Task 11 — and "firewall" via ParseFirewallLine, Task 10); everything else
// is stored raw for M3's remaining parsers.
type SyslogLine struct {
	At       time.Time
	Facility int
	Severity int
	Host     string
	Message  string
	Class    string
	Event    string
	User     string
	From     string
	Service  string
	// DNS is set for the dns topic's three shapes (Task 11); nil for every
	// other line, which still goes to the raw ring.
	DNS *DNSObservation
	// Firewall is set for the firewall topic's three prefixes (Task 10); nil
	// for every other line, which still goes to the raw ring.
	Firewall *FirewallObservation
}

// RuleCounter is one rendered rule's counters, keyed by the aw: key in its
// comment (without the prefix), so a reader can look a rule up the same way
// the renderer named it.
type RuleCounter struct {
	Key     string
	Packets int64
	Bytes   int64
}

// Connection is one row of /ip/firewall/connection with its addresses split
// from their ports (spec §4). Src and Dst are canonical addresses.
type Connection struct {
	Proto            string
	Src, Dst         string
	SrcPort, DstPort int // 0 when the row has none (ICMP)
	OrigBytes        int64
	ReplBytes        int64
}

// Conntrack is one poll of the connection table. Entries counts every row
// the router returned, readable or not; Unreadable the rows skipped because
// an address or a counter did not parse; CPULoad is the router's own figure
// from the same poll, 0 when that read failed (P19); Interval is the
// interval this poll was taken at, which is what a rate is divided by.
type Conntrack struct {
	Connections []Connection
	Entries     int
	Unreadable  int
	CPULoad     int
	Interval    time.Duration
}

// The router trust watch's words (M5c §3.4). A report is about one pin,
// TrustCertificate or TrustHostKey, and says where its episode stands.
const (
	// TrustCertificate is the router's web certificate.
	TrustCertificate = "certificate"
	// TrustHostKey is the router's SSH host key.
	TrustHostKey = "host key"

	// TrustConfirmed: the router's secure shell vouched for the certificate
	// it presents, and Amberwall trusts it now.
	TrustConfirmed = "confirmed"
	// TrustUnconfirmed: the router could not confirm; Cause says why.
	TrustUnconfirmed = "unconfirmed"
	// TrustMatches: the router presents the pinned certificate, or the
	// pinned host key, again.
	TrustMatches = "matches"
	// TrustEnded: the episode ended without a conclusion. The router was
	// disconnected or connected afresh, or its connection moved past the
	// episode. An empty Kind ends both pins' episodes.
	TrustEnded = "ended"
)

// RouterTrust is one report of the router trust watch (M5c §3.4).
type RouterTrust struct {
	Kind  string // TrustCertificate or TrustHostKey
	State string // TrustConfirmed, TrustUnconfirmed, TrustMatches or TrustEnded
	// Cause is an unconfirmed episode's, as M5c §3.3 names it.
	Cause string
	Host  string
	// Pinned is the pin the episode saw, and Presented what the router
	// presented in its place. For TrustConfirmed, Presented is the new pin.
	Pinned    string
	Presented string
	// Certificate and Previous are set for TrustConfirmed: the name the
	// router's secure shell gave the certificate, and the pin it replaced.
	Certificate string
	Previous    string
	// Restored is set with TrustConfirmed when the audit fix was put back
	// and its rollback's re-pin confirmed the pin the fix began with (ruling
	// PW-67): the router is back on a certificate Amberwall trusted already.
	Restored bool
}

// RESTFailure is the kind of the latest failed REST call to the router (M5c
// §3.4, ⚑6).
type RESTFailure struct {
	// Mismatch: the router answered, with a certificate other than the
	// pinned one. Otherwise the call failed any other way: the router did
	// not answer, or answered with an error.
	Mismatch bool
	// Refused: the router refused Amberwall's password, and Amberwall holds
	// its pinned SSH host key. Mismatch and Refused are never both set.
	Refused bool
}

// Observation is one poll result; exactly the fields for its Kind are set.
type Observation struct {
	Kind       Kind
	At         time.Time
	Resource   *ResourceStats
	Interfaces []InterfaceStats
	WAN        *WANState
	// WANName is the configured WAN interface's name, router.wan_interface,
	// which the take-over wrote from the settings' port (Any MikroTik spec
	// D2): the engine watches it when no DHCP client names the WAN. Empty
	// when no settings name one.
	WANName     string
	Leases      []Lease
	ARP         []ARPEntry
	Wifi        []WifiReg
	PollError   *PollError
	Syslog      *SyslogLine
	Counters    []RuleCounter
	Conntrack   *Conntrack
	WGPeers     []WGPeer
	Cloud       *CloudState
	RouterTrust *RouterTrust
	RESTFailure *RESTFailure
	Radios      []RadioState
}
