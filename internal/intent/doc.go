// Package intent defines Amberwall's desired-state document for a router.
package intent

// SchemaVersion is the current document schema. Version 3 replaces
// router.profile with router.hardware, read from the router itself (Any
// MikroTik spec D1); version 2 added SSID.Enabled. Load migrates an older
// document forward (see yaml.go).
const SchemaVersion = 3

// Document is Amberwall's full desired-state configuration for one router.
type Document struct {
	SchemaVersion int       `yaml:"schemaVersion" json:"schemaVersion"`
	Router        Router    `yaml:"router" json:"router"`
	WAN           WAN       `yaml:"wan" json:"wan"`
	Networks      []Network `yaml:"networks" json:"networks"`
	Wifi          Wifi      `yaml:"wifi" json:"wifi"`
	DNS           DNS       `yaml:"dns" json:"dns"`
	Protect       Protect   `yaml:"protect" json:"protect"`
	Devices       []Device  `yaml:"devices" json:"devices"`
	Groups        []Group   `yaml:"groups" json:"groups"`
	Rules         []Rule    `yaml:"rules" json:"rules"`
	VPN           VPN       `yaml:"vpn" json:"vpn"`
	Security      Security  `yaml:"security" json:"security"`
}

// Router describes the router the settings are for.
type Router struct {
	// Hardware is the router itself, read from the router (Any MikroTik spec
	// D1). Only Amberwall writes it; Task 2's LoadFor fits a document from
	// outside against it.
	Hardware Hardware `yaml:"hardware" json:"hardware"`
	// Profile is the schema-2 spelling of the same thing: a model name from
	// Amberwall's own table. It stays in the type only so Load can read an
	// older document. Read-only history: migrate empties it and Load refuses
	// a schema-3 document that names it, so nothing Amberwall writes carries
	// one.
	Profile  string `yaml:"profile,omitempty" json:"profile,omitempty"` // hap-ax3 | rb5009 | chr, before schema 3
	Identity string `yaml:"identity" json:"identity"`
	Timezone string `yaml:"timezone" json:"timezone"`
}

// WAN configures the router's upstream (internet-facing) connection.
type WAN struct {
	Interface string     `yaml:"interface" json:"interface"`
	Type      string     `yaml:"type" json:"type"` // dhcp | pppoe | static
	PPPoE     *PPPoE     `yaml:"pppoe,omitempty" json:"pppoe,omitempty"`
	Static    *StaticWAN `yaml:"static,omitempty" json:"static,omitempty"`
	IPv6      IPv6       `yaml:"ipv6" json:"ipv6"`
}

// PPPoEInterface is the name the renderer gives the interface a PPPoE WAN's
// client creates. The PPPoE session's address arrives on it, not on the
// physical port the client dials over (launch-safety spec T5).
const PPPoEInterface = "pppoe-wan"

// InternetInterface is the interface the internet address arrives on:
// PPPoEInterface for a PPPoE WAN, the physical port otherwise.
func (w WAN) InternetInterface() string {
	if w.Type == "pppoe" {
		return PPPoEInterface
	}
	return w.Interface
}

// PPPoE holds dial-in credentials used when WAN.Type is "pppoe".
type PPPoE struct {
	Username string `yaml:"username" json:"username"`
	Password string `yaml:"password" json:"password"`
}

// StaticWAN holds static addressing used when WAN.Type is "static".
type StaticWAN struct {
	Address string   `yaml:"address" json:"address"` // CIDR
	Gateway string   `yaml:"gateway" json:"gateway"`
	DNS     []string `yaml:"dns" json:"dns"`
}

// IPv6 configures IPv6 on the WAN interface.
type IPv6 struct {
	Enabled          bool `yaml:"enabled" json:"enabled"`
	PrefixDelegation bool `yaml:"prefixDelegation" json:"prefixDelegation"`
}

// Network is one LAN/VLAN segment, e.g. the main network or a guest network.
type Network struct {
	Key       string   `yaml:"key" json:"key"`
	Name      string   `yaml:"name" json:"name"`
	Kind      string   `yaml:"kind" json:"kind"` // main | guest
	VLAN      int      `yaml:"vlan" json:"vlan"`
	Subnet    string   `yaml:"subnet" json:"subnet"`
	Gateway   string   `yaml:"gateway" json:"gateway"`
	DHCP      DHCP     `yaml:"dhcp" json:"dhcp"`
	Ports     []string `yaml:"ports" json:"ports"`
	MDNSRelay bool     `yaml:"mdnsRelay" json:"mdnsRelay"`
}

// DHCP configures the DHCP server address pool for a Network.
type DHCP struct {
	RangeStart string `yaml:"rangeStart" json:"rangeStart"`
	RangeEnd   string `yaml:"rangeEnd" json:"rangeEnd"`
	LeaseTime  string `yaml:"leaseTime" json:"leaseTime"` // RouterOS duration, e.g. 1d, 4h
}

// Wifi configures the router's wireless radios and SSIDs.
type Wifi struct {
	Radios map[string]Radio `yaml:"radios" json:"radios"` // "2g", "5g"
	SSIDs  []SSID           `yaml:"ssids" json:"ssids"`
}

// Radio configures one wireless radio band (2g or 5g).
type Radio struct {
	Enabled      bool   `yaml:"enabled" json:"enabled"`
	ChannelWidth string `yaml:"channelWidth" json:"channelWidth"` // 20/40mhz, 20/40/80mhz
	Channel      string `yaml:"channel" json:"channel"`           // auto or frequency in MHz
	TxPower      string `yaml:"txPower" json:"txPower"`           // auto or dBm
	Country      string `yaml:"country" json:"country"`           // RouterOS country name, e.g. "United Kingdom"
}

// SSID configures one wireless network.
type SSID struct {
	Key             string   `yaml:"key" json:"key"`
	Name            string   `yaml:"name" json:"name"`
	Passphrase      string   `yaml:"passphrase" json:"passphrase"`
	Security        string   `yaml:"security" json:"security"` // wpa2 | wpa3 | wpa2-wpa3
	Network         string   `yaml:"network" json:"network"`   // network key
	Bands           []string `yaml:"bands" json:"bands"`       // "2g", "5g"
	Hidden          bool     `yaml:"hidden" json:"hidden"`
	ClientIsolation bool     `yaml:"clientIsolation" json:"clientIsolation"`
	// Enabled switches the SSID on or off (schema 2; absent means on). A
	// switched-off SSID renders disabled=yes on its Wi-Fi interfaces.
	Enabled *bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
}

// IsEnabled reports whether the SSID is on the air; an absent value means yes.
func (s SSID) IsEnabled() bool { return s.Enabled == nil || *s.Enabled }

// DNS configures upstream resolution, filtering, and local records.
type DNS struct {
	Upstream       Upstream      `yaml:"upstream" json:"upstream"`
	Adlists        []Adlist      `yaml:"adlists" json:"adlists"`
	SafeSearch     SafeSearch    `yaml:"safeSearch" json:"safeSearch"`
	ForceLocalDNS  bool          `yaml:"forceLocalDns" json:"forceLocalDns"`
	BlockDNSBypass bool          `yaml:"blockDnsBypass" json:"blockDnsBypass"`
	LocalRecords   []LocalRecord `yaml:"localRecords" json:"localRecords"`
	BlockedDomains []DomainRef   `yaml:"blockedDomains" json:"blockedDomains"`
	AllowedDomains []DomainRef   `yaml:"allowedDomains" json:"allowedDomains"`
}

// Upstream configures the DNS resolver(s) the router forwards queries to.
type Upstream struct {
	Mode     string   `yaml:"mode" json:"mode"`                             // doh | plain
	Provider string   `yaml:"provider,omitempty" json:"provider,omitempty"` // quad9 | cloudflare | mullvad | custom
	URL      string   `yaml:"url,omitempty" json:"url,omitempty"`           // custom DoH URL
	Servers  []string `yaml:"servers,omitempty" json:"servers,omitempty"`   // plain servers, or DoH bootstrap for custom
}

// Adlist is one subscribed DNS blocklist.
type Adlist struct {
	Key     string `yaml:"key" json:"key"`
	URL     string `yaml:"url" json:"url"`
	Enabled bool   `yaml:"enabled" json:"enabled"`
}

// SafeSearch configures forced SafeSearch enforcement.
type SafeSearch struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
}

// LocalRecord is one static DNS entry served by the router.
type LocalRecord struct {
	Name    string `yaml:"name" json:"name"`
	Address string `yaml:"address" json:"address"`
}

// DomainRef references a domain for an allow or block list.
type DomainRef struct {
	Domain            string `yaml:"domain" json:"domain"`
	IncludeSubdomains bool   `yaml:"includeSubdomains" json:"includeSubdomains"`
}

// Protect configures threat-feed blocking and port scan detection.
type Protect struct {
	ThreatFeeds       []ThreatFeed `yaml:"threatFeeds" json:"threatFeeds"`
	LogHits           bool         `yaml:"logHits" json:"logHits"`
	PortScanDetection bool         `yaml:"portScanDetection" json:"portScanDetection"`
}

// ThreatFeed is one subscribed IP threat/reputation feed.
type ThreatFeed struct {
	Key     string `yaml:"key" json:"key"`
	Enabled bool   `yaml:"enabled" json:"enabled"`
}

// Device is one known client, identified by MAC address.
type Device struct {
	Key            string    `yaml:"key" json:"key"`
	MAC            string    `yaml:"mac" json:"mac"`
	Name           string    `yaml:"name" json:"name"`
	Icon           string    `yaml:"icon" json:"icon"`
	Group          string    `yaml:"group,omitempty" json:"group,omitempty"`
	ReservedIP     string    `yaml:"reservedIp,omitempty" json:"reservedIp,omitempty"`
	Notes          string    `yaml:"notes" json:"notes"`
	Paused         bool      `yaml:"paused" json:"paused"`
	Schedule       *Schedule `yaml:"schedule,omitempty" json:"schedule,omitempty"`
	NotifyPresence bool      `yaml:"notifyPresence" json:"notifyPresence"`
}

// Schedule lists allowed windows per day; keys are day names (mon..sun) or ranges
// (mon-fri, sat-sun); values are "HH:MM-HH:MM" (one window per day in Phase 1).
type Schedule struct {
	Enabled bool                `yaml:"enabled" json:"enabled"`
	Allow   map[string][]string `yaml:"allow" json:"allow"`
}

// Group is a named collection of devices that rules can target as a Scope.
type Group struct {
	Key  string `yaml:"key" json:"key"`
	Name string `yaml:"name" json:"name"`
}

// Rule is one outbound filtering rule (block or allow).
type Rule struct {
	Key       string        `yaml:"key" json:"key"`
	Name      string        `yaml:"name" json:"name"`
	Enabled   bool          `yaml:"enabled" json:"enabled"`
	Action    string        `yaml:"action" json:"action"` // block | allow
	Target    Target        `yaml:"target" json:"target"`
	Scope     Scope         `yaml:"scope" json:"scope"`
	Direction string        `yaml:"direction" json:"direction"` // outbound (inbound: Phase 2)
	Schedule  *RuleSchedule `yaml:"schedule,omitempty" json:"schedule,omitempty"`
}

// Target identifies what a Rule matches against.
type Target struct {
	Type              string `yaml:"type" json:"type"` // domain | ip | cidr | port | list
	Value             string `yaml:"value" json:"value"`
	IncludeSubdomains bool   `yaml:"includeSubdomains,omitempty" json:"includeSubdomains,omitempty"`
	Protocol          string `yaml:"protocol,omitempty" json:"protocol,omitempty"` // tcp | udp (port targets)
}

// Scope identifies which devices a Rule applies to.
type Scope struct {
	Type string `yaml:"type" json:"type"` // all | group | device
	Ref  string `yaml:"ref,omitempty" json:"ref,omitempty"`
}

// RuleSchedule restricts a Rule to specific days and a time-of-day window.
type RuleSchedule struct {
	Days []string `yaml:"days" json:"days"` // mon..sun
	From string   `yaml:"from" json:"from"` // HH:MM
	To   string   `yaml:"to" json:"to"`     // HH:MM
}

// VPN configures remote-access VPN.
type VPN struct {
	WireGuard WireGuard `yaml:"wireguard" json:"wireguard"`
}

// WireGuard configures the router's WireGuard server and its peers.
type WireGuard struct {
	Enabled    bool     `yaml:"enabled" json:"enabled"`
	ListenPort int      `yaml:"listenPort" json:"listenPort"`
	Subnet     string   `yaml:"subnet" json:"subnet"`
	PrivateKey string   `yaml:"privateKey" json:"privateKey"` // router's key, base64
	Endpoint   Endpoint `yaml:"endpoint" json:"endpoint"`
	Peers      []Peer   `yaml:"peers" json:"peers"`
}

// Endpoint is the address peers use to reach the WireGuard server.
type Endpoint struct {
	Mode string `yaml:"mode" json:"mode"` // mikrotik-cloud | manual
	Host string `yaml:"host,omitempty" json:"host,omitempty"`
}

// Peer is one WireGuard client.
type Peer struct {
	Key       string `yaml:"key" json:"key"`
	Name      string `yaml:"name" json:"name"`
	PublicKey string `yaml:"publicKey" json:"publicKey"`
	Address   string `yaml:"address" json:"address"` // CIDR /32 inside Subnet
	AllowLAN  bool   `yaml:"allowLan" json:"allowLan"`
	CreatedAt string `yaml:"createdAt" json:"createdAt"`
}

// Security configures router management-plane hardening.
type Security struct {
	Services          map[string]string `yaml:"services" json:"services"` // winbox/ssh/wwwSsl: lan|off ; www/api/apiSsl/ftp/telnet: off
	ManagementSources []string          `yaml:"managementSources" json:"managementSources"`
	ManagementFromWan bool              `yaml:"managementFromWan" json:"managementFromWan"` // also accept ssh/https arriving on WAN from aw-mgmt, which holds Amberwall's own address and each of ManagementSources (Amberwall host behind the WAN port)
	NeighborDiscovery string            `yaml:"neighborDiscovery" json:"neighborDiscovery"` // lan | off
}
