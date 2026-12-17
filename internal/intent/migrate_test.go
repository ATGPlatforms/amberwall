package intent

import (
	"strings"
	"testing"
)

func TestLoadMigratesSchemaOneForward(t *testing.T) {
	v1 := `
schemaVersion: 1
router: {profile: hap-ax3, identity: home-router, timezone: Europe/London}
wan: {interface: ether1, type: dhcp, ipv6: {enabled: false, prefixDelegation: false}}
networks:
  - key: main
    name: Home
    kind: main
    vlan: 1
    subnet: 192.168.88.0/24
    gateway: 192.168.88.1
    dhcp: {rangeStart: 192.168.88.100, rangeEnd: 192.168.88.254, leaseTime: 1d}
    ports: [ether2]
    mdnsRelay: false
wifi:
  radios: {5g: {enabled: true, channelWidth: 20/40/80mhz, channel: auto, txPower: auto, country: United Kingdom}}
  ssids:
    - {key: home, name: MyHome, passphrase: a-good-passphrase, security: wpa2-wpa3, network: main, bands: [5g], hidden: false, clientIsolation: false}
dns: {upstream: {mode: doh, provider: quad9}, adlists: [], safeSearch: {enabled: false}, forceLocalDns: true, blockDnsBypass: false, localRecords: [], blockedDomains: [], allowedDomains: []}
protect: {threatFeeds: [], logHits: false, portScanDetection: false}
devices: []
groups: []
rules: []
vpn: {wireguard: {enabled: false, listenPort: 13231, subnet: 10.44.0.0/24, privateKey: "", endpoint: {mode: manual}, peers: []}}
security: {services: {winbox: lan, ssh: lan, wwwSsl: lan}, managementSources: [], managementFromWan: false, neighborDiscovery: lan}
`
	doc, err := Load([]byte(v1))
	if err != nil {
		t.Fatal(err)
	}
	if doc.SchemaVersion != SchemaVersion {
		t.Fatalf("schemaVersion = %d, want %d", doc.SchemaVersion, SchemaVersion)
	}
	if doc.Wifi.SSIDs[0].Enabled == nil || !*doc.Wifi.SSIDs[0].Enabled {
		t.Fatalf("migration 1→2 must default enabled to true, got %v", doc.Wifi.SSIDs[0].Enabled)
	}
	if !doc.Wifi.SSIDs[0].IsEnabled() {
		t.Error("IsEnabled must agree with the migrated value")
	}
	// and the migrated document round-trips at the current schema (Any
	// MikroTik task 1: 3, with the hardware part filled from the table)
	out, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "schemaVersion: 3") {
		t.Errorf("exported document = %q", out)
	}
	if !strings.Contains(string(out), "board: hAP ax^3") {
		t.Errorf("the upgrade fills the part: %q", out)
	}
	if _, err := Load(out); err != nil {
		t.Fatalf("a migrated document must re-import: %v", err)
	}
}

func TestIsEnabledDefaultsToTrue(t *testing.T) {
	no := false
	yes := true
	cases := map[string]struct {
		in   *bool
		want bool
	}{"unset": {nil, true}, "true": {&yes, true}, "false": {&no, false}}
	for name, c := range cases {
		if got := (SSID{Enabled: c.in}).IsEnabled(); got != c.want {
			t.Errorf("%s: IsEnabled = %v", name, got)
		}
	}
}

func TestLoadRejectsAnUnknownSchemaVersion(t *testing.T) {
	if _, err := Load([]byte("schemaVersion: 99\n")); err == nil {
		t.Fatal("a future schema must be refused, not guessed at")
	}
}
