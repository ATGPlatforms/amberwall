package intent

import (
	"os"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func loadFixture(t *testing.T) *Document {
	t.Helper()
	data, err := os.ReadFile("testdata/hap-ax3-home.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := Load(data)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestLoadFixture(t *testing.T) {
	doc := loadFixture(t)
	if doc.SchemaVersion != SchemaVersion || len(doc.Networks) != 2 || doc.Networks[1].VLAN != 20 {
		t.Errorf("doc = %+v", doc)
	}
	if hw := doc.Router.Hardware; hw.Board != "hAP ax^3" || len(hw.Ports) != 5 || hw.Radios["5g"].Interface != "wifi1" {
		t.Errorf("the upgrade must fill the part: %+v", hw)
	}
	if doc.Wifi.Radios["5g"].ChannelWidth != "20/40/80mhz" || doc.Wifi.SSIDs[1].ClientIsolation != true {
		t.Errorf("wifi = %+v", doc.Wifi)
	}
	if !doc.Wifi.SSIDs[0].IsEnabled() || !doc.Wifi.SSIDs[1].IsEnabled() {
		t.Errorf("an SSID with no enabled field must default to on: %+v", doc.Wifi.SSIDs)
	}
	if doc.Devices[0].Schedule.Allow["mon-fri"][0] != "07:00-20:00" || !doc.Devices[1].Paused {
		t.Errorf("devices = %+v", doc.Devices)
	}
	if doc.Rules[1].Schedule.From != "09:00" || doc.Rules[0].Scope.Ref != "kids" {
		t.Errorf("rules = %+v", doc.Rules)
	}
	if doc.VPN.WireGuard.Peers[0].Address != "10.44.0.2/32" || doc.Security.Services["www"] != "off" {
		t.Errorf("vpn/security = %+v %+v", doc.VPN, doc.Security)
	}
}

func TestLoadRejectsUnknownFieldsAndWrongSchema(t *testing.T) {
	if _, err := Load([]byte("schemaVersion: 1\nrouter: {profile: hap-ax3, bogus: 1}\n")); err == nil || !strings.Contains(err.Error(), "bogus") {
		t.Errorf("unknown field not rejected: %v", err)
	}
	if _, err := Load([]byte("schemaVersion: 4\n")); err == nil || !strings.Contains(err.Error(), "schemaVersion 4") {
		t.Errorf("wrong schema not rejected: %v", err)
	}
}

func TestRoundTripYAMLAndCanonicalJSON(t *testing.T) {
	doc := loadFixture(t)
	y, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	again, err := Load(y)
	if err != nil {
		t.Fatal(err)
	}
	j1, _ := doc.CanonicalJSON()
	j2, _ := again.CanonicalJSON()
	if string(j1) != string(j2) {
		t.Errorf("canonical JSON differs after YAML round trip:\n%s\n---\n%s", j1, j2)
	}
	if !strings.HasPrefix(string(j1), `{"devices":[`) {
		t.Errorf("canonical JSON keys not sorted: %.40s", j1)
	}
	if _, err := Load(j1); err != nil {
		t.Errorf("JSON is not loadable: %v", err)
	}
}

// ssidYAMLHasEnabledKey reports whether the named SSID's own YAML mapping
// carries an "enabled" key at all — not merely whether the substring
// "enabled:" appears anywhere in the document, which several unrelated
// fields (wifi.radios.*.enabled, dns.safeSearch.enabled, vpn.wireguard.enabled
// and others) always render regardless of SSID.Enabled.
func ssidYAMLHasEnabledKey(t *testing.T, doc []byte, ssidKey string) bool {
	t.Helper()
	var generic struct {
		Wifi struct {
			SSIDs []map[string]any `yaml:"ssids"`
		} `yaml:"wifi"`
	}
	if err := yaml.Unmarshal(doc, &generic); err != nil {
		t.Fatal(err)
	}
	for _, s := range generic.Wifi.SSIDs {
		if s["key"] == ssidKey {
			_, ok := s["enabled"]
			return ok
		}
	}
	t.Fatalf("SSID %q not found in %s", ssidKey, doc)
	return false
}

// TestSSIDEnabledOmitemptyRoundTrip pins ruling (3) from Task 16 (fix round
// 1, item 2): Enabled is a *bool with omitempty specifically so a document
// authored without the field round-trips with no "enabled:" line at all for
// that SSID — not a phantom "enabled: true" appearing out of nowhere — while
// an explicit "enabled: false" is preserved, never silently dropped.
func TestSSIDEnabledOmitemptyRoundTrip(t *testing.T) {
	without := loadFixture(t) // hap-ax3-home.yaml has no enabled: key on either SSID
	out, err := without.YAML()
	if err != nil {
		t.Fatal(err)
	}
	if ssidYAMLHasEnabledKey(t, out, "home") {
		t.Errorf("an SSID authored without enabled must round-trip with no enabled: line:\n%s", out)
	}

	no := false
	withFalse := loadFixture(t)
	withFalse.Wifi.SSIDs[0].Enabled = &no
	out2, err := withFalse.YAML()
	if err != nil {
		t.Fatal(err)
	}
	if !ssidYAMLHasEnabledKey(t, out2, "home") {
		t.Errorf("an explicit enabled: false must be preserved, not dropped:\n%s", out2)
	}
	again, err := Load(out2)
	if err != nil {
		t.Fatal(err)
	}
	if again.Wifi.SSIDs[0].IsEnabled() {
		t.Error("enabled: false must survive a full Load round trip")
	}
}
