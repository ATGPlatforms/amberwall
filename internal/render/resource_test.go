package render

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestQuote(t *testing.T) {
	cases := map[string]string{
		"bridge":                  "bridge",
		"192.168.88.0/24":         "192.168.88.0/24",
		"!WAN":                    "!WAN",
		"aw:fw:in:mgmt":           "aw:fw:in:mgmt",
		"9.9.9.9,149.112.112.112": "9.9.9.9,149.112.112.112",
		"":                        `""`,
		"correct horse battery":   `"correct horse battery"`,
		`say "hi"`:                `"say \"hi\""`,
		`c:\path`:                 `"c:\\path"`,
		"cost $5":                 `"cost \$5"`,
		"abc=":                    `"abc="`,
		"United Kingdom":          `"United Kingdom"`,
		"user@isp":                "user@isp",
	}
	for in, want := range cases {
		if got := Quote(in); got != want {
			t.Errorf("Quote(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestLinesOrderingAndComment(t *testing.T) {
	var s ResourceSet
	s.Add("/ip/firewall/filter", "fw:in:mgmt", map[string]string{"src-address-list": "aw-mgmt", "action": "accept", "chain": "input", "in-interface-list": "LAN"})
	s.Set("/ip/dns", "", "", map[string]string{"servers": "9.9.9.9", "allow-remote-requests": "yes"})
	s.Set("/interface/wifi", "wifi2", "wifi:if:home:2g", map[string]string{"disabled": "no", "configuration": "aw-cfg-home-2g"})
	s.Add("/ip/kid-control", "kc:kid", map[string]string{"sun": "8h-21h", "mon": "7h-20h", "name": "aw-kc-kid", "fri": "7h-20h"})
	s.Raw(":delay 3s")
	want := []string{
		"/ip/firewall/filter add chain=input action=accept in-interface-list=LAN src-address-list=aw-mgmt comment=aw:fw:in:mgmt",
		"/ip/dns set allow-remote-requests=yes servers=9.9.9.9",
		"/interface/wifi set wifi2 configuration=aw-cfg-home-2g disabled=no comment=aw:wifi:if:home:2g",
		"/ip/kid-control add name=aw-kc-kid mon=7h-20h fri=7h-20h sun=8h-21h",
		":delay 3s",
	}
	if diff := cmp.Diff(want, s.Lines()); diff != "" {
		t.Error(diff)
	}
}

// TestALineNamesAServicesAddressesAsRouterOSDoes: RouterOS logs a service's
// address= as deprecated, so a script line names it available-from, the name
// the router reads it back under. The rendered set keeps the name it stores,
// and the same property on another menu keeps its own name.
func TestALineNamesAServicesAddressesAsRouterOSDoes(t *testing.T) {
	var s ResourceSet
	s.Set("/ip/service", "ssh", "", map[string]string{"address": "192.168.88.0/24", "disabled": "no"})
	s.Add("/ip/address", "net:main:address", map[string]string{"address": "192.168.88.1/24", "interface": "bridge"})
	want := []string{
		"/ip/service set ssh available-from=192.168.88.0/24 disabled=no",
		"/ip/address add address=192.168.88.1/24 interface=bridge comment=aw:net:main:address",
	}
	if diff := cmp.Diff(want, s.Lines()); diff != "" {
		t.Error(diff)
	}
	if _, renamed := s.Objects[0].Props["available-from"]; renamed || s.Objects[0].Props["address"] != "192.168.88.0/24" {
		t.Errorf("the rendered set's service reads %v, want its addresses still under address", s.Objects[0].Props)
	}
}

func TestScriptHeader(t *testing.T) {
	var s ResourceSet
	s.Raw("/system/identity set name=x")
	got := s.Script("amberwall take-over\nprofile hap-ax3")
	if !strings.HasPrefix(got, "# amberwall take-over\n# profile hap-ax3\n/system/identity set name=x\n") {
		t.Errorf("script = %q", got)
	}
}

func TestParamsDefaults(t *testing.T) {
	p := Params{HostIP: "192.168.88.10"}.withDefaults()
	if p.SyslogPort != 514 || p.SSHPublicKeyFile != "amberwall.pub" || p.CertName != "aw-rest" {
		t.Errorf("defaults = %+v", p)
	}
}

func TestQuoteProp(t *testing.T) {
	secretKeys := []string{"password", "passphrase", "private-key", "public-key", "preshared-key"}
	for _, key := range secretKeys {
		o := Object{Menu: "/x", Op: "add", Props: map[string]string{key: "abc-123"}}
		want := "/x add " + key + `="abc-123"`
		if got := o.Line(); got != want {
			t.Errorf("Line() with secret key %s = %q, want %q", key, got, want)
		}
	}
	o := Object{Menu: "/x", Op: "add", Props: map[string]string{"name": "abc-123"}}
	if got, want := o.Line(), "/x add name=abc-123"; got != want {
		t.Errorf("Line() with non-secret key name = %q, want %q", got, want)
	}
}
