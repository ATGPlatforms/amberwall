package render

import (
	"slices"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/render/cacerts"
)

// TestServiceUserSection is the take-over script's first step (M5c spec
// §2.6): the Amberwall user, then its key, which is imported for a user that
// already exists.
func TestServiceUserSection(t *testing.T) {
	b := fixtureBuilder(t)
	b.serviceUser()
	assertLines(t, b, []string{
		`/user add name=amberwall disabled=no group=full password="aw-test-password" comment=aw:user:amberwall`,
		`/user/ssh-keys remove [find user=amberwall info=amberwall]`,
		`/user/ssh-keys import public-key-file=amberwall.pub user=amberwall`,
	})
}

// TestSystemSection is the fourth step: identity, clock, NTP, then the
// certificate, signed here so that hardening's www-ssl line can use it, and
// the CA bundle.
func TestSystemSection(t *testing.T) {
	b := fixtureBuilder(t)
	b.system()
	assertLines(t, b, []string{
		"/system/identity set name=home-router",
		"/system/clock set time-zone-autodetect=no time-zone-name=Europe/London",
		"/system/ntp/client set enabled=yes servers=162.159.200.123,162.159.200.1,time.cloudflare.com,pool.ntp.org",
		"/certificate add name=aw-rest common-name=home-router days-valid=3650 key-size=2048 key-usage=key-cert-sign,digital-signature,key-encipherment,tls-server",
		"/certificate sign aw-rest",
		":delay 3s",
		"/certificate import file-name=" + cacerts.FileName + ` passphrase=""`,
	})
}

func TestHardeningSection(t *testing.T) {
	b := fixtureBuilder(t)
	b.hardening()
	assertLines(t, b, []string{
		"/ip/service set telnet disabled=yes",
		"/ip/service set ftp disabled=yes",
		"/ip/service set www disabled=yes",
		"/ip/service set api disabled=yes",
		"/ip/service set api-ssl disabled=yes",
		"/ip/service set reverse-proxy disabled=yes",
		"/ip/service set ssh available-from=192.168.88.0/24 disabled=no",
		"/ip/service set winbox available-from=192.168.88.0/24 disabled=no",
		"/ip/service set www-ssl available-from=192.168.88.0/24 certificate=aw-rest disabled=no",
		"/ip/ssh set strong-crypto=yes",
		"/tool/bandwidth-server set enabled=no",
		"/ip/upnp set enabled=no",
		"/system/logging/action add name=awremote remote=192.168.88.10 remote-log-format=syslog remote-port=514 src-address=192.168.88.1 syslog-facility=daemon target=remote",
		"/system/logging add action=awremote topics=firewall",
		"/system/logging add action=awremote topics=dhcp",
		"/system/logging add action=awremote topics=wireless",
		"/system/logging add action=awremote topics=system",
		"/system/logging add action=awremote topics=account",
		"/system/logging add action=awremote topics=critical",
		"/system/logging add action=awremote topics=error",
		"/system/logging add action=awremote topics=warning",
		"/system/logging add action=awremote topics=dns,!packet",
	})
}

// TestTheLogGoesToItsTarget: the router's log goes to the log's target, and
// the management list keeps the address the router sees Amberwall's session
// come from. A target of its own is the one address Amberwall's ports are
// published on; without one, the log goes to Amberwall's own address.
func TestTheLogGoesToItsTarget(t *testing.T) {
	for _, tc := range []struct{ target, remote string }{
		{"192.168.88.254", "192.168.88.254"},
		{"", "192.168.88.252"},
	} {
		b := fixtureBuilder(t)
		b.params.HostIP = "192.168.88.252"
		b.params.SyslogTarget = tc.target
		b.earlyGuard() // the management list's entry for Amberwall
		b.hardening()
		lines := b.set.Lines()
		for _, want := range []string{
			"/ip/firewall/address-list add address=192.168.88.252 disabled=no list=aw-mgmt comment=aw:fw:mgmt:host",
			"/system/logging/action add name=awremote remote=" + tc.remote + " remote-log-format=syslog remote-port=514 src-address=192.168.88.1 syslog-facility=daemon target=remote",
		} {
			if !slices.Contains(lines, want) {
				t.Errorf("target %q: missing line %s", tc.target, want)
			}
		}
	}
}

func TestHardeningWithServicesOffAndHostOutsideLAN(t *testing.T) {
	b := fixtureBuilder(t)
	b.params.HostIP = "10.9.9.9"
	b.doc.Security.Services["winbox"] = "off"
	b.doc.Security.NeighborDiscovery = "off"
	b.earlyGuard() // neighbour discovery's limit is in the early guard
	b.hardening()
	lines := b.set.Lines()
	want := map[string]bool{
		"/ip/service set winbox available-from=192.168.88.0/24,10.9.9.9/32 disabled=yes":                                                                                  false,
		"/ip/service set ssh available-from=192.168.88.0/24,10.9.9.9/32 disabled=no":                                                                                      false,
		"/ip/neighbor/discovery-settings set discover-interface-list=none":                                                                                                false,
		"/system/logging/action add name=awremote remote=10.9.9.9 remote-log-format=syslog remote-port=514 src-address=192.168.88.1 syslog-facility=daemon target=remote": false,
	}
	for _, l := range lines {
		if _, ok := want[l]; ok {
			want[l] = true
		}
	}
	for l, seen := range want {
		if !seen {
			t.Errorf("missing line: %s", l)
		}
	}
}

// TestManagementAddressesNameTheHostOnce covers finding 26 (D13): the bench's
// /ip/service rows read
// available-from=192.168.88.0/24,10.73.31.204/32,10.73.31.204/32, because the
// take-over wrote the host's own /32 into managementSources and the renderer
// appended it a second time. The host's address appears once whichever term
// covers it, and an address the document repeats appears once.
func TestManagementAddressesNameTheHostOnce(t *testing.T) {
	for _, tc := range []struct {
		name    string
		sources []string
		hostIP  string
		want    string
	}{
		{"a source that is the host's own /32", []string{"10.73.31.204/32"}, "10.73.31.204", "192.168.88.0/24,10.73.31.204/32"},
		{"a source that contains the host", []string{"10.73.30.0/23"}, "10.73.31.204", "192.168.88.0/24,10.73.30.0/23"},
		{"a source repeated in the document", []string{"10.0.2.0/24", "10.0.2.0/24"}, "192.168.88.10", "192.168.88.0/24,10.0.2.0/24"},
		{"a host inside main", []string{}, "192.168.88.10", "192.168.88.0/24"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := fixtureBuilder(t)
			b.params.HostIP = tc.hostIP
			b.doc.Security.ManagementSources = tc.sources
			b.hardening()
			var got []string
			for _, l := range b.set.Lines() {
				if strings.HasPrefix(l, "/ip/service set ssh ") {
					got = append(got, l)
				}
			}
			want := "/ip/service set ssh available-from=" + tc.want + " disabled=no"
			if len(got) != 1 || got[0] != want {
				t.Errorf("ssh line = %q, want %q", got, want)
			}
		})
	}
}

// TestHardeningDisablesReverseProxyWhateverTheDocumentSays covers the service
// the CHR rig found (ruling R46): RouterOS 7.24.1 ships an /ip/service row
// named reverse-proxy, enabled, and a fresh take-over's audit item four failed
// on it every single time because nothing in the renderer ever switched it
// off. It belongs with telnet/ftp/www/api/api-ssl — a service the household is
// never offered and Amberwall always disables — not with ssh/winbox, whose
// state the document decides, so no security.services value may bring it back.
func TestHardeningDisablesReverseProxyWhateverTheDocumentSays(t *testing.T) {
	// Every legal shape of the services the document *can* speak about — the
	// household has no way to ask for reverse-proxy at all (intent.Validate
	// calls any other key an unknown service), so none of these may bring it
	// back or restrict it to an address instead of switching it off.
	for _, ssh := range []string{"lan", "off"} {
		b := fixtureBuilder(t)
		b.doc.Security.Services["ssh"] = ssh
		b.doc.Security.Services["winbox"] = ssh
		b.hardening()
		found := false
		for _, l := range b.set.Lines() {
			if !strings.HasPrefix(l, "/ip/service set reverse-proxy") {
				continue
			}
			if l == "/ip/service set reverse-proxy disabled=yes" {
				found = true
				continue
			}
			t.Errorf("ssh/winbox=%q rendered %q; reverse-proxy is never offered to the household", ssh, l)
		}
		if !found {
			t.Errorf("ssh/winbox=%q: reverse-proxy was not disabled", ssh)
		}
	}
}

// TestTheTwoServiceListsAreDisjointAndComplete holds the exported lists
// against what hardening() actually renders (ruling R46): reconcile's audit
// mirrors this rule in serviceMayBeOn, and a service on neither list — or on
// both — would leave the two disagreeing about what the router should expose.
func TestTheTwoServiceListsAreDisjointAndComplete(t *testing.T) {
	optional := map[string]bool{}
	for _, s := range OptionalServices() {
		optional[s] = true
	}
	for _, s := range AlwaysDisabledServices() {
		if optional[s] {
			t.Errorf("%q is both always disabled and optional", s)
		}
	}
	b := fixtureBuilder(t)
	b.hardening()
	for _, l := range b.set.Lines() {
		rest, ok := strings.CutPrefix(l, "/ip/service set ")
		if !ok {
			continue
		}
		name, _, _ := strings.Cut(rest, " ")
		if optional[name] || name == "www-ssl" {
			continue
		}
		if !containsString(AlwaysDisabledServices(), name) {
			t.Errorf("hardening() writes /ip/service %q, which neither exported list names", name)
		}
		if !strings.Contains(l, "disabled=yes") {
			t.Errorf("%q is on the always-disabled list but rendered as %q", name, l)
		}
	}
}

// TestAdminPassword is the line straight after the service user's key: admin
// gets the password Amberwall keeps, and nothing else.
func TestAdminPassword(t *testing.T) {
	b := fixtureBuilder(t)
	b.adminPassword()
	assertLines(t, b, []string{`/user set admin password="admin-test-password"`})
}

// TestAdminDisable is the script's last line. It only switches admin off:
// admin's password was set straight after the service user's key.
func TestAdminDisable(t *testing.T) {
	b := fixtureBuilder(t)
	b.adminDisable()
	assertLines(t, b, []string{`/user set admin disabled=yes`})
}
