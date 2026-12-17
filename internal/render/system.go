package render

import (
	"strconv"

	"github.com/ATGPlatforms/amberwall/internal/render/cacerts"
)

// cacertsFileName is cacerts.FileName repeated as a package constant so the
// raw import line below reads as plainly as every other rendered line.
const cacertsFileName = cacerts.FileName

const (
	// The two numeric addresses come first so the router can set its clock
	// without a lookup: one whose clock is behind its encrypted-DNS
	// provider's certificate can't look anything up, so it could never
	// resolve the names below it. Cloudflare publishes the addresses at
	// developers.cloudflare.com/time-services/ntp/usage/. Plain and
	// encrypted DNS get the same list.
	ntpServers = "162.159.200.123,162.159.200.1,time.cloudflare.com,pool.ntp.org"
	// remoteLogAction is deliberately hyphen-free: confirmed against a real hAP ax3
	// on RouterOS 7.24.1 (Task 19 S3, discovered while completing the take-over's
	// remote-logging setup by hand after a partial apply, having first tried the
	// usual "aw-<key>" convention as "aw-remote") that
	// /system/logging/action's own "name" property rejects anything but letters
	// and numbers ("action name can contain only letters and numbers") - unlike
	// every other named object in this renderer (DHCP servers, pools, wifi
	// channels, ...), all of which accept the "aw-<key>" convention fine on the
	// same router. Not caught by /import ... dry-run either, the same as the
	// WireGuard private-key bug found earlier in this same apply.
	remoteLogAction = "awremote"
	// routerosSSHKeyComment must equal routeros.SSHKeyComment. render cannot
	// import routeros (master §4.3), so the value is written twice and
	// TestSSHKeyCommentMatchesTheRenderer (internal/routeros) keeps them in step.
	routerosSSHKeyComment = "amberwall"
)

// logTopics are forwarded to the Amberwall host, in this order.
var logTopics = []string{"firewall", "dhcp", "wireless", "system", "account", "critical", "error", "warning", "dns,!packet"}

// serviceUser renders the Amberwall user and its SSH key, the first thing the
// take-over script does (M5c spec §2.6, step 1). The router stops a script at
// the first line it refuses, and what ran before that line is what is left,
// so whichever later line the router refuses, the way Amberwall signs in is
// already there. Every value here is Amberwall's own.
func (b *builder) serviceUser() {
	// amberwall is a member of RouterOS's own built-in "full" group, not a
	// distinctly-named custom group: confirmed on the bench (Task 19 spike S3,
	// third apply, then the owner's own live experiment) that RouterOS's refusal
	// to disable the last full-access user is decided by literal membership of
	// the built-in "full" group, not by policy content - a custom group with a
	// byte-for-byte identical policy list still didn't count. There is no reduced
	// policy left to render; amberwall has every RouterOS right.
	b.add("/user", "user:amberwall", map[string]string{"name": "amberwall", "group": "full", "password": b.params.AmberwallPassword})
	// The reset wipes /user/ssh-keys with everything else, so this removal is
	// a no-op on a genuine take-over; it matters on a re-run against a router
	// that already carries a key from a previous attempt (Task 5).
	b.raw("/user/ssh-keys remove [find user=amberwall info=" + routerosSSHKeyComment + "]")
	b.raw("/user/ssh-keys import public-key-file=" + b.params.SSHPublicKeyFile + " user=amberwall")
}

// system renders identity, clock, NTP, the REST certificate and the CA
// bundle. It runs after the service user, the LAN core and the WAN (M5c spec
// §2.6, step 4): the identity and the time zone come from the household's
// settings, and a value the router refuses shows only when it runs (Spike 4),
// so one it refuses now stops a script that has already left the router
// reachable. The certificate is signed here, before hardening's www-ssl line
// uses it.
func (b *builder) system() {
	b.setp("/system/identity", "", "", map[string]string{"name": b.doc.Router.Identity})
	// time-zone-autodetect defaults to "yes" on RouterOS and silently overrides an
	// explicit time-zone-name once /ip/cloud's DDNS connects and reports a
	// geolocation guess - confirmed reproducible on the bench (Task 19 spike S3,
	// both apply attempts): the log shows time-zone-name=Europe/London being set
	// without error, but /system/clock/print later reads Europe/Zurich. Render
	// must turn autodetect off so the intent's timezone is authoritative.
	b.setp("/system/clock", "", "", map[string]string{"time-zone-name": b.doc.Router.Timezone, "time-zone-autodetect": "no"})
	b.setp("/system/ntp/client", "", "", map[string]string{"enabled": "yes", "servers": ntpServers})
	// key-cert-sign is required: RouterOS 7 refuses to self-sign without it.
	b.add("/certificate", "", map[string]string{
		"name": b.params.CertName, "common-name": b.doc.Router.Identity, "days-valid": "3650",
		"key-size": "2048", "key-usage": "key-cert-sign,digital-signature,key-encipherment,tls-server",
	})
	b.raw("/certificate sign " + b.params.CertName)
	b.raw(":delay 3s")
	// RouterOS imports every certificate in a multi-cert PEM with one call.
	// passphrase="" is required even for an unencrypted file, the same way
	// /system/backup load is.
	//
	// UNVERIFIED on real hardware as of this task: nothing in this repository
	// or in the Phase 0 spikes has ever run /certificate import. Task 14's CHR
	// rig test is what proves this spelling, by asserting the router holds the
	// bundle's certificates afterwards — RouterOS prints errors with exit
	// status 0, so a zero exit would prove nothing.
	b.raw(`/certificate import file-name=` + cacertsFileName + ` passphrase=""`)
}

// alwaysDisabledServices are the /ip/service rows Amberwall switches off on
// every apply, whatever the household's document says — the ones it never
// offers as a choice at all. optionalServices are the only two it does offer;
// www-ssl, the service Amberwall itself reaches the router through, is neither.
//
// reverse-proxy is on the first list because RouterOS 7.24.1 ships it enabled
// and nothing here ever switched it off: the CHR rig's audit item four failed
// on every single fresh take-over because of it (ruling R46), and a TLS
// handshake on 443 against a router Amberwall has never touched is answered by
// this service and reset. It is deliberately a named list
// rather than a `:foreach` over whatever /ip/service happens to hold — the
// audit item is the safety net for the names this list does not know yet,
// which is exactly how this one was found.
var (
	alwaysDisabledServices = []string{"telnet", "ftp", "www", "api", "api-ssl", "reverse-proxy"}
	optionalServices       = []string{"ssh", "winbox"}
)

// AlwaysDisabledServices and OptionalServices hand those two lists out, so
// reconcile's audit can mirror the renderer's rule instead of keeping its own
// copy of it (ruling R46: a service moved between the two lists, or added to
// either, must not need a second edit somewhere else to stay honest). Both
// return a copy: the caller may not change what the renderer will do.
//
// The pairing is the declared contract, not a claim about today's callers:
// only OptionalServices is read outside this package (reconcile's audit item
// four), and this one is here so a reader of either list finds both, and so
// the audit has one place to reach for when it needs the other half.
func AlwaysDisabledServices() []string { return append([]string(nil), alwaysDisabledServices...) }

// OptionalServices returns the services the household may switch on.
func OptionalServices() []string { return append([]string(nil), optionalServices...) }

// hardening renders service exposure and remote logging. MAC-level access and
// discovery are limited earlier, in the early guard (launch-safety spec T2).
func (b *builder) hardening() {
	mgmt := b.managementAddresses()
	for _, svc := range alwaysDisabledServices {
		b.setp("/ip/service", svc, "", map[string]string{"disabled": "yes"})
	}
	// A service the household switched off keeps its management addresses
	// (M5b spec §4.7): the row is complete in both states, and a service
	// someone switches back on by hand is still reachable only from them.
	for _, svc := range optionalServices {
		b.setp("/ip/service", svc, "", map[string]string{"address": mgmt, "disabled": yesno(b.doc.Security.Services[svc] == "off")})
	}
	b.setp("/ip/service", "www-ssl", "", map[string]string{"address": mgmt, "certificate": b.params.CertName, "disabled": "no"})
	b.setp("/ip/ssh", "", "", map[string]string{"strong-crypto": "yes"})
	b.setp("/tool/bandwidth-server", "", "", map[string]string{"enabled": "no"})
	b.setp("/ip/upnp", "", "", map[string]string{"enabled": "no"})
	// remote-log-format=syslog replaces the older bare "bsd-syslog=yes" boolean:
	// confirmed against a real hAP ax3 on RouterOS 7.24.1 (Task 19 spike S3), whose
	// /system/logging/action has no "bsd-syslog" property at all ("bad parameter
	// bsd-syslog"), and whose remote-log-format is an enum (default "default") that
	// does not itself accept a "bsd-syslog" value ("syntax error") - it must be set
	// to "syslog" first, which then exposes a syslog-time-format property (among
	// others: syslog-severity, add-topics-string) that defaults to "bsd-syslog" on
	// its own, so nothing further needs to be set for BSD-syslog-formatted output.
	// syslog-facility (already rendered below) is one of that same newly-exposed
	// property family. remote-protocol (default "udp") also exists on this menu -
	// spike S7 decides whether to render remote-protocol=tcp.
	b.add("/system/logging/action", "", map[string]string{
		"name": remoteLogAction, "target": "remote", "remote": b.params.LogTarget(), "remote-port": strconv.Itoa(b.params.SyslogPort),
		"src-address": b.mainNetwork().Gateway, "remote-log-format": "syslog", "syslog-facility": "daemon",
	})
	for _, topic := range logTopics {
		b.add("/system/logging", "", map[string]string{"topics": topic, "action": remoteLogAction})
	}
}

// adminPassword gives admin the password Amberwall keeps, straight after the
// service user's key. The reset leaves admin with no password, and from this
// line on it has one nobody can guess, for the rest of the script and after.
func (b *builder) adminPassword() {
	b.setp("/user", "admin", "", map[string]string{"password": b.params.AdminPassword})
}

// adminDisable is the very last command: it switches admin off and does
// nothing else, so a disabled admin says the router ran every line.
func (b *builder) adminDisable() {
	b.setp("/user", "admin", "", map[string]string{"disabled": "yes"})
}
