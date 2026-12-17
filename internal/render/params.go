package render

// Params are host-side inputs that are not part of the intent document.
type Params struct {
	HostIP string // Amberwall host address: management list, and the log's target unless SyslogTarget is set
	// SyslogTarget is where the router sends its log when that is not HostIP:
	// AW_BIND_ADDR, when it names one IPv4 address and AW_HOST_IP is unset.
	// Empty means HostIP. LogTarget decides between the two.
	SyslogTarget      string
	SyslogPort        int
	AmberwallPassword string // password for the router user "amberwall"
	AdminPassword     string // password set on "admin" before it is disabled
	SSHPublicKeyFile  string // file already uploaded to the router, e.g. "amberwall.pub"
	CertName          string // certificate used by www-ssl
	// DNSCacheKiB is the router's /ip/dns cache-size, computed by
	// internal/feeds from the enabled lists' entry counts at render time
	// (M3a D7: a refresh between applies never creates drift; the new value
	// lands at the next apply). 0 means the floor.
	//
	// There is no DoHResolvers field any more: the aw-doh-resolvers rows left
	// the rendered set in M3b (spec §6, D4) and reconcile.ListSync owns them.
	DNSCacheKiB int
}

// LogTarget is the address the router sends its log to: SyslogTarget when it
// is set, and HostIP otherwise. The renderer and the security check's log
// item both take it from here, so they never disagree.
func (p Params) LogTarget() string {
	if p.SyslogTarget != "" {
		return p.SyslogTarget
	}
	return p.HostIP
}

func (p Params) withDefaults() Params {
	if p.SyslogPort == 0 {
		p.SyslogPort = 514
	}
	if p.SSHPublicKeyFile == "" {
		p.SSHPublicKeyFile = "amberwall.pub"
	}
	if p.CertName == "" {
		p.CertName = "aw-rest"
	}
	if p.DNSCacheKiB == 0 {
		p.DNSCacheKiB = dnsCacheFloorKiB
	}
	return p
}
