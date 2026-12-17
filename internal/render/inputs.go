package render

// Inputs are the render parameters a version records beside its rendered set
// (M5b spec §6.1): all of Params except the two passwords. The leftovers pass
// re-renders a version from them, so a list refresh or a host that has moved
// since is never mistaken for a change in what Amberwall writes.
//
// They are stored in the clear, so nothing secret may join them;
// TestInputsCarryEveryParamButTheSecrets holds Params and Inputs together.
// The JSON names are a stored format: renaming one makes every recorded
// version read back without that input.
type Inputs struct {
	HostIP           string `json:"hostIP"`
	SyslogTarget     string `json:"syslogTarget"`
	SyslogPort       int    `json:"syslogPort"`
	SSHPublicKeyFile string `json:"sshPublicKeyFile"`
	CertName         string `json:"certName"`
	DNSCacheKiB      int    `json:"dnsCacheKiB"`
}

// Inputs is p without its secrets, as the caller built it rather than as
// withDefaults completes it: a default a later Amberwall changes re-renders as
// the new default, which is what that Amberwall writes.
func (p Params) Inputs() Inputs {
	return Inputs{HostIP: p.HostIP, SyslogTarget: p.SyslogTarget, SyslogPort: p.SyslogPort, SSHPublicKeyFile: p.SSHPublicKeyFile,
		CertName: p.CertName, DNSCacheKiB: p.DNSCacheKiB}
}

// Params puts the secrets back.
func (in Inputs) Params(amberwallPassword, adminPassword string) Params {
	return Params{HostIP: in.HostIP, SyslogTarget: in.SyslogTarget, SyslogPort: in.SyslogPort, AmberwallPassword: amberwallPassword,
		AdminPassword: adminPassword, SSHPublicKeyFile: in.SSHPublicKeyFile, CertName: in.CertName,
		DNSCacheKiB: in.DNSCacheKiB}
}
