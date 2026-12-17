package vpnkeys

import "strings"

// ClientConfig is everything one peer needs to dial home.
type ClientConfig struct {
	PrivateKey      string // the peer's, shown once
	Address         string // the peer's /32
	DNS             string // the VPN gateway address, bare (no prefix)
	RouterPublicKey string
	Endpoint        string   // host:port
	AllowedIPs      []string // see Render
}

// Render returns the config text a QR encodes. It is the tested artefact; the
// QR is only a rendering of it.
func (c ClientConfig) Render() string {
	return strings.Join([]string{
		"[Interface]",
		"PrivateKey = " + c.PrivateKey,
		"Address = " + c.Address,
		"DNS = " + c.DNS,
		"",
		"[Peer]",
		"PublicKey = " + c.RouterPublicKey,
		"Endpoint = " + c.Endpoint,
		"AllowedIPs = " + strings.Join(c.AllowedIPs, ", "),
		"PersistentKeepalive = 25",
		"",
	}, "\n")
}
