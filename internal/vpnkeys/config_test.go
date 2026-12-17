package vpnkeys

import (
	"strings"
	"testing"
)

func TestRenderWritesAConfigWireGuardAccepts(t *testing.T) {
	c := ClientConfig{
		PrivateKey:      "cHJpdmF0ZUtleUJ5dGVzMTIzNDU2Nzg5MDEyMzQ1Ng==",
		Address:         "10.44.0.2/32",
		DNS:             "10.44.0.1",
		RouterPublicKey: "cHVibGljS2V5Qnl0ZXMxMjM0NTY3ODkwMTIzNDU2Nzg=",
		Endpoint:        "vpn.example.com:13231",
		AllowedIPs:      []string{"192.168.88.0/24", "10.44.0.0/24"},
	}
	want := strings.Join([]string{
		"[Interface]",
		"PrivateKey = cHJpdmF0ZUtleUJ5dGVzMTIzNDU2Nzg5MDEyMzQ1Ng==",
		"Address = 10.44.0.2/32",
		"DNS = 10.44.0.1",
		"",
		"[Peer]",
		"PublicKey = cHVibGljS2V5Qnl0ZXMxMjM0NTY3ODkwMTIzNDU2Nzg=",
		"Endpoint = vpn.example.com:13231",
		"AllowedIPs = 192.168.88.0/24, 10.44.0.0/24",
		"PersistentKeepalive = 25",
		"",
	}, "\n")
	if got := c.Render(); got != want {
		t.Fatalf("Render() =\n%q\nwant\n%q", got, want)
	}
}

func TestRenderJoinsASingleAllowedIP(t *testing.T) {
	c := ClientConfig{AllowedIPs: []string{"0.0.0.0/0"}}
	if !strings.Contains(c.Render(), "AllowedIPs = 0.0.0.0/0\n") {
		t.Fatalf("Render() did not carry the single AllowedIPs entry:\n%s", c.Render())
	}
}
