package intent

import "testing"

// TestInternetInterface is the interface each kind of internet connection's
// address arrives on (launch-safety spec T5): the PPPoE client's own interface
// for PPPoE, the physical port for DHCP and a static address.
func TestInternetInterface(t *testing.T) {
	for _, c := range []struct {
		wan  WAN
		want string
	}{
		{WAN{Interface: "ether1", Type: "dhcp"}, "ether1"},
		{WAN{Interface: "ether1", Type: "static", Static: &StaticWAN{Address: "203.0.113.5/29", Gateway: "203.0.113.1"}}, "ether1"},
		{WAN{Interface: "ether1", Type: "pppoe", PPPoE: &PPPoE{Username: "user@isp", Password: "pw"}}, "pppoe-wan"},
		{WAN{Interface: "ether8", Type: "pppoe", PPPoE: &PPPoE{Username: "user@isp", Password: "pw"}}, "pppoe-wan"},
		{WAN{Interface: "ether8", Type: "dhcp"}, "ether8"},
	} {
		if got := c.wan.InternetInterface(); got != c.want {
			t.Errorf("a %s WAN on %s: InternetInterface() = %q, want %q", c.wan.Type, c.wan.Interface, got, c.want)
		}
	}
}
