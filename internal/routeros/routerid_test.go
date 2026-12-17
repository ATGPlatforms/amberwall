package routeros

import "testing"

// TestRouterIDPrefersTheSerial is O1's ⚑: the serial when there is one, the
// host key otherwise, and no ID from nothing.
func TestRouterIDPrefersTheSerial(t *testing.T) {
	for _, tc := range []struct{ serial, fingerprint, want string }{
		{"TESTSERIAL013", "SHA256:abc", "serial:TESTSERIAL013"},
		{"TESTSERIAL013", "", "serial:TESTSERIAL013"},
		{"", "SHA256:abc", "hostkey:SHA256:abc"},
		{"", "", ""},
	} {
		if got := RouterID(tc.serial, tc.fingerprint); got != tc.want {
			t.Errorf("RouterID(%q, %q) = %q, want %q", tc.serial, tc.fingerprint, got, tc.want)
		}
	}
}
