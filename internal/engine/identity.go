package engine

import (
	"net"
	"strings"
)

// normalizeMAC canonicalises a MAC to upper-case colon form ("AA:BB:…").
func normalizeMAC(s string) (string, bool) {
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 {
		return "", false
	}
	return strings.ToUpper(hw.String()), true
}

// isRandomizedMAC reports the locally-administered unicast bit pattern that
// client MAC randomisation uses (master §8.3). Per-SSID private MACs are the
// common case on modern clients (spike S10), so this flag drives the merge UI.
func isRandomizedMAC(mac string) bool {
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) != 6 {
		return false
	}
	return hw[0]&0x02 != 0 && hw[0]&0x01 == 0
}
