package engine

//go:generate go run ./genoui

import (
	"fmt"
	"net"
)

// vendorFor maps a MAC to its IEEE vendor name via the generated snapshot
// table (master §8.3). Locally-administered (randomized) MACs have no vendor.
func vendorFor(mac string) string {
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) != 6 {
		return ""
	}
	if hw[0]&0x02 != 0 {
		return ""
	}
	return ouiTable[fmt.Sprintf("%02X%02X%02X", hw[0], hw[1], hw[2])]
}
