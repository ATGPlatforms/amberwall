package collect

import (
	"bufio"
	"encoding/binary"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// routeTable is the kernel's route table. Tests point it at a file of their
// own.
var routeTable = "/proc/net/route"

// DefaultGateway is this computer's default gateway, read from the kernel's
// route table. Inside a Docker container it is Docker's own address on the
// container's network, which Docker Desktop hands every line over from.
// Where there is no such table, as outside Linux, it returns false.
func DefaultGateway() (netip.Addr, bool) {
	f, err := os.Open(routeTable)
	if err != nil {
		return netip.Addr{}, false
	}
	defer func() { _ = f.Close() }()
	return defaultGateway(f)
}

// defaultGateway reads a route table in /proc/net/route's format and returns
// the gateway of its first default route, the first with mask 0 that goes
// through a gateway. The table prints each address as the number its four
// bytes make on this computer.
func defaultGateway(r io.Reader) (netip.Addr, bool) {
	sc := bufio.NewScanner(r)
	sc.Scan() // the header
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 || f[7] != "00000000" {
			continue
		}
		gw, _ := strconv.ParseUint(f[2], 16, 32) // 0 when it is not a number
		if gw == 0 {
			continue // a default route through a device alone
		}
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], uint32(gw))
		return netip.AddrFrom4(b), true
	}
	return netip.Addr{}, false
}
