package collect

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// routeHex is an address as /proc/net/route prints it: its four bytes, in
// the order they sit in memory, read as one number on this computer.
func routeHex(a string) string {
	b := netip.MustParseAddr(a).As4()
	return fmt.Sprintf("%08X", binary.NativeEndian.Uint32(b[:]))
}

// TestDefaultGatewayIsTheDefaultRoutesGateway: Amberwall reads its default
// gateway from the kernel's route table. Inside a Docker container, that is
// Docker's own address on the container's network.
func TestDefaultGatewayIsTheDefaultRoutesGateway(t *testing.T) {
	const head = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
	route := func(iface, dest, gw, mask string) string {
		return fmt.Sprintf("%s\t%s\t%s\t0003\t0\t0\t0\t%s\t0\t0\t0\n", iface, routeHex(dest), routeHex(gw), routeHex(mask))
	}
	for _, tc := range []struct {
		name  string
		table string
		want  string // "" means no gateway
	}{
		{"a container on Docker's network",
			route("eth0", "0.0.0.0", "192.0.2.1", "0.0.0.0") + route("eth0", "192.0.2.0", "0.0.0.0", "255.255.255.0"),
			"192.0.2.1"},
		{"a VPN's two halves come before the default route",
			route("tun0", "0.0.0.0", "198.51.100.1", "128.0.0.0") + route("tun0", "128.0.0.0", "198.51.100.1", "128.0.0.0") +
				route("eth0", "0.0.0.0", "192.168.88.1", "0.0.0.0"),
			"192.168.88.1"},
		{"a default route through a device alone has no gateway",
			route("ppp0", "0.0.0.0", "0.0.0.0", "0.0.0.0"), ""},
		{"a line cut short is skipped",
			"eth0\t00000000\n" + route("eth0", "0.0.0.0", "192.168.88.1", "0.0.0.0"), "192.168.88.1"},
		{"no default route",
			route("eth0", "192.168.88.0", "0.0.0.0", "255.255.255.0"), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := defaultGateway(strings.NewReader(head + tc.table))
			if tc.want == "" {
				if ok {
					t.Fatalf("the gateway is %s, want none", got)
				}
				return
			}
			if !ok || got != netip.MustParseAddr(tc.want) {
				t.Fatalf("the gateway is %s (%v), want %s", got, ok, tc.want)
			}
		})
	}
}

// TestDefaultGatewayReadsTheKernelsRouteTable: DefaultGateway reads the
// kernel's route table, and a table it cannot open gives no gateway.
func TestDefaultGatewayReadsTheKernelsRouteTable(t *testing.T) {
	if routeTable != "/proc/net/route" {
		t.Fatalf("the route table is %q, want /proc/net/route", routeTable)
	}
	old := routeTable
	t.Cleanup(func() { routeTable = old })
	const head = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
	line := fmt.Sprintf("eth0\t%s\t%s\t0003\t0\t0\t0\t%s\t0\t0\t0\n", routeHex("0.0.0.0"), routeHex("192.0.2.1"), routeHex("0.0.0.0"))
	routeTable = filepath.Join(t.TempDir(), "route")
	if err := os.WriteFile(routeTable, []byte(head+line), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, ok := DefaultGateway(); !ok || got != netip.MustParseAddr("192.0.2.1") {
		t.Fatalf("the gateway is %s (%v), want 192.0.2.1", got, ok)
	}
	routeTable = filepath.Join(t.TempDir(), "missing")
	if got, ok := DefaultGateway(); ok {
		t.Fatalf("the gateway is %s, want none from a table that cannot be opened", got)
	}
}
