package spike

import (
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
)

// Line formats confirmed against real RouterOS 7.24.1 syslog output (spike S7, Task 19,
// bench hAP ax3, kept as the sanitised samples
// in syslog_test.go). None of the formats originally guessed here were real: there is no
// "dns" prefix on DNS lines, firewall lines carry a `connection-state:` field these didn't
// account for, and Wi-Fi lines carry the SSID in parens plus "signal strength" (not
// "signal") with an optional reason clause. The account/system parsers this file never
// covered (Classify below only ever handled dns/firewall/dhcp/wifi) are now in production
// at internal/collect (Task 19: NewSyslogReceiver, collect.Classify), with their own real
// captured samples. These dns/firewall/dhcp/wifi regexes stay here, still unconfirmed on
// lines/s and CPU cost, for M3's own spikes.
var (
	// DNSQuery matches a query-request line: either a client-relayed query
	// ("query from <ip>: #<id> <name>. <TYPE>") or the router's own local resolution,
	// e.g. its DoH bootstrap ("local query: #<id> <name>. <TYPE>"). Group 1 (source IP)
	// participates but is empty for local queries. TYPE is usually a bare record type
	// (A, AAAA, ...) but RouterOS renders a type it doesn't name as "UNKNOWN (<num>)"
	// (e.g. type 65/HTTPS).
	DNSQuery = regexp.MustCompile(`(?:query from ([0-9a-fA-F.:]+)|local query): #\d+ (\S+?)\.? (\S+(?: \(\d+\))?)$`)

	// DNSDone matches the paired response line: either a resolved answer
	// ("done query: #<id> <name> <addr>") or one of RouterOS's two fixed failure
	// phrases ("dns name exists, but no appropriate record" / "dns server failure").
	// The trailing dot on <name> is present for client-relayed queries but absent for
	// the router's own local queries; both are accepted. New in this rewrite - the
	// original DNSQuery had no equivalent for the response half of a query.
	DNSDone = regexp.MustCompile(`done query: #(\d+) (?:(\S+?)\.? ([0-9a-fA-F.:]+)|(dns name exists, but no appropriate record|dns server failure))$`)

	// FirewallLog matches a threat/rule hit logged by internal/render's raw/filter
	// rules. `connection-state:<state> src-mac <mac>` (LAN-originated hits, e.g.
	// `in:bridge`) is present together or not at all; WAN-originated hits have
	// neither. MAC matching is case-insensitive - real RouterOS reports MACs
	// uppercase, unlike the previous lowercase-only charset.
	FirewallLog = regexp.MustCompile(`(aw-[a-z]+:[^ ]*) (\w+): in:(\S+) out:([^,]+)(?:, connection-state:(\S+) src-mac ([0-9a-fA-F:]+))?, proto (\w+)(?: \((\w+)\))?, ([0-9a-fA-F.:]+?)(?::(\d+))?->([0-9a-fA-F.:]+?)(?::(\d+))?, len (\d+)`)

	// DHCPAssigned matches a fresh lease bind/expiry one-liner. Unchanged: a renew or
	// rebind (the common case) logs neither "assigned" nor "deassigned" at all - see
	// syslog_test.go's real renew samples, which are deliberately left unclassified.
	DHCPAssigned = regexp.MustCompile(`(\S+) (assigned|deassigned) ([0-9.]+) (?:for|from) ([0-9A-F:]{17})(?: (\S+))?`)

	// WifiAssoc matches a connected/disconnected event: `<mac>@<ifc>(<ssid>) <verb>,
	// [<reason>, ]signal strength <n>`. Scoped deliberately to connected/disconnected;
	// the real capture also has associated/disassociated (lower-level 802.11 events
	// that pair with connected/disconnected) which are left unclassified for now.
	WifiAssoc = regexp.MustCompile(`([0-9A-Fa-f:]{17})@(\S+?)\(([^)]*)\) (connected|disconnected)(?:, (.+?))?, signal strength (-?\d+)`)
)

// Classify returns the parser name that matched a syslog message, or "".
func Classify(msg string) string {
	switch {
	case DNSQuery.MatchString(msg), DNSDone.MatchString(msg):
		return "dns"
	case FirewallLog.MatchString(msg):
		return "firewall"
	case DHCPAssigned.MatchString(msg):
		return "dhcp"
	case WifiAssoc.MatchString(msg):
		return "wifi"
	}
	return ""
}

// Listen receives UDP and TCP syslog on addr and prints one line per message with
// its classification, plus a per-10-second rate summary, until the duration elapses.
// Each line also shows collect.Classify's class/event, so a live bench session
// makes it obvious which lines production (internal/collect) already handles
// versus what these still-experimental regexes are exploring for M3.
func Listen(addr string, duration time.Duration, out io.Writer) error {
	udp, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	defer func() { _ = udp.Close() }()
	tcp, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer func() { _ = tcp.Close() }()
	msgs := make(chan string, 1024)
	go func() {
		buf := make([]byte, 65535)
		for {
			n, _, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			msgs <- strings.TrimSpace(string(buf[:n]))
		}
	}()
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				data, _ := io.ReadAll(conn)
				for _, l := range strings.Split(string(data), "\n") {
					if l = strings.TrimSpace(l); l != "" {
						msgs <- l
					}
				}
			}()
		}
	}()
	counts := map[string]int{}
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	end := time.After(duration)
	for {
		select {
		case m := <-msgs:
			kind := Classify(m)
			counts[kind]++
			class, event := collect.Classify(m)
			fmt.Fprintf(out, "[%-8s] %s/%s %s\n", kind, class, event, m)
		case <-tick.C:
			fmt.Fprintf(out, "--- last 10s: %v\n", counts)
			counts = map[string]int{}
		case <-end:
			return nil
		}
	}
}
