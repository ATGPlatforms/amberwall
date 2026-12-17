package collect

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// Poller is one polling source. Poll returning ErrDisable removes the poller
// permanently (used by the Wi-Fi poller on menu-less devices). A poller may
// return a final Observation together with ErrDisable, which the Runner emits
// before retiring it, to flush state (the radio poller clears a router's
// failed radios this way).
type Poller interface {
	Name() string
	Interval() time.Duration
	Poll(ctx context.Context, c routeros.Client) (Observation, error)
}

// ErrDisable tells the Runner to stop a poller for good.
var ErrDisable = errors.New("collect: poller disabled")

// DisableReason wraps ErrDisable with the specific reason a poller is
// disabling itself (the Wi-Fi poller disables both
// on a menu-absent 404 and on a present-but-empty interface list, and those
// are not the same finding). errors.Is(err, ErrDisable) still reports true
// for it, so the Runner's disable branch — and any existing caller — needs
// no change beyond reading the reason.
func DisableReason(reason string) error { return &disableErr{reason: reason} }

type disableErr struct{ reason string }

func (e *disableErr) Error() string { return ErrDisable.Error() + ": " + e.reason }
func (e *disableErr) Unwrap() error { return ErrDisable }

// menuAbsent reports whether err means the menu does not exist on this device.
// One definition lives in routeros.IsNotFound; this stays as the collect-side
// name the pollers read better with.
func menuAbsent(err error) bool { return routeros.IsNotFound(err) }

// wanName is the configured WAN interface name the Runner hands the pollers
// that take one. A name can arrive after the pollers started — a version
// became current while the Connect-started runner was already polling — and
// the poll goroutines read it on every poll, so reads and writes share a
// lock. The zero value holds no name: a router never applied to has none,
// and the pollers keep M1's choice.
type wanName struct {
	mu   sync.Mutex
	name string
}

func (w *wanName) set(name string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.name = name
}

func (w *wanName) get() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.name
}

type interfacePoller struct{ wan wanName }

// NewInterfacePoller polls /interface stats every 5 s and derives WAN state
// from /ip/dhcp-client (master §8.1; wan detection per M1 design §4): from
// the WAN interface's own client, once SetWANInterface has named it (M5c
// spec §5.2).
func NewInterfacePoller() Poller { return &interfacePoller{} }

// SetWANInterface names the WAN interface: the current version's
// router.wan_interface, which the Runner passes on (RunnerOptions, and
// Runner.SetWANInterface when it arrives after the runner started). Only that
// interface's DHCP client speaks for the WAN. A router that is connected but
// has never been applied to has no such setting, the Runner names nothing,
// and the poller keeps M1's choice.
func (p *interfacePoller) SetWANInterface(name string) { p.wan.set(name) }

func (*interfacePoller) Name() string            { return "interfaces" }
func (*interfacePoller) Interval() time.Duration { return 5 * time.Second }

func (p *interfacePoller) Poll(ctx context.Context, c routeros.Client) (Observation, error) {
	rows, err := c.Print(ctx, "interface", &routeros.PrintOptions{
		PropList: []string{"name", "rx-byte", "tx-byte", "running", "link-downs"}})
	if err != nil {
		return Observation{}, err
	}
	obs := Observation{Kind: KindInterfaces, At: time.Now(), WANName: p.wan.get()}
	for _, row := range rows {
		rx, err := parseUint(row["rx-byte"])
		if err != nil {
			return Observation{}, err
		}
		tx, err := parseUint(row["tx-byte"])
		if err != nil {
			return Observation{}, err
		}
		ld, err := parseInt(row["link-downs"])
		if err != nil {
			return Observation{}, err
		}
		obs.Interfaces = append(obs.Interfaces, InterfaceStats{
			Name: row["name"], RxBytes: rx, TxBytes: tx, Running: row["running"] == "true", LinkDowns: ld})
	}
	dhcp, err := c.Print(ctx, "ip/dhcp-client", &routeros.PrintOptions{
		PropList: []string{"interface", "status", "address"}})
	switch {
	case err != nil && menuAbsent(err):
		// no DHCP client menu (unusual) — WAN stays unknown
	case err != nil:
		return Observation{}, err
	case len(dhcp) > 0:
		client := p.wanClient(dhcp)
		if client == nil {
			// The WAN interface has no DHCP client: its WAN is static or
			// PPPoE. A client on any other interface is no evidence about
			// the WAN (M5c spec §5.2, ⚑4), so the observation carries no
			// WAN, exactly as when the router has no client at all. It is
			// never an addressless one, which could raise a false
			// "internet down".
			return obs, nil
		}
		w := WANState{Interface: client["interface"], HasAddress: client["address"] != "", Address: client["address"], FromDHCPClient: true}
		for _, st := range obs.Interfaces {
			if st.Name == w.Interface {
				w.Running = st.Running
			}
		}
		obs.WAN = &w
	}
	return obs, nil
}

// wanClient picks the /ip/dhcp-client row that speaks for the WAN, or nil
// when none does. With the WAN interface named, only that interface's rows
// count: a client on any other interface, such as a management link, a spare
// or one left from an earlier configuration, says nothing about the WAN,
// bound or not (M5c spec §5.2, ⚑4). Among the rows that count, a bound one
// wins. RouterOS lists rows in its own order, and taking the first let a
// client on another interface stand in for the WAN and report wan_down
// while the real WAN was up (M1). With no WAN interface named, every row
// counts, which is M1's choice exactly.
func (p *interfacePoller) wanClient(rows []routeros.Object) routeros.Object {
	name := p.wan.get()
	var first routeros.Object
	for _, row := range rows {
		if name != "" && row["interface"] != name {
			continue
		}
		if row["status"] == "bound" {
			return row
		}
		if first == nil {
			first = row
		}
	}
	return first
}

type leasePoller struct{}

// NewLeasePoller polls /ip/dhcp-server/lease every 15 s. Polling is the
// authoritative identity/presence source — renews never reach syslog (spike S7).
func NewLeasePoller() Poller { return leasePoller{} }

func (leasePoller) Name() string            { return "leases" }
func (leasePoller) Interval() time.Duration { return 15 * time.Second }

func (leasePoller) Poll(ctx context.Context, c routeros.Client) (Observation, error) {
	rows, err := c.Print(ctx, "ip/dhcp-server/lease", &routeros.PrintOptions{
		PropList: []string{"mac-address", "address", "active-address", "host-name", "client-id",
			"status", "last-seen", "expires-after", "dynamic", "server"}})
	if err != nil {
		return Observation{}, err
	}
	obs := Observation{Kind: KindLeases, At: time.Now()}
	for _, row := range rows {
		l := Lease{
			MAC:           row["mac-address"],
			Address:       row["address"],
			ActiveAddress: row["active-address"],
			Hostname:      row["host-name"],
			Status:        row["status"],
			Server:        row["server"],
			Dynamic:       row["dynamic"] == "true",
		}
		// ParseUptime answers in seconds; "never" for an unused lease and any
		// junk are errors, which leave LastSeenOK false rather than a zero
		// duration the engine would read as "seen just now".
		if secs, err := ParseUptime(row["last-seen"]); err == nil {
			l.LastSeen = time.Duration(secs) * time.Second
			l.LastSeenOK = true
		}
		obs.Leases = append(obs.Leases, l)
	}
	return obs, nil
}

type resourcePoller struct{}

// NewResourcePoller polls /system/resource (and /system/health where the
// menu exists) every 10 s for the dashboard health tile and reboot detection.
func NewResourcePoller() Poller { return resourcePoller{} }

func (resourcePoller) Name() string            { return "resource" }
func (resourcePoller) Interval() time.Duration { return 10 * time.Second }

func (resourcePoller) Poll(ctx context.Context, c routeros.Client) (Observation, error) {
	rows, err := c.Print(ctx, "system/resource", &routeros.PrintOptions{
		PropList: []string{"uptime", "cpu-load", "free-memory", "total-memory", "version", "board-name"}})
	if err != nil {
		return Observation{}, err
	}
	if len(rows) == 0 {
		return Observation{}, errors.New("collect: empty system/resource")
	}
	row := rows[0]
	up, err := ParseUptime(row["uptime"])
	if err != nil {
		return Observation{}, err
	}
	cpu, err := parseInt(row["cpu-load"])
	if err != nil {
		return Observation{}, err
	}
	free, err := parseUint(row["free-memory"])
	if err != nil {
		return Observation{}, err
	}
	total, err := parseUint(row["total-memory"])
	if err != nil {
		return Observation{}, err
	}
	res := &ResourceStats{UptimeSeconds: up, CPULoad: cpu, FreeMemory: int64(free),
		TotalMemory: int64(total), Version: row["version"], BoardName: row["board-name"]}
	health, err := c.Print(ctx, "system/health", nil)
	switch {
	case err != nil && menuAbsent(err): // CHR and some boards have no health menu
	case err != nil:
		return Observation{}, err
	default:
		for _, h := range health {
			if h["name"] == "temperature" {
				// Malformed temperature is deliberately treated as absent —
				// auxiliary sensor, must not fail the poll; core counters
				// above stay strict.
				if t, err := parseInt(h["value"]); err == nil {
					res.Temperature = &t
				}
			}
		}
	}
	return Observation{Kind: KindResource, At: time.Now(), Resource: res}, nil
}

type arpPoller struct{ wan wanName }

// NewARPPoller polls /ip/arp every 15 s (identity + presence, master §8.1),
// dropping neighbours seen on the WAN side.
//
// The router itself is asked which interfaces those are, through
// /interface/list/member's WAN list, so an interface rename or a second WAN
// needs no configuration here. Before the first apply that list does not exist
// yet, so SetWANInterface provides the intent's WAN interface as a fallback.
// Without this the bench — whose WAN port is plugged into the owner's home
// LAN — inventoried ten of the owner's own hosts, and a real deployment would
// raise new_device for the ISP gateway (M1 carry-forward, spec §12).
func NewARPPoller() Poller { return &arpPoller{} }

// SetWANInterface configures the fallback WAN interface name.
func (p *arpPoller) SetWANInterface(name string) { p.wan.set(name) }

func (*arpPoller) Name() string            { return "arp" }
func (*arpPoller) Interval() time.Duration { return 15 * time.Second }

// wanInterfaces asks the router which interfaces are on the WAN.
func (p *arpPoller) wanInterfaces(ctx context.Context, c routeros.Client) map[string]bool {
	out := map[string]bool{}
	rows, err := c.Print(ctx, "interface/list/member", &routeros.PrintOptions{
		PropList: []string{"interface", "list"}, Query: []string{"list=WAN"}})
	if err == nil {
		for _, row := range rows {
			out[row["interface"]] = true
		}
	}
	if name := p.wan.get(); len(out) == 0 && name != "" {
		out[name] = true
	}
	return out
}

func (p *arpPoller) Poll(ctx context.Context, c routeros.Client) (Observation, error) {
	wan := p.wanInterfaces(ctx, c)
	rows, err := c.Print(ctx, "ip/arp", &routeros.PrintOptions{
		PropList: []string{"address", "mac-address", "interface", "complete"}})
	if err != nil {
		return Observation{}, err
	}
	obs := Observation{Kind: KindARP, At: time.Now()}
	for _, row := range rows {
		if wan[row["interface"]] {
			continue
		}
		obs.ARP = append(obs.ARP, ARPEntry{Address: row["address"], MAC: row["mac-address"],
			Interface: row["interface"], Complete: row["complete"] == "true"})
	}
	return obs, nil
}

type wifiPoller struct{}

// NewWifiPoller polls /interface/wifi/registration-table every 15 s. On
// devices with no wifi capability (RB5009, CHR) it returns ErrDisable and the
// Runner retires it with one log line (M1 design §4). Wi-Fi presence/health
// comes from this table, never from the generic interface `running` flag
// (spike S10 binding).
//
// RouterOS's single combined package (7.13+) no longer 404s /interface/wifi
// on hardware-less platforms the way older, separately-packaged RouterOS
// did — the menu exists and answers 200 with zero rows (confirmed live
// against a CHR 7.24.1 in Task 17's CI rig; the pre-existing menu-absent-only
// check never fired there, so the poller polled forever instead of
// disabling). So disabling on menu-absent alone is not enough: this also
// checks /interface/wifi (the interface list, present regardless of radio
// state or client count) and disables when it is empty too. It must stay a
// separate check from the registration-table itself, which is legitimately
// empty on a real, working Wi-Fi router whenever no client is currently
// connected — that must not disable the poller.
func NewWifiPoller() Poller { return wifiPoller{} }

func (wifiPoller) Name() string            { return "wifi" }
func (wifiPoller) Interval() time.Duration { return 15 * time.Second }

func (wifiPoller) Poll(ctx context.Context, c routeros.Client) (Observation, error) {
	ifaces, err := c.Print(ctx, "interface/wifi", &routeros.PrintOptions{PropList: []string{"name"}})
	switch {
	case err != nil && menuAbsent(err):
		return Observation{}, DisableReason("menu absent on this device")
	case err != nil:
		return Observation{}, err
	case len(ifaces) == 0:
		return Observation{}, DisableReason("no wireless interfaces on this device")
	}
	rows, err := c.Print(ctx, "interface/wifi/registration-table", &routeros.PrintOptions{
		PropList: []string{"mac-address", "interface", "ssid", "signal", "tx-rate", "rx-rate", "uptime"}})
	if err != nil {
		if menuAbsent(err) {
			return Observation{}, DisableReason("menu absent on this device")
		}
		return Observation{}, err
	}
	obs := Observation{Kind: KindWifi, At: time.Now()}
	for _, row := range rows {
		sig, err := parseInt(row["signal"])
		if err != nil {
			return Observation{}, err
		}
		obs.Wifi = append(obs.Wifi, WifiReg{MAC: row["mac-address"], Interface: row["interface"],
			SSID: row["ssid"], Signal: sig, TxRate: row["tx-rate"], RxRate: row["rx-rate"]})
	}
	return obs, nil
}
