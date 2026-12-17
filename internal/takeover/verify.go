package takeover

import (
	"context"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// conn is what the wait produced: a REST client and an SSH session that both
// answer as the service user the take-over created, the address they answered
// at, and the two fingerprints the reset regenerated and step 8 pins.
//
// The wait never hands back a conn without ssh any more: the session is what
// vouches for the certificate before the service password travels (M5c spec
// §3.8), so a router that answers over the web but not to Amberwall's own key
// fails the wait instead, with the dial's error in its sentence. Step 6 still
// names a nil ssh rather than trusting that.
type conn struct {
	client        routeros.Client
	ssh           *routeros.SSH
	host          string
	restFP, sshFP string
	// sshErr is why the SSH half is missing, kept so the wizard can say
	// something better than "not to Amberwall's own key" about a failure the
	// user has no other way to see.
	sshErr error
}

// close drops the SSH session the wait opened. The REST client holds no
// connection of its own worth closing.
func (c *conn) close() {
	if c != nil && c.ssh != nil {
		_ = c.ssh.Close()
		c.ssh = nil
	}
}

// verify is step 6. Every check names itself the way the wizard shows it, so a
// failure reads as "addresses are being handed out" rather than "check 3
// failed", and the result is a reconcile.ProbeResult so the wizard and the
// version record share one shape. The first failure short-circuits the rest
// only where nothing below it could be trusted: Amberwall's own sign-in, and
// a router that did not run every line of its new settings.
//
// resetAt is when the reset went out, which is the only clock the syslog check
// can honestly measure from — the job row's own updated_at moves every time a
// step is persisted, this one included.
func (j *Job) verify(ctx context.Context, c *conn, job *store.TakeoverJob, resetAt time.Time) reconcile.ProbeResult {
	res := reconcile.ProbeResult{OK: true}
	add := func(name string, ok bool, detail string) {
		res.Checks = append(res.Checks, reconcile.ProbeCheck{Name: name, OK: ok, Detail: detail})
		if !ok && res.Failed == "" {
			res.OK, res.Failed = false, name
		}
	}
	warn := func(text string) { res.Warnings = append(res.Warnings, text) }

	// 1. The service user, over REST *and* SSH. Both halves matter: REST is
	//    how every poll and every apply reads the router, and the SSH key is
	//    what the safe-mode guard dials with — a router that answers one and
	//    not the other is not manageable, and finding that out now is the
	//    difference between a named failure and a guard that silently never
	//    opens on the first real apply.
	const signIn = "Amberwall can sign in to the router"
	rows, err := c.client.Print(ctx, "system/resource", &routeros.PrintOptions{PropList: []string{"uptime"}})
	switch {
	case err != nil || len(rows) == 0:
		detail := "the router did not answer as the amberwall user"
		if err != nil {
			detail = checkDetail(err)
		}
		add(signIn, false, detail)
		return res // nothing below this could be trusted
	case c.ssh == nil:
		// A refusal on the router's host key is the router's identity in
		// doubt, not a router that refused Amberwall's own key, so it says
		// the usual sentence alone.
		detail := "the router answered over the web, but not to Amberwall's own key"
		if words, refused := reconcile.MismatchWords(c.sshErr); refused {
			detail = words
		} else if c.sshErr != nil {
			detail += ": " + c.sshErr.Error()
		}
		add(signIn, false, detail)
		return res
	default:
		if _, err := c.ssh.Exec(ctx, "/system/identity/print"); err != nil {
			add(signIn, false, "the router answered over the web, but not to Amberwall's own key: "+err.Error())
			return res
		}
		add(signIn, true, "uptime "+rows[0]["uptime"])
	}

	// 1b. The router ran every line of its new settings. A line it refused
	//     late, after the one that switches its web service on, leaves a
	//     router that answers the sign-in above and every check below, with
	//     admin still on and the lines after the refusal never run
	//     (scriptStopped). The checks below would only add noise. Only the
	//     admin row can say the script stopped without the log naming a line:
	//     the log's header is itself a line failingLine names.
	const ranEveryLine = "the router ran every line of its new settings"
	if stopped, line := j.scriptStopped(ctx, job, c.ssh); stopped {
		if line == "" {
			line = "the router's admin account is still switched on"
		}
		add(ranEveryLine, false, line)
		return res
	}
	add(ranEveryLine, true, "")

	// 2. A DHCP server, enabled: without one, every device on the new network
	//    is off the air whatever else works.
	servers, err := c.client.Print(ctx, "ip/dhcp-server", &routeros.PrintOptions{PropList: []string{"name", "disabled"}})
	enabled := ""
	for _, row := range servers {
		if !isTrue(row["disabled"]) {
			enabled = row["name"]
		}
	}
	switch {
	case err != nil:
		add("addresses are being handed out", false, checkDetail(err))
	case enabled == "":
		add("addresses are being handed out", false, "no network is handing out addresses")
	default:
		add("addresses are being handed out", true, enabled)
	}

	// 3. The internet interface has an address. /ip/address rather than
	//    /ip/route: a router with a lease but no default route is a different
	//    (and rarer) problem than one whose cable is out, and the wizard's copy
	//    differs. The address can come up after REST answers, so the check
	//    waits for it (internetAddress).
	addrs, err := internetAddress(ctx, c.client, job)
	switch {
	case err != nil:
		add("the router has an internet address", false, checkDetail(err))
	case len(addrs) == 0:
		add("the router has an internet address", false,
			"the internet port has no address yet — check the cable and try again")
	default:
		add("the router has an internet address", true, addrs[0]["address"])
	}

	// 4. Names resolve, through the router, from this host. Same seam and same
	//    reasoning as reconcile's own probe (M2a decision P11). run decides
	//    whether this host can make the query at all; a check that cannot be
	//    made is skipped rather than failed.
	if j.resolve == nil {
		add("name lookups", true, "skipped")
	} else if err := j.resolve(ctx, net.JoinHostPort(job.Gateway, "53"), "example.com"); err != nil {
		add("name lookups", false, err.Error())
	} else {
		add("name lookups", true, "example.com")
	}

	// 5. A syslog line has arrived since the reset. This is the one check
	//    whose failure says nothing about the router — a fresh router that has
	//    been up for a minute may genuinely have logged nothing worth
	//    forwarding — so it warns and never fails.
	last := time.Time{}
	if j.cfg.LastSyslogAt != nil {
		last = j.cfg.LastSyslogAt()
	}
	if !last.After(resetAt) {
		add("the router is sending its log", true, "nothing has arrived yet")
		warn("The router has not sent Amberwall any log lines yet. That is normal for the first few minutes; " +
			"the security check will tell you if it stays quiet.")
	} else {
		add("the router is sending its log", true, last.Format(time.RFC3339))
	}

	// 6. Wi-Fi. The renderer switches rows off on purpose: a network the
	//    household unticked, a radio switched off, a band no network uses
	//    (S9-1, bench 2). So check 6 judges only the rows it leaves on, the
	//    same list reconcile's health check requires. A row that is switched
	//    off or missing is a real failure — the network the user just named
	//    is not on the air. running=false is only a warning: on this hardware
	//    running is true solely while a client is associated, so an enabled,
	//    beaconing radio with nobody on it reads false (C1, measured on the
	//    bench).
	if len(j.wifiOn) > 0 {
		ifs, err := c.client.Print(ctx, "interface/wifi",
			&routeros.PrintOptions{PropList: []string{"name", "running", "disabled"}})
		switch {
		case err != nil:
			add("Wi-Fi is switched on", false, checkDetail(err))
		case len(ifs) == 0:
			add("Wi-Fi is switched on", false, "the router has no Wi-Fi networks")
		default:
			if detail := wifiOff(j.wifiOn, ifs); detail != "" {
				add("Wi-Fi is switched on", false, detail)
			} else {
				add("Wi-Fi is switched on", true, "")
				up := false
				for _, row := range ifs {
					if slices.Contains(j.wifiOn, row["name"]) && isTrue(row["running"]) {
						up = true
					}
				}
				if !up {
					warn("No device has joined the Wi-Fi yet. The radios are on; this is what the router " +
						"reports until something connects.")
				}
			}
		}
	}
	return res
}

// wifiOff names the rows among want that the router reports switched off or
// does not have at all, in want's order: "a is switched off", "a and b are
// switched off", "a is switched off; c is not on the router". It returns ""
// when every row in want is present and not switched off.
func wifiOff(want []string, rows []routeros.Object) string {
	// list joins names as "a", "a and b", or "a, b and c".
	list := func(names []string) string {
		switch len(names) {
		case 0:
			return ""
		case 1:
			return names[0]
		case 2:
			return names[0] + " and " + names[1]
		default:
			return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
		}
	}
	var switchedOff, missing []string
	for _, name := range want {
		exists, off := false, false
		for _, row := range rows {
			if row["name"] == name {
				exists, off = true, isTrue(row["disabled"])
				break
			}
		}
		switch {
		case !exists:
			missing = append(missing, name)
		case off:
			switchedOff = append(switchedOff, name)
		}
	}
	var parts []string
	if len(switchedOff) > 0 {
		verb := " are switched off"
		if len(switchedOff) == 1 {
			verb = " is switched off"
		}
		parts = append(parts, list(switchedOff)+verb)
	}
	if len(missing) > 0 {
		verb := " are not on the router"
		if len(missing) == 1 {
			verb = " is not on the router"
		}
		parts = append(parts, list(missing)+verb)
	}
	return strings.Join(parts, "; ")
}

// checkDetail gives the words Apply's checks give for err (reconcile's routerErrorText).
func checkDetail(err error) string {
	if words, refused := reconcile.MismatchWords(err); refused {
		return words
	}
	return err.Error()
}

// internetAddress is check 3's read of /ip/address, narrowed by wanQuery. It
// reads again every ProbeInterval until an address appears, for up to
// WANAddressWait, whatever the kind of connection (launch-safety spec T5): a
// PPPoE session or a slow DHCP lease can come up after the router's REST
// answers. A read that fails is read again too. The job stays at step verify
// meanwhile. When the time is up it hands back the last read, so the check
// fails with the words it always had.
func internetAddress(ctx context.Context, client routeros.Client, job *store.TakeoverJob) ([]routeros.Object, error) {
	query := wanQuery(job)
	giveUp := time.NewTimer(WANAddressWait)
	defer giveUp.Stop()
	for {
		addrs, err := client.Print(ctx, "ip/address",
			&routeros.PrintOptions{PropList: []string{"interface", "address"}, Query: query})
		if err == nil && len(addrs) > 0 {
			return addrs, nil
		}
		select {
		case <-giveUp.C:
			return addrs, err
		case <-ctx.Done():
			return addrs, err
		case <-time.After(ProbeInterval):
		}
	}
}

// wanQuery narrows /ip/address to the interface the internet address arrives
// on, as the wizard's own document names it: the port, or pppoe-wan for a
// PPPoE WAN, whose session's address is never on the port (launch-safety spec
// T5). So a LAN address cannot pass for a WAN lease. A row that will not
// parse leaves the query empty rather than inventing an interface name:
// asking about every address is weaker than asking about the right one, but it
// is still true, and step 8 is where an unreadable document becomes an error.
func wanQuery(job *store.TakeoverJob) []string {
	doc, err := intent.Load(job.Intent)
	if err != nil || doc.WAN.Interface == "" {
		return nil
	}
	return []string{"interface=" + doc.WAN.InternetInterface()}
}

// isTrue reports whether a RouterOS boolean reads true in either spelling: the
// console answers "yes"/"no" and REST answers "true"/"false" on the very menus
// this checks (reconcile's probe carries the same rule for the same reason —
// a check that knew one spelling would read an enabled radio as disabled).
func isTrue(v string) bool { return v == "yes" || v == "true" }
