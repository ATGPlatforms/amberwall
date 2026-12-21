package takeover

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// wifiWarningStart is how the found card's Wi-Fi warning begins (launch-safety
// spec T7). It is what tells that line apart from the other warnings in the
// list, which withWifiWarning leaves alone.
const wifiWarningStart = "The computer running Amberwall is connected to this router over Wi-Fi"

// wifiWarning is the found card's warning for a computer on the router's own
// Wi-Fi (launch-safety spec T7): the set-up restarts the router and replaces
// its Wi-Fi, so the computer loses its link part-way through. ssid is the
// network the computer is on now, from the router's registration table; a row
// that names none gives the warning without one. private says the computer
// is on it by a private Wi-Fi address, a locally administered one, which the
// new Wi-Fi network changes: intent.Defaults reserves it nothing, and the
// warning says what that costs, because Docker publishes Amberwall only on
// AW_BIND_ADDR.
func wifiWarning(ssid string, private bool) string {
	named := ""
	if ssid != "" {
		named = ` ("` + ssid + `")`
	}
	lost := ""
	if private {
		lost = "It uses a private Wi-Fi address, which changes on a new Wi-Fi network, so the set-up can't keep its address. " +
			"On the new Wi-Fi it will probably get a new address. " +
			"Then you can't open Amberwall until you put the new address in .env as AW_BIND_ADDR and run docker compose up -d. "
	}
	return wifiWarningStart + named + ". The set-up restarts the router and replaces its Wi-Fi, " +
		"so that computer will lose its connection part-way through. " + lost +
		"Plug it into one of the router's network ports with a cable before you start."
}

// withWifiWarning is warnings with the Wi-Fi line made to match host: every
// other line as it was, in its order, because the list holds the other
// checks' warnings too (launch-safety spec T11's), and the Wi-Fi line at the
// end while the computer is on the router's Wi-Fi.
func withWifiWarning(warnings []string, host HostSide) []string {
	var out []string
	for _, w := range warnings {
		if !strings.HasPrefix(w, wifiWarningStart) {
			out = append(out, w)
		}
	}
	if host.OnWifi {
		out = append(out, wifiWarning(host.SSID, intent.LocallyAdministered(host.MAC)))
	}
	return out
}

// rereadHost is Review's second look at Amberwall's computer (launch-safety
// spec T7), over Review's own admin session: since the preflight the computer
// may have been plugged in with a cable, or moved onto the router's Wi-Fi. It
// reads the router's interface list on this session first — the facts that
// tell a bridge from a port, as the preflight's own read has them (Any
// MikroTik spec D2) — and re-reads the side against the stored internet path
// and gateway with them. The same list gives each port's link again (Links),
// so what the review says about the cable follows a cable moved since the
// preflight. A read that fails — the interface list, the addresses, the ARP
// table or the Wi-Fi clients — is logged and returns the error, keeping the
// Host, Links and Warnings it had, Port, side and links included: Review
// carries on with the old facts, and Confirm stops before the reset (C7).
//
// The bridge host table read is the one read readHostSide carries on past
// (B2): when only it fails, the host reads as it would without a port — with
// the side unknown on the internet-on-a-bridge path — and Host, Links and
// Warnings are written as after a whole look, with the error still returned.
// Review carries on with what it read, and Confirm still stops before the
// reset (C7).
//
// Every look ends by writing the job's facts with HostReadFailed set when
// the look returns an error and cleared when it returns nil, so Confirm
// knows to look again after any look that failed (G1); the port-only failure
// keeps fresh facts and is marked too.
func rereadHost(ctx context.Context, s *routeros.SSH, job *store.TakeoverJob) error {
	pf, ok := preflightOf(job)
	if !ok {
		return nil
	}
	write := func() {
		if b, merr := json.Marshal(pf); merr == nil {
			job.Facts = b
		}
	}
	facts, err := readInterfaces(ctx, s)
	if err != nil {
		slog.Warn("could not tell which side of the router Amberwall is on", "err", err)
		pf.HostReadFailed = true
		write()
		return err
	}
	host, err := readHostSide(ctx, s, job.HostIP, pf.internetPath(facts), pf.Internet.Gateway, facts)
	if err != nil {
		slog.Warn("could not tell which side of the router Amberwall is on", "err", err)
		if !errors.Is(err, errPortUnread) {
			pf.HostReadFailed = true
			write()
			return err
		}
	}
	pf.Host = host
	pf.Links = portLinks(facts)
	pf.Warnings = withWifiWarning(pf.Warnings, host)
	pf.HostReadFailed = err != nil
	write()
	return err
}

// interfacePrintCmd is the read readInterfaces makes.
const interfacePrintCmd = "/interface/print terse"

// readInterfaces is the router's interface list, read on the session it is
// handed and parsed as GetFactsSSH parses it: the part of the facts that
// tells an interface's kind and its default name (Any MikroTik spec D2).
func readInterfaces(ctx context.Context, s *routeros.SSH) (*routeros.Facts, error) {
	out, err := probeRead(ctx, s, interfacePrintCmd)
	if err != nil {
		return nil, err
	}
	return &routeros.Facts{Interfaces: routeros.InterfacesFromTerse(out)}, nil
}

// cutOffMessage is classify's sentence for a router that went quiet because
// the reset cut the computer running Amberwall off from it by design: the
// settings move that computer's network off its address (renumberMessage),
// the computer was on the Wi-Fi the reset replaced (rejoinMessage), or another
// router on the internet cable uses the same range as the main network
// (upstreamClashMessage, P7). A computer on the Wi-Fi whose network moves as
// well needs a new address either way, so the renumber sentence comes first.
// The clash comes last: renumbering and rejoining the Wi-Fi are the common
// causes, and their sentences already send the household to the same section
// of the guide. ok is false when none applies, and Status.CutOff is ok.
func cutOffMessage(job *store.TakeoverJob) (string, bool) {
	if msg, ok := renumberMessage(job); ok {
		return msg, true
	}
	if msg, ok := rejoinMessage(job); ok {
		return msg, true
	}
	return upstreamClashMessage(job)
}

// rejoinMessage is classify's sentence for a job whose computer was on the
// router's Wi-Fi when the router went quiet (launch-safety spec T7): the reset
// replaced that Wi-Fi, so the router may be fine and only out of the
// computer's reach. It names the Wi-Fi network the computer has to join, the
// main network's in the job's own settings, and ok is false for a computer
// that was not on the Wi-Fi, or settings with no Wi-Fi network on the main
// network to name.
func rejoinMessage(job *store.TakeoverJob) (string, bool) {
	pf, ok := preflightOf(job)
	if !ok || !pf.Host.OnWifi {
		return "", false
	}
	doc, err := intent.Load(job.Intent)
	if err != nil {
		return "", false
	}
	name, ok := mainWifiName(doc)
	if !ok {
		return "", false
	}
	return `Connect the computer running Amberwall to your new Wi-Fi network, "` + name +
		`", with the password you chose, then press Check again.`, true
}

// mainWifiName is the name of the first Wi-Fi network switched on for the
// main network, the one the computer running Amberwall joins.
func mainWifiName(doc *intent.Document) (string, bool) {
	for _, n := range doc.Networks {
		if n.Kind != "main" {
			continue
		}
		for _, ssid := range doc.Wifi.SSIDs {
			if ssid.Network == n.Key && ssid.IsEnabled() {
				return ssid.Name, true
			}
		}
	}
	return "", false
}
