package takeover

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// checkAgainstRouter is spec §2.6's check of the take-over's settings, which
// PutIntent and Review both make before anything reaches the router: every
// rule, the strict tier's included, since the take-over has no earlier
// settings to grandfather (spec §2.1); then the settings against what step 1
// found on this router (factsProblems). A facts problem where a rule has
// already refused is left out, so the household reads one sentence for each
// mistake. Step 1 reads the router's part into every job it offers settings
// for, so facts that carry none — a row written without any, or facts that
// cannot be read — have nothing to check the settings against, and the rules
// alone decide.
func checkAgainstRouter(doc *intent.Document, job *store.TakeoverJob) error {
	if problems := routerProblems(doc, job); len(problems) > 0 {
		return refuse(problems)
	}
	return nil
}

// routerProblems is every problem checkAgainstRouter refuses, in its order.
// statusOf lists them, in place, for the settings a household has chosen, so
// restored settings show what doesn't fit this router before Review refuses
// them (spec §3.9).
func routerProblems(doc *intent.Document, job *store.TakeoverJob) []intent.Problem {
	problems := intent.Check(doc)
	if pf, _ := preflightOf(job); len(pf.Hardware.Ports) > 0 {
		placed := map[string]bool{}
		for _, p := range problems {
			placed[p.Path] = true
		}
		for _, p := range factsProblems(doc, pf) {
			if !placed[p.Path] {
				problems = append(problems, p)
			}
		}
	}
	return problems
}

// factsProblems is the settings checked against the router step 1 read (spec
// §2.6): what is left here is the settings against the router's upstream
// network (launch-safety spec T1) — no network, nor remote access while it is
// on, overlaps the network on the router's internet port, when step 1 read
// one: the router would have one range on both of its sides. The ports and
// the radios are the strict tier's own since Any MikroTik task 2 (the document
// is fitted against the router's part before it is checked, so intent.Check
// refuses a port or a radio the router does not have), and the model
// comparison went with the profile tables: the door fits what it is given
// against the part instead (PutIntent). The internet port the household picks
// is checked against the port the cable was found in, and, while the cable is
// to move there, so are the networks' ports. A job whose facts carry no part
// has nothing to check the settings against, and the rules alone decide.
func factsProblems(doc *intent.Document, pf Preflight) []intent.Problem {
	var out []intent.Problem
	add := func(path, rule, format string, args ...any) {
		out = append(out, intent.Problem{Path: path, Rule: rule, Message: fmt.Sprintf(format, args...)})
	}
	// Remote access only while it is on, as the rules check its range only
	// then (intent's remote-access-subnet-overlap).
	if upstream, err := netip.ParsePrefix(pf.Host.UpstreamSubnet); err == nil {
		onUpstream := func(path, subnet string) {
			if p, err := netip.ParsePrefix(subnet); err == nil && p.Overlaps(upstream) {
				add(path, "network-overlaps-upstream",
					"Your other router already uses %s, so this router's networks can't use it too. Choose a different range.", pf.Host.UpstreamSubnet)
			}
		}
		for i, n := range doc.Networks {
			onUpstream(itemPath("networks", n.Key, i)+".subnet", n.Subnet)
		}
		if doc.VPN.WireGuard.Enabled {
			onUpstream("vpn.wireguard.subnet", doc.VPN.WireGuard.Subnet)
		}
	}
	// The internet-port choice (Any MikroTik spec D2): F is the port the
	// finder found, P the settings'. The ticked rows of the table refuse;
	// the warning sits in portMoveWarnings, beside the renumber one.
	if f := pf.Internet.Port; f != "" && doc.WAN.Interface != "" && doc.WAN.Interface != f {
		switch pf.Host.Side {
		case sideLAN:
			// The household moves the cable to P when the router restarts.
			// Until then, a network on F would have the router hand out
			// addresses on its internet side. F joins the main network later,
			// in a change the take-over offers once it sees the internet on P.
			// With no cable in F now, the router's settings still use F for
			// the internet, and the sentence says so rather than where the
			// cable is.
			cable := "Your internet cable is in " + f + " now"
			if cableOut(pf) {
				cable = "Your internet cable isn't plugged in now, and the router's settings use " + f + " for the internet"
			}
			for i, n := range doc.Networks {
				if slices.Contains(n.Ports, f) {
					add(itemPath("networks", n.Key, i)+".ports["+f+"]", "internet-cable-port-in-network",
						"%s, so %s can't be on a network during the set-up. "+
							"Once the cable is in %s, Amberwall offers a change that adds it to %s.",
						cable, f, doc.WAN.Interface, mainName(doc))
				}
			}
		case sideWAN:
			add("wan.interface", "internet-port-stays",
				"The computer running Amberwall reaches this router through %s, so that has to be the internet port.", f)
		case sideRouted:
			add("wan.interface", "internet-port-stays",
				"The computer running Amberwall reaches this router from beyond another router, so the internet port has to stay %s.", f)
		case "":
			add("wan.interface", "internet-port-stays",
				"Amberwall couldn't tell how its computer reaches this router, so the internet port has to stay %s.", f)
		}
	}
	if p := doc.WAN.Interface; p != "" && pf.Host.Port != "" && p == pf.Host.Port {
		add("wan.interface", "internet-port-is-amberwalls",
			"The computer running Amberwall is plugged into %s, so that can't be the internet port. Choose another, or plug the computer into another port first.", p)
	}
	return out
}

// mainName is the name of the settings' main network, for a sentence that
// names it; "" when there is none.
func mainName(doc *intent.Document) string {
	for _, n := range doc.Networks {
		if n.Kind == "main" {
			return n.Name
		}
	}
	return ""
}

// renumberWords is launch-safety spec T1's renumber warning, word for word,
// with the address of Amberwall's computer to fill in.
const renumberWords = "The computer running Amberwall is on this network now, at %s. After this change it needs a new address, " +
	"which it gets the next time it renews its lease. If Amberwall can't find the router after the restart, unplug " +
	"that computer's network cable for ten seconds, then press Check again. If you open Amberwall by its address, " +
	"that address changes too, and AW_BASE_URL, which notification links use, may need updating. " +
	"Under Docker, put the new address in .env as AW_BIND_ADDR, then run docker compose up -d."

// renumberWarnings is launch-safety spec T1's renumber warning, placed at the
// main network's subnet. Amberwall's computer is on the router's own network
// (side lan), and the main network in doc no longer holds its address,
// because the household moved it or Defaults fell back from the range the
// router has: after the reset the computer needs a new address, and so may
// the address Amberwall is opened by. statusOf and Review show it, and
// nothing refuses it. A computer on any other side keeps its address through
// the reset. Facts, an address or a subnet that can't be read warn of
// nothing: the rules already speak for a subnet that doesn't parse.
func renumberWarnings(doc *intent.Document, job *store.TakeoverJob) []Problem {
	if pf, _ := preflightOf(job); pf.Host.Side != sideLAN {
		return nil
	}
	host, err := netip.ParseAddr(job.HostIP)
	if err != nil {
		return nil
	}
	for i, n := range doc.Networks {
		if n.Kind != "main" {
			continue
		}
		if subnet, err := netip.ParsePrefix(n.Subnet); err != nil || subnet.Contains(host) {
			return nil
		}
		return []Problem{{Path: itemPath("networks", n.Key, i) + ".subnet", Message: fmt.Sprintf(renumberWords, job.HostIP)}}
	}
	return nil
}

// renumberMessage is classify's sentence for a job whose settings move the
// network the computer running Amberwall is on off that computer's address.
// renumberWarnings decides it, the same test the review's warning comes
// from, so the warning and the sentence cannot drift apart. The computer
// keeps its old address through the reset, so the router may be fine and
// only out of its reach. The sentence gives the steps in order: a new
// address, by the computer's cable or, on the Wi-Fi, by joining the new
// Wi-Fi network (the address changes there too); then the new address in
// .env, because Docker publishes Amberwall only on AW_BIND_ADDR, and the page
// at the old address stops answering; then Check again. ok is false for a
// job that doesn't move that network, and for a computer on the Wi-Fi when
// the settings have no Wi-Fi on the main network to name, which keeps the
// generic words.
func renumberMessage(job *store.TakeoverJob) (string, bool) {
	doc, err := intent.Load(job.Intent)
	if err != nil || len(renumberWarnings(doc, job)) == 0 {
		return "", false
	}
	const then = " Put the new address in .env as AW_BIND_ADDR, run docker compose up -d, and open Amberwall at the new " +
		`address. Then press Check again. If it still can't find the router, the guide's "If the wizard stops" ` +
		"section has the next steps."
	if pf, _ := preflightOf(job); !pf.Host.OnWifi {
		return "The router may be fine: the computer running Amberwall still has its old address, " + job.HostIP +
			", which isn't on the router's new network. Unplug that computer's network cable for ten seconds, " +
			"then plug it back in, so that it gets a new address." + then, true
	}
	name, ok := mainWifiName(doc)
	if !ok {
		return "", false
	}
	return `Connect the computer running Amberwall to your new Wi-Fi network, "` + name +
		`", with the password you chose, so that it gets a new address.` + then, true
}

// upstreamClashWords is upstreamClashMessage's sentence, word for word, with
// the main network's subnet to fill in.
const upstreamClashWords = "The router may be fine: its internet cable may go to another router that uses the same addresses, %s, " +
	"which cuts it off from the computer running Amberwall. A reset won't help while that cable is in: the router's " +
	`factory settings use the same addresses. Unplug the router's internet cable, wait ten seconds, then press ` +
	`Check again. The guide's "If the wizard stops" section says how to choose another range before you plug the cable back in.`

// upstreamClashMessage is classify's sentence for a router that went quiet
// because another router on its internet cable uses the same range as the main
// network (P7, bench 2): the internet was not connected when the household
// signed in, no upstream was read, the computer running Amberwall is on the
// router's own side, and the main network overlaps the router's factory range.
// That last condition is why a reset cannot help while the cable is in.
func upstreamClashMessage(job *store.TakeoverJob) (string, bool) {
	pf, ok := preflightOf(job)
	if !ok || pf.Internet.State == "connected" || pf.Host.UpstreamSubnet != "" || pf.Host.Side != sideLAN {
		return "", false
	}
	doc, err := intent.Load(job.Intent)
	if err != nil {
		return "", false
	}
	factory, err := netip.ParsePrefix(intent.DefaultMainSubnet)
	if err != nil {
		return "", false
	}
	for _, n := range doc.Networks {
		if n.Kind != "main" {
			continue
		}
		subnet, err := netip.ParsePrefix(n.Subnet)
		if err != nil || !subnet.Overlaps(factory) {
			return "", false
		}
		return fmt.Sprintf(upstreamClashWords, subnet.Masked().String()), true
	}
	return "", false
}

// portMoveWarnings is D2's move-the-cable warning (internet-port-moves),
// placed at the internet port: the household picked another port than the
// cable is in, and the router has no internet until the cable moves — which
// the household does the moment the router restarts. Review repeats it above
// the phrase. With no cable in the found port (cableOut), it says to plug the
// cable in rather than move it, also when the household keeps that port: on
// bench 2 the review said nothing, and the set-up then waited for an internet
// with no cable (P5).
func portMoveWarnings(doc *intent.Document, job *store.TakeoverJob) []Problem {
	pf, ok := preflightOf(job)
	if !ok || pf.Internet.Port == "" || pf.Host.Side != sideLAN || doc.WAN.Interface == "" {
		return nil
	}
	if cableOut(pf) {
		msg := fmt.Sprintf("Your internet cable isn't plugged in now. When the router restarts, plug it into %s. Until you do, the router has no internet, and the set-up waits for it.",
			doc.WAN.Interface)
		return []Problem{{Path: "wan.interface", Message: msg}}
	}
	if doc.WAN.Interface == pf.Internet.Port {
		return nil
	}
	msg := fmt.Sprintf("Your internet cable is in %s now. When the router restarts, move it to %s. Until you do, the router has no internet, and the set-up waits for it.",
		pf.Internet.Port, doc.WAN.Interface)
	return []Problem{{Path: "wan.interface", Message: msg}}
}

// cableOut reports whether the router said no cable is in the found internet
// port: the port's link was down at the last read of the ports (Links, from
// the preflight or Review's second look). It goes by the link, not by the
// internet's state, because a port that the router's settings use for the
// internet ("configured") can still have a cable in. A port the read didn't
// list, a disabled one among them, is not known to be out.
func cableOut(pf Preflight) bool {
	up, read := pf.Links[pf.Internet.Port]
	return read && !up
}

// releaseHostReservation clears the fixed address of Amberwall's own
// computer, the device intent.Defaults made for it (intent.AmberwallDevice),
// when the main network in doc no longer holds that address (launch-safety
// spec T4). The household moved the network in the wizard, and the renumber
// warning tells them the computer needs a new address after the reset. Kept,
// the reservation would sit outside the network, and the rules would refuse
// a fixed address the household never set and the wizard doesn't show. The
// device stays, so the household still finds "Amberwall" in Devices. An
// address or a subnet that can't be read is left to the rules.
func releaseHostReservation(doc *intent.Document) {
	d := doc.Device(intent.AmberwallDevice)
	if d == nil {
		return
	}
	reserved, err := netip.ParseAddr(d.ReservedIP)
	if err != nil {
		return
	}
	for _, n := range doc.Networks {
		if n.Kind != "main" {
			continue
		}
		if subnet, err := netip.ParsePrefix(n.Subnet); err == nil && !subnet.Contains(reserved) {
			d.ReservedIP = ""
		}
		return
	}
}

// itemPath is the path intent gives one entry of a list (spec §2.1): named
// by its key or its own text, or by its position, marked with #, when it has
// neither. The facts problems are placed where the rules' are, so a form puts
// both beside the same field and checkAgainstRouter can tell when a rule has
// already spoken.
func itemPath(list, id string, i int) string {
	if id == "" {
		return fmt.Sprintf("%s[#%d]", list, i)
	}
	return list + "[" + id + "]"
}
