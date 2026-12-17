package takeover

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

// TestPutIntentRefusesWithEveryProblem is spec §2.4 for the take-over: the
// wizard's configuration is refused with every problem it breaks, behind
// ErrInvalidIntent, so the API answers it in the same shape as every other
// write and the wizard can place each one.
func TestPutIntentRefusesWithEveryProblem(t *testing.T) {
	ctx := context.Background()
	srv, _ := ax3Server(t, "pw")
	j, _ := testJob(t, ax3Fake(), srv)
	got, err := j.Start(ctx, "ajay", StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := intent.Load([]byte(got.Intent))
	if err != nil {
		t.Fatal(err)
	}
	doc.Router.Identity = ""
	doc.DNS.Upstream.Mode = ""
	y, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	_, err = j.PutIntent(ctx, "ajay", string(y))
	if !errors.Is(err, ErrInvalidIntent) {
		t.Fatalf("PutIntent = %v, want ErrInvalidIntent", err)
	}
	var ref *intent.Refusal
	if !errors.As(err, &ref) {
		t.Fatalf("PutIntent = %v, want every problem as an *intent.Refusal", err)
	}
	var paths []string
	for _, p := range ref.Problems {
		paths = append(paths, p.Path)
	}
	for _, want := range []string{"router.identity", "dns.upstream.mode"} {
		if !slices.Contains(paths, want) {
			t.Errorf("problems at %q, want %s among them", paths, want)
		}
	}
	if State(mustActive(t, j).State) != StatePreflight {
		t.Error("a refused configuration must not advance the job")
	}
}

// refusedWith fails the test unless err is the take-over's refusal of its
// settings with want as the one problem: behind ErrInvalidIntent and as an
// *intent.Refusal, which the API answers as the household's sentence, placed
// beside its field, with nothing in front of it (spec §2.4).
func refusedWith(t *testing.T, call string, err error, want intent.Problem) {
	t.Helper()
	var ref *intent.Refusal
	if !errors.Is(err, ErrInvalidIntent) || !errors.As(err, &ref) {
		t.Fatalf("%s = %v, want the settings refused as an *intent.Refusal behind ErrInvalidIntent", call, err)
	}
	if len(ref.Problems) != 1 || ref.Problems[0].Path != want.Path || ref.Problems[0].Rule != want.Rule ||
		ref.Problems[0].Message != want.Message {
		t.Errorf("%s refused with %q, want exactly %q [%s]", call, ref.Problems, want, want.Rule)
	}
}

// saveUnchecked edits the settings the active job holds straight in the
// store, never through PutIntent: settings as a job saved before this version
// checked them holds them.
func saveUnchecked(t *testing.T, j *Job, edit func(*intent.Document)) {
	t.Helper()
	job := mustActive(t, j)
	doc, err := intent.Load(job.Intent)
	if err != nil {
		t.Fatal(err)
	}
	edit(doc)
	if job.Intent, err = doc.CanonicalJSON(); err != nil {
		t.Fatal(err)
	}
	if _, err := j.cfg.Store.Takeover.Put(context.Background(), job); err != nil {
		t.Fatal(err)
	}
}

// the53WeekLease is the one problem a 53-week lease on 'Home' breaks, and a
// rule only the strict tier has (spec §2.3, ⚑8).
var the53WeekLease = intent.Problem{Path: "networks[main].dhcp.leaseTime", Rule: "lease-time-too-long",
	Message: "The time a device on 'Home' keeps its address can be 52 weeks (52w) at most, not '53w'."}

// theMissingPort is the one problem the offered settings break on a router
// that lacks ether5: 'Home' is offered every network port the model has.
var theMissingPort = intent.Problem{Path: "networks[main].ports[ether5]", Rule: "port-not-on-router",
	Message: "This router has no port called 'ether5', so no network can use it."}

// theMissingInternet is the one problem the restored settings keep when the
// router lacks the port the internet comes in on: the one misfit the restore
// cannot leave out, because no network carries the port (spec §3.9).
var theMissingInternet = intent.Problem{Path: "wan.interface", Rule: "internet-port-not-on-router",
	Message: "This router has no port called 'ether1', so the internet can't come in on it."}

// TestPutIntentRefusesWhatOnlyTheStrictTierRefuses is spec §2.6: the
// take-over's settings meet every rule, the strict tier's included, because a
// router set up from scratch has no earlier settings to grandfather (spec
// §2.1).
func TestPutIntentRefusesWhatOnlyTheStrictTierRefuses(t *testing.T) {
	ctx := context.Background()
	srv, _ := ax3Server(t, "pw")
	j, _ := testJob(t, ax3Fake(), srv)
	got := startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	doc, err := intent.Load([]byte(got.Intent))
	if err != nil {
		t.Fatal(err)
	}
	doc.Networks[0].DHCP.LeaseTime = "53w" // the main network, 'Home'
	y, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	_, err = j.PutIntent(ctx, "ajay", string(y))
	refusedWith(t, "PutIntent", err, the53WeekLease)
	if State(mustActive(t, j).State) != StatePreflight {
		t.Error("a refused configuration must not advance the job")
	}
}

// TestPutIntentChecksTheSettingsAgainstTheRouter is spec §2.6's check against
// the router at the first of its two doors: settings that put a network on a
// port this router does not have are refused before they are stored. Start
// offers what the router itself has, so the port the model's settings would
// have put on 'Home' is put back by hand before the save.
func TestPutIntentChecksTheSettingsAgainstTheRouter(t *testing.T) {
	ctx := context.Background()
	srv, facts := ax3Server(t, "pw")
	facts.setInterfaces(ax3InterfacesWithout("ether5"))
	j, _ := testJob(t, ax3Fake(), srv)
	got := startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	doc := statusDoc(t, got)
	doc.Networks[0].Ports = append(doc.Networks[0].Ports, "ether5")
	y, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	_, err = j.PutIntent(ctx, "ajay", string(y))
	refusedWith(t, "PutIntent", err, theMissingPort)
	if State(mustActive(t, j).State) != StatePreflight {
		t.Error("a refused configuration must not advance the job")
	}
}

// TestReviewChecksTheSettingsAgainstTheRouter is the second door (spec §2.6):
// Review checks the settings the job holds before anything reaches the
// router. Start offers what the router itself has, so the port the model's
// settings would have put on 'Home' is put back into the stored settings
// unchecked (saveUnchecked), and Review refuses them before anything reaches
// the router.
func TestReviewChecksTheSettingsAgainstTheRouter(t *testing.T) {
	ctx := context.Background()
	srv, facts := ax3Server(t, "pw")
	facts.setInterfaces(ax3InterfacesWithout("ether5"))
	j, _ := testJob(t, ax3Fake(), srv)
	startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	saveUnchecked(t, j, func(d *intent.Document) { d.Networks[0].Ports = append(d.Networks[0].Ports, "ether5") })
	dialed := len(j.dialedHostsForTest())
	_, err := j.Review(ctx, "ajay", "")
	refusedWith(t, "Review", err, theMissingPort)
	if got := j.dialedHostsForTest()[dialed:]; len(got) > 0 {
		t.Errorf("Review connected to %q, want the settings refused before anything reaches the router", got)
	}
}

// theGuestsOnTheUpstream is the one problem the offered settings break once
// the guest network is moved onto the network of the router's internet port,
// the household's other router's network (launch-safety spec T1).
var theGuestsOnTheUpstream = intent.Problem{Path: "networks[guest].subnet", Rule: "network-overlaps-upstream",
	Message: "Your other router already uses 192.168.1.0/24, so this router's networks can't use it too. Choose a different range."}

// TestANetworkOnTheUpstreamNetworkIsRefused is launch-safety spec T1: a
// network edited onto the network of the router's internet port is refused
// when it is saved, listed beside its field while the job is configured, and
// refused at Review before anything reaches the router.
func TestANetworkOnTheUpstreamNetworkIsRefused(t *testing.T) {
	ctx := context.Background()
	srv, _, _ := hostSideConsole(t, hostReads{
		addresses: "0 address=192.168.88.1/24 network=192.168.88.0 interface=bridge actual-interface=bridge vrf=main\r\n" +
			"1 D address=192.168.1.20/24 network=192.168.1.0 interface=ether1 actual-interface=ether1 vrf=main\r\n\r\n",
	})
	j, _ := testJobWith(t, ax3Fake(), srv, hostAt("192.168.88.10"))
	got := startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	onTheUpstream := func(d *intent.Document) {
		guest := &d.Networks[1]
		guest.Subnet, guest.Gateway = "192.168.1.0/24", "192.168.1.1"
		guest.DHCP.RangeStart, guest.DHCP.RangeEnd = "192.168.1.100", "192.168.1.254"
	}
	doc := statusDoc(t, got)
	onTheUpstream(doc)
	y, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	_, err = j.PutIntent(ctx, "ajay", string(y))
	refusedWith(t, "PutIntent", err, theGuestsOnTheUpstream)
	if _, err := j.PutIntent(ctx, "ajay", got.Intent); err != nil {
		t.Fatal(err)
	}
	saveUnchecked(t, j, onTheUpstream)
	st, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []Problem{{Path: theGuestsOnTheUpstream.Path, Message: theGuestsOnTheUpstream.Message}}
	if st.State != StateConfigured || !reflect.DeepEqual(st.Problems, want) {
		t.Errorf("Status is %s listing %+v, want configured listing exactly %+v", st.State, st.Problems, want)
	}
	dialed := len(j.dialedHostsForTest())
	_, err = j.Review(ctx, "ajay", "")
	refusedWith(t, "Review", err, theGuestsOnTheUpstream)
	if got := j.dialedHostsForTest()[dialed:]; len(got) > 0 {
		t.Errorf("Review connected to %q, want the settings refused before anything reaches the router", got)
	}
}

// TestReviewChecksSettingsSavedBeforeTheUpgrade: settings PutIntent stored
// before this version checked them have never met the strict tier, and
// Review is where they meet it — again before anything reaches the router.
func TestReviewChecksSettingsSavedBeforeTheUpgrade(t *testing.T) {
	ctx := context.Background()
	srv, _ := ax3Server(t, "pw")
	j, _ := testJob(t, ax3Fake(), srv)
	got := startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if _, err := j.PutIntent(ctx, "ajay", got.Intent); err != nil {
		t.Fatal(err)
	}
	saveUnchecked(t, j, func(d *intent.Document) { d.Networks[0].DHCP.LeaseTime = "53w" })
	dialed := len(j.dialedHostsForTest())
	_, err := j.Review(ctx, "ajay", "")
	refusedWith(t, "Review", err, the53WeekLease)
	if got := j.dialedHostsForTest()[dialed:]; len(got) > 0 {
		t.Errorf("Review connected to %q, want the settings refused before anything reaches the router", got)
	}
}

// TestAReviewedJobTheRulesNowRefuseIsStoodDown: a job reviewed before the
// upgrade holds settings the rules now refuse. Reviewing it again refuses
// them and stands the job back down to configured, as every failed review
// does (reviewFailed), so a Confirm cannot reset the router into them.
func TestAReviewedJobTheRulesNowRefuseIsStoodDown(t *testing.T) {
	ctx := context.Background()
	j, _, _, _ := reviewedJobParts(t, nil)
	saveUnchecked(t, j, func(d *intent.Document) { d.Networks[0].DHCP.LeaseTime = "53w" })
	if _, err := j.Review(ctx, "ajay", ""); !errors.Is(err, ErrInvalidIntent) {
		t.Fatalf("Review = %v, want the settings refused", err)
	}
	if got := State(mustActive(t, j).State); got != StateConfigured {
		t.Fatalf("state = %s, want configured", got)
	}
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); !errors.Is(err, ErrWrongState) {
		t.Errorf("Confirm = %v, want ErrWrongState", err)
	}
}

// TestTheCablesPortJoinsNoNetworkWhileTheCableMoves: the household picked
// another internet port than the one the cable is in, from the router's own
// side, so the cable moves when the router restarts. Until then, a network on
// the cable's port would have the router hand out addresses on its internet
// side, so a network that lists it is refused at the port, whichever network
// it is, and the sentence names the main network, which the port joins once
// the cable has moved. The internet left where the cable is, no cable found,
// or no internet port chosen: nothing to refuse here. From beside the router
// the internet port has to stay, which is the one refusal.
func TestTheCablesPortJoinsNoNetworkWhileTheCableMoves(t *testing.T) {
	cablesPort := func(path string) []intent.Problem {
		return []intent.Problem{{Path: path, Rule: "internet-cable-port-in-network",
			Message: "Your internet cable is in ether1 now, so ether1 can't be on a network during the set-up. " +
				"Once the cable is in ether2, Amberwall offers a change that adds it to Home."}}
	}
	for _, c := range []struct {
		name  string
		side  string // pf.Host.Side
		found string // pf.Internet.Port
		pick  string // the settings' wan.interface
		edit  func(*intent.Document)
		want  []intent.Problem
	}{
		{"'Home' lists the cable's port", sideLAN, "ether1", "ether2",
			func(d *intent.Document) { d.Networks[0].Ports = []string{"ether3", "ether4", "ether5", "ether1"} },
			cablesPort("networks[main].ports[ether1]")},
		{"the guest network lists it, ahead of 'Home'", sideLAN, "ether1", "ether2", func(d *intent.Document) {
			d.Networks[1].Ports = []string{"ether1"}
			d.Networks[0], d.Networks[1] = d.Networks[1], d.Networks[0]
		}, cablesPort("networks[guest].ports[ether1]")},
		{"the internet left in the cable's port", sideLAN, "ether1", "ether1",
			func(d *intent.Document) { d.Networks[0].Ports = []string{"ether2", "ether1"} }, nil},
		{"no cable found", sideLAN, "", "ether2",
			func(d *intent.Document) { d.Networks[0].Ports = []string{"ether3", "ether1"} }, nil},
		{"no internet port chosen", sideLAN, "ether1", "",
			func(d *intent.Document) { d.Networks[0].Ports = []string{"ether3", "ether1"} }, nil},
		{"the computer beside the router", sideWAN, "ether1", "ether2",
			func(d *intent.Document) { d.Networks[0].Ports = []string{"ether3", "ether1"} },
			[]intent.Problem{{Path: "wan.interface", Rule: "internet-port-stays",
				Message: "The computer running Amberwall reaches this router through ether1, so that has to be the internet port."}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			pf, doc := basePreflight(), baseDoc(t)
			pf.Host.Side, pf.Internet.Port = c.side, c.found
			doc.WAN.Interface = c.pick
			c.edit(doc)
			if got := factsProblems(doc, pf); !reflect.DeepEqual(got, c.want) {
				t.Errorf("factsProblems =\n\t%#v\nwant\n\t%#v", got, c.want)
			}
		})
	}
}
