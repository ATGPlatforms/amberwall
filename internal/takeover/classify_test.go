package takeover

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

func TestClassifyNothingChangedBeforeTheReset(t *testing.T) {
	// Steps 1-3 failing is the easy case: the reset was never issued, so the
	// router is exactly as the user left it and nothing is asked of it.
	ctx := context.Background()
	srv, _ := routerConsole(t)
	srv.SCPError = "no such file"
	j, _ := testJob(t, ax3Fake(), srv)
	startPlaced(t, j, StartRequest{Host: srv.Addr, User: "admin", Password: "pw"})
	if _, err := j.Review(ctx, "ajay", ""); err == nil {
		t.Fatal("expected the snapshot to fail")
	}
	st, err := j.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Classification != ClassNothingChanged {
		t.Fatalf("classification = %q", st.Classification)
	}
}

func TestClassifyPartialWhenSshAnswersButVerificationFails(t *testing.T) {
	// The bench's own failure mode: networked, firewalled, no REST.
	ctx := context.Background()
	shrinkReconnect(t, 200*time.Millisecond, 20*time.Millisecond)
	j, srv, _ := reviewedJobWith(t, restFailsAsAmberwall)
	srv.Exec = partialTakeoverConsole(srv) // SSH answers; /log print shows the failing line
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	st := waitForFinish(t, j, StateFailed)
	if st.Classification != ClassPartial {
		t.Fatalf("classification = %q", st.Classification)
	}
	// The wizard must be able to say WHICH line, from the router's own log,
	// not "something went wrong".
	if !strings.Contains(st.Error, "line 134") || !strings.Contains(st.Error, "invalid private key") {
		t.Errorf("error = %q, want the failing line and RouterOS's own message", st.Error)
	}
	// The sealed credentials are the only ones that can still sign in to a
	// router in this state, and both recoveries need them (spec §4).
	if lastJob(t, j).Creds.Empty() {
		t.Error("a partial take-over must keep the credentials its recoveries sign in with")
	}
}

func TestClassifyFactoryDefaultsWhenTheScriptNeverRan(t *testing.T) {
	// The reset ran and the script did not (or RouterOS refused it outright):
	// nothing Amberwall renders exists on the router, and the copy of what the
	// user had is still sitting in its file store.
	ctx := context.Background()
	shrinkReconnect(t, 200*time.Millisecond, 20*time.Millisecond)
	j, srv, res := reviewedJobWith(t, restFailsAsAmberwall)
	srv.Exec = factoryDefaultsConsole()
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	st := waitForFinish(t, j, StateFailed)
	if st.Classification != ClassFactoryDefaults {
		t.Fatalf("classification = %q (%q)", st.Classification, st.Error)
	}
	if !strings.Contains(st.Error, "still on the router") || !strings.Contains(st.Error, res.Backup) {
		t.Errorf("error = %q, want the note that the before-Amberwall backup survives, by name", st.Error)
	}
}

func TestClassifyFactoryDefaultsWhenNeitherCredentialIsAccepted(t *testing.T) {
	// The same router as seen from a real network: keep-users=no took the
	// password the user typed with it and the script never created the one
	// that replaces it, so SSH answers and refuses both. That is a completely
	// different thing to tell the user than "nothing answered".
	ctx := context.Background()
	shrinkReconnect(t, 200*time.Millisecond, 20*time.Millisecond)
	var cleared atomic.Bool
	j, srv, _ := reviewedJobWith(t, func(c *Config) {
		restFailsAsAmberwall(c)
		dial := c.DialSSH
		c.DialSSH = func(ctx context.Context, sc routeros.SSHConfig) (*routeros.SSH, error) {
			if cleared.Load() {
				return nil, errors.New("ssh: handshake failed: ssh: unable to authenticate, " +
					"attempted methods [none publickey], no supported methods remain")
			}
			return dial(ctx, sc)
		}
	})
	inner := factoryDefaultsConsole()
	srv.Exec = func(cmd string) (string, int) {
		if strings.Contains(cmd, "reset-configuration") {
			cleared.Store(true) // from here on the router accepts nobody
		}
		return inner(cmd)
	}
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	st := waitForFinish(t, j, StateFailed)
	if st.Classification != ClassFactoryDefaults {
		t.Fatalf("classification = %q (%q)", st.Classification, st.Error)
	}
}

func TestNoPasswordIsOfferedAfterTheReset(t *testing.T) {
	// Launch-safety spec T1's failing-first test (decision DS1). After the
	// reset, whatever answers at an address has not yet shown that it is the
	// router: it may be the household's other router. So every sign-in from
	// the reset on is by Amberwall's own key, which proves itself without
	// being handed over, and no password goes out over the shell at all. This
	// router refuses the key, as one the reset cleared and the script never
	// reached does. Before T1 the diagnosis then offered it the service
	// password and the household's own.
	ctx := context.Background()
	shrinkReconnect(t, 200*time.Millisecond, 20*time.Millisecond)
	j, srv, _ := reviewedJob(t)
	srv.RejectKeys = true
	before := len(srv.PasswordAttempts())
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	st := waitForFinish(t, j, StateFailed)
	// The two password sign-ins are the household's admin before the reset went
	// out: Confirm's look at the internet side, since sign-in saw no upstream,
	// and the reset itself. None follows the reset.
	if got := srv.PasswordAttempts()[before:]; !slices.Equal(got, []string{"admin", "admin"}) {
		t.Errorf("password sign-ins from Confirm on = %q, want the internet-side look and the reset's own, [admin admin]", got)
	}
	// Every address refused the key, so this is a router the reset cleared.
	if st.Classification != ClassFactoryDefaults {
		t.Errorf("classification = %q (%q), want factory-defaults", st.Classification, st.Error)
	}
}

// checkedAfterReset is "Check again" on a take-over that failed after the
// reset, with the side unknown, so the router is looked for at the gateway,
// 192.168.88.1, then where the wizard found it, 10.73.31.114. at says what
// each address does with a sign-in: "refuses" (a router that refuses every
// key), "silent" (nothing answers) or, for any other address, the test router
// answers, its script stopped at line 134. It hands back Check again's answer
// and every sign-in tried, in order.
func checkedAfterReset(t *testing.T, at map[string]string) (Status, []routeros.SSHConfig) {
	t.Helper()
	st := storeWithJob(t, StepWait, StateFailed)
	srv, _ := routerConsole(t)
	srv.Exec = partialTakeoverConsole(srv)
	refuses := refusingAt(t)
	var mu sync.Mutex
	var tried []routeros.SSHConfig
	j, _ := testJobOn(t, st, afterResetFake(), srv, func(c *Config) {
		answers := c.DialSSH
		c.DialSSH = func(ctx context.Context, sc routeros.SSHConfig) (*routeros.SSH, error) {
			mu.Lock()
			tried = append(tried, sc)
			mu.Unlock()
			switch at[sc.Host] {
			case "refuses":
				return refuses(ctx, sc)
			case "silent":
				return silentDial(ctx, sc)
			}
			return answers(ctx, sc)
		}
	})
	got, err := j.Recover(context.Background(), "ajay", currentID(t, j), "check", "")
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	return got, append([]routeros.SSHConfig(nil), tried...)
}

func TestEveryAddressIsOfferedTheKeyAndNothingElse(t *testing.T) {
	// With two addresses to look at, each is offered Amberwall's key once,
	// and nothing else (launch-safety spec T1): being second earns an address
	// no password. Here nothing answers at the gateway, and the router answers
	// where the wizard found it.
	got, tried := checkedAfterReset(t, map[string]string{"192.168.88.1": "silent"})
	if got.Classification != ClassPartial || !strings.Contains(got.Error, "line 134") {
		t.Errorf("classification = %q (%q), want partial, with the router's own failing line", got.Classification, got.Error)
	}
	var hosts []string
	for _, sc := range tried {
		hosts = append(hosts, sc.Host)
		if sc.User != serviceUser || len(sc.PrivateKey) == 0 || sc.Password != "" {
			t.Errorf("%s was offered %s, with a key %v and a password %v; want Amberwall's key and nothing else",
				sc.Host, sc.User, len(sc.PrivateKey) > 0, sc.Password != "")
		}
	}
	if want := []string{"192.168.88.1", "10.73.31.114"}; !slices.Equal(hosts, want) {
		t.Errorf("sign-ins went to %q, want one at each of %q, in that order", hosts, want)
	}
}

func TestARefusalAndASilenceIsUnreachable(t *testing.T) {
	// factory-defaults says that every address answered and refused the key:
	// a router the reset cleared and the script never reached. One address
	// that refused and one that said nothing is not that (launch-safety spec
	// T1): the silent one may be the router, still coming up, and the one
	// that refused may be another device.
	for _, tc := range []struct {
		name             string
		gateway, wizards string
		want             Classification
	}{
		{"the gateway refuses and the wizard's address is silent", "refuses", "silent", ClassUnreachable},
		{"the gateway is silent and the wizard's address refuses", "silent", "refuses", ClassUnreachable},
		{"both refuse", "refuses", "refuses", ClassFactoryDefaults},
		{"both are silent", "silent", "silent", ClassUnreachable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, tried := checkedAfterReset(t, map[string]string{"192.168.88.1": tc.gateway, "10.73.31.114": tc.wizards})
			if len(tried) != 2 {
				t.Fatalf("tried %d sign-ins, want one at each address", len(tried))
			}
			if got.Classification != tc.want {
				t.Errorf("classification = %q (%q), want %q", got.Classification, got.Error, tc.want)
			}
		})
	}
}

func TestAKeylessRowIsUnreachableNotFactoryDefaults(t *testing.T) {
	// "Every host refused" needs hosts to have refused. A row whose sealed
	// credentials carry no key has no sign-ins to count at all
	// (recoveryLogins returns nothing), and an empty count must not read as a
	// unanimous refusal — that would call this router factory-defaults, whose
	// answer is "Try again": a second reset of a router nobody has looked at
	// (launch-safety spec T1). Unreachable is the reading that promises
	// nothing.
	ctx := context.Background()
	st := storeWithJob(t, StepWait, StateFailed)
	job := jobIn(t, st)
	job.Creds.SSHPrivateKeyPEM = ""
	if _, err := st.Takeover.Put(ctx, job); err != nil {
		t.Fatal(err)
	}
	srv, _ := routerConsole(t)
	srv.Exec = partialTakeoverConsole(srv)
	refuses := refusingAt(t)
	j, _ := testJobOn(t, st, afterResetFake(), srv, func(c *Config) {
		c.DialSSH = func(ctx context.Context, sc routeros.SSHConfig) (*routeros.SSH, error) {
			return refuses(ctx, sc)
		}
	})
	got, err := j.Recover(ctx, "ajay", currentID(t, j), "check", "")
	if err != nil {
		t.Fatal(err)
	}
	if got.Classification != ClassUnreachable {
		t.Errorf("classification = %q (%q), want unreachable: with no key sealed there was no sign-in to refuse, so every-host-refused cannot hold", got.Classification, got.Error)
	}
}

func TestClassifyUnreachableWhenNothingAnswers(t *testing.T) {
	// ReconnectWait and ProbeInterval are variables precisely so this test
	// does not take five minutes.
	ctx := context.Background()
	shrinkReconnect(t, 200*time.Millisecond, 20*time.Millisecond)
	j, srv, _ := reviewedJobWith(t, restFailsAsAmberwall)
	inner := routerConsoleExec(srv)
	srv.Exec = func(cmd string) (string, int) {
		if strings.Contains(cmd, "reset-configuration") {
			// The router stops answering the moment the reset goes out, which
			// is what a router rebooting and never coming back looks like from
			// here: the connection refused, over and over.
			srv.Close()
			return "", 0
		}
		return inner(cmd)
	}
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	st := waitForFinish(t, j, StateFailed)
	if st.Classification != ClassUnreachable {
		t.Fatalf("classification = %q (%q)", st.Classification, st.Error)
	}
	if !strings.Contains(st.Error, ReconnectWait.String()) {
		t.Errorf("error = %q, want it to name how long it waited", st.Error)
	}
}

// TestAnUnreachableWifiJobSaysWhichNetworkToJoin is launch-safety spec T7's
// classify row. A job whose computer was on the router's Wi-Fi ("MyHome"),
// which the reset replaced, finds the router unreachable at "Check again",
// and its sentence names the main network's Wi-Fi in the job's own settings,
// renamed "Hearth" here. With no Wi-Fi switched on for the main network there
// is nothing to name, and a wired job is not asked to join one: both keep the
// sentence an unreachable router has.
func TestAnUnreachableWifiJobSaysWhichNetworkToJoin(t *testing.T) {
	const quiet = "The router is still not answering."
	for _, tc := range []struct {
		name      string
		onWifi    bool
		switchOff bool
		want      string
	}{
		{name: "on the router's Wi-Fi", onWifi: true,
			want: `Connect the computer running Amberwall to your new Wi-Fi network, "Hearth", with the password you chose, then press Check again.`},
		{name: "on the router's Wi-Fi, with the main network's Wi-Fi switched off", onWifi: true, switchOff: true, want: quiet},
		{name: "wired", want: quiet},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			st := storeWithJob(t, StepWait, StateFailed)
			job := jobIn(t, st)
			doc, err := intent.Load(job.Intent)
			if err != nil {
				t.Fatal(err)
			}
			off := false
			for i := range doc.Wifi.SSIDs {
				if s := &doc.Wifi.SSIDs[i]; s.Network == "main" {
					s.Name = "Hearth"
					if tc.switchOff {
						s.Enabled = &off
					}
				}
			}
			if job.Intent, err = doc.CanonicalJSON(); err != nil {
				t.Fatal(err)
			}
			// The computer is on the main network at an address the settings
			// keep, so the Wi-Fi is all the reset takes from it. A set-up that
			// moves its network as well is the next test's.
			job.HostIP = "192.168.88.20"
			host := HostSide{Side: sideLAN, Subnet: "192.168.88.0/24", RouterAddress: "192.168.88.1",
				MAC: "AA:BB:CC:DD:EE:01"}
			if tc.onWifi {
				host.OnWifi, host.SSID = true, "MyHome"
			}
			// The internet was connected when the household signed in, so the
			// other-router sentence does not apply to the quiet cases.
			if job.Facts, err = json.Marshal(Preflight{Internet: Internet{Port: "ether1", State: "connected"}, Host: host}); err != nil {
				t.Fatal(err)
			}
			job.Classification, job.Error = string(ClassUnreachable), "The router did not come back within 5m0s."
			if _, err := st.Takeover.Put(ctx, job); err != nil {
				t.Fatal(err)
			}
			srv, _ := routerConsole(t)
			j, _ := testJobOn(t, st, afterResetFake(), srv, func(c *Config) { c.DialSSH = silentDial })
			got, err := j.Recover(ctx, "ajay", currentID(t, j), "check", "")
			if err != nil {
				t.Fatal(err)
			}
			if got.Classification != ClassUnreachable || got.Error != tc.want {
				t.Errorf("classification = %q, sentence %q; want unreachable, %q", got.Classification, got.Error, tc.want)
			}
		})
	}
}

// cutOffCase is one shape of the computer running Amberwall and the settings
// it meets, as put writes them into the job a store holds. The computer is
// on the router's own network, 10.10.0.0/24, at 10.10.0.50, by cable or on
// the router's Wi-Fi ("MyHome"). The settings move the main network to
// 192.168.88.0/24, where Defaults puts it, unless kept leaves it on
// 10.10.0.0/24, and they name the main network's Wi-Fi "Hearth", switched
// off when wifiOff says so. side and hostIP, when set, replace the
// computer's side and its address, and unreadable stores settings that can't
// be read in place of the settings.
type cutOffCase struct {
	onWifi, wifiOff, kept, unreadable bool
	side, hostIP                      string
}

func (c cutOffCase) put(t *testing.T, st *store.Store) {
	t.Helper()
	job := jobIn(t, st)
	doc, err := intent.Load(job.Intent)
	if err != nil {
		t.Fatal(err)
	}
	if c.kept {
		mainOn("10.10.0.0/24", "10.10.0.1", "10.10.0.100", "10.10.0.254")(doc)
	}
	off := false
	for i := range doc.Wifi.SSIDs {
		if s := &doc.Wifi.SSIDs[i]; s.Network == "main" {
			s.Name = "Hearth"
			if c.wifiOff {
				s.Enabled = &off
			}
		}
	}
	if job.Intent, err = doc.CanonicalJSON(); err != nil {
		t.Fatal(err)
	}
	if c.unreadable {
		job.Intent = []byte("schemaVersion: 99\n")
	}
	host := HostSide{Side: cmp.Or(c.side, sideLAN), Subnet: "10.10.0.0/24", RouterAddress: "10.10.0.1",
		MAC: "AA:BB:CC:DD:EE:50"}
	if c.onWifi {
		host.OnWifi, host.SSID = true, "MyHome"
	}
	// The internet was connected when the household signed in, so the
	// other-router sentence does not apply to the quiet cases.
	if job.Facts, err = json.Marshal(Preflight{Internet: Internet{Port: "ether1", State: "connected"}, Host: host}); err != nil {
		t.Fatal(err)
	}
	job.HostIP = cmp.Or(c.hostIP, "10.10.0.50")
	if _, err := st.Takeover.Put(context.Background(), job); err != nil {
		t.Fatal(err)
	}
}

// TestAnUnreachableRenumberedJobSaysToUnplugTheCable is classify's row 5 for a
// set-up whose settings move the network the computer running Amberwall is
// on off that computer's address. The computer keeps its old address through
// the reset, so the router may be fine and only out of its reach. The
// sentence says how the computer gets a new address, by its cable or by
// joining the new Wi-Fi, and then what Docker needs before Check again can
// reach Amberwall at all: it publishes Amberwall only on AW_BIND_ADDR. A
// computer on the Wi-Fi with no Wi-Fi to name, a network the settings keep,
// a computer on the internet side and an address that doesn't parse each
// keep the sentence an unreachable router has.
func TestAnUnreachableRenumberedJobSaysToUnplugTheCable(t *testing.T) {
	const (
		quiet = "The router is still not answering."
		then  = " Put the new address in .env as AW_BIND_ADDR, run docker compose up -d, and open Amberwall at the new " +
			`address. Then press Check again. If it still can't find the router, the guide's "If the wizard stops" ` +
			"section has the next steps."
	)
	for _, tc := range []struct {
		name string
		c    cutOffCase
		want string
	}{
		{"wired, its network moved", cutOffCase{}, "The router may be fine: the computer running Amberwall still has " +
			"its old address, 10.10.0.50, which isn't on the router's new network. Unplug that computer's network " +
			"cable for ten seconds, then plug it back in, so that it gets a new address." + then},
		{"on the router's Wi-Fi, its network moved", cutOffCase{onWifi: true}, "Connect the computer running Amberwall " +
			`to your new Wi-Fi network, "Hearth", with the password you chose, so that it gets a new address.` + then},
		{"on the router's Wi-Fi, its network moved, with the main network's Wi-Fi switched off",
			cutOffCase{onWifi: true, wifiOff: true}, quiet},
		{"wired, its network kept", cutOffCase{kept: true}, quiet},
		{"on the router's internet side, its network moved", cutOffCase{side: sideWAN}, quiet},
		{"wired, its network moved, at an address that doesn't parse", cutOffCase{hostIP: "not-an-address"}, quiet},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			st := storeWithJob(t, StepWait, StateFailed)
			tc.c.put(t, st)
			job := jobIn(t, st)
			job.Classification, job.Error = string(ClassUnreachable), "The router did not come back within 5m0s."
			if _, err := st.Takeover.Put(ctx, job); err != nil {
				t.Fatal(err)
			}
			srv, _ := routerConsole(t)
			j, _ := testJobOn(t, st, afterResetFake(), srv, func(c *Config) { c.DialSSH = silentDial })
			got, err := j.Recover(ctx, "ajay", currentID(t, j), "check", "")
			if err != nil {
				t.Fatal(err)
			}
			if got.Classification != ClassUnreachable || got.Error != tc.want {
				t.Errorf("classification = %q, sentence %q; want unreachable, %q", got.Classification, got.Error, tc.want)
			}
		})
	}
}

func TestASuccessfulTakeoverHasNoClassification(t *testing.T) {
	ctx := context.Background()
	j, srv, _ := reviewedJob(t)
	srv.Exec = afterResetConsole(srv)
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	waitForState(t, j, StateDone, 10*time.Second)
	if st, _ := j.Status(ctx); st.Classification != "" {
		t.Errorf("classification = %q, want none", st.Classification)
	}
}

func TestAFailureTheRouterCannotExplainKeepsTheCheckThatFailed(t *testing.T) {
	// A router that is up, is running Amberwall's configuration and has
	// nothing in its script log still failed a check by name. "The router
	// stopped part-way through" would be a worse answer than the check itself,
	// so the classifier only speaks when the router gave it something to say.
	ctx := context.Background()
	j, srv, _ := reviewedJobWith(t, func(c *Config) {
		f := takenOverFake()
		f.Tables["ip/dhcp-server"] = []routeros.Object{}
		c.DialREST = func(routeros.RESTConfig) (routeros.Client, error) { return f, nil }
	})
	srv.Exec = afterResetConsole(srv) // its /log print says nothing at all
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	st := waitForFinish(t, j, StateFailed)
	if st.Classification != ClassPartial {
		t.Fatalf("classification = %q", st.Classification)
	}
	if !strings.Contains(st.Error, "addresses are being handed out") {
		t.Errorf("error = %q, want the check that failed", st.Error)
	}
}

func TestScriptFailurePrefersTheLineThatNamesTheFailure(t *testing.T) {
	// RouterOS logs the abort as a pair, the header first and the reason
	// after. The second line is the one the user needs: it names the menu and
	// the line number (spike S3, line 134 of the first bench apply).
	ctx := context.Background()
	srv, _ := routerConsole(t)
	srv.Exec = partialTakeoverConsole(srv)
	j, _ := testJob(t, ax3Fake(), srv)
	got := j.scriptFailure(ctx, dialJobSSH(t, srv))
	if !strings.Contains(got, "line 134") || strings.Contains(got, "error while running") {
		t.Errorf("scriptFailure = %q, want the line that names the failure", got)
	}
}

func TestScriptFailureReadsTheTopicRouterOSActuallyLogsUnder(t *testing.T) {
	// RouterOS 7.24.1 logs a run-after-reset abort under system,error,critical
	// and not under "script" at all — confirmed on the CHR rig (Task 14),
	// where a script that stopped at line 23 left seven entries under
	// critical and nothing whatever under script. A classifier that asked
	// only for "script" therefore found nothing, and the wizard showed "the
	// router did not answer at ... within 5m0s" instead of the line the router
	// had refused. This console answers exactly as that CHR did, wrapping and
	// carriage returns included.
	ctx := context.Background()
	srv, _ := routerConsole(t)
	inner := routerConsoleExec(srv)
	srv.Exec = func(cmd string) (string, int) {
		switch {
		case strings.Contains(cmd, `topics~"script"`):
			return "", 0
		case strings.Contains(cmd, `topics~"critical"`):
			return "10:47:37 system,error,critical error while running run-after-reset script:   progress: |\r\n" +
				"10:47:37 system,error,critical \r\n" +
				"10:47:37 system,error,critical   progress: done\r\n" +
				"10:47:37 system,error,critical invalid value for argument interface:\r\n" +
				"10:47:37 system,error,critical     input does not match any value of interface " +
				"(/interface/bridge/port/add (interface); line 23)r\r\n", 0
		}
		return inner(cmd)
	}
	j, _ := testJob(t, ax3Fake(), srv)
	got := j.scriptFailure(ctx, dialJobSSH(t, srv))
	if !strings.Contains(got, "line 23") || !strings.Contains(got, "does not match any value of interface") {
		t.Errorf("scriptFailure = %q, want the line RouterOS refused and the line number it cited", got)
	}
	// And without the stray character RouterOS puts where the message's own
	// line break was: this string goes into the wizard's copy verbatim.
	if !strings.HasSuffix(got, "line 23)") {
		t.Errorf("scriptFailure = %q, want it to end at the router's own citation", got)
	}
}

func TestScriptFailureIsEmptyWhenTheLogSaysNothing(t *testing.T) {
	ctx := context.Background()
	srv, _ := routerConsole(t)
	srv.Exec = afterResetConsole(srv)
	j, _ := testJob(t, ax3Fake(), srv)
	if got := j.scriptFailure(ctx, dialJobSSH(t, srv)); got != "" {
		t.Errorf("scriptFailure = %q, want nothing rather than a guess", got)
	}
}
