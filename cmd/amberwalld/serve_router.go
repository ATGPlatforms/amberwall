package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	xssh "golang.org/x/crypto/ssh"

	"github.com/ATGPlatforms/amberwall/internal/api"
	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/engine"
	"github.com/ATGPlatforms/amberwall/internal/hardware"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// bootstrapOutcome is everything the connect flow learns about a router.
type bootstrapOutcome struct {
	restUser, restPassword string
	restFP, sshFP          string
	sshPrivPEM             string
	// id is the router's ID (routeros.RouterID, launch-safety spec O1), from
	// the serial in the facts the REST check reads, or for a router with
	// none, the host key the bootstrap's session found.
	id string
	// version is the RouterOS version the bootstrap read before it wrote
	// anything, such as "7.24.1" (launch-safety spec T11).
	version string
	// board is the board name the bootstrap's REST facts read answered,
	// such as "hAP ax^3" (Any MikroTik spec D3).
	board string
	// certName is the certificate the router said its web service serves,
	// when it vouched for the one the handshake showed.
	certName string
}

// bootstrapRouter is swapped in tests. The default dials SSH with the
// user-supplied admin credentials, runs the Phase 0 bootstrap (the only
// router writes M1 ever makes), fetches + pins the REST certificate and
// verifies the router runs routeros.MinVersion or newer, refusing an older
// one with a *routeros.VersionError (launch-safety spec T11).
// Before the pin is used, the same SSH session asks the router which
// certificate it serves, and a router that names another one is refused
// with api.ErrCertificateNotVouched before the new password is sent (M5c
// spec §3.8).
var bootstrapRouter = defaultBootstrapRouter

// connectQuestionBound bounds defaultBootstrapRouter's certificate question,
// as trustStepBound bounds the check's (M5c spec §3.2 step 4): a router that
// never answers it holds connectMu that long, not for the bootstrap's two
// minutes. A variable so a test can shorten it.
var connectQuestionBound = trustStepBound

func defaultBootstrapRouter(ctx context.Context, host, user, password string) (bootstrapOutcome, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return bootstrapOutcome{}, err
	}
	privBlock, err := xssh.MarshalPrivateKey(priv, "amberwall")
	if err != nil {
		return bootstrapOutcome{}, err
	}
	sshPub, err := xssh.NewPublicKey(pub)
	if err != nil {
		return bootstrapOutcome{}, err
	}
	s, err := routeros.DialSSH(ctx, routeros.SSHConfig{Host: host, User: user, Password: password})
	if err != nil {
		return bootstrapOutcome{}, fmt.Errorf("ssh: %w", err)
	}
	defer func() { _ = s.Close() }()
	// Version gate BEFORE any write. Bootstrap enables www-ssl and creates a
	// full-admin "amberwall" user (CVE-2025-10948's surface); gating on a
	// version read *after* that — as this used to, via the post-bootstrap REST
	// GetFacts below — would mean switching that surface on for the sole
	// purpose of learning the router is too old to have it switched on. Read
	// the version the same way the master spec's take-over procedure does:
	// over the already-authenticated SSH session, before writing anything.
	// ExecRaw, not Exec: this is a dump, and its output can legitimately
	// contain words the script-error marker scan looks for.
	out, err := s.ExecRaw(ctx, "/system/resource/print")
	if err != nil {
		return bootstrapOutcome{}, fmt.Errorf("read RouterOS version over ssh: %w", err)
	}
	version, ok := parseResourceVersion(out)
	if !ok {
		return bootstrapOutcome{}, errors.New("could not read the RouterOS version from /system/resource/print output")
	}
	if routeros.CompareVersions(version, routeros.MinVersion) < 0 {
		return bootstrapOutcome{}, &routeros.VersionError{Have: version, Need: routeros.MinVersion,
			Arch: parseResourceArchitecture(out)}
	}
	res, err := routeros.Bootstrap(ctx, s, routeros.BootstrapOptions{
		PublicKey: string(xssh.MarshalAuthorizedKey(sshPub))})
	if err != nil {
		return bootstrapOutcome{}, err
	}
	// No password on the fetch: it is a bare handshake with whatever answers
	// at host, and nothing may carry the service password before the router
	// has vouched for the certificate that handshake showed.
	//
	// From here on the sign-in has worked, and a failure is the web service's
	// or its certificate's: each is wrapped with api.ConnectRESTError
	// (launch-safety spec T8). It keeps the failure's words and drops its
	// chain, so a web service that refused the connection does not read as an
	// SSH service switched off. ErrCertificateNotVouched is not one of them.
	fp, err := fetchRESTFingerprint(ctx, host, res.User, "")
	if err != nil {
		return bootstrapOutcome{}, api.ConnectRESTError(err)
	}
	// Ask first (M5c spec §3.8). The session the household's admin password
	// opened says which certificate the router's web service really serves.
	// An answer that cannot be read, or a session that breaks under the
	// question, fails the connect like any other error here. Only a readable
	// answer naming another certificate is the refusal. Connect stores
	// nothing after either. The question has a bound of its own,
	// connectQuestionBound.
	qctx, cancel := context.WithTimeout(ctx, connectQuestionBound)
	name, vouched, err := routeros.WWWSSLCertificate(qctx, s)
	cancel()
	if err != nil {
		return bootstrapOutcome{}, api.ConnectRESTError(err)
	}
	if !strings.EqualFold(vouched, fp) {
		// For the operator, not the household: which certificates, by
		// fingerprint prefix only, as the trust check logs them.
		slog.Warn("connect refused: the router named a certificate other than the one the handshake showed",
			"host", host, "presented", fingerprintPrefix(fp), "named", fingerprintPrefix(vouched), "certificate", name)
		return bootstrapOutcome{}, api.ErrCertificateNotVouched
	}
	rest, err := newClient(routeros.RESTConfig{Host: host, User: res.User,
		Password: res.Password, Fingerprint: fp})
	if err != nil {
		return bootstrapOutcome{}, api.ConnectRESTError(err)
	}
	facts, err := routeros.GetFacts(ctx, rest)
	if err != nil {
		return bootstrapOutcome{}, api.ConnectRESTError(fmt.Errorf("REST verification failed: %w", err))
	}
	return bootstrapOutcome{restUser: res.User, restPassword: res.Password, restFP: fp,
		sshFP: s.HostKeyFingerprint(), sshPrivPEM: string(pem.EncodeToMemory(privBlock)),
		id: routeros.RouterID(facts.Serial, s.HostKeyFingerprint()), version: version,
		board: facts.BoardName, certName: name}, nil
}

// keyOnly reports whether err is the router refusing Amberwall's own account
// without ever asking for its password: what RouterOS does once the account
// holds a key, because its SSH password-authentication defaults to
// yes-if-no-key. A password that was asked for and refused is a wrong
// password, which the web service would refuse too.
func keyOnly(err error, user string) bool {
	var refused *routeros.AuthRefusedError
	return errors.As(err, &refused) && refused.PasswordNotOffered && user == routeros.ServiceUser
}

// serviceRefused wraps a refused sign-in to Amberwall's own account in
// api.ErrServicePasswordRefused, so the household is told the password is
// wrong and never sent to the label's, which is the admin's. Any other
// user's refusal, and any other error, is answered as it is.
func serviceRefused(err error, user string) error {
	var refused *routeros.AuthRefusedError
	if user == routeros.ServiceUser && errors.As(err, &refused) {
		return fmt.Errorf("%w: %w", api.ErrServicePasswordRefused, err)
	}
	return err
}

// connectUnlockBound bounds Connect's clear of Amberwall's old key over the
// router's web service: a handshake, a few reads and a remove.
const connectUnlockBound = 30 * time.Second

// clearKeyOverREST is swapped in tests, as bootstrapRouter is. The default
// removes Amberwall's own old key from its account over the router's web
// service, so that the secure shell asks for the account's password again,
// and answers how many keys it removed. With count, it first asks whether
// Amberwall set the router up, as countAmberwallRows does, before it writes
// anything.
var clearKeyOverREST = defaultClearKeyOverREST

func defaultClearKeyOverREST(ctx context.Context, host, password, fingerprint string, count bool) (int, error) {
	// The pin is checked in the TLS handshake, before any request carries
	// the password.
	c, err := newClient(routeros.RESTConfig{Host: host, User: routeros.ServiceUser,
		Password: password, Fingerprint: fingerprint})
	if err != nil {
		return 0, unlockFailure(err)
	}
	if count {
		// Removing a key is a write, so the question comes first. The rule is
		// amberwallRowCountCmd's: a comment that starts aw:.
		rows := 0
		for _, menu := range []string{"ip/firewall/filter", "interface/list"} {
			objs, err := c.Print(ctx, menu, nil)
			if err != nil {
				return 0, unlockFailure(err)
			}
			for _, o := range objs {
				if strings.HasPrefix(o["comment"], "aw:") {
					rows++
				}
			}
		}
		if rows == 0 {
			return 0, api.ErrNotSetUpByAmberwall
		}
	}
	keys, err := c.Print(ctx, "user/ssh-keys", nil)
	if err != nil {
		return 0, unlockFailure(err)
	}
	removed := 0
	for _, k := range keys {
		// Bootstrap's own rule: only the key it imported, never a person's.
		if k["user"] != routeros.ServiceUser || k["info"] != routeros.SSHKeyComment {
			continue
		}
		if err := c.Remove(ctx, "user/ssh-keys", k[".id"]); err != nil {
			return removed, unlockFailure(err)
		}
		removed++
	}
	return removed, nil
}

// unlockFailure words a failure of the key clear for routerFailure. A
// certificate other than the fingerprint's, and a web service that can't be
// reached, keep their words and drop their chains, as api.ConnectRESTError
// does; a refused password keeps its chain. The certificate is checked first:
// the mismatch arrives inside a *url.Error, which is a net.Error too.
func unlockFailure(err error) error {
	var mismatch *routeros.CertificateMismatchError
	var netErr net.Error
	switch {
	case errors.As(err, &mismatch):
		return fmt.Errorf("%w: %v", api.ErrFingerprintMismatch, err)
	case routeros.IsUnauthorized(err):
		return fmt.Errorf("%w: %w", api.ErrServicePasswordRefused, err)
	case errors.As(err, &netErr):
		return fmt.Errorf("%w: %v", api.ErrUnlockREST, err)
	}
	return fmt.Errorf("clear Amberwall's old key over the router's web service: %w", err)
}

// amberwallRowCountCmd asks the router how many rows carry Amberwall's own
// aw: comment, across the two menus the renderer writes them into — one
// console expression, so one answer covers both. Counted over SSH with the
// credentials the household typed, before the bootstrap and before anything
// else is written (D21).
//
// Only the aw: comment is counted. Rows are identified by other markers too
// (a kid-control object cannot carry a comment at all; its device rows are
// identified by user=), but those are markers a household's own configuration
// can match by accident, and the comment is Amberwall's own name for itself:
// "this router has been set up by Amberwall" is exactly "some aw: row exists".
//
// Copied from the brief verbatim; the lengths of the two finds are added and
// printed as one integer. Exec, not ExecRaw: this is a command, so RouterOS's
// console errors (whatever their exit status) must be caught.
const amberwallRowCountCmd = `:put ([:len [/ip/firewall/filter find where comment~"^aw:"]] + [:len [/interface/list find where comment~"^aw:"]])`

// countAmberwallRows is swapped in tests, as bootstrapRouter is. The default
// signs in over SSH with the supplied admin credentials and returns the
// router's answer, which real RouterOS terminates with a newline.
var countAmberwallRows = defaultCountAmberwallRows

func defaultCountAmberwallRows(ctx context.Context, host, user, password string) (int, error) {
	s, err := routeros.DialSSH(ctx, routeros.SSHConfig{Host: host, User: user, Password: password})
	if err != nil {
		return 0, fmt.Errorf("ssh: %w", err)
	}
	defer func() { _ = s.Close() }()
	out, err := s.Exec(ctx, amberwallRowCountCmd)
	if err != nil {
		return 0, fmt.Errorf("count Amberwall's rows over ssh: %w", err)
	}
	n, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil {
		// An answer that is not a number is an error, never a silent zero:
		// zero is the refusal that asks the household a question, and a
		// console that printed something unexpected must not read as "this
		// router was never set up".
		return 0, fmt.Errorf("routeros: the aw: row count answer %q is not a number", strings.TrimSpace(out))
	}
	return n, nil
}

// parseResourceVersion extracts the RouterOS version token from the plain-text
// SSH CLI output of "/system/resource/print", e.g. a line reading
// "                  version: 7.24.1 (stable)". Rule: trim each line, require
// (after trimming) a "version:" prefix — tolerant of RouterOS's variable
// column padding, which right-aligns property names to the widest one in the
// block — then split the remainder on whitespace and take the first field:
// the version number, ahead of the "(channel)" suffix.
func parseResourceVersion(output string) (string, bool) {
	for _, line := range strings.Split(output, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "version:")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		return fields[0], true
	}
	return "", false
}

// parseResourceArchitecture is parseResourceVersion's rule for the
// "architecture-name:" line of the same output: its first field, such as
// "arm64", or "" when there is none. The refusal of a router below the floor
// names it, so the household downloads the right packages.
func parseResourceArchitecture(output string) string {
	for _, line := range strings.Split(output, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "architecture-name:")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		return fields[0]
	}
	return ""
}

// fetchRESTFingerprint is swapped in tests; the default learns the router's
// current REST certificate fingerprint (TOFU / explicit re-pin only).
var fetchRESTFingerprint = defaultFetchRESTFingerprint

func defaultFetchRESTFingerprint(ctx context.Context, host, user, password string) (string, error) {
	rest, err := routeros.NewREST(routeros.RESTConfig{Host: host, User: user, Password: password})
	if err != nil {
		return "", err
	}
	cert, err := rest.Fetch(ctx)
	if err != nil {
		return "", err
	}
	return routeros.Fingerprint(cert), nil
}

// routerManager is the settings-backed api.RouterManager: connection state
// lives encrypted in the store (M1 design §3); AW_ROUTER_* env still works as
// a fallback for the CHR rig and the walking-skeleton demo.
type routerManager struct {
	st  *store.Store
	eng *engine.Engine

	// connectMu single-flights Connect, Disconnect, the take-over's own
	// reconnect (serve.go wires takeover.Config.Reconnect to m.reconnect)
	// and the pin swap (swapPin): each changes the one stored router
	// configuration, and all but Disconnect rebuild the one runner via
	// launch, so two running at once could persist two different
	// fingerprints, bootstrap the router twice, or race two launches.
	// TryLock rather than Lock: a second caller must see
	// api.ErrAlreadyConnecting (mapped to 409) immediately, not queue
	// silently behind one that can take up to two minutes (bootstrapRouter's
	// own timeout) (M1 carry-forward, Task 28). The trust worker's check
	// takes it with TryLock too, and a taken lock is "busy" (M5c §3.2 step
	// 8). The audit fix's re-pin alone waits for it, within its context
	// (repinREST, §3.7).
	connectMu sync.Mutex

	// fpOverrideLogOnce logs, at most once per process, the fact that
	// load's env fallback found a stored router.rest_fingerprint
	// overriding AW_ROUTER_FINGERPRINT (review round 1, minor 6): load
	// itself runs on nearly every operation, so this must not fire on
	// every call.
	fpOverrideLogOnce sync.Once

	mu           sync.Mutex
	out          chan<- collect.Observation
	runCtx       context.Context
	runnerCancel context.CancelFunc
	runner       *collect.Runner

	// pollersReadBlock holds pausePollers and resumePollers open between
	// their read of runner and their call on it, which is the only way a test
	// can land a launch in that window (M5c ruling PW-46). nil outside tests.
	pollersReadBlock func()

	// runnerWG tracks every runner goroutine launch has ever started
	// (including ones a later reconnect replaced): shutdown's Wait blocks
	// until they have all returned, so runServe can join this goroutine,
	// like every other long-lived one, before the store closes (Task 23,
	// M1 carry-forward).
	runnerWG sync.WaitGroup

	// closed is set by shutdown, under m.mu, and checked at the top of
	// launch's own locked section: once set, no future launch (a Connect
	// handler in flight at SIGTERM — bootstrapRouter alone can take
	// minutes — or a racing initial start) may call runnerWG.Add or start a
	// runner. Without this, launch's Add and shutdown's Wait raced with no
	// synchronisation between them at all (launch only held m.mu around its
	// own Add, wait held no lock whatsoever), which is the exact ordering
	// the stdlib documents as WaitGroup misuse (a positive-delta Add must
	// happen before, never concurrently with, a Wait that could observe
	// zero) — and, worse, could leave a runner started after shutdown had
	// already returned, touching the store right behind runServe's own
	// st.Close() (Task 23 review, fix round 1).
	closed bool

	// resetDeviceMode is reconcile.Manager.ResetDeviceMode, wired in by serve
	// once the Manager exists (it is built after routerManager, and takes
	// this manager's currentClient/dialSSH, so the reference has to run the
	// other way — the same pattern as Pause/Resume). nil is a valid, inert
	// value until then.
	resetDeviceMode func()

	// busy is Disconnect's gate (D21), wired in by serve from the two facts
	// that make a router un-forgettable for now — reconcile's own apply state
	// and the take-over job the store holds (routerBusy in serve.go carries
	// the rule). nil is a valid, inert value: nothing this manager can see is
	// running, so a disconnect proceeds.
	busy func(ctx context.Context) error

	// driftSoon is reconcile.Manager.CheckDriftSoon, wired in by serve as
	// resetDeviceMode is. swapPin calls it once it has adopted a new
	// certificate name, so a drift item found against the old name doesn't
	// wait for the daily check. nil is a valid, inert value.
	driftSoon func()

	// onConnected fires at the end of every launch (the initial start,
	// Connect and a confirmed re-pin): serve wires it to refresh the syslog
	// receiver's allow-list, so a fresh install's first Connect is accepted
	// without a restart (fix round 1, item 6). nil is a valid, inert value
	// until then — same pattern as resetDeviceMode.
	onConnected func()

	// The trust watch (M5c §3.1). mismatches is the one-slot channel the
	// REST decorator (watch) and dialSSH send an episode into, never
	// blocking; the worker startTrustWatch starts is its only reader. check
	// is what the worker runs for an episode step 2 found current, on the
	// connection load read (§3.2 steps 3-8): newRouterManager sets
	// checkEpisode, and tests swap it; nil concludes nothing. trustAfter arms
	// the worker's rechecks (time.After; tests fire them by hand), and
	// trustBound bounds each network step of a check (trustStepBound).
	// trustCancel and trustWG stop and join the worker, as runnerCancel and
	// runnerWG do the runner. trustMu guards trustLast, each kind's last
	// concluded episode.
	mismatches  chan trustEpisode
	check       func(ctx context.Context, ep trustEpisode, conn routerConn) trustOutcome
	trustAfter  func(d time.Duration) <-chan time.Time
	trustBound  time.Duration
	trustCancel context.CancelFunc
	trustWG     sync.WaitGroup
	trustMu     sync.Mutex
	trustLast   map[trustEpisodeKind]trustConclusion

	// The trust watch's reports to the engine (M5c §3.4), and noteFailure's
	// (⚑6). reportTrust and noteFailure queue each in reports, under
	// reportsMu, and wake forwardTrust through the one-slot reportsReady;
	// forwardTrust sends them into the pipeline in order, so nothing that
	// reports waits on the pipeline.
	// trustEndMu orders a conclusion against endEveryEpisode (ruling PW-47):
	// the worker holds it from its last look at the router's settings to the
	// conclusion's report, and endEveryEpisode while it ends the episodes and
	// reports so. beforeReport, when set, runs in the worker just after that
	// last look (tests only).
	reportsMu    sync.Mutex
	reports      []collect.Observation
	reportsReady chan struct{}
	trustEndMu   sync.Mutex
	beforeReport func()

	// restFailure is the kind of the latest failed REST call, as noteFailure
	// last told the engine. Guarded by reportsMu, so the reports keep the
	// order of the failures.
	restFailure restFailureKind

	// The closed web port's watch (noteClosed). closedMu guards closedSince,
	// when the latest unbroken run of REST calls the router refused a
	// connection began, and closedChecked, when noteClosed last handed the
	// worker a check for one. now is time.Now; tests set it.
	closedMu      sync.Mutex
	closedSince   time.Time
	closedChecked time.Time
	now           func() time.Time

	// Check again (M5c §3.6). trustRequests carries each press to the
	// worker, and checkBound is how long a press waits (checkAgainBound).
	// trustSeed carries start's seed, the episode of an identity alarm the
	// last run left open (ruling PW-53). trustDone is closed once the worker
	// stops: nil until start sets it, under mu.
	trustRequests chan trustRequest
	checkBound    time.Duration
	trustSeed     chan trustConclusion
	trustDone     <-chan struct{}
}

func newRouterManager(st *store.Store, eng *engine.Engine) *routerManager {
	m := &routerManager{st: st, eng: eng,
		mismatches:    make(chan trustEpisode, 1),
		trustAfter:    time.After,
		trustBound:    trustStepBound,
		trustLast:     map[trustEpisodeKind]trustConclusion{},
		reportsReady:  make(chan struct{}, 1),
		trustRequests: make(chan trustRequest, 1),
		checkBound:    checkAgainBound,
		trustSeed:     make(chan trustConclusion, 1),
		now:           time.Now}
	m.check = m.checkEpisode
	return m
}

// fingerprintPrefix is enough of a certificate fingerprint to eyeball-match
// against another log line or the UI, without ever logging the full value
// (review round 1, minor 6).
func fingerprintPrefix(fp string) string {
	const n = 12
	if len(fp) <= n {
		return fp
	}
	return fp[:n] + "…"
}

type routerConn struct {
	host, user, password, restFP string
	insecure                     bool
	configured                   bool
	// fromEnv is true when the host came from AW_ROUTER_HOST rather than from
	// router.host. The two are not the same connection: one lives in the store
	// and a Disconnect can forget it, the other lives in the daemon's
	// environment and would come straight back on the next load — which is why
	// Disconnect refuses on this flag (api.ErrRouterFromEnvironment) instead of
	// deleting the settings and leaving a router nothing can forget.
	fromEnv bool
	// sshFP is the pinned SSH host key of a router Connect stored, and "" for
	// one set from the environment, which has none. The REST watch starts a
	// host-key episode with it when the router refuses Amberwall's password.
	sshFP string
}

func (m *routerManager) load(ctx context.Context) (routerConn, error) {
	host, ok, err := m.st.Settings.Get(ctx, "router.host")
	if err != nil {
		return routerConn{}, err
	}
	if ok && host != "" {
		user, _, err := m.st.Settings.Get(ctx, "router.user")
		if err != nil {
			return routerConn{}, err
		}
		pw, _, err := m.st.Settings.GetSecret(ctx, "router.password")
		if err != nil {
			return routerConn{}, err
		}
		fp, _, err := m.st.Settings.Get(ctx, "router.rest_fingerprint")
		if err != nil {
			return routerConn{}, err
		}
		sshFP, _, err := m.st.Settings.Get(ctx, "router.ssh_fingerprint")
		if err != nil {
			return routerConn{}, err
		}
		return routerConn{host: host, user: user, password: pw, restFP: fp, configured: true, sshFP: sshFP}, nil
	}
	if h := os.Getenv("AW_ROUTER_HOST"); h != "" { // CHR/dev fallback
		fp := os.Getenv("AW_ROUTER_FINGERPRINT")
		// M1's Repin had no "which path did this connection come from"
		// branch: it always persisted the fingerprint it re-learned to
		// router.rest_fingerprint, even when the connection itself came from
		// this env fallback rather than a settings-backed Connect. Without
		// this, a re-pin under the env fallback silently reverted on the
		// very next load — router.host stays unset on this path (only
		// Connect ever writes it), so the branch above never triggers, and
		// this one used to read AW_ROUTER_FINGERPRINT unconditionally,
		// forever discarding whatever Repin had just stored (M1
		// carry-forward, Task 28). Nothing re-pins this path any more (M5c
		// §3.10: a router set from the environment never confirms), but a
		// fingerprint stored before still wins over the env var.
		if stored, ok, err := m.st.Settings.Get(ctx, "router.rest_fingerprint"); err != nil {
			return routerConn{}, err
		} else if ok && stored != "" {
			if stored != fp {
				// load runs on nearly every operation (currentClient,
				// dialSSH, Info, ...), so this can only ever log once per
				// process — an operator who points AW_ROUTER_HOST at
				// another device and wonders why the old certificate is
				// still pinned needs one line explaining it, not one per
				// call forever after (review round 1, minor 6). The
				// fingerprint itself is never logged in full, only a prefix.
				m.fpOverrideLogOnce.Do(func() {
					slog.Warn("a previously re-pinned REST fingerprint overrides AW_ROUTER_FINGERPRINT",
						"host", h, "stored_fingerprint_prefix", fingerprintPrefix(stored))
				})
			}
			fp = stored
		}
		return routerConn{host: h, user: envDefault("AW_ROUTER_USER", "amberwall"),
			password: os.Getenv("AW_ROUTER_PASSWORD"), restFP: fp,
			insecure: os.Getenv("AW_ROUTER_INSECURE") == "1", configured: true, fromEnv: true}, nil
	}
	return routerConn{}, nil
}

// start remembers the pipeline, starts the trust worker, and launches pollers
// if a connection exists. The worker then checks the episode of an identity
// alarm the last run left open (seedTrust).
func (m *routerManager) start(ctx context.Context, out chan<- collect.Observation) {
	m.mu.Lock()
	m.runCtx = ctx
	m.out = out
	m.startTrustWatch(ctx)
	m.mu.Unlock()
	if addr := os.Getenv("AW_ROUTER_SSH_ADDR"); addr != "" {
		slog.Warn("reaching the router's SSH at AW_ROUTER_SSH_ADDR instead of port 22 — development and tests only; never set this for a production router",
			"addr", addr)
	}
	conn, err := m.load(ctx)
	if err != nil {
		slog.Error("load router connection", "err", err)
		return
	}
	if !conn.configured {
		slog.Info("no router configured — use the Connect screen (or AW_ROUTER_* env)")
		return
	}
	m.launch(conn)
	m.seedTrust(ctx)
}

// launch (re)creates the runner for conn, replacing any previous one.
func (m *routerManager) launch(conn routerConn) {
	client, err := newClient(routeros.RESTConfig{Host: conn.host, User: conn.user,
		Password: conn.password, Fingerprint: conn.restFP, Insecure: conn.insecure})
	if err != nil {
		slog.Error("router client", "err", err)
		return
	}
	client = m.watch(conn.host, conn.sshFP, client)
	// launch is the Connect and re-pin path (and the initial start): a
	// freshly (re)dialed client may be talking to a router in a different
	// device-mode than whatever was last cached, so that cache must not
	// survive a reconnect (fix round 1, item 2).
	if m.resetDeviceMode != nil {
		m.resetDeviceMode()
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return // shutdown is under way (or already finished): start nothing
	}
	if m.runnerCancel != nil {
		m.runnerCancel()
	}
	if m.runCtx == nil || m.out == nil {
		m.mu.Unlock()
		return // start not called yet (serve wires it before any Connect)
	}
	// The previous runner's goroutine (if any) must actually have returned
	// before a new one starts polling the same router (P22): runnerCancel
	// above only asks it to stop. runnerWG is the same WaitGroup shutdown
	// waits on — every runner launch has ever started adds to it and
	// subtracts on return — so waiting for it to drain here, then adding the
	// new runner to it, serialises the handover: the Add for the new runner
	// happens strictly after the Wait for the old one returns, never
	// concurrently with it (the ordering the stdlib documents as required).
	// Bounded by m.runCtx, not unbounded: a launch racing shutdown must not
	// hang here forever, and shutdown cancels this exact context before it
	// ever calls runnerWG.Wait itself (runServe's own defer order), so the
	// wait below is guaranteed to end one way or the other.
	waited := make(chan struct{})
	go func() {
		m.runnerWG.Wait()
		close(waited)
	}()
	select {
	case <-waited:
	case <-m.runCtx.Done():
		m.mu.Unlock()
		return // shutting down: starting a runner nobody will read from is pointless
	}
	ctx, cancel := context.WithCancel(m.runCtx)
	m.runnerCancel = cancel
	// The current version's WAN interface, which reconcile.Manager records
	// under this setting whenever it changes. The runner hands it to the ARP
	// poller, to fall back to before /interface/list/member's WAN list
	// exists (M1 carry-forward, spec §12), and to the interface poller,
	// which reads the WAN address from that interface's own DHCP client (M5c
	// spec §5.2). It is read here, when a runner starts: a router never
	// applied to has none, and the interface poller then keeps M1's choice.
	wan, _, _ := m.st.Settings.Get(context.Background(), "router.wan_interface")
	runner := collect.NewRunner(client, m.out,
		collect.RunnerOptions{Intervals: fastPollIntervals(), WANInterface: wan},
		collect.NewInterfacePoller(), collect.NewLeasePoller(), collect.NewResourcePoller(),
		collect.NewARPPoller(), collect.NewWifiPoller(), collect.NewCountersPoller(),
		collect.NewConntrackPoller(), collect.NewWGPeerPoller(), collect.NewCloudPoller(),
		collect.NewRadioPoller())
	// The new runner keeps the paused state of the one it replaces (M5c §3.2
	// step 8). An apply holds the pollers from its first operation to its
	// probe, and a take-over from its start to its end, and a relaunch can
	// come in between: the audit fix's re-pin, the take-over's reconnect, or
	// a confirmed trust check. A fresh runner starts unpaused, so without
	// this the rest of that apply would run with the pollers going; the
	// caller's own resume reaches the new runner through m.runner.
	if m.runner != nil && m.runner.Paused() {
		runner.Pause()
	}
	m.runner = runner
	m.runnerWG.Add(1)
	// The goroutine runs the runner it was handed, not the field: Disconnect
	// clears m.runner, and a goroutine that started late would otherwise read
	// nil here (or, worse, read a *different* runner) with no lock between
	// this write and that read (fix round 1 — found when Disconnect began
	// clearing the field, whose M5 mutation panicked inside Runner.Run).
	go func() {
		defer m.runnerWG.Done()
		runner.Run(ctx)
	}()
	m.mu.Unlock()
	// A connection is now actually up and polling: let anything that depends
	// on "the router just (re)connected" refresh itself — outside the lock,
	// since this may do its own I/O unrelated to routerManager's own state
	// (serve wires this to the syslog receiver's allow-list, so a fresh
	// install's first Connect is accepted without a restart — Task 19 review
	// fix round 1, item 6).
	if m.onConnected != nil {
		m.onConnected()
	}
}

func (m *routerManager) info(ctx context.Context, conn routerConn) (api.RouterInfo, error) {
	st := m.eng.Status()
	sshFP, _, _ := m.st.Settings.Get(ctx, "router.ssh_fingerprint")
	// Managed is the router.managed flag (bench 2026-09-27 finding 35): a
	// take-over, an adoption and every apply set it with the version they make
	// current, Disconnect clears it with the rest of router.* while it keeps
	// the version history, and the list schedule and Adopt read it. The Router
	// screen says out loud what Amberwall does to the router from it, so a
	// store that cannot answer fails the call rather than reading as a router
	// Amberwall only reads from.
	managed, _, err := m.st.Settings.Get(ctx, reconcile.SettingManaged)
	if err != nil {
		return api.RouterInfo{}, err
	}
	inf := api.RouterInfo{Configured: conn.configured, Host: conn.host, User: conn.user,
		RESTFingerprint: conn.restFP, SSHFingerprint: sshFP,
		Reachable: st.Reachable, LastPollAt: st.LastPollAt, Trust: m.trustInfo(), Managed: managed == "1"}
	// T11: a router newer than any Amberwall has been tested with, by the
	// version it last reported. A router no longer configured has none.
	if conn.configured {
		inf.VersionWarning = versionWarning(m.eng.RouterVersion())
		// D3: the board the router last named itself by, and Experimental
		// when Amberwall has not been tested on it. Same source as the
		// version: the engine's last read, never the stored settings.
		if board := m.eng.RouterBoard(); board != "" {
			inf.Board = board
			inf.Experimental = !hardware.Tested(board)
		}
		// The radios the engine last read as failed, with the router's
		// reason, while the router answers: an old read says nothing about
		// a router Amberwall can't reach now.
		if st.Reachable {
			inf.FailedRadios = m.eng.FailedRadios()
		}
	}
	// O1: the router connected is not the one Amberwall set up when both IDs
	// are known and differ. The serial is for Maintain's frozen banner, and
	// only a "serial:" ID has one (routeros.RouterID).
	connected, _, err := m.st.Settings.Get(ctx, reconcile.SettingRouterID)
	if err != nil {
		return api.RouterInfo{}, err
	}
	bound, _, err := m.st.Settings.Get(ctx, reconcile.SettingBoundRouterID)
	if err != nil {
		return api.RouterInfo{}, err
	}
	inf.DifferentRouter = connected != "" && bound != "" && connected != bound
	if serial, ok := strings.CutPrefix(bound, "serial:"); ok && inf.DifferentRouter {
		inf.SetUpSerial = serial
	}
	// The last confirmed change of the web certificate (recordRepin).
	inf.PreviousRESTFingerprint, _, _ = m.st.Settings.Get(ctx, "router.previous_rest_fingerprint")
	if at, _, _ := m.st.Settings.Get(ctx, "router.rest_fingerprint_changed_at"); at != "" {
		if t, err := time.Parse(time.RFC3339, at); err == nil {
			inf.RESTFingerprintChangedAt = &t
		}
	}
	m.mu.Lock()
	if m.runner != nil {
		inf.Collectors = m.runner.Status()
	}
	m.mu.Unlock()
	return inf, nil
}

// versionWarning is the Router screen's line for a router that runs a
// RouterOS newer than any Amberwall has been tested with (launch-safety spec
// T11): the take-over's warning without its last sentence, which is about a
// set-up this screen does not run. It is "" for a version at or below
// routeros.TestedVersion, and for none.
func versionWarning(version string) string {
	if routeros.CompareVersions(version, routeros.TestedVersion) <= 0 {
		return ""
	}
	return "This router runs RouterOS " + version + ". Amberwall has been tested with versions up to " +
		routeros.TestedVersion + ". Newer versions usually work."
}

// Info implements api.RouterManager.
func (m *routerManager) Info(ctx context.Context) (api.RouterInfo, error) {
	conn, err := m.load(ctx)
	if err != nil {
		return api.RouterInfo{}, err
	}
	return m.info(ctx, conn)
}

// Connect implements api.RouterManager: check that this is a router Amberwall
// has set up (unless the household confirmed otherwise), then bootstrap,
// persist, start polling. Single-flighted with Disconnect, reconnect and the
// pin swap via connectMu: see its doc comment on the struct.
//
// A router that takes only a key for Amberwall's account, as every router
// Amberwall set up does after a Disconnect, which deletes only Amberwall's
// copy of the key, is unlocked over its web service first: clearKey removes
// the old key, and the bootstrap then signs in with the password as before.
func (m *routerManager) Connect(ctx context.Context, req api.ConnectRequest) (api.RouterInfo, error) {
	if !m.connectMu.TryLock() {
		return api.RouterInfo{}, api.ErrAlreadyConnecting
	}
	defer m.connectMu.Unlock()
	host, user, password := req.Host, req.User, req.Password
	// cleared is set once the key clear has run, so a router still key-only
	// after it is said, not cleared again.
	cleared := false
	if !req.ConfirmNotSetUp {
		// D21: before a single row is written, ask the router whether it
		// carries any of Amberwall's own rows. Zero means this is a router
		// Amberwall never set up — a virgin router, or somebody else's — and
		// bootstrapping it would leave the household with a dashboard full of
		// drift for a configuration Amberwall never wrote. The answer is
		// theirs to override ("Connect anyway" sends confirmNotSetUp), which
		// is why the refusal is a distinct error rather than a write.
		//
		// The check carries its own bound, the way the bootstrap below carries
		// one: the incoming ctx is the HTTP request's, and the server puts no
		// deadline on one, so a router that completes the handshake and then
		// stalls on this single command would hold connectMu — and with it
		// every other Connect and Disconnect, each of which fails instantly
		// with ErrAlreadyConnecting — until the client gave up (fix round 1,
		// finding 1). DialSSH's own 15 s default bounds the dial only.
		cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		rows, err := countAmberwallRows(cctx, host, user, password)
		switch {
		case keyOnly(err, user):
			// The clear asks the same question over the web service.
			if err := m.clearKey(ctx, req, true); err != nil {
				return api.RouterInfo{}, err
			}
			cleared = true
		case err != nil:
			return api.RouterInfo{}, serviceRefused(err, user)
		case rows == 0:
			return api.RouterInfo{}, api.ErrNotSetUpByAmberwall
		}
	}
	bctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	out, err := bootstrapRouter(bctx, host, user, password)
	if keyOnly(err, user) {
		if cleared {
			return api.RouterInfo{}, fmt.Errorf("%w: %w", api.ErrStillKeyOnly, err)
		}
		// Connect anyway, which asked no question, or a key put back between
		// the two sign-ins.
		if err := m.clearKey(ctx, req, false); err != nil {
			return api.RouterInfo{}, err
		}
		if out, err = bootstrapRouter(bctx, host, user, password); keyOnly(err, user) {
			return api.RouterInfo{}, fmt.Errorf("%w: %w", api.ErrStillKeyOnly, err)
		}
	}
	if err != nil {
		return api.RouterInfo{}, serviceRefused(err, user)
	}
	// O1: which router this is, and whether Amberwall manages it. It does
	// when this is the router it manages, connected again, still carrying
	// Amberwall's rows (the check above, which a confirmed connect skips);
	// any other router it only reads from. It runs before the new
	// router's credentials are written, so no gated write ever finds them
	// under the old router's ID, and before launch, which reads the WAN
	// interface it restores.
	if err := reconcile.RecordConnect(ctx, m.st, out.id, !req.ConfirmNotSetUp); err != nil {
		return api.RouterInfo{}, err
	}
	pairs := []struct{ k, v string }{
		{"router.host", host}, {"router.user", out.restUser},
		{"router.rest_fingerprint", out.restFP}, {"router.ssh_fingerprint", out.sshFP},
	}
	for _, p := range pairs {
		if err := m.st.Settings.Set(ctx, p.k, p.v); err != nil {
			return api.RouterInfo{}, err
		}
	}
	if err := m.st.Settings.SetSecret(ctx, "router.password", out.restPassword); err != nil {
		return api.RouterInfo{}, err
	}
	if err := m.st.Settings.SetSecret(ctx, "router.ssh_key", out.sshPrivPEM); err != nil {
		return api.RouterInfo{}, err
	}
	// Pinned afresh: the certificate the last confirmed change replaced is
	// no longer the one before the pin, so the Router screen's "Previously
	// …" goes (M5c §3.6).
	for _, k := range []string{"router.previous_rest_fingerprint", "router.rest_fingerprint_changed_at"} {
		if err := m.st.Settings.Delete(ctx, k); err != nil {
			return api.RouterInfo{}, err
		}
	}
	// On a router Amberwall manages, the render follows the pin: the
	// certificate the router just vouched for. Bootstrap pointed www-ssl at
	// it, whatever was adopted before.
	if _, err := adoptCertName(ctx, m.st, out.certName); err != nil {
		return api.RouterInfo{}, err
	}
	conn := routerConn{host: host, user: out.restUser, password: out.restPassword,
		restFP: out.restFP, configured: true, sshFP: out.sshFP}
	// T11: the version the bootstrap read, so this answer, and the Router
	// screen until the first resource poll, can say whether it is newer than
	// any Amberwall has been tested with.
	m.eng.SetRouterVersion(out.version)
	// D3: the board the bootstrap's REST facts read named, for the Router
	// screen's Experimental line until the first resource poll.
	m.eng.SetRouterBoard(out.board)
	// Connected afresh: every episode about the router as it was ends, and
	// its alarm closes now (M5c §3.3).
	m.endEveryEpisode()
	m.launch(conn)
	return m.info(ctx, conn)
}

// clearKey runs the key clear for Connect, bounded by connectUnlockBound,
// and records it. With no fingerprint it asks for one instead: the clear sends
// the password only to a certificate the household vouched for.
func (m *routerManager) clearKey(ctx context.Context, req api.ConnectRequest, count bool) error {
	if req.Fingerprint == "" {
		return api.ErrFingerprintNeeded
	}
	uctx, cancel := context.WithTimeout(ctx, connectUnlockBound)
	defer cancel()
	removed, err := clearKeyOverREST(uctx, req.Host, req.Password, req.Fingerprint, count)
	if err != nil {
		return err
	}
	slog.Info("connect cleared Amberwall's old SSH key over the router's web service", "host", req.Host, "removed", removed)
	if err := m.st.Audit.Append(ctx, "amberwall", "router.connect.key_cleared",
		fmt.Sprintf("host=%s keys=%d", req.Host, removed), ""); err != nil {
		slog.Warn("a cleared key could not be written to the audit log", "err", err)
	}
	return nil
}

// CheckAgain implements api.RouterManager: the Router screen's Check again
// (M5c §3.6). The worker runs the check at once, or answers with the one
// under way, so checks stay one at a time. A press waits checkBound for it
// (45 s); one that outlasts that answers "checking", and the check goes on
// (ruling PW-48). It never takes connectMu: the check's own step 8 takes it
// without waiting, and a taken lock is "busy".
func (m *routerManager) CheckAgain(ctx context.Context) (api.TrustCheck, error) {
	conn, err := m.load(ctx)
	if err != nil {
		return api.TrustCheck{}, err
	}
	if !conn.configured {
		return api.TrustCheck{}, errors.New("no router is connected yet")
	}
	m.mu.Lock()
	done := m.trustDone
	m.mu.Unlock()
	if done == nil {
		return api.TrustCheck{}, errTrustStopped
	}
	wctx, cancel := context.WithTimeout(ctx, m.checkBound)
	defer cancel()
	req := trustRequest{reply: make(chan trustOutcome, 1)}
	select {
	case m.trustRequests <- req:
	case <-done:
		return api.TrustCheck{}, errTrustStopped
	case <-wctx.Done():
		return stillChecking(ctx)
	}
	select {
	case out := <-req.reply:
		return trustCheckOf(out, m.trustInfo())
	case <-done:
		return api.TrustCheck{}, errTrustStopped
	case <-wctx.Done():
		return stillChecking(ctx)
	}
}

// stillChecking is Check again's answer once its wait is over and the check
// is not (ruling PW-48): "checking". The check goes on, and RouterInfo's
// trust changes when it concludes. A caller that went away has its own
// error.
func stillChecking(ctx context.Context) (api.TrustCheck, error) {
	if err := ctx.Err(); err != nil {
		return api.TrustCheck{}, err
	}
	return api.TrustCheck{State: api.CheckChecking}, nil
}

// Disconnect implements api.RouterManager: forget the router (D21). It stops
// the runner, the same way launch stops a previous one, deletes every
// router.* setting — which is what brings the take-over door back, since
// reconcile keeps its "managed" flag and the current version under that same
// prefix — and refreshes the syslog receiver's allow-list (onConnected, the
// same hook a launch fires), so the receiver stops accepting a router Amberwall
// no longer manages.
//
// What it deliberately does NOT touch is everything else: render.* (the
// generated admin password, the certificate name, the host address), the
// version history and drafts. The take-over rows are closed, not deleted: they
// stay as history, and the next set-up starts from the sign-in form rather
// than the last one's ending. This does not undo anything already on the
// router — the amberwall account, its certificate and the web service it uses
// all stay — and the screen's confirm says exactly that. A router can be
// connected again afterwards; it is the connection, not the router, that is
// forgotten.
//
// Single-flighted with Connect, reconnect and the pin swap via connectMu: a
// disconnect that ran beside a connect would delete the settings that
// connect is about to write. While an apply or a take-over is under way it
// refuses with api.ErrRouterBusy instead — see the busy field. A host that
// came from AW_ROUTER_HOST refuses with api.ErrRouterFromEnvironment, before
// anything is deleted: see the check below.
func (m *routerManager) Disconnect(ctx context.Context) error {
	if !m.connectMu.TryLock() {
		return api.ErrAlreadyConnecting
	}
	defer m.connectMu.Unlock()
	if m.busy != nil {
		if err := m.busy(ctx); err != nil {
			return err
		}
	}
	// A host that comes from AW_ROUTER_HOST cannot be forgotten HERE: the
	// settings this call would delete are not where it lives, so the next load
	// reads the environment again and reports a configured router — with the
	// runner stopped, the syslog allow-list empty and every router.* row gone.
	// That is a router half-forgotten with nothing on screen able to say so,
	// so the call refuses before it moves anything and names the change the
	// household actually has to make (api.ErrRouterFromEnvironment, 409).
	//
	// A router.host in the STORE wins over the environment — load reads the
	// store first — so a household that has ever run Connect disconnects
	// normally whatever AW_ROUTER_HOST happens to carry on that box.
	conn, err := m.load(ctx)
	if err != nil {
		return err
	}
	if conn.fromEnv {
		return api.ErrRouterFromEnvironment
	}
	// ⚑2 (M5c spec §3.9): the version the router runs is kept before the
	// delete below takes router.current_version with the rest of router.*,
	// so a take-over after a factory reset can offer to restore it. After
	// the two refusals above, which keep nothing, and before anything is
	// stopped or deleted, so a copy that fails leaves everything as it was.
	if err := reconcile.KeepRestoreVersion(ctx, m.st); err != nil {
		return err
	}
	// Every finished take-over is closed, for the same reason and at the same
	// point: a failure here leaves everything as it was, and a repeated
	// Disconnect closes again, harmlessly. A closed set-up is history, its
	// "before Amberwall" copy still downloadable, and no longer the one the
	// wizard opens on. One still going stays open: the household is part-way
	// through it.
	if err := m.st.Takeover.CloseFinished(ctx); err != nil {
		return err
	}
	// Stop the runner: cancel its context, then let go of it. A forgotten
	// router has no collectors to report, no pollers to pause, and no runner
	// for a later launch to wait for — unlike launch, nothing is starting
	// behind this one, so there is no handover to serialise and the cancelled
	// reads simply end. shutdown's own runnerWG.Wait still covers the
	// goroutine, which has already been asked to stop.
	m.mu.Lock()
	if m.runnerCancel != nil {
		m.runnerCancel()
		m.runnerCancel = nil
	}
	m.runner = nil
	m.mu.Unlock()
	if err := m.st.Settings.DeletePrefix(ctx, "router."); err != nil {
		return err
	}
	// Every episode about the forgotten router ends, and its alarm closes
	// now rather than at the worker's next look (M5c §3.3).
	m.endEveryEpisode()
	// Its radios go with it: the runner is stopped, so no read is coming to
	// clear them, and the next router's Router screen would list them. A
	// read the stopped runner still delivers is dropped (ForgetRadios). A
	// store that refuses is logged, not returned: the router is already
	// forgotten, and the alert's flag stays for a later read to close it.
	if err := m.eng.ForgetRadios(ctx); err != nil {
		slog.Warn("Disconnect could not close the alerts about the forgotten router's radios", "err", err)
	}
	// The syslog receiver's allow-list, refreshed exactly as a launch refreshes
	// it (serve wires this hook to "recompute routerAddrs, hand them to the
	// receiver"). The ordering is the point: routerAddrs reads router.host,
	// which the delete above has just removed, so the list this recomputes is
	// empty and the receiver stops accepting the router just forgotten —
	// calling it before the delete would hand the receiver the old address
	// back (fix round 1, finding 2). Outside the lock and after the delete,
	// because the hook does its own store read and its own receiver I/O.
	if m.onConnected != nil {
		m.onConnected()
	}
	return nil
}

// currentClient builds a REST client for the configured router. The Manager
// calls it per operation so a re-pin or reconnect is picked up automatically.
func (m *routerManager) currentClient() (routeros.Client, error) {
	conn, err := m.load(context.Background())
	if err != nil {
		return nil, err
	}
	if !conn.configured {
		return nil, errors.New("no router is connected yet")
	}
	c, err := newClient(routeros.RESTConfig{Host: conn.host, User: conn.user,
		Password: conn.password, Fingerprint: conn.restFP, Insecure: conn.insecure})
	if err != nil {
		return nil, err
	}
	return m.watch(conn.host, conn.sshFP, c), nil
}

// dialSSH opens an SSH connection as the amberwall user with the stored key —
// used for the safe-mode guard and for reading /export. A host key that no
// longer matches its pin starts a host-key episode (M5c §3.1).
func (m *routerManager) dialSSH(ctx context.Context) (*routeros.SSH, error) {
	s, host, err := m.dialPinnedSSH(ctx)
	var mismatch *routeros.HostKeyMismatchError
	if errors.As(err, &mismatch) {
		m.noteMismatch(trustEpisode{kind: hostKeyEpisode, host: host,
			pinned: mismatch.Pinned, presented: mismatch.Presented})
	}
	return s, err
}

// dialPinnedSSH is dialSSH without the watch, for the trust check's own
// sign-in (M5c §3.2 step 4): a check must not start an episode of its own.
// host is the router's host as load read it, which names an episode.
func (m *routerManager) dialPinnedSSH(ctx context.Context) (s *routeros.SSH, host string, err error) {
	conn, err := m.load(ctx)
	if err != nil {
		return nil, "", err
	}
	if !conn.configured {
		return nil, "", errors.New("no router is connected yet")
	}
	key, _, err := m.st.Settings.GetSecret(ctx, "router.ssh_key")
	if err != nil {
		return nil, conn.host, err
	}
	fp, _, err := m.st.Settings.Get(ctx, "router.ssh_fingerprint")
	if err != nil {
		return nil, conn.host, err
	}
	s, err = routeros.DialSSH(ctx, routeros.SSHConfig{Host: routerSSHAddr(conn.host), User: conn.user,
		PrivateKey: []byte(key), HostKeyFingerprint: fp})
	return s, conn.host, err
}

// reconnect re-opens this server's own router session with whatever
// credentials are currently in settings: load + launch, exactly what start
// does at boot, and of what Connect does on top of that only
// endEveryEpisode — no bootstrap script, no credential rotation. It is
// internal/takeover.Config's Reconnect: step 8 of a take-over has just
// written the router's only working credentials into settings itself
// (reconcile.Manager.RecordTakeover), so onboarding a router Amberwall has
// never met — Connect's job — is not what just happened here. The router is
// connected afresh all the same, so every episode about it as it was ends
// (M5c §3.3). Re-running launch also refreshes the syslog allow-list,
// exactly as any other reconnect does (onConnected).
//
// Single-flighted with Connect, Disconnect and the pin swap via connectMu
// (see its doc comment on the struct): apply.go already treats a Reconnect
// error as non-fatal to a take-over that otherwise succeeded (the
// credentials are stored either way, and the next connection attempt uses
// them), so losing this vanishingly rare race against an operator's own
// concurrent Connect only costs a log line, not the take-over.
func (m *routerManager) reconnect(ctx context.Context) error {
	if !m.connectMu.TryLock() {
		return api.ErrAlreadyConnecting
	}
	defer m.connectMu.Unlock()
	conn, err := m.load(ctx)
	if err != nil {
		return err
	}
	// Connected afresh: every episode about the router as it was ends, and
	// its alarm closes now (M5c §3.3).
	m.endEveryEpisode()
	m.launch(conn)
	return nil
}

// pausePollers holds every poller's next run (master §4.5): passed to
// reconcile.Manager as Pause. A nil runner (no router connected yet, or one
// Disconnect let go of) is a no-op — there is nothing to pause.
//
// The call is made under m.mu (M5c ruling PW-46). Made after the lock was let
// go, it could land on a runner a launch had just replaced, after the launch
// had copied that runner's state: the pause missed the runner that polls, or
// the resume left it paused until the next apply. Under m.mu the call ends
// before any launch can copy. The order is m.mu, then the runner's pause
// lock, as in info and in launch's copy; the runner never takes m.mu, and
// nothing holding its pause lock calls anything, so the two cannot deadlock.
func (m *routerManager) pausePollers() {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.runner
	if m.pollersReadBlock != nil {
		m.pollersReadBlock()
	}
	if r != nil {
		r.Pause()
	}
}

// resumePollers lets pollers run again. The call is made under m.mu, as
// pausePollers' is.
func (m *routerManager) resumePollers() {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.runner
	if m.pollersReadBlock != nil {
		m.pollersReadBlock()
	}
	if r != nil {
		r.Resume()
	}
}

// nameWAN names the WAN on the live runner's pollers, without relaunching
// it: reconcile.Manager calls it through ManagerConfig.WANInterfaceSet
// (serve wires the two), at the one place a version becomes current and
// rewrites router.wan_interface — Adopt's straight-to-applied path and
// finishApply's success path both funnel through there, and the runner the
// Connect or start launched is already polling by then. A nil runner (no
// router connected yet, or one Disconnect let go of) is a no-op, like
// pausePollers'. The call is made under m.mu, as pausePollers' is: launch
// reads and replaces m.runner only under it, so the name lands on the
// runner that polls or on none, and the runner itself never takes m.mu.
func (m *routerManager) nameWAN(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r := m.runner; r != nil {
		r.SetWANInterface(name)
	}
}

// shutdown permanently closes the manager — no future launch starts a
// runner, even one already racing this call (Task 23 review, fix round 1) —
// cancels whatever runner is currently running, and blocks until it (and
// every earlier one launch ever started) has returned. runServe defers this
// before the store closes, alongside its own spawned goroutines (Task 23, M1
// carry-forward): a nil-runner routerManager (no router ever configured)
// returns immediately, since runnerWG was never incremented.
//
// Setting closed and cancelling the runner happen under m.mu, before
// runnerWG.Wait is ever called: a launch racing this either completes its
// own Add-and-start strictly before this critical section (so is correctly
// waited for below) or observes closed and never calls Add at all — there is
// no interleaving left where Add can race Wait.
func (m *routerManager) shutdown() {
	m.mu.Lock()
	m.closed = true
	if m.runnerCancel != nil {
		m.runnerCancel()
	}
	if m.trustCancel != nil {
		m.trustCancel()
	}
	m.mu.Unlock()
	m.runnerWG.Wait()
	m.trustWG.Wait()
}
