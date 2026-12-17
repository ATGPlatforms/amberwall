package main

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// checkEpisode is the check (M5c §3.2 steps 3 to 8) for an episode step 2
// found current on the router conn describes. It is routerManager.check.
func (m *routerManager) checkEpisode(ctx context.Context, ep trustEpisode, conn routerConn) trustOutcome {
	if ep.kind == hostKeyEpisode {
		return m.checkHostKey(ctx, ep, conn)
	}
	return m.checkCertificate(ctx, ep, conn)
}

// checkCertificate asks the router, over its secure shell, which certificate
// its web service serves, between two Fetches of the one it presents, and
// swaps the pin only when all three agree. ctx is the worker's: when it has
// ended, a failure is shutdown's, not the router's, and nothing is concluded.
func (m *routerManager) checkCertificate(ctx context.Context, ep trustEpisode, conn routerConn) trustOutcome {
	// Step 3.
	first, err := m.fetchPresented(ctx, conn)
	if err != nil {
		return fetchFailed(ctx, ep, err)
	}
	if strings.EqualFold(first, ep.pinned) {
		// The router presents the pinned certificate again: the episode
		// ended, and there is nothing to vouch for.
		return trustOutcome{state: trustMatches, presented: first}
	}
	out, vouched := m.vouch(ctx, ep, conn, first)
	if !vouched {
		return out
	}
	// Step 8.
	return m.confirmCertificate(ctx, ep, first, out.certificate)
}

// vouch is steps 4 to 7, for first, the certificate step 3 saw presented:
// the router's secure shell is asked which certificate its web service
// serves, and the router is fetched again. vouched is true when the router
// named first and presented it both times, and out.certificate is then the
// name it gave. Otherwise out is how the check ended. The audit fix's re-pin
// asks the same way (router_repin.go). ctx ending makes the failure
// shutdown's, and out concludes nothing.
func (m *routerManager) vouch(ctx context.Context, ep trustEpisode, conn routerConn, first string) (out trustOutcome, vouched bool) {
	// Step 4.
	sctx, cancel := context.WithTimeout(ctx, m.trustBound)
	s, _, err := m.dialPinnedSSH(sctx)
	cancel()
	if err != nil {
		return signInFailed(ctx, ep, err, first), false
	}
	// Step 5.
	qctx, cancel := context.WithTimeout(ctx, m.trustBound)
	name, fp, err := routeros.WWWSSLCertificate(qctx, s)
	cancel()
	// Closed before step 8: no SSH I/O ever happens under connectMu.
	_ = s.Close()
	if err != nil {
		if ctx.Err() != nil {
			return trustOutcome{}, false // shutdown's, not the router's
		}
		// The answer could not be read, or the session broke after the
		// sign-in, which is ssh_unreachable (ruling PW-27).
		cause := causeSSHUnreachable
		var unreadable *routeros.CertificateAnswerError
		if errors.As(err, &unreadable) {
			cause = causeAnswerUnreadable
		}
		slog.Warn("a router trust check could not read the router's answer",
			"host", ep.host, "cause", string(cause), "err", err)
		return trustOutcome{state: trustUnconfirmed, cause: cause, presented: first}, false
	}
	// Step 6.
	second, err := m.fetchPresented(ctx, conn)
	if err != nil {
		return fetchFailed(ctx, ep, err), false
	}
	// Step 7.
	if second != first {
		return trustOutcome{state: trustMoved, presented: second, certificate: name}, false
	}
	if fp != first {
		return trustOutcome{state: trustUnconfirmed, cause: causeDisagrees, presented: first, certificate: name}, false
	}
	return trustOutcome{presented: first, certificate: name}, true
}

// fetchPresented is the fingerprint of the certificate the router presents:
// a bare TLS handshake, with no request and no credentials (§3.2 step 3).
func (m *routerManager) fetchPresented(ctx context.Context, conn routerConn) (string, error) {
	fctx, cancel := context.WithTimeout(ctx, m.trustBound)
	defer cancel()
	return fetchRESTFingerprint(fctx, conn.host, conn.user, "")
}

// fetchFailed concludes nothing: the router's web service did not finish a
// handshake, so there is nothing to compare, and the next failing call
// brings the episode back. Check again says the router did not answer.
// During shutdown the failure is shutdown's, and not worth a warning.
func fetchFailed(ctx context.Context, ep trustEpisode, err error) trustOutcome {
	if ctx.Err() != nil {
		return trustOutcome{}
	}
	slog.Warn("a router trust check could not see the router's web certificate", "host", ep.host, "err", err)
	return trustOutcome{state: trustUnreachable}
}

// checkHostKey is a host-key episode's check: steps 1, 2 and 4 only (§3.2).
// A sign-in that accepts the pinned host key ends the episode. The host key
// is never re-pinned. An episode a refused password began goes on to ask
// the router's web service once more (checkPassword). One a closed web port
// began concludes only another host key (closedSignInFailed,
// closedSignedIn).
func (m *routerManager) checkHostKey(ctx context.Context, ep trustEpisode, conn routerConn) trustOutcome {
	sctx, cancel := context.WithTimeout(ctx, m.trustBound)
	defer cancel()
	s, _, err := m.dialPinnedSSH(sctx)
	if err != nil {
		var mismatch *routeros.HostKeyMismatchError
		if errors.As(err, &mismatch) {
			return signInFailed(ctx, ep, err, mismatch.Presented)
		}
		if ep.closed {
			return closedSignInFailed(ctx, ep, err)
		}
		return signInFailed(ctx, ep, err, "")
	}
	_ = s.Close()
	if ep.closed {
		return m.closedSignedIn(ep)
	}
	if ep.refused {
		return m.checkPassword(ctx, ep, conn)
	}
	return trustOutcome{state: trustMatches}
}

// closedSignInFailed is the outcome of a closed web port's sign-in that
// failed for any reason but another host key: the secure shell refused, did
// not answer in time, or refused the key. It concludes nothing, so a router
// that is still starting raises no card, and the next refusal after
// closedRecheckEvery checks again. A secure shell that didn't answer is
// unreachable, so Check again says the router didn't answer. When ctx has
// ended the failure is shutdown's, and not worth a line.
func closedSignInFailed(ctx context.Context, ep trustEpisode, err error) trustOutcome {
	if ctx.Err() == nil {
		slog.Info("a router trust check of a closed web port could not sign in to the router's secure shell",
			"host", ep.host, "class", string(routeros.ClassifySSHError(err)), "err", err)
		if routeros.ClassifySSHError(err) == routeros.SSHFailureUnreachable {
			return trustOutcome{state: trustUnreachable}
		}
	}
	return trustOutcome{}
}

// closedSignedIn is the outcome of a closed web port's sign-in that accepted
// the pinned host key: the router was not reset, so nothing is concluded.
// Once this episode's own check has raised the card, though, the pinned key
// ends it, as it ends any host key's card.
func (m *routerManager) closedSignedIn(ep trustEpisode) trustOutcome {
	if last, _ := m.lastTrust(ep.kind); last.episode == ep && last.outcome.state == trustUnconfirmed {
		return trustOutcome{state: trustMatches}
	}
	slog.Info("a router trust check of a closed web port found the pinned host key", "host", ep.host)
	return trustOutcome{}
}

// checkPassword asks the router's web service one question, with the
// password and pin Amberwall holds, over a client of its own that no watch
// sees: the key signed in, so only the password is in doubt. A refusal is
// password_refused, and an answer ends the episode. Any other failure
// concludes nothing, and the next refusal brings the episode back: a
// certificate the router no longer presents is the certificate watch's to
// see, on the next watched call. When ctx has ended the failure is
// shutdown's, and not worth a warning.
func (m *routerManager) checkPassword(ctx context.Context, ep trustEpisode, conn routerConn) trustOutcome {
	c, err := newClient(routeros.RESTConfig{Host: conn.host, User: conn.user, Password: conn.password,
		Fingerprint: conn.restFP})
	if err == nil {
		rctx, cancel := context.WithTimeout(ctx, m.trustBound)
		_, err = c.Print(rctx, "system/identity", nil)
		cancel()
	}
	switch {
	case err == nil:
		return trustOutcome{state: trustMatches}
	case routeros.IsUnauthorized(err):
		return trustOutcome{state: trustUnconfirmed, cause: causePasswordRefused}
	case ctx.Err() != nil:
		return trustOutcome{}
	}
	slog.Warn("a router trust check could not ask the router's web service", "host", ep.host, "err", err)
	return trustOutcome{state: trustUnreachable}
}

// signInFailed is the outcome of a sign-in that failed (§3.3), for a check
// that saw presented. Anything routeros.ClassifySSHError calls other is
// ssh_unreachable (ruling PW-11): a key that does not parse, no credentials,
// a peer that hangs up before its host key. The log keeps the class and the
// error apart. When ctx has ended the failure is shutdown's, and nothing is
// concluded.
func signInFailed(ctx context.Context, ep trustEpisode, err error, presented string) trustOutcome {
	if ctx.Err() != nil {
		return trustOutcome{}
	}
	class := routeros.ClassifySSHError(err)
	slog.Warn("a router trust check could not sign in to the router's secure shell",
		"episode", string(ep.kind), "host", ep.host, "class", string(class), "err", err)
	out := trustOutcome{state: trustUnconfirmed, cause: causeSSHUnreachable, presented: presented}
	switch class {
	case routeros.SSHFailureHostKey:
		out.cause = causeHostKeyChanged
	case routeros.SSHFailureAuthRefused:
		out.cause = causeAuthRefused
	}
	return out
}

// confirmCertificate is step 8, reached only when the router confirmed fp.
// connectMu is taken without waiting: if it is taken, or an apply or a
// take-over began since step 1, the router is busy, nothing is concluded,
// and the episode's next mismatch starts the check again.
func (m *routerManager) confirmCertificate(ctx context.Context, ep trustEpisode, fp, name string) trustOutcome {
	if !m.connectMu.TryLock() {
		slog.Debug("a router trust check waits: the router's connection is being changed", "host", ep.host)
		return trustOutcome{state: trustBusy}
	}
	defer m.connectMu.Unlock()
	if m.busy != nil {
		if err := m.busy(ctx); err != nil {
			slog.Debug("a router trust check waits", "episode", string(ep.kind), "reason", err)
			return busyOutcome(err)
		}
	}
	return m.swapPin(ctx, ep, fp, name)
}

// adoptCertName is reconcile.AdoptCertName, a seam so a test can make the
// adoption fail.
var adoptCertName = reconcile.AdoptCertName

// swapPin is the one guarded write (M5c §3.5), with connectMu held: re-load,
// compare, write, launch. The pin is written only if the host and the pin are
// still the ones ep saw, and never for a router set from the environment,
// which never confirms (§3.10). A Disconnect, a Connect or a take-over that
// got there first makes ep stale, and nothing is written or launched.
func (m *routerManager) swapPin(ctx context.Context, ep trustEpisode, fp, name string) trustOutcome {
	conn, err := m.load(ctx)
	if err != nil {
		slog.Warn("a router trust check could not read the router's connection", "err", err)
		return trustOutcome{}
	}
	stale, err := m.episodeStale(ctx, ep, conn)
	if err != nil {
		slog.Warn("a router trust check could not read the router's connection", "err", err)
		return trustOutcome{}
	}
	if stale || conn.fromEnv {
		return trustOutcome{state: trustStale}
	}
	// The name before the pin. A new pin beside the old name would have the
	// next apply point www-ssl back at the old certificate: its probe would
	// meet a certificate other than the pinned one, and safe mode would undo
	// the whole change. If the name can't be stored, the pin stays too, and
	// the next mismatch or recheck tries again.
	changed, err := adoptCertName(ctx, m.st, name)
	if err != nil {
		slog.Warn("a router trust check could not store the confirmed certificate's name", "err", err)
		return trustOutcome{}
	}
	if err := m.st.Settings.Set(ctx, "router.rest_fingerprint", fp); err != nil {
		slog.Warn("a router trust check could not store the confirmed certificate", "err", err)
		return trustOutcome{}
	}
	previous := conn.restFP
	m.recordRepin(ctx, previous, fp, name)
	conn.restFP = fp
	m.launch(conn)
	// After the relaunch, so the check reads the router through a client on
	// the new pin.
	if changed && m.driftSoon != nil {
		m.driftSoon()
	}
	return trustOutcome{state: trustConfirmed, presented: fp, certificate: name, previous: previous}
}

// recordRepin records a confirmed change of the router's web certificate
// where M5c §3.4 says: the previous fingerprint and the time, which the
// Router screen shows, and the audit log's router.repin.auto row, written
// by Amberwall itself, from no address, since no request exists. The pin is
// written already: a record that fails is logged, and the change stands.
func (m *routerManager) recordRepin(ctx context.Context, previous, fp, name string) {
	for _, s := range []struct{ k, v string }{
		{"router.previous_rest_fingerprint", previous},
		{"router.rest_fingerprint_changed_at", time.Now().UTC().Format(time.RFC3339)},
	} {
		if err := m.st.Settings.Set(ctx, s.k, s.v); err != nil {
			slog.Warn("a confirmed certificate change could not be recorded", "setting", s.k, "err", err)
		}
	}
	if err := m.st.Audit.Append(ctx, "amberwall", "router.repin.auto",
		previous+"→"+fp+" certificate="+name, ""); err != nil {
		slog.Warn("a confirmed certificate change could not be written to the audit log", "err", err)
	}
}
