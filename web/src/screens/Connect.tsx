import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { api, ApiError, type RouterInfo, type TrustCheck } from "../api";
import { Button } from "../components/Button";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { FocusOnMount } from "../components/FocusOnMount";
import { HealthCard } from "../components/HealthCard";
import { LoadFailed } from "../components/LoadFailed";
import { OpenTakeoverCard, useOpenTakeover } from "../components/OpenTakeover";
import { OutcomeRegion } from "../components/OutcomeRegion";
import { StatusDot } from "../components/StatusDot";
import { TechnicalDetails } from "../components/TechnicalDetails";
import { errMsg, technicalDetail } from "../errMsg";
import {
  fmtDate, isSignInRefusal, offersSetUpAgain, radioFailedLine, ROUTER_PASSWORD_HELP, shortFingerprint, trustCardTitle,
  trustCauseSentence,
} from "../format";

// M5c spec §3.3's way out, on the unconfirmed card for the causes that offer
// it (offersSetUpAgain).
const WAY_OUT = "If you reset the router, choose Set up again — Amberwall keeps your settings and offers to restore them.";

// How to connect a router that refused Amberwall's sign-in again, on the
// unconfirmed card before the way out (isSignInRefusal).
const RECONNECT =
  "If you have a newer backup of Amberwall, restore it. Or choose Disconnect this router, then connect it again under Connect to a router Amberwall already set up, with the newest sign-in details you saved.";

// What Check again found (spec §3.6, ruling PW-48), in the household's words.
// confirmed is §3.3's Confirmed sentence, as the alarm's row reads it.
const CHECK_AGAIN_SAYS: Record<TrustCheck["state"], string> = {
  matches: "Your router is using the web certificate Amberwall trusts.",
  confirmed:
    "Your router started using a new web certificate, and confirmed it over its secure connection. Amberwall now trusts the new one.",
  unconfirmed: "Checked again. Amberwall still couldn't confirm your router's identity.",
  busy: "Amberwall is busy changing your router. Press Check again when it has finished.",
  unreachable: "Your router didn't answer. Check that it is switched on, then press Check again.",
  checking: "Amberwall is still checking. This page will update when the check finishes.",
};
// CHECK_UNFINISHED is what the screen says when a check it watched never
// concluded: the daemon's own words for a press that could not check.
const CHECK_UNFINISHED = "Amberwall couldn't finish the check. Press Check again.";

// Ruling PW-48: a check can outlast the 45 s Check again waits, and goes on.
// The screen then re-reads the router every CHECK_WATCH_EVERY_MS until the
// router's trust record moves on, and gives up after CHECK_WATCH_FOR_MS —
// past the longest a check runs: four network steps of at most 15 s each,
// and one more try ten seconds after a certificate that moved mid-check.
const CHECK_WATCH_EVERY_MS = 5_000;
const CHECK_WATCH_FOR_MS = 3 * 60_000;

// A watch is the trust record on screen when Check again answered
// "checking", and when the screen stops waiting for it to move.
type Watch = { checkedAt?: string; changedAt?: string; until: number };

// watchedAnswer is what a watched check found, read off the record that
// moved: still unconfirmed; or confirmed, when the certificate's change time
// moved with it; or else the pinned certificate again.
function watchedAnswer(next: RouterInfo, w: Watch): TrustCheck["state"] {
  if (next.trust.state === "unconfirmed") return "unconfirmed";
  return next.restFingerprintChangedAt !== w.changedAt ? "confirmed" : "matches";
}

// checkAgainSays is what Check again found: its state's sentence; or, when
// the router still refuses Amberwall's password, that Amberwall still can't
// sign in, as that card's title says. Only an unconfirmed answer has a cause.
function checkAgainSays(state: TrustCheck["state"], cause: string | undefined): string {
  return cause === "password_refused"
    ? "Checked again. Amberwall still can't sign in to your router."
    : CHECK_AGAIN_SAYS[state];
}

// pausedLine is Disconnect's line for the devices that stay paused
// (launch-safety spec O1): a Disconnect keeps their pauses on the router, and
// nothing can end one until the router is connected again.
function pausedLine(n: number): string {
  return n === 1
    ? "1 device is paused. It stays paused on the router until you connect it again: Amberwall can't end a pause while it is disconnected."
    : `${n} devices are paused. They stay paused on the router until you connect it again: Amberwall can't end a pause while it is disconnected.`;
}

export function Connect() {
  const [info, setInfo] = useState<RouterInfo | null>(null);
  // The router address starts at 192.168.88.1, where a MikroTik router on its
  // factory settings answers, as the field's value rather than a placeholder:
  // what the field shows is what Connect sends.
  const [host, setHost] = useState("192.168.88.1");
  const [user, setUser] = useState("amberwall");
  const [password, setPassword] = useState("");
  // The web certificate fingerprint from the saved sign-in details, needed
  // only when the router takes only a key for Amberwall's account. A 409
  // fingerprint-needed bumps askFingerprint, and the field takes the focus.
  const [fingerprint, setFingerprint] = useState("");
  const [askFingerprint, setAskFingerprint] = useState(0);
  const fingerprintField = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (askFingerprint > 0) fingerprintField.current?.focus();
  }, [askFingerprint]);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  // Wave B2 §2: each card owns its own failure — the connect form's, the
  // unconfirmed card's (Check again, Set up again), the Disconnect card's —
  // never one line at the top of the page, far from the control that asked.
  // `err` stays the FIRST-READ failure's own string: only the !info gate
  // reads it. A card's detail is the error behind its sentence, shown under
  // "Technical details" (launch-safety spec T8), and "" when there is none.
  const [cardErr, setCardErr] =
    useState<{ card: "connect" | "trust" | "disconnect"; text: string; detail: string } | null>(null);
  const fail = (card: "connect" | "trust" | "disconnect", text: string, detail = "") =>
    setCardErr({ card, text, detail });
  const errFor = (card: "connect" | "trust" | "disconnect") =>
    cardErr !== null && cardErr.card === card ? (
      <>
        <p className="err" role="alert">{cardErr.text}</p>
        <TechnicalDetails detail={cardErr.detail} />
      </>
    ) : null;
  // notSetUp is D21's question: the router answered that it carries none of
  // Amberwall's own rows, so connecting it means setting it up from scratch
  // rather than adopting what Amberwall already made of it. It stays on screen
  // until one of its three answers is chosen.
  const [notSetUp, setNotSetUp] = useState(false);
  // confirming holds the one destructive action waiting for its answer —
  // both act at once and neither can be undone, so both are the app's
  // confirms (spec §9's corrected F5 rule). Disconnect forgets this router
  // in Amberwall, and so does Set up again (M5c spec §3.9), after saying
  // what the factory reset that follows means. Rendered conditionally at
  // the end of the page: mounted is open, unmounted is closed, and nothing
  // is sent until the dialog is answered.
  const [confirming, setConfirming] = useState<"" | "set-up-again" | "disconnect">("");
  // waiting is what Disconnect's confirm says a Disconnect leaves for this
  // router (launch-safety spec O1), read when the button is pressed.
  const [waiting, setWaiting] = useState({ paused: 0, change: false });
  // The focus destinations (Task 15, the focus-destination pattern): both
  // successes replace the control that asked — disconnect's dialog restores
  // focus to a button the re-read then unmounts with the whole configured
  // branch, and connect's success swaps the form for that same branch.
  // Without a destination both landed on <body>; the outcome sentence is
  // what the household's place becomes. Flags, not unconditional render,
  // so a first visit to an unconfigured (or configured) screen takes no
  // focus it did not ask for.
  //
  // One outcome at a time: Check again's, when its answer took the card and
  // the button with it (M5c), is the "trust" one — so a later connect or
  // disconnect replaces it rather than bringing it back.
  const [outcome, setOutcome] = useState<"" | "connected" | "disconnected" | "set-up-again" | "trust">("");
  // Check again (M5c spec §3.6). checking is its request in flight; watching
  // is ruling PW-48's "checking" answer, while the screen re-reads the router
  // for the check that goes on; checkLine is the card's own live region,
  // there before any answer (the house rule); trustSaid is the answer said
  // as the outcome, once the card has gone with the button that asked. It
  // needs no key per event: with the card gone, nothing can say another.
  const [checking, setChecking] = useState(false);
  const [watching, setWatching] = useState<Watch | null>(null);
  const [checkLine, setCheckLine] = useState("");
  const [trustSaid, setTrustSaid] = useState("");
  // settle says what a check found where the household is. While the card
  // stays, so does Check again, and the card's region says it; when the
  // re-read took the card away — and the button with it — it is the
  // outcome, which takes the focus. next is null when the re-read failed:
  // the screen stays as it was, card and all.
  const settle = useCallback((next: RouterInfo | null, text: string) => {
    if (next !== null) setInfo(next);
    if (next === null || next.trust.state === "unconfirmed") {
      setCheckLine(text);
      return;
    }
    setTrustSaid(text);
    setOutcome("trust");
  }, []);
  // The watch: a re-read every CHECK_WATCH_EVERY_MS, each scheduled once the
  // last has answered, until the router's trust record moves on or the
  // watch runs out. A failed re-read is tried again at the next one.
  useEffect(() => {
    if (watching === null) return;
    const w = watching;
    let live = true;
    let timer = 0;
    const look = async () => {
      let next: RouterInfo | null = null;
      try {
        next = await api.router();
      } catch {
        // tried again at the next look
      }
      if (!live) return;
      if (next !== null && next.trust.checkedAt !== w.checkedAt) {
        setWatching(null);
        settle(next, checkAgainSays(watchedAnswer(next, w), next.trust.cause));
      } else if (Date.now() >= w.until) {
        setWatching(null);
        setCheckLine(CHECK_UNFINISHED);
      } else {
        timer = window.setTimeout(() => void look(), CHECK_WATCH_EVERY_MS);
      }
    };
    timer = window.setTimeout(() => void look(), CHECK_WATCH_EVERY_MS);
    return () => {
      live = false;
      window.clearTimeout(timer);
    };
  }, [watching, settle]);
  // refresh is the screen's first read and its re-read after connect and
  // disconnect. It clears the error on every call, so a later successful
  // refresh takes a stale failure with it — and a failed first read is said
  // above the loading gate instead of spinning for ever (B2).
  const refresh = () => {
    setErr("");
    return api.router().then(setInfo).catch((ex) => setErr(errMsg(ex)));
  };
  useEffect(() => {
    refresh();
  }, []);
  const openTakeover = useOpenTakeover(!!info && !info.configured);
  if (!info) {
    if (err) return <LoadFailed message={err} onRetry={refresh} />;
    return <main aria-busy="true">Loading…</main>;
  }

  // forgetPassword ends every path that no longer needs the password: the
  // typed value goes, the fingerprint with it, and the question too.
  const forgetPassword = () => {
    setNotSetUp(false);
    setPassword("");
    setFingerprint("");
  };

  const connect = async (confirmNotSetUp: boolean) => {
    setBusy(true);
    setErr("");
    // The last answer goes with the press: what the card says next is this
    // press's answer, and a question that follows a refusal shows alone.
    setCardErr(null);
    try {
      setInfo(await api.connect(host, user, password, fingerprint, confirmNotSetUp));
      setOutcome("connected");
      forgetPassword();
    } catch (ex) {
      // 409 with the not-set-up code is a question, not an error: the address
      // is a router Amberwall has never set up. Both halves are checked — a
      // 409 without the code is a connect already in progress (or another
      // refusal of the kind this screen shows on its error line).
      if (ex instanceof ApiError && ex.status === 409 && ex.code === "not-set-up") {
        setNotSetUp(true);
        return; // the password stays, for "Connect anyway", until answered
      }
      // A question too: the router takes only a key for Amberwall's account,
      // and clearing it needs the fingerprint. The sentence goes on the error
      // line, the password stays and the fingerprint field takes the focus.
      if (ex instanceof ApiError && ex.status === 409 && ex.code === "fingerprint-needed") {
        setNotSetUp(false);
        fail("connect", errMsg(ex));
        setAskFingerprint((n) => n + 1);
        return;
      }
      // A pasted value that can't be read, or a field left empty, keeps the
      // password for the next try.
      if (ex instanceof ApiError && ex.status === 400 &&
        (ex.code === "fingerprint-unreadable" || ex.code === "missing-fields")) {
        fail("connect", errMsg(ex));
        return;
      }
      fail("connect", errMsg(ex), technicalDetail(ex));
      forgetPassword();
    } finally {
      setBusy(false);
    }
  };

  // disconnect is the Disconnect card's, and Set up again's (M5c spec
  // §3.9): card is where a refusal is said, and done the outcome that
  // replaces the page. A refusal here has no Technical details: Disconnect
  // never contacts the router, and a failure's words, the store's, stay in
  // Amberwall's log (launch-safety spec T8).
  const disconnect = async (card: "disconnect" | "trust", done: "disconnected" | "set-up-again") => {
    setCardErr(null);
    try {
      await api.disconnect();
      // Re-read the router: the connection is gone, so the screen falls back
      // to the two doors.
      setOutcome(done);
      await refresh();
    } catch (ex) {
      fail(card, errMsg(ex));
    }
  };

  // askDisconnect opens Disconnect's confirm with what a Disconnect leaves
  // waiting for this router (launch-safety spec O1): the devices that stay
  // paused, and the change waiting for review. Both are read when the button
  // is pressed, so a visit that never disconnects costs no request. A read
  // that fails leaves its line out: Disconnect is the way out, and it never
  // waits on one. A different router has neither, because the pauses and the
  // change belong to the router Amberwall set up, so nothing is read.
  const askDisconnect = async () => {
    let next = { paused: 0, change: false };
    if (!info.differentRouter) {
      const [paused, draft] = await Promise.allSettled([
        api.devices().then((ds) => ds.filter((d) => d.paused).length),
        api.draft(),
      ]);
      next = { paused: paused.status === "fulfilled" ? paused.value : 0, change: draft.status === "fulfilled" };
    }
    setWaiting(next);
    setConfirming("disconnect");
  };

  // checkAgain asks the daemon to check the router's identity now (spec
  // §3.6). A press joins a check already under way, so one made while the
  // screen watches ends the watch: its own answer is the one said.
  const checkAgain = async () => {
    setCardErr(null);
    setWatching(null);
    setChecking(true);
    try {
      const answer = await api.checkAgain();
      if (answer.state === "checking") {
        setCheckLine(CHECK_AGAIN_SAYS.checking);
        setWatching({
          checkedAt: info.trust.checkedAt,
          changedAt: info.restFingerprintChangedAt,
          until: Date.now() + CHECK_WATCH_FOR_MS,
        });
        return;
      }
      let next: RouterInfo | null = null;
      try {
        next = await api.router();
      } catch {
        // settle keeps the screen as it was and still says the answer
      }
      settle(next, checkAgainSays(answer.state, answer.cause));
    } catch (ex) {
      fail("trust", errMsg(ex), technicalDetail(ex));
    } finally {
      setChecking(false);
    }
  };

  return (
    <main>
      {/* The shell's app-bar title is the page's h1 (Task 4); this screen
          renders none of its own — pinned in both states by the screen's
          own test, since no sweep catches a duplicate. */}

      {info.configured ? (
        <>
          {/* connect's own focus destination (Task 15): the submit button
              that asked is gone with the form, and this sentence is where
              the household's place is. Flag-gated — a first visit to an
              already-connected router takes no focus. */}
          {outcome === "connected" && (
            <FocusOnMount role="status">Connected to {info.host}.</FocusOnMount>
          )}
          {outcome === "trust" && <FocusOnMount role="status">{trustSaid}</FocusOnMount>}
          {/* M5c spec §3.6: while an episode is unconfirmed, the card says
              why, offers the way out where §3.3 does, and Check again. There
              is no button that trusts what the router did not confirm. */}
          {info.trust.state === "unconfirmed" && (
            <div className="card">
              <h2>{trustCardTitle(info.trust.cause)}</h2>
              {trustCauseSentence(info.trust.cause) && <p>{trustCauseSentence(info.trust.cause)}</p>}
              {isSignInRefusal(info.trust.cause) && <p>{RECONNECT}</p>}
              {offersSetUpAgain(info.trust.cause) && <p>{WAY_OUT}</p>}
              <div className="aw-row-actions">
                <Button variant="primary" disabled={checking} onClick={() => void checkAgain()}>
                  {checking ? "Checking…" : "Check again"}
                </Button>
                {offersSetUpAgain(info.trust.cause) && (
                  <Button variant="quiet" onClick={() => setConfirming("set-up-again")}>Set up again</Button>
                )}
              </div>
              <OutcomeRegion className="muted">{checkLine}</OutcomeRegion>
              {errFor("trust")}
            </div>
          )}
          <div className="card">
            <div className="row"><strong>{info.host}</strong>
              <StatusDot tone={info.reachable ? "ok" : "bad"}
                label={info.reachable ? "connected" : isSignInRefusal(info.trust.cause) ? "sign-in refused" : "unreachable"} />
            </div>
            {/* Bench 2026-09-27 finding 35: what Amberwall does to this
                router, from the daemon's managed answer. */}
            <p className="muted">
              Signed in as {info.user}.{" "}
              {info.managed
                ? "Amberwall looks after this router: it makes the changes you apply, ends pauses when they're due and keeps the lists behind your protections up to date."
                : info.differentRouter
                  ? "This is a different router from the one Amberwall set up. Amberwall only reads from it."
                  : "Amberwall only reads from this router until you adopt its configuration."}
            </p>
            {/* Launch-safety spec T11: a router newer than any Amberwall has
                been tested with, in the daemon's words. */}
            {info.versionWarning && <p className="warn">{info.versionWarning}</p>}
            {/* Any MikroTik spec D3: the lasting line for a model Amberwall
                has not been tested on, made from the engine's last read. Both
                halves must be on the wire — a flag without a board names no
                router, so it says nothing. */}
            {info.experimental && info.board && (
              <p className="warn">Experimental: Amberwall hasn't been tested on the {info.board}.</p>
            )}
            {/* Each radio Amberwall sets up that has stopped working, with
                the router's reason, from the engine's last radio read. */}
            {info.failedRadios?.map((r) => (
              <p key={r.name} className="warn">{radioFailedLine(r.band, r.reason)}</p>
            ))}
            <p className="muted">Web certificate: <code>{info.restFingerprint}</code></p>
            {/* Spec §3.6: after a confirmed change, what the certificate was
                and when it changed. */}
            {info.previousRestFingerprint && (
              <p className="muted">
                Previously <code>{shortFingerprint(info.previousRestFingerprint)}</code>
                {info.restFingerprintChangedAt && <>, changed {fmtDate(info.restFingerprintChangedAt)}</>}
              </p>
            )}
            <p className="muted">SSH key: <code>{info.sshFingerprint}</code></p>
          </div>
          <div className="card">
            <h2>Data collectors</h2>
            <ul className="plain">
              {info.collectors.map((c) => (
                <li key={c.name} className="row">
                  <span>{c.name}</span>
                  <StatusDot tone={c.state === "running" ? "ok" : c.state === "disabled" ? "muted" : "warn"} label={c.state} />
                </li>
              ))}
            </ul>
          </div>
          {info.health && <HealthCard health={info.health} />}
          <div className="card">
            <h2>Configuration</h2>
            <p className="muted">Adopt this router's configuration, review changes and undo them.</p>
            <Link to="/maintain" className="aw-link">Manage configuration</Link>
          </div>
          {/* The way in to the VPN screen (spec §11: "reached from Router").
              One label for both states on purpose: telling "set up" from
              "manage" would cost this screen a GET /vpn it otherwise never
              makes, and one word is not worth a request. */}
          <div className="card">
            <h2>Remote access</h2>
            <p className="muted">Reach your home network from anywhere, through a private tunnel to your router.</p>
            <Link to="/vpn" className="aw-link">Remote access</Link>
          </div>
          <div className="card">
            <h2>Disconnect this router</h2>
            <p className="muted">
              Forgets this router in Amberwall and stops watching it. What is already on the router stays there.
            </p>
            <Button variant="quiet" onClick={() => void askDisconnect()}>Disconnect this router</Button>
            {errFor("disconnect")}
          </div>
        </>
      ) : (
        <>
          {openTakeover !== null && <OpenTakeoverCard kind={openTakeover} />}
          {/* disconnect's own focus destination (Task 15): the dialog
              restored focus to the Disconnect button, and the re-read then
              replaced the whole branch that held it — this sentence is
              what the household's place becomes, and it says what
              happened, which the screen never did before. Flag-gated so a
              first visit to an unconfigured screen takes no focus. */}
          {outcome === "disconnected" && (
            <FocusOnMount role="status">Disconnected. Amberwall is no longer watching this router; nothing on the router itself was changed.</FocusOnMount>
          )}
          {/* Set up again's destination (M5c spec §3.9): the same shape as
              disconnect's, and the next step with it. */}
          {outcome === "set-up-again" && (
            <FocusOnMount role="status">
              Disconnected, and your settings are kept. Once the router is reset to its factory settings, choose Set up a
              router from scratch.
            </FocusOnMount>
          )}
          <div className="card">
            <h2>Set up a router from scratch</h2>
            <p>
              For a new router, or one you have just reset. Amberwall will sign in with the router's admin
              password, keep a copy of what is there now, and set it up for your home. It never stores the
              admin password you type. Most MikroTik routers have it printed on a label. If yours has none,
              give it one first.
            </p>
            <p className="muted">Your network will be offline for about two minutes while it does.</p>
            <Link to="/takeover" className="aw-link">Set up a router from scratch</Link>
          </div>
          <div className="card">
            <h2>Connect to a router Amberwall already set up</h2>
            <p>
              For a router Amberwall has configured before. Use the sign-in details you saved before you
              disconnected it: the user amberwall, its password and its web certificate fingerprint. If the
              router's admin account is on, its user and password work too. Amberwall never stores the
              password you type.
            </p>
            {notSetUp ? (
              <>
                <p>
                  This router has not been set up by Amberwall — did you mean <em>Set up a router from scratch</em>?
                </p>
                <p>
                  <Link to="/takeover" onClick={forgetPassword} className="aw-link">Set up a router from scratch</Link>
                </p>
                {/* F12's last conversion (Wave D item 6): the legacy .row's
                    space-between flung these two to a line's opposite ends
                    on a wide screen; the library's action group keeps them
                    one deliberate pair. */}
                <div className="aw-row-actions">
                  <Button variant="primary" disabled={busy} onClick={() => void connect(true)}>Connect anyway</Button>
                  <Button variant="quiet" onClick={forgetPassword}>Cancel</Button>
                </div>
              </>
            ) : (
              <form
                className="stack"
                onSubmit={async (e) => {
                  e.preventDefault();
                  await connect(false);
                }}
              >
                <label htmlFor="ch">Router address</label>
                <input id="ch" value={host} onChange={(e) => setHost(e.target.value)} inputMode="decimal" />
                <label htmlFor="cu">Router user</label>
                <input id="cu" value={user} onChange={(e) => setUser(e.target.value)} autoComplete="off"
                  autoCapitalize="none" autoCorrect="off" spellCheck={false} />
                <label htmlFor="cp">Router password</label>
                {/* The router's password is a different secret from the
                    Amberwall account's, but Safari happily fills whatever
                    this origin has saved into any password field that does
                    not say otherwise — and autoComplete="off" is ignored
                    there. new-password is the one token that reliably keeps
                    the saved Amberwall credential out of the field and this
                    router password out of the keychain; every other router,
                    Wi-Fi and PPPoE password in the app carries the same
                    value. */}
                <input id="cp" type="password" value={password} onChange={(e) => setPassword(e.target.value)}
                  autoComplete="new-password" aria-describedby="cp-help" />
                <p id="cp-help" className="muted">{ROUTER_PASSWORD_HELP}</p>
                <label htmlFor="cf">Web certificate fingerprint (AW_ROUTER_FINGERPRINT)</label>
                <input id="cf" ref={fingerprintField} value={fingerprint} onChange={(e) => setFingerprint(e.target.value)}
                  autoComplete="off" autoCapitalize="none" autoCorrect="off" spellCheck={false} />
                <Button type="submit" variant="primary" disabled={busy}>{busy ? "Connecting…" : "Connect"}</Button>
              </form>
            )}
            {errFor("connect")}
          </div>
        </>
      )}
      {confirming === "set-up-again" && (
        <ConfirmDialog
          title="Set up this router again?"
          confirmLabel="Disconnect"
          cancelLabel="Not now"
          onConfirm={() => {
            setConfirming("");
            void disconnect("trust", "set-up-again");
          }}
          onCancel={() => setConfirming("")}
        >
          Amberwall will disconnect from this router now, and keep your settings and your change history. Then, if the
          router hasn't been reset already, reset it to its factory settings — its manual shows how. A reset erases
          everything on the router, and your network is offline until it is set up again. When it has restarted,
          choose Set up a router from scratch, and Amberwall will offer to restore your saved settings.
        </ConfirmDialog>
      )}
      {confirming === "disconnect" && (
        <ConfirmDialog
          title="Disconnect this router?"
          confirmLabel="Disconnect"
          cancelLabel="Keep it connected"
          onConfirm={() => {
            setConfirming("");
            void disconnect("disconnect", "disconnected");
          }}
          onCancel={() => setConfirming("")}
        >
          Amberwall will forget this router. This does not undo anything already on it: the amberwall account, its
          certificate and the web service it uses stay on the router. Your change history is kept.
          {/* Spec O1. Every render ends by turning the router's admin account
              off, and Disconnect deletes the settings that hold the only
              other way in — so this is the household's last natural chance to
              save it. managed is set by a take-over, an adoption or an apply
              and cleared by Disconnect; a different router never got an
              Amberwall render, so its line stays away. No router read backs
              this: Disconnect never waits on one. First of the conditional
              lines: the one with lasting consequences. */}
          {info.managed && !info.differentRouter && (
            <p>
              This router's admin account is turned off, so Amberwall's own account is the way in to it. Before you disconnect, run <code>docker exec amberwall /amberwalld router credentials</code> on the computer that runs Amberwall, and keep the sign-in details it prints. Once Amberwall has forgotten this router it can't print them again, and without them, getting back in means resetting the router, which erases everything on it.
            </p>
          )}
          {waiting.paused > 0 && <p>{pausedLine(waiting.paused)}</p>}
          {waiting.change && <p>Your change waiting for review is kept for this router.</p>}
        </ConfirmDialog>
      )}
    </main>
  );
}
