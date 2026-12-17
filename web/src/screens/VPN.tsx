import { useEffect, useRef, useState } from "react";
import { api, type VPNPeer, type VPNView } from "../api";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { FocusOnMount } from "../components/FocusOnMount";
import { LoadFailed } from "../components/LoadFailed";
import { PeerQR } from "../components/PeerQR";
import { PendingBanner, usePendingCount } from "../components/PendingBanner";
import { Row } from "../components/Row";
import { Section } from "../components/Section";
import { StatusDot } from "../components/StatusDot";
import { fmtAgo } from "../format";
import { errMsg } from "../errMsg";

// A handshake younger than this reads as "Connected now". WireGuard peers
// keep the tunnel alive every 25 s (the client config's PersistentKeepalive)
// and the poller reads the router every 30 s, so three minutes of silence is
// a peer that has really gone away — anything older is "Last connected",
// never a live claim.
const CONNECTED_WINDOW_MS = 3 * 60_000;

// A device added this recently that has not connected is still being set up,
// not failing (finding 37): the household is scanning the code and turning
// the tunnel on, and the router's poller reads every 30 s. After ten minutes,
// "Never connected" and its help are the honest words.
const WAITING_WINDOW_MS = 10 * 60_000;

// How often the open screen re-reads the peers' status, so a device that
// connects reads "Connected now" without a reload (finding 37). The read
// costs the router nothing: VPNView reads the status table.
const PEERS_EVERY = 10_000;

// isWaiting: never connected, and added within the window. AddPeer records
// every device's creation time; a peer without one (a document written by
// hand) parses to NaN, which is never within the window, so it reads Never
// connected, as it always has.
function isWaiting(p: VPNPeer): boolean {
  if (p.lastHandshake) return false;
  return Date.now() - Date.parse(p.createdAt ?? "") < WAITING_WINDOW_MS;
}

// What a waiting device says underneath itself, instead of neverHelp.
const waitingHelp = "Turn the tunnel on in the WireGuard app. This page updates by itself once the device connects.";

// peerStateLine is spec §11's three states, in the household's words, and a
// new device's wait before the first of them. The absence of lastHandshake
// (optional on the wire, internal/api/vpn.go) is "Never connected" — the
// common failure, which the screen never leaves as a bare label (see
// neverHelp below).
export function peerStateLine(p: VPNPeer): string {
  if (isWaiting(p)) return "Waiting for its first connection";
  if (!p.lastHandshake) return "Never connected";
  if (Date.now() - new Date(p.lastHandshake).getTime() < CONNECTED_WINDOW_MS) return "Connected now";
  return `Last connected ${fmtAgo(p.lastHandshake)}`;
}

// The same three states with the colour that is never the only signal.
function peerStateTone(p: VPNPeer): "ok" | "warn" | "muted" {
  if (!p.lastHandshake) return "muted";
  return Date.now() - new Date(p.lastHandshake).getTime() < CONNECTED_WINDOW_MS ? "ok" : "warn";
}

// neverHelp is what "Never connected" says underneath itself (spec §11): the
// three things worth checking, in the order a household meets them.
const neverHelp =
  "Check that the QR code was scanned into the WireGuard app, that your home address works from outside, and that your provider allows incoming connections.";

// NATWarning is the NAT verdict in household words, ONE message per kind
// rendered everywhere it is relevant (spec §12): the off-state form, the
// on-state endpoint card, and beside a never-connected peer's help — the
// moment "check that your provider allows incoming connections" is said is
// the moment Amberwall already knows the answer. Carrier-grade NAT can't be
// reached from outside at all. A private address sits behind another router
// or modem, which a port forward or bridge mode opens, so its message names
// the address and the WireGuard port (launch-safety spec O6). Rendered only
// from natKind: a public address, and an UNKNOWN one (carrierNatKnown
// false), say nothing, never a reassurance.
function NATWarning({ v }: { v: VPNView }) {
  if (v.natKind === "carrier") {
    return (
      <p className="err" role="alert">
        <StatusDot tone="warn" label="Carrier-grade NAT" /> Your internet provider shares one public address among
        several customers (carrier-grade NAT), so devices outside your home can't reach this router. Remote access
        won't work until your provider gives you your own public address. Many providers will, if you ask.
      </p>
    );
  }
  if (v.natKind === "private") {
    return (
      <p className="err" role="alert">
        <StatusDot tone="warn" label="Private internet address" /> This router reaches the internet through another
        router or modem: its internet address, {v.wanAddress}, is a private one. For remote access from outside,
        that box must pass UDP port {v.listenPort} on to this router (a port forward), or be put in bridge mode. If
        it's your provider's box and you can't change it, ask them. If your provider gives this router a private
        address directly, remote access won't work until they give you a public one.
      </p>
    );
  }
  return null;
}

// FocusOnMount moved to the library in Task 13's fix round (Maintain's
// unprotected-apply confirm drops focus to <body> exactly the way this
// screen's Remove and Replace did); imported unchanged, so the behaviour
// this screen pinned is the behaviour every screen gets.

// Spec §11's VPN screen. Off: what it does, the endpoint choice with nothing
// preselected (decision 3), and the NAT message when the router's internet
// address is carrier-grade NAT or a private one — and NOTHING when the
// address is unknown, which is the common case; an unknown answer must never
// render as a reassurance.
// On: the endpoint and port, the peers, and Add a device. Enabling parks a
// draft like every other configuration change (§5); adding, removing and
// replacing a peer apply at once (decision 7), because a QR shown for an
// unapplied peer would be a config that silently does not work.
//
// addPeer's answer carries the peer's private key and is stored nowhere
// (decision 2): `config` below is component state, cleared when the panel
// closes and on unmount. It never goes to localStorage, sessionStorage, a
// URL, a query parameter, a global, or a log line.
export function VPN() {
  const [view, setView] = useState<VPNView | null>(null);
  const [err, setErr] = useState("");
  // The tray renders from the shell's count now (Wave C §2): enable and
  // disable call its refresh() instead of raising a local flag.
  const { refresh } = usePendingCount();
  // The panel's identity is the PEER KEY, not the name (fix round 1, major 1):
  // Peers is a slice and nothing enforces unique names, so two devices can
  // share one. PeerCreated carries the key exactly once — the panel tracks
  // it, and every retirement decision compares keys. The copy still names
  // the device: the household's name is the right thing to SHOW.
  const [config, setConfig] = useState<{ key: string; name: string; text: string } | null>(null);
  // Enable/disable's focus destination (Task 15, the focus-destination
  // pattern): the refetch each one triggers turns the screen over to the
  // other state, and the Turn on / Turn off button that asked is gone with
  // it. The outcome sentence in the new branch takes the focus; a flag, so
  // a first load of an already-on (or off) VPN takes none.
  const [toggled, setToggled] = useState<"" | "on" | "off">("");
  const [mode, setMode] = useState("");
  const [host, setHost] = useState("");
  const [offErr, setOffErr] = useState("");
  const [adding, setAdding] = useState(false);
  const [name, setName] = useState("");
  const [allowLan, setAllowLan] = useState<boolean | null>(null);
  // Wave B2: each card owns the outcomes its own actions produce (§2), and
  // each slot is keyed PER EVENT (§1) — a second removal or a second failure
  // is a new event and takes the focus the way the first did. One sequence
  // supplies every slot's key: key the event, never the content.
  const seq = useRef(0);
  // The devices card: a failed Remove or Replace, and the removal sentence.
  const [removed, setRemoved] = useState<{ name: string; n: number } | null>(null);
  const [peerErr, setPeerErr] = useState<{ text: string; n: number } | null>(null);
  // The New device card: the add form's own refusals.
  const [addErr, setAddErr] = useState<{ text: string; n: number } | null>(null);
  // The address card: a failed Turn off (the button survives its own action,
  // so this announces without moving the focus).
  const [addressErr, setAddressErr] = useState("");
  // The add form's two focus destinations: "Add a device" → the Name field;
  // Cancel → back to "Add a device". The request is set in the handler and
  // served by the effect once the target has mounted.
  const nameField = useRef<HTMLInputElement>(null);
  const addOpener = useRef<HTMLButtonElement>(null);
  const focusRequest = useRef<"" | "form" | "opener">("");
  useEffect(() => {
    if (focusRequest.current === "form") nameField.current?.focus();
    else if (focusRequest.current === "opener") addOpener.current?.focus();
    focusRequest.current = "";
  });
  // The house confirm (corrected F5): which peer's Remove or Replace is
  // waiting for its answer. The dialog's confirm runs the action; nothing
  // else does — no write leaves this screen until the dialog is answered,
  // and a Keep answer is a pure close (Task 9's lesson is why the test
  // asserts on what was sent, not on what the screen shows).
  const [confirming, setConfirming] = useState<{ kind: "remove" | "replace"; peer: VPNPeer } | null>(null);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
      // The unmount half of the show-once contract: no copy of the config
      // outlives the screen, not even in a state holder of a gone component.
      setConfig(null);
    };
  }, []);
  // load is the screen's first read and its re-read after enable and
  // disable. It clears the error on every call, so a later successful
  // reload takes a stale failure with it — and a failed first read is said
  // above the loading gate instead of spinning for ever (B2). The same
  // alive guard as the view: a screen that is gone sets nothing.
  const load = () => {
    setErr("");
    return api.vpn().then((v) => { if (alive.current) setView(v); })
      .catch((ex) => { if (alive.current) setErr(errMsg(ex)); });
  };
  useEffect(() => {
    void load();
  }, []);
  // Finding 37: the peers' status is re-read while the screen is open, so a
  // device that connects says so without a reload. Only the status moves
  // (lastHandshake, absent included, rx, tx and statusAge); the rest of the
  // view is the household's and changes through load(). The re-read never
  // calls load(): nobody asked for it, so a failure changes nothing and says
  // nothing, where load() would fill the error slot, which takes the focus.
  // It runs while remote access is on with a device on it, and a hidden tab
  // is not read at all.
  const polling = view !== null && view.enabled && view.peers.length > 0;
  useEffect(() => {
    if (!polling) return;
    const timer = setInterval(() => {
      if (document.visibilityState !== "visible") return;
      void api.vpn()
        .then((fresh) => {
          if (!alive.current) return;
          const read = new Map(fresh.peers.map((p) => [p.key, p]));
          setView((prev) => prev && {
            ...prev,
            peers: prev.peers.map((p) => {
              const f = read.get(p.key);
              return f ? { ...p, lastHandshake: f.lastHandshake, rx: f.rx, tx: f.tx, statusAge: f.statusAge } : p;
            }),
          });
        })
        .catch(() => {});
    }, PEERS_EVERY);
    return () => clearInterval(timer);
  }, [polling]);

  // Turning on parks a draft and answers the pending-change summary. The
  // endpoint mode has no default (decision 3): a household that never chose
  // one is refused here, in the browser, with nothing sent. The manual mode
  // needs its hostname in the same breath — EnableVPN refuses a manual mode
  // with no host, and the form says so before anything is sent.
  const enable = async () => {
    if (mode === "") {
      setOffErr("Choose one of the two options first.");
      return;
    }
    if (mode === "manual" && host.trim() === "") {
      setOffErr("Type the name you already own.");
      return;
    }
    setOffErr("");
    try {
      await api.enableVpn(mode === "manual" ? { endpointMode: mode, endpointHost: host.trim() } : { endpointMode: mode });
      refresh();
      setToggled("on");
      // VPNView reads the working document, so the refetch turns the screen
      // over to the on state while the change waits for its review.
      void load();
    } catch (ex) {
      setOffErr(errMsg(ex));
    }
  };

  // The instant path (decision 7): the QR is shown only after the router has
  // confirmed, because a config for a peer the router does not hold is one
  // that silently never works and cannot be regenerated.
  const add = async () => {
    if (name.trim() === "" || allowLan === null) {
      setAddErr({ text: "Give the device a name and choose what it may reach.", n: ++seq.current });
      return;
    }
    setAddErr(null);
    const device = name.trim();
    try {
      const created = await api.addPeer(device, allowLan);
      setConfig({ key: created.key, name: device, text: created.config });
      setAdding(false);
      setName("");
      setAllowLan(null);
      void load();
    } catch (ex) {
      setAddErr({ text: errMsg(ex), n: ++seq.current });
    }
  };

  const remove = async (p: VPNPeer) => {
    setPeerErr(null);
    try {
      await api.removePeer(p.key);
      // §3 (Wave C): a successful Remove of the device whose code is on
      // screen retires the panel with it — the key is revoked, and a panel
      // showing it under "the only time this configuration is shown" is a
      // dead code posing as a live one. Another device's code stays — by
      // KEY, not by name: two peers can share a name, never a key.
      setConfig((current) => (current !== null && current.key === p.key ? null : current));
      setRemoved({ name: p.name, n: ++seq.current });
      void load();
    } catch (ex) {
      // §12: the peer stays, and the error says so — nothing is removed
      // from the screen.
      setPeerErr({ text: errMsg(ex), n: ++seq.current });
    }
  };

  // Replace is remove-and-add in one action (§11), with the peer's own name
  // and reach — the honest remedy for a device whose config was never
  // scanned. The fresh config is shown once, exactly like an add; the panel
  // is cleared at the confirm (the dialog's onConfirm), so the revoked code
  // is never on screen between the removal resolving and the new one
  // arriving.
  const replace = async (p: VPNPeer) => {
    setPeerErr(null);
    try {
      await api.removePeer(p.key);
    } catch (ex) {
      // The removal itself failed: nothing changed server-side, so the card
      // still matches the router (§12) — the error says so, nothing is
      // removed from the screen.
      setPeerErr({ text: errMsg(ex), n: ++seq.current });
      return;
    }
    try {
      const created = await api.addPeer(p.name, p.allowLan);
      setConfig({ key: created.key, name: p.name, text: created.config });
      void load();
    } catch (ex) {
      // The removal DID succeed — the old key is revoked and the peer is
      // really gone — so the refetch runs even though nothing else did:
      // the screen's re-read moves only the peers' status, so nothing else
      // would correct the list, and the one thing the household most needs
      // the screen to confirm is that the old device is off the router.
      void load();
      setPeerErr({ text: `The old device was removed, but the new one could not be added: ${errMsg(ex)}`, n: ++seq.current });
    }
  };

  // Turning off parks a draft exactly as turning on does (§5): peers stay in
  // the document and the router keeps its key, so re-enabling restores the
  // VPN the household had with every config already handed out still valid —
  // which is what the line under the button says. No confirmation of its
  // own: the draft → review → apply gate every other configuration change
  // goes through IS the confirmation.
  const disable = async () => {
    setAddressErr("");
    try {
      await api.disableVpn();
      refresh();
      setToggled("off");
      // The working document read back is an off one, so the screen turns
      // over while the change waits for its review.
      void load();
    } catch (ex) {
      setAddressErr(errMsg(ex));
    }
  };

  if (!view) {
    if (err) return <LoadFailed message={err} onRetry={() => { load(); }} />;
    return <main aria-busy="true">Loading…</main>;
  }
  const v = view;
  return (
    <main className="aw-stack">
      {/* The docked tray (§5.1) sits at the top of the page on every screen
          that can park a change; the sheet fixes it above the tab bar. Both
          of this screen's pending sources summon it: the flag an action on
          this page raises, and a fresh load onto a parked enable draft —
          either way the household is one tap from the review. */}
      <PendingBanner />
      {/* The page's h1 is the shell's — the app bar names this screen
          (spec §4.1); the screen renders none of its own. */}
      {/* A reload that failed after a good load says so here: the view stays
          on screen, and the sentence uses the same role="alert" slot the
          screen's own action errors use. A first-load failure never gets
          this far — the gate above renders LoadFailed instead. The outcome
          slot takes the focus when it appears (FocusOnMount): it is the
          action's result, arriving after the control that asked for it. */}
      {err && <FocusOnMount role="alert" className="err">{err}</FocusOnMount>}
      {/* focusHeading is the shown-once hand-off (Task 10): the panel's
          heading takes focus when it appears, so a screen reader announces
          the new code instead of focus resting on the button that asked
          for it. The panel itself stays non-modal and never acts. The
          panel knows whose code it holds: one slot serves every mint, and
          a nameless panel could be showing a previous device's code. */}
      {config !== null && (
        <PeerQR config={config.text} deviceName={config.name} focusHeading onClose={() => setConfig(null)} />
      )}
      {!v.enabled ? (
        <Card as="section">
          <h2>Reach your home network from anywhere</h2>
          {/* disable's focus destination (Task 15): the Turn off button that
              asked is gone with the on-state branch. */}
          {toggled === "off" && (
            <FocusOnMount role="status">
              Turning remote access off is part of the change waiting for your review. Your devices stay set up, and turning it back on brings them back.
            </FocusOnMount>
          )}
          <p>
            Amberwall can set up a private tunnel to your home. Your phone or laptop connects to it and behaves as if
            it were at home — including ad and tracker blocking.
          </p>
          <NATWarning v={v} />
          <fieldset>
            <legend>How is your home reached?</legend>
            <label>
              <input
                type="radio"
                name="aw-endpoint-mode"
                value="mikrotik-cloud"
                checked={mode === "mikrotik-cloud"}
                onChange={() => setMode("mikrotik-cloud")}
              />{" "}
              Use MikroTik's free address service
            </label>
            {/* The "only time Amberwall contacts a company's servers" claim went
                (docs spec §6.7 N3): the feeds, the blocklists and notifications
                all contact companies' servers too. */}
            <p className="muted">
              Your router asks MikroTik for a name like abc123.sn.mynetname.net.
            </p>
            <label>
              <input
                type="radio"
                name="aw-endpoint-mode"
                value="manual"
                checked={mode === "manual"}
                onChange={() => setMode("manual")}
              />{" "}
              Use a name I already own
            </label>
            <p className="muted">You have a hostname that points at your home connection.</p>
            {mode === "manual" && (
              <label>
                Your hostname
                <input type="text" value={host} onChange={(e) => setHost(e.target.value)} />
              </label>
            )}
          </fieldset>
          {offErr !== "" && (
            <p className="err" role="alert">{offErr}</p>
          )}
          <Button variant="primary" onClick={() => void enable()}>Turn on</Button>
        </Card>
      ) : (
        <>
          {/* enable's focus destination (Task 15): the Turn on button that
              asked is gone with the off-state branch. The tray below carries
              the same news as text; this sentence is where focus lives. */}
          {toggled === "on" && (
            <FocusOnMount role="status">
              Remote access is switching on. The change is waiting for your review — your devices can connect once it is applied.
            </FocusOnMount>
          )}
          <Card as="section">
            <h2>Your home's address</h2>
            {/* The name is router-derived state (spec §7): on a fresh
                cloud-mode enable it is legitimately empty until the first
                /ip/cloud poll succeeds — a routine window, not a problem, so
                it reads as plain text (the reassurance line's own style,
                never .err, never role="alert"). A manual endpoint cannot be
                empty (EnableVPN refuses it), so an empty host here is always
                the cloud name still arriving. */}
            {v.endpointHost ? (
              <p>
                Devices reach your home at {v.endpointHost}, port {v.listenPort}.
              </p>
            ) : (
              <p className="muted">
                Your router is still being given its internet name — this can take a moment. Your devices will reach
                your home at port {v.listenPort}.
              </p>
            )}
            <NATWarning v={v} />
            <Button variant="quiet" onClick={() => void disable()}>Turn off remote access</Button>
            {/* The card's own failure slot: the button survives its own
                action, so this announces (role="alert" is announced on
                insertion) and the focus stays where the household is. */}
            {addressErr !== "" && <p className="err" role="alert">{addressErr}</p>}
            {/* Plain words, not .err and not role="alert": a disable is a
                safe, reversible park-and-review, unlike the two things this
                screen does raise alarms for — a tunnel that cannot work and
                a config that is gone for ever. */}
            <p className="muted">Your devices stay set up. Turning this back on brings them back.</p>
          </Card>
          {/* Uncarded rows (follow-up O's question, decided first): a peer is
              an entity with a state line and two actions, which is Row's exact
              shape — and the full-width row leaves the wrapped action group
              the widest line, the way Devices' rows do. A card costs 36 px of
              line and buys nothing here: the labelled actions wrap at 320 px
              either way (F12's designed behaviour), so carding would only
              narrow everything else. Never a link row: a peer goes nowhere,
              so there is no anchor and the actions need no split form. */}
          {/* No section at all while there are no peers AND nothing to say
              about one: a heading over an empty list is noise, and the New
              device card below is the only thing a household with zero
              devices needs to see. The section stays mounted while a removal
              outcome or its error is showing, though — the outcome needs its
              home after the row it is about is gone (Wave B2 §2). */}
          {(v.peers.length > 0 || removed !== null || peerErr !== null) && (
            <Section label="Your devices">
              {v.peers.length > 0 && (
                <ul className="aw-list">
                  {v.peers.map((p) => (
                    <li key={p.key}>
                      <Row
                        title={p.name}
                        subtitle={
                          <>
                            <StatusDot tone={peerStateTone(p)} label={peerStateLine(p)} />
                            {` · ${p.address} · `}
                            {/* The reach phrase is its own node so tests can
                                match it alone; the words are §4.2's own screen
                                wording. */}
                            <span>{p.allowLan ? "Reach my home network" : "Only use my home internet connection"}</span>
                          </>
                        }
                        action={
                          /* One deliberate group (.aw-row-actions, the sheet's
                             12 px rhythm — never the ~4 px of a bare whitespace
                             node, the spacing §7's F13 condemns). Both answers
                             run through the same confirm, so a fat-finger on
                             either costs a tap on Keep, not a device. The
                             controls are named for the device: several bare
                             Remove/Replace buttons are unusable with a screen
                             reader (the Devices pause ruling, follow-up A). */
                          <div className="aw-row-actions">
                            {/* F5's inequality, corrected (Wave D item 6):
                                this Remove reached the same confirm as
                                Settings' three Removes but wore the quiet
                                look — both are destructive, and the look
                                now agrees. */}
                            <Button
                              variant="danger"
                              aria-label={`Remove ${p.name}`}
                              onClick={() => setConfirming({ kind: "remove", peer: p })}
                            >
                              Remove
                            </Button>
                            <Button
                              variant="quiet"
                              aria-label={`Replace ${p.name}`}
                              onClick={() => setConfirming({ kind: "replace", peer: p })}
                            >
                              Replace
                            </Button>
                          </div>
                        }
                      />
                      {isWaiting(p) && <p className="muted">{waitingHelp}</p>}
                      {p.lastHandshake === undefined && !isWaiting(p) && (
                        <>
                          <p className="muted">{neverHelp}</p>
                          {/* The verdict beside the check it answers (§11): the
                              provider half of this help is already known to be
                              the problem when Amberwall has a NAT verdict. */}
                          <NATWarning v={v} />
                        </>
                      )}
                    </li>
                  ))}
                </ul>
              )}
              {/* The devices card owns the outcomes of the actions on its rows
                  (Wave B2 §2): the removal sentence and a failed Remove or
                  Replace. Each is keyed per event, so a second removal or a
                  second failure is a new event that takes the focus the way
                  the first did (§1). */}
              {removed !== null && <FocusOnMount key={removed.n} role="status">{removed.name} can no longer reach home.</FocusOnMount>}
              {peerErr !== null && <FocusOnMount key={peerErr.n} role="alert" className="err">{peerErr.text}</FocusOnMount>}
            </Section>
          )}
          <Card as="section">
            <h2>New device</h2>
            {/* A pending enable is not an on VPN yet: AddPeer reads the
                current document and would answer "Switch remote access on before
                adding a device" — the thing the household just did. The
                docked tray says the change is waiting; this sentence explains
                this card's part in it. Direction-free on purpose: the tray
                docks above the tab bar on the phone, below the band on the
                desktop — it is chrome, not a place in the flow. */}
            {v.enablePending ? (
              <p className="muted">Switching remote access on is part of the change waiting for your review.</p>
            ) : !adding ? (
              <Button
                variant="quiet"
                ref={addOpener}
                onClick={() => {
                  // Wave B2 §1(b): the form the opener asked for takes the
                  // focus, onto its first field. A stale refusal from a
                  // previous attempt does not survive the reopen.
                  focusRequest.current = "form";
                  setAddErr(null);
                  setAdding(true);
                  setName("");
                  setAllowLan(null);
                }}
              >
                Add a device
              </Button>
            ) : (
              <form
                className="stack"
                onSubmit={(e) => {
                  e.preventDefault();
                  void add();
                }}
              >
                <label>
                  Name
                  <input type="text" ref={nameField} value={name} onChange={(e) => setName(e.target.value)} />
                </label>
                <fieldset>
                  <legend>What the device may reach</legend>
                  <label>
                    <input
                      type="radio"
                      name="aw-allow-lan"
                      checked={allowLan === true}
                      onChange={() => setAllowLan(true)}
                    />{" "}
                    Reach my home network
                  </label>
                  <label>
                    <input
                      type="radio"
                      name="aw-allow-lan"
                      checked={allowLan === false}
                      onChange={() => setAllowLan(false)}
                    />{" "}
                    Only use my home internet connection
                  </label>
                </fieldset>
                {/* §3 (Wave C): adding replaces the one panel, so a code that
                    is on screen now will be hidden by this add — said before
                    the household commits to it, in this form. */}
                {config !== null && (
                  <p className="muted">
                    Adding another device hides {config.name}'s code, and it can't be shown again.
                  </p>
                )}
                <div className="aw-row-actions">
                  {/* F12's last conversion (Wave D item 6): the two buttons
                      sat in a legacy .row whose space-between flung them to
                      a line's opposite ends — 739 px apart at 1280 — where
                      the library's action group keeps them one deliberate
                      pair. */}
                  <Button type="submit" variant="primary">Add this device</Button>
                  <Button
                    variant="quiet"
                    onClick={() => {
                      // Wave B2 §1(b): the Cancel that closes the form hands
                      // the focus to the control that opened it, and takes
                      // the form's own error with it.
                      focusRequest.current = "opener";
                      setAddErr(null);
                      setAdding(false);
                    }}
                  >
                    Cancel
                  </Button>
                </div>
              </form>
            )}
            {/* The New device card owns the add form's refusals (Wave B2 §2),
                keyed per failure (§1): the form stays open, and the sentence
                is where the household's place lands. */}
            {addErr !== null && <FocusOnMount key={addErr.n} role="alert" className="err">{addErr.text}</FocusOnMount>}
          </Card>
        </>
      )}
      {/* The house confirms (corrected F5): both actions are instant —
          AddPeer/RemovePeer use the instant path, not a parked draft — and
          both lose something permanently. Remove revokes the device; Replace
          revokes the old configuration, which is shown once and stored
          nowhere. Each dialog names the device and informs without
          discouraging: it states what happens, and the safe answer leads. */}
      {confirming?.kind === "remove" && (
        <ConfirmDialog
          title={`Remove ${confirming.peer.name}?`}
          confirmLabel="Remove it"
          cancelLabel="Keep it"
          onConfirm={() => {
            const p = confirming.peer;
            setConfirming(null);
            void remove(p);
          }}
          onCancel={() => setConfirming(null)}
        >
          {confirming.peer.name} will not be able to reach your home network any more. This happens straight away and
          cannot be undone.
        </ConfirmDialog>
      )}
      {confirming?.kind === "replace" && (
        <ConfirmDialog
          title={`Replace ${confirming.peer.name}'s code?`}
          confirmLabel="Replace the code"
          cancelLabel="Keep the old code"
          onConfirm={() => {
            const p = confirming.peer;
            // The panel goes FIRST: the moment the confirm is given, the
            // old code is as good as revoked, and between the removal
            // resolving and the new mint arriving a still-open panel would
            // be showing a configuration the router has already discarded
            // — a mid-scan household would scan a dead code. When ANOTHER
            // device's code is the one on screen, the dialog has already
            // said so (below): the hiding is announced, never silent (§3).
            setConfig(null);
            setConfirming(null);
            void replace(p);
          }}
          onCancel={() => setConfirming(null)}
        >
          The code {confirming.peer.name} uses now stops working, and a new one is shown once, only while this screen
          is open. Have the device ready to scan it.{" "}
          {config !== null && config.key !== confirming.peer.key && (
            <p>
              The code for {config.name} on screen now will be hidden too, and it can't be shown again —{" "}
              {config.name} would need its own Replace.
            </p>
          )}
        </ConfirmDialog>
      )}
    </main>
  );
}
