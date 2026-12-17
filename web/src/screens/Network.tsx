import QRCode from "qrcode";
import { useEffect, useState } from "react";
import {
  api, wifiQR,
  type IntentChoices, type NetworkEdit, type NetworkSummary, type NetworkView, type RadioPatch,
  type RadioSummary, type SSIDPatch, type SSIDSummary, type WANPatch, type WANView,
} from "../api";
import { Button } from "../components/Button";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { LoadFailed } from "../components/LoadFailed";
import { PendingBanner, usePendingCount } from "../components/PendingBanner";
import { errMsg } from "../errMsg";
import { same } from "../forms/dirty";
import { NetworkForm, type NetworkFormValue } from "../forms/NetworkForm";
import { RadioForm, type RadioFormValue } from "../forms/RadioForm";
import { SSIDForm, type SSIDFormValue } from "../forms/SSIDForm";
import { WanForm, type WanFormValue } from "../forms/WanForm";

// Spec §7's Network screen: one card per thing the intent document models,
// each a form of its own with its own Save. Design decision D3 — this screen
// edits everything the take-over created and creates nothing, so there is no
// "Add a network" anywhere on it.
//
// Every card sends ONLY its own section and ONLY the fields that moved. Two
// server rules make that a requirement rather than good manners: applyWANPatch
// refuses a type-specific field sent under the wrong type rather than storing
// a setting nobody confirmed (Task 23), and PATCH /network reads an absent
// field as "not touched" while refusing an unknown top-level key by name
// (ruling R51). The four builders below are where that lives; the diffing the
// forms do for their own Save button is in forms/dirty.ts.

// --- the view, in each form's own shape ---

function wanValue(w: WANView): WanFormValue {
  return {
    iface: w.interface,
    // The three the document allows (intent's schema) are the three the form
    // offers; anything else would be a router this build cannot describe.
    type: w.type as WanFormValue["type"],
    address: w.address, gateway: w.gateway, pppoeUser: w.pppoeUser,
    // Write-only, like every other password here: the server never hands it
    // back, so the field starts blank and blank means "keep the one you have".
    pppoePassword: "",
    ipv6: w.ipv6, prefixDelegation: w.prefixDelegation,
  };
}

function networkValue(n: NetworkSummary): NetworkFormValue {
  return {
    key: n.key, name: n.name, kind: n.kind, subnet: n.subnet, gateway: n.gateway,
    rangeStart: n.rangeStart, rangeEnd: n.rangeEnd, leaseTime: n.leaseTime,
    ports: n.ports, mdnsRelay: n.mdnsRelay,
  };
}

function radioValue(r: RadioSummary): RadioFormValue {
  return {
    band: r.band, enabled: r.enabled, channelWidth: r.channelWidth,
    channel: r.channel, txPower: r.txPower, country: r.country,
  };
}

function ssidValue(s: SSIDSummary): SSIDFormValue {
  return {
    key: s.key, name: s.name, passphrase: "", security: s.security, bands: s.bands,
    hidden: s.hidden, clientIsolation: s.clientIsolation, enabled: s.enabled, guest: s.guest,
  };
}

// --- what changed, and nothing else ---

function wanPatch(v: WanFormValue, w: WANView): WANPatch {
  const p: WANPatch = {};
  if (v.type !== w.type) p.type = v.type;
  // The type-specific blocks go only with the type they belong to. Switching
  // to a fixed address sends the switch on its own, and the address follows
  // once it has been typed: the server refuses an address arriving beside a
  // connection that is not a fixed-address one, rather than parking a setting
  // the household never confirmed (Task 23).
  if (v.type === "static") {
    if (v.address !== w.address) p.address = v.address;
    if (v.gateway !== w.gateway) p.gateway = v.gateway;
  }
  if (v.type === "pppoe") {
    if (v.pppoeUser !== w.pppoeUser) p.pppoeUser = v.pppoeUser;
    // Blank means "keep the current one", so it is never sent as a change.
    if (v.pppoePassword !== "") p.pppoePassword = v.pppoePassword;
  }
  if (v.ipv6 !== w.ipv6) p.ipv6 = v.ipv6;
  if (v.prefixDelegation !== w.prefixDelegation) p.prefixDelegation = v.prefixDelegation;
  return p;
}

function networkPatch(v: NetworkFormValue, n: NetworkSummary): NetworkEdit {
  const p: NetworkEdit = { key: n.key };
  if (v.name !== n.name) p.name = v.name;
  if (v.subnet !== n.subnet) p.subnet = v.subnet;
  if (v.gateway !== n.gateway) p.gateway = v.gateway;
  if (v.rangeStart !== n.rangeStart) p.rangeStart = v.rangeStart;
  if (v.rangeEnd !== n.rangeEnd) p.rangeEnd = v.rangeEnd;
  if (v.leaseTime !== n.leaseTime) p.leaseTime = v.leaseTime;
  if (!same(v.ports, n.ports)) p.ports = v.ports;
  if (v.mdnsRelay !== n.mdnsRelay) p.mdnsRelay = v.mdnsRelay;
  return p;
}

function radioPatch(v: RadioFormValue, r: RadioSummary): RadioPatch {
  const p: RadioPatch = { band: r.band };
  if (v.enabled !== r.enabled) p.enabled = v.enabled;
  if (v.channelWidth !== r.channelWidth) p.channelWidth = v.channelWidth;
  if (v.channel !== r.channel) p.channel = v.channel;
  if (v.txPower !== r.txPower) p.txPower = v.txPower;
  // Sent for this radio alone, once: a router has one country, and the
  // server writes the country sent for one radio to every radio (M5c spec
  // §2.8). The other radio's card follows when the view is read again.
  if (v.country !== r.country) p.country = v.country;
  return p;
}

function ssidPatch(v: SSIDFormValue, s: SSIDSummary): SSIDPatch {
  const p: SSIDPatch = { key: s.key };
  if (v.name !== s.name) p.name = v.name;
  // Blank means "keep the current one" (the card never shows the real one).
  if (v.passphrase !== "") p.passphrase = v.passphrase;
  if (v.security !== s.security) p.security = v.security;
  if (!same(v.bands, s.bands)) p.bands = v.bands;
  if (v.hidden !== s.hidden) p.hidden = v.hidden;
  if (v.clientIsolation !== s.clientIsolation) p.clientIsolation = v.clientIsolation;
  // Only the guest card offers the switch at all, so this can only differ for
  // a guest network. It is not filtered here even so: the server refuses
  // switching the main Wi-Fi off, and a refusal said out loud beats a change
  // quietly dropped.
  if (v.enabled !== s.enabled) p.enabled = v.enabled;
  return p;
}

// The confirmation every reveal in Amberwall shows, word for word as the
// take-over wizard's own done step shows it (Takeover.tsx).
const SHARE_CONFIRM =
  "This shows this Wi-Fi network's password on screen as a code anyone nearby could photograph, " +
  "and records that you did. Continue?";

export function Network() {
  const [view, setView] = useState<NetworkView | null>(null);
  // err is said in two places, never both at once: before the loading gate
  // when the FIRST load fails and nothing has been drawn (LoadFailed), and
  // beside the cards once a screen is up — a reload that fails after a good
  // load must not wipe what it already drew (B4).
  const [err, setErr] = useState("");
  // The tray renders from the shell's count now (Wave C §2): the save calls
  // its refresh() instead of raising a local flag.
  const { refresh } = usePendingCount();
  // One code at a time, and it belongs to the card it was drawn for: a QR
  // code with nothing to say which network it joins is worse than none
  // (ruling R33). The name is the share response's own, which is the current
  // version's — what the router is actually broadcasting — rather than a
  // rename that is still sitting in a pending change.
  const [qr, setQr] = useState<{ key: string; name: string; url: string } | null>(null);
  const [shareErr, setShareErr] = useState<{ key: string; message: string } | null>(null);
  // confirmingShare is the reveal waiting for its answer. Revealing is not
  // destructive — it deletes nothing — but a browser confirm() defaults
  // focus and Enter to OK, and here OK meant "show the Wi-Fi password in
  // front of whoever is in the room" (fix round 1). The house dialog opens
  // on the safe answer instead, and nothing is requested until it is
  // answered: not set here, not fetched speculatively.
  const [confirmingShare, setConfirmingShare] = useState<string | null>(null);
  // The catch used to answer any failure with setView(null), throwing away
  // whatever was on screen — the re-read after every save included.
  const load = () => {
    setErr("");
    return api
      .network()
      .then((v) => {
        setView(v);
      })
      .catch((ex) => setErr(errMsg(ex)));
  };
  // The countries, channels and widths the radio cards offer (M5c spec
  // §2.8), read once with the view. Until they arrive, and if the read fails,
  // each select holds only what the radio has, so nothing is chosen for the
  // household; a failed read says so above the radio cards and offers them
  // again.
  const [choices, setChoices] = useState<IntentChoices | null>(null);
  const [choicesErr, setChoicesErr] = useState("");
  const loadChoices = () => {
    setChoicesErr("");
    api.intentChoices().then(setChoices).catch((ex) => setChoicesErr(errMsg(ex)));
  };
  useEffect(() => {
    load();
    loadChoices();
  }, []);

  // saved is every card's ending: the draft the save left behind is what the
  // Maintain screen reviews, and the re-read is what turns Save back off.
  const saved = () => {
    refresh();
    load();
  };

  const doShare = async (key: string) => {
    setShareErr(null);
    // The code already on screen goes before the new one is even asked for: a
    // slow answer must never leave one network's password sitting on the page
    // while another network's card is the one that was clicked.
    setQr(null);
    try {
      const s = await api.ssidShare(key, true);
      // Drawn here in the browser, from this one response: the passphrase
      // goes into the code and nowhere else — not into a log, not back to
      // the server, not into any other card.
      setQr({ key, name: s.name, url: await QRCode.toDataURL(wifiQR(s.name, s.passphrase, s.security, s.hidden), { width: 512, margin: 2 }) });
    } catch (ex) {
      setShareErr({ key, message: errMsg(ex) });
    }
  };

  if (!view) {
    if (err) return <LoadFailed message={err} onRetry={() => { load(); }} />;
    return <main aria-busy="true">Loading…</main>;
  }
  const v = view;
  return (
    <main>
      {/* The docked tray (§5.1) sits at the top of the page on every screen
          that can park a change; the sheet fixes it above the tab bar. This
          screen's copy-pasted copy of the old banner is gone (§9, F9) — one
          component, five consumers. */}
      <PendingBanner />
      {/* The shell's app-bar title is the page's h1 (Task 4); the screen
          renders none of its own, and its cards start at h2 (F14e via the
          forms' headingLevel). Pinned by the screen's own test — no sweep
          catches a duplicate h1. */}
      {/* A reload that failed after a good load says so here (B4): the view
          stays on screen, and the sentence uses the same role="alert" slot
          the share button's failure uses. A first-load failure never gets
          this far — the gate above renders LoadFailed instead. */}
      {err && <p className="err" role="alert">{err}</p>}
      <WanForm
        headingLevel="h2"
        value={wanValue(v.wan)}
        onSave={async (next) => {
          await api.patchNetwork({ wan: wanPatch(next, v.wan) });
          saved();
        }}
      />
      {v.networks.map((n) => (
        <NetworkForm
          key={n.key}
          headingLevel="h2"
          value={networkValue(n)}
          ports={v.ports}
          onSave={async (next) => {
            await api.patchNetwork({ network: networkPatch(next, n) });
            saved();
          }}
        />
      ))}
      {choicesErr && v.radios.length > 0 && (
        <div className="stack">
          <p className="err">Amberwall could not load the countries, channels and widths to choose from: {choicesErr}</p>
          <Button variant="quiet" onClick={loadChoices}>Try again</Button>
        </div>
      )}
      {v.radios.map((r) => (
        <RadioForm
          key={r.band}
          headingLevel="h2"
          value={radioValue(r)}
          choices={choices}
          // Which Wi-Fi networks go off the air with this radio is the
          // screen's to know: the card only has its own band. A network
          // switched off is off the air already (M5c spec §4.8).
          ssidsOnBand={v.ssids.filter((s) => s.enabled && s.bands.includes(r.band)).map((s) => s.name)}
          onSave={async (next) => {
            await api.patchNetwork({ radio: radioPatch(next, r) });
            saved();
          }}
        />
      ))}
      {v.ssids.map((s) => (
        <SSIDForm
          key={s.key}
          headingLevel="h2"
          value={ssidValue(s)}
          onSave={async (next) => {
            await api.patchNetwork({ ssid: ssidPatch(next, s) });
            saved();
          }}
          onShare={() => setConfirmingShare(s.key)}
        >
          {qr?.key === s.key && (
            <figure>
              <figcaption>{qr.name}</figcaption>
              <img src={qr.url} alt={`Scan this to join ${qr.name}`} className="aw-qr" />
              <p className="muted">Showing this password was recorded in the activity log.</p>
            </figure>
          )}
          {shareErr?.key === s.key && (
            <p className="err" role="alert">
              {shareErr.message}
            </p>
          )}
        </SSIDForm>
      ))}
      {confirmingShare !== null && (() => {
        const target = v.ssids.find((s) => s.key === confirmingShare);
        if (!target) return null;
        return (
          <ConfirmDialog
            title={`Share ${target.name}'s password?`}
            confirmLabel="Show the code"
            cancelLabel="Not now"
            confirmVariant="primary"
            onConfirm={() => {
              setConfirmingShare(null);
              void doShare(target.key);
            }}
            onCancel={() => setConfirmingShare(null)}
          >
            {SHARE_CONFIRM}
          </ConfirmDialog>
        );
      })()}
    </main>
  );
}
