import { useEffect, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  api,
  type Device, type DeviceDetail as Detail, type DNSQuery, type DNSSummary, type Group, type ThreatHit,
} from "../api";
import { BedtimeCard } from "../components/BedtimeCard";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { FocusOnMount } from "../components/FocusOnMount";
import { LoadFailed } from "../components/LoadFailed";
import { LookupRows } from "../components/LookupRows";
import { PauseCard } from "../components/PauseCard";
import { PendingBanner, usePendingCount } from "../components/PendingBanner";
import { StatusDot } from "../components/StatusDot";
import { errMsg } from "../errMsg";
import { fmtAgo, fmtBps, fmtBytes, fmtCount, fmtLinkRate } from "../format";

// hitLabel is the third thing a hit row says (decision P47): the list's name
// for a threat hit, and a WORD for the two kinds that have no list — a
// bypass attempt's feed is the synthetic "dot" or "doh", and a port scan's is
// empty. Master §10 forbids a raw enum in the DOM, and "dot" is one.
function hitLabel(h: ThreatHit): string {
  if (h.kind === "bypass") return "encrypted DNS";
  if (h.kind === "portscan") return "port scan";
  return h.feedName;
}

// hitTarget is the destination, with its port when the line had one. A
// protocol with no ports at all (ICMP) shows the address alone rather than
// ":0".
function hitTarget(h: ThreatHit): string {
  return h.dstPort > 0 ? `${h.dst}:${h.dstPort}` : h.dst;
}

// portLabel is the service beside a destination: "443/tcp", or the protocol
// alone for one with no ports (ICMP) — never ":0".
function portLabel(d: { port: number; proto: string }): string {
  return d.port > 0 ? `${d.port}/${d.proto}` : d.proto;
}

export function DeviceDetail() {
  const { id } = useParams();
  const deviceID = Number(id);
  const [detail, setDetail] = useState<Detail | null>(null);
  const [groups, setGroups] = useState<Group[]>([]);
  const [candidates, setCandidates] = useState<Device[]>([]);
  const [name, setName] = useState("");
  const [notes, setNotes] = useState("");
  const [mergeInto, setMergeInto] = useState("");
  // The merge card's focus destination (Task 15, the focus-destination
  // pattern): a successful merge replaces the select + Merge button with
  // the Split button (and a split replaces it back) — the control's own
  // success swapped it out, and focus fell to <body>. Flag, not
  // unconditional render, so loading an already-merged device takes no
  // focus.
  const [mergeNote, setMergeNote] = useState<"" | "merged" | "split">("");
  const [err, setErr] = useState("");
  const [lookups, setLookups] = useState<DNSQuery[]>([]);
  // The lookups list read's own failure (F11) — said in the Lookups card.
  const [lookupsErr, setLookupsErr] = useState("");
  const [dnsSummary, setDNSSummary] = useState<DNSSummary | null>(null);
  // The summary's failure has its own slot: it is said inside the Lookups
  // card, never in the shared err the !detail gate reads — only the fetch
  // that gates the screen may write the gating error (fix wave finding 3;
  // Dashboard keeps the same asymmetry).
  const [summaryErr, setSummaryErr] = useState("");
  const [hits, setHits] = useState<ThreatHit[]>([]);
  // Everything else this page does is a change to Amberwall's own record of
  // the device; a row action on the log and a bedtime save are both edits to
  // the intent (D4) and both leave a change waiting for the router. The
  // offer to review is the shell's tray now (Wave C §2): the screens call
  // refresh() after a save that parks, and PendingBanner renders from the
  // shared count — no local flag, and a fresh load offers it too.
  const { refresh } = usePendingCount();
  // The device the page currently belongs to. The component stays MOUNTED
  // across a /devices/1 → /devices/2 navigation, and req() is a bare fetch
  // with no abort, so any request still in flight for the previous device
  // would otherwise land after the new device's and set state under its
  // URL — overwriting the page (and, through detail.device.id, the target
  // of PauseCard, BedtimeCard, Save, group and merge) with the device the
  // household left. Every loader captures the id it started for and checks
  // this ref before touching state; the ref moves in the effect below the
  // moment the device changes. Same mechanism as the shell's `live` flags.
  const loadedFor = useRef(deviceID);
  // The acting card's own failure (Wave B2 §2).
  const [actErr, setActErr] = useState<{ card: "identity" | "merge" | "lookups"; message: string } | null>(null);
  // current(forID) — did this response's device finish LAST on this page?
  // One predicate for all six guarded setters, so none can drift.
  const current = (forID: number) => loadedFor.current === forID;
  // A rejection here is deliberate (m1.md gap): act() below awaits this and
  // must see the failure to skip onSuccess; err is still set first. A
  // superseded device's failure sets NOTHING — it must not paint the new
  // device's correct page with an error either.
  const load = () => {
    const forID = deviceID;
    return api.device(forID).then((d) => {
      if (!current(forID)) return;
      setDetail(d);
      setName(d.device.name);
      setNotes(d.device.notes);
    }).catch((ex) => {
      if (!current(forID)) throw ex;
      setErr(errMsg(ex));
      throw ex;
    });
  };
  const loadCandidates = () => {
    const forID = deviceID;
    api.devices("?merged=0").then((c) => { if (current(forID)) setCandidates(c); }).catch(() => {});
  };
  // This device's own lookups, and its own totals: with ?device= the summary
  // is that device's and its per-device table is empty by design.
  const loadLookups = () => {
    const forID = deviceID;
    // F11: a failed read is a state the card says, never an empty list —
    // "Nothing looked up yet." under a good summary's "4 blocked" was the
    // summary and the list disagreeing about the same hour.
    api.dnsQueries(`?device=${forID}&limit=10`)
      .then((p) => { if (current(forID)) { setLookups(p.items); setLookupsErr(""); } })
      .catch((ex) => { if (current(forID)) setLookupsErr(errMsg(ex)); });
    // A failed read keeps the last good summary and says what happened, in
    // the card's own slot: dropping the sentence would read as "this device
    // has looked nothing up", which is a different thing entirely.
    api.dnsSummary(`?device=${forID}`)
      .then((s) => { if (!current(forID)) return; setDNSSummary(s); setSummaryErr(""); })
      .catch((ex) => { if (current(forID)) setSummaryErr(errMsg(ex)); });
  };
  // loadHits reads the ten most recent (spec §11). A failed read leaves the
  // last good list and the summary's own sentence, which is a different thing
  // from "nothing has been blocked".
  const loadHits = () => {
    const forID = deviceID;
    api.threatHits(`?device=${forID}&limit=10`).then((p) => { if (current(forID)) setHits(p.items); }).catch(() => {});
  };
  // afterAction runs only once the action and the reload have both landed
  // (act's own contract), so the offer to review appears for a change that
  // really was made.
  const afterAction = () => {
    refresh();
    loadLookups();
  };
  useEffect(() => {
    // A different device is a different page. The previous device's detail
    // goes BEFORE the new load starts: without this, navigating from a
    // loaded device to one whose load fails left the first device's notes
    // and pause state on screen under the second device's URL with nothing
    // saying the load had failed — confidently wrong, which is worse than
    // the loading gate this reset shows instead. err goes with it, so a
    // failure said for the previous device cannot outlive it either. And
    // actErr with it (Wave C §4): an action's error said for device 1 is
    // not device 2's news.
    setDetail(null);
    setErr("");
    setActErr(null);
    // First: from here on, only THIS device's responses may land (see
    // loadedFor above). Every in-flight request for the device before it
    // now fails the current() check in its own loader.
    loadedFor.current = deviceID;
    // load() can reject (above); nothing awaits this call, so it only has to
    // not become an unhandled rejection. The failure itself is said by the
    // !detail gate just below, which renders err with LoadFailed — the foot
    // of the page never gets there while the first load is failing.
    load().catch(() => {});
    // Groups are global, not per-device — but a late response is still a
    // late response, and the same check costs nothing.
    const forID = deviceID;
    api.groups().then((g) => { if (current(forID)) setGroups(g); }).catch(() => {});
    loadCandidates();
    loadLookups();
    loadHits();
    // All five above are fresh closures every render whose only real
    // dependency is deviceID, already here; this effect re-runs on
    // navigating to a different device, not on their own identities.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [deviceID]);
  // B5: err was always set on a failed load, but the element that showed it
  // sat below this return, so on a failed FIRST load the message could never
  // reach the screen. It is said here instead. load() keeps rejecting —
  // act() below depends on seeing the failure to skip onSuccess.
  if (!detail) {
    if (err) return <LoadFailed message={err} onRetry={() => { setErr(""); load().catch(() => {}); }} />;
    return <main aria-busy="true">Loading…</main>;
  }
  const d = detail.device;
  // act() only reports success to the caller — via onSuccess — once the
  // mutation lands AND the device has been reloaded, so a caller that wants
  // to refresh something else (the merge-candidate list, say) never does so
  // on a failed request.
  // Wave B2 §2: act knows its card, the way Protect's alertFor does — an
  // action's error renders in the card whose control acted, never at the
  // page foot ~2,700 px below the Save button it belongs to.
  // Wave C §4: act carries the same late-response guard the loaders got in
  // Task 12 — the component stays mounted across /devices/1 → /devices/2,
  // so an action started on one device must neither paint its error on the
  // next device's page nor run its success side effects (the merge note,
  // the candidate refetch) there.
  const act = async (card: "identity" | "merge" | "lookups", fn: () => Promise<unknown>, onSuccess?: () => void) => {
    const forID = deviceID;
    setActErr(null);
    try {
      await fn();
      await load();
      if (!current(forID)) return;
      onSuccess?.();
    } catch (ex) {
      if (!current(forID)) return;
      setActErr({ card, message: errMsg(ex) });
    }
  };
  const errFor = (card: "identity" | "merge" | "lookups") =>
    actErr !== null && actErr.card === card ? <p className="err" role="alert">{actErr.message}</p> : null;
  // Only send fields that actually changed, trimmed — a rename must not also
  // rewrite notes (each shows up as its own line in the audit log), and a
  // whitespace-only name is treated as blank so it clears the custom name
  // and falls back to hostname/MAC, matching how the backend's Rename
  // interprets an empty string.
  const saveIdentity = () => {
    const trimmedName = name.trim();
    const trimmedNotes = notes.trim();
    const patch: Record<string, string> = {};
    if (trimmedName !== d.name) patch.name = trimmedName;
    if (trimmedNotes !== d.notes) patch.notes = trimmedNotes;
    if (Object.keys(patch).length === 0) return;
    void act("identity", () => api.patchDevice(d.id, patch));
  };
  return (
    <main className="aw-stack">
      {/* The docked tray (§5.1) sits at the top of the page on every screen
          that can park a change; the sheet fixes it above the tab bar. It
          renders from the shell's own count, so it is here on a fresh load
          with a parked change too (Wave C §2, A2). */}
      <PendingBanner />
      {/* The shell's app-bar title is the page's h1 (§4.1); this page
          renders none of its own. The device's own name stays a heading —
          the identity card's h2 — so the page still names its subject. */}
      <Card as="section">
        <h2>{d.name || d.hostname || d.mac}</h2>
        <div className="row">
          <StatusDot tone={d.online ? "ok" : "muted"} label={d.online ? "online" : "offline"} />{" "}
          <span className="muted">seen {fmtAgo(d.lastSeen)}</span>
        </div>
        <p className="muted"><span>{d.vendor || "unknown make"}</span> · <span>{d.hostname || "no hostname"}</span> · <code>{d.mac}</code>
          {d.randomized && <span> · <span>private address</span></span>}</p>
        {/* The registration table is the router's view, so its tx-rate is
            what the router sends the device, the device's download (↓), and
            its rx-rate what it hears back, the upload (↑) (finding 43). The
            direction is to confirm on the bench. A rate the router did not
            give is left out, with its arrow. */}
        {detail.wifi && (
          <p className="muted">{[
            `Wi-Fi: ${detail.wifi.ssid}`,
            `${detail.wifi.signal} dBm`,
            detail.wifi.txRate && `↓ ${fmtLinkRate(detail.wifi.txRate)}`,
            detail.wifi.rxRate && `↑ ${fmtLinkRate(detail.wifi.rxRate)}`,
          ].filter(Boolean).join(" · ")}</p>
        )}
        <p className="muted">Addresses: <span>{detail.ips.filter((i) => !i.validTo).map((i) => i.ip).join(", ") || "none right now"}</span></p>
      </Card>
      {/* A row merged into another is one of several ways the SAME physical
          device connects (decision 7), and both of these cards are about the
          DEVICE: the server writes a pause and a bedtime against the row this
          one folds into, so `paused`, `pausedUntil` and `schedule` here are
          the alias row's own and would say "not paused" for a device that is
          paused — the shape of the defect M4a had to fix late. A page that
          cannot describe the state does not offer the control: it says what
          it is looking at and links to the device. "Split it out again" above
          stays where it is; it is this page's own action and always was. */}
      {d.mergedInto ? (
        <>
          <Card as="section">
            <h2>Pause</h2>
            <p className="muted">
              This is one of the ways the same device connects. Pausing it belongs to the device
              itself, so it is on{" "}
              <Link to={`/devices/${d.mergedInto}`}>the device&rsquo;s own page</Link>.
            </p>
          </Card>
          <Card as="section">
            <h2>Bedtime</h2>
            <p className="muted">
              This is one of the ways the same device connects. Setting a bedtime belongs to the
              device itself, so it is on{" "}
              <Link to={`/devices/${d.mergedInto}`}>the device&rsquo;s own page</Link>.
            </p>
          </Card>
        </>
      ) : (
        <>
          {/* M4a spec §10. From here down the device page carries BOTH write
              idioms, and that is deliberate (D3): a pause is an override a
              household expects within seconds, so it applies at once, while a
              bedtime is configuration and parks a draft like every other screen.
              load() rethrows by design (m1.md gap), so the reload this hands the
              card must swallow it — the error is already on screen. pausedUntil
              is the wire's own omitempty (api.ts's DeviceControl), hence the
              coalesce: the card says "Paused", with no time, when there is
              none. */}
          <PauseCard
            deviceId={d.id}
            paused={d.paused}
            pausedUntil={d.pausedUntil ?? null}
            onChanged={() => { void load().catch(() => {}); }}
          />
          {/* The parked half (D3), mounted below the instant one on purpose. Its
              save raises the page's own pending flag rather than keeping one of
              its own, so a row action and a bedtime save — two cards, one draft —
              still put one offer on screen. `schedule` is the wire's own
              omitempty too (api.ts's DeviceControl), hence the same coalesce as
              `pausedUntil` above — no key at all is no bedtime. */}
          <BedtimeCard
            deviceId={d.id}
            schedule={d.schedule ?? null}
            onSaved={() => { refresh(); void load().catch(() => {}); }}
          />
        </>
      )}
      {/* M3c (spec §13). Every number is wire bytes as the router counted
          them (D3): "as counted by the router" once, under the sentences. */}
      <Card as="section">
        <form className="stack" onSubmit={(e) => { e.preventDefault(); saveIdentity(); }}>
          <label htmlFor="dn">Name</label>
          <input id="dn" value={name} onChange={(e) => setName(e.target.value)} />
          {d.mergedInto ? (
            /* A merged row's own group is never read. devicePromoter resolves
               the group once from the device this row folds into and files
               every one of its addresses under that one key, so a group
               chosen here would post cleanly and change nothing the router
               does. Same rule as the pause and bedtime cards below: a page
               that cannot honour a control does not offer it. Name, notes and
               the presence toggle stay — those really are this address's
               own. */
            <p className="muted">
              This device&rsquo;s group belongs to the device itself, so it is set on{" "}
              <Link to={`/devices/${d.mergedInto}`}>the device&rsquo;s own page</Link>.
            </p>
          ) : (
            <>
              <label htmlFor="dg">Group</label>
              <select id="dg" value={d.groupId ?? ""} onChange={(e) => void act("identity", () => api.patchDevice(d.id, { groupId: e.target.value === "" ? null : Number(e.target.value) }))}>
                <option value="">No group</option>
                {groups.map((g) => (<option key={g.id} value={g.id}>{g.name}</option>))}
              </select>
            </>
          )}
          <label htmlFor="dnp">
            <input id="dnp" type="checkbox" checked={d.notifyPresence}
              onChange={(e) => void act("identity", () => api.patchDevice(d.id, { notifyPresence: e.target.checked }))} />
            {" "}Tell me when this device comes and goes
          </label>
          <label htmlFor="dno">Notes</label>
          <input id="dno" value={notes} onChange={(e) => setNotes(e.target.value)} />
          <Button type="submit" variant="primary">Save</Button>
          {errFor("identity")}
        </form>
      </Card>
      <Card as="section">
        <h2>Usage</h2>
        {/* Hidden at zero (P3, Ajay 2026-09-11): shows only while bytes are
            actually moving, not just because the last poll is fresh enough
            to carry a now block. Spec M3c §7's letter is superseded. */}
        {detail.usage.now && (detail.usage.now.upBps > 0 || detail.usage.now.downBps > 0) && (
          <p>Right now ↓ {fmtBps(detail.usage.now.downBps)} · ↑ {fmtBps(detail.usage.now.upBps)}</p>
        )}
        {detail.usage.month.up + detail.usage.month.down + detail.usage.today.up + detail.usage.today.down === 0 ? (
          <p className="muted">No internet traffic yet.</p>
        ) : (
          <>
            <p>{`Today ↓ ${fmtBytes(detail.usage.today.down)} · ↑ ${fmtBytes(detail.usage.today.up)}. This week ↓ ${fmtBytes(detail.usage.week.down)} · ↑ ${fmtBytes(detail.usage.week.up)}. This month ↓ ${fmtBytes(detail.usage.month.down)} · ↑ ${fmtBytes(detail.usage.month.up)}.`}</p>
            <p className="muted">As counted by the router.</p>
          </>
        )}
      </Card>
      <Card as="section">
        <h2>Destinations</h2>
        <p className="muted">In the last day</p>
        <ul className="plain">
          {detail.destinations.map((d) => (
            <li key={`${d.name}|${d.address}|${d.port}|${d.proto}`} className="row">
              <span>{d.name || d.address} <span className="muted">{portLabel(d)}</span></span>
              <span className="muted">↓ {fmtBytes(d.down)} · ↑ {fmtBytes(d.up)}</span>
            </li>
          ))}
          {detail.destinations.length === 0 && <li className="muted">No internet traffic in the last day.</li>}
        </ul>
        {detail.usage.lookupLogOff && detail.destinations.some((d) => !d.name) && (
          <p className="muted">Names are not shown because the lookup log is off.</p>
        )}
      </Card>
      <Card as="section">
        <h2>Lookups</h2>
        {dnsSummary && (
          <p>
            {/* "in the last day" is decision 9 (2026-09-08): the summary's
                window is spec §10's rolling 24 hours, and "today" reads as
                the calendar day. */}
            {fmtCount(dnsSummary.blocked)} blocked and {fmtCount(dnsSummary.total - dnsSummary.blocked)} allowed in the last day
          </p>
        )}
        {summaryErr && <p className="err" role="alert">{summaryErr}</p>}
        {errFor("lookups")}
        {dnsSummary && dnsSummary.topBlocked.length > 0 && (
          <ul className="plain">
            {/* Name and count in one line, not one element each: the same
                name almost always appears in the rows below, and a household
                reading "ads.example" twice on one page should be reading two
                different sentences about it. */}
            {dnsSummary.topBlocked.map((n) => (
              <li key={n.name}>{n.name} · {fmtCount(n.count)} times</li>
            ))}
          </ul>
        )}
        {/* F11: the list read's failure is said here, and the empty sentence
            inside LookupRows never renders on top of it. */}
        {lookupsErr !== "" ? (
          <div className="stack">
            <p className="err" role="alert">{lookupsErr}</p>
            <Button variant="quiet" onClick={loadLookups}>Try again</Button>
          </div>
        ) : (
          <LookupRows
            rows={lookups}
            showDevice={false}
            onAllow={(name) => void act("lookups", () => api.dnsAllow(name), afterAction)}
            onBlock={(name) => void act("lookups", () => api.dnsBlock(name), afterAction)}
          />
        )}
      </Card>
      <Card as="section">
        <h2>Threats</h2>
        {/* Go's zero time is what "nothing has ever been blocked for this
            device" looks like on the wire, and an empty list is what a failed
            read leaves behind — the two are different things (spec §11). */}
        {detail.threats.lastAt.startsWith("0001-01-01") && hits.length === 0 ? (
          <p className="muted">Nothing has been blocked for this device.</p>
        ) : (
          <>
            <p>
              {fmtCount(detail.threats.blockedLastDay)} threats blocked and{" "}
              {fmtCount(detail.threats.bypassLastDay)} encrypted-DNS attempts stopped in the last day
            </p>
            <ul className="plain">
              {hits.map((h) => (
                <li key={h.id} className="row">
                  <span>{hitTarget(h)}</span>
                  <span className="muted">{hitLabel(h)} · {fmtAgo(h.at)}</span>
                </li>
              ))}
            </ul>
          </>
        )}
      </Card>
      <Card as="section">
        <h2>Presence history</h2>
        <ul className="plain">
          {detail.presence.map((p, i) => (
            <li key={i} className="row"><span>{p.state}</span><span className="muted">{fmtAgo(p.at)}</span></li>
          ))}
          {detail.presence.length === 0 && <li className="muted">Nothing yet.</li>}
        </ul>
      </Card>
      <Card as="section">
        <h2>Same device, different address?</h2>
        <p className="muted">Phones and laptops often use a different private address per Wi-Fi network. Fold this
          entry into the real device:</p>
        {d.mergedInto ? (
          <>
            <Button onClick={() => void act("merge", () => api.unmerge(d.id), () => { loadCandidates(); setMergeNote("split"); })}>Split it out again</Button>
            {/* The merge's focus destination (Task 15): the Merge button
                that asked is gone with the form it sat in. */}
            {mergeNote === "merged" && (
              <FocusOnMount role="status">
                Folded in. This address now shares the device it was folded into — its pause, bedtime and group live there.
              </FocusOnMount>
            )}
          </>
        ) : (
          <>
            <div className="row">
              <select aria-label="Merge into" value={mergeInto} onChange={(e) => setMergeInto(e.target.value)}>
                <option value="">Choose device…</option>
                {candidates.filter((c) => c.id !== d.id).map((c) => (
                  <option key={c.id} value={c.id}>{c.name || c.hostname || c.mac}</option>
                ))}
              </select>
              <Button variant="primary" disabled={!mergeInto} onClick={() => void act("merge", () => api.merge(d.id, Number(mergeInto)), () => { loadCandidates(); setMergeNote("merged"); })}>Merge</Button>
            </div>
            {/* And the split's (Task 15): the Split button that asked is
                gone with the merged branch. */}
            {mergeNote === "split" && (
              <FocusOnMount role="status">
                Split out. You can name and group this address on its own again.
              </FocusOnMount>
            )}
          </>
        )}
        {errFor("merge")}
      </Card>
    </main>
  );
}
