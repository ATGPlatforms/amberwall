import { useEffect, useRef, useState } from "react";
import { api, openStream, PAUSE_CHOICES, type Device, type Group } from "../api";
import { Card } from "../components/Card";
import { IconButton } from "../components/IconButton";
import { LoadFailed } from "../components/LoadFailed";
import { Row } from "../components/Row";
import { Section } from "../components/Section";
import { errMsg } from "../errMsg";
import { fmtAgo, isTerminalApplyPhase } from "../format";

type Filter = "all" | "new" | "online" | "offline";
const searchDebounceMs = 250;

export function Devices() {
  const [filter, setFilter] = useState<Filter>("all");
  const [group, setGroup] = useState("");
  const [q, setQ] = useState("");
  const [devices, setDevices] = useState<Device[]>([]);
  const [groups, setGroups] = useState<Group[]>([]);
  // A row pause answers 202 and the apply it starts runs behind the answer,
  // reported on the "apply" stream event — the same dance PauseCard
  // established. settle is bumped by a terminal phase so the fetch effect
  // re-reads the list, and a row's paused flag comes from that read, never
  // from the tap: a control that flips before the server confirms is a
  // control that lies. working holds the id of the row whose action is in
  // flight, and while it is set every row's control is inert — one pause at
  // a time, the way the detail card's one-in-flight rule works.
  const [settle, setSettle] = useState(0);
  const [working, setWorking] = useState<number | null>(null);
  const [err, setErr] = useState("");
  // The list read's failure (F11): loaded is false until a read succeeds, so
  // the empty state can never paint during the fetch or after a failure —
  // the first failure renders LoadFailed, a later one the slot below.
  const [readErr, setReadErr] = useState("");
  const [loaded, setLoaded] = useState(false);
  useEffect(() => {
    api.groups().then(setGroups).catch(() => {});
  }, []);
  // lastQ remembers the text this effect last ran for, so the debounce can
  // tell the search box's own typing from every other cause of a re-run.
  const lastQ = useRef(q);
  useEffect(() => {
    const params = new URLSearchParams();
    if (filter === "new") params.set("new", "1");
    if (filter === "online") params.set("online", "true");
    if (filter === "offline") params.set("online", "false");
    if (group) params.set("group", group);
    if (q) params.set("q", q);
    const qs = params.toString();
    // F11: the read's failure is a state, not silence. The first read gates
    // the screen — its failure renders LoadFailed — and once a list has been
    // drawn a failed re-filter says so in its slot and keeps the rows (B4:
    // a reload failure must not wipe what it already drew).
    const fetchNow = () =>
      api.devices(qs ? "?" + qs : "")
        .then((d) => { setDevices(d); setReadErr(""); setLoaded(true); })
        .catch((ex) => setReadErr(errMsg(ex)));
    // P7 covers the search box only: typing waits 250 ms, while a filter or
    // group click — and clearing the field — fetch at once, exactly as they
    // did before. Branching on q's value alone would delay a chip click made
    // while the box still holds text (fix round 1). settle rides the
    // non-typed branch: a settle bump is never typing.
    const typed = q !== lastQ.current && q !== "";
    lastQ.current = q;
    if (!typed) {
      fetchNow();
      return;
    }
    const t = setTimeout(fetchNow, searchDebounceMs);
    return () => clearTimeout(t);
  }, [filter, group, q, settle]);
  useEffect(() => {
    return openStream({
      onApply: (p) => {
        if (!isTerminalApplyPhase(p.phase)) return;
        setWorking(null);
        // A failed or aborted apply carries its own message; safe mode has
        // already put the router back, so there is nothing to undo here.
        if (p.phase !== "done") setErr(p.message ?? "That change did not work.");
        setSettle((n) => n + 1);
      },
    });
  }, []);
  const act = async (d: Device) => {
    setErr("");
    setWorking(d.id);
    try {
      // The row is one tap, so it asks for the SHORTEST of the four D13
      // choices — the full set stays on the device page's Pause card. Resume
      // is the delete that card already sends.
      if (d.paused) await api.resumeDevice(d.id);
      else await api.pauseDevice(d.id, PAUSE_CHOICES[0].body);
    } catch (ex) {
      // A refusal (409 while an apply is running, 409 for an unmanaged
      // router, 400 for a body that says nothing) never starts an apply, so
      // nothing is coming on the stream to settle this row.
      setWorking(null);
      setErr(errMsg(ex));
    }
  };
  const row = (d: Device) => {
    const name = d.name || d.hostname || d.mac;
    return (
      <li key={d.id}>
        {/* F1: the pause is the household's most-used action, on the row at
            last. The control is icon-only (a labelled button never fits
            beside a row at phone widths — spec §8's measured constraint), so
            its aria-label carries the device's name — never a bare "Pause" —
            and the glyph flips pause/play with the state. The state itself
            is never carried by the control: a paused row says "Paused ·" in
            words in its subtitle. The row link keeps the whole strip as its
            tap target; the control sits outside the anchor (Row's split
            link form), because a control inside a link is invalid HTML. The
            link itself takes its accessible name from its content — title
            and subtitle — so the subtitle a sighted person reads is in the
            name too (WCAG 2.5.3; a short aria-label is what axe flags). */}
        <Row
          as="a"
          href={`/devices/${d.id}`}
          title={
            <>
              {name}
              {d.randomized && <span className="muted"> · private address</span>}
            </>
          }
          subtitle={`${d.paused ? "Paused · " : ""}${d.vendor || "unknown make"} · seen ${fmtAgo(d.lastSeen)}`}
          action={
            <IconButton
              icon={d.paused ? "play" : "pause"}
              label={`${d.paused ? "Resume" : "Pause"} ${name}`}
              disabled={working !== null}
              onClick={() => void act(d)}
            />
          }
        />
      </li>
    );
  };
  const online = devices.filter((d) => d.online);
  const notSeen = devices.filter((d) => !d.online);
  // The gating read's failure (F11): say so with a way out, before anything
  // else draws — the empty state must never stand in for it.
  if (!loaded) {
    if (readErr) return <LoadFailed message={readErr} onRetry={() => setSettle((n) => n + 1)} />;
    return <main aria-busy="true" className="aw-stack">Loading…</main>;
  }
  return (
    <main className="aw-stack">
      {/* F14a: type="search" and the column's full width (.aw-input) — the
          UA default left 128 px of dead space in a 328 px column. */}
      <input
        type="search"
        aria-label="Search devices"
        placeholder="Search"
        value={q}
        onChange={(e) => setQ(e.target.value)}
        className="aw-input"
      />
      {/* Ruling (Wave D fix round): the four toggles keep their labelled
          group — R-D-1's fix dropped it along with the select. The group
          holds exactly the chips; the select stands beside it in the same
          visual row, outside the group. */}
      <div className="chips">
        <div className="chips-row" role="group" aria-label="Filters">
          {(["all", "new", "online", "offline"] as Filter[]).map((f) => (
            <button key={f} className="chip" aria-pressed={filter === f} onClick={() => setFilter(f)}>
              {f[0].toUpperCase() + f.slice(1)}
            </button>
          ))}
        </div>
        <select aria-label="Group filter" value={group} onChange={(e) => setGroup(e.target.value)}>
          <option value="">All groups</option>
          {groups.map((g) => (
            <option key={g.id} value={g.id}>{g.name}</option>
          ))}
        </select>
      </div>
      {err !== "" && <p className="err" role="alert">{err}</p>}
      {/* A failed re-filter (F11): the rows that were drawn stay drawn, and
          the failure is said where the household is looking — never as the
          empty state below, which is for a read that succeeded and found
          nothing. */}
      {readErr !== "" && <p className="err" role="alert">{readErr}</p>}
      {online.length > 0 && (
        <Section label={`Online · ${online.length}`}>
          <ul className="aw-list">{online.map(row)}</ul>
        </Section>
      )}
      {notSeen.length > 0 && (
        <Section label={`Not seen today · ${notSeen.length}`}>
          <ul className="aw-list">{notSeen.map(row)}</ul>
        </Section>
      )}
      {/* F11 clause (b): an empty list is a sentence with its explanation,
          in Rules' shape — not a bare muted line. Fresh (nothing set) and
          filtered say different things: "No devices match." blamed a filter
          that was never set, and a fresh install read it too. The loaded
          gate above keeps either from painting during the fetch or after a
          failure. */}
      {devices.length === 0 && (
        <Card as="section">
          {filter === "all" && group === "" && q === ""
            ? <p>No devices yet. Amberwall lists every device that joins your network, and they appear here as they do.</p>
            : <p>No devices match that.</p>}
        </Card>
      )}
    </main>
  );
}
