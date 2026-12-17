import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { api, openStream, type Alarm } from "../api";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { FocusOnMount } from "../components/FocusOnMount";
import { LoadFailed } from "../components/LoadFailed";
import { errMsg } from "../errMsg";
import { alarmSubject, alarmTitle, fmtAgo } from "../format";

// Mirrors the filter chip words exactly — the row must never speak the raw
// backend state word (e.g. "acknowledged") when the chip for that same
// state says something else (e.g. "Seen").
const stateLabels: Record<string, string> = { new: "New", acknowledged: "Seen" };

// resumePause is the call that undoes a stuck pause, or null where this alarm
// has no route to make. Which route is decided by the payload's own kind — the
// field alarmTitle reads to tell the two halves apart — and never by whether a
// device id is present: reconcile's pauseSubjectOf is best effort, so a
// DEVICE-kind pause whose device has left the configuration arrives with kind
// "device" and no id at all, and the rules route keyed on that device's key
// would be a well-formed request aimed at the wrong resource. There is no
// fall-through to the rules route: a null here means no button, exactly as a
// missing device id already means no device to open.
function resumePause(a: Alarm): (() => Promise<unknown>) | null {
  if (a.type !== "pause_stuck") return null;
  if (a.payload.kind === "rule") return () => api.resumeRule(a.payload.key);
  const id = a.deviceId;
  return id === null ? null : () => api.resumeDevice(id);
}

export function Alerts() {
  const [state, setState] = useState<"new" | "acknowledged" | "">("new");
  const [alarms, setAlarms] = useState<Alarm[]>([]);
  // The read's failure (F11, TTT): loaded is false until a read succeeds, so
  // "Nothing here." can never paint during the fetch or after a failure —
  // the first failure renders LoadFailed, a later one the slot below and the
  // drawn rows stay drawn (B4).
  const [readErr, setReadErr] = useState("");
  const [loaded, setLoaded] = useState(false);
  // resumeResult is the outcome of this row's own Resume, and it is the only
  // place either outcome can appear. A resume raises no alarm and this screen's
  // stream carries alarms only, so on success the list never reloads and the
  // row would go on telling a household to open the device and press a button
  // that has already been pressed; on failure nothing would appear at all —
  // and the realistic failure is an apply already running, at the realistic
  // moment to press this, seconds after the failed apply that raised the
  // alarm. Per row, like Maintain's rollbackErr, so a failure lands on the row
  // that asked and nowhere else.
  const [resumeResult, setResumeResult] = useState<Record<number, { sent: boolean; err: string }>>({});
  // doResume takes the route resumePause already resolved rather than looking
  // it up again: the button and the call are then the same decision.
  const doResume = async (id: number, call: () => Promise<unknown>) => {
    setResumeResult((prev) => ({ ...prev, [id]: { sent: false, err: "" } }));
    try {
      await call();
      setResumeResult((prev) => ({ ...prev, [id]: { sent: true, err: "" } }));
    } catch (ex) {
      setResumeResult((prev) => ({ ...prev, [id]: { sent: false, err: errMsg(ex) } }));
    }
  };
  // B8: the acknowledge used to end in `.catch(() => {})` — a refusal left
  // the row unchanged and silent. Per row, like resumeResult above, so the
  // server's sentence lands on the row that asked and nowhere else.
  const [ackErr, setAckErr] = useState<Record<number, string>>({});
  // The ack's focus destination (Task 15, the focus-destination pattern):
  // on the default New view the refetch after a successful ack REMOVES the
  // row, so the button the household just tapped is gone and focus fell to
  // <body>. One screen-level outcome sentence takes it, whichever filter
  // the ack happened under. The counter, not a boolean, is the point:
  // FocusOnMount claims focus once per MOUNT, so each acknowledge must
  // mount a fresh one — key={acked} remounts the sentence on every
  // success, and a boolean rendered a sentence that grabbed once per
  // visit (fix round 1: the second acknowledge left focus on <body>).
  const [acked, setAcked] = useState(0);
  const doAck = async (id: number) => {
    setAckErr((prev) => ({ ...prev, [id]: "" }));
    try {
      await api.ack(id);
      setAcked((n) => n + 1);
    } catch (ex) {
      setAckErr((prev) => ({ ...prev, [id]: errMsg(ex) }));
    }
  };
  const load = useCallback(
    () =>
      api.alarms(state ? `?state=${state}` : "")
        .then((a) => { setAlarms(a); setReadErr(""); setLoaded(true); })
        .catch((ex) => setReadErr(errMsg(ex))),
    [state],
  );
  // loadRef always holds the current filter's load, so the mount-only
  // stream effect can call it without reopening on a filter change (P18).
  const loadRef = useRef(load);
  useEffect(() => {
    loadRef.current = load;
  });
  useEffect(() => {
    load();
  }, [load]);
  useEffect(() => {
    // Opens once for the screen's lifetime (P18); a filter change re-fetches
    // through the effect above, never by tearing this down and reopening it.
    const close = openStream({ onAlarms: () => loadRef.current() });
    return close;
  }, []);
  // The gating read's failure (F11): say so with a way out, before anything
  // else draws.
  if (!loaded) {
    if (readErr) return <LoadFailed message={readErr} onRetry={() => { setReadErr(""); load(); }} />;
    return <main aria-busy="true" className="aw-stack">Loading…</main>;
  }
  return (
    <main className="aw-stack">
      {/* The shell's app-bar title is the page's h1 (§4.1); this screen
          renders none of its own — pinned by the screen's own test. */}
      <div className="chips" role="group" aria-label="State filter">
        <button className="chip" aria-pressed={state === "new"} onClick={() => setState("new")}>New</button>
        <button className="chip" aria-pressed={state === "acknowledged"} onClick={() => setState("acknowledged")}>Seen</button>
        <button className="chip" aria-pressed={state === ""} onClick={() => setState("")}>All</button>
      </div>
      {/* A failed re-fetch (F11): the rows stay drawn and the failure is said
          here — never as the empty sentence at the foot of the list. */}
      {readErr !== "" && <p className="err" role="alert">{readErr}</p>}
      {/* The ack's outcome and focus destination (Task 15): the row the
          Acknowledge button sat in is gone on the New view, so the
          household's place is this sentence, not <body>. key={acked} is
          the event boundary — see the comment on the state above. */}
      {acked > 0 && <FocusOnMount key={acked} role="status">Acknowledged. It won't push to your phone again.</FocusOnMount>}
      <p className="muted">Choose what gets pushed to your phone in <Link to="/settings">Settings</Link>.</p>
      {alarms.length > 0 && (
        <ul className="plain">
          {alarms.map((a) => {
            const resume = resumePause(a);
            const result = resumeResult[a.id];
            return (
              <li key={a.id}>
                <div className="row">
                  <span>
                    {/* D8 (finding 20): the subject is format.ts's alarmSubject,
                        shared with Dashboard — one fallback chain, so the two
                        screens cannot disagree about who an alarm is about.
                        payload.interface stays deliberately out of it (M2b gap,
                        "One alarm sentence runs on."): it glued RouterOS jargon
                        onto a title already a full sentence. */}
                    <strong>{alarmSubject(a.payload)}</strong>{" "}
                    <span className="muted">{alarmTitle(a.type, a.payload)}</span>
                  </span>
                  <span className="muted">{fmtAgo(a.at)}</span>
                </div>
                <div className="row">
                  {a.deviceId ? <Link to={`/devices/${a.deviceId}`} className="aw-link">View device</Link> : <span />}
                  {resume && !result?.sent && (
                    // Decision 5: the alarm's sentence says to press Resume, so
                    // the row offers it — for this type, and only where the
                    // payload names a thing there is a route to.
                    <Button onClick={() => void doResume(a.id, resume)}>
                      Resume
                    </Button>
                  )}
                  {result?.sent && (
                    // The row settles where it stands: the pause is cleared and
                    // the change is under way, and no alarm is coming back to
                    // say so. Without this the button went on asking to be
                    // pressed after it had been. FocusOnMount (Task 15): the
                    // success replaces the button that asked — this sentence
                    // is the row's focus destination, not <body>.
                    <FocusOnMount role="status" className="muted">Resume sent</FocusOnMount>
                  )}
                  {a.state === "new" ? (
                    // P18: no .then(load) here — the broadcast is the only
                    // refresh (Step 1's "exactly one GET /alarms" test).
                    <Button onClick={() => void doAck(a.id)}>Acknowledge</Button>
                  ) : (
                    <span className="muted">{stateLabels[a.state] ?? a.state}</span>
                  )}
                </div>
                {/* Wave B2 §2: a row's own failures are announced (role=alert is
                    announced on insertion), where the row's buttons are. */}
                {ackErr[a.id] && <p className="err" role="alert">{ackErr[a.id]}</p>}
                {result?.err && <p className="err" role="alert">{result.err}</p>}
              </li>
            );
          })}
        </ul>
      )}
      {alarms.length === 0 && (
        // F11 clause (b): each filter speaks for itself, in Rules' shape —
        // a card with a title and, where the screen is fresh, what alerts
        // are for — not the too-thin "Nothing here." li. The loaded gate
        // above keeps it from painting during the fetch or after a failure.
        // The card is a SIBLING of the list, never its child: a <section>
        // inside a <ul> is the axe `list` violation (serious) the full
        // suite caught in this wave's own first full run.
        <Card as="section">
          <p>
            {state === "new"
              ? "Nothing needs your attention."
              : state === "acknowledged"
                ? "Nothing here yet."
                : "No alerts yet. Amberwall tells you here when something happens on your network."}
          </p>
        </Card>
      )}
    </main>
  );
}
