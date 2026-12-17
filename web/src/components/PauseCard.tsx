import { useEffect, useRef, useState } from "react";
import { api, openStream, PAUSE_CHOICES } from "../api";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { errMsg } from "../errMsg";
import { fmtClock, isTerminalApplyPhase } from "../format";

// The four durations D13 fixes are api.ts's PAUSE_CHOICES, shared with the
// Rules screen's per-rule pause: one list, so the two screens cannot come to
// disagree about what a household may ask for. "Until tomorrow" is resolved
// by the daemon at the moment the pause is taken — the next local 06:00 — so
// a pause taken at 05:30 ends half an hour later rather than a day and a half.

// PauseCard is the device page's INSTANT half (D3): a pause is an override a
// household expects within seconds, so the route applies at once rather than
// parking a draft. It answers 202 and the apply runs behind it, reported on
// the same "apply" event every other apply uses — so this card never assumes
// it worked. It says what it is doing, waits for a terminal phase, and asks
// its parent to re-read the device; the new state comes from that read.
export function PauseCard({ deviceId, paused, pausedUntil, onChanged }: {
  deviceId: number;
  paused: boolean;
  pausedUntil: string | null;
  onChanged: () => void;
}) {
  // working is "" when idle, and "pause" or "resume" from the moment the
  // request is made until the apply behind it reaches a terminal phase.
  const [working, setWorking] = useState("");
  const [err, setErr] = useState("");
  // The parent hands a fresh closure every render; the stream is opened once.
  // Without the ref the effect would have to list onChanged, and a new
  // EventSource would be opened on every render of the page.
  const changed = useRef(onChanged);
  useEffect(() => { changed.current = onChanged; }, [onChanged]);
  useEffect(() => {
    return openStream({
      onApply: (p) => {
        if (!isTerminalApplyPhase(p.phase)) return;
        setWorking("");
        // A failed or aborted apply carries its own message; safe mode has
        // already put the router back, so there is nothing to undo here.
        if (p.phase !== "done") setErr(p.message ?? "that change did not work");
        // The stream carries no id to say WHICH apply finished, so any
        // terminal phase settles this card. Re-reading the device is the
        // right answer whichever apply it was.
        changed.current();
      },
    });
  }, []);

  const send = async (what: string, fn: () => Promise<unknown>) => {
    setErr("");
    setWorking(what);
    try {
      await fn();
    } catch (ex) {
      // A refusal (409 while an apply is running, 409 for an unmanaged
      // router, 400 for a body that says nothing) never starts an apply, so
      // nothing is coming on the stream to clear this.
      setWorking("");
      setErr(errMsg(ex));
    }
  };

  return (
    <Card as="section">
      <h2>Pause</h2>
      {paused ? (
        <>
          <p>{pausedUntil ? `Paused until ${fmtClock(pausedUntil)}` : "Paused"}</p>
          <Button disabled={working !== ""} onClick={() => void send("resume", () => api.resumeDevice(deviceId))}>
            Resume
          </Button>
        </>
      ) : (
        <>
          <p className="muted">Stop this device reaching the internet for a while.</p>
          <div className="chips" role="group" aria-label="How long to pause this device">
            {PAUSE_CHOICES.map((c) => (
              // Ruling R-D-1: these four are one-shot actions, not filter
              // toggles — they stopped wearing the chip look and take the
              // library Button, whose 44px floor and Ruling N contract
              // (aria-disabled="true" while a pause is in flight, focus
              // kept, activation swallowed) are the component's own.
              <Button
                key={c.id}
                disabled={working !== ""}
                onClick={() => void send("pause", () => api.pauseDevice(deviceId, c.body))}
              >
                {c.label}
              </Button>
            ))}
          </div>
        </>
      )}
      {working === "pause" && <p aria-live="polite">Pausing this device now…</p>}
      {working === "resume" && <p aria-live="polite">Letting this device back on now…</p>}
      {err !== "" && <p className="err" role="alert">{err}</p>}
    </Card>
  );
}
