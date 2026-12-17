import { useEffect, useState } from "react";
import { api, type DeviceSchedule, type SchedulePatch } from "../api";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { errMsg } from "../errMsg";

// The two windows D12 offers: the intent models seven, the per-day form stays
// reachable through the YAML paste on Maintain, and this card is deliberately
// the two a household asks for. `id` is both the patch field each row writes
// and the key of this card's own state. The labels name the days themselves
// (D6): "school nights" reads as Sunday–Thursday to most households, and this
// window is Monday–Friday.
const ROWS = [
  // `inSentence` is the same two names as they read inside a sentence, where
  // the abbreviations keep their capitals: "Mon–Fri" is a day name, not a
  // word this card may lower-case.
  { id: "weekdays", label: "Weekdays (Mon–Fri)", inSentence: "weekdays (Mon–Fri)" },
  { id: "weekends", label: "Weekends (Sat–Sun)", inSentence: "weekends (Sat–Sun)" },
] as const;

type Row = { on: boolean; from: string; to: string };
export type BedtimeValue = { weekdays: Row; weekends: Row };

// windowOf reads one of the intent's windows, under the mon-fri or sat-sun
// key seed hands it. A day with no window at all — an absent key, or an empty
// list — is a day the device may use all day long, and its boxes start at a
// sensible evening rather than empty: a household that switches the row on
// gets a bedtime it can read, not two blank pickers.
export function windowOf(s: DeviceSchedule | null, key: string): Row {
  const w = s?.allow?.[key]?.[0] ?? "";
  if (w === "") return { on: false, from: "07:00", to: "20:00" };
  const [from, to] = w.split("-");
  return { on: true, from, to };
}

// windowString is what the patch carries: "07:00-20:00", or "" for a row the
// household switched off — which is how the route is told to allow all day.
// internal/reconcile's applySchedulePatch deletes the key for an empty string
// rather than storing a zero-length window, which intent.Validate refuses.
export function windowString(r: Row): string {
  return r.on ? `${r.from}-${r.to}` : "";
}

// seed is the form's own starting value for a stored schedule, and the two
// intent keys the whole card is written in terms of.
const seed = (s: DeviceSchedule | null): BedtimeValue => ({
  weekdays: windowOf(s, "mon-fri"),
  weekends: windowOf(s, "sat-sun"),
});

// BedtimeCard is the device page's PARKED half (D3): a bedtime is
// configuration, so saving parks a draft and the page raises the one
// "Review & apply" offer Protect and Network show. The Pause card above it
// applies at once; that difference is the design, not an oversight.
//
// The card renders no offer of its own. onSaved is how the page hears that a
// draft is waiting, and a banner here as well would offer the same single
// draft twice — a row action on the log raises the page's flag too, and both
// edits land in that one draft (D4).
//
// `schedule` is the device's own bedtime, and null is a device that has none:
// the wire omits the field entirely for those (api.ts's DeviceControl
// documents the omitempty), and the page coalesces that to null before
// handing it over — so there is no third state to read as "a bedtime".
export function BedtimeCard({ deviceId, schedule, onSaved }: {
  deviceId: number;
  // The device's own bedtime, already coalesced by the page (the doc above).
  schedule: DeviceSchedule | null;
  // onSaved is called once the server has taken the patch and nowhere else:
  // the page raises its one pending banner from it, the way Protect's cards
  // all funnel through Protect's single save path.
  onSaved: () => void;
}) {
  const [value, setValue] = useState<BedtimeValue>(() => seed(schedule));
  const [saving, setSaving] = useState(false);
  const [err, setErr] = useState("");
  // The form follows the SERVER's own windows and nothing else: a reload for
  // an unrelated reason (a pause landing above) must not throw away a
  // half-typed time, so only the two stored windows are in the deps.
  const weekdays = schedule?.allow?.["mon-fri"]?.[0] ?? "";
  const weekends = schedule?.allow?.["sat-sun"]?.[0] ?? "";
  useEffect(() => {
    setValue(seed(schedule));
    // `schedule` itself is deliberately left out: a fresh object with the
    // same windows would re-seed the form for nothing.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [weekdays, weekends]);

  const set = (id: "weekdays" | "weekends", patch: Partial<Row>) =>
    setValue({ ...value, [id]: { ...value[id], ...patch } });

  const save = async () => {
    const before = seed(schedule);
    // Only the rows that moved are sent, and the device is not one of them:
    // its address names it (api.ts's SchedulePatch).
    const patch: SchedulePatch = {};
    const wd = windowString(value.weekdays);
    const we = windowString(value.weekends);
    if (wd !== windowString(before.weekdays)) patch.weekdays = wd;
    if (we !== windowString(before.weekends)) patch.weekends = we;
    // The intent's schedule has one switch of its own, and this card has two
    // rows and no third control (D12): it is on while either row has a
    // window, off when both are clear, and it is sent only when that answer
    // moved.
    const enabled = value.weekdays.on || value.weekends.on;
    if (enabled !== (schedule?.enabled ?? false)) patch.enabled = enabled;
    // Nothing moved: an empty patch is answered "There's nothing new to
    // save.", which is a refusal for a change nobody made (the M2a bench
    // run's own lesson).
    if (Object.keys(patch).length === 0) return;
    setSaving(true);
    setErr("");
    try {
      await api.patchDeviceSchedule(deviceId, patch);
      onSaved();
    } catch (ex) {
      setErr(errMsg(ex));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card as="section">
      <h2>Bedtime</h2>
      <form className="stack" onSubmit={(e) => { e.preventDefault(); void save(); }}>
        {ROWS.map((r) => (
          <fieldset key={r.id}>
            {/* The two boxes below are the hours the device MAY use the
                internet, not the hours of a curfew: a parent reading "From
                21:00 To 07:00" as a bedtime would get exactly the inverse of
                what they meant, and the router would enforce it. The labels
                say which way round it is, on the field rather than in a
                sentence under both of them. */}
            <legend>{r.label}</legend>
            <label htmlFor={`bt-${r.id}`}>
              <input
                id={`bt-${r.id}`}
                type="checkbox"
                checked={value[r.id].on}
                onChange={(e) => set(r.id, { on: e.target.checked })}
              />{" "}
              Bedtime on {r.inSentence}
            </label>
            <label htmlFor={`bt-${r.id}-from`}>Internet allowed from</label>
            <input
              id={`bt-${r.id}-from`}
              type="time"
              value={value[r.id].from}
              disabled={!value[r.id].on}
              onChange={(e) => set(r.id, { from: e.target.value })}
            />
            <label htmlFor={`bt-${r.id}-to`}>Internet allowed until</label>
            <input
              id={`bt-${r.id}-to`}
              type="time"
              value={value[r.id].to}
              disabled={!value[r.id].on}
              onChange={(e) => set(r.id, { to: e.target.value })}
            />
          </fieldset>
        ))}
        <p className="muted">Outside these hours this device cannot reach the internet.</p>
        <Button type="submit" variant="primary" disabled={saving}>Save</Button>
      </form>
      {err !== "" && <p className="err" role="alert">{err}</p>}
    </Card>
  );
}
