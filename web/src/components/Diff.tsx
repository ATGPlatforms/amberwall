import type { PreviewChange, PreviewLine } from "../api";
import "./hearth.css";

// The old → new diff (spec §5.2). The contract is the one the spec corrects:
// LINES LEAD, CHANGES SUPPLEMENT, AND CHANGES NEVER REPLACE A LINE. Lines are
// the household sentences Describe wrote — one per op, always rendered. A
// set op's property rows hang UNDER their own sentence, joined by the
// change's op index; a change-less op (a Wi-Fi-password draft: the only
// changed property is write-only, so changes is []) still shows its sentence.
// Add, remove, move and command ops — and every drift line — render the
// sentence alone: an add's rows are plumbing (aw: keys, master-interface),
// a remove has no before/after, a move changes no value.

// A row renders only where a household sentence exists. The map is small on
// purpose: these are the set-op properties that genuinely read (an SSID
// rename yields exactly the clean row §5.2 illustrates). Anything unmapped
// falls back to the sentence by rendering NO row — never a raw property
// name, never an aw: key, never a RouterOS value a household cannot read.
// Rows are keyed by (menu, prop) because the same prop name means different
// things on different menus.
const HOUSEHOLD: Record<string, Record<string, { label: string; value?: (v: string) => string }>> = {
  "/interface/wifi/configuration": {
    ssid: { label: "Wi-Fi name" },
  },
  "/interface/wifi/security": {
    "authentication-types": { label: "Wi-Fi security", value: securityModes },
  },
  "/ip/dhcp-server": {
    "lease-time": { label: "How long devices keep their address", value: routerosDuration },
  },
};

// RouterOS durations ("1d", "12h", "30m", "1d30m") in the household's words.
// A shape this cannot parse comes back unchanged — an honest raw value beats
// a mangled one.
function routerosDuration(v: string): string {
  const words: string[] = [];
  const units: Record<string, string> = { w: "week", d: "day", h: "hour", m: "minute", s: "second" };
  for (const [, n, unit] of v.matchAll(/(\d+)([wdhms])/g)) {
    const word = units[unit] ?? unit;
    words.push(`${n} ${word}${Number(n) === 1 ? "" : "s"}`);
  }
  return words.length > 0 ? words.join(" ") : v;
}

// "wpa2-psk,wpa3-psk" → "WPA2 + WPA3". An unknown mode rides along as-is.
function securityModes(v: string): string {
  const names: Record<string, string> = { "wpa2-psk": "WPA2", "wpa3-psk": "WPA3" };
  return v
    .split(",")
    .map((mode) => names[mode] ?? mode)
    .join(" + ");
}

function rowOf(c: PreviewChange) {
  const said = HOUSEHOLD[c.menu]?.[c.prop];
  // A cleared change (M5b spec §3.8) has nothing to put after the arrow: its
  // to is empty, and its sentence already says the setting in words. So it
  // falls back to the sentence, as an unmapped property does, never to an
  // empty box.
  if (!said || c.cleared) return null;
  const value = said.value ?? ((v: string) => v);
  // from absent on the wire means the property did not previously exist —
  // an em dash, never a struck empty slot. A real previous value is struck.
  return { key: `${c.menu} ${c.prop}`, label: said.label, from: c.from === undefined ? null : value(c.from), to: value(c.to) };
}

export function Diff({ lines, changes, details }: { lines: PreviewLine[]; changes: PreviewChange[]; details?: boolean }) {
  const byOp = new Map<number, PreviewChange[]>();
  for (const c of changes) {
    const slot = byOp.get(c.op);
    if (slot) slot.push(c);
    else byOp.set(c.op, [c]);
  }
  // Task 13's ruling: the raw RouterOS command each line carries is kept,
  // behind one collapsed disclosure — never on the surface the household
  // reads (spec §1). The summary is the take-over wizard's own wording, so
  // the two places that name what goes to the router say it the same way.
  const commands = lines.map((l) => l.detail).filter(Boolean);
  return (
    <>
      <ol className="aw-diff">
        {lines.map((line, i) => {
          // Only a set op carries rows, and only rows a household can read.
          const rows = line.kind === "set" ? (byOp.get(i) ?? []).map(rowOf).filter((r) => r !== null) : [];
          return (
            <li className="aw-diff-op" key={i}>
              <p className="aw-diff-line">{line.text}</p>
              {rows.length > 0 && (
                <ul className="aw-diff-rows">
                  {rows.map((r) => (
                    <li className="aw-diff-change" key={r.key}>
                      <span className="aw-diff-label">{r.label}</span>
                      <span className="aw-diff-values">
                        {r.from === null ? (
                          <span>—</span>
                        ) : (
                          <span className="aw-diff-from">{r.from}</span>
                        )}
                        <span className="aw-diff-arrow" aria-hidden="true">
                          →
                        </span>
                        <span className="aw-diff-to">{r.to}</span>
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </li>
          );
        })}
      </ol>
      {details && commands.length > 0 && (
        <details className="aw-diff-raw">
          <summary>What Amberwall will send to your router</summary>
          <pre>{commands.join("\n")}</pre>
        </details>
      )}
    </>
  );
}
