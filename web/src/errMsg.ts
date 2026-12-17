import { ApiError } from "./api";

// errMsg and placeRefusal turn a failure into the words a screen shows. Every
// failure anywhere in the app reads as the server's own plain sentences, not
// a stringified Error object. Written three times over — Maintain, Takeover
// and AuditCard each carried a private copy — and lifted out here rather than
// copied a fourth time.
//
// Anything that is not an ApiError is the fetch itself failing — no HTTP
// status ever arrived, so there is no server sentence to pass through. That
// used to surface as String(ex): "TypeError: Load failed" on Safari,
// "TypeError: Failed to fetch" on Chrome. Unreachable.tsx already has the
// words for exactly this state (the app opened away from home), so its
// sentence is reused here rather than a second one being written beside it.
const unreachable = "Amberwall can't be reached from this browser";

// Placed is a failure's words, sorted for a form: fields holds the problems
// the form says beside a field, keyed by the name the form gives that field,
// and line holds the rest, for the form's one line.
export type Placed = { line: string; fields: Record<string, string> };

// placeRefusal sorts a failure's words for a form that says a problem beside
// its field (M5c spec §2.4). fieldOf names the field for a problem's path, or
// "" for none. A refusal says every problem once, in the server's order, and
// the words the server put in front of the first one (the 409's "Amberwall
// can't turn these settings…") lead the line. A failure with no problems is
// its one sentence, on the line.
export function placeRefusal(ex: unknown, fieldOf: (path: string) => string): Placed {
  if (!(ex instanceof ApiError)) return { line: unreachable, fields: {} };
  if (ex.problems.length === 0) return { line: ex.message, fields: {} };
  const first = ex.problems[0].message;
  const lead = ex.message.endsWith(first) ? ex.message.slice(0, ex.message.length - first.length).trim() : ex.message;
  const line = lead === "" ? [] : [lead];
  const fields: Record<string, string> = {};
  for (const p of ex.problems) {
    const field = fieldOf(p.path);
    if (field === "") line.push(p.message);
    else fields[field] = fields[field] ? `${fields[field]} ${p.message}` : p.message;
  }
  return { line: line.join(" "), fields };
}

// errMsg is a failure in one line: a refusal's every problem, after the
// server's own words in front of them.
export function errMsg(ex: unknown): string {
  return placeRefusal(ex, () => "").line;
}

// technicalDetail is the error behind a failure's sentence, masked by the
// server, which a screen shows under "Technical details" (launch-safety spec
// T8). It is "" for a failure that carries none, and for a fetch that never
// got an answer.
export function technicalDetail(ex: unknown): string {
  return ex instanceof ApiError ? (ex.detail ?? "") : "";
}
