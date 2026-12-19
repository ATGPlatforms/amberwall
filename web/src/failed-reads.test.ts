import { readFileSync, readdirSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

// The F11 structural guard (Fix Wave C §1): a failed read must never read
// as emptiness. The review execution-verified five screens whose swallowed
// read failures render an empty state — "No devices match." over a dead
// network, "Nothing here." under a failed alarms read, "No groups yet.", a
// disabled update switch with no reason, "Nothing looked up yet." directly
// under "4 blocked and 5 allowed in the last day", and "1 new" followed by
// "All quiet.". The per-screen pins live with the screens; THIS test makes
// the shape unbuildable: a `.catch` on a read may neither be empty nor park
// an empty literal in state, unless the site is exempted here with its
// reason — and every exemption is a site whose failure honestly claims
// nothing.
//
// Like window-confirm.test.ts, this matches AST shapes, not text: comments
// quoting `.catch(() => {})` (Alerts.tsx's B8 note is one) are prose about
// the guard, not violations of it.
//
// A READ is any `api.<method>` that issues a GET, derived here from api.ts
// by finding every property of the `api` object whose implementation calls
// `req` with "GET" — never a hand-kept list, which would drift the first
// time api.ts grew a read.

const here = dirname(fileURLToPath(import.meta.url));

function walk(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    return e.isDirectory() ? walk(p) : /\.tsx$/.test(e.name) ? [p] : [];
  });
}

// --- step 1: derive the read set from api.ts -------------------------------

const readMethods = new Set<string>();
{
  const apiFile = join(here, "api.ts");
  const source = ts.createSourceFile(apiFile, readFileSync(apiFile, "utf8"), ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const visit = (node: ts.Node): void => {
    if (
      ts.isVariableStatement(node) &&
      node.declarationList.declarations.some(
        (d) => ts.isIdentifier(d.name) && d.name.text === "api" && d.initializer && ts.isObjectLiteralExpression(d.initializer),
      )
    ) {
      const obj = node.declarationList.declarations.find(
        (d) => ts.isIdentifier(d.name) && d.name.text === "api",
      )!.initializer as ts.ObjectLiteralExpression;
      for (const prop of obj.properties) {
        if (!ts.isPropertyAssignment(prop) || !ts.isIdentifier(prop.name)) continue;
        let isRead = false;
        const scan = (n: ts.Node): void => {
          if (
            ts.isCallExpression(n) &&
            ts.isIdentifier(n.expression) &&
            n.expression.text === "req" &&
            n.arguments.length > 0 &&
            ts.isStringLiteral(n.arguments[0]) &&
            n.arguments[0].text === "GET"
          ) {
            isRead = true;
          }
          ts.forEachChild(n, scan);
        };
        scan(prop.initializer);
        if (isRead) readMethods.add(prop.name.text);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
}

// --- step 2: every .catch on a read in web/src/**/*.tsx ---------------------

// An empty literal is the state a swallowed failure parks: the empty list,
// the empty object, the empty string, zero, false, null — each of which a
// screen renders as "there is nothing".
function isEmptyLiteral(n: ts.Expression): boolean {
  if (ts.isArrayLiteralExpression(n)) return n.elements.length === 0;
  if (ts.isObjectLiteralExpression(n)) return n.properties.length === 0;
  if (ts.isStringLiteral(n)) return n.text === "";
  if (ts.isNumericLiteral(n)) return Number(n.text) === 0;
  if (n.kind === ts.SyntaxKind.FalseKeyword) return true;
  if (n.kind === ts.SyntaxKind.NullKeyword) return true;
  return false;
}

function hasEmptySetterCall(body: ts.ConciseBody): string | null {
  let found: string | null = null;
  const scan = (n: ts.Node): void => {
    if (
      ts.isCallExpression(n) &&
      ts.isIdentifier(n.expression) &&
      /^set[A-Z]/.test(n.expression.text) &&
      n.arguments.some((a) => isEmptyLiteral(a as ts.Expression))
    ) {
      found = n.expression.text;
    }
    ts.forEachChild(n, scan);
  };
  scan(body);
  return found;
}

// Wave D gate 5: the other escape — a catch that flips a LOADING gate with
// `true` parks no empty literal itself, but it is what lets the initial
// empty state paint: `.catch(() => setLoaded(true))` turns a dead read into
// "loaded, and there is nothing". A gate flipped by a failure is the
// failure reading as emptiness, by one indirection.
function hasGateFlippingSetterCall(body: ts.ConciseBody): string | null {
  let found: string | null = null;
  const scan = (n: ts.Node): void => {
    if (
      ts.isCallExpression(n) &&
      ts.isIdentifier(n.expression) &&
      /^set[A-Z]/.test(n.expression.text) &&
      n.arguments.length === 1 &&
      n.arguments[0].kind === ts.SyntaxKind.TrueKeyword
    ) {
      found = n.expression.text;
    }
    ts.forEachChild(n, scan);
  };
  scan(body);
  return found;
}

// Does the callback consume its error — pass it to anything (errMsg(ex) is
// the house shape)? A catch that says something somewhere is not swallowed,
// even when it also resets state: Maintain's audit read parks null AND sets
// the card's error sentence, and the sentence is the part F11 cares about.
// Wave D gate 5: `void ex` is NOT consumption — mentioning the parameter to
// silence an unused-argument lint says nothing; only a use OUTSIDE a void
// expression counts.
function consumesError(cb: ts.Expression, body: ts.ConciseBody): boolean {
  if (!ts.isArrowFunction(cb) && !ts.isFunctionExpression(cb)) return false;
  const first = cb.parameters[0];
  if (!first || !ts.isIdentifier(first.name)) return false;
  const name = first.name.text;
  let used = false;
  const scan = (n: ts.Node): void => {
    if (
      ts.isVoidExpression(n) &&
      ts.isIdentifier(n.expression) &&
      n.expression.text === name
    ) {
      return; // the void suppression itself is not a use; nothing under it to scan
    }
    if (ts.isIdentifier(n) && n.text === name && n !== first.name) used = true;
    ts.forEachChild(n, scan);
  };
  scan(body);
  return used;
}

// Does the receiver chain of this `.catch(...)` reach an `api.<read>` call?
// The chain is walked through every `.then(...)` link, so all of the tree's
// shapes — `api.alarms().then(setAlarms).catch(...)`,
// `api.devices(...).then((c) => {...}).catch(...)` — resolve to their read.
function chainReadsApi(expr: ts.Expression): string | null {
  let node: ts.Expression = expr;
  for (;;) {
    if (ts.isCallExpression(node)) {
      node = node.expression;
      continue;
    }
    if (ts.isPropertyAccessExpression(node)) {
      if (ts.isIdentifier(node.expression)) {
        return node.expression.text === "api" && readMethods.has(node.name.text) ? node.name.text : null;
      }
      node = node.expression;
      continue;
    }
    return null;
  }
}

type Violation = { file: string; key: string; line: number; read: string; kind: string };

const violations: Violation[] = [];
let catchesExamined = 0;
const srcRoot = here;
for (const file of walk(srcRoot)) {
  const source = ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "catch") {
      catchesExamined += 1;
      const read = chainReadsApi(node.expression.expression);
      if (read) {
        const cb = node.arguments[0];
        let body: ts.ConciseBody | undefined;
        if (cb && (ts.isArrowFunction(cb) || ts.isFunctionExpression(cb))) body = cb.body;
        if (body) {
          // The reported line is the `.catch` token itself, not the chain's
          // first line — it is the line a grep for `.catch(` finds.
          const line = source.getLineAndCharacterOfPosition(node.expression.name.getStart()).line + 1;
          // The key names WHAT the site is — file plus read — because line
          // numbers drift with every edit and a stale line key either fails
          // loudly or, worse, silently exempts a new catch that landed on
          // the same line. An ordinal disambiguates the (so far
          // hypothetical) file with two catches on the same read.
          const rel = relative(srcRoot, file).split(sep).join("/");
          const base = `${rel}:${read}`;
          const ordinal = violations.filter((v) => v.key === base).length + 1;
          const key = ordinal === 1 ? base : `${base}#${ordinal}`;
          if (ts.isBlock(body) && body.statements.length === 0 && !consumesError(cb, body)) {
            violations.push({ file, key, line, read, kind: "empty catch" });
          } else {
            const setter = hasEmptySetterCall(body);
            const gate = hasGateFlippingSetterCall(body);
            if (setter && !consumesError(cb, body)) {
              violations.push({ file, key, line, read, kind: `catch parks an empty literal in ${setter}()` });
            } else if (gate && !consumesError(cb, body)) {
              violations.push({ file, key, line, read, kind: `catch flips a gate with true in ${gate}(), leaving the initial empty state to render` });
            }
          }
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
}

// --- step 3: the exemptions, each with its reason ----------------------------
//
// A read whose failure the screen answers with a sentence (LoadFailed, the
// card's own role="alert" slot) is FIXED, not exempted. What remains here is
// the class the F11 model itself calls honest: reads whose failure claims
// nothing — the bell that stays quiet rather than claiming a wrong number,
// the once-a-minute counter poll nobody asked for, an option list that is
// merely shorter. Each reason is the answer to the brief's question: does
// the screen say something false when this fails?
const exemptions: Record<string, string> = {
  // The bell's count (§4.1) rides on /status. A failed read leaves the bell
  // rendered and plainly named, claiming no number rather than a wrong one —
  // the one quiet failure the review verified as honest.
  "App.tsx:status": "the shell bell's count: a failed read stays quiet and claims no number (the bell is the only route to Alerts, so it must not vanish)",
  // The drawer's identity line has no other reader; its absence claims
  // nothing — the drawer simply omits the line.
  "App.tsx:router": "the drawer's identity line: a failed read omits the line, which claims nothing",
  // Both screens re-read their counters once a minute while visible (D11).
  // The failure changes nothing on a page the household is reading and says
  // nothing — nobody asked for the read; the code comment at each site says
  // the same.
  "screens/Rules.tsx:rules": "the once-a-minute hits counter poll: a read nobody asked for; on failure the page is unchanged and claims nothing",
  "screens/Protect.tsx:protect": "the once-a-minute router-counters poll: a read nobody asked for; on failure the page is unchanged and claims nothing",
  // The VPN screen re-reads its devices' connection status every ten
  // seconds while visible (finding 37). A failure changes nothing on the
  // page and says nothing, as the two polls above do; VPN.test.tsx pins it.
  "screens/VPN.tsx:vpn": "the ten-second peer-status poll: a read nobody asked for; on failure the page is unchanged and claims nothing",
  // Maintain's catch-up read at mount: an apply already running when the
  // page loads. On failure the page claims nothing is running — and every
  // conflicting action still meets the server's own 409 sentence, so the
  // screen cannot lie its way into a second apply.
  "screens/Maintain.tsx:applyCurrent": "applyCurrent() catch-up at mount: on failure the page claims no apply is running, and the server refuses a conflicting one with its own sentence",
  // The merge-candidate list behind "Same device, different address?": on
  // failure the select offers only "Choose device…". No sentence claims the
  // household has no other devices — the merge tool is maintenance, and a
  // missing candidate is one that cannot be chosen, not one said not to exist.
  "screens/DeviceDetail.tsx:devices": "merge-candidate list: on failure the select offers only Choose device…; no sentence claims there are no candidates",
  // The device page's threat-hit rows: the counts the card leads with come
  // from the gating device read and stay true; a failed hit read leaves the
  // rows absent, which claims nothing (never "nothing has been blocked" —
  // that sentence is driven by the device read's own zero-time, not by this
  // list).
  "screens/DeviceDetail.tsx:threatHits": "threat-hit rows: the card's counts come from the gating device read and stay true; the absent row list claims nothing",
  // The group filter's options: on failure the select offers only "All
  // groups", which stays true. Nothing says groups do not exist.
  "screens/Devices.tsx:groups": "the group filter's options: on failure the select offers only All groups, which is still true; no sentence claims there are no groups",
  // The device page's identity group select: on failure it offers only
  // "No group", and no sentence claims the groups do not exist — the same
  // class as the Devices and Rules option lists above.
  "screens/DeviceDetail.tsx:groups": "identity card's group select: on failure it offers only No group; no sentence claims groups do not exist",
  // The dashboard's blocked-lookups tile is rendered only when a read
  // SUCCEEDED or the router's own counters (from /status, the gating read)
  // are non-zero: a failed DNS summary renders no tile at all, which claims
  // nothing — never "nothing is blocked".
  "screens/Dashboard.tsx:dnsSummary": "the blocked-lookups tile: a failed summary renders no tile, which claims nothing; the tile never renders an empty-state sentence",
  // Rules' rule form seeds its scope picker from these two lists. On failure
  // the pickers offer only the scope-less options ("Everyone"), and no
  // sentence claims devices or groups do not exist; the rule still saves.
  "screens/Rules.tsx:groups": "rule form's group options: on failure the picker offers only scope-less options; no sentence claims groups do not exist",
  "screens/Rules.tsx:devices": "rule form's device options: on failure the picker offers only scope-less options; no sentence claims devices do not exist",
  // Protect's lookup-log filter reads the summary for one thing only: the
  // device options of the log filter (the comment at the site says so). On
  // failure the filter offers no device names and every row still shows —
  // the unfiltered log is the whole truth.
  "screens/Protect.tsx:dnsSummary": "lookup-log filter's device options: on failure the filter offers no names and every row still shows; no false claim",
  // Home and Router read the open set-up only after the gating status read
  // says no router is configured. A failed take-over read leaves today's
  // card standing, which is the configured flag's own claim, not a claim
  // about any set-up.
  "components/OpenTakeover.tsx:takeover": "the open set-up banner on Home and Router: a failed read leaves today's card, the gating status read's own claim about the router",
};

test("no .catch on a read is empty or parks an empty literal, unless exempted with a reason", () => {
  // Walker health: if the derivation or the walk breaks, this fails long
  // before an empty exemptions map could pass vacuously.
  expect(readMethods.size, "the read set derived from api.ts").toBeGreaterThanOrEqual(30);
  expect(catchesExamined, ".catch sites examined across web/src").toBeGreaterThanOrEqual(30);

  const stale = Object.keys(exemptions).filter((k) => !violations.some((v) => v.key === k));
  expect(
    stale.map((k) => `  ${k} — exemption matches no live site; the site moved or was fixed — delete the key`),
    `${stale.length} stale exemption key(s)`,
  ).toEqual([]);

  const unexempted = violations.filter((v) => !(v.key in exemptions));
  const lines = unexempted.map((v) => `  ${v.key}:${v.line} — api.${v.read}(): ${v.kind}`);
  expect(lines, `${unexempted.length} swallowed read failure(s) — F11: a failed read must never read as emptiness`).toEqual([]);
});
