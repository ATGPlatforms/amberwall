import { readFileSync, readdirSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

// M5c spec §2.4: a refusal carries every problem's sentence, and an
// ApiError's message is only the first of them. errMsg and placeRefusal
// (errMsg.ts) are the one reader of a failure's words, so a screen that says
// a caught failure through them says all of it, where it already says it.
//
// This walks every catch in web/src — a `catch (ex)` clause and a
// `.catch((ex) => …)` callback — and fails on one that reads the caught
// failure's words itself: `ex.message` (cast or not: `(ex as Error).message`
// is the same read), `String(ex)`, or `ex` in a template.
// Each of those says one sentence of a refusal that may carry several, the
// way every screen did before this task. Like window-confirm.test.ts it
// matches the syntax, not the text, so a comment about `ex.message` is prose.
//
// The floor is the walker's health: it counts the catches that hand their
// failure to errMsg or placeRefusal (70 when this was written), so a walk
// that stopped finding the screens fails here instead of passing with
// nothing to check.

const here = dirname(fileURLToPath(import.meta.url));

function walk(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return e.name === "test" ? [] : walk(p);
    return /\.tsx?$/.test(e.name) && !/\.test\.tsx?$/.test(e.name) && e.name !== "setupTests.ts" ? [p] : [];
  });
}

// exempt names, as "<file>:message", each catch allowed to read the
// message itself, with its reason. None is.
const exempt: Record<string, string> = {};

const offences: string[] = [];
const exemptions = new Set<string>();
let handed = 0;

for (const file of walk(here)) {
  const rel = relative(here, file).split(sep).join("/");
  const source = ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true,
    file.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS);
  const at = (n: ts.Node) => `${rel}:${source.getLineAndCharacterOfPosition(n.getStart()).line + 1}`;

  // check reads one caught failure's uses inside the code that handles it.
  // A cast, a non-null assertion or brackets around the name are the name.
  const check = (name: string, body: ts.Node) => {
    let toReader = false;
    const bare = (e: ts.Node): ts.Node =>
      ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isNonNullExpression(e) ||
      ts.isTypeAssertionExpression(e) || ts.isSatisfiesExpression(e) ? bare(e.expression) : e;
    const scan = (n: ts.Node): void => {
      const isIt = (e: ts.Node) => { const b = bare(e); return ts.isIdentifier(b) && b.text === name; };
      if (ts.isPropertyAccessExpression(n) && isIt(n.expression) && n.name.text === "message") {
        const key = `${rel}:message`;
        if (key in exempt) exemptions.add(key);
        else offences.push(`${at(n)} reads ${name}.message`);
      }
      if (ts.isCallExpression(n) && ts.isIdentifier(n.expression)) {
        if (n.expression.text === "String" && n.arguments.some(isIt)) offences.push(`${at(n)} says String(${name})`);
        if ((n.expression.text === "errMsg" || n.expression.text === "placeRefusal") && n.arguments.some(isIt)) toReader = true;
      }
      if (ts.isTemplateSpan(n) && isIt(n.expression)) offences.push(`${at(n)} puts ${name} in a template`);
      ts.forEachChild(n, scan);
    };
    scan(body);
    if (toReader) handed += 1;
  };

  const visit = (node: ts.Node): void => {
    if (ts.isCatchClause(node) && node.variableDeclaration && ts.isIdentifier(node.variableDeclaration.name)) {
      check(node.variableDeclaration.name.text, node.block);
    }
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "catch") {
      const cb = node.arguments[0];
      if (cb && (ts.isArrowFunction(cb) || ts.isFunctionExpression(cb))) {
        const first = cb.parameters[0];
        if (first && ts.isIdentifier(first.name)) check(first.name.text, cb.body);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
}

test("every caught failure is said through errMsg or placeRefusal, never by its message alone", () => {
  expect(handed, "catches in web/src that hand their failure to errMsg or placeRefusal").toBeGreaterThanOrEqual(60);
  expect(Object.keys(exempt).filter((k) => !exemptions.has(k)), "exemptions that match nothing").toEqual([]);
  expect(offences).toEqual([]);
});
