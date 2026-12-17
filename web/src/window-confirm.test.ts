import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

// The structural window.confirm ban (Task 15, follow-ups FFF and QQ).
// Every window.confirm call in web/src is banned — the house confirm is
// ConfirmDialog, and the browser's own dialog defaults focus and Enter to
// the risky answer, the exact failure the component exists to prevent.
//
// This test matches CALLS, not text: ten comments across ConfirmDialog.tsx,
// ConfirmLink.tsx, Maintain.tsx, Takeover.tsx and Network.tsx explain WHY
// window.confirm was replaced, so a grep for the string fails on all ten
// and is useless as a guard. Parsing each file and matching the call
// expression is what makes the ban real — a comment containing
// "window.confirm(" is prose about the ban, not a violation of it, and
// this test passing at HEAD with all ten comments in place is that proof.
// Bare `confirm(` is banned with it: the same global by another spelling.
//
// COVERAGE, and why there are two guards (fix round 1): this test catches
// window.confirm(, bare confirm(, and a same-name destructure's call site;
// it hard-codes spellings and misses globalThis.confirm(, a renamed or
// aliased binding, bracket access and reassignment. eslint's no-alert
// (enabled in eslint.config.js, runs in make lint) resolves identifiers
// through real scope analysis and independently bans alert/confirm/prompt,
// including window.confirm — the two overlap on the common spellings and
// cover different escapes around them. Neither is assumed complete alone;
// both run in the gates.

function walk(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    return e.isDirectory() ? walk(p) : /\.(ts|tsx)$/.test(e.name) ? [p] : [];
  });
}

const offenders: string[] = [];
for (const file of walk(dirname(fileURLToPath(import.meta.url)))) {
  const source = ts.createSourceFile(
    file,
    readFileSync(file, "utf8"),
    ts.ScriptTarget.Latest,
    /* setParentNodes */ true,
    file.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS,
  );
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const e = node.expression;
      const isWindowConfirm = ts.isPropertyAccessExpression(e)
        && ts.isIdentifier(e.expression) && e.expression.text === "window"
        && e.name.text === "confirm";
      const isBareConfirm = ts.isIdentifier(e) && e.text === "confirm";
      if (isWindowConfirm || isBareConfirm) {
        offenders.push(`${file}:${source.getLineAndCharacterOfPosition(node.getStart()).line + 1}`);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
}

test("window.confirm never appears as a call in web/src (comments do not count)", () => {
  expect(offenders).toEqual([]);
});

// Wave D gate 6: no test stubs the console global. The house console guard
// lives in setupTests.ts and charges every console hit a test file makes —
// but one `vi.stubGlobal("console", ...)` in a test file replaces the
// global for the REST OF THAT FILE, and the guard reads the replaced
// object: every later hit in the file is free. No live instance today
// (every stubGlobal call in the tree targets fetch or EventSource); this
// pin keeps it that way. AST, not text — the pin's own comments and every
// comment quoting the shape stay invisible to it. Scope: the files the
// guard governs — vitest test files and the setup file. (eslint's
// no-restricted-globals covers app source; this is the test-tree twin.)
const consoleStubs: string[] = [];
function isTestFile(name: string): boolean {
  return /\.test\.(ts|tsx)$/.test(name) || name === "setupTests.ts";
}
for (const file of walk(dirname(fileURLToPath(import.meta.url)))) {
  if (!isTestFile(file.split("/").pop() ?? "")) continue;
  const source = ts.createSourceFile(
    file,
    readFileSync(file, "utf8"),
    ts.ScriptTarget.Latest,
    true,
    file.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS,
  );
  const visit = (node: ts.Node): void => {
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      ts.isIdentifier(node.expression.expression) &&
      node.expression.expression.text === "vi" &&
      node.expression.name.text === "stubGlobal" &&
      node.arguments.length > 0 &&
      ts.isStringLiteral(node.arguments[0]) &&
      node.arguments[0].text === "console"
    ) {
      consoleStubs.push(`${file}:${source.getLineAndCharacterOfPosition(node.getStart()).line + 1}`);
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
}

test("no test stubs the console global (the guard would go blind for the rest of the file)", () => {
  expect(consoleStubs).toEqual([]);
});
