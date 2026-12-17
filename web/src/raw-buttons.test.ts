import { readdirSync, readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import * as ts from "typescript";

// §6's "Replaces" column, enforced (Wave B3 §2): every raw <button> in the
// app source is either the library's own implementation (Button.tsx,
// IconButton.tsx) or a chip — a filter toggle carrying the chip class, the
// one button shape §6 never defined (Ruling O, revised by Ruling R-D-1:
// PauseCard's one-shot actions stopped being chips and took the library
// Button, so the exemption rides the chip class on the button itself, never
// a .chips ancestor whose row may hold any kind of control). Anything else
// fails here with its file and line. An AST walk, not a text grep: comments
// mention `<button>` all over this codebase, and a grep would fail on every
// one.

const root = join(dirname(fileURLToPath(import.meta.url)));

// The library's own two implementations are where a <button> is the point.
const OWN_IMPLEMENTATIONS = new Set(["Button.tsx", "IconButton.tsx"]);

function* walkSources(dir: string): Generator<string> {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) yield* walkSources(path);
    else if (entry.name.endsWith(".tsx") && !entry.name.endsWith(".test.tsx")) yield path;
  }
}

function classNameOf(node: ts.JsxElement | ts.JsxSelfClosingElement): string | null {
  const attrs = ts.isJsxElement(node) ? node.openingElement.attributes : node.attributes;
  for (const a of attrs.properties) {
    if (ts.isJsxAttribute(a) && ts.isIdentifier(a.name) && a.name.text === "className" && a.initializer && ts.isStringLiteral(a.initializer)) {
      return a.initializer.text;
    }
  }
  return null;
}

function tagNameOf(node: ts.JsxElement | ts.JsxSelfClosingElement): string | null {
  const tag = ts.isJsxElement(node) ? node.openingElement.tagName : node.tagName;
  return ts.isIdentifier(tag) ? tag.text : null;
}

type Violation = { file: string; line: number };

function scan(sourceFile: ts.SourceFile, rel: string): Violation[] {
  const out: Violation[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isJsxElement(node) || ts.isJsxSelfClosingElement(node)) {
      const tag = tagNameOf(node);
      const className = classNameOf(node);
      if (tag === "button" && !(className ?? "").split(/\s+/).includes("chip")) {
        out.push({ file: rel, line: sourceFile.getLineAndCharacterOfPosition(node.getStart()).line + 1 });
      }
      ts.forEachChild(node, visit);
      return;
    }
    ts.forEachChild(node, visit);
  };
  ts.forEachChild(sourceFile, visit);
  return out;
}

test("no raw <button> renders outside the library except the chips", () => {
  const violations: Violation[] = [];
  for (const path of walkSources(root)) {
    const base = path.split("/").pop()!;
    if (OWN_IMPLEMENTATIONS.has(base)) continue;
    const rel = path.slice(root.length + 1);
    const source = ts.createSourceFile(path, readFileSync(path, "utf8"), ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
    violations.push(...scan(source, rel));
  }
  expect(
    violations.map((v) => `${v.file}:${v.line}`),
    "raw <button> elements outside the library and the chips — convert each to the library Button (spec §6)",
  ).toEqual([]);
});
