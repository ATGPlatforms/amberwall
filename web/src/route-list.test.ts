import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

// M5 (Wave C §7): one route list, checked against the router. The shared
// module web/e2e/routes.ts carries the routes every whole-page check walks
// (overflow, the focus sweep, the failed-read pin, the h1 guard) — but
// nothing failed when App.tsx gained a route the module lacked, so a new
// screen would silently escape every one of those checks. This test reads
// App.tsx's <Route path> elements (AST, not text) and asserts each is
// matched by a module route — or is named here, with its reason.

const here = dirname(fileURLToPath(import.meta.url));

// <Route path="/x" ...> attribute values out of App.tsx's JSX — both the
// self-closing form and <Route ...>…</Route> with children (Wave D gate 2:
// the walk matched only the self-closing form, so a childed Route was
// invisible to the check and the >= 12 floor still passed).
function appRoutes(source: ts.SourceFile): { path: string; line: number }[] {
  const found: { path: string; line: number }[] = [];
  const visit = (node: ts.Node): void => {
    let attributes: ts.JsxAttributes | undefined;
    if (ts.isJsxSelfClosingElement(node) && ts.isIdentifier(node.tagName) && node.tagName.text === "Route") {
      attributes = node.attributes;
    } else if (
      ts.isJsxElement(node) &&
      ts.isIdentifier(node.openingElement.tagName) &&
      node.openingElement.tagName.text === "Route"
    ) {
      attributes = node.openingElement.attributes;
    }
    if (attributes) {
      for (const attr of attributes.properties) {
        if (ts.isJsxAttribute(attr) && ts.isIdentifier(attr.name) && attr.name.text === "path" && attr.initializer && ts.isStringLiteral(attr.initializer)) {
          found.push({
            path: attr.initializer.text,
            line: source.getLineAndCharacterOfPosition(node.getStart()).line + 1,
          });
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return found;
}

// The module's `route: "..."` entries out of the routes array literal.
function moduleRoutes(source: ts.SourceFile): string[] {
  const found: string[] = [];
  const visit = (node: ts.Node): void => {
    if (
      ts.isPropertyAssignment(node) &&
      ts.isIdentifier(node.name) &&
      node.name.text === "route" &&
      node.initializer &&
      ts.isStringLiteral(node.initializer)
    ) {
      found.push(node.initializer.text);
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return found;
}

const appFile = ts.createSourceFile(
  join(here, "App.tsx"),
  readFileSync(join(here, "App.tsx"), "utf8"),
  ts.ScriptTarget.Latest,
  true,
  ts.ScriptKind.TSX,
);
const routesFile = ts.createSourceFile(
  join(here, "..", "e2e", "routes.ts"),
  readFileSync(join(here, "..", "e2e", "routes.ts"), "utf8"),
  ts.ScriptTarget.Latest,
  true,
  ts.ScriptKind.TS,
);

const routes = moduleRoutes(routesFile);
const paths = appRoutes(appFile);

// Exemptions: App.tsx routes no screen check can walk, each with its reason.
const exemptions: Record<string, string> = {
  "/": "the redirect to /dashboard — no screen of its own to measure",
};

// A concrete module route ("/devices/1") matches an App pattern
// ("/devices/:id") when the segments agree one-for-one, ":" matching any.
function matchedBy(pattern: string): string | undefined {
  const ps = pattern.split("/").filter((x) => x !== "");
  return routes.find((r) => {
    const rs = r.split("/").filter((x) => x !== "");
    if (rs.length !== ps.length) return false;
    return ps.every((p, i) => p === rs[i] || p.startsWith(":"));
  });
}

test("every <Route> in App.tsx is in the shared route module the page checks walk", () => {
  expect(routes.length, "the module lists routes").toBeGreaterThanOrEqual(12);
  const unlisted = paths
    .filter((p) => !(p.path in exemptions) && !matchedBy(p.path))
    .map((p) => `  App.tsx:${p.line} — "${p.path}" is in no module route; every whole-page check would skip it`);
  expect(unlisted, `${unlisted.length} route(s) the shared module does not know`).toEqual([]);
});

// W2 (M5c spec §5.6): the axe scan walks the same module. Its loop kept a
// list of its own — eleven routes when the module had thirteen — so a route
// could be known to every other whole-page check and never scanned. The pin
// is the loop's shape, one term each: every for…of whose body builds a scan
// (`new AxeBuilder`) iterates the module's `routes`, and runs the per-route
// extras (`AXE_EXTRAS[…]`) that open what a bare visit never shows.
function scanLoops(source: ts.SourceFile): { over: string; extras: boolean }[] {
  const builds = (node: ts.Node): boolean =>
    (ts.isNewExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "AxeBuilder") ||
    (ts.forEachChild(node, builds) ?? false);
  const readsExtras = (node: ts.Node): boolean =>
    (ts.isElementAccessExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "AXE_EXTRAS") ||
    (ts.forEachChild(node, readsExtras) ?? false);
  const found: { over: string; extras: boolean }[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isForOfStatement(node) && builds(node.statement)) {
      found.push({ over: node.expression.getText(source), extras: readsExtras(node.statement) });
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return found;
}

test("the axe scan's loop walks the shared route module, extras and all", () => {
  const a11y = ts.createSourceFile(
    join(here, "..", "e2e", "a11y.spec.ts"),
    readFileSync(join(here, "..", "e2e", "a11y.spec.ts"), "utf8"),
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.TS,
  );
  expect(scanLoops(a11y)).toEqual([{ over: "routes", extras: true }]);
});
