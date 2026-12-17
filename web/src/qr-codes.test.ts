import { readFileSync, readdirSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

// F6 item 3, made structural (Wave C §5): a QR is drawn at the library's
// default scale (~120 px modules for these payloads) and then displayed at
// 220 px or 180 px — a NON-INTEGER downscale that smears module edges and
// risks a failed scan at the one moment that cannot be retried (a
// shown-once WireGuard config, a two-step secret shown at enrolment). The
// fix: every QRCode.toDataURL call carries { width: 512, margin: 2 }, and
// the sheet sizes the image (.aw-qr: width min(100%, 16rem), height auto),
// so the raster is always downscaled less than the error correction can
// hide — and every QR in the app scales fluidly with its card.
//
// This matches CALLS, not text (the window-confirm.test.ts convention): the
// local name the module binds "qrcode" to is resolved from the import, so a
// rename cannot dodge the pin, and every generation site in the tree is
// covered — the VPN panel, Settings' two-step enrolment, Network's share
// codes, and the take-over's Wi-Fi codes (both the done-step effect and the
// confirmed reveal).

const here = dirname(fileURLToPath(import.meta.url));

function walk(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    return e.isDirectory() ? walk(p) : /\.tsx$/.test(e.name) && !e.name.includes(".test.") ? [p] : [];
  });
}

type Site = { file: string; line: number; width: number | null; margin: number | null; hasOptions: boolean };

const sites: Site[] = [];

for (const file of walk(here)) {
  const source = ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  // The local names this file binds the qrcode library to.
  const qrNames = new Set<string>();
  source.forEachChild((node) => {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier) && node.moduleSpecifier.text === "qrcode") {
      const clause = node.importClause;
      if (!clause) return;
      if (clause.name) qrNames.add(clause.name.text);
      if (clause.namedBindings) {
        if (ts.isNamespaceImport(clause.namedBindings)) qrNames.add(clause.namedBindings.name.text);
        else if (ts.isNamedImports(clause.namedBindings)) {
          for (const el of clause.namedBindings.elements) {
            if (el.propertyName && el.propertyName.text === "default" && el.name) qrNames.add(el.name.text);
          }
        }
      }
    }
  });
  if (qrNames.size === 0) continue;
  const visit = (node: ts.Node): void => {
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      ts.isIdentifier(node.expression.expression) &&
      qrNames.has(node.expression.expression.text) &&
      node.expression.name.text === "toDataURL"
    ) {
      let width: number | null = null;
      let margin: number | null = null;
      const options = node.arguments[1];
      const hasOptions = options !== undefined && ts.isObjectLiteralExpression(options);
      if (hasOptions) {
        for (const prop of (options as ts.ObjectLiteralExpression).properties) {
          if (!ts.isPropertyAssignment(prop) || !ts.isIdentifier(prop.name)) continue;
          if (prop.name.text === "width" && ts.isNumericLiteral(prop.initializer)) width = Number(prop.initializer.text);
          if (prop.name.text === "margin" && ts.isNumericLiteral(prop.initializer)) margin = Number(prop.initializer.text);
        }
      }
      sites.push({
        file,
        line: source.getLineAndCharacterOfPosition(node.getStart()).line + 1,
        width,
        margin,
        hasOptions,
      });
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
}

test("every QR is generated at 512 px with margin 2, never at the library default", () => {
  expect(sites.length, "the tree still contains QR generation sites to pin").toBeGreaterThanOrEqual(4);
  const offenders = sites.filter((s) => !s.hasOptions || s.width === null || s.width < 512 || s.margin !== 2);
  const lines = offenders.map((s) => {
    const key = `${relative(here, s.file).split("\\").join("/")}:${s.line}`;
    if (!s.hasOptions) return `  ${key} — no options object (library default scale)`;
    return `  ${key} — width ${s.width ?? "?"}px, margin ${s.margin ?? "?"} (want width ≥ 512, margin 2)`;
  });
  expect(lines, `${offenders.length} QR drawn below 512 px — a non-integer downscale smears module edges`).toEqual([]);
});

test("the sheet sizes QR images: fluid width, auto height, through the .aw-qr class", () => {
  const hearth = readFileSync(join(here, "components", "hearth.css"), "utf8");
  const rule = hearth.match(/(?:^|\n)\.aw-qr\s*\{([^}]*)\}/);
  expect(rule, "no .aw-qr rule in hearth.css").not.toBeNull();
  expect(rule![1]).toMatch(/width:\s*min\(100%,\s*16rem\)/);
  expect(rule![1]).toMatch(/height:\s*auto/);
});
