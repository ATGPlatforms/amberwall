import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

// vitest stubs CSS imports (css: false), so the sheet is asserted the way
// styles.test.ts asserts the stylesheet: read from disk, the artifact the
// browser actually consumes.
const hearth = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "hearth.css"), "utf8");
const styles = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "styles.css"), "utf8");
const stripped = hearth.replace(/\/\*[\s\S]*?\*\//g, "");

// The bare colour words someone actually types when reaching for a value —
// white and black cover nearly all of it; the rest cost one line each.
const COLOUR_WORDS = [
  "white", "black", "red", "green", "blue", "gray", "grey", "orange", "yellow",
  "purple", "pink", "brown", "silver", "gold", "cyan", "magenta", "navy",
  "teal", "olive", "maroon", "lime", "aqua", "fuchsia", "crimson", "indigo",
  "violet", "turquoise", "salmon", "coral", "beige", "ivory", "khaki", "plum",
];

// Every declaration value in the sheet that carries a bare colour word.
// Property-agnostic on purpose: `border: 1px solid white` and
// `box-shadow: 0 1px 2px black` are the same mistake as `color: white`,
// and the next property someone invents should not reopen the hole.
const bareColourValues = (css: string): string[] => {
  const plain = css.replace(/\/\*[\s\S]*?\*\//g, "");
  const declarations = plain.match(/[^;{}]+:[^;{}]+/g) ?? [];
  return declarations.filter((d) => {
    const value = d.slice(d.indexOf(":") + 1);
    return COLOUR_WORDS.some((w) => new RegExp(`\\b${w}\\b`).test(value));
  });
};

// Selectors of every rule in a sheet, at-rule preludes (@media, @supports)
// dropped: a prelude is a condition, not a selector, and Task 5's desktop
// breakpoint puts real rules inside media queries. The rules nested inside
// them must still be checked — a non-namespaced rule hiding behind a
// @media is exactly as colliding as one at the top level.
//
// @keyframes blocks go entirely: a keyframe's steps (`from`, `to`, or a
// percentage) are keyframe selectors of their own kind, never page rules,
// and cannot collide with anything — the Drawer's slide (§4.3) is the first
// block in this sheet. Left in, `from`/`to` would read as unnamespaced page
// selectors and fail the namespace check below for nothing.
const selectorsOf = (css: string): string[] =>
  (
    css
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/@keyframes[^{]+\{(?:[^{}]*\{[^}]*\})+[^{}]*\}/g, "")
      .replace(/@[^{}]+\{/g, "{")
      .match(/[^{}]+(?=\{)/g) ?? []
  )
    .map((s) => s.trim())
    // A prelude's replacement leaves the whitespace that sat between it and
    // the previous rule — dead text before a `{`, never a selector. The
    // reduced-motion guard on the Drawer is this sheet's first @media, which
    // is why this only surfaced now.
    .filter((s) => s !== "");

test("the component sheet carries no colour literal — every colour is a token", () => {
  // Hex, rgb()/rgba() and hsl()/hsla() are caught file-wide, comments
  // included in spirit — stripped here, since the prose may cite values.
  expect(stripped).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);
  expect(stripped).not.toMatch(/\brgba?\(/);
  expect(stripped).not.toMatch(/\bhsla?\(/);
  // And a named colour word is caught in ANY declaration value, not just
  // color/background: the same mistake without a `#`.
  expect(bareColourValues(hearth)).toEqual([]);
});

test("a bare colour word in any declaration is caught, not only color/background", () => {
  expect(bareColourValues(".x { border: 1px solid white; }")).toHaveLength(1);
  expect(bareColourValues(".x { box-shadow: 0 1px 2px black; }")).toHaveLength(1);
  expect(bareColourValues(".x { outline: 2px solid red; }")).toHaveLength(1);
  // the forms the sheet legitimately uses stay clean
  expect(bareColourValues(".x { color: var(--text); background: transparent; }")).toHaveLength(0);
  expect(bareColourValues(".x { box-shadow: inset 0 0 0 1.5px color-mix(in srgb, var(--warn) 45%, transparent); }")).toHaveLength(0);
});

test("every rule in the component sheet is namespaced under .aw-", () => {
  // The legacy global sheet styles whole elements (`button`, `.card`, `.row`)
  // that unmigrated screens still use. Nothing here may reach one of those
  // elements, and nothing there may outrank a rule here: every selector in
  // this sheet starts with .aw- (specificity 0,1,0), which the legacy bare
  // element selectors (0,0,1) can never beat regardless of file order.
  const selectors = selectorsOf(hearth);
  expect(selectors.length).toBeGreaterThan(0);
  for (const sel of selectors) {
    for (const part of sel.split(",")) {
      expect(part.trim(), `selector "${part.trim()}" is not namespaced`).toMatch(/^\.aw-/);
    }
  }
});

test("a rule nested in a media query is checked; its prelude is not a selector", () => {
  // Task 5 adds the desktop breakpoint (spec §11.5). The extraction must
  // skip the @media prelude — it is a condition, not a selector — while
  // still checking what is nested inside it.
  const fixture = "@media (min-width: 600px) {\n  .aw-grid { display: grid; }\n}\n";
  expect(selectorsOf(fixture)).toEqual([".aw-grid"]);
});

test("a legacy rule hiding inside a media query is still caught", () => {
  const fixture = "@media (min-width: 600px) {\n  .legacy-btn { color: white; }\n}\n";
  const selectors = selectorsOf(fixture);
  expect(selectors).toEqual([".legacy-btn"]);
  expect(selectors[0]).not.toMatch(/^\.aw-/);
});

// The Drawer's slide (§4.3) is the sheet's first @keyframes block: its steps
// are keyframe selectors, not page selectors, so they must not reach the
// namespace check — while a real page rule after the block still does.
test("a keyframe's steps are not selectors, but the rule after the block is", () => {
  const fixture = "@keyframes aw-slide { from { transform: none; } to { transform: none; } }\n.aw-thing { color: var(--text); }\n";
  expect(selectorsOf(fixture)).toEqual([".aw-thing"]);
});

// --warn-ink is the primary button's ink: 8.25:1 on --warn, where white is
// 2.25:1 (spec §2). It lives in :root with the other tokens so the sheet
// below never has to name a hex.
test("the ink for warn fills is a token in :root, the near-black the spec computed", () => {
  expect(styles).toMatch(/--warn-ink:\s*#1A1200/);
});

// Spec §7: 44 px on EVERY interactive element — and the floor has no
// exceptions. Its one former exception (a 34 px row-action size "behind
// the row's 56 px") died in fix round 1: the premise was false. A plain
// Row is a div with no click handler and no role, so the ~10 px above and
// below a centred 34 px button belonged to nothing anyone can press — the
// button's real hit box was 34 px. The rule is gone from the sheet, and
// this pin is aimed at the mechanism rather than the instance: no rule may
// set an .aw-btn's min-height below the floor through ANY selector, so the
// exception cannot come back under a different name. The TS side enforces
// the same from the other direction — Button has no size prop to pass.
test("no rule sets an .aw-btn's min-height below the 44 px floor", () => {
  const rules = (stripped.match(/(^|\n)([^{}@\n][^{}]*)\{([^}]*)/g) ?? []).map((m) => {
    const [, , selector, body] = m.match(/(^|\n)([^{}@\n][^{}]*)\{([^}]*)/)!;
    return { selector: selector.trim(), body };
  });
  expect(rules.length).toBeGreaterThan(0);
  const offenders = rules
    .filter((r) => r.selector.includes(".aw-btn"))
    .filter((r) => {
      const m = r.body.match(/min-height:\s*(\d+(?:\.\d+)?)px/);
      return m !== null && Number.parseFloat(m[1]) < 44;
    });
  expect(offenders).toEqual([]);
});

// F14a: the search box's full width is the sheet's, not a screen's inline
// style — the same mistake F14b records lived one line below the same box.
// The field keeps the legacy input rule's theming; the sheet only owns the
// geometry.
test("the input field takes its column's width", () => {
  expect(stripped).toMatch(/\.aw-input\s*\{[^}]*display:\s*block/);
  expect(stripped).toMatch(/\.aw-input\s*\{[^}]*width:\s*100%/);
});

// The reduced-motion guard is structural, not an instance: EVERY selector
// the sheet animates must also appear in the prefers-reduced-motion block,
// so the next animation someone adds fails this test instead of silently
// shipping motion to a household that asked for none. Found by Fix round 2
// (the ConfirmDialog's scrim faded on while the drawer's motion was
// suppressed — mechanically identical surfaces, one guarded and one not);
// the guard now makes that class impossible rather than fixing the case.
test("every animation the sheet declares is suppressed under prefers-reduced-motion", () => {
  const guard = stripped.match(/@media \(prefers-reduced-motion: reduce\)\s*\{([\s\S]*?)\n\}/);
  expect(guard).not.toBeNull();
  // The guarded selector list, flattened to individual names — the block
  // writes its selectors comma-separated across lines.
  const guarded = new Set(
    (guard![1].match(/[^{}]+(?=\{)/g) ?? [])
      .flatMap((s) => s.trim().split(/\s*,\s*/)),
  );
  expect(guarded.size).toBeGreaterThan(0);
  // Everything ELSE the sheet declares, with the guard block removed so its
  // own `animation: none` cannot read as a carrier.
  const outside = stripped.replace(guard![0], "");
  const carriers = (outside.match(/(^|\n)([^{}@\n][^{}]*)\{([^}]*)/g) ?? [])
    .map((m) => {
      const [, , selector, body] = m.match(/(^|\n)([^{}@\n][^{}]*)\{([^}]*)/)!;
      return { selector: selector.trim(), body };
    })
    .filter((r) => /(^|[;{\s])animation:\s*\S/.test(r.body))
    .flatMap((r) => r.selector.split(/\s*,\s*/));
  expect(carriers.length).toBeGreaterThan(0);
  for (const selector of carriers) {
    expect(guarded).toContain(selector);
  }
});

// One rule's declarations, the way ConfirmDialog.test reads the sheet: a
// missing rule throws, which is the RED a not-yet-written rule earns.
const ruleFor = (selector: string) => {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const m = hearth.match(new RegExp(`(?:^|\\n)${escaped}\\s*\\{([^}]*)\\}`));
  if (!m) throw new Error(`no rule for ${selector} in hearth.css`);
  return m[1];
};

// F6 (Task 10), generalised in Wave A: the one-time config's wrap is no
// longer a block of its own — every pre and code in the legacy sheet wraps
// inside its own box (pre-wrap keeps real line breaks, overflow-wrap breaks
// the base64/fingerprint/export tokens no width could hold), so the page
// never scrolls sideways for any of them. jsdom cannot measure scrollWidth,
// so the sheet is the pin here and the real measurements live in
// web/e2e/vpn.spec.ts and web/e2e/page-overflow.spec.ts at 320 px.
test("pre and code wrap inside their own box — the rule, not the instances", () => {
  const rule = styles.match(/(?:^|\n)pre, code\s*\{([^}]*)\}/);
  expect(rule, "the general pre, code wrap rule in styles.css").not.toBeNull();
  expect(rule![1]).toContain("white-space: pre-wrap");
  expect(rule![1]).toContain("overflow-wrap: anywhere");
  // The well keeps its own box (ground and radius); it no longer needs its
  // own wrap declarations.
  expect(ruleFor(".aw-qr-config")).toContain("background: var(--card-2)");
  expect(ruleFor(".aw-qr-config")).not.toContain("white-space");
});

// §7's F13 (Task 10): a row's two destructive actions are ONE group at the
// sheet's 12 px rhythm — never the ~4 px a bare whitespace node leaves
// between two inline buttons, which is the spacing F13 condemns — and the
// group wraps as one slot with the row.
test("a row's two actions sit in one group at the sheet's rhythm", () => {
  const css = ruleFor(".aw-row-actions");
  expect(css).toContain("gap: 12px");
  expect(css).toContain("flex-wrap: wrap");
  // And the slot that carries them can never exceed the line it sits on —
  // a slot wider than its own row scrolled a 320 px viewport sideways by
  // 2 px on every LookupRows screen (Wave A).
  expect(ruleFor(".aw-row-action")).toContain("max-width: 100%");
});

// F4, made structural (Wave B3 §1): the ring is ONE global rule's job
// (styles.css :focus-visible). Per-component copies here drew the ring only
// for the elements that had one, leaving every element outside the library
// on the UA default — invisible in Safari on a blue button. The sheet keeps
// exactly one :focus-visible rule of its own: the tab bar's inset, the one
// genuine difference (a positive offset would clip on the bar's corners).
test("the focus ring lives in the global rule; the sheet keeps only the tab bar's inset", () => {
  const focusSelectors = selectorsOf(hearth).filter((s) => s.includes(":focus-visible"));
  expect(focusSelectors).toEqual([".aw-tab:focus-visible"]);
  // Ruling R-D-2 (Wave D): the ring's token is --text, in the sheet's copy
  // as in the global rule.
  expect(ruleFor(".aw-tab:focus-visible")).toMatch(/outline:\s*2px solid var\(--text\)/);
  expect(ruleFor(".aw-tab:focus-visible")).toMatch(/outline-offset:\s*-2px/);
});

// Ruling R-D-1 (Wave D): an unavailable control's label keeps real margin
// above the AA bar. Ruling N's look drew the in-flight label at opacity 0.5,
// which measures 4.57:1 on --card — 0.07 above the 4.5 bar, a pass by a
// rounding error. At 0.6 the label measures 5.99:1: real margin, still
// plainly unavailable.
test("an unavailable control's label keeps real margin above the AA bar (R-D-1)", () => {
  const rule = ruleFor('.aw-btn[aria-disabled="true"], .aw-iconbtn[aria-disabled="true"]');
  expect(rule).toContain("opacity: 0.6");
  expect(rule).not.toContain("opacity: 0.5");
});

// Finding 38 (bench 2026-09-27, R-38/39): SC 1.4.11 asks 3:1 of the edge that
// shows where a control is, against every surface it sits on: the card, the
// page and the raised surface (--card-2). A quiet button's own fill is 1.11:1
// on a card, so its edge is the only thing that shows the button, and a text
// box is drawn the same way. --line measured 1.29:1 on a card; --muted is
// R-D-1's precedent for the chips. The ratios are WCAG's, worked from the
// :root tokens with the same arithmetic as web/e2e/chips.spec.ts.
const tokens: Record<string, string> = Object.fromEntries(
  [...styles.matchAll(/--([a-z0-9-]+):\s*(#[0-9A-Fa-f]{6})\b/g)].map((m) => [m[1], m[2]]),
);
const SURFACES = ["card", "bg", "card-2"];
const rgbOf = (hex: string): number[] => [1, 3, 5].map((i) => Number.parseInt(hex.slice(i, i + 2), 16));
const luminance = (c: number[]): number => {
  const [r, g, b] = c.map((v) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};
const contrast = (a: number[], b: number[]): number => {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
};
// The token a rule's 1px solid border names: a border that names no token
// throws, which is the red a literal colour earns here too.
const borderToken = (declarations: string): string => {
  const m = declarations.match(/border:\s*1px solid var\(--([a-z0-9-]+)\)/);
  if (!m) throw new Error(`no 1px solid var(--token) border in: ${declarations}`);
  return m[1];
};

test("the :root tokens the ratios below are worked from are all read", () => {
  for (const name of [...SURFACES, "line", "muted", "warn"]) {
    expect(tokens[name], `--${name} in :root`).toMatch(/^#[0-9A-Fa-f]{6}$/);
  }
});

test("a quiet button's edge clears 3:1 on every surface it sits on (finding 38)", () => {
  const edge = borderToken(ruleFor(".aw-btn-quiet"));
  for (const s of SURFACES) {
    expect(contrast(rgbOf(tokens[edge]), rgbOf(tokens[s])), `--${edge} on --${s}`).toBeGreaterThanOrEqual(3);
  }
});

test("a text box's border clears 3:1 on every surface it sits on (finding 38)", () => {
  const rule = styles.match(/(?:^|\n)input, select, button, textarea\s*\{([^}]*)\}/);
  expect(rule, "the legacy controls rule in styles.css").not.toBeNull();
  const edge = borderToken(rule![1]);
  for (const s of SURFACES) {
    expect(contrast(rgbOf(tokens[edge]), rgbOf(tokens[s])), `--${edge} on --${s}`).toBeGreaterThanOrEqual(3);
  }
});

// The outline button's ring is --warn mixed with transparent, so what the eye
// sees is that share of --warn over the surface beneath. At 45% it measured
// 2.57:1 on a card.
test("the outline button's ring clears 3:1 on every surface it sits on (finding 38)", () => {
  const m = ruleFor(".aw-btn-outline").match(/color-mix\(in srgb, var\(--warn\) (\d+)%, transparent\)/);
  expect(m, "the ring is a share of --warn mixed with transparent").not.toBeNull();
  const share = Number(m![1]) / 100;
  for (const s of SURFACES) {
    const ground = rgbOf(tokens[s]);
    const ring = rgbOf(tokens.warn).map((w, i) => Math.round(share * w + (1 - share) * ground[i]));
    expect(contrast(ring, ground), `the ring at ${m![1]}% on --${s}`).toBeGreaterThanOrEqual(3);
  }
});
