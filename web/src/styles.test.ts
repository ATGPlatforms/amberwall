import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

// vitest stubs CSS imports (css: false), `?raw` included — the import path
// returns "" for both fixed and unfixed code, so it cannot discriminate.
// Reading the stylesheet directly does.
const css = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "styles.css"), "utf8");

// B6: a class a component names but no CSS selector matches fails silently —
// no error, no warning, just unstyled text. `.warn` reached four call sites
// that way (Protect twice, Maintain, Rules), and nothing in the build ever
// noticed. So this pins the rule itself: deleting the `.warn` rule must fail
// here. The bare-selector anchor (`(^|\n)\.warn`, never `.dot.warn`) is the
// point — `.dot.warn` cannot style a bare `<p className="warn">`, which is
// exactly how the four sentences shipped unstyled.
test("the warn class the screens use has a rule that can match it", () => {
  expect(css).toMatch(/(^|\n)\.warn\s*\{[^}]*var\(--warn\)/);
});

// Fix wave, finding 7 (a): the property is the point. A plausible wrong
// implementation is `.warn { background: var(--warn) }` — an amber block
// behind body text, badly under contrast — and the assertion above cannot
// tell it from the right one, because it never names the property.
test("the warn rule styles the text colour, not a background block", () => {
  expect(css).toMatch(/(^|\n)\.warn\s*\{[^}]*color:\s*var\(--warn\)/);
});

// The font is committed and served from the router: an offline-first PWA that
// fetched a font at run time would break with the internet down and would
// tell a third party the household opened the app (spec §3). The @font-face
// must therefore name the shipped file, and must not name a CDN.
test("the font face names the self-hosted figtree file, not a CDN", () => {
  expect(css).toMatch(/@font-face\s*\{[^}]*url\('\/fonts\/figtree\.woff2'\)/);
  expect(css).not.toMatch(/@font-face\s*\{[^}]*https?:\/\//);
});

// F10: without `color-scheme: dark`, ~30 native controls (checkboxes, radios,
// selects, date and time pickers) render in light chrome on a dark app. One
// declaration fixes all of them; the UA stylesheet does the rest.
test("the app declares a dark colour scheme for its native controls", () => {
  expect(css).toMatch(/(^|\n):root\s*\{[^}]*color-scheme:\s*dark/);
});

// Hearth (spec §2): the surfaces move from slate to warm brown-black. Only
// values change — every token name is kept, and renaming them would touch
// every reference on 14 screens for no behavioural gain.
test("the page background is the Hearth surface, not the old slate", () => {
  expect(css).toMatch(/--bg:\s*#15120F/);
  expect(css).not.toMatch(/--bg:\s*#0f172a/);
});

// The window around the app must be the app's colour. index.html's
// theme-color meta paints the Android status bar and the surrounding chrome
// on iOS; the manifest's background_color is the splash screen — the first
// thing a household sees, before a single pixel of the app renders. Both
// kept the old slate after the palette moved under them (task 1 review),
// which reads as a broken frame around a warm app. Both files are read from
// disk, like the stylesheet: the bundler inlines neither into the JS the
// tests see, and dist/manifest.webmanifest is a build artifact (gitignored,
// absent until `make web`), so the manifest is asserted via its own source,
// manifest.ts.
const indexHtml = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "index.html"), "utf8");
const manifestSrc = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "manifest.ts"), "utf8");

// §4.2: without viewport-fit=cover the browser letterboxes the page inside
// the display's safe area and every env(safe-area-inset-*) term in the shell
// resolves to 0px — the tab bar sits under the home indicator exactly as it
// did before the redesign, and nothing fails visibly anywhere but a real
// notched phone. So the one line the whole safe-area treatment depends on
// is asserted from disk, like the stylesheet above.
test("the viewport asks the browser for the screen's real insets", () => {
  expect(indexHtml).toMatch(/name="viewport"\s+content="[^"]*viewport-fit=cover/);
});

test("the window around the app is the same colour as the app", () => {
  expect(indexHtml).toMatch(/name="theme-color"\s+content="#15120F"/);
  expect(manifestSrc).toMatch(/theme_color:\s*"#15120F"/);
  expect(manifestSrc).toMatch(/background_color:\s*"#15120F"/);
  expect(indexHtml).not.toMatch(/#0f172a/);
  expect(manifestSrc).not.toMatch(/#0f172a/);
});

// The app's own mark: icon.svg is the favicon, and the source the generated
// icons in web/public are made from (`npm run icons`) — the manifest lists
// it too, sizes any, for browsers that take an SVG icon, while the
// home-screen tile itself is the generated maskable/apple PNG. It
// self-paints its rounded-square background, and that background kept the
// old slate after the palette moved under it (task 1 review, round 2). The
// new value is asserted present, not just the old absent: deleting the
// background entirely must not read as fixed.
const iconSvg = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "public", "icon.svg"), "utf8");

test("the app mark's own background is on the app's palette", () => {
  expect(iconSvg).toMatch(/fill="#15120F"/);
  expect(iconSvg).not.toMatch(/#0f172a/);
});

// DL7: the six generated icon files are committed, and nothing in CI runs
// the generator, so an icon.svg edit would otherwise quietly ship stale
// PNGs and favicons. `npm run icons` regenerates byte-identically from this
// source, so the pin is cheap to keep honest: change the SVG, run the tool,
// commit the PNGs and this pin together.
test("icon.svg is the committed icons' source, pinned by sha256", () => {
  expect(createHash("sha256").update(iconSvg).digest("hex"), "icon.svg changed: run npm run icons and commit the PNGs").toBe(
    "4f33302353f7970c96ce7a6f51c2060ae946cab94c43539d1908dfef645c119f",
  );
});

// F4, made structural (Wave B3 §1): ONE global :focus-visible rule carries
// the library's ring — 2px solid var(--warn), offset 2px — for every
// element on the page, including all the ones outside the library (the
// form fields, the summaries, the links in prose). The polish brief found
// the UA default invisible in Safari on a blue button; a ring drawn per
// component leaves every element without a copy ringless, so the rule is
// the single source and the library's per-component copies are gone.
test("one global focus-visible rule carries the ring everywhere (F4)", () => {
  // Ruling R-D-2 (Wave D): the ring takes --text — on the amber tray the old
  // --warn ring sat beside amber actions at the most consequential moment
  // (that surface measured 7.08:1, the weakest the ring had); --text is
  // 14.35:1 on --card and 16.04:1 on --bg.
  expect(css).toMatch(/(^|\n):focus-visible\s*\{[^}]*outline:\s*2px solid var\(--text\)/);
  expect(css).toMatch(/(^|\n):focus-visible\s*\{[^}]*outline-offset:\s*2px/);
});

// Item 18 (Wave B3 §4, Wave A's A1): iOS Safari zooms the page when a field
// under 16 px takes focus, and the installed PWA has no address bar to
// recover with. Every form control computes at 16 px through ONE rule — the
// legacy controls rule says `font: inherit`, which handed every wrapped
// field its parent's 13.6px. The textarea's private 16 px is folded in here;
// body copy is untouched, and the checkbox/radio box keeps its own explicit
// size below.
test("every form control renders at 16 px — the rule, not the instances", () => {
  expect(css).toMatch(/(^|\n)input, select, textarea\s*\{[^}]*font-size:\s*16px/);
  // The textarea no longer carries its own private 16 px: the one rule is
  // the single source, exactly as the focus ring is.
  expect(css).not.toMatch(/(^|\n)textarea\s*\{[^}]*font-size/);
});

// §7's floor for every disclosure (Wave B3 §5, M1): ONE sheet rule carries
// every <summary> — the take-over wizard's two drew at 19 px with no rule
// at all, and Diff's private rule was the only one. The caret Wave A drew
// for .aw-diff-raw is generalised with it: display:flex suppresses the UA's
// own marker, and the sheet draws its own from currentColor.
test("every summary meets the 44 px floor through one sheet rule, caret and all", () => {
  expect(css).toMatch(/(^|\n)summary\s*\{[^}]*display:\s*flex[^}]*min-height:\s*2\.75rem/);
  expect(css).toMatch(/(^|\n)summary::before\s*\{[^}]*border-left:\s*6px solid currentColor/);
  expect(css).toMatch(/(^|\n)details\[open\] > summary::before\s*\{[^}]*transform:\s*rotate\(90deg\)/);
  // Diff's private copy is gone with the generalisation.
  expect(css).not.toMatch(/\.aw-diff-raw summary/);
});

// Wave D item 3: the unavailable look keys off aria-disabled for every
// control that can carry it — not buttons only, which left every in-flight
// checkbox (Protect's saves, Rules' per-rule On, Maintain's force box)
// reading fully available while its write ran.
test("every control that can carry aria-disabled reads unavailable (Ruling N, sheet-wide)", () => {
  for (const el of ["button", "input", "select", "textarea", "summary"]) {
    expect(css).toMatch(new RegExp(`(^|\\n)${el}\\[aria-disabled="true"\\]`));
  }
  expect(css).toMatch(/opacity:\s*0\.6/);
});

// Ruling R-D-1 (Wave D, revising Ruling O): fill versus outline still carries
// pressed-versus-unpressed and hue still never does — but a state may not
// outweigh an action. Ruling O's pressed pill filled with --text measured
// 16.04:1 on the page ground, the loudest object on /alerts, while the
// screen's real action (the library quiet Button, whose label sits on its
// --card-2 fill at 12.95:1, and whose primary sibling's amber fill is
// 7.41:1 on --card) was quieter. The pressed fill is var(--muted) now —
// 6.96:1 on --bg, 6.23:1 on --card, below both actions — with --bg ink
// (6.96:1 on the fill). The unpressed boundary is var(--muted) too: SC
// 1.4.11's 3:1 against the card, where Ruling O's --line boundary measured
// 1.29:1 on --card and 1.44:1 on --bg and failed on its own terms. The
// container only lays the row out — PauseCard's one-shot actions stopped
// being chips and took the library Button's look (R-D-1), so the chip
// class, not the .chips container, is what dresses a filter toggle. No
// min-width: it drew "All" as a 44×44 circle beside its 57–73 px siblings.
test("the chips carry pressed-versus-unpressed by fill versus outline, never hue (R-D-1)", () => {
  expect(css).toMatch(
    /(^|\n)\.chip\s*\{[^}]*font-size:\s*0\.90625rem[^}]*font-weight:\s*700[^}]*min-height:\s*2\.75rem[^}]*border-radius:\s*var\(--r-pill\)[^}]*background:\s*transparent[^}]*border:\s*1px solid var\(--muted\)[^}]*color:\s*var\(--text\)/,
  );
  // The pressed look is a fill change to --muted with --bg ink — quieter
  // than any action, never a hue.
  expect(css).toMatch(
    /(^|\n)\.chip\[aria-pressed="true"\]\s*\{[^}]*background:\s*var\(--muted\)[^}]*border-color:\s*var\(--muted\)[^}]*color:\s*var\(--bg\)/,
  );
  // The container lays the chips out; it dresses nothing, so a stray raw
  // button beside the chips cannot inherit the look. (Anchored: only a
  // selector line can start with ".chips ".)
  expect(css).toMatch(/(^|\n)\.chips\s*\{[^}]*display:\s*flex[^}]*flex-wrap:\s*wrap/);
  expect(css).not.toMatch(/(^|\n)\.chips\s+\w/);
  // "All" is a chip like its siblings, not a 44×44 circle: no min-width.
  expect(css).not.toMatch(/(^|\n)\.chip\s*\{[^}]*min-width/);
  // Never hue: none of the four semantic tones may dress a chip.
  expect(css).not.toMatch(/\.chip\b[^\n]*(--info|--ok|--bad|--warn)/);
});

// W1 (M5c spec §5.6): the tab bar's clearance is a root fact, and the root —
// the document's scroller — pads its scroll by the phone's fixed chrome, so
// Tab never leaves a focused control under the tab bar or the tray. The
// variable must be on :root itself: a custom property is only seen below
// where it is set, and the rule that reads it is on the root. The rule is
// scoped to a mounted tab bar, so the desktop and the gate screens, with
// nothing fixed over the page, pad nothing. The behaviour is pinned in a real
// browser (web/e2e/scroll-clearance.spec.ts); this pins the sheet's shape.
test("the root pads its scroll by the phone's fixed chrome, from one root variable (W1)", () => {
  expect(css).toMatch(/(^|\n):root\s*\{[^}]*--aw-tab-clearance:\s*calc\(5rem \+ env\(safe-area-inset-bottom, 0px\)\)/);
  expect(css).toMatch(
    /(^|\n):root:has\(\.aw-tabs\)\s*\{[^}]*scroll-padding-bottom:\s*calc\(var\(--aw-tab-clearance\)\s*\+\s*var\(--aw-tray-clearance,\s*0px\)\)/,
  );
});
