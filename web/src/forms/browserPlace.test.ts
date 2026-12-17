import { readFileSync } from "node:fs";
import { join } from "node:path";
import { onTestFinished, vi } from "vitest";
import { REGION_COUNTRIES, browserCountry } from "./browserPlace";

// The router's own countries, as internal/intent's list holds them.
const routerCountries = readFileSync(
  join(process.cwd(), "../internal/intent/lists/routeros-7.24.1-wifi-countries.txt"), "utf8",
).split("\n").filter((line) => line !== "");

// inBrowser gives this browser its languages, in order, and, when names is
// given, the English region names its Intl.DisplayNames answers with instead
// of Node's (nothing for a code names lacks). Both go back when the test
// finishes.
function inBrowser(languages: string[], names?: Record<string, string>) {
  const tags = vi.spyOn(navigator, "languages", "get").mockReturnValue(languages);
  onTestFinished(() => tags.mockRestore());
  if (names) {
    const of = vi.spyOn(Intl.DisplayNames.prototype, "of").mockImplementation((code: string) => names[code]);
    onTestFinished(() => of.mockRestore());
  }
}

// Chromium 151's English names for two regions, where Node's differ: Node
// says "Macao SAR China" and "Falkland Islands".
const CHROMIUM: Record<string, string> = { MO: "Macao", FK: "Falkland Islands (Islas Malvinas)" };
const NO_NAMES: Record<string, string> = {};

// The country is looked up by the region's code, so what the browser calls
// the region never matters, and a browser that names none still gets one.
test.each([
  { why: "Macau, which Chromium calls Macao", languages: ["en-MO"], names: CHROMIUM, want: "Macau" },
  { why: "the Falkland Islands, which Chromium calls by their Spanish name too", languages: ["en-FK"],
    names: CHROMIUM, want: "Falkland Islands" },
  { why: "a browser that names no region", languages: ["en-GB"], names: NO_NAMES, want: "United Kingdom" },
  { why: "the first tag with a region", languages: ["fr", "en-GB", "fr-FR"], want: "United Kingdom" },
  { why: "no tag with a region", languages: ["fr"], want: "" },
  { why: "a country the router spells its own way", languages: ["cs-CZ"], want: "Czech" },
  { why: "a region that is no country", languages: ["es-419"], want: "" },
  { why: "a region after a script", languages: ["zh-Hant-TW"], want: "Taiwan" },
])("browserCountry: $why", ({ languages, names, want }) => {
  inBrowser(languages, names);
  expect(browserCountry(routerCountries)).toBe(want);
});

test("browserCountry offers no country the list it is given lacks", () => {
  inBrowser(["en-GB"]);
  expect(browserCountry(routerCountries.filter((c) => c !== "United Kingdom"))).toBe("");
});

// The codes whose country the router spells differently from Node's English
// name for it, each one reviewed by hand. Every other value is Node's name,
// so a code paired with the wrong country (MC with Macau) fails below.
const RESPELT = "AC AG AX BA BL BN CF CI CZ HK HM KN LC MF MM MO PM RE SH SJ ST TA TC TR TT UM VA VC VI VN WF";

// A key the browser can never report is never looked up, and a value the
// router's list lacks would be offered and refused. So every key is a code
// Intl.Locale keeps as it is (it replaces UK with GB before any lookup),
// every value is on the list, and every country on the list is reached
// except the four that are no region's: Superchannel and two regional
// settings, which the wizard's list leaves out, and the Netherlands Antilles,
// which is no longer a country. Curaçao and Sint Maarten get no guess at it.
test("the region table spells every region's country the router's way, and reaches the whole list", () => {
  const codes = Object.keys(REGION_COUNTRIES);
  expect(codes).toHaveLength(197);
  for (const code of codes) {
    expect(code).toMatch(/^[A-Z]{2}$/);
    expect(new Intl.Locale("en-" + code).region, code).toBe(code);
    expect(routerCountries, `the router's list has no "${REGION_COUNTRIES[code]}"`).toContain(REGION_COUNTRIES[code]);
  }
  const reached = new Set(Object.values(REGION_COUNTRIES));
  expect(routerCountries.filter((c) => !reached.has(c))).toEqual([
    "ETSI 5.5-5.7 Outdoor", "Netherlands Antilles", "Superchannel", "UK 5.8 fixed",
  ]);
  const names = new Intl.DisplayNames(["en"], { type: "region", fallback: "none" });
  expect(codes.filter((code) => REGION_COUNTRIES[code] !== names.of(code)).sort()).toEqual(RESPELT.split(" "));
});
