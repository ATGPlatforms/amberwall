import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test } from "vitest";
import { manifest } from "./manifest";

// The generated icons and the manifest that lists them (docs spec DL7):
// every icon the manifest names exists under web/public, and each PNG's
// header says its own width and height match the sizes it is listed under.
// The index.html links point at files that exist too. The manifest's five
// icons are pinned exactly — the SVG, the 64/192/512 PNGs (Android's install
// banner needs the 512) and the maskable 512 — so no entry can quietly go.
const publicDir = join(__dirname, "..", "public");

function pngSize(file: string): { width: number; height: number } {
  const b = readFileSync(file);
  // A PNG starts with the signature then IHDR: width and height are the
  // first two 4-byte big-endian words after the 16-byte header.
  expect(b.subarray(0, 8).toString("hex")).toBe("89504e470d0a1a0a");
  return { width: b.readUInt32BE(16), height: b.readUInt32BE(20) };
}

test("every manifest icon exists, and each PNG's header matches its sizes", () => {
  // V-c2: the pin includes each icon's type, so a typo such as image/pnq
  // fails here outright — before, the loop below skipped entries whose type
  // was not image/png, and a mistyped icon passed every check while browsers
  // skipped it.
  expect(manifest.icons.map((i) => [i.src, i.sizes, i.type, i.purpose])).toEqual([
    ["/icon.svg", "any", "image/svg+xml", "any"],
    ["/pwa-64x64.png", "64x64", "image/png", "any"],
    ["/pwa-192x192.png", "192x192", "image/png", "any"],
    ["/pwa-512x512.png", "512x512", "image/png", "any"],
    ["/maskable-icon-512x512.png", "512x512", "image/png", "maskable"],
  ]);
  for (const icon of manifest.icons) {
    const file = join(publicDir, icon.src.replace(/^\//, ""));
    if (!existsSync(file)) {
      throw new Error(`the manifest lists ${icon.src}, which is not in web/public`);
    }
    if (icon.type !== "image/png") continue;
    const { width, height } = pngSize(file);
    const [w, h] = (icon.sizes ?? "").split("x").map(Number);
    if (width !== w || height !== h) {
      throw new Error(`${icon.src} is ${width}x${height}, listed as ${icon.sizes}`);
    }
  }
});

test("the maskable 512 is listed with its own purpose", () => {
  const maskable = manifest.icons.find((i) => i.purpose === "maskable");
  expect(maskable?.src).toBe("/maskable-icon-512x512.png");
  expect(maskable?.sizes).toBe("512x512");
});

test("index.html's icon links point at files that exist", () => {
  const html = readFileSync(join(publicDir, "..", "index.html"), "utf8");
  const links = [...html.matchAll(/<link rel="(icon|apple-touch-icon)" href="([^"]+)"[^>]*>/g)];
  expect(links.length).toBeGreaterThanOrEqual(3);
  for (const [, rel, href] of links) {
    expect(rel).toBeTruthy();
    if (!existsSync(join(publicDir, href.replace(/^\//, "")))) {
      throw new Error(`index.html links ${href}, which is not in web/public`);
    }
  }
});
