import { defineConfig, minimal2023Preset } from "@vite-pwa/assets-generator/config";

// The PWA's PNG icons (docs spec DL7), regenerated with `npm run icons` and
// committed: no build and no CI job runs the tool. The minimal-2023 preset
// makes the 64/192/512 PNGs, a maskable 512, the 180 apple-touch icon and a
// favicon.ico. The maskable and apple icons are flooded with the icon's own
// background colour — as drawn (web/public/icon.svg) the glyph's bottom
// corners sit outside the maskable safe zone, so they are shrunk into it by
// the safe-zone padding (the resolver defaults the maskable and apple
// padding to 0.3; it is spelled out here so the value that keeps the whole
// glyph inside the safe zone is visible in the file).
export default defineConfig({
  preset: {
    ...minimal2023Preset,
    maskable: {
      sizes: [512],
      padding: 0.3,
      resizeOptions: { fit: "contain", background: { r: 21, g: 18, b: 15, alpha: 1 } },
    },
    apple: {
      sizes: [180],
      resizeOptions: { fit: "contain", background: { r: 21, g: 18, b: 15, alpha: 1 } },
    },
  },
  images: ["public/icon.svg"],
});
