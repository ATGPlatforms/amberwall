// The PWA manifest, in its own module so the icons test can read it (docs
// spec DL7): the SVG stays, and the generated PNGs join it — the 64/192/512
// icons, plus the maskable 512 with its own purpose.
import type { ManifestOptions } from "vite-plugin-pwa";

// satisfies keeps the literal's own types for the icons test, while checking
// the object really is a manifest the plugin will take (Partial, at the call
// site: the plugin fills name and description from package.json when
// missing).
export const manifest = {
  name: "Amberwall",
  short_name: "Amberwall",
  description: "Your router, watched.",
  theme_color: "#15120F",
  background_color: "#15120F",
  display: "standalone",
  icons: [
    { src: "/icon.svg", sizes: "any", type: "image/svg+xml", purpose: "any" },
    { src: "/pwa-64x64.png", sizes: "64x64", type: "image/png", purpose: "any" },
    { src: "/pwa-192x192.png", sizes: "192x192", type: "image/png", purpose: "any" },
    { src: "/pwa-512x512.png", sizes: "512x512", type: "image/png", purpose: "any" },
    { src: "/maskable-icon-512x512.png", sizes: "512x512", type: "image/png", purpose: "maskable" },
  ],
} satisfies Partial<ManifestOptions>;
