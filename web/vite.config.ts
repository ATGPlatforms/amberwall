/// <reference types="vitest/config" />
import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import { VitePWA } from "vite-plugin-pwa";

import { manifest } from "./src/manifest";

// thirdPartyList records the packages whose files went into the bundle as
// dist/third-party.json, for `make notices` (docs spec DL8). Package names
// only: the file is embedded and served with the UI, which is harmless.
function thirdPartyList(): Plugin {
  return {
    name: "amberwall-third-party-list",
    generateBundle(_options, bundle) {
      const names = new Set<string>();
      for (const fileName of Object.keys(bundle)) {
        const chunk = bundle[fileName];
        if (chunk.type !== "chunk") continue;
        for (const id of chunk.moduleIds) {
          const m = /\/node_modules\/((?:@[^/]+\/)?[^/]+)/.exec(id);
          if (m) names.add(m[1]);
        }
      }
      this.emitFile({ type: "asset", fileName: "third-party.json", source: JSON.stringify([...names].sort(), null, 2) + "\n" });
    },
  };
}

export default defineConfig({
  plugins: [
    thirdPartyList(),
    react(),
    VitePWA({
      registerType: "autoUpdate",
      manifest,
      workbox: {
        // The font is in public/ and must be precached: an offline app whose
        // font is not in the service worker falls back to system-ui exactly
        // when it is offline — the one condition self-hosting exists for.
        // (The plugin's default glob is **/*.{js,css,html}, which misses it.)
        globPatterns: ["**/*.{js,css,html,woff2}"],
        // The app shell works offline; API calls are never cached.
        navigateFallbackDenylist: [/^\/api/, /^\/healthz/],
        runtimeCaching: [],
      },
    }),
  ],
  server: {
    proxy: {
      "/api": { target: "https://localhost:8443", secure: false },
      "/healthz": { target: "https://localhost:8443", secure: false },
    },
  },
  // Playwright probes http://127.0.0.1:4173. Binding "localhost" is not enough:
  // on hosts where localhost resolves to ::1 first (GitHub Ubuntu runners),
  // Node listens on IPv6 only and the IPv4 probe times out after 180 s.
  preview: { host: "127.0.0.1", port: 4173, strictPort: true },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["src/setupTests.ts"],
    include: ["src/**/*.test.tsx", "src/**/*.test.ts"],
  },
});
