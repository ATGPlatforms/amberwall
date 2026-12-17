import { useEffect, useState } from "react";

// The footer's links (docs spec DL2, ⚑4): a final release's tag holds its
// own sources; an RC's or a development build's tag never reaches the public
// repository, so everything but a final version links to the front page.
export function footerLinks(version: string | null): { licence: string; source: string } {
  const repo = "https://github.com/ATGPlatforms/amberwall";
  if (version && /^\d+\.\d+\.\d+$/.test(version)) {
    return { licence: `${repo}/blob/v${version}/LICENSE`, source: `${repo}/tree/v${version}` };
  }
  return { licence: `${repo}/blob/main/LICENSE`, source: repo };
}

// The footer on every screen (docs spec DL2): the household always can see
// which version runs and where its source is — AGPL §13's offer, made good.
// The version comes from /healthz, fetched once per page load (⚑5). While it
// is unknown, or when the fetch fails, the footer simply names no version:
// that covers can't-reach, a dev server without a backend, and a preview
// without a mock. A failure never shows an error and never writes to the
// console, and a page unmounted before the answer arrives is never updated.
export function Footer() {
  const [version, setVersion] = useState<string | null>(null);
  useEffect(() => {
    let alive = true;
    fetch("/healthz")
      .then((r) => (r.ok ? r.json() : null))
      .then((body: unknown) => {
        if (alive && body && typeof body === "object" && "version" in body && typeof body.version === "string") {
          setVersion(body.version);
        }
      })
      .catch(() => {
        // The footer works without a version; there is nothing to say.
      });
    return () => {
      alive = false;
    };
  }, []);
  const links = footerLinks(version);
  return (
    <footer className="aw-footer">
      <p>
        Amberwall{version ? ` ${version}` : ""} ·{" "}
        <a href={links.licence}>Free software under the AGPL</a> · <a href={links.source}>Source code</a>
      </p>
    </footer>
  );
}
