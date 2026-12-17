import { useEffect, useRef, useState } from "react";
import QRCode from "qrcode";
import { Button } from "./Button";
import { Card } from "./Card";

// PeerQR is the one-time QR panel (spec §11, decision 2). The config text
// arrives as a prop — the screen's only copy of it, held in component state
// and cleared when this panel closes — and the code is drawn from that text
// in this browser. The panel never fetches: the response that carried the
// config is the only network call there will ever be, because the private
// key inside it was stored nowhere else and can never be re-shown.
//
// Closing is the panel's own button and nothing else. There is no backdrop
// and no Escape handler on purpose: a panel lost to a mis-click or a stray
// keypress costs the household that device's access for good, which the
// warning above the code says in as many words.
//
// focusHeading is the Replace hand-off (Task 10), and the screen opts in for
// both paths that mint a config: the heading takes focus when the panel
// appears or is redrawn, so a screen reader announces the new shown-once
// code instead of focus resting on the button that asked for it — or falling
// to <body> when that button unmounted with the add form. The heading is
// inert (tabIndex -1, no handler), which is what keeps the panel's
// no-auto-action property intact: the announcement cannot act, every
// keypress is as harmless as before, and the panel still closes only through
// its own button.
export function PeerQR({
  config,
  deviceName,
  onClose,
  focusHeading = false,
}: {
  config: string;
  /** whose code this is — the panel is one screen-level slot, and without
      the name a second mint replacing an earlier panel would be
      indistinguishable from the first device's code (fix round 1). */
  deviceName: string;
  onClose: () => void;
  focusHeading?: boolean;
}) {
  const [url, setUrl] = useState("");
  const heading = useRef<HTMLHeadingElement>(null);
  // Keyed on the config as well as the flag: a Replace while the panel is
  // already open redraws the code in place, and the new shown-once code
  // deserves the same announcement the first one got.
  useEffect(() => {
    if (focusHeading) heading.current?.focus();
  }, [focusHeading, config]);
  useEffect(() => {
    let live = true;
    void QRCode.toDataURL(config, { width: 512, margin: 2 })
      .then((u) => {
        if (live) setUrl(u);
      })
      // qrcode rejects when the payload exceeds its capacity. The panel
      // degrades on purpose — no code, and the config's own text below is
      // still the whole truth — so the rejection is handled here, not left
      // for the console (fix wave, finding 7c).
      .catch(() => {});
    return () => {
      live = false;
    };
  }, [config]);
  return (
    <Card as="section">
      <h2 ref={heading} tabIndex={-1}>Scan this with the WireGuard app</h2>
      <p className="muted">This is the code for {deviceName}.</p>
      {/* F6: the warning is the sentence the household must read BEFORE the
          moment it describes — above the code, in document order, where a
          screen reader meets it first and a phone shows it above the fold.
          It used to sit under the QR, past where a scanning household had
          already stopped reading. */}
      <p className="err" role="alert">
        This is the only time this configuration is shown. If you close it before scanning, remove the device and add it
        again.
      </p>
      {url && <img src={url} alt="WireGuard configuration QR code" className="aw-qr" />}
      {/* F6: the config text wraps inside its own box (.aw-qr-config) — the
          page never scrolls sideways for it, measured at 320 px in
          web/e2e/vpn.spec.ts. */}
      <pre className="aw-qr-config">{config}</pre>
      <Button onClick={onClose}>I've scanned it</Button>
    </Card>
  );
}
