import { useState, type ReactNode } from "react";
import { Button } from "../components/Button";
import { errMsg } from "../errMsg";
import { useDirty } from "./dirty";
import { bandLabel } from "./RadioForm";

export type SSIDFormValue = {
  key: string;
  name: string;
  passphrase: string;
  security: string;
  bands: string[];
  hidden: boolean;
  clientIsolation: boolean;
  enabled: boolean;
  guest: boolean;
};

// securityLabel names the three modes intent.Validate accepts the way a
// phone's Wi-Fi settings name them, never as the enum itself.
export function securityLabel(s: string): string {
  if (s === "wpa2") return "WPA2 only";
  if (s === "wpa3") return "WPA3 only";
  if (s === "wpa2-wpa3") return "WPA2 and WPA3";
  return s;
}

const SECURITY_CHOICES = ["wpa2-wpa3", "wpa3", "wpa2"];
const BAND_CHOICES = ["2g", "5g"];

// SSIDForm edits spec §7's per-SSID card. It is M2a's SSIDCard, moved out of
// Network.tsx (plan decision P8) and extended with the security mode, bands,
// hidden and client-isolation fields, an optional Share button and the
// `embedded` branch the wizard uses. The name, password and guest switch
// keep the exact ids, labels and order they had, so the Network screen's own
// tests carry over unchanged.
export function SSIDForm({
  value,
  onChange,
  onSave,
  onShare,
  embedded,
  advanced = true,
  children,
  headingLevel = "h3",
}: {
  value: SSIDFormValue;
  onChange?: (v: SSIDFormValue) => void;
  onSave?: (v: SSIDFormValue) => Promise<void>;
  onShare?: () => void;
  embedded?: boolean;
  // Whatever the caller wants to show inside this card and no other — the
  // Network screen puts the sharing QR code here (ruling R33: a code drawn
  // beside four cards joins nobody knows which network).
  children?: ReactNode;
  // advanced={false} is for a caller that has not read the hidden and
  // client-isolation settings and must not show its own guess at them
  // (ruling R32). No caller needs it today — the Network screen's summary
  // carries both settings since Task 23 — but a caller that reads a narrower
  // view still has somewhere honest to stand.
  advanced?: boolean;
  // F14e: h3 by default — the wizard's shape, since it nests this card under
  // its own step headings; the Network screen passes h2. (Task 11)
  headingLevel?: "h2" | "h3";
}) {
  const [own, setOwn, dirty] = useDirty(value);
  const v = embedded ? value : own;
  const set = (next: SSIDFormValue) => {
    if (!embedded) setOwn(next);
    onChange?.(next);
  };
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const Heading = headingLevel;
  const bandChoices = [...BAND_CHOICES, ...v.bands.filter((b) => !BAND_CHOICES.includes(b))];
  // The same escape hatch bandChoices has, and every select that offers a
  // list (forms/Choices.tsx). A document carrying a security mode this build
  // does not list — hand-edited, or written by a newer Amberwall — would
  // otherwise render a select with nothing selected, and the first save would
  // silently change it to whichever option happened to be first.
  const securityChoices =
    v.security === "" || SECURITY_CHOICES.includes(v.security) ? SECURITY_CHOICES : [...SECURITY_CHOICES, v.security];

  // Ticking a band off and on again must leave the list exactly as the
  // document had it: the bands it already listed keep their own order, and
  // anything new goes on the end in the order the boxes are shown. Sorting
  // instead would rewrite an unsorted document's order on the first click
  // and leave Save enabled after a no-op toggle.
  const toggleBand = (band: string, on: boolean) => {
    const wanted = new Set(on ? [...v.bands, band] : v.bands.filter((b) => b !== band));
    const kept = value.bands.filter((b) => wanted.has(b));
    const added = bandChoices.filter((b) => wanted.has(b) && !kept.includes(b));
    set({ ...v, bands: [...kept, ...added] });
  };

  const body = (
    <>
      <Heading>{v.name}</Heading>
      <p className="muted">{v.guest ? "Guest Wi-Fi" : "Wi-Fi"}</p>
      <label htmlFor={`n-${value.key}`}>Wi-Fi network name</label>
      <input id={`n-${value.key}`} value={v.name} onChange={(e) => set({ ...v, name: e.target.value })}
        autoCapitalize="none" autoCorrect="off" spellCheck={false} />
      <label htmlFor={`p-${value.key}`}>New Wi-Fi password</label>
      <input id={`p-${value.key}`} type="password" value={v.passphrase} placeholder="leave blank to keep the current one"
        onChange={(e) => set({ ...v, passphrase: e.target.value })} autoComplete="new-password" />
      {v.guest && (
        <label htmlFor={`e-${value.key}`}>
          <input id={`e-${value.key}`} type="checkbox" checked={v.enabled} onChange={(e) => set({ ...v, enabled: e.target.checked })} />{" "}
          Guest Wi-Fi is on
        </label>
      )}
      <p className="muted">
        Bands: {v.bands.map(bandLabel).join(", ")} · Security: {securityLabel(v.security)}
      </p>
      <label htmlFor={`s-${value.key}`}>Security</label>
      <select id={`s-${value.key}`} value={v.security} onChange={(e) => set({ ...v, security: e.target.value })}>
        {securityChoices.map((s) => (
          <option key={s} value={s}>
            {securityLabel(s)}
          </option>
        ))}
      </select>
      {bandChoices.map((b) => (
        <label key={b} htmlFor={`b-${value.key}-${b}`}>
          <input
            id={`b-${value.key}-${b}`}
            type="checkbox"
            checked={v.bands.includes(b)}
            onChange={(e) => toggleBand(b, e.target.checked)}
          />{" "}
          {bandLabel(b)}
        </label>
      ))}
      {advanced && (
        <>
          <label htmlFor={`h-${value.key}`}>
            <input
              id={`h-${value.key}`}
              type="checkbox"
              checked={v.hidden}
              onChange={(e) => set({ ...v, hidden: e.target.checked })}
            />{" "}
            Keep this network's name off the air
          </label>
          <label htmlFor={`i-${value.key}`}>
            <input
              id={`i-${value.key}`}
              type="checkbox"
              checked={v.clientIsolation}
              onChange={(e) => set({ ...v, clientIsolation: e.target.checked })}
            />{" "}
            Keep devices on this network from seeing each other
          </label>
        </>
      )}
      {!embedded && (
        <Button type="submit" variant="primary" disabled={busy || !dirty}>
          Save
        </Button>
      )}
      {/* Named after this network, not just "Share" (ruling R33): a screen
          showing several of these cards has several of these buttons, and
          "Share" alone says nothing about which network it hands out. The
          saved name, not the one being typed: what a reveal hands out is the
          network the router is broadcasting, and the code it draws carries
          that same name. */}
      {onShare && (
        <Button variant="quiet" aria-label={`Share ${value.name}`} onClick={onShare}>
          Share
        </Button>
      )}
      {children}
      {err && (
        <p className="err" role="alert">
          {err}
        </p>
      )}
    </>
  );

  if (embedded) return <div className="card stack">{body}</div>;
  return (
    <form
      className="card stack"
      onSubmit={async (e) => {
        e.preventDefault();
        setErr("");
        if (v.passphrase && (v.passphrase.length < 8 || v.passphrase.length > 63)) {
          setErr("A Wi-Fi password must be 8 to 63 characters.");
          return;
        }
        // The name's rule counts bytes, as the server's does (M5c spec §2.4),
        // and says so in the server's own words: "Café" is 4 characters and
        // 5 bytes, and "☕", one character on any phone, is 3.
        const nameBytes = new TextEncoder().encode(v.name).length;
        if (nameBytes < 1) {
          setErr("A Wi-Fi network needs a name.");
          return;
        }
        if (nameBytes > 32) {
          setErr(
            `A Wi-Fi name must be 1 to 32 bytes, and '${v.name}' is ${nameBytes}. ` +
              "Letters and digits take 1 byte each; accented letters, other alphabets and emoji take 2 to 4.",
          );
          return;
        }
        setBusy(true);
        try {
          await onSave?.(v);
          // Never keep the password in the page after it has been sent.
          setOwn({ ...v, passphrase: "" });
        } catch (ex) {
          setErr(errMsg(ex));
        } finally {
          setBusy(false);
        }
      }}
    >
      {body}
    </form>
  );
}
