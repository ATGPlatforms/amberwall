import { useState } from "react";
import { Button } from "../components/Button";
import { errMsg } from "../errMsg";
import { useDirty } from "./dirty";

export type WanFormValue = {
  iface: string;
  type: "dhcp" | "static" | "pppoe";
  address: string;
  gateway: string;
  pppoeUser: string;
  pppoePassword: string;
  ipv6: boolean;
  prefixDelegation: boolean;
};

// The three ways a home router gets an internet address, each named the way
// the person's own provider named it to them — never the RouterOS enum
// (master §10: no jargon in primary copy).
const TYPE_LABELS: { value: WanFormValue["type"]; label: string }[] = [
  { value: "dhcp", label: "Automatically" },
  { value: "static", label: "A fixed address I was given" },
  { value: "pppoe", label: "A username and password from my provider" },
];

// problems repeats the rules intent.Validate applies to the internet
// connection (internal/intent's validate.go, wan): a fixed address needs both
// an address and a gateway, and a provider sign-in needs a username. The
// server still checks all of this and stays authoritative — this is here
// because the most likely first click on this card, picking a fixed address
// and saving before typing one, is otherwise a guaranteed round trip that
// comes back naming a field path.
//
// `was` is the connection type the router already has, which is what makes
// the password rule answerable: a connection that is already signing in has
// its password on the router and the blank field means "keep the one you
// have", but switching to a sign-in leaves the router with no password at
// all, and intent.Validate refuses that every time.
export function problems(v: WanFormValue, was: WanFormValue["type"] = v.type): string[] {
  const out: string[] = [];
  if (v.type === "static") {
    if (v.address.trim() === "") out.push("A fixed address needs the address your provider gave you.");
    if (v.gateway.trim() === "") out.push("A fixed address needs the gateway your provider gave you.");
  }
  if (v.type === "pppoe") {
    if (v.pppoeUser.trim() === "") out.push("Signing in to your provider needs the username they gave you.");
    if (was !== "pppoe" && v.pppoePassword === "") {
      out.push("Signing in to your provider needs the password they gave you, which the router does not have yet.");
    }
  }
  return out;
}

// WanForm edits spec §7's internet-connection card. `embedded` is the
// wizard: the parent owns the whole document there and there is nothing to
// save yet, so the card reports every change up and shows no Save at all.
//
// headingLevel is F14e: the wizard nests this card under its own step
// headings, so the default is h3; the Network screen nests it under the
// shell's app-bar h1 and passes h2. (Task 11)
export function WanForm({
  value,
  onChange,
  onSave,
  embedded,
  headingLevel = "h3",
}: {
  value: WanFormValue;
  onChange?: (v: WanFormValue) => void;
  onSave?: (v: WanFormValue) => Promise<void>;
  embedded?: boolean;
  headingLevel?: "h2" | "h3";
}) {
  const [own, setOwn, dirty] = useDirty(value);
  // Embedded, the parent is the single copy of the truth; standalone, this
  // card is, until Save hands it over.
  const v = embedded ? value : own;
  const set = (next: WanFormValue) => {
    if (!embedded) setOwn(next);
    onChange?.(next);
  };
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  const Heading = headingLevel;
  const body = (
    <>
      <Heading>Internet connection</Heading>
      {/* The port is a fact about the router, not a choice: changing which
          socket the internet arrives on is a cable, not a setting. */}
      <p className="row">
        <span className="muted">Internet port</span>
        <span>{v.iface}</span>
      </p>
      <label htmlFor="wan-type">How the router gets its internet address</label>
      <select
        id="wan-type"
        value={v.type}
        onChange={(e) => set({ ...v, type: e.target.value as WanFormValue["type"] })}
      >
        {TYPE_LABELS.map((t) => (
          <option key={t.value} value={t.value}>
            {t.label}
          </option>
        ))}
      </select>
      {v.type === "static" && (
        <>
          {/* inputMode is chosen from the field's FULL accepted grammar, never
              from one example value: decimal offers digits and one separator,
              numeric offers digits alone, and a field whose grammar holds
              "/", "," or "-" must have no inputMode at all. The static WAN
              address is a CIDR (netip.ParsePrefix) — this wave's decimal on
              it (and on NetworkForm's Subnet) hid the "/" an iPhone's pad
              does not have. The gateway stays decimal: a bare dotted quad is
              all it accepts. A fixed address's DNS servers are not asked
              for: nothing gives them to the router (M5c spec §2.4). */}
          <label htmlFor="wan-address">Address</label>
          <input
            id="wan-address"
            value={v.address}
            placeholder="203.0.113.10/24"
            onChange={(e) => set({ ...v, address: e.target.value })}
          />
          <label htmlFor="wan-gateway">Gateway</label>
          <input id="wan-gateway" value={v.gateway} inputMode="decimal" onChange={(e) => set({ ...v, gateway: e.target.value })} />
        </>
      )}
      {v.type === "pppoe" && (
        <>
          <label htmlFor="wan-user">Username</label>
          <input id="wan-user" value={v.pppoeUser} onChange={(e) => set({ ...v, pppoeUser: e.target.value })}
            autoComplete="off" autoCapitalize="none" autoCorrect="off" spellCheck={false} />
          {/* Write-only, like every other password in Amberwall: the server
              never hands it back, so the field starts blank and blank means
              "keep the one you already have". */}
          <label htmlFor="wan-pw">New password</label>
          <input
            id="wan-pw"
            type="password"
            value={v.pppoePassword}
            placeholder="leave blank to keep the current one"
            onChange={(e) => set({ ...v, pppoePassword: e.target.value })}
            autoComplete="new-password"
          />
        </>
      )}
      <label htmlFor="wan-ipv6">
        <input
          id="wan-ipv6"
          type="checkbox"
          checked={v.ipv6}
          onChange={(e) => set({ ...v, ipv6: e.target.checked })}
        />{" "}
        Use IPv6
      </label>
      {v.ipv6 && (
        <>
          {/* Launch-safety spec T10: these controls are written for IPv4
              only, so a device that talks IPv6 gets around them. The
              wizard embeds this card, so it says this too. */}
          <p className="warn">
            Some of Amberwall's controls work on IPv4 only: pausing a device, device and group rules, keeping
            lookups on the router, and the threat lists. Over IPv6, a device can get around them.
          </p>
          <label htmlFor="wan-pd">
            <input
              id="wan-pd"
              type="checkbox"
              checked={v.prefixDelegation}
              onChange={(e) => set({ ...v, prefixDelegation: e.target.checked })}
            />{" "}
            Ask my provider for addresses for the whole house
          </label>
        </>
      )}
      {!embedded && (
        <Button type="submit" variant="primary" disabled={busy || !dirty}>
          Save
        </Button>
      )}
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
        const found = problems(v, value.type);
        if (found.length > 0) {
          setErr(found.join(" "));
          return;
        }
        setBusy(true);
        try {
          await onSave?.(v);
          // Never keep a password in the page after it has been sent.
          setOwn({ ...v, pppoePassword: "" });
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
