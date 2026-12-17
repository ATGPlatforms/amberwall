import { useState } from "react";
import { Button } from "../components/Button";
import { errMsg } from "../errMsg";
import { inRange, inSubnet, isBefore, isEndOf, parseAddress, parseSubnet } from "./cidr";
import { useDirty } from "./dirty";

export type NetworkFormValue = {
  key: string;
  name: string;
  kind: string;
  subnet: string;
  gateway: string;
  rangeStart: string;
  rangeEnd: string;
  leaseTime: string;
  ports: string[];
  mdnsRelay: boolean;
};

// PortChoice is one wired socket the router has. takenBy is the name of the
// network that already has it ("" when it is free) — a port belongs to
// exactly one network, so the card shows the others but never lets this one
// steal them.
export type PortChoice = { name: string; takenBy: string };

// problems repeats intent.Validate's own network rules (internal/intent's
// validate.go: gateway inside the subnet, the DHCP range inside it, the
// gateway outside the range, a port on only one network), and the strict
// tier's reserved addresses (address.go: a network of at least 4 addresses,
// and neither its first nor its last address as the gateway or an end of the
// range). The server still checks all of this and stays authoritative —
// this is here so someone renumbering their network is told at the field,
// not after a round trip. was is the network as it was saved: the server
// refuses a reserved address only when a change brings it in, so a value the
// network was saved with, refused by the same rule then, is kept here too.
// The take-over passes none, since everything in it is new.
export function problems(v: NetworkFormValue, ports: PortChoice[], mine = v.name, was?: NetworkFormValue): string[] {
  const out: string[] = [];
  if (v.name.trim() === "") out.push("A network needs a name.");
  const net = parseSubnet(v.subnet);
  if (net === null) {
    out.push("Give the subnet as an address and a size, like 192.168.88.0/24.");
  } else {
    // A network too small to hold the router and a device is refused for
    // its size alone, as the server refuses it.
    const roomy = net.bits <= 30;
    if (!roomy && v.subnet !== was?.subnet) {
      out.push("The subnet must hold at least 4 addresses (a /30), like 192.168.88.0/24.");
    }
    // brought is whether the field's value is a reserved address the change
    // brings in, rather than one the network was saved with on one then.
    const brought = (field: "gateway" | "rangeStart" | "rangeEnd") => {
      if (!roomy || !isEndOf(v[field], v.subnet)) return false;
      const before = was && parseSubnet(was.subnet);
      return !(was && before && before.bits <= 30 && was[field] === v[field] && isEndOf(was[field], was.subnet));
    };
    const reserved = ": nothing on a network can use its first or last address.";
    if (parseAddress(v.gateway) === null) {
      out.push("Give the gateway as an address, like 192.168.88.1.");
    } else if (!inSubnet(v.gateway, v.subnet)) {
      out.push(`The gateway must be inside ${v.subnet}.`);
    } else if (brought("gateway")) {
      out.push(`The gateway can't be ${v.gateway}${reserved}`);
    }
    if (!inSubnet(v.rangeStart, v.subnet)) {
      out.push(`The first address to hand out must be inside ${v.subnet}.`);
    } else if (brought("rangeStart")) {
      out.push(`The first address to hand out can't be ${v.rangeStart}${reserved}`);
    }
    if (!inSubnet(v.rangeEnd, v.subnet)) {
      out.push(`The last address to hand out must be inside ${v.subnet}.`);
    } else if (brought("rangeEnd")) {
      out.push(`The last address to hand out can't be ${v.rangeEnd}${reserved}`);
    }
  }
  if (isBefore(v.rangeEnd, v.rangeStart)) {
    out.push("The first address to hand out must come before the last one.");
  }
  if (inRange(v.gateway, v.rangeStart, v.rangeEnd)) {
    out.push("The gateway must be outside the addresses handed out.");
  }
  if (v.leaseTime.trim() === "") {
    out.push("Say how long a device keeps its address, like 1d or 4h.");
  }
  for (const p of ports) {
    // A port this network already lists is never "taken" by someone else,
    // however p.takenBy reads — mine is its own name.
    if (v.ports.includes(p.name) && p.takenBy !== "" && p.takenBy !== mine) {
      out.push(`${p.name} is already on ${p.takenBy}.`);
    }
  }
  return out;
}

// NetworkForm edits spec §7's per-network card. `embedded` is the wizard:
// the parent owns the whole document there, so the card reports every change
// up and shows no Save at all. headingLevel is F14e — h3 by default for the
// wizard, which nests this card under its own step headings; the Network
// screen passes h2. (Task 11)
export function NetworkForm({
  value,
  ports,
  onChange,
  onSave,
  embedded,
  headingLevel = "h3",
  subnetWarning,
  subnetProblem,
}: {
  value: NetworkFormValue;
  ports: PortChoice[];
  onChange?: (v: NetworkFormValue) => void;
  onSave?: (v: NetworkFormValue) => Promise<void>;
  embedded?: boolean;
  headingLevel?: "h2" | "h3";
  /** what the household should know about the subnet, said under it in the
      warning style; it refuses nothing (launch-safety spec T1) */
  subnetWarning?: string;
  /** a refusal about this network's subnet, said under it after the warning
      and joined to the field's description, as the wizard's internet port
      does with its own */
  subnetProblem?: string;
}) {
  const [own, setOwn, dirty] = useDirty(value);
  const v = embedded ? value : own;
  const set = (next: NetworkFormValue) => {
    if (!embedded) setOwn(next);
    onChange?.(next);
  };
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const id = (field: string) => `nw-${value.key}-${field}`;

  // Ticking a port off and on again must leave the list exactly as the
  // document had it: the ports it already listed keep their own order, and
  // anything new goes on the end in the order the boxes are shown. Sorting
  // instead would rewrite an unsorted document's order on the first click
  // and leave Save enabled after a no-op toggle.
  const togglePort = (name: string, on: boolean) => {
    const wanted = new Set(on ? [...v.ports, name] : v.ports.filter((p) => p !== name));
    const kept = value.ports.filter((p) => wanted.has(p));
    const added = ports.map((p) => p.name).filter((p) => wanted.has(p) && !kept.includes(p));
    set({ ...v, ports: [...kept, ...added] });
  };

  const Heading = headingLevel;
  const body = (
    <>
      <Heading>{v.name}</Heading>
      <p className="muted">{v.kind === "guest" ? "Guest network" : "Main network"}</p>
      <label htmlFor={id("name")}>Network name</label>
      <input id={id("name")} value={v.name} onChange={(e) => set({ ...v, name: e.target.value })} />
      <label htmlFor={id("subnet")}>Subnet</label>
      {/* No inputMode: the subnet is a CIDR and parseSubnet needs the "/"
          that a decimal pad has no key for (fix wave round 3) — the default
          keyboard is the only one that can type the placeholder's shape. */}
      <input
        id={id("subnet")}
        value={v.subnet}
        placeholder="192.168.88.0/24"
        aria-invalid={subnetProblem ? true : undefined}
        aria-describedby={[subnetWarning && id("subnet-warning"), subnetProblem && id("subnet-problem")]
          .filter(Boolean).join(" ") || undefined}
        onChange={(e) => set({ ...v, subnet: e.target.value })}
      />
      {subnetWarning && <p id={id("subnet-warning")} className="warn">{subnetWarning}</p>}
      {subnetProblem && <p id={id("subnet-problem")} className="err" role="alert">{subnetProblem}</p>}
      <label htmlFor={id("gateway")}>Gateway</label>
      <input id={id("gateway")} value={v.gateway} inputMode="decimal" onChange={(e) => set({ ...v, gateway: e.target.value })} />
      <label htmlFor={id("start")}>First address to hand out</label>
      <input id={id("start")} value={v.rangeStart} inputMode="decimal" onChange={(e) => set({ ...v, rangeStart: e.target.value })} />
      <label htmlFor={id("end")}>Last address to hand out</label>
      <input id={id("end")} value={v.rangeEnd} inputMode="decimal" onChange={(e) => set({ ...v, rangeEnd: e.target.value })} />
      <label htmlFor={id("lease")}>How long a device keeps its address</label>
      <input
        id={id("lease")}
        value={v.leaseTime}
        placeholder="1d"
        onChange={(e) => set({ ...v, leaseTime: e.target.value })}
      />
      {ports.length > 0 && <p className="muted">Network sockets on this network</p>}
      {ports.map((p) => {
        const mine = v.ports.includes(p.name);
        // A port this network already has is always its own to give up — and
        // still its own once unticked, or ticking it back on would be
        // impossible; one another network holds is shown, but not offered.
        const taken = !mine && p.takenBy !== "" && p.takenBy !== value.name;
        return (
          <div key={p.name}>
            <label htmlFor={id(`port-${p.name}`)}>
              <input
                id={id(`port-${p.name}`)}
                type="checkbox"
                checked={mine}
                disabled={taken}
                onChange={(e) => togglePort(p.name, e.target.checked)}
              />{" "}
              {p.name}
            </label>
            {taken && (
              <p className="muted">
                {p.name} is on {p.takenBy}
              </p>
            )}
          </div>
        );
      })}
      <label htmlFor={id("mdns")}>
        <input
          id={id("mdns")}
          type="checkbox"
          checked={v.mdnsRelay}
          onChange={(e) => set({ ...v, mdnsRelay: e.target.checked })}
        />{" "}
        Let this network find printers and speakers on the others
      </label>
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
        const found = problems(v, ports, value.name, value);
        if (found.length > 0) {
          setErr(found.join(" "));
          return;
        }
        setBusy(true);
        try {
          await onSave?.(v);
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
