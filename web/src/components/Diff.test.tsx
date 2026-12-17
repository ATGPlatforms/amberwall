import { render, screen, within } from "@testing-library/react";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Diff } from "./Diff";
import type { PreviewChange, PreviewLine } from "../api";

// The fixtures below are the REAL derivation, not invented ones: each object
// is the {opCount, lines, changes} JSON that internal/reconcile's buildPreview
// actually produced for a draft against the hap-ax3-home fixture (dumped from
// a throwaway Go test during this task). Where a sentence carries an em dash
// or an aw-free key fragment, that is what the server sends.

// A draft that changes only the Wi-Fi password: opCount 1, changes [] — the
// only changed property is write-only, and two independent filters stop it.
// A diff that rendered the change list instead of the line list would show
// nothing while asking the household to approve the change.
const passwordOnly: { lines: PreviewLine[]; changes: PreviewChange[] } = {
  lines: [
    {
      text: "Change Wi-Fi password 'MyHome'",
      detail: "/interface/wifi/security set aw:wifi:sec:home passphrase=***",
      kind: "set",
    },
  ],
  changes: [],
};

// Rename the SSID on both bands: two set ops, one clean row each.
const ssidRename = {
  lines: [
    {
      text: "Rename Wi-Fi network 'MyHome' to 'Kitchen Wi-Fi' — devices on 'MyHome' will need to reconnect",
      detail: "/interface/wifi/configuration set aw:wifi:cfg:home:2g ssid=Kitchen Wi-Fi",
      kind: "set",
    },
    {
      text: "Rename Wi-Fi network 'MyHome' to 'Kitchen Wi-Fi' — devices on 'MyHome' will need to reconnect",
      detail: "/interface/wifi/configuration set aw:wifi:cfg:home:5g ssid=Kitchen Wi-Fi",
      kind: "set",
    },
  ],
  changes: [
    { op: 0, menu: "/interface/wifi/configuration", key: "aw:wifi:cfg:home:2g", prop: "ssid", from: "MyHome", to: "Kitchen Wi-Fi" },
    { op: 1, menu: "/interface/wifi/configuration", key: "aw:wifi:cfg:home:5g", prop: "ssid", from: "MyHome", to: "Kitchen Wi-Fi" },
  ],
};

// One draft doing two things: the DHCP lease moves (op 0, apply order puts
// DHCP before Wi-Fi) and the SSID renames on both bands (ops 1 and 2). Two of
// the three sentences are identical, so only the Op join can place each row
// under the sentence it belongs to.
const combined = {
  lines: [
    {
      text: "Change address handout 'Home': addresses now last 12h",
      detail: "/ip/dhcp-server set aw:net:main:dhcp lease-time=12h",
      kind: "set",
    },
    ...ssidRename.lines,
  ],
  changes: [
    { op: 0, menu: "/ip/dhcp-server", key: "aw:net:main:dhcp", prop: "lease-time", from: "1d", to: "12h" },
    ...ssidRename.changes.map((c, i) => ({ ...c, op: i + 1 })),
  ],
};

// A Wi-Fi radio channel change: a set op whose only changed property cannot
// be said in household terms. The row must not render; the sentence stands —
// and since fix round 1 the Go namer phrases it ("Change the 2.4 GHz radio:
// now on channel 6", describe.go's fixedNames + channelName) instead of the
// old "(wifi:ch:2g): frequency → 2437" degradation this fixture once carried.
const radioChannel = {
  lines: [
    {
      text: "Change the 2.4 GHz radio: now on channel 6",
      detail: "/interface/wifi/channel set aw:wifi:ch:2g frequency=2437",
      kind: "set",
    },
  ],
  changes: [
    { op: 0, menu: "/interface/wifi/channel", key: "aw:wifi:ch:2g", prop: "frequency", to: "2437" },
  ],
};

// One SSIDForm visit that renames AND changes the password (SSIDPatch
// carries name and passphrase together): the security op's only changed
// property is write-only, so the FIRST set op is change-less and the two
// rename ops after it are change-bearing. A renderer that groups changes by
// contiguity and hands the k-th run to the k-th set line positionally slides
// every row up one sentence: the password line grows a Wi-Fi-name row and
// the last rename goes bare. Only the Op join survives this fixture.
const renameAndPassword = {
  lines: [
    {
      text: "Change Wi-Fi password 'Kitchen Wi-Fi'",
      detail: "/interface/wifi/security set aw:wifi:sec:home passphrase=***",
      kind: "set",
    },
    {
      text: "Rename Wi-Fi network 'MyHome' to 'Kitchen Wi-Fi' — devices on 'MyHome' will need to reconnect",
      detail: "/interface/wifi/configuration set aw:wifi:cfg:home:2g ssid=Kitchen Wi-Fi",
      kind: "set",
    },
    {
      text: "Rename Wi-Fi network 'MyHome' to 'Kitchen Wi-Fi' — devices on 'MyHome' will need to reconnect",
      detail: "/interface/wifi/configuration set aw:wifi:cfg:home:5g ssid=Kitchen Wi-Fi",
      kind: "set",
    },
  ],
  changes: [
    { op: 1, menu: "/interface/wifi/configuration", key: "aw:wifi:cfg:home:2g", prop: "ssid", from: "MyHome", to: "Kitchen Wi-Fi" },
    { op: 2, menu: "/interface/wifi/configuration", key: "aw:wifi:cfg:home:5g", prop: "ssid", from: "MyHome", to: "Kitchen Wi-Fi" },
  ],
};

// Turning the guest network on: six add ops and all 37 of their property
// rows, many carrying aw: keys and internal names as values. The sentences
// are the whole story; not one row may render.
const guestAdd = {
  lines: [
    { text: "Add Wi-Fi password 'MyHome-Guest'", detail: "/interface/wifi/security add aw:wifi:sec:guest …", kind: "add" },
    { text: "Add Wi-Fi network placement 'MyHome-Guest'", detail: "/interface/wifi/datapath add aw:wifi:dp:guest …", kind: "add" },
    { text: "Add Wi-Fi network 'MyHome-Guest'", detail: "/interface/wifi/configuration add aw:wifi:cfg:guest:2g …", kind: "add" },
    { text: "Add Wi-Fi network 'MyHome-Guest'", detail: "/interface/wifi/configuration add aw:wifi:cfg:guest:5g …", kind: "add" },
    { text: "Add Wi-Fi radio 'MyHome-Guest'", detail: "/interface/wifi add aw:wifi:if:guest:2g …", kind: "add" },
    { text: "Add Wi-Fi radio 'MyHome-Guest'", detail: "/interface/wifi add aw:wifi:if:guest:5g …", kind: "add" },
  ],
  changes: [
    { op: 0, menu: "/interface/wifi/security", key: "aw:wifi:sec:guest", prop: "authentication-types", to: "wpa2-psk" },
    { op: 0, menu: "/interface/wifi/security", key: "aw:wifi:sec:guest", prop: "comment", to: "aw:wifi:sec:guest" },
    { op: 0, menu: "/interface/wifi/security", key: "aw:wifi:sec:guest", prop: "ft", to: "yes" },
    { op: 0, menu: "/interface/wifi/security", key: "aw:wifi:sec:guest", prop: "ft-over-ds", to: "yes" },
    { op: 0, menu: "/interface/wifi/security", key: "aw:wifi:sec:guest", prop: "name", to: "aw-sec-guest" },
    { op: 0, menu: "/interface/wifi/security", key: "aw:wifi:sec:guest", prop: "wps", to: "disable" },
    { op: 1, menu: "/interface/wifi/datapath", key: "aw:wifi:dp:guest", prop: "bridge", to: "bridge" },
    { op: 1, menu: "/interface/wifi/datapath", key: "aw:wifi:dp:guest", prop: "client-isolation", to: "yes" },
    { op: 1, menu: "/interface/wifi/datapath", key: "aw:wifi:dp:guest", prop: "comment", to: "aw:wifi:dp:guest" },
    { op: 1, menu: "/interface/wifi/datapath", key: "aw:wifi:dp:guest", prop: "name", to: "aw-dp-guest" },
    { op: 1, menu: "/interface/wifi/datapath", key: "aw:wifi:dp:guest", prop: "vlan-id", to: "20" },
    { op: 2, menu: "/interface/wifi/configuration", key: "aw:wifi:cfg:guest:2g", prop: "channel", to: "aw-ch-2g" },
    { op: 2, menu: "/interface/wifi/configuration", key: "aw:wifi:cfg:guest:2g", prop: "comment", to: "aw:wifi:cfg:guest:2g" },
    { op: 2, menu: "/interface/wifi/configuration", key: "aw:wifi:cfg:guest:2g", prop: "country", to: "United Kingdom" },
    { op: 2, menu: "/interface/wifi/configuration", key: "aw:wifi:cfg:guest:2g", prop: "datapath", to: "aw-dp-guest" },
    { op: 2, menu: "/interface/wifi/configuration", key: "aw:wifi:cfg:guest:2g", prop: "mode", to: "ap" },
    { op: 2, menu: "/interface/wifi/configuration", key: "aw:wifi:cfg:guest:2g", prop: "name", to: "aw-cfg-guest-2g" },
    { op: 2, menu: "/interface/wifi/configuration", key: "aw:wifi:cfg:guest:2g", prop: "security", to: "aw-sec-guest" },
    { op: 2, menu: "/interface/wifi/configuration", key: "aw:wifi:cfg:guest:2g", prop: "ssid", to: "MyHome-Guest" },
    { op: 3, menu: "/interface/wifi/configuration", key: "aw:wifi:cfg:guest:5g", prop: "channel", to: "aw-ch-5g" },
    { op: 3, menu: "/interface/wifi/configuration", key: "aw:wifi:cfg:guest:5g", prop: "comment", to: "aw:wifi:cfg:guest:5g" },
    { op: 3, menu: "/interface/wifi/configuration", key: "aw:wifi:cfg:guest:5g", prop: "country", to: "United Kingdom" },
    { op: 3, menu: "/interface/wifi/configuration", key: "aw:wifi:cfg:guest:5g", prop: "datapath", to: "aw-dp-guest" },
    { op: 3, menu: "/interface/wifi/configuration", key: "aw:wifi:cfg:guest:5g", prop: "mode", to: "ap" },
    { op: 3, menu: "/interface/wifi/configuration", key: "aw:wifi:cfg:guest:5g", prop: "name", to: "aw-cfg-guest-5g" },
    { op: 3, menu: "/interface/wifi/configuration", key: "aw:wifi:cfg:guest:5g", prop: "security", to: "aw-sec-guest" },
    { op: 3, menu: "/interface/wifi/configuration", key: "aw:wifi:cfg:guest:5g", prop: "ssid", to: "MyHome-Guest" },
    { op: 4, menu: "/interface/wifi", key: "aw:wifi:if:guest:2g", prop: "comment", to: "aw:wifi:if:guest:2g" },
    { op: 4, menu: "/interface/wifi", key: "aw:wifi:if:guest:2g", prop: "configuration", to: "aw-cfg-guest-2g" },
    { op: 4, menu: "/interface/wifi", key: "aw:wifi:if:guest:2g", prop: "disabled", to: "no" },
    { op: 4, menu: "/interface/wifi", key: "aw:wifi:if:guest:2g", prop: "master-interface", to: "wifi2" },
    { op: 4, menu: "/interface/wifi", key: "aw:wifi:if:guest:2g", prop: "name", to: "wifi2-guest" },
    { op: 5, menu: "/interface/wifi", key: "aw:wifi:if:guest:5g", prop: "comment", to: "aw:wifi:if:guest:5g" },
    { op: 5, menu: "/interface/wifi", key: "aw:wifi:if:guest:5g", prop: "configuration", to: "aw-cfg-guest-5g" },
    { op: 5, menu: "/interface/wifi", key: "aw:wifi:if:guest:5g", prop: "disabled", to: "no" },
    { op: 5, menu: "/interface/wifi", key: "aw:wifi:if:guest:5g", prop: "master-interface", to: "wifi1" },
    { op: 5, menu: "/interface/wifi", key: "aw:wifi:if:guest:5g", prop: "name", to: "wifi1-guest" },
  ],
};

// The failure §5.2's correction exists to prevent: with the change list
// empty, the one sentence is still the diff. A surface that renders Changes
// instead of Lines shows nothing here.
test("a draft whose only op has no change rows still shows its sentence", () => {
  render(<Diff lines={passwordOnly.lines} changes={passwordOnly.changes} />);
  expect(screen.getByText("Change Wi-Fi password 'MyHome'")).toBeInTheDocument();
});

// The join is by Op, not by text or by (menu, key): two of these three
// sentences are identical, and only the op index knows which row goes where.
test("a set op's rows render under their own sentence, joined by Op", () => {
  render(<Diff lines={combined.lines} changes={combined.changes} />);
  const lease = screen.getByText(/Change address handout 'Home'/).closest("li");
  expect(lease).not.toBeNull();
  const leaseRows = within(lease!).getAllByRole("listitem");
  expect(leaseRows).toHaveLength(1);
  expect(leaseRows[0]).toHaveTextContent("How long devices keep their address");
  expect(leaseRows[0]).toHaveTextContent("1 day");
  expect(leaseRows[0]).toHaveTextContent("12 hours");
  // Each identical rename sentence carries its own band's row — two groups,
  // one row each, three rows in the whole diff.
  const renames = screen.getAllByText(/Rename Wi-Fi network 'MyHome' to 'Kitchen Wi-Fi'/);
  expect(renames).toHaveLength(2);
  for (const sentence of renames) {
    const group = sentence.closest("li");
    expect(within(group!).getAllByRole("listitem")).toHaveLength(1);
    expect(group!).toHaveTextContent("Wi-Fi name");
    expect(group!).toHaveTextContent("Kitchen Wi-Fi");
  }
});

// The blind spot of every fixture above: a change-less set op BESIDE a
// change-bearing one — the ordinary shape of one SSIDForm visit that renames
// and changes the password together. A renderer that splits changes into
// contiguous same-op runs and hands the k-th run to the k-th set line
// positionally produces byte-identical output on every other fixture, and
// slides every row up one sentence here: the password line grows a Wi-Fi-name
// row while the last rename goes bare. Each row must land under its own op.
test("a change-less set op beside a change-bearing one keeps every row under its own sentence", () => {
  render(<Diff lines={renameAndPassword.lines} changes={renameAndPassword.changes} />);
  const password = screen.getByText("Change Wi-Fi password 'Kitchen Wi-Fi'").closest("li");
  expect(password).not.toBeNull();
  // The write-only filter emptied this op's changes: its sentence is bare.
  expect(within(password!).queryAllByRole("listitem")).toHaveLength(0);
  expect(within(password!).queryByText("Wi-Fi name")).not.toBeInTheDocument();
  // And each rename carries its own band's row — two groups, one row each.
  const renames = screen.getAllByText(/Rename Wi-Fi network 'MyHome' to 'Kitchen Wi-Fi'/);
  expect(renames).toHaveLength(2);
  for (const sentence of renames) {
    const group = sentence.closest("li");
    expect(within(group!).getAllByRole("listitem")).toHaveLength(1);
    expect(group!).toHaveTextContent("Wi-Fi name");
    expect(group!).toHaveTextContent("Kitchen Wi-Fi");
  }
});

// An add's rows are plumbing — aw: keys, internal names, master-interface.
// The sentence stands alone; rendering the rows would flood the surface with
// identity strings a household cannot read.
test("an add op shows its sentence and none of its 37 property rows", () => {
  const { container } = render(<Diff lines={guestAdd.lines} changes={guestAdd.changes} />);
  // The only list items are the six op groups themselves — no row under any.
  expect(screen.getAllByRole("listitem")).toHaveLength(6);
  // The same sentence names both bands' configuration ops.
  expect(screen.getAllByText("Add Wi-Fi network 'MyHome-Guest'")).toHaveLength(2);
  expect(screen.queryByText(/master-interface/)).not.toBeInTheDocument();
  expect(container.textContent).not.toMatch(/aw:/);
});

// The label contract: what the Diff authors itself is household words. No
// aw: key and no raw RouterOS property name may appear where a label or a
// value would.
test("no aw: key and no raw property name reaches a rendered label", () => {
  const { container } = render(<Diff lines={combined.lines} changes={combined.changes} />);
  const text = container.textContent ?? "";
  expect(text).not.toMatch(/aw:/);
  expect(text).not.toMatch(/\bssid\b/);
  expect(text).not.toMatch(/lease-time/);
});

// A property that cannot be said in household terms has no row: the
// sentence is the fallback, not a raw "(menu, prop)" pair.
test("a set row with no household mapping falls back to the sentence alone", () => {
  render(<Diff lines={radioChannel.lines} changes={radioChannel.changes} />);
  expect(screen.getByText(/Change the 2\.4 GHz radio/)).toBeInTheDocument();
  expect(screen.getAllByRole("listitem")).toHaveLength(1); // the op group only
});

// Boundary (synthetic — no stock fixture produces a first-time set): from is
// ABSENT on the wire when the property did not previously exist, and the row
// says so with an em dash rather than an empty slot.
test("a first-time property renders an em dash for its previous value", () => {
  render(
    <Diff
      lines={[{ text: "Rename Wi-Fi network 'MyHome' to 'Kitchen Wi-Fi'", detail: "…", kind: "set" }]}
      changes={[{ op: 0, menu: "/interface/wifi/configuration", key: "aw:wifi:cfg:home:2g", prop: "ssid", to: "Kitchen Wi-Fi" }]}
    />,
  );
  // The row is the inner list item — the one holding the dash.
  const row = screen.getByText("—").closest("li");
  expect(row).not.toBeNull();
  expect(row).toHaveTextContent("Kitchen Wi-Fi");
});

// Boundary (synthetic: none of the three pairs HOUSEHOLD maps can be cleared
// today, since none is in its menu's Unsettable). A cleared change (M5b spec
// §3.2) takes the property off the row: to is empty on the wire, and the
// sentence says the setting in words (§3.8). A row would put an empty box
// after the arrow, so the sentence stands alone, as it does for a property
// with no household mapping.
test("a cleared change shows its sentence, never an empty box", () => {
  const { container } = render(
    <Diff
      lines={[{ text: "Change address handout 'Home'", detail: "…", kind: "set" }]}
      changes={[{ op: 0, menu: "/ip/dhcp-server", key: "aw:net:main:dhcp", prop: "lease-time", from: "1d", to: "", cleared: true }]}
    />,
  );
  expect(screen.getByText("Change address handout 'Home'")).toBeInTheDocument();
  expect(screen.getAllByRole("listitem")).toHaveLength(1); // the op group only
  expect(container.querySelector(".aw-diff-to")).toBeNull();
});

// Task 13 (Maintain is Diff's first real consumer): all three of the
// screen's renderers carried line.detail — the raw RouterOS command — and
// the ruling keeps it, behind a COLLAPSED disclosure reusing the take-over
// wizard's summary wording. §1 keeps RouterOS jargon off the primary
// surface, so the commands must live inside the <details> and appear in
// none of the diff the household reads.
test("the raw commands ride behind a collapsed disclosure, never on the surface", () => {
  const { container } = render(<Diff lines={combined.lines} changes={combined.changes} details />);
  const det = container.querySelector("details");
  expect(det).not.toBeNull();
  // Collapsed by default: nothing raw is on offer until it is asked for.
  expect(det).not.toHaveAttribute("open");
  expect(det!.querySelector("summary")).toHaveTextContent("What Amberwall will send to your router");
  // Every line's command, in line order, inside the disclosure — and none
  // of it in the ol the household reads.
  const raw = det!.querySelector("pre")!.textContent ?? "";
  const commands = combined.lines.map((l) => l.detail);
  let at = -1;
  for (const command of commands) {
    const found = raw.indexOf(command);
    expect(found).toBeGreaterThan(at);
    at = found;
    expect(container.querySelector("ol.aw-diff")!.textContent).not.toContain(command);
  }
});

test("no disclosure renders when details is not asked for, or no line carries a command", () => {
  const { container: without } = render(<Diff lines={combined.lines} changes={combined.changes} />);
  expect(without.querySelector("details")).toBeNull();
  const { container: bare } = render(
    <Diff lines={[{ text: "Add Wi-Fi network 'X'", detail: "", kind: "add" }]} changes={[]} details />,
  );
  expect(bare.querySelector("details")).toBeNull();
});

// jsdom lays nothing out, so the rows' visual contract is pinned where it
// lives, in the sheet the browser consumes: the secondary role for the
// values, the previous value struck, the label and new value in full ink.
test("the rows' secondary role and struck-from contract live in the sheet", () => {
  const hearth = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "hearth.css"), "utf8");
  const rule = (selector: string) => {
    const m = hearth.match(new RegExp(`(?:^|\\n)${selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*\\{([^}]*)\\}`));
    if (!m) throw new Error(`no rule for ${selector} in hearth.css`);
    return m[1];
  };
  expect(rule(".aw-diff-change")).toMatch(/color:\s*var\(--muted\)/);
  expect(rule(".aw-diff-from")).toMatch(/text-decoration:\s*line-through/);
  expect(rule(".aw-diff-to")).toMatch(/color:\s*var\(--text\)/);
  // The disclosure's summary is an interactive element (Task 13): §7's
  // 44 px floor is the sheet's job, not a caller's. Wave B3 §5 folded this
  // block's private summary rule into the global one (styles.css), which
  // now carries every summary; the pin reads the rule from there.
  const styles = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "styles.css"), "utf8");
  expect(styles).toMatch(/(^|\n)summary\s*\{[^}]*min-height:\s*2\.75rem/);
});
