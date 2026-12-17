import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { PendingCountProvider } from "../components/PendingBanner";
import { vi } from "vitest";
import { passwordOnlyPreview } from "../testdata/preview";
import type { VPNPeer, VPNView } from "../api";
import { REFUSED, refuseWrites, SAYS_REFUSED, SAYS_UNRENDERABLE, UNRENDERABLE } from "../test/refusal";
import { VPN } from "./VPN";

// reconcile's VPNView on the wire: the VPN off, the internet address
// unknown (the common case — the address is unavailable for some
// connections), so no NAT kind, no peers.
const offView: VPNView = {
  enabled: false, endpointMode: "", endpointHost: "", listenPort: 13231,
  subnet: "10.44.0.0/24", natKind: "", carrierNatKnown: false, wanAddress: "", peers: [],
  enablePending: false,
};

const onView = (peers: VPNPeer[]): VPNView => ({
  enabled: true, endpointMode: "mikrotik-cloud", endpointHost: "abc123.sn.mynetname.net",
  listenPort: 13231, subnet: "10.44.0.0/24", natKind: "", carrierNatKnown: false, wanAddress: "", peers,
  enablePending: false,
});

// reconcile's PeerView on the wire. lastHandshake is omitempty on the Go
// side: a peer that has never handshaken carries no such key at all, and the
// three states hang on exactly that absence.
const peer = (over: Partial<VPNPeer> = {}): VPNPeer => ({
  key: "pub-peer-1", name: "Ada's phone", address: "10.44.0.2", allowLan: true,
  rx: 0, tx: 0, statusAge: -1, ...over,
});

// The two NAT messages (launch-safety spec O6), word for word: the carrier
// one, and the private one with the address and the port the bench router
// had (bench 2026-09-27). carrier and behindARouter are the verdicts that
// show them.
const CARRIER_NAT = "Your internet provider shares one public address among several customers (carrier-grade NAT), so devices outside your home can't reach this router. Remote access won't work until your provider gives you your own public address. Many providers will, if you ask.";
const PRIVATE_NAT = "This router reaches the internet through another router or modem: its internet address, 10.73.31.114, is a private one. For remote access from outside, that box must pass UDP port 13231 on to this router (a port forward), or be put in bridge mode. If it's your provider's box and you can't change it, ask them. If your provider gives this router a private address directly, remote access won't work until they give you a public one.";
const carrier = { natKind: "carrier", carrierNatKnown: true, wanAddress: "100.64.0.5" } as const;
const behindARouter = { natKind: "private", carrierNatKnown: true, wanAddress: "10.73.31.114" } as const;
const NEVER_HELP = "Check that the QR code was scanned into the WireGuard app, that your home address works from outside, and that your provider allows incoming connections.";
const CONFIG = "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress    = 10.44.0.2/32\nDNS        = 10.44.0.1\n\n[Peer]\nPublicKey           = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nEndpoint            = abc123.sn.mynetname.net:13231\nAllowedIPs          = 0.0.0.0/0\nPersistentKeepalive = 25";
// getByText compares the expected string against the element's
// whitespace-collapsed text, so the multiline config is matched in its
// collapsed form.
const CONFIG_FLAT = CONFIG.replace(/\s+/g, " ");
// A second mint's config: one base64 block differs, everything else is the
// same shape — the two codes must be distinguishable in the document for
// the dead-code pin (a panel that shows the old code after the old key was
// revoked would otherwise be indistinguishable from one showing the new).
const CONFIG_B = CONFIG.replace("AAAAAAAAAA", "CCCCCCCCCC");
const CONFIG_B_FLAT = CONFIG_B.replace(/\s+/g, " ");

// calls records every write; reads of GET /vpn re-answer with `then` after
// the first, so a write's own refetch sees the state it made.
let calls: string[] = [];
function mockVPN(v: VPNView, opts: { then?: VPNView; created?: unknown; createStatus?: number; createError?: string } = {}) {
  let reads = 0;
  calls = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    const method = init?.method ?? "GET";
    // The docked tray reads the same preview Maintain confirms with — a POST,
    // but a read: answered first, never recorded among the writes.
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(passwordOnlyPreview), { status: 200 });
    if (method !== "GET") calls.push(`${method} ${u} ${String(init?.body ?? "")}`);
    if (method === "POST" && u.includes("/vpn/peers")) {
      if ((opts.createStatus ?? 201) >= 400) {
        return new Response(JSON.stringify({ error: opts.createError ?? "the router has not been given its internet name yet" }),
          { status: opts.createStatus });
      }
      return new Response(JSON.stringify(opts.created ?? { key: "k", name: "n", config: "c" }),
        { status: opts.createStatus ?? 201 });
    }
    if (method === "DELETE" && u.includes("/vpn/peers")) return new Response(null, { status: 204 });
    if (method === "POST" && (u.includes("/vpn/enable") || u.includes("/vpn/disable"))) {
      return new Response(JSON.stringify({ at: "", user: "ajay", source: "vpn", baseVersion: 1, intent: "" }),
        { status: 200 });
    }
    if (u.includes("/vpn")) {
      reads++;
      return new Response(JSON.stringify(reads > 1 && opts.then !== undefined ? opts.then : v), { status: 200 });
    }
    return new Response("{}", { status: 404 });
  }));
}

function renderVPN() {
  // The provider mounts under every tray-bearing render (Wave C §2): the
  // screen's saves call its refresh(), and mockVPN's own /draft/preview
  // answer feeds the count.
  return render(
    <MemoryRouter>
      <PendingCountProvider>
        <VPN />
      </PendingCountProvider>
    </MemoryRouter>,
  );
}

test("the off state shows what it does and both endpoint options, with neither selected", async () => {
  mockVPN(offView);
  renderVPN();
  expect(await screen.findByRole("heading", { name: "Reach your home network from anywhere" })).toBeInTheDocument();
  expect(screen.getByText(
    "Amberwall can set up a private tunnel to your home. Your phone or laptop connects to it and behaves as if it were at home — including ad and tracker blocking.",
  )).toBeInTheDocument();
  const cloud = screen.getByRole("radio", { name: "Use MikroTik's free address service" });
  const manual = screen.getByRole("radio", { name: "Use a name I already own" });
  expect(cloud).not.toBeChecked();
  expect(manual).not.toBeChecked();
});

// Docs spec §6.7 N3: the address-service card made a claim that was false —
// the threat feeds, the blocklists and the notification services all contact
// companies' servers too. The card says what the service does, and nothing
// about what Amberwall never does.
test("the address service card makes no only-time claim", async () => {
  mockVPN(offView);
  renderVPN();
  await screen.findByRole("heading", { name: "Reach your home network from anywhere" });
  expect(screen.getByText(/asks MikroTik for a name like abc123\.sn\.mynetname\.net\./)).toBeInTheDocument();
  expect(screen.queryByText(/only time Amberwall/)).not.toBeInTheDocument();
});

// Decision 3: the endpoint has no default, so the VPN cannot be enabled until
// one is chosen — and the refusal happens in the browser, with nothing sent.
test("enabling with no option chosen is refused client-side", async () => {
  mockVPN(offView);
  renderVPN();
  await screen.findByRole("heading", { name: "Reach your home network from anywhere" });
  await userEvent.click(screen.getByRole("button", { name: "Turn on" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Choose one of the two options first.");
  expect(calls.some((c) => c.includes("/vpn/enable"))).toBe(false);
});

// The manual option needs the hostname in the same breath: EnableVPN refuses
// a manual mode with no host, and the form says so before anything is sent.
test("choosing the owned-name option without typing a name is refused client-side", async () => {
  mockVPN(offView);
  renderVPN();
  await screen.findByRole("heading", { name: "Reach your home network from anywhere" });
  await userEvent.click(screen.getByRole("radio", { name: "Use a name I already own" }));
  await userEvent.click(screen.getByRole("button", { name: "Turn on" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Type the name you already own.");
  expect(calls.some((c) => c.includes("/vpn/enable"))).toBe(false);
});

test("choosing the cloud service posts the mode and offers the review", async () => {
  mockVPN(offView, { then: onView([]) });
  renderVPN();
  await screen.findByRole("heading", { name: "Reach your home network from anywhere" });
  await userEvent.click(screen.getByRole("radio", { name: "Use MikroTik's free address service" }));
  await userEvent.click(screen.getByRole("button", { name: "Turn on" }));
  await waitFor(() =>
    expect(calls.some((c) => c.startsWith("POST") && c.includes("/vpn/enable") && c.includes("mikrotik-cloud"))).toBe(true),
  );
  // Task 15: enable now lands on an outcome sentence (its focus
  // destination) in the on-state branch — asserted by text, because the
  // tray below is ALSO role="status" and findByRole("status") is ambiguous
  // with both on the page. Fix round 1: the destination is pinned by
  // identity, not merely present.
  const outcome = await screen.findByText(/Remote access is switching on/);
  expect(outcome).toBeInTheDocument();
  // findBy can resolve before the mount effect that moves focus has
  // flushed, so the landing itself is a waitFor (same race Takeover's
  // reveal pins hit).
  await waitFor(() => expect(outcome).toHaveFocus());
  expect(await screen.findByText("They are saved here. Your router is still running what it had before.")).toBeInTheDocument();
  // The working document read back is an enabled one, so the screen turns over.
  expect(await screen.findByRole("button", { name: "Add a device" })).toBeInTheDocument();
});

// Task 15 fix round 1: disable is the same swap in reverse — the Turn off
// button that asked is gone with the on-state branch — so the outcome
// sentence in the off-state branch is pinned the same way, by identity.
test("turning remote access off lands the focus on the outcome sentence", async () => {
  mockVPN(onView([]), { then: offView });
  renderVPN();
  await userEvent.click(await screen.findByRole("button", { name: "Turn off remote access" }));
  const outcome = await screen.findByText(/Turning remote access off is part of the change waiting for your review/);
  await waitFor(() => expect(outcome).toHaveFocus());
});

test("choosing the owned-name option posts the typed host", async () => {
  mockVPN(offView, { then: onView([]) });
  renderVPN();
  await screen.findByRole("heading", { name: "Reach your home network from anywhere" });
  await userEvent.click(screen.getByRole("radio", { name: "Use a name I already own" }));
  await userEvent.type(screen.getByLabelText("Your hostname"), "home.example.com");
  await userEvent.click(screen.getByRole("button", { name: "Turn on" }));
  await waitFor(() =>
    expect(calls.some((c) => c.startsWith("POST") && c.includes("/vpn/enable") && c.includes("home.example.com"))).toBe(true),
  );
});

// Each kind its own message, carried by natKind alone: carrier-grade NAT
// can't be reached from outside, and a private address sits behind another
// router or modem, so its message names the address and the WireGuard port
// the view carries. A public address, and an UNKNOWN one (carrierNatKnown
// false), say nothing at all — never a reassurance.
test("the NAT message is the carrier one or the private one by natKind, and nothing for a public or unknown address", async () => {
  mockVPN({ ...offView, ...carrier });
  const { unmount } = renderVPN();
  expect(await screen.findByText(CARRIER_NAT)).toBeInTheDocument();
  expect(screen.queryByText(PRIVATE_NAT)).not.toBeInTheDocument();
  unmount();

  mockVPN({ ...offView, ...behindARouter });
  const second = renderVPN();
  expect(await screen.findByText(PRIVATE_NAT)).toBeInTheDocument();
  expect(screen.queryByText(CARRIER_NAT)).not.toBeInTheDocument();
  second.unmount();

  // The address and the port are the view's own, not the bench router's.
  mockVPN({ ...offView, ...behindARouter, wanAddress: "192.168.1.20", listenPort: 51820 });
  const third = renderVPN();
  expect(await screen.findByText(PRIVATE_NAT.replace("10.73.31.114", "192.168.1.20").replace("13231", "51820"))).toBeInTheDocument();
  third.unmount();

  for (const v of [{ ...offView, natKind: "", carrierNatKnown: true, wanAddress: "81.2.69.142" } as const, offView]) {
    mockVPN(v);
    const quiet = renderVPN();
    expect(await screen.findByRole("heading", { name: "Reach your home network from anywhere" })).toBeInTheDocument();
    expect(screen.queryByText(CARRIER_NAT)).not.toBeInTheDocument();
    expect(screen.queryByText(PRIVATE_NAT)).not.toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    quiet.unmount();
  }
});

// The common failure is not left as a bare label: the help names the three
// things worth checking.
test("a peer with no lastHandshake renders Never connected and the help sentence", async () => {
  mockVPN(onView([peer()]));
  renderVPN();
  expect(await screen.findByText("Never connected")).toBeInTheDocument();
  expect(screen.getByText(NEVER_HELP)).toBeInTheDocument();
  // What the peer may reach, in the same words the add form asked.
  expect(screen.getByText("Reach my home network")).toBeInTheDocument();
});

// §12's "a warning everywhere it is relevant", and the case the check exists
// for: the tunnel is ON and physically cannot work, so the on state says so
// too — on the endpoint card, and beside a never-connected peer's help (the
// exact moment a household is told to "check that your provider allows
// incoming connections" is when Amberwall already knows the answer). The
// sentence is the off state's own, so one verdict has one wording, and so is
// the private one's.
test("the carrier-NAT warning shows on the endpoint card and beside a never-connected peer while the VPN is on", async () => {
  mockVPN({ ...onView([peer()]), ...carrier });
  renderVPN();
  expect(await screen.findByText("Never connected")).toBeInTheDocument();
  expect(screen.getByText(NEVER_HELP)).toBeInTheDocument();
  expect(screen.getAllByText(CARRIER_NAT).length).toBe(2);
});

test("the private-address message shows on the endpoint card and beside a never-connected peer while the VPN is on", async () => {
  mockVPN({ ...onView([peer()]), ...behindARouter });
  renderVPN();
  expect(await screen.findByText("Never connected")).toBeInTheDocument();
  expect(screen.getByText(NEVER_HELP)).toBeInTheDocument();
  expect(screen.getAllByText(PRIVATE_NAT).length).toBe(2);
  expect(screen.queryByText(CARRIER_NAT)).not.toBeInTheDocument();
});

// Still never a reassurance: an UNKNOWN address (carrierNatKnown false)
// renders nothing in the on state either.
test("an unknown carrier-NAT verdict stays silent while the VPN is on", async () => {
  mockVPN(onView([peer()]));
  renderVPN();
  expect(await screen.findByRole("button", { name: "Add a device" })).toBeInTheDocument();
  expect(screen.queryByText(CARRIER_NAT)).not.toBeInTheDocument();
  expect(screen.queryByText(PRIVATE_NAT)).not.toBeInTheDocument();
});

// Between "Turn on" and its apply, the view reads the working document (the
// screen shows the full on state) while every peer action reads the CURRENT
// document and refuses. So a pending enable swaps "Add a device" for a
// sentence saying why, and the docked tray offers the review — the
// household is told their change is waiting, not told to switch on the
// thing they just switched on.
// Wave C §2: the tray comes from the shell's count now, so this renders the
// real provider — a fresh load onto a parked enable offers the review
// because the count says so, not because the screen raised a flag.
test("a pending enable shows the change as waiting to be reviewed, not as addable", async () => {
  mockVPN({ ...onView([]), enablePending: true });
  renderVPN();
  expect(await screen.findByText("Switching remote access on is part of the change waiting for your review.")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Add a device" })).not.toBeInTheDocument();
  const tray = await screen.findByRole("status");
  const review = within(tray).getByRole("link", { name: "Review & apply" });
  expect(review).toHaveAttribute("href", "/maintain");
});

// The name is router-derived state (spec §7): on every fresh cloud-mode
// enable there is a window — until the first /ip/cloud poll succeeds — where
// the host is legitimately empty. That window must not read the blank
// "Devices reach your home at , port 13231." the original Critical quoted:
// the card says what is happening instead, in plain text — an ordinary
// transient state, not an alarm.
test("an endpoint name that has not arrived yet reads as the router still being named, never a blank", async () => {
  mockVPN({ ...onView([]), endpointHost: "" });
  renderVPN();
  expect(await screen.findByText(/still being given its internet name/)).toBeInTheDocument();
  expect(screen.queryByText("Devices reach your home at , port 13231.")).not.toBeInTheDocument();
});

test("a peer with a recent lastHandshake renders Connected now", async () => {
  mockVPN(onView([peer({ lastHandshake: new Date(Date.now() - 30_000).toISOString() })]));
  renderVPN();
  expect(await screen.findByText("Connected now")).toBeInTheDocument();
});

test("a peer with an older lastHandshake renders Last connected with how long ago", async () => {
  mockVPN(onView([peer({ lastHandshake: new Date(Date.now() - 2 * 3_600_000 - 60_000).toISOString() })]));
  renderVPN();
  expect(await screen.findByText("Last connected 2 h ago")).toBeInTheDocument();
});

// The one-time contract, in the UI: the panel appears after the router has
// confirmed, carries the config's text and the warning, and closes only
// through its own button — never Escape, never a click outside.
test("the QR panel renders the config's text and the warning, and only closes via I've scanned it", async () => {
  mockVPN(onView([]), { created: { key: "pub-new", name: "Ada's phone", config: CONFIG } });
  renderVPN();
  await userEvent.click(await screen.findByRole("button", { name: "Add a device" }));
  await userEvent.type(screen.getByLabelText("Name"), "Ada's phone");
  await userEvent.click(screen.getByRole("radio", { name: "Reach my home network" }));
  await userEvent.click(screen.getByRole("button", { name: "Add this device" }));
  expect(await screen.findByRole("heading", { name: "Scan this with the WireGuard app" })).toBeInTheDocument();
  expect(screen.getByText(CONFIG_FLAT)).toBeInTheDocument();
  expect(screen.getByText(
    "This is the only time this configuration is shown. If you close it before scanning, remove the device and add it again.",
  )).toBeInTheDocument();
  await userEvent.keyboard("{Escape}");
  expect(screen.getByRole("heading", { name: "Scan this with the WireGuard app" })).toBeInTheDocument();
  // A click on the page outside the panel is not a close either — the
  // endpoint card's heading, now that the screen itself carries no h1
  // (the shell's app-bar title is the page heading).
  await userEvent.click(screen.getByRole("heading", { name: "Your home's address" }));
  expect(screen.getByRole("heading", { name: "Scan this with the WireGuard app" })).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "I've scanned it" }));
  expect(screen.queryByRole("heading", { name: "Scan this with the WireGuard app" })).not.toBeInTheDocument();
});

// Show-once: after the panel closes, the config — private key and all — is
// gone from the document, not merely hidden.
test("after closing, the config is gone from the DOM", async () => {
  mockVPN(onView([]), { created: { key: "pub-new", name: "Ada's phone", config: CONFIG } });
  renderVPN();
  await userEvent.click(await screen.findByRole("button", { name: "Add a device" }));
  await userEvent.type(screen.getByLabelText("Name"), "Ada's phone");
  await userEvent.click(screen.getByRole("radio", { name: "Reach my home network" }));
  await userEvent.click(screen.getByRole("button", { name: "Add this device" }));
  expect(await screen.findByText(CONFIG_FLAT)).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "I've scanned it" }));
  expect(screen.queryByText(CONFIG_FLAT)).not.toBeInTheDocument();
  expect(screen.queryByRole("img", { name: "WireGuard configuration QR code" })).not.toBeInTheDocument();
});

// Task 4's ruling: the shell's app-bar title is the page heading, and a
// screen that carries a second h1 defeats it. axe's page-has-heading-one
// only checks that at least one exists, so no sweep catches a screen that
// forgets — every screen task pins its own absence instead.
test("the screen carries no h1 of its own", async () => {
  mockVPN(onView([peer()]));
  renderVPN();
  expect(await screen.findByText("Ada's phone")).toBeInTheDocument();
  expect(document.querySelector("h1")).toBeNull();
});

// The Add path mints a shown-once config too. Its submit button unmounts
// with the form, so without the hand-off focus would fall to <body> while
// the code appears at the top of the page. Same heading, same inertness.
test("after adding a device, focus announces the new code's heading", async () => {
  mockVPN(onView([]), { created: { key: "pub-new", name: "Ada's phone", config: CONFIG } });
  renderVPN();
  await userEvent.click(await screen.findByRole("button", { name: "Add a device" }));
  await userEvent.type(screen.getByLabelText("Name"), "Ada's phone");
  await userEvent.click(screen.getByRole("radio", { name: "Reach my home network" }));
  await userEvent.click(screen.getByRole("button", { name: "Add this device" }));
  const heading = await screen.findByRole("heading", { name: "Scan this with the WireGuard app" });
  await waitFor(() => expect(document.activeElement).toBe(heading));
});

// Nothing is sent until the dialog is answered — asserted on what was SENT,
// not what is shown (the Task 9 lesson: a dialog whose Cancel quietly
// committed was caught only by the calls list, never by the screen).
test("Remove's confirm sends nothing until it is answered, and Keep it sends nothing", async () => {
  mockVPN(onView([peer()]));
  renderVPN();
  expect(await screen.findByText("Ada's phone")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Remove Ada's phone" }));
  const dialog = await screen.findByRole("alertdialog", { name: "Remove Ada's phone?" });
  // The body informs, in the household's words: what happens to the device.
  expect(dialog).toHaveTextContent("will not be able to reach your home network");
  expect(calls).toEqual([]);
  await userEvent.click(screen.getByRole("button", { name: "Keep it" }));
  expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  expect(calls).toEqual([]);
});

// The instant path, behind the house confirm (the corrected F5): removing a
// peer revokes that device's config for good. The control is named for the
// device — the Devices pause ruling applied to a list where several peers
// each carry a Remove.
test("Remove takes the peer off the router once its confirm is answered", async () => {
  mockVPN(onView([peer()]), { then: onView([]) });
  renderVPN();
  expect(await screen.findByText("Ada's phone")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Remove Ada's phone" }));
  await userEvent.click(await screen.findByRole("button", { name: "Remove it" }));
  await waitFor(() =>
    expect(calls.some((c) => c.startsWith("DELETE") && c.includes("/vpn/peers/pub-peer-1"))).toBe(true),
  );
  // Fix round 1: the acted-on row unmounts with the refetch, so focus would
  // fall to <body> — and a removal that says nothing reads, a moment later,
  // like a removal that failed. The confirmation says it in words and takes
  // the focus (inert paragraph: a reading position, never an activation).
  const note = await screen.findByText("Ada's phone can no longer reach home.");
  await waitFor(() => expect(document.activeElement).toBe(note));
  expect(screen.queryByText("Ada's phone")).not.toBeInTheDocument();
});

// Fix round 1: between the removal half of a Replace resolving — the old
// key revoked for real — and the add resolving, a panel that still showed
// the old code would be advertising a configuration the router has already
// discarded: mid-scan, a household would scan a dead code. The second mint
// is held back here so that window is observable.
test("confirming a Replace takes the old code off the screen before anything is sent, and the panel names its device", async () => {
  let mints = 0;
  let reads = 0;
  // A holder, not a bare let: the assignment happens inside the fetch
  // closure, and TypeScript narrows a bare `let` to null at the call site.
  const secondMint: { release: ((config: string) => void) | null } = { release: null };
  const localCalls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    const method = init?.method ?? "GET";
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(passwordOnlyPreview), { status: 200 });
    if (method !== "GET") localCalls.push(`${method} ${u} ${String(init?.body ?? "")}`);
    if (method === "POST" && u.includes("/vpn/peers")) {
      mints++;
      if (mints === 1) {
        return new Response(JSON.stringify({ key: "pub-new", name: "Ada's phone", config: CONFIG }), { status: 201 });
      }
      return new Promise<Response>((resolve) => {
        secondMint.release = (config: string) =>
          resolve(new Response(JSON.stringify({ key: "pub-new2", name: "Ada's phone", config }), { status: 201 }));
      });
    }
    if (method === "DELETE" && u.includes("/vpn/peers")) return new Response(null, { status: 204 });
    if (u.includes("/vpn")) {
      reads++;
      return new Response(JSON.stringify(reads > 1 ? onView([peer({ key: "pub-new" })]) : onView([])), { status: 200 });
    }
    return new Response("{}", { status: 404 });
  }));
  renderVPN();
  await userEvent.click(await screen.findByRole("button", { name: "Add a device" }));
  await userEvent.type(screen.getByLabelText("Name"), "Ada's phone");
  await userEvent.click(screen.getByRole("radio", { name: "Reach my home network" }));
  await userEvent.click(screen.getByRole("button", { name: "Add this device" }));
  expect(await screen.findByText(CONFIG_FLAT)).toBeInTheDocument();
  // The panel stays OPEN — the household has not scanned yet, or is
  // re-scanning — and the row's Replace is reachable below it (the panel is
  // deliberately non-modal). This is exactly the state in which a mid-scan
  // household would confirm a Replace.
  await userEvent.click(screen.getByRole("button", { name: "Replace Ada's phone" }));
  await userEvent.click(await screen.findByRole("button", { name: "Replace the code" }));
  await waitFor(() =>
    expect(localCalls.some((c) => c.startsWith("DELETE") && c.includes("/vpn/peers/pub-new"))).toBe(true),
  );
  // The old key is revoked server-side, and the old code is NOT on screen:
  // the panel cleared at the confirm, before the removal was ever sent.
  expect(screen.queryByText(CONFIG_FLAT)).not.toBeInTheDocument();
  expect(screen.queryByRole("img", { name: "WireGuard configuration QR code" })).not.toBeInTheDocument();
  // The new mint lands in an empty slot, and the panel says whose code it
  // is — a nameless panel could be showing a previous device's code and
  // nobody could tell.
  secondMint.release?.(CONFIG_B);
  expect(await screen.findByText(CONFIG_B_FLAT)).toBeInTheDocument();
  expect(screen.getByText("This is the code for Ada's phone.")).toBeInTheDocument();
});

// Replace is remove-and-add in one action (spec §11), with the peer's own
// name and reach, and the new config shown once — behind the house confirm,
// because the old configuration is lost the moment the action runs.
test("Replace removes and adds in one action, shows the new config once, and focus announces it", async () => {
  mockVPN(onView([peer()]), { created: { key: "pub-new", name: "Ada's phone", config: CONFIG } });
  renderVPN();
  expect(await screen.findByText("Ada's phone")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Replace Ada's phone" }));
  await userEvent.click(await screen.findByRole("button", { name: "Replace the code" }));
  await waitFor(() =>
    expect(calls.some((c) => c.startsWith("DELETE") && c.includes("/vpn/peers/pub-peer-1"))).toBe(true),
  );
  await waitFor(() =>
    expect(calls.some((c) => {
      if (!(c.startsWith("POST") && c.includes("/vpn/peers"))) return false;
      const body = JSON.parse(c.split(" ").slice(2).join(" ")) as { name: string; allowLan: boolean };
      return body.name === "Ada's phone" && body.allowLan === true;
    })).toBe(true),
  );
  expect(await screen.findByRole("heading", { name: "Scan this with the WireGuard app" })).toBeInTheDocument();
  // The shown-once hand-off (Task 10): ConfirmDialog has restored focus to
  // the Replace button while the brand-new code appeared elsewhere — so the
  // screen hands focus to the new panel's HEADING. An inert element: it is
  // announced, it is not modal, and no activation on it can dismiss or
  // regenerate the code.
  const heading = screen.getByRole("heading", { name: "Scan this with the WireGuard app" });
  expect(heading).toHaveAttribute("tabindex", "-1");
  await waitFor(() => expect(document.activeElement).toBe(heading));
});

// Nothing is sent until the dialog is answered — the brief's own RED term,
// and the Task 9 lesson's direct application to the action whose worst case
// is a household locked out of its own home.
// Wave B2 §1: the form the opener asked for opens onto its first field — the
// Name input — because the opener unmounted the moment the form replaced it.
test("Add a device opens the form onto the Name field", async () => {
  mockVPN(onView([peer()]));
  renderVPN();
  await screen.findByText("Ada's phone");
  await userEvent.click(screen.getByRole("button", { name: "Add a device" }));
  expect(screen.getByLabelText("Name")).toHaveFocus();
});

test("Replace asks for confirmation and sends nothing until it is answered", async () => {
  mockVPN(onView([peer()]), { created: { key: "pub-new", name: "Ada's phone", config: CONFIG } });
  renderVPN();
  expect(await screen.findByText("Ada's phone")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Replace Ada's phone" }));
  const dialog = await screen.findByRole("alertdialog", { name: "Replace Ada's phone's code?" });
  // The body informs and does not discourage: the old code stops, a new one
  // is shown once, and the practical advice rides along.
  expect(dialog).toHaveTextContent("stops working");
  expect(dialog).toHaveTextContent("shown once");
  expect(calls).toEqual([]);
  await userEvent.click(screen.getByRole("button", { name: "Keep the old code" }));
  expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  expect(calls).toEqual([]);
});

// Wave B2 §1: the Cancel that closes the form hands focus to the control
// that opened it — the "Add a device" button remounts as the form leaves.
test("the add form's Cancel hands focus back to Add a device", async () => {
  mockVPN(onView([peer()]));
  renderVPN();
  await screen.findByText("Ada's phone");
  await userEvent.click(screen.getByRole("button", { name: "Add a device" }));
  await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.queryByLabelText("Name")).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Add a device" })).toHaveFocus();
});

// Wave B2 §2: the removal and error slots live in the DEVICES card — the
// card whose rows the actions act on — not at the page foot.
test("a failed add's error lands in the New device card and takes the focus", async () => {
  mockVPN(onView([peer()]), {
    createStatus: 502,
    createError: "the router has not been given its internet name yet",
  });
  renderVPN();
  await screen.findByText("Ada's phone");
  await userEvent.click(screen.getByRole("button", { name: "Add a device" }));
  await userEvent.type(screen.getByLabelText("Name"), "The new phone");
  await userEvent.click(screen.getByRole("radio", { name: "Reach my home network" }));
  await userEvent.click(screen.getByRole("button", { name: "Add this device" }));
  const err = await screen.findByText("the router has not been given its internet name yet");
  const card = screen.getByText("New device").parentElement!;
  expect(card).toContainElement(err);
  await waitFor(() => expect(err).toHaveFocus());
});

// Wave B2 §1: the slot is keyed PER REMOVAL — a second removal in one visit
// is a new event and takes the focus the way the first did. Unkeyed, the
// first removal's sentence is reconciled in place and the second removal
// leaves focus on <body> the moment its row unmounts with the refetch.
test("a second removal in one visit takes the focus again, in the devices card", async () => {
  const two = onView([peer(), peer({ key: "pub-peer-2", name: "The laptop", address: "10.44.0.3" })]);
  const one = onView([peer({ key: "pub-peer-2", name: "The laptop", address: "10.44.0.3" })]);
  const none = onView([]);
  const reads = [two, one, none];
  let n = 0;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    const method = init?.method ?? "GET";
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(passwordOnlyPreview), { status: 200 });
    if (method === "DELETE" && u.includes("/vpn/peers")) return new Response(null, { status: 204 });
    if (u.includes("/vpn")) {
      const v = reads[Math.min(n, reads.length - 1)];
      n += 1;
      return new Response(JSON.stringify(v), { status: 200 });
    }
    return new Response("{}", { status: 404 });
  }));
  renderVPN();
  await screen.findByText("Ada's phone");
  await userEvent.click(screen.getByRole("button", { name: "Remove Ada's phone" }));
  await userEvent.click(await screen.findByRole("button", { name: "Remove it" }));
  const firstNote = await screen.findByText("Ada's phone can no longer reach home.");
  await waitFor(() => expect(document.activeElement).toBe(firstNote));
  // The devices card carries the sentence (§2), not the page foot.
  const section = screen.getByText("Your devices").parentElement!;
  expect(section).toContainElement(firstNote);

  await userEvent.click(screen.getByRole("button", { name: "Remove The laptop" }));
  await userEvent.click(await screen.findByRole("button", { name: "Remove it" }));
  const secondNote = await screen.findByText("The laptop can no longer reach home.");
  await waitFor(() => expect(document.activeElement).toBe(secondNote));
});

// Wave B2 §1: the error slot is keyed PER FAILURE, the same shape the
// removal slot takes — a second failed action is a new event.
test("a second failed removal announces itself again and takes the focus", async () => {
  mockVPN(onView([peer()]));
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    const method = init?.method ?? "GET";
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(passwordOnlyPreview), { status: 200 });
    if (method === "DELETE" && u.includes("/vpn/peers")) {
      return new Response(JSON.stringify({ error: "the router did not answer" }), { status: 503 });
    }
    if (u.includes("/vpn")) return new Response(JSON.stringify(onView([peer()])), { status: 200 });
    return new Response("{}", { status: 404 });
  }));
  renderVPN();
  await screen.findByText("Ada's phone");
  await userEvent.click(screen.getByRole("button", { name: "Remove Ada's phone" }));
  await userEvent.click(await screen.findByRole("button", { name: "Remove it" }));
  const err = await screen.findByText(/the router did not answer/);
  await waitFor(() => expect(document.activeElement).toBe(err));
  const section = screen.getByText("Your devices").parentElement!;
  expect(section).toContainElement(err);

  await userEvent.click(screen.getByRole("button", { name: "Remove Ada's phone" }));
  await userEvent.click(await screen.findByRole("button", { name: "Remove it" }));
  const err2 = await screen.findByText(/the router did not answer/);
  await waitFor(() => expect(document.activeElement).toBe(err2));
});

// Fix round 1: the removal half of Replace can succeed while the add half
// fails — the old key is revoked and the peer is really gone, so the screen
// must refetch (its re-read moves only the peers' status, so nothing else
// corrects the list) and must say the removal happened even though the
// replacement did not.
test("a Replace whose add fails after its removal succeeded refetches and says the old device is gone", async () => {
  mockVPN(onView([peer()]), { then: onView([]), createStatus: 409 });
  renderVPN();
  expect(await screen.findByText("Ada's phone")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Replace Ada's phone" }));
  await userEvent.click(await screen.findByRole("button", { name: "Replace the code" }));
  expect(await screen.findByText(
    "The old device was removed, but the new one could not be added: the router has not been given its internet name yet",
  )).toBeInTheDocument();
  // Fix round 1: the refetch removed the row — and with it the Replace
  // button the dialog had just restored focus to. The error sentence takes
  // the focus instead: the worst moment to strand a keyboard or screen-
  // reader user is the moment the device has lost access with no
  // replacement, and role="alert" alone leaves them at <body>.
  const alertLine = screen.getByText(
    "The old device was removed, but the new one could not be added: the router has not been given its internet name yet",
  );
  await waitFor(() => expect(document.activeElement).toBe(alertLine));
  // The refetch ran: the card for a peer the router no longer holds is gone.
  await waitFor(() => expect(screen.queryByText("Ada's phone")).not.toBeInTheDocument());
  expect(calls.some((c) => c.startsWith("DELETE") && c.includes("/vpn/peers/pub-peer-1"))).toBe(true);
});

// Fix round 1 (the plan's other gap): a household that can turn the VPN on
// can turn it off. DisableVPN parks a draft like every other configuration
// change, so the control mirrors Turn on exactly — one quiet action, the
// draft, the review — with no confirmation of its own. The line under it is
// plain because the cycle is safe: peers stay in the document and the router
// keeps its key, so re-enabling brings every config already handed out back.
test("Turn off remote access parks the draft and offers the review", async () => {
  mockVPN(onView([]), { then: offView });
  renderVPN();
  await screen.findByRole("button", { name: "Add a device" });
  expect(screen.getByText("Your devices stay set up. Turning this back on brings them back.")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Turn off remote access" }));
  await waitFor(() => expect(calls.some((c) => c.startsWith("POST") && c.includes("/vpn/disable"))).toBe(true));
  expect(await screen.findByText("They are saved here. Your router is still running what it had before.")).toBeInTheDocument();
  // The working document read back is an off one, so the screen turns over.
  expect(await screen.findByRole("heading", { name: "Reach your home network from anywhere" })).toBeInTheDocument();
});

// ── B2: a failed first read must say so ─────────────────────────────────────

// The mount read's rejection used to be dropped on the floor, leaving
// "Loading…" on screen for ever.
test("a failed first read says so instead of loading for ever", async () => {
  vi.stubGlobal("fetch", vi.fn(async () =>
    new Response(JSON.stringify({ error: "the VPN state could not be read" }), { status: 500 })));
  render(<MemoryRouter><VPN /></MemoryRouter>);
  expect(await screen.findByRole("alert")).toHaveTextContent("the VPN state could not be read");
  expect(screen.getByRole("button", { name: "Try again" })).toBeInTheDocument();
});

// ── Fix round 1: a failed reload has somewhere to be seen ──────────────────

// load() is also the re-read after every mutation, and err was consumed only
// by the !view gate — so a refetch that failed after a good load was stored
// and never rendered anywhere. The body-level alert (Network's B4 shape)
// gives it somewhere to be seen, beside the screen that stays up.
test("a failed reload after turning the VPN off says so and keeps the screen", async () => {
  let reads = 0;
  const calls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "POST" && u.includes("/vpn/disable")) {
      calls.push(`POST ${u}`);
      return new Response(JSON.stringify({}), { status: 200 });
    }
    reads++;
    if (reads === 1) return new Response(JSON.stringify(onView([peer()])), { status: 200 });
    return new Response(JSON.stringify({ error: "the VPN state could not be re-read" }), { status: 500 });
  }));
  render(<MemoryRouter><VPN /></MemoryRouter>);
  await screen.findByText("Ada's phone");
  await userEvent.click(screen.getByRole("button", { name: "Turn off remote access" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("the VPN state could not be re-read");
  // The screen it was showing survives: the peer list is still rendered.
  expect(screen.getByText("Ada's phone")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Try again" })).not.toBeInTheDocument();
});

// ── Fix wave, finding 4: the same defect B10 fixed, on radios ──────────────

// JSX drops the whitespace between an element and text on the next line, so
// each of these radios rendered glued to its own label ("◦Reach my home
// network"). Task 3's audit checked type="checkbox" and these four are
// type="radio" — which is exactly why they survived. The space is a
// rendered-DOM fact, so it is asserted on the label's textContent, not on
// the source. The per-device pair is a security-relevant choice — what the
// device may reach — and is the pair a household actually reads.
test("a radio and its label are separated by a space", async () => {
  mockVPN(offView);
  renderVPN();
  await screen.findByRole("heading", { name: "Reach your home network from anywhere" });
  for (const name of ["Use MikroTik's free address service", "Use a name I already own"]) {
    const input = screen.getByRole("radio", { name });
    expect(input.closest("label")?.textContent).toMatch(/^\s/);
  }
  mockVPN(onView([]));
  renderVPN();
  await screen.findByRole("button", { name: "Add a device" });
  await userEvent.click(screen.getByRole("button", { name: "Add a device" }));
  await screen.findByText("What the device may reach");
  for (const name of ["Reach my home network", "Only use my home internet connection"]) {
    const input = screen.getByRole("radio", { name });
    expect(input.closest("label")?.textContent).toMatch(/^\s/);
  }
});

// Review round 1, finding 8: a stale error from a failed add must not
// outlive the form it belonged to — not after Cancel, and not when the
// household reopens the form.
test("cancelling a failed add clears the error, on close and on reopen", async () => {
  mockVPN(onView([peer()]), {
    createStatus: 502,
    createError: "the router has not been given its internet name yet",
  });
  renderVPN();
  await screen.findByText("Ada's phone");
  await userEvent.click(screen.getByRole("button", { name: "Add a device" }));
  await userEvent.type(screen.getByLabelText("Name"), "The new phone");
  await userEvent.click(screen.getByRole("radio", { name: "Reach my home network" }));
  await userEvent.click(screen.getByRole("button", { name: "Add this device" }));
  expect(await screen.findByText("the router has not been given its internet name yet")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
  await userEvent.click(screen.getByRole("button", { name: "Add a device" }));
  expect(screen.queryByText("the router has not been given its internet name yet")).not.toBeInTheDocument();
});

// --- Wave C §3: the shown-once panel and the paths that retire it -----------
//
// The panel is one screen-level slot, and the household's word for what is
// in it is "the code for <device>". Three paths retire a code:
// I've-scanned-it, a Replace, and — the defect — a Remove of the device
// whose code is on screen, which used to leave a revoked key labelled "the
// only time this configuration is shown". A Replace of a DIFFERENT device
// also hides the on-screen code, and used to do it silently; an Add hides
// it too, and said nothing.

// Serves each GET /vpn answer in order, so a test can mint a panel and then
// have the router's view match it (and drop it) at will. Every mint answers
// with Tim's laptop's CONFIG, so an add always puts Tim's code on screen.
function mockVPNSequence(views: VPNView[]) {
  let read = 0;
  let mint = 0;
  calls = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    const method = init?.method ?? "GET";
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(passwordOnlyPreview), { status: 200 });
    if (method !== "GET") calls.push(`${method} ${u} ${String(init?.body ?? "")}`);
    if (method === "POST" && u.includes("/vpn/peers")) {
      mint++;
      return new Response(JSON.stringify({ key: `pub-mint-${mint}`, name: "Tim's laptop", config: CONFIG }), { status: 201 });
    }
    if (method === "DELETE" && u.includes("/vpn/peers")) return new Response(null, { status: 204 });
    if (u.includes("/vpn")) {
      const v = views[Math.min(read, views.length - 1)];
      read++;
      return new Response(JSON.stringify(v), { status: 200 });
    }
    return new Response("{}", { status: 404 });
  }));
}

test("a successful Remove of the device whose code is on screen clears the panel", async () => {
  mockVPNSequence([
    onView([]),
    onView([peer({ key: "pub-mint-1", name: "Tim's laptop" }), peer()]),
    onView([peer()]),
  ]);
  renderVPN();
  await userEvent.click(await screen.findByRole("button", { name: "Add a device" }));
  await userEvent.type(screen.getByLabelText("Name"), "Tim's laptop");
  await userEvent.click(screen.getByRole("radio", { name: "Reach my home network" }));
  await userEvent.click(screen.getByRole("button", { name: "Add this device" }));
  expect(await screen.findByText("This is the code for Tim's laptop.")).toBeInTheDocument();
  // Remove exactly the device whose code is showing.
  await userEvent.click(screen.getByRole("button", { name: "Remove Tim's laptop" }));
  await userEvent.click(await screen.findByRole("button", { name: "Remove it" }));
  // The panel is gone: a revoked key must not sit on screen labelled "the
  // only time this configuration is shown".
  expect(await screen.findByText("Tim's laptop can no longer reach home.")).toBeInTheDocument();
  expect(screen.queryByText("This is the code for Tim's laptop.")).not.toBeInTheDocument();
  expect(screen.queryByRole("heading", { name: "Scan this with the WireGuard app" })).not.toBeInTheDocument();
});

test("a successful Remove of a different device leaves the on-screen code alone", async () => {
  mockVPNSequence([
    onView([]),
    onView([peer({ key: "pub-mint-1", name: "Tim's laptop" }), peer()]),
    onView([peer({ key: "pub-mint-1", name: "Tim's laptop" })]),
  ]);
  renderVPN();
  await userEvent.click(await screen.findByRole("button", { name: "Add a device" }));
  await userEvent.type(screen.getByLabelText("Name"), "Tim's laptop");
  await userEvent.click(screen.getByRole("radio", { name: "Reach my home network" }));
  await userEvent.click(screen.getByRole("button", { name: "Add this device" }));
  expect(await screen.findByText("This is the code for Tim's laptop.")).toBeInTheDocument();
  // Ada's phone is removed; Tim's code is still Tim's, still unscanned, and
  // the panel must keep showing it.
  await userEvent.click(screen.getByRole("button", { name: "Remove Ada's phone" }));
  await userEvent.click(await screen.findByRole("button", { name: "Remove it" }));
  expect(await screen.findByText("Ada's phone can no longer reach home.")).toBeInTheDocument();
  expect(screen.getByText("This is the code for Tim's laptop.")).toBeInTheDocument();
});

test("a Replace while another device's code is on screen says that code will be hidden too", async () => {
  mockVPNSequence([
    onView([]),
    onView([peer({ key: "pub-mint-1", name: "Tim's laptop" }), peer()]),
  ]);
  renderVPN();
  await userEvent.click(await screen.findByRole("button", { name: "Add a device" }));
  await userEvent.type(screen.getByLabelText("Name"), "Tim's laptop");
  await userEvent.click(screen.getByRole("radio", { name: "Reach my home network" }));
  await userEvent.click(screen.getByRole("button", { name: "Add this device" }));
  expect(await screen.findByText("This is the code for Tim's laptop.")).toBeInTheDocument();
  // Replacing Ada's phone hides Tim's unscanned code too — the dialog says
  // so, verbatim, before the confirm.
  await userEvent.click(screen.getByRole("button", { name: "Replace Ada's phone" }));
  const dialog = await screen.findByRole("alertdialog", { name: "Replace Ada's phone's code?" });
  expect(dialog).toHaveTextContent(
    "The code for Tim's laptop on screen now will be hidden too, and it can't be shown again — Tim's laptop would need its own Replace.",
  );
  await userEvent.click(screen.getByRole("button", { name: "Keep the old code" }));
});

test("a Replace of the device whose code is on screen adds no hiding sentence", async () => {
  mockVPNSequence([
    onView([]),
    onView([peer({ key: "pub-mint-1", name: "Tim's laptop" })]),
  ]);
  renderVPN();
  await userEvent.click(await screen.findByRole("button", { name: "Add a device" }));
  await userEvent.type(screen.getByLabelText("Name"), "Tim's laptop");
  await userEvent.click(screen.getByRole("radio", { name: "Reach my home network" }));
  await userEvent.click(screen.getByRole("button", { name: "Add this device" }));
  expect(await screen.findByText("This is the code for Tim's laptop.")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Replace Tim's laptop" }));
  const dialog = await screen.findByRole("alertdialog", { name: "Replace Tim's laptop's code?" });
  expect(dialog).not.toHaveTextContent("on screen now will be hidden too");
  await userEvent.click(screen.getByRole("button", { name: "Keep the old code" }));
});

test("the add form says that adding another device hides the on-screen code", async () => {
  mockVPNSequence([
    onView([]),
    onView([peer({ key: "pub-mint-1", name: "Tim's laptop" })]),
  ]);
  renderVPN();
  await userEvent.click(await screen.findByRole("button", { name: "Add a device" }));
  await userEvent.type(screen.getByLabelText("Name"), "Tim's laptop");
  await userEvent.click(screen.getByRole("radio", { name: "Reach my home network" }));
  await userEvent.click(screen.getByRole("button", { name: "Add this device" }));
  expect(await screen.findByText("This is the code for Tim's laptop.")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Add a device" }));
  // Verbatim, with the on-screen code's device named.
  expect(screen.getByText("Adding another device hides Tim's laptop's code, and it can't be shown again.")).toBeInTheDocument();
});

// ── Fix round 1, finding 1: the panel's identity is the peer's key ─────────
//
// Peers is a slice and nothing enforces unique names: two devices can both
// be "Tim's laptop". The panel must follow the KEY it was minted for —
// removing the other same-named peer leaves the on-screen code alone,
// removing the panel's own peer retires it. A name comparison clears the
// wrong device's code or fails to clear the dead one, which is exactly the
// defect §3 exists to close.
test("two peers sharing a name: removing the other one keeps the panel, removing its own clears it", async () => {
  // Mint-1 puts a code on screen; the router's view then reports TWO peers
  // named Tim's laptop — mint-1 and a second mint with a different key.
  mockVPNSequence([
    onView([]),
    onView([peer({ key: "pub-mint-1", name: "Tim's laptop" }), peer({ key: "pub-mint-2", name: "Tim's laptop" })]),
  ]);
  renderVPN();
  await userEvent.click(await screen.findByRole("button", { name: "Add a device" }));
  await userEvent.type(screen.getByLabelText("Name"), "Tim's laptop");
  await userEvent.click(screen.getByRole("radio", { name: "Reach my home network" }));
  await userEvent.click(screen.getByRole("button", { name: "Add this device" }));
  expect(await screen.findByText("This is the code for Tim's laptop.")).toBeInTheDocument();
  // The row actions are named for the device, so two Remove buttons share a
  // name: order matches the peers array, so [1] is the mint-2 row.
  const removes = screen.getAllByRole("button", { name: "Remove Tim's laptop" });
  expect(removes).toHaveLength(2);
  await userEvent.click(removes[1]);
  await userEvent.click(await screen.findByRole("button", { name: "Remove it" }));
  expect(await screen.findByText("Tim's laptop can no longer reach home.")).toBeInTheDocument();
  // The panel shows mint-1's code; mint-2's removal must not retire it.
  expect(screen.getByText("This is the code for Tim's laptop.")).toBeInTheDocument();
  // Now remove the panel's own peer: the panel goes with it.
  await userEvent.click(removes[0]);
  await userEvent.click(await screen.findByRole("button", { name: "Remove it" }));
  expect(screen.queryByText("This is the code for Tim's laptop.")).not.toBeInTheDocument();
});

// ── M5c Task 21: every problem of a refusal, in place (spec §2.4, §2.8) ─────

// Turning remote access on or off parks a change, and adding or removing a
// device applies at once; any of them can meet a refusal of the whole
// settings. Each says every problem in the slot it already says a refusal
// in, where it used to stop at the first.
test("a refused Turn on says every problem in the off card", async () => {
  mockVPN(offView);
  const refused = refuseWrites(400, REFUSED);
  renderVPN();
  await screen.findByRole("heading", { name: "Reach your home network from anywhere" });
  await userEvent.click(screen.getByRole("radio", { name: "Use MikroTik's free address service" }));
  await userEvent.click(screen.getByRole("button", { name: "Turn on" }));
  const err = await screen.findByText(SAYS_REFUSED);
  expect(err).toHaveAttribute("role", "alert");
  expect(screen.getByRole("heading", { name: "Reach your home network from anywhere" }).closest("section")).toContainElement(err);
  expect(refused.map((r) => r.url)).toEqual(["/api/v1/vpn/enable"]);
});

test("a refused Turn off says every problem in the address card", async () => {
  mockVPN(onView([peer()]));
  refuseWrites(400, REFUSED);
  renderVPN();
  await userEvent.click(await screen.findByRole("button", { name: "Turn off remote access" }));
  const err = await screen.findByText(SAYS_REFUSED);
  expect(err).toHaveAttribute("role", "alert");
  expect(screen.getByRole("heading", { name: "Your home's address" }).closest("section")).toContainElement(err);
});

test("a refused add says every problem in the New device card", async () => {
  mockVPN(onView([peer()]));
  refuseWrites(409, UNRENDERABLE);
  renderVPN();
  await screen.findByText("Ada's phone");
  await userEvent.click(screen.getByRole("button", { name: "Add a device" }));
  await userEvent.type(screen.getByLabelText("Name"), "The new phone");
  await userEvent.click(screen.getByRole("radio", { name: "Reach my home network" }));
  await userEvent.click(screen.getByRole("button", { name: "Add this device" }));
  const err = await screen.findByText(SAYS_UNRENDERABLE);
  expect(screen.getByText("New device").parentElement!).toContainElement(err);
});

test("a refused removal says every problem in the devices card", async () => {
  mockVPN(onView([peer()]));
  refuseWrites(409, UNRENDERABLE);
  renderVPN();
  await screen.findByText("Ada's phone");
  await userEvent.click(screen.getByRole("button", { name: "Remove Ada's phone" }));
  await userEvent.click(await screen.findByRole("button", { name: "Remove it" }));
  const err = await screen.findByText(SAYS_UNRENDERABLE);
  expect(screen.getByText("Your devices").parentElement!).toContainElement(err);
});

test("a Replace whose add is refused says every problem after the removal it made", async () => {
  mockVPN(onView([peer()]), { then: onView([]) });
  refuseWrites(409, UNRENDERABLE, (u, method) => method === "POST" && u.includes("/vpn/peers"));
  renderVPN();
  await screen.findByText("Ada's phone");
  await userEvent.click(screen.getByRole("button", { name: "Replace Ada's phone" }));
  await userEvent.click(await screen.findByRole("button", { name: "Replace the code" }));
  expect(await screen.findByText(`The old device was removed, but the new one could not be added: ${SAYS_UNRENDERABLE}`))
    .toHaveAttribute("role", "alert");
});

// --- Finding 37: the peers' status follows the router while the screen is open ---
//
// The server's poller reads the router every 30 s, and the screen re-reads
// GET /vpn every PEERS_EVERY, merging only the peers' status. The fake clock
// and stubJestTimers are Rules.test.tsx's, for the reason given there.
const PEERS_EVERY = 10_000;
const WAITING_HELP = "Turn the tunnel on in the WireGuard app. This page updates by itself once the device connects.";

function stubJestTimers() {
  vi.stubGlobal("jest", { advanceTimersByTime: (ms: number) => vi.advanceTimersByTime(ms) });
}

const ago = (ms: number) => new Date(Date.now() - ms).toISOString();

// Answers each GET /vpn in order ("fail" is a 500); the last answer repeats.
function mockPeerReads(answers: (VPNView | "fail")[]) {
  let read = 0;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(passwordOnlyPreview), { status: 200 });
    if (u.endsWith("/vpn") && (init?.method ?? "GET") === "GET") {
      const a = answers[Math.min(read, answers.length - 1)];
      read++;
      return a === "fail"
        ? new Response(JSON.stringify({ error: "the VPN view could not be read" }), { status: 500 })
        : new Response(JSON.stringify(a), { status: 200 });
    }
    return new Response("{}", { status: 404 });
  }));
}

function vpnReads(): number {
  return (globalThis.fetch as unknown as { mock: { calls: [RequestInfo | URL, RequestInit?][] } }).mock.calls
    .filter((c) => String(c[0]).endsWith("/vpn") && (c[1]?.method ?? "GET") === "GET").length;
}

// The second read renames the peer on purpose: a read nobody asked for moves
// the status and nothing the household reads as theirs.
test("a device that connects while the screen is open reads Connected now, with no reload", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  try {
    mockPeerReads([onView([peer()]),
      onView([peer({ name: "Ada's old phone", lastHandshake: ago(5_000), rx: 1_204, tx: 9_860, statusAge: 3 })])]);
    renderVPN();
    expect(await screen.findByText("Never connected")).toBeInTheDocument();
    await act(async () => { vi.advanceTimersByTime(PEERS_EVERY); });
    expect(vpnReads()).toBe(2);
    expect(screen.getByText("Connected now")).toBeInTheDocument();
    expect(screen.queryByText(NEVER_HELP)).not.toBeInTheDocument();
    expect(screen.getByText("Ada's phone")).toBeInTheDocument();
  } finally {
    vi.useRealTimers();
  }
});

// Absence is an answer too: lastHandshake is omitempty, so a read without it
// says "never", and the merge must not keep the old one.
test("the re-read follows a peer back to Never connected", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  try {
    mockPeerReads([onView([peer({ lastHandshake: ago(5_000) })]), onView([peer()])]);
    renderVPN();
    expect(await screen.findByText("Connected now")).toBeInTheDocument();
    await act(async () => { vi.advanceTimersByTime(PEERS_EVERY); });
    expect(screen.getByText("Never connected")).toBeInTheDocument();
  } finally {
    vi.useRealTimers();
  }
});

// Nobody asked for the re-read, so a failed one says nothing: the screen's
// error slot takes the focus, and every ten seconds would be a trap.
test("a re-read that fails changes nothing and says nothing", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  try {
    mockPeerReads([onView([peer({ lastHandshake: ago(5_000) })]), "fail"]);
    renderVPN();
    expect(await screen.findByText("Connected now")).toBeInTheDocument();
    await act(async () => { vi.advanceTimersByTime(PEERS_EVERY); });
    expect(vpnReads()).toBe(2);
    expect(screen.getByText("Connected now")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  } finally {
    vi.useRealTimers();
  }
});

// The second half proves the first means anything: an interval that never
// fired would also send nothing while hidden.
test("a screen nobody is looking at is not re-read", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "hidden" });
  try {
    mockPeerReads([onView([peer()])]);
    renderVPN();
    await screen.findByText("Never connected");
    await act(async () => { vi.advanceTimersByTime(PEERS_EVERY); });
    expect(vpnReads()).toBe(1);
    Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "visible" });
    await act(async () => { vi.advanceTimersByTime(PEERS_EVERY); });
    expect(vpnReads()).toBe(2);
  } finally {
    Reflect.deleteProperty(document, "visibilityState");
    vi.useRealTimers();
  }
});

// One row per term: remote access off (its peers kept in the document), and
// on with no device yet.
test("with remote access off, or no device added, nothing is re-read", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  try {
    const cases: [VPNView, string][] = [
      [{ ...offView, peers: [peer()] }, "Reach your home network from anywhere"],
      [onView([]), "New device"],
    ];
    for (const [v, ready] of cases) {
      mockPeerReads([v]);
      const { unmount } = renderVPN();
      await screen.findByRole("heading", { name: ready });
      await act(async () => { vi.advanceTimersByTime(PEERS_EVERY * 3); });
      expect(vpnReads()).toBe(1);
      unmount();
    }
  } finally {
    vi.useRealTimers();
  }
});

// The timer belongs to the screen, so it stops with the screen: an interval
// left behind would keep reading the view for a page nobody is on.
test("unmounting stops the re-read", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  try {
    mockPeerReads([onView([peer()])]);
    const { unmount } = renderVPN();
    await screen.findByText("Never connected");
    expect(vpnReads()).toBe(1);

    unmount();
    await act(async () => { vi.advanceTimersByTime(PEERS_EVERY * 3); });
    expect(vpnReads()).toBe(1);
  } finally {
    vi.useRealTimers();
  }
});

// The flow finding 37 came from: the household adds a device with the screen
// open and scans its code, so the re-read has to start once there is a device
// to watch, not only when the screen opens on one.
test("the first device added with the screen open is re-read", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
  try {
    mockVPN(onView([]), { created: { key: "pub-peer-1", name: "Ada's phone", config: CONFIG }, then: onView([peer()]) });
    renderVPN();
    await user.click(await screen.findByRole("button", { name: "Add a device" }));
    await user.type(screen.getByLabelText("Name"), "Ada's phone");
    await user.click(screen.getByRole("radio", { name: "Reach my home network" }));
    fireEvent.click(screen.getByRole("button", { name: "Add this device" }));
    expect(await screen.findByText("Never connected")).toBeInTheDocument();
    const reads = vpnReads();
    await act(async () => { vi.advanceTimersByTime(PEERS_EVERY); });
    expect(vpnReads()).toBe(reads + 1);
  } finally {
    vi.useRealTimers();
  }
});

// A device added a moment ago has not failed to connect: the household is
// still scanning the code. For ten minutes it is waiting, with no help and no
// carrier-NAT alert beside it (the address card keeps its own).
test("a device added a minute ago is waiting for its first connection", async () => {
  mockVPN({ ...onView([peer({ createdAt: ago(60_000) })]), ...carrier });
  renderVPN();
  expect(await screen.findByText("Waiting for its first connection")).toBeInTheDocument();
  expect(screen.getByText(WAITING_HELP)).toBeInTheDocument();
  expect(screen.queryByText("Never connected")).not.toBeInTheDocument();
  expect(screen.queryByText(NEVER_HELP)).not.toBeInTheDocument();
  expect(screen.getAllByText(CARRIER_NAT).length).toBe(1);
});

test("after ten minutes a device that never connected reads Never connected, with its help", async () => {
  mockVPN({ ...onView([peer({ createdAt: ago(11 * 60_000) })]), ...carrier });
  renderVPN();
  expect(await screen.findByText("Never connected")).toBeInTheDocument();
  expect(screen.getByText(NEVER_HELP)).toBeInTheDocument();
  expect(screen.getAllByText(CARRIER_NAT).length).toBe(2);
  expect(screen.queryByText(WAITING_HELP)).not.toBeInTheDocument();
});

test("a new device that has connected reads Connected now, not waiting", async () => {
  mockVPN(onView([peer({ createdAt: ago(60_000), lastHandshake: ago(5_000) })]));
  renderVPN();
  expect(await screen.findByText("Connected now")).toBeInTheDocument();
  expect(screen.queryByText("Waiting for its first connection")).not.toBeInTheDocument();
  expect(screen.queryByText(WAITING_HELP)).not.toBeInTheDocument();
});
