import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { PendingCountProvider } from "../components/PendingBanner";
import { vi } from "vitest";
import type { IntentChoices } from "../api";
import { passwordOnlyPreview } from "../testdata/preview";
import { refusal, REFUSED, refuseWrites, SAYS_REFUSED, WIFI_PASSWORD } from "../test/refusal";
import { Network } from "./Network";

// The whole view GET /network answers with (internal/reconcile's NetworkView,
// Task 23): four kinds of card and the wired sockets they share. The
// passphrases here and in the share response below are obvious dummies.
const view = {
  wan: { interface: "ether1", type: "dhcp", address: "", gateway: "", dns: [], pppoeUser: "",
    ipv6: true, prefixDelegation: true },
  networks: [
    { key: "main", name: "Home", kind: "main", subnet: "192.168.88.0/24", gateway: "192.168.88.1",
      rangeStart: "192.168.88.100", rangeEnd: "192.168.88.254", leaseTime: "1d", ports: ["ether2", "ether3"], mdnsRelay: false },
    { key: "guest", name: "Guests", kind: "guest", subnet: "192.168.20.0/24", gateway: "192.168.20.1",
      rangeStart: "192.168.20.100", rangeEnd: "192.168.20.254", leaseTime: "4h", ports: [], mdnsRelay: false },
  ],
  radios: [
    { band: "2g", enabled: true, channelWidth: "20/40mhz", channel: "auto", txPower: "auto", country: "United Kingdom" },
    { band: "5g", enabled: true, channelWidth: "20/40/80mhz", channel: "auto", txPower: "auto", country: "United Kingdom" },
  ],
  ports: [{ name: "ether2", takenBy: "Home" }, { name: "ether3", takenBy: "Home" },
          { name: "ether4", takenBy: "" }, { name: "ether5", takenBy: "" }],
  ssids: [
    { key: "home", name: "MyHome", security: "wpa2-wpa3", network: "main", networkKind: "main",
      bands: ["2g", "5g"], hidden: false, clientIsolation: false, enabled: true, guest: false },
    { key: "guest", name: "MyHome-Guest", security: "wpa2", network: "guest", networkKind: "guest",
      bands: ["2g", "5g"], hidden: false, clientIsolation: true, enabled: true, guest: true },
  ],
  pending: false,
};

// The same view with each of the other two kinds of internet connection. Only
// the block the current type means is ever filled in (wanView's own rule), so
// these are what the server really sends for a router set up that way.
const staticView = { ...view, wan: { interface: "ether1", type: "static", address: "203.0.113.10/24",
  gateway: "203.0.113.1", dns: ["9.9.9.9"], pppoeUser: "", ipv6: true, prefixDelegation: true } };
const pppoeView = { ...view, wan: { interface: "ether1", type: "pppoe", address: "", gateway: "", dns: [],
  pppoeUser: "someone@example.net", ipv6: true, prefixDelegation: true } };

// CHOICES is GET /intent/choices cut short (M5c spec §2.8, PW-51): the
// countries, and each band's channel centres and widths, that the radio cards
// offer. The real lists hold 196 countries, 13 and 25 channels, and 2 and 3
// widths.
const CHOICES: IntentChoices = {
  timeZones: ["Europe/London", "UTC"],
  countries: ["India", "United Kingdom"],
  channels: { "2g": [2412, 2437, 2462], "5g": [5180, 5200, 5745] },
  widths: { "2g": ["20mhz", "20/40mhz"], "5g": ["20mhz", "20/40mhz", "20/40/80mhz"] },
  extraChannels: {},
  channelWidths: {},
};

// optionsOf is what a select offers, in order, in the words it shows.
const optionsOf = (select: HTMLElement) => within(select).getAllByRole("option").map((o) => o.textContent);

// mockNetwork answers GET /network with the view, and with `after` once a
// write has been recorded, for a server that wrote more than the card sent.
// It answers the selects' lists with CHOICES, records every PATCH body, and
// optionally answers the share reveal. A refused patch is refuseWrites'
// (test/refusal.ts), which answers it the way the server does.
function mockNetwork(
  view: unknown,
  posted: string[] = [],
  opts: { share?: unknown; after?: unknown } = {},
) {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    // The docked tray reads the same preview Maintain confirms with — a POST,
    // but a read: answered before the recorder, never counted as a write.
    if (u.includes("/draft/preview")) return new Response(JSON.stringify(passwordOnlyPreview), { status: 200 });
    if (init?.method && init.method !== "GET") {
      posted.push(u + " " + String(init.body ?? ""));
      return new Response(JSON.stringify({ at: "", user: "ajay", source: "network", baseVersion: 1, intent: "" }), { status: 200 });
    }
    if (u.includes("/share")) return new Response(JSON.stringify(opts.share ?? {}), { status: 200 });
    if (u.endsWith("/intent/choices")) return new Response(JSON.stringify(CHOICES), { status: 200 });
    if (u.includes("/network")) {
      const now = posted.length > 0 && opts.after !== undefined ? opts.after : view;
      return new Response(JSON.stringify(now), { status: 200 });
    }
    return new Response(JSON.stringify({}), { status: 404 });
  }));
}

function fetchCalls(): string[] {
  return (globalThis.fetch as unknown as { mock: { calls: [RequestInfo | URL][] } }).mock.calls
    .map((c) => String(c[0]));
}

// networkReads counts the reads of the view. The re-read after a save is what
// turns each card's Save back off once the router agrees with what is in it,
// so it is asserted rather than assumed.
function networkReads(): number {
  return (globalThis.fetch as unknown as { mock: { calls: [RequestInfo | URL, RequestInit?][] } }).mock.calls
    .filter((c) => String(c[0]).includes("/network") && (c[1]?.method ?? "GET") === "GET").length;
}

// sent is the body of one recorded request, parsed. Each entry is
// "<url> <body>" and no URL here has a space in it.
function sent(entry: string): unknown {
  return JSON.parse(entry.split(" ").slice(1).join(" "));
}

// cardFor finds one card by the heading it carries. Every card on this screen
// is a form of its own, which is what makes "only this card sent that" and
// "the refusal landed on the card that caused it" answerable at all.
async function cardFor(heading: string): Promise<HTMLElement> {
  return (await screen.findByRole("heading", { name: heading })).closest("form") as HTMLElement;
}

// M2a's own test, kept but no longer claiming the two cards are read-only
// (Task 25 replaces both with real forms): what it still pins is that each
// card shows its *own* row's values, and that neither the connection type nor
// the kind of network is ever printed as the stored enum.
test("the internet connection and each network show what the router has", async () => {
  mockNetwork(view);
  render(<MemoryRouter><Network /></MemoryRouter>);
  const wan = await cardFor("Internet connection");
  expect(within(wan).getByText("ether1")).toBeInTheDocument();
  expect(within(wan).getByDisplayValue("Automatically")).toBeInTheDocument();
  const home = await cardFor("Home");
  expect(within(home).getByLabelText("Subnet")).toHaveValue("192.168.88.0/24");
  expect(within(home).getByText("Main network")).toBeInTheDocument();
  const guests = await cardFor("Guests");
  expect(within(guests).getByLabelText("Subnet")).toHaveValue("192.168.20.0/24");
  expect(within(guests).getByText("Guest network")).toBeInTheDocument();
});

test("every section the intent models is editable, and creating one is not offered", async () => {
  mockNetwork(view);
  render(<MemoryRouter><Network /></MemoryRouter>);
  expect(await screen.findByRole("heading", { name: "Internet connection" })).toBeInTheDocument();
  expect(screen.getByRole("heading", { name: "Home" })).toBeInTheDocument();
  expect(screen.getByRole("heading", { name: "Guests" })).toBeInTheDocument();
  expect(screen.getByRole("heading", { name: "2.4 GHz radio" })).toBeInTheDocument();
  expect(screen.getByRole("heading", { name: "5 GHz radio" })).toBeInTheDocument();
  expect(screen.getByRole("heading", { name: "MyHome" })).toBeInTheDocument();
  // Design decision D3: this screen edits, it does not create.
  expect(screen.queryByRole("button", { name: /Add a network/ })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Add a Wi-Fi network/ })).not.toBeInTheDocument();
});

test("each card sends only its own section", async () => {
  const posted: string[] = [];
  mockNetwork(view, posted);
  render(<MemoryRouter><Network /></MemoryRouter>);
  const guest = await cardFor("Guests");
  await userEvent.click(within(guest).getByLabelText(/ether4/));
  await userEvent.click(within(guest).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  const body = sent(posted[0]) as Record<string, unknown>;
  expect(Object.keys(body)).toEqual(["network"]);
  expect(body.network).toEqual({ key: "guest", ports: ["ether4"] });
});

test("a port another network has is shown but cannot be taken by accident", async () => {
  mockNetwork(view);
  render(<MemoryRouter><Network /></MemoryRouter>);
  const guest = await cardFor("Guests");
  expect(within(guest).getByLabelText(/ether2/)).toBeDisabled();
  expect(within(guest).getByText(/ether2 is on Home/)).toBeInTheDocument();
  expect(within(guest).queryByLabelText(/ether1/)).not.toBeInTheDocument();
});

// Task 23's concern 1: applyWANPatch refuses a type-specific field sent under
// the wrong type rather than storing a setting nobody confirmed. The address
// below is edited *and* the connection switched away from fixed addresses in
// the same edit, so a card that stopped guarding what it sends would post that
// address beside a type it does not belong to.
test("switching away from a fixed address leaves the address behind", async () => {
  const posted: string[] = [];
  mockNetwork(staticView, posted);
  render(<MemoryRouter><Network /></MemoryRouter>);
  const wan = await cardFor("Internet connection");
  await userEvent.clear(within(wan).getByLabelText("Address"));
  await userEvent.type(within(wan).getByLabelText("Address"), "203.0.113.99/24");
  await userEvent.selectOptions(within(wan).getByLabelText("How the router gets its internet address"), "dhcp");
  await userEvent.click(within(wan).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(sent(posted[0])).toEqual({ wan: { type: "dhcp" } });
});

// The same guard for the other block, where what would leak is a secret: a
// provider password typed a moment before switching away must never be
// written under a connection that has no sign-in at all.
test("a provider password never travels with a switch away from signing in", async () => {
  const posted: string[] = [];
  mockNetwork(pppoeView, posted);
  render(<MemoryRouter><Network /></MemoryRouter>);
  const wan = await cardFor("Internet connection");
  await userEvent.type(within(wan).getByLabelText("New password"), "not-the-real-one");
  await userEvent.selectOptions(within(wan).getByLabelText("How the router gets its internet address"), "dhcp");
  await userEvent.click(within(wan).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(sent(posted[0])).toEqual({ wan: { type: "dhcp" } });
  expect(posted[0]).not.toContain("not-the-real-one");
});

// The other half of the guard: when the type being saved *is* the fixed one,
// what was typed for it travels with the switch — the server sets the type
// first, so the two arrive together and the connection is complete.
// intent.Validate refuses a fixed address with no address or no gateway, so
// the card says so itself rather than spending a round trip to be told.
test("switching to a fixed address asks for it, then sends it with the switch", async () => {
  const posted: string[] = [];
  mockNetwork(view, posted);
  render(<MemoryRouter><Network /></MemoryRouter>);
  const wan = await cardFor("Internet connection");
  await userEvent.selectOptions(within(wan).getByLabelText("How the router gets its internet address"), "static");
  await userEvent.click(within(wan).getByRole("button", { name: "Save" }));
  expect(await within(wan).findByRole("alert"))
    .toHaveTextContent("A fixed address needs the address your provider gave you.");
  expect(posted).toHaveLength(0);
  await userEvent.type(within(wan).getByLabelText("Address"), "203.0.113.10/24");
  await userEvent.click(within(wan).getByRole("button", { name: "Save" }));
  expect(await within(wan).findByRole("alert"))
    .toHaveTextContent("A fixed address needs the gateway your provider gave you.");
  expect(posted).toHaveLength(0);
  await userEvent.type(within(wan).getByLabelText("Gateway"), "203.0.113.1");
  await userEvent.click(within(wan).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(sent(posted[0])).toEqual({ wan: { type: "static", address: "203.0.113.10/24", gateway: "203.0.113.1" } });
});

// The same for the sign-in connection: a username with no password is
// refused by intent.Validate every time, and switching to it is exactly when
// the router has no password of its own to fall back on.
test("switching to a provider sign-in asks for both halves of it", async () => {
  const posted: string[] = [];
  mockNetwork(view, posted);
  render(<MemoryRouter><Network /></MemoryRouter>);
  const wan = await cardFor("Internet connection");
  await userEvent.selectOptions(within(wan).getByLabelText("How the router gets its internet address"), "pppoe");
  await userEvent.click(within(wan).getByRole("button", { name: "Save" }));
  expect(await within(wan).findByRole("alert"))
    .toHaveTextContent("Signing in to your provider needs the username they gave you.");
  await userEvent.type(within(wan).getByLabelText("Username"), "someone@example.net");
  await userEvent.click(within(wan).getByRole("button", { name: "Save" }));
  expect(await within(wan).findByRole("alert"))
    .toHaveTextContent("Signing in to your provider needs the password they gave you, which the router does not have yet.");
  expect(posted).toHaveLength(0);
  await userEvent.type(within(wan).getByLabelText("New password"), "not-the-real-one");
  await userEvent.click(within(wan).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(sent(posted[0])).toEqual({
    wan: { type: "pppoe", pppoeUser: "someone@example.net", pppoePassword: "not-the-real-one" },
  });
});

test("editing a fixed address sends that field and nothing else", async () => {
  const posted: string[] = [];
  mockNetwork(staticView, posted);
  render(<MemoryRouter><Network /></MemoryRouter>);
  const wan = await cardFor("Internet connection");
  await userEvent.clear(within(wan).getByLabelText("Gateway"));
  await userEvent.type(within(wan).getByLabelText("Gateway"), "203.0.113.254");
  await userEvent.click(within(wan).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  // Not the address, and not the type it already is.
  expect(sent(posted[0])).toEqual({ wan: { gateway: "203.0.113.254" } });
});

// The password rule the sign-in test above pins is about *switching*: a
// connection already signing in has its password on the router, the blank
// field means "keep the one you have", and an ordinary edit is never held up
// for it.
test("an existing provider sign-in is not asked for its password again", async () => {
  const posted: string[] = [];
  mockNetwork(pppoeView, posted);
  render(<MemoryRouter><Network /></MemoryRouter>);
  const wan = await cardFor("Internet connection");
  await userEvent.clear(within(wan).getByLabelText("Username"));
  await userEvent.type(within(wan).getByLabelText("Username"), "someone-else@example.net");
  await userEvent.click(within(wan).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(sent(posted[0])).toEqual({ wan: { pppoeUser: "someone-else@example.net" } });
});

test("a radio card sends only its own band and the field that moved", async () => {
  const posted: string[] = [];
  mockNetwork(view, posted);
  render(<MemoryRouter><Network /></MemoryRouter>);
  const radio = await cardFor("2.4 GHz radio");
  await userEvent.click(within(radio).getByLabelText("This radio is on"));
  // Which Wi-Fi networks go off the air with it is the screen's to know.
  expect(within(radio).getByRole("alert")).toHaveTextContent("MyHome and MyHome-Guest will stop working on 2.4 GHz.");
  await userEvent.click(within(radio).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(sent(posted[0])).toEqual({ radio: { band: "2g", enabled: false } });
});

// M5c spec §4.8: the alert lists only the Wi-Fi networks that are switched
// on. A network switched off is off the air already, so the radio going off
// stops nothing on it, and with none on it left the alert has nothing to say.
test("a radio card's alert names only the Wi-Fi networks that are switched on", async () => {
  mockNetwork({ ...view, ssids: view.ssids.map((s) => (s.key === "guest" ? { ...s, enabled: false } : s)) });
  render(<MemoryRouter><Network /></MemoryRouter>);
  const radio = await cardFor("2.4 GHz radio");
  await userEvent.click(within(radio).getByLabelText("This radio is on"));
  expect(within(radio).getByRole("alert").textContent).toBe("MyHome will stop working on 2.4 GHz.");
});

test("a radio card warns of nothing when every Wi-Fi network on it is switched off", async () => {
  mockNetwork({ ...view, ssids: view.ssids.map((s) => ({ ...s, enabled: false })) });
  render(<MemoryRouter><Network /></MemoryRouter>);
  const radio = await cardFor("2.4 GHz radio");
  await userEvent.click(within(radio).getByLabelText("This radio is on"));
  expect(within(radio).getByLabelText("This radio is on")).not.toBeChecked();
  expect(within(radio).queryByRole("alert")).not.toBeInTheDocument();
});

test("saving a rename sends only the changed field and points at the review step", async () => {
  const posted: string[] = [];
  mockNetwork(view, posted);
  // The tray renders from the shell's count now (Wave C §2): the provider
  // mounts under the screen, and the save's refresh() is what makes it
  // appear here.
  render(<MemoryRouter><PendingCountProvider><Network /></PendingCountProvider></MemoryRouter>);
  const name = await screen.findByDisplayValue("MyHome");
  await userEvent.clear(name);
  await userEvent.type(name, "MyHome 2");
  await userEvent.click(within(name.closest("form")!).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(sent(posted[0])).toEqual({ ssid: { key: "home", name: "MyHome 2" } });
  expect(await screen.findByRole("link", { name: "Review & apply" })).toBeInTheDocument();
  // And the view is read again: what the router now holds is what every card
  // measures its own Save button against.
  await waitFor(() => expect(networkReads()).toBe(2));
});

// Ruling R32 is superseded by Tasks 23-25: the view carries both flags now, so
// the card shows what the router has instead of hiding them. Client isolation
// is *on* for the guest network (intent.Defaults switches it on) — the state
// the old screen could not have guessed — and switching it off must reach the
// Wi-Fi section rather than being refused as unsendable.
test("the security settings the router has are shown, and switching one off is sent", async () => {
  const posted: string[] = [];
  mockNetwork(view, posted);
  render(<MemoryRouter><Network /></MemoryRouter>);
  const guest = await cardFor("MyHome-Guest");
  expect(within(guest).getByLabelText("Keep this network's name off the air")).not.toBeChecked();
  const isolation = within(guest).getByLabelText("Keep devices on this network from seeing each other");
  expect(isolation).toBeChecked();
  await userEvent.click(isolation);
  await userEvent.click(within(guest).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(sent(posted[0])).toEqual({ ssid: { key: "guest", clientIsolation: false } });
});

test("the security mode and the bands reach the Wi-Fi section too", async () => {
  const posted: string[] = [];
  mockNetwork(view, posted);
  render(<MemoryRouter><Network /></MemoryRouter>);
  const card = await cardFor("MyHome");
  await userEvent.selectOptions(within(card).getByLabelText("Security"), "wpa3");
  await userEvent.click(within(card).getByLabelText("5 GHz"));
  await userEvent.click(within(card).getByLabelText("Keep this network's name off the air"));
  await userEvent.click(within(card).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(sent(posted[0])).toEqual({ ssid: { key: "home", security: "wpa3", bands: ["2g"], hidden: true } });
});

test("only the guest Wi-Fi network offers an on/off switch", async () => {
  mockNetwork(view);
  render(<MemoryRouter><Network /></MemoryRouter>);
  await screen.findByDisplayValue("MyHome");
  const guest = screen.getByDisplayValue("MyHome-Guest").closest("form")!;
  expect(within(guest).getByLabelText("Guest Wi-Fi is on")).toBeInTheDocument();
  const main = screen.getByDisplayValue("MyHome").closest("form")!;
  expect(within(main).queryByLabelText(/is on/)).toBeNull();
});

test("a password is sent once and never shown again", async () => {
  const posted: string[] = [];
  mockNetwork(view, posted);
  render(<MemoryRouter><Network /></MemoryRouter>);
  const form = (await screen.findByDisplayValue("MyHome")).closest("form")!;
  const pw = within(form).getByLabelText("New Wi-Fi password") as HTMLInputElement;
  expect(pw.type).toBe("password");
  await userEvent.type(pw, "a-brand-new-passphrase");
  await userEvent.click(within(form).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(sent(posted[0])).toEqual({ ssid: { key: "home", passphrase: "a-brand-new-passphrase" } });
  await waitFor(() => expect(pw.value).toBe(""));
  expect(document.body.textContent).not.toContain("a-brand-new-passphrase");
});

test("a too-short password is refused before it is sent", async () => {
  const posted: string[] = [];
  mockNetwork(view, posted);
  render(<MemoryRouter><Network /></MemoryRouter>);
  const form = (await screen.findByDisplayValue("MyHome")).closest("form")!;
  await userEvent.type(within(form).getByLabelText("New Wi-Fi password"), "short");
  await userEvent.click(within(form).getByRole("button", { name: "Save" }));
  expect(await within(form).findByRole("alert")).toHaveTextContent("8 to 63");
  expect(posted).toHaveLength(0);
});

// fix round 1, item 4: a length the client's own pre-check accepts can still
// be refused by the server (it validates too — ruling 3), and that refusal
// must reach the same alert, showing the server's own words rather than a
// generic failure.
test("a server-side refusal is shown even when the password passes the client-side check", async () => {
  mockNetwork(view);
  refuseWrites(400, refusal(WIFI_PASSWORD));
  render(<MemoryRouter><Network /></MemoryRouter>);
  const form = (await screen.findByDisplayValue("MyHome")).closest("form")!;
  await userEvent.type(within(form).getByLabelText("New Wi-Fi password"), "a-perfectly-fine-length-password");
  await userEvent.click(within(form).getByRole("button", { name: "Save" }));
  expect(await within(form).findByRole("alert")).toHaveTextContent(WIFI_PASSWORD.message);
});

// M2a bench run: a Save on an untouched card sent {ssid: guest} to the
// server, which parked an empty pending change that then crashed the
// Maintain screen. The server refuses such a patch now; the button should
// not offer it in the first place.
test("Save stays disabled until something actually changed", async () => {
  mockNetwork(view);
  render(<MemoryRouter><Network /></MemoryRouter>);
  const name = await screen.findByDisplayValue("MyHome");
  const home = name.closest("form")!;
  const guest = screen.getByDisplayValue("MyHome-Guest").closest("form")!;
  expect(within(home).getByRole("button", { name: "Save" })).toHaveAttribute("aria-disabled", "true");
  expect(within(guest).getByRole("button", { name: "Save" })).toHaveAttribute("aria-disabled", "true");
  await userEvent.type(name, "2");
  expect(within(home).getByRole("button", { name: "Save" })).not.toHaveAttribute("aria-disabled");
  await userEvent.clear(name);
  await userEvent.type(name, "MyHome");
  expect(within(home).getByRole("button", { name: "Save" })).toHaveAttribute("aria-disabled", "true");
  await userEvent.click(within(guest).getByLabelText("Guest Wi-Fi is on"));
  expect(within(guest).getByRole("button", { name: "Save" })).not.toHaveAttribute("aria-disabled");
});

test("sharing a Wi-Fi network needs confirming and then draws a code", async () => {
  const posted: string[] = [];
  mockNetwork(view, posted, { share: { key: "home", name: "MyHome", security: "wpa2-wpa3",
    hidden: false, passphrase: "correct horse battery", revealed: true } });
  render(<MemoryRouter><Network /></MemoryRouter>);
  const card = await cardFor("MyHome");
  // Ruling R33: with two Wi-Fi networks on the screen, a button named only
  // "Share" says nothing about which one it shares.
  await userEvent.click(within(card).getByRole("button", { name: "Share MyHome" }));
  // Assert by what is SENT, not what is shown (Task 9's lesson): no reveal
  // request leaves the browser until the dialog is answered.
  expect(fetchCalls().some((c) => c.includes("share?reveal=1"))).toBe(false);
  const dialog = screen.getByRole("alertdialog", { name: "Share MyHome's password?" });
  // The same word-for-word copy the reveal has always carried.
  expect(dialog).toHaveTextContent(
    "This shows this Wi-Fi network's password on screen as a code anyone nearby could photograph, " +
      "and records that you did. Continue?",
  );
  // A browser confirm() defaults focus and Enter to OK — here, "reveal the
  // password". The dialog opens on the safe answer instead, and declining
  // sends nothing.
  await userEvent.click(screen.getByRole("button", { name: "Not now" }));
  expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  expect(fetchCalls().some((c) => c.includes("share?reveal=1"))).toBe(false);
  await userEvent.click(within(card).getByRole("button", { name: "Share MyHome" }));
  await userEvent.click(screen.getByRole("button", { name: "Show the code" }));
  expect(await within(card).findByAltText("Scan this to join MyHome")).toBeInTheDocument();
  expect(within(card).getByText(/recorded in the activity log/)).toBeInTheDocument();
  // The code is drawn in the browser from the reveal; nothing about it is
  // ever sent back, and the other card stays as it was.
  expect(posted).toHaveLength(0);
  const other = screen.getByRole("heading", { name: "MyHome-Guest" }).closest("form") as HTMLElement;
  expect(within(other).queryByAltText(/Scan this to join/)).not.toBeInTheDocument();
});

// A drawn code is a password on screen. Asking for another network's takes the
// one already drawn away first — before the new answer has even arrived — so a
// slow reply never leaves one network's code sitting under another's name.
test("asking for another code takes the one on screen away before the answer arrives", async () => {
  let release!: (r: Response) => void;
  const held = new Promise<Response>((r) => { release = r; });
  const share = (key: string, name: string, security: string) =>
    new Response(JSON.stringify({ key, name, security, hidden: false,
      passphrase: "correct horse battery", revealed: true }), { status: 200 });
  let reveals = 0;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/share")) {
      reveals++;
      return reveals === 1 ? share("home", "MyHome", "wpa2-wpa3") : held;
    }
    if (u.includes("/network")) return new Response(JSON.stringify(view), { status: 200 });
    return new Response(JSON.stringify({}), { status: 404 });
  }));
  render(<MemoryRouter><Network /></MemoryRouter>);
  const home = await cardFor("MyHome");
  await userEvent.click(within(home).getByRole("button", { name: "Share MyHome" }));
  await userEvent.click(screen.getByRole("button", { name: "Show the code" }));
  expect(await within(home).findByAltText("Scan this to join MyHome")).toBeInTheDocument();
  const guest = await cardFor("MyHome-Guest");
  await userEvent.click(within(guest).getByRole("button", { name: "Share MyHome-Guest" }));
  await userEvent.click(screen.getByRole("button", { name: "Show the code" }));
  await waitFor(() => expect(screen.queryByAltText("Scan this to join MyHome")).not.toBeInTheDocument());
  release(share("guest", "MyHome-Guest", "wpa2"));
  expect(await within(guest).findByAltText("Scan this to join MyHome-Guest")).toBeInTheDocument();
});

// Wave C §2: the tray renders from the shell's count, not the screen's
// flag — so a fresh load onto a parked change offers the review here too,
// which is the point of the redesign of this surface.
test("a parked change on load sends the user to review it", async () => {
  mockNetwork({ ...view, pending: true });
  render(<MemoryRouter><PendingCountProvider><Network /></PendingCountProvider></MemoryRouter>);
  const tray = await screen.findByRole("status");
  expect(within(tray).getByText("They are saved here. Your router is still running what it had before.")).toBeInTheDocument();
  expect(within(tray).getByRole("link", { name: "Review & apply" })).toHaveAttribute("href", "/maintain");
});

// The card's own copy of intent.Validate's network rules (NetworkForm's
// problems()) says this one at the field, and nothing goes over the wire.
test("the card's own rule stops a first address outside the subnet before it is sent", async () => {
  const posted: string[] = [];
  mockNetwork(view, posted);
  render(<MemoryRouter><Network /></MemoryRouter>);
  const guest = await cardFor("Guests");
  await userEvent.clear(within(guest).getByLabelText("First address to hand out"));
  await userEvent.type(within(guest).getByLabelText("First address to hand out"), "10.0.0.5");
  await userEvent.click(within(guest).getByRole("button", { name: "Save" }));
  const alert = await within(guest).findByRole("alert");
  expect(alert).toHaveTextContent("The first address to hand out must be inside 192.168.20.0/24.");
  expect(posted).toHaveLength(0);
  // The other cards are untouched.
  const main = screen.getByRole("heading", { name: "Home" }).closest("form") as HTMLElement;
  expect(within(main).queryByRole("alert")).not.toBeInTheDocument();
});

// The refusal above never leaves the card. This one changes a field the card
// only checks for being empty, so the alert can only have come back over the
// wire: the lease time's grammar is the server's rule (lease-time-form).
test("a refusal the card has no rule of its own about still lands on that card", async () => {
  mockNetwork(view);
  const refused = refuseWrites(400, refusal({
    path: "networks[guest].dhcp.leaseTime",
    message: "The time a device on 'Guests' keeps its address must be written like 1d, 4h or 1w2d, not '4 hours'.",
  }));
  render(<MemoryRouter><Network /></MemoryRouter>);
  const guest = await cardFor("Guests");
  await userEvent.clear(within(guest).getByLabelText("How long a device keeps its address"));
  await userEvent.type(within(guest).getByLabelText("How long a device keeps its address"), "4 hours");
  await userEvent.click(within(guest).getByRole("button", { name: "Save" }));
  expect(await within(guest).findByRole("alert"))
    .toHaveTextContent("The time a device on 'Guests' keeps its address must be written like 1d, 4h or 1w2d, not '4 hours'.");
  expect(refused.map((r) => r.body)).toEqual([{ network: { key: "guest", leaseTime: "4 hours" } }]);
  const main = screen.getByRole("heading", { name: "Home" }).closest("form") as HTMLElement;
  expect(within(main).queryByRole("alert")).not.toBeInTheDocument();
});

// ── B2: a failed first load must say so ─────────────────────────────────────

// The mount read's rejection used to be dropped on the floor, leaving
// "Loading…" on screen for ever.
test("a failed first load says so instead of loading for ever", async () => {
  vi.stubGlobal("fetch", vi.fn(async () =>
    new Response(JSON.stringify({ error: "the network view could not be read" }), { status: 500 })));
  render(<MemoryRouter><Network /></MemoryRouter>);
  expect(await screen.findByRole("alert")).toHaveTextContent("the network view could not be read");
  expect(screen.getByRole("button", { name: "Try again" })).toBeInTheDocument();
});


// ── B4: a failed reload must not wipe a screen that is already up ──────────

// Two different events wear one catch: the FIRST load failing (nothing drawn
// yet — the first-load screen above is right) and the re-read after a
// successful save failing (a whole rendered screen must not be thrown away
// over a network blip). The re-read failure keeps every card on screen and
// says what happened, the way the share button's own failure already does —
// and it must not become the first-load failure screen, which is exactly
// what the naive fix would have done.
test("a failed reload after a save keeps the screen and says what happened", async () => {
  let reads = 0;
  const posted: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    // The tray's preview read is a POST but a read: never counted as a write.
    if (String(url).includes("/draft/preview")) return new Response(JSON.stringify(passwordOnlyPreview), { status: 200 });
    if (init?.method && init.method !== "GET") {
      posted.push(String(url) + " " + String(init.body ?? ""));
      return new Response(JSON.stringify({ at: "", user: "ajay", source: "network", baseVersion: 1, intent: "" }), { status: 200 });
    }
    // The radio cards' lists are a read of their own, not a read of the view.
    if (String(url).endsWith("/intent/choices")) return new Response(JSON.stringify(CHOICES), { status: 200 });
    reads++;
    if (reads === 1) return new Response(JSON.stringify(view), { status: 200 });
    return new Response(JSON.stringify({ error: "the network view could not be re-read" }), { status: 500 });
  }));
  render(<MemoryRouter><Network /></MemoryRouter>);
  const name = await screen.findByDisplayValue("MyHome");
  await userEvent.clear(name);
  await userEvent.type(name, "MyHome 2");
  await userEvent.click(within(name.closest("form")!).getByRole("button", { name: "Save" }));
  // The save itself landed: one PATCH, as every card sends.
  await waitFor(() => expect(posted).toHaveLength(1));
  // The failed re-read is said ...
  expect(await screen.findByRole("alert")).toHaveTextContent("the network view could not be re-read");
  // ... and the screen it would have wiped is still there, typed value
  // included.
  expect(screen.getByRole("heading", { name: "Internet connection" })).toBeInTheDocument();
  expect(screen.getByDisplayValue("MyHome 2")).toBeInTheDocument();
  // The naive fix — the first-load failure screen on EVERY failure — is
  // exactly what this forbids: there is nothing to "try again" on a reload
  // failure, only the re-read to re-run.
  expect(screen.queryByRole("button", { name: "Try again" })).not.toBeInTheDocument();
});

// ── F14e: the shell's title is the page's h1; the cards start at h2 ─────────

// Task 4 ruled the app-bar title the page heading, so the screen renders no
// h1 of its own and its cards rise one level. No sweep catches a screen that
// forgets (axe's page-has-heading-one only asks for ONE h1, which the shell
// already renders), so each screen task pins its own absence.
test("the screen has no h1 of its own, and its cards start at h2", async () => {
  mockNetwork(view);
  render(<MemoryRouter><Network /></MemoryRouter>);
  await screen.findByRole("heading", { name: "Internet connection" });
  expect(screen.queryByRole("heading", { level: 1 })).not.toBeInTheDocument();
  for (const name of ["Internet connection", "Home", "Guests", "2.4 GHz radio", "5 GHz radio", "MyHome", "MyHome-Guest"]) {
    expect(screen.getByRole("heading", { name, level: 2 })).toBeInTheDocument();
  }
});

// ── Follow-up 14: one voice when the network is down ─────────────────────────

// The share reveal's catch used to answer a network failure with the
// browser's own words ("Load failed"); the household sentence is what every
// other failure on this screen says.
test("a share failure says the household sentence, not the browser's", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (u.includes("/share")) throw new TypeError("Load failed");
    if (init?.method && init.method !== "GET") {
      return new Response(JSON.stringify(passwordOnlyPreview), { status: 200 });
    }
    if (u.includes("/network")) return new Response(JSON.stringify(view), { status: 200 });
    return new Response(JSON.stringify({}), { status: 404 });
  }));
  render(<MemoryRouter><Network /></MemoryRouter>);
  const card = await cardFor("MyHome");
  await userEvent.click(within(card).getByRole("button", { name: "Share MyHome" }));
  await userEvent.click(screen.getByRole("button", { name: "Show the code" }));
  expect(await within(card).findByRole("alert"))
    .toHaveTextContent("Amberwall can't be reached from this browser");
});

// ── M5c Task 21: every problem of a refusal, in place (spec §2.4, §2.8) ─────

// A refusal names every setting at fault, and each card says every sentence
// in its own alert. The two problems here are Validate's, about settings no
// card has touched, so any card's save can meet them; the screen used to say
// only the first. Each card changes one field it sends.
test.each([
  ["Internet connection", staticView, async (card: HTMLElement) => {
    await userEvent.clear(within(card).getByLabelText("Gateway"));
    await userEvent.type(within(card).getByLabelText("Gateway"), "203.0.113.254");
  }],
  ["Guests", view, async (card: HTMLElement) => {
    await userEvent.clear(within(card).getByLabelText("How long a device keeps its address"));
    await userEvent.type(within(card).getByLabelText("How long a device keeps its address"), "8h");
  }],
  ["2.4 GHz radio", view, async (card: HTMLElement) => {
    await within(card).findByRole("option", { name: "20 MHz" });
    await userEvent.selectOptions(within(card).getByLabelText("Channel width"), "20 MHz");
  }],
  ["MyHome", view, async (card: HTMLElement) => {
    await userEvent.type(within(card).getByLabelText("New Wi-Fi password"), "a-perfectly-fine-length-password");
  }],
])("the %s card says every problem of a refusal in its own alert", async (heading, v, edit) => {
  mockNetwork(v);
  const refused = refuseWrites(400, REFUSED);
  render(<MemoryRouter><Network /></MemoryRouter>);
  const card = await cardFor(heading);
  await edit(card);
  await userEvent.click(within(card).getByRole("button", { name: "Save" }));
  expect((await within(card).findByRole("alert")).textContent).toBe(SAYS_REFUSED);
  expect(refused).toHaveLength(1);
  // Said once, on that card and nowhere else.
  expect(screen.getAllByRole("alert")).toHaveLength(1);
});

// ── M5c Task 22: one country, and the lists the radio cards offer ──────────

// A router has one country (M5c spec §2.8). The card says so beside the
// select. Its save sends the country once, for its own radio, and the server
// writes it to every radio (TestARadiosCountryIsTheRouters): the other
// radio's card shows it when the view is read again, with nothing of its own
// left to save.
test("a radio's country is the router's: the card says so, and the other radio follows the save", async () => {
  const posted: string[] = [];
  const india = { ...view, radios: view.radios.map((r) => ({ ...r, country: "India" })) };
  mockNetwork(view, posted, { after: india });
  render(<MemoryRouter><Network /></MemoryRouter>);
  const radio = await cardFor("2.4 GHz radio");
  const country = within(radio).getByLabelText("Country for the 2.4 GHz radio");
  expect(country).toHaveAccessibleDescription(
    "A router has one country, so changing it here changes it for every radio.");
  await within(country).findByRole("option", { name: "India" });
  await userEvent.selectOptions(country, "India");
  await userEvent.click(within(radio).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(sent(posted[0])).toEqual({ radio: { band: "2g", country: "India" } });
  const other = await cardFor("5 GHz radio");
  await waitFor(() =>
    expect(within(other).getByLabelText("Country for the 5 GHz radio")).toHaveDisplayValue("India"));
  expect(within(other).getByRole("button", { name: "Save" })).toHaveAttribute("aria-disabled", "true");
  expect(posted).toHaveLength(1);
});

// The lists come from Amberwall (PW-51). A read that fails says so above the
// radio cards and offers them again. Meanwhile each select holds only what
// its radio has, so nothing is chosen for the household.
test("lists that fail to load say so above the radio cards, and load on Try again", async () => {
  const posted: string[] = [];
  mockNetwork(view, posted);
  let down = true;
  const inner = globalThis.fetch;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    if (down && String(url).endsWith("/intent/choices")) throw new TypeError("Failed to fetch");
    return inner(url, init);
  }));
  render(<MemoryRouter><Network /></MemoryRouter>);
  const failed = await screen.findByText(
    "Amberwall could not load the countries, channels and widths to choose from: Amberwall can't be reached from this browser");
  const first = await cardFor("2.4 GHz radio");
  expect(failed.compareDocumentPosition(first) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  const radio = await cardFor("5 GHz radio");
  expect(optionsOf(within(radio).getByLabelText("Channel width"))).toEqual(["20/40/80 MHz"]);
  expect(optionsOf(within(radio).getByLabelText("Channel"))).toEqual(["Automatic"]);
  expect(optionsOf(within(radio).getByLabelText("Country for the 5 GHz radio"))).toEqual(["United Kingdom"]);
  down = false;
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  await within(radio).findByRole("option", { name: "5745 MHz" });
  expect(screen.queryByText(/could not load the countries/)).not.toBeInTheDocument();
  expect(optionsOf(within(radio).getByLabelText("Channel width"))).toEqual(["20 MHz", "20/40 MHz", "20/40/80 MHz"]);
  // Try again only reads.
  expect(posted).toHaveLength(0);
});
