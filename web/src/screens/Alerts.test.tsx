import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { vi } from "vitest";
import { refuseWrites, SAYS_UNRENDERABLE, UNRENDERABLE } from "../test/refusal";
import { Alerts } from "./Alerts";

const alarms = [
  { id: 1, type: "new_device", at: "2026-09-01T10:00:00Z", state: "new", dedupeKey: "x",
    deviceId: 2, payload: { hostname: "new-phone", mac: "D2:11:22:33:44:55" } },
];

// jsdom has no EventSource implementation. Alerts opens the SSE stream on
// mount (like Dashboard), so without this fake the effect throws a
// ReferenceError before any fetch-driven assertion runs (Dashboard.test.tsx
// stubs the same way).
//
// Mirrors Dashboard.test.tsx's own fake, plus `instances` (this file counts
// constructions across filter clicks; that one never needs to).
class FakeEventSource {
  static instances = 0;
  static last: FakeEventSource | null = null;
  handlers: Record<string, (ev: MessageEvent) => void> = {};
  constructor(public url: string) {
    FakeEventSource.instances += 1;
    FakeEventSource.last = this;
  }
  addEventListener(name: string, fn: (ev: MessageEvent) => void) {
    this.handlers[name] = fn;
  }
  close() {}
  emit(name: string, data: unknown) {
    this.handlers[name]?.(new MessageEvent(name, { data: JSON.stringify(data) }));
  }
}

// §4.1: the shell's app-bar title is the page's h1, so this screen renders
// none of its own. No sweep catches a duplicate (page-has-heading-one only
// checks that at least one h1 exists), so the absence is pinned here.
test("alerts renders no h1 of its own", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(alarms), { status: 200 })));
  render(<MemoryRouter><Alerts /></MemoryRouter>);
  await screen.findByText(/new-phone/);
  expect(screen.queryAllByRole("heading", { level: 1 })).toEqual([]);
});

test("alerts list acknowledges", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const acks: string[] = [];
  let acked = false;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method === "POST") {
      acks.push(String(url));
      acked = true;
      return new Response(JSON.stringify({ ...alarms[0], state: "acknowledged" }), { status: 200 });
    }
    const current = acked ? [{ ...alarms[0], state: "acknowledged" }] : alarms;
    return new Response(JSON.stringify(current), { status: 200 });
  }));
  render(<MemoryRouter><Alerts /></MemoryRouter>);
  const nameNode = await screen.findByText(/new-phone/);
  // Whole-row assertion, not per-node getByText: this is the only way to
  // catch a missing separator between the device name and the alarm title
  // (a glued-text bug slipped through Task 14's per-node-only tests). It
  // also confirms the plain-language title (no "new_device" jargon).
  const row = nameNode.closest("li");
  expect(row?.textContent).toContain("new-phone New device joined");
  expect(row?.textContent).not.toContain("new_device");
  await userEvent.click(screen.getByRole("button", { name: "Acknowledge" }));
  await waitFor(() => expect(acks.length).toBe(1));
  expect(acks[0]).toContain("/alarms/1/ack");
  // Extends the whole-row assertion above: once the broadcast lands, the row
  // must speak the same plain word as the "Seen" filter chip, never the
  // backend's raw state word ("acknowledged").
  // P18: acknowledging no longer reloads directly — the row only moves to
  // "Seen" once the server's own broadcast arrives.
  act(() => {
    FakeEventSource.last!.emit("alarms", { ...alarms[0], state: "acknowledged" });
  });
  await waitFor(() => {
    const updatedRow = screen.getByText(/new-phone/).closest("li");
    expect(updatedRow?.textContent).toContain("Seen");
    expect(updatedRow?.textContent).not.toContain("acknowledged");
  });
});

// P18: two filter clicks re-fetch the list but construct exactly one
// EventSource, the one from mount.
test("the stream opens once for the screen's lifetime; a filter change re-fetches without reopening it", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const fetches: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    fetches.push(String(url));
    return new Response(JSON.stringify(alarms), { status: 200 });
  }));
  const before = FakeEventSource.instances;
  render(<MemoryRouter><Alerts /></MemoryRouter>);
  await screen.findByText(/new-phone/);
  expect(FakeEventSource.instances).toBe(before + 1);
  const fetchesBeforeClicks = fetches.length;
  await userEvent.click(screen.getByRole("button", { name: "Seen" }));
  await userEvent.click(screen.getByRole("button", { name: "All" }));
  await waitFor(() => expect(fetches.length).toBe(fetchesBeforeClicks + 2));
  // Two filter clicks, GET /alarms twice more, and still the one stream.
  expect(FakeEventSource.instances).toBe(before + 1);
});

// P18: acknowledging costs exactly one GET /alarms, from the broadcast.
test("an acknowledge triggers exactly one GET /alarms, not two", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  let acked = false;
  const alarmFetches: number[] = [];
  vi.stubGlobal("fetch", vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method === "POST") {
      acked = true;
      return new Response(JSON.stringify({ ...alarms[0], state: "acknowledged" }), { status: 200 });
    }
    alarmFetches.push(1);
    return new Response(JSON.stringify(acked ? [{ ...alarms[0], state: "acknowledged" }] : alarms), { status: 200 });
  }));
  render(<MemoryRouter><Alerts /></MemoryRouter>);
  await screen.findByText(/new-phone/);
  const before = alarmFetches.length;
  await userEvent.click(screen.getByRole("button", { name: "Acknowledge" }));
  await waitFor(() => expect(acked).toBe(true));
  // The POST's own answer is not a GET /alarms; nothing has re-fetched yet.
  expect(alarmFetches.length).toBe(before);
  act(() => {
    FakeEventSource.last!.emit("alarms", { ...alarms[0], state: "acknowledged" });
  });
  await waitFor(() => expect(alarmFetches.length).toBe(before + 1));
  // The row itself reads the plain word — the "Seen" filter chip above it is
  // also on screen, so the assertion is scoped to the row, not the document.
  await waitFor(() => {
    const updatedRow = screen.getByText(/new-phone/).closest("li");
    expect(updatedRow?.textContent).toContain("Seen");
  });
});

// M2b gap ("One alarm sentence runs on."): the row must never use the raw
// interface name a WAN alarm's payload carries as the subject.
test("a WAN alarm reads as Router's own sentence, never the raw interface name", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const down = { id: 9, type: "wan_down", at: "2026-09-10T10:00:00Z", state: "new", dedupeKey: "wan",
    deviceId: null, payload: { interface: "ether1" } };
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify([down]), { status: 200 })));
  render(<MemoryRouter><Alerts /></MemoryRouter>);
  const row = (await screen.findByText("Internet connection is down")).closest("li");
  expect(row?.textContent).toContain("Router Internet connection is down");
  expect(screen.queryByText(/ether1/)).not.toBeInTheDocument();
});

// Task 17 (M3b, decision P26): the three alarm types M3b adds, whose words
// complete the row's own sentence rather than repeating it — and, for
// login_failure_burst, which name no device at all.
test("the three new alarm types read as sentences and name the right subject", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const rows = [
    { id: 1, type: "threat_hit", at: "2026-09-08T10:00:00Z", state: "new", dedupeKey: "a", deviceId: 2,
      payload: { name: "Kids iPad", src: "192.168.88.20", dst: "203.0.113.9", dstPort: "443",
        proto: "TCP", feed: "feodo", feedName: "Feodo Tracker" } },
    { id: 2, type: "port_scan", at: "2026-09-08T10:01:00Z", state: "new", dedupeKey: "b", deviceId: 2,
      payload: { name: "Kids iPad", src: "192.168.88.20" } },
    // No device at all: spec §7's payload for this one is from/via/count, so
    // without the subject fallback the row would read "Router made five
    // failed sign-ins to the router", which is both wrong and funny.
    { id: 3, type: "login_failure_burst", at: "2026-09-08T10:02:00Z", state: "new", dedupeKey: "c",
      deviceId: null, payload: { from: "203.0.113.9", via: "ssh", count: "5" } },
  ];
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(rows), { status: 200 })));
  render(<MemoryRouter><Alerts /></MemoryRouter>);
  // D8 (finding 20): the title now carries the address and the list too — the
  // same words internal/notify.Format sends to a phone — so two hits to
  // different destinations no longer read identically.
  expect(await screen.findByText("tried to reach a known malicious address (203.0.113.9, on the Feodo Tracker list)")).toBeInTheDocument();
  // Two of the three rows are the same device, so the name is asserted on
  // both rather than once.
  expect(screen.getAllByText("Kids iPad")).toHaveLength(2);
  expect(screen.getByText("is scanning other devices' ports")).toBeInTheDocument();
  expect(screen.getByText("made five failed sign-ins to the router in ten minutes")).toBeInTheDocument();
  expect(screen.getByText("203.0.113.9")).toBeInTheDocument();
  expect(screen.queryByText("Router")).not.toBeInTheDocument();
  // Two of the three name a device and keep the existing link; the burst
  // names nobody and offers none.
  expect(screen.getAllByRole("link", { name: "View device" })).toHaveLength(2);
  // No raw enum: not the type, not the feed key.
  for (const raw of ["threat_hit", "port_scan", "login_failure_burst", "feodo"]) {
    expect(screen.queryByText(raw)).not.toBeInTheDocument();
  }
});

// D8 (finding 20): this is the defect itself. Two hits from the same device to
// two different addresses rendered the same words twice, with the address and
// the list sitting unused in the payload; a household could not tell one row
// from the other, or which destination to go and look at.
test("two threat hits name the address each one tried to reach", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const hit = (id: number, dst: string) => ({
    id, type: "threat_hit", at: "2026-09-08T10:00:00Z", state: "new", dedupeKey: dst, deviceId: 2,
    payload: { name: "Kids iPad", src: "192.168.88.20", dst, dstPort: "443", proto: "TCP",
      feed: "feodo", feedName: "Feodo Tracker" },
  });
  vi.stubGlobal("fetch", vi.fn(async () => new Response(
    JSON.stringify([hit(1, "192.0.2.1"), hit(2, "192.0.2.77")]), { status: 200 })));
  render(<MemoryRouter><Alerts /></MemoryRouter>);
  expect(await screen.findByText("tried to reach a known malicious address (192.0.2.1, on the Feodo Tracker list)")).toBeInTheDocument();
  expect(screen.getByText("tried to reach a known malicious address (192.0.2.77, on the Feodo Tracker list)")).toBeInTheDocument();
  // Neither row falls back to naming nobody, and the feed's raw key stays out.
  expect(screen.queryByText("Router")).not.toBeInTheDocument();
  expect(screen.queryByText(/feodo/)).not.toBeInTheDocument();
});

// M3c (P15): the syslog half of telemetry_gap has its own words, and names
// the router as its subject like the REST half does.
test("the syslog half of a telemetry gap reads as its own sentence", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const gap = { id: 7, type: "telemetry_gap", at: "2026-09-10T10:16:00Z", state: "new", dedupeKey: "telemetry:syslog",
    deviceId: null, payload: { source: "syslog", lastLineAt: "2026-09-10T10:00:00Z" } };
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify([gap]), { status: 200 })));
  render(<MemoryRouter><Alerts /></MemoryRouter>);
  const row = (await screen.findByText(/stopped sending its log/)).closest("li");
  expect(row?.textContent).toContain("Router The router has stopped sending its log");
  expect(screen.queryByText("Lost contact with the router")).not.toBeInTheDocument();
});

// Fix round 1 (decision 5): a stuck pause is the one M4a alarm raised for a
// state a household is cut off by and no control fixes, so its row has to name
// WHICH device or rule it is about — "press Resume" is not an instruction
// without it. Both halves of the row come from the payload: the bold name
// (Alerts.tsx's own fallback chain) and, for a device, the link to it.
test("a stuck pause names the device or the rule it is about", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const rows = [
    { id: 11, type: "pause_stuck", at: "2026-09-17T10:00:00Z", state: "new",
      dedupeKey: "device:kids-ipad", deviceId: 2,
      payload: { kind: "device", key: "kids-ipad", name: "Kids iPad", write: "restore",
        error: "context canceled" } },
    // A rule is not a device: the row names the rule's own name (the heading
    // the Rules screen shows) and offers nothing to open, because there is no
    // device to open.
    { id: 12, type: "pause_stuck", at: "2026-09-17T10:01:00Z", state: "new",
      dedupeKey: "rule:no-tiktok-kids", deviceId: null,
      payload: { kind: "rule", key: "no-tiktok-kids", name: "No TikTok for kids",
        write: "clear", error: "context canceled" } },
  ];
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(rows), { status: 200 })));
  render(<MemoryRouter><Alerts /></MemoryRouter>);
  const deviceRow = (await screen.findByText("Kids iPad")).closest("li");
  expect(deviceRow?.textContent).toContain(
    "Kids iPad has a stuck pause — open this device and press Resume",
  );
  const ruleRow = screen.getByText("No TikTok for kids").closest("li");
  expect(ruleRow?.textContent).toContain(
    "No TikTok for kids has a stuck pause — open this rule and press Resume",
  );
  // The device row's only route to the thing to press Resume on; the rule row
  // has none, and the generic "Router" subject never appears for either.
  expect(screen.getByRole("link", { name: "View device" })).toHaveAttribute("href", "/devices/2");
  expect(screen.queryByText("Router")).not.toBeInTheDocument();
  // Neither the raw type nor the store's own error is a sentence a household
  // can act on.
  expect(screen.queryByText("pause_stuck")).not.toBeInTheDocument();
  expect(screen.queryByText(/context canceled/)).not.toBeInTheDocument();
});

// The other half of the same decision: the sentence says "press Resume", so
// the row has to offer it. The test above pins the rule row's missing link —
// a rule is not a device and has no page — which is exactly the row where the
// words named an action with nothing to press.
test("a stuck pause on a device offers Resume, which ends the pause", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const sent: string[] = [];
  const stuck = { id: 11, type: "pause_stuck", at: "2026-09-17T10:00:00Z", state: "new",
    dedupeKey: "device:kids-ipad", deviceId: 2,
    payload: { kind: "device", key: "kids-ipad", name: "Kids iPad", write: "restore",
      error: "context canceled" } };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    sent.push(`${init?.method ?? "GET"} ${String(url)}`);
    if (init?.method === "DELETE") {
      return new Response(JSON.stringify({ paused: false, until: null }), { status: 200 });
    }
    return new Response(JSON.stringify([stuck]), { status: 200 });
  }));
  render(<MemoryRouter><Alerts /></MemoryRouter>);
  const row = (await screen.findByText("Kids iPad")).closest("li") as HTMLElement;
  await userEvent.click(within(row).getByRole("button", { name: "Resume" }));
  await waitFor(() => expect(sent.filter((s) => s.startsWith("DELETE")))
    .toEqual(["DELETE /api/v1/devices/2/pause"]));
});

// A rule's stuck pause carries no device id, so the rule's own key in the
// payload is the whole identity the route takes — the row that had nothing at
// all to press before this.
test("a stuck pause on a rule offers Resume, which clears it", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const sent: string[] = [];
  const stuck = { id: 12, type: "pause_stuck", at: "2026-09-17T10:01:00Z", state: "new",
    dedupeKey: "rule:no-tiktok-kids", deviceId: null,
    payload: { kind: "rule", key: "no-tiktok-kids", name: "No TikTok for kids",
      write: "clear", error: "context canceled" } };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    sent.push(`${init?.method ?? "GET"} ${String(url)}`);
    if (init?.method === "DELETE") {
      return new Response(JSON.stringify({ paused: false, until: null }), { status: 200 });
    }
    return new Response(JSON.stringify([stuck]), { status: 200 });
  }));
  render(<MemoryRouter><Alerts /></MemoryRouter>);
  const row = (await screen.findByText("No TikTok for kids")).closest("li") as HTMLElement;
  await userEvent.click(within(row).getByRole("button", { name: "Resume" }));
  await waitFor(() => expect(sent.filter((s) => s.startsWith("DELETE")))
    .toEqual(["DELETE /api/v1/rules/no-tiktok-kids/pause"]));
});

// Fix wave, item C, the success half. The row has to settle where it stands:
// a resume raises no alarm and this screen's stream carries alarms only, so
// nothing else ever reaches the list to say the press landed, and the row went
// on telling a household to open the device and press a button that had
// already been pressed.
test("a Resume the server accepts settles the row", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const stuck = { id: 11, type: "pause_stuck", at: "2026-09-17T10:00:00Z", state: "new",
    dedupeKey: "device:kids-ipad", deviceId: 2,
    payload: { kind: "device", key: "kids-ipad", name: "Kids iPad", write: "restore",
      error: "context canceled" } };
  vi.stubGlobal("fetch", vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) =>
    init?.method === "DELETE"
      ? new Response(JSON.stringify({ paused: false, until: null }), { status: 200 })
      : new Response(JSON.stringify([stuck]), { status: 200 })));
  render(<MemoryRouter><Alerts /></MemoryRouter>);
  const row = (await screen.findByText("Kids iPad")).closest("li") as HTMLElement;
  await userEvent.click(within(row).getByRole("button", { name: "Resume" }));
  expect(await within(row).findByText("Resume sent")).toBeInTheDocument();
  expect(within(row).queryByRole("button", { name: "Resume" })).not.toBeInTheDocument();
  // The focus destination (Task 15, fix round 1): the success replaced the
  // button that asked, so the sentence is where the household's place is —
  // asserted by identity, never containment. A waitFor: findBy above can
  // resolve before the FocusOnMount effect flushes.
  await waitFor(() => expect(within(row).getByText("Resume sent")).toHaveFocus());
});

// Task 15 fix round 1, and the test that would have caught the boolean: a
// household clears two notices in one visit. The outcome sentence must take
// the focus on EACH acknowledge — FocusOnMount claims once per mount, so the
// slot is keyed by the acknowledge event count, and this is the assertion
// that fails if anyone flattens that back to a flag (the second ack then
// leaves document.activeElement on <body>).
test("two sequential acknowledges each take the focus back", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const alarm = (id: number, host: string) => ({
    id, type: "new_device", at: "2026-09-17T10:00:00Z", state: "new",
    dedupeKey: `device:${host}`, deviceId: id, payload: { hostname: host },
  });
  vi.stubGlobal("fetch", vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) =>
    (init?.method ?? "GET") === "GET"
      ? new Response(JSON.stringify([alarm(1, "laptop"), alarm(2, "phone")]), { status: 200 })
      : new Response(null, { status: 204 })));
  render(<MemoryRouter><Alerts /></MemoryRouter>);
  const buttons = await screen.findAllByRole("button", { name: "Acknowledge" });
  expect(buttons.length).toBe(2);

  await userEvent.click(buttons[0]);
  await waitFor(() =>
    expect(screen.getByText("Acknowledged. It won't push to your phone again.")).toHaveFocus());

  // The second acknowledge: same sentence text, fresh mount (key={acked}) —
  // and therefore a fresh focus grab, not a flag that already fired.
  await userEvent.click(screen.getAllByRole("button", { name: "Acknowledge" })[0]);
  await waitFor(() =>
    expect(screen.getByText("Acknowledged. It won't push to your phone again.")).toHaveFocus());
});

// The failure half, and the realistic one: an apply already running, at the
// moment a household is likeliest to press this — seconds after the failed
// apply that raised the alarm. Swallowing it left the row looking exactly as
// it had before the press, which is what "wrapped in a catch that swallows, so
// it would look like it worked" means for the button that shipped.
test("a refused Resume shows the server's own sentence on the row", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const stuck = { id: 11, type: "pause_stuck", at: "2026-09-17T10:00:00Z", state: "new",
    dedupeKey: "device:kids-ipad", deviceId: 2,
    payload: { kind: "device", key: "kids-ipad", name: "Kids iPad", write: "restore",
      error: "context canceled" } };
  vi.stubGlobal("fetch", vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) =>
    init?.method === "DELETE"
      ? new Response(JSON.stringify({ error: "a change is already being applied" }), { status: 409 })
      : new Response(JSON.stringify([stuck]), { status: 200 })));
  render(<MemoryRouter><Alerts /></MemoryRouter>);
  const row = (await screen.findByText("Kids iPad")).closest("li") as HTMLElement;
  await userEvent.click(within(row).getByRole("button", { name: "Resume" }));
  expect(await within(row).findByText("a change is already being applied")).toBeInTheDocument();
  // The pause is still stuck, so the row still offers the only thing that
  // clears it — a refusal must not take the button away.
  expect(within(row).getByRole("button", { name: "Resume" })).toBeInTheDocument();
});

// B8: Acknowledge was wrapped in `.catch(() => {})` — a refusal left the row
// exactly as it stood, and the household's only recourse was to tap it again.
// The row already has a slot for this exact event (the refused Resume's), so
// the server's own sentence lands there, on the row that asked.
test("a refused Acknowledge shows the server's own sentence on the row", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) =>
    init?.method === "POST"
      ? new Response(JSON.stringify({ error: "a change is already being applied" }), { status: 409 })
      : new Response(JSON.stringify(alarms), { status: 200 })));
  render(<MemoryRouter><Alerts /></MemoryRouter>);
  const row = (await screen.findByText(/new-phone/)).closest("li") as HTMLElement;
  await userEvent.click(within(row).getByRole("button", { name: "Acknowledge" }));
  expect(await within(row).findByText("a change is already being applied")).toBeInTheDocument();
  // The alarm is still new, so the row still offers the only thing that
  // clears it — a refusal must not take the button away.
  expect(within(row).getByRole("button", { name: "Acknowledge" })).toBeInTheDocument();
});

// Resume is for the one alarm whose sentence asks for it. A button on every
// row would pass both tests above, so this is the test that says so: a device
// alarm (a row with a name and a page) and a WAN alarm (a row with neither)
// both offer none.
test("an alarm that is not a stuck pause offers no Resume at all", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const down = { id: 9, type: "wan_down", at: "2026-09-10T10:00:00Z", state: "new", dedupeKey: "wan",
    deviceId: null, payload: { interface: "ether1" } };
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify([alarms[0], down]), { status: 200 })));
  render(<MemoryRouter><Alerts /></MemoryRouter>);
  for (const text of ["new-phone", "Internet connection is down"]) {
    const row = (await screen.findByText(text)).closest("li") as HTMLElement;
    expect(within(row).queryByRole("button", { name: "Resume" })).not.toBeInTheDocument();
  }
});

// Fix round 1: the identifier is not a proxy for the kind. A device-kind stuck
// pause whose device has left the configuration carries kind "device" and NO
// identifier — reconcile's pauseSubjectOf is best effort and falls back to the
// intent key rather than failing the resume — so a row that read the absence
// as "rule" would aim the RULES route at a device's key: a well-formed
// request against the wrong resource, behind a swallowing catch. No
// identifier, no button, exactly as the row already offers no device to open.
test("a device stuck pause whose device has gone offers no Resume", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const gone = { id: 13, type: "pause_stuck", at: "2026-09-17T10:02:00Z", state: "new",
    dedupeKey: "device:old-tablet", deviceId: null,
    payload: { kind: "device", key: "old-tablet", name: "Old tablet", write: "restore",
      error: "context canceled" } };
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify([gone]), { status: 200 })));
  render(<MemoryRouter><Alerts /></MemoryRouter>);
  const row = (await screen.findByText("Old tablet")).closest("li") as HTMLElement;
  // The row is the DEVICE half of the alarm — it says so in those words — so
  // what this row is missing is the identifier, not the kind.
  expect(row.textContent).toContain(
    "Old tablet has a stuck pause — open this device and press Resume",
  );
  expect(within(row).queryByRole("button", { name: "Resume" })).not.toBeInTheDocument();
  expect(within(row).queryByRole("link", { name: "View device" })).not.toBeInTheDocument();
});

// ── Wave B2 §2 ──────────────────────────────────────────────────────────────

test("a refused acknowledge is announced", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method === "POST") return new Response(JSON.stringify({ error: "the router did not answer" }), { status: 503 });
    return new Response(JSON.stringify(alarms), { status: 200 });
  }));
  render(<MemoryRouter><Alerts /></MemoryRouter>);
  const row = (await screen.findByText(/new-phone/)).closest("li") as HTMLElement;
  await userEvent.click(within(row).getByRole("button", { name: "Acknowledge" }));
  const err = await within(row).findByText("the router did not answer");
  expect(err).toHaveAttribute("role", "alert");
});

// --- Wave C (F11): a failed read must never read as emptiness (TTT) --------
//
// `api.alarms(...).catch(() => {})` answered a failed read with the empty
// list, and the screen said "Nothing here." — a false calm sentence over a
// dead read. The gating read now gates: its first failure renders
// LoadFailed, and once rows are drawn a failed re-fetch says so in its own
// slot instead of the empty sentence.

test("a failed alarms read says so with Try again, and never reads as 'Nothing here.'", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  let fail = true;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/alarms") && fail) return new Response(JSON.stringify({ error: "the router could not be reached" }), { status: 500 });
    return new Response(JSON.stringify(alarms), { status: 200 });
  }));
  render(<MemoryRouter><Alerts /></MemoryRouter>);
  // The failure lands in the DOM through a microtask chain (the mocked
  // fetch's rejection → setReadErr → render). One act flush drains it, so
  // the query runs against a settled DOM and no RTL timeout — the thing
  // this assertion raced at the 1000 ms default under maxWorkers=2 stress
  // (review item 2) — can be what fails under load.
  await act(async () => {});
  expect(screen.getByRole("alert")).toHaveTextContent("the router could not be reached");
  expect(screen.queryByText("Nothing here.")).toBeNull();
  expect(screen.queryByRole("button", { name: "New" })).toBeNull(); // the screen never half-drew
  fail = false;
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByText(/new-phone/)).toBeInTheDocument();
});

// --- Wave D (F11 clause b): the empty states are real sentences -------------
//
// "Nothing here." was too thin to tell a household what an empty list means,
// and it rode in as an li. Each filter now speaks for itself, in Rules'
// shape (a card with a title and its explanation).

test("an empty New view says what it means, in a card", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async () => new Response("[]", { status: 200 })));
  render(<MemoryRouter><Alerts /></MemoryRouter>);
  const p = await screen.findByText("Nothing needs your attention.");
  // Rules' shape: the sentence rides in a card, not a bare <li>.
  expect(p.closest("section")).toHaveClass("aw-card");
});

test("an empty Seen view says so in its own words", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async () => new Response("[]", { status: 200 })));
  render(<MemoryRouter><Alerts /></MemoryRouter>);
  await screen.findByText("Nothing needs your attention.");
  await userEvent.click(screen.getByRole("button", { name: "Seen" }));
  expect(await screen.findByText("Nothing here yet.")).toBeInTheDocument();
});

test("an empty All view says what alerts are for", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async () => new Response("[]", { status: 200 })));
  render(<MemoryRouter><Alerts /></MemoryRouter>);
  await screen.findByText("Nothing needs your attention.");
  await userEvent.click(screen.getByRole("button", { name: "All" }));
  expect(await screen.findByText(
    "No alerts yet. Amberwall tells you here when something happens on your network.",
  )).toBeInTheDocument();
});

test("no empty sentence renders before the first load resolves", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(() => new Promise<Response>(() => {})));
  render(<MemoryRouter><Alerts /></MemoryRouter>);
  expect(screen.getByText("Loading…")).toBeInTheDocument();
  expect(screen.queryByText("Nothing needs your attention.")).toBeNull();
  expect(screen.queryByText("Nothing here yet.")).toBeNull();
  expect(screen.queryByText(/No alerts yet\./)).toBeNull();
});

test("a failed re-fetch keeps the drawn rows and says so, never 'Nothing here.'", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  let fail = false;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/alarms") && fail) return new Response(JSON.stringify({ error: "the router could not be reached" }), { status: 500 });
    return new Response(JSON.stringify(alarms), { status: 200 });
  }));
  render(<MemoryRouter><Alerts /></MemoryRouter>);
  await screen.findByText(/new-phone/);
  fail = true;
  await userEvent.click(screen.getByRole("button", { name: "All" }));
  // Same settled-DOM flush as its sibling above: the re-fetch's rejection
  // chain is microtasks, so one act flush makes the query deterministic —
  // the 1000 ms RTL timeout cannot be what fails under load (review
  // item 2's second site).
  await act(async () => {});
  expect(screen.getByRole("alert")).toHaveTextContent("the router could not be reached");
  expect(screen.getByText(/new-phone/)).toBeInTheDocument();
  expect(screen.queryByText("Nothing here.")).toBeNull();
});

// ── M5c Task 21: every problem of a refusal, in place (spec §2.4, §2.8) ─────

// Resume applies at once, so it can meet a refusal of the whole settings: the
// row says the renderer's sentence once, then every problem.
test("a Resume refused for the settings says every problem on the row", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const stuck = { id: 11, type: "pause_stuck", at: "2026-09-17T10:00:00Z", state: "new",
    dedupeKey: "device:kids-ipad", deviceId: 2,
    payload: { kind: "device", key: "kids-ipad", name: "Kids iPad", write: "restore",
      error: "context canceled" } };
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify([stuck]), { status: 200 })));
  const refused = refuseWrites(409, UNRENDERABLE);
  render(<MemoryRouter><Alerts /></MemoryRouter>);
  const row = (await screen.findByText("Kids iPad")).closest("li") as HTMLElement;
  await userEvent.click(within(row).getByRole("button", { name: "Resume" }));
  expect((await within(row).findByRole("alert")).textContent).toBe(SAYS_UNRENDERABLE);
  expect(refused.map((r) => `${r.method} ${r.url}`)).toEqual(["DELETE /api/v1/devices/2/pause"]);
});
