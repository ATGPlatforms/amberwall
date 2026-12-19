import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { vi } from "vitest";
import { Dashboard } from "./Dashboard";
import type { Alarm, Status } from "../api";

const status: Status = {
  router: { configured: true, reachable: true, lastPollAt: new Date().toISOString() },
  wan: { state: "up", interface: "ether1", rxBps: 1_250_000, txBps: 125_000 },
  health: { cpu: 7, memFree: 700_000_000, memTotal: 1_073_741_824, uptimeSeconds: 86_400, temperature: 38 },
  devices: { online: 5, total: 12 },
  alarms: { new: 2 },
  threats: { blockedLastDay: 12, devicesLastDay: 2 },
  usage: {
    topTalkers: [{ deviceId: 3, name: "Kids iPad", upBps: 1200, downBps: 8_400_000 }],
    today: { up: 640_000_000, down: 3_100_000_000, routerUp: 700_000_000, routerDown: 3_600_000_000 },
  },
  amberwall: { problem: "" },
};

class FakeEventSource {
  static last: FakeEventSource | null = null;
  handlers: Record<string, (ev: MessageEvent) => void> = {};
  constructor(public url: string) {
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

test("dashboard renders live status", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/status")) return new Response(JSON.stringify(status), { status: 200 });
    // The tile reads both of these, and it renders on the status's own
    // threats count alone, so the summary must be a summary and not the "[]"
    // every other route in this stub can be.
    if (String(url).includes("/dns/summary")) {
      return new Response(JSON.stringify({ window: "24h", total: 0, blocked: 0, devices: [], topBlocked: [] }), { status: 200 });
    }
    return new Response("[]", { status: 200 });
  }));
  render(<MemoryRouter><Dashboard /></MemoryRouter>);
  expect(await screen.findByText("Internet")).toBeInTheDocument();
  expect(await screen.findByText("connected")).toBeInTheDocument();
  expect(await screen.findByText("5 of 12 online")).toBeInTheDocument();
  // SSE update flows through.
  act(() => {
    FakeEventSource.last!.emit("status", { ...status, wan: { ...status.wan, state: "down" } });
  });
  expect(await screen.findByText("down")).toBeInTheDocument();
});

test("alert rows never show raw alarm-type jargon as the primary label", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const wanDownAlarm: Alarm = {
    id: 1,
    type: "wan_down",
    at: new Date().toISOString(),
    state: "new",
    dedupeKey: "wan_down",
    deviceId: null,
    payload: { interface: "ether1" },
  };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/status")) return new Response(JSON.stringify(status), { status: 200 });
    if (String(url).includes("/alarms")) return new Response(JSON.stringify([wanDownAlarm]), { status: 200 });
    if (String(url).includes("/dns/summary")) {
      return new Response(JSON.stringify({ window: "24h", total: 0, blocked: 0, devices: [], topBlocked: [] }), { status: 200 });
    }
    return new Response("[]", { status: 200 });
  }));
  render(<MemoryRouter><Dashboard /></MemoryRouter>);
  // D8 (finding 20): the row is a subject and then the words that finish its
  // sentence, both from format.ts. A WAN alarm's payload carries an interface
  // name and nothing else, so the subject is "Router" — and the interface
  // name, RouterOS jargon, must not become the subject on Home either.
  const row = (await screen.findByText(/Internet connection is down/)).closest("li");
  expect(row?.textContent).toContain("Router Internet connection is down");
  expect(screen.queryByText("wan_down")).not.toBeInTheDocument();
  expect(screen.queryByText(/ether1/)).not.toBeInTheDocument();
});

test("alert row secondary line uses the same plain-language title as Alerts.tsx, not a raw type word", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const deviceOfflineAlarm: Alarm = {
    id: 2,
    type: "device_offline",
    at: new Date().toISOString(),
    state: "new",
    dedupeKey: "AA:BB:CC:DD:EE:01+offline",
    deviceId: 1,
    payload: { name: "Ajay's laptop" },
  };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/status")) return new Response(JSON.stringify(status), { status: 200 });
    if (String(url).includes("/alarms")) return new Response(JSON.stringify([deviceOfflineAlarm]), { status: 200 });
    if (String(url).includes("/dns/summary")) {
      return new Response(JSON.stringify({ window: "24h", total: 0, blocked: 0, devices: [], topBlocked: [] }), { status: 200 });
    }
    return new Response("[]", { status: 200 });
  }));
  render(<MemoryRouter><Dashboard /></MemoryRouter>);
  // Primary label is the device name; secondary must be format.ts's
  // alarmTitle() (matching Alerts.tsx), not the raw `type` with underscores
  // swapped for spaces.
  expect(await screen.findByText("Ajay's laptop")).toBeInTheDocument();
  expect(await screen.findByText(/Device went offline/)).toBeInTheDocument();
  expect(screen.queryByText(/device offline/)).not.toBeInTheDocument();
});

// D8 (finding 20): a login burst's payload is from/via/count, so it names no
// device; Home fell back from `name` straight to alarmTitle, and alarmTitle is
// already the whole second half of the row's sentence — the row read "made
// five failed sign-ins to the router in ten minutes made five failed sign-ins
// to the router in ten minutes", and the address the failures came from
// appeared nowhere. This is the shape the bench actually hit.
test("a login burst on Home names the address it came from, once", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const burst: Alarm = {
    id: 3,
    type: "login_failure_burst",
    at: new Date().toISOString(),
    state: "new",
    dedupeKey: "192.168.88.2+0",
    deviceId: null,
    payload: { from: "192.168.88.2", via: "ssh", count: "5" },
  };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/status")) return new Response(JSON.stringify(status), { status: 200 });
    if (String(url).includes("/alarms")) return new Response(JSON.stringify([burst]), { status: 200 });
    if (String(url).includes("/dns/summary")) {
      return new Response(JSON.stringify({ window: "24h", total: 0, blocked: 0, devices: [], topBlocked: [] }), { status: 200 });
    }
    return new Response("[]", { status: 200 });
  }));
  render(<MemoryRouter><Dashboard /></MemoryRouter>);
  const row = (await screen.findByText("192.168.88.2")).closest("li");
  const sentence = "made five failed sign-ins to the router in ten minutes";
  expect(row?.textContent).toContain(`192.168.88.2 ${sentence}`);
  // Once, not twice: the broken row rendered the title as the subject too.
  expect(row?.textContent?.split(sentence)).toHaveLength(2);
});

// The other half of D8: when the burst's address belongs to a device
// Amberwall knows, the engine puts that device's name in the payload, and the
// row is then the same sentence Alerts renders — subject then words.
test("a login burst on Home shows the device's name when the payload names one", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const named: Alarm = {
    id: 4,
    type: "login_failure_burst",
    at: new Date().toISOString(),
    state: "new",
    dedupeKey: "192.168.88.2+0",
    deviceId: 1,
    payload: { name: "Ajays-MBP", from: "192.168.88.2", via: "ssh", count: "5" },
  };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/status")) return new Response(JSON.stringify(status), { status: 200 });
    if (String(url).includes("/alarms")) return new Response(JSON.stringify([named]), { status: 200 });
    if (String(url).includes("/dns/summary")) {
      return new Response(JSON.stringify({ window: "24h", total: 0, blocked: 0, devices: [], topBlocked: [] }), { status: 200 });
    }
    return new Response("[]", { status: 200 });
  }));
  render(<MemoryRouter><Dashboard /></MemoryRouter>);
  const row = (await screen.findByText("Ajays-MBP")).closest("li");
  expect(row?.textContent).toContain("Ajays-MBP made five failed sign-ins to the router in ten minutes");
  expect(screen.queryByText("192.168.88.2")).not.toBeInTheDocument();
});

test("the dashboard says how many lookups were blocked in the last day", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/dns/summary")) {
      // A busy day is five figures, and the tile reads it the way every other
      // count in the app does (format.ts's fmtCount) rather than raw.
      return new Response(JSON.stringify({ window: "24h", total: 90000, blocked: 12483,
        devices: [{ deviceId: 1, name: "Ajay's phone", total: 500, blocked: 100 },
                  { deviceId: 2, name: "TV", total: 400, blocked: 28 }], topBlocked: [] }), { status: 200 });
    }
    if (u.includes("/status")) return new Response(JSON.stringify(status), { status: 200 });
    return new Response(JSON.stringify([]), { status: 200 });
  }));
  render(<MemoryRouter><Dashboard /></MemoryRouter>);
  // Task 17: the tile's second sentence reads the shared fixture's own
  // threats counts, so these two assertions carry it too.
  expect(await screen.findByText("12,483 lookups blocked in the last day across 2 devices, and 12 threat connections")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "12,483 lookups blocked in the last day across 2 devices, and 12 threat connections" }))
    .toHaveAttribute("href", "/protect");
});

// Decision 6 (2026-09-08): one device is a device. The count the sentence
// counts is the devices with at least one blocked lookup, so a household with
// one child's tablet on the list reads about a device and not about devices.
test("the dashboard's tile says device, not devices, for one of them", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/dns/summary")) {
      // Two devices looked things up; only one of them had anything blocked.
      return new Response(JSON.stringify({ window: "24h", total: 900, blocked: 7,
        devices: [{ deviceId: 1, name: "Ajay's phone", total: 500, blocked: 7 },
                  { deviceId: 2, name: "TV", total: 400, blocked: 0 }], topBlocked: [] }), { status: 200 });
    }
    if (u.includes("/status")) return new Response(JSON.stringify(status), { status: 200 });
    return new Response(JSON.stringify([]), { status: 200 });
  }));
  render(<MemoryRouter><Dashboard /></MemoryRouter>);
  expect(await screen.findByText("7 lookups blocked in the last day across 1 device, and 12 threat connections")).toBeInTheDocument();
  expect(screen.queryByText(/across 1 devices/)).not.toBeInTheDocument();
});

// ── Task 17 (M3b, spec §11): the tile's second sentence ─────────────────

test("the tile counts threat connections beside the lookups", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/status")) return new Response(JSON.stringify(status), { status: 200 });
    if (u.includes("/dns/summary")) {
      return new Response(JSON.stringify({ window: "24h", total: 20, blocked: 8,
        devices: [{ deviceId: 1, name: "laptop", total: 20, blocked: 8 }], topBlocked: [] }), { status: 200 });
    }
    return new Response("[]", { status: 200 });
  }));
  render(<MemoryRouter><Dashboard /></MemoryRouter>);
  expect(await screen.findByText(/8 lookups blocked in the last day across 1 device/)).toBeInTheDocument();
  expect(screen.getByText(/and 12 threat connections/)).toBeInTheDocument();
});

test("the tile appears for threats even with nothing blocked in DNS", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/status")) {
      return new Response(JSON.stringify({ ...status, threats: { blockedLastDay: 3, devicesLastDay: 1 } }), { status: 200 });
    }
    if (u.includes("/dns/summary")) {
      return new Response(JSON.stringify({ window: "24h", total: 0, blocked: 0, devices: [], topBlocked: [] }), { status: 200 });
    }
    return new Response("[]", { status: 200 });
  }));
  render(<MemoryRouter><Dashboard /></MemoryRouter>);
  expect(await screen.findByText("3 threat connections blocked in the last day")).toBeInTheDocument();
});

// Bench 2026-09-27 finding 40g: the tile counts devices, not the addresses
// nobody owns (the summary files those under device 0, which Protect calls
// "Addresses nobody owns"), every count takes its singular, and the sentence
// is whole in every case: no "across 0 devices", and no "and …" fragment when
// only threats were blocked.
test.each([
  { name: "lookups from devices", blocked: 12483, devices: [{ deviceId: 1, blocked: 12000 }, { deviceId: 2, blocked: 483 }],
    threats: 0, says: "12,483 lookups blocked in the last day across 2 devices" },
  { name: "one lookup from one device", blocked: 1, devices: [{ deviceId: 1, blocked: 1 }],
    threats: 0, says: "1 lookup blocked in the last day across 1 device" },
  { name: "addresses nobody owns are not a device", blocked: 8, devices: [{ deviceId: 0, blocked: 5 }, { deviceId: 1, blocked: 3 }],
    threats: 0, says: "8 lookups blocked in the last day across 1 device" },
  { name: "only addresses nobody owns", blocked: 5, devices: [{ deviceId: 0, blocked: 5 }],
    threats: 0, says: "5 lookups blocked in the last day" },
  { name: "a device with nothing blocked", blocked: 7, devices: [{ deviceId: 1, blocked: 7 }, { deviceId: 2, blocked: 0 }],
    threats: 0, says: "7 lookups blocked in the last day across 1 device" },
  { name: "lookups and threats", blocked: 12483, devices: [{ deviceId: 1, blocked: 12000 }, { deviceId: 2, blocked: 483 }],
    threats: 12, says: "12,483 lookups blocked in the last day across 2 devices, and 12 threat connections" },
  { name: "one of each", blocked: 1, devices: [{ deviceId: 1, blocked: 1 }],
    threats: 1, says: "1 lookup blocked in the last day across 1 device, and 1 threat connection" },
  { name: "lookups nobody owns and threats", blocked: 5, devices: [{ deviceId: 0, blocked: 5 }],
    threats: 3, says: "5 lookups blocked in the last day, and 3 threat connections" },
  { name: "threats alone", blocked: 0, devices: [], threats: 3, says: "3 threat connections blocked in the last day" },
  { name: "one threat alone", blocked: 0, devices: [], threats: 1, says: "1 threat connection blocked in the last day" },
])("the blocked tile reads whole: $name", async ({ blocked, devices, threats, says }) => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/status")) {
      return new Response(JSON.stringify({ ...status, threats: { blockedLastDay: threats, devicesLastDay: threats > 0 ? 1 : 0 } }),
        { status: 200 });
    }
    if (u.includes("/dns/summary")) {
      return new Response(JSON.stringify({ window: "24h", total: 1000, blocked, topBlocked: [],
        devices: devices.map((d) => ({ ...d, name: d.deviceId === 0 ? "" : `device ${d.deviceId}`, total: 100 })) }),
        { status: 200 });
    }
    return new Response("[]", { status: 200 });
  }));
  render(<MemoryRouter><Dashboard /></MemoryRouter>);
  expect(await screen.findByRole("link", { name: says })).toHaveAttribute("href", "/protect");
});

test("nothing blocked anywhere is no tile at all", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/status")) {
      return new Response(JSON.stringify({ ...status, threats: { blockedLastDay: 0, devicesLastDay: 0 } }), { status: 200 });
    }
    if (u.includes("/dns/summary")) {
      return new Response(JSON.stringify({ window: "24h", total: 5, blocked: 0, devices: [], topBlocked: [] }), { status: 200 });
    }
    return new Response("[]", { status: 200 });
  }));
  render(<MemoryRouter><Dashboard /></MemoryRouter>);
  // The stat tile, not the old h1: the page's heading is the shell's now
  // (spec §4.1), so a standalone Dashboard renders no "Home" at all.
  expect(await screen.findByText("5 of 12 online")).toBeInTheDocument();
  expect(screen.queryByText(/blocked in the last day/)).not.toBeInTheDocument();
  // No tile at all, not an empty one: an empty link to /protect would pass
  // the line above.
  expect(document.querySelector('a[href="/protect"]')).toBeNull();
});

// M3c (spec §13): who is using the internet right now, with the day's totals
// under it — both figures only when Amberwall and the router disagree (P16).
test("the dashboard lists who is talking now and the day so far", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/status")) return new Response(JSON.stringify(status), { status: 200 });
    if (String(url).includes("/dns/summary")) {
      return new Response(JSON.stringify({ window: "24h", total: 0, blocked: 0, devices: [], topBlocked: [] }), { status: 200 });
    }
    return new Response("[]", { status: 200 });
  }));
  render(<MemoryRouter><Dashboard /></MemoryRouter>);
  // The row's accessible name is its content (WCAG 2.5.3): the title and
  // the rates a sighted person reads, not a bare device name.
  const name = await screen.findByRole("link", { name: /^Kids iPad/ });
  expect(name).toHaveAccessibleName("Kids iPad ↓ 67.2 Mb/s · ↑ 10 kb/s");
  expect(name).toHaveAttribute("href", "/devices/3");
  expect(name.closest("li")?.textContent).toContain("↓ 67.2 Mb/s · ↑ 10 kb/s");
  expect(screen.getByText("↓ 3.1 GB · ↑ 640 MB today — the router counted ↓ 3.6 GB · ↑ 700 MB on the internet link")).toBeInTheDocument();
  expect(screen.getByText("As counted by the router.")).toBeInTheDocument();
  // The stream moves the card without a reload.
  act(() => {
    FakeEventSource.last!.emit("status", { ...status, usage: { topTalkers: [], today: { up: 640_000_000, down: 3_100_000_000, routerUp: 660_000_000, routerDown: 3_300_000_000 } } });
  });
  expect(await screen.findByText("Nothing is talking right now.")).toBeInTheDocument();
  expect(screen.getByText("↓ 3.1 GB · ↑ 640 MB today")).toBeInTheDocument();
  expect(screen.queryByText(/the router counted/)).not.toBeInTheDocument();
});

// The router-health card's one sentence about Amberwall itself (spec §11),
// linking to the page that has the numbers.
test("the router health card carries the daemon's worst problem", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/status")) {
      return new Response(JSON.stringify({ ...status, amberwall: { problem: "The router has stopped sending its log." } }), { status: 200 });
    }
    if (String(url).includes("/dns/summary")) {
      return new Response(JSON.stringify({ window: "24h", total: 0, blocked: 0, devices: [], topBlocked: [] }), { status: 200 });
    }
    return new Response("[]", { status: 200 });
  }));
  render(<MemoryRouter><Dashboard /></MemoryRouter>);
  const problem = await screen.findByRole("link", { name: "The router has stopped sending its log." });
  expect(problem).toHaveAttribute("href", "/router");
});

// ── B2: a failed first load must say so ────────────────────────────────────

// The mount read's rejection used to be dropped on the floor, leaving
// "Loading…" on screen for ever.
test("a failed status load says so instead of loading for ever", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/status")) {
      return new Response(JSON.stringify({ error: "the router could not be reached" }), { status: 500 });
    }
    return new Response("[]", { status: 200 });
  }));
  render(<MemoryRouter><Dashboard /></MemoryRouter>);
  expect(await screen.findByRole("alert")).toHaveTextContent("the router could not be reached");
  expect(screen.getByRole("button", { name: "Try again" })).toBeInTheDocument();
});

// The asymmetry is deliberate, and this pins it: only api.status() gates the
// screen. Alarms and the DNS summary feed cards and keep failing quietly —
// wiring the summary's rejection to the gate would blank the whole dashboard
// because one optional card could not load.
test("a failed DNS summary does not blank the dashboard", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/status")) return new Response(JSON.stringify(status), { status: 200 });
    if (String(url).includes("/dns/summary")) {
      return new Response(JSON.stringify({ error: "the DNS summary could not be read" }), { status: 500 });
    }
    return new Response("[]", { status: 200 });
  }));
  render(<MemoryRouter><Dashboard /></MemoryRouter>);
  expect(await screen.findByText("Internet")).toBeInTheDocument();
  expect(screen.getByText("connected")).toBeInTheDocument();
});

// Fix wave, finding 1: when the daemon is unreachable — the app opened away
// from home — fetch rejects with a TypeError, and String(TypeError) is what
// the screen said: "TypeError: Load failed". A browser-level failure is the
// one state Unreachable.tsx already has words for, so errMsg reuses its
// sentence instead of inventing a second one. The rejection below is what a
// real browser throws, word for word (Safari's "Load failed"; Chrome says
// "Failed to fetch").
test("a failed network request reads as the household sentence, never a TypeError", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async () => Promise.reject(new TypeError("Load failed"))));
  render(<MemoryRouter><Dashboard /></MemoryRouter>);
  expect(await screen.findByRole("alert")).toHaveTextContent("Amberwall can't be reached from this browser");
  expect(screen.queryByText(/TypeError/)).not.toBeInTheDocument();
});

// ── Task 3 (M5a Hearth): the redesigned screen's own contracts ─────────────

// B2's other half, never pinned until now: the state the household sits in
// while the first status read is still in flight.
test("the screen renders its loading state while the first status is in flight", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async () => new Promise<Response>(() => {})));
  render(<MemoryRouter><Dashboard /></MemoryRouter>);
  expect(screen.getByText("Loading…")).toBeInTheDocument();
  expect(screen.getByText("Loading…").closest("main")).toHaveAttribute("aria-busy", "true");
});

// The Devices tile is the first linked Card: the whole tile is the tap
// target, so the tile carries the link and NOTHING interactive inside it —
// an anchor around a button is invalid HTML and breaks keyboard order. The
// constraint lives in Card's comment; this test holds the screen to it.
test("the devices tile is a link to /devices with no interactive element inside", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/status")) return new Response(JSON.stringify(status), { status: 200 });
    if (String(url).includes("/dns/summary")) {
      return new Response(JSON.stringify({ window: "24h", total: 0, blocked: 0, devices: [], topBlocked: [] }), { status: 200 });
    }
    return new Response("[]", { status: 200 });
  }));
  render(<MemoryRouter><Dashboard /></MemoryRouter>);
  expect(await screen.findByText("5 of 12 online")).toBeInTheDocument();
  const tile = document.querySelector('a[href="/devices"]')!;
  expect(tile).toHaveClass("aw-card");
  expect(tile.querySelectorAll("a, button, input, select, textarea, [tabindex]")).toHaveLength(0);
});

// Recent alerts is a section over a linked card. The rows inside are plain
// text — the resume and acknowledge controls live on Alerts — so the linked
// card holds no nested interactive either.
test("recent alerts is a section over a linked card to /alerts", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const wanDownAlarm: Alarm = {
    id: 9,
    type: "wan_down",
    at: new Date().toISOString(),
    state: "new",
    dedupeKey: "wan_down",
    deviceId: null,
    payload: { interface: "ether1" },
  };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/status")) return new Response(JSON.stringify(status), { status: 200 });
    if (String(url).includes("/alarms")) return new Response(JSON.stringify([wanDownAlarm]), { status: 200 });
    if (String(url).includes("/dns/summary")) {
      return new Response(JSON.stringify({ window: "24h", total: 0, blocked: 0, devices: [], topBlocked: [] }), { status: 200 });
    }
    return new Response("[]", { status: 200 });
  }));
  render(<MemoryRouter><Dashboard /></MemoryRouter>);
  expect(await screen.findByRole("heading", { name: "Recent alerts" })).toBeInTheDocument();
  const card = document.querySelector('a[href="/alerts"]')!;
  expect(card).toHaveClass("aw-card");
  expect(card.querySelectorAll("a, button, input, select, textarea, [tabindex]")).toHaveLength(0);
  // The subject and the words that finish its sentence share one text flow.
  expect(card.textContent).toContain("Router Internet connection is down");
});

// The blocked tile is the third linked surface (Devices, Alerts, Protect):
// same shape, same guarantee — an anchor carrying the destination and no
// interactive descendant. The axe e2e sweep would catch a regression, but
// that sweep is not one of the four gates; this is.
test("the blocked tile is a link to /protect with no interactive element inside", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/status")) return new Response(JSON.stringify(status), { status: 200 });
    if (u.includes("/dns/summary")) {
      return new Response(JSON.stringify({ window: "24h", total: 20, blocked: 8,
        devices: [{ deviceId: 1, name: "laptop", total: 20, blocked: 8 }], topBlocked: [] }), { status: 200 });
    }
    return new Response("[]", { status: 200 });
  }));
  render(<MemoryRouter><Dashboard /></MemoryRouter>);
  expect(await screen.findByText(/8 lookups blocked in the last day/)).toBeInTheDocument();
  const tile = document.querySelector('a[href="/protect"]')!;
  expect(tile).toHaveClass("aw-card");
  expect(tile.querySelectorAll("a, button, input, select, textarea, [tabindex]")).toHaveLength(0);
});

// The reviewer's ruling on finding 10: Pause has no home on the Dashboard
// (no paused flag in /status, no default duration outside PAUSE_CHOICES),
// so each talking-now row is instead a link to that device's page — the
// whole row the tap target, chevron affordance from Row's anchor form. Like
// the linked tiles: an anchor, and no interactive element inside it.
test("talking-now rows are device-page links with no nested interactive", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/status")) return new Response(JSON.stringify(status), { status: 200 });
    if (String(url).includes("/dns/summary")) {
      return new Response(JSON.stringify({ window: "24h", total: 0, blocked: 0, devices: [], topBlocked: [] }), { status: 200 });
    }
    return new Response("[]", { status: 200 });
  }));
  render(<MemoryRouter><Dashboard /></MemoryRouter>);
  expect(await screen.findByText("5 of 12 online")).toBeInTheDocument();
  const row = document.querySelector('a[href="/devices/3"]')!;
  expect(row).toHaveClass("aw-row");
  // The row's accessible name is its content, so the rates a sighted
  // person reads are in it too (WCAG 2.5.3) — not a bare device name.
  expect(row).toHaveAccessibleName("Kids iPad ↓ 67.2 Mb/s · ↑ 10 kb/s");
  expect(row.querySelectorAll("a, button, input, select, textarea, [tabindex]")).toHaveLength(0);
  expect(row.textContent).toContain("↓ 67.2 Mb/s · ↑ 10 kb/s");
});

// --- Wave C (F11): a failed read must never read as emptiness --------------
//
// The Recent alerts tile is a link card — nothing interactive may sit inside
// it — so its read's failure is said just below the tile, in its Section:
// the sentence with the server's own words and a Try again, and never the
// "All quiet." that a failed read used to leave standing under "2 new".

test("a failed alarms read never reads as 'All quiet.' under the new count", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const alarms: Alarm[] = [
    { id: 7, type: "new_device", at: "2026-09-01T10:00:00Z", state: "new", dedupeKey: "x", deviceId: 3, payload: { hostname: "new-phone" } },
  ];
  let fail = true;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/status")) return new Response(JSON.stringify(status), { status: 200 });
    if (u.includes("/dns/summary")) {
      return new Response(JSON.stringify({ window: "24h", total: 0, blocked: 0, devices: [], topBlocked: [] }), { status: 200 });
    }
    if (u.includes("/alarms") && fail) return new Response(JSON.stringify({ error: "the router could not be reached" }), { status: 500 });
    return new Response(JSON.stringify(alarms), { status: 200 });
  }));
  render(<MemoryRouter><Dashboard /></MemoryRouter>);
  await screen.findByText("2 new");
  expect(await screen.findByRole("alert")).toHaveTextContent("the router could not be reached");
  expect(screen.queryByText("All quiet.")).toBeNull();
  fail = false;
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByText("new-phone")).toBeInTheDocument();
  expect(screen.queryByRole("alert")).toBeNull();
});

// P3: with no router configured, Home points at an open set-up instead of
// promising there is none. The status read names no router; the take-over
// read says a failed one is waiting.
const unconfiguredStatus: Status = {
  ...status,
  router: { ...status.router, configured: false },
};
const takeoverJob = (state: string) => ({ active: true, state, step: "", messages: [], needsPassword: false });

function tick(): Promise<void> {
  const { promise, resolve } = Promise.withResolvers<void>();
  setTimeout(resolve, 0);
  return promise;
}

function mockHome(state: string) {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const fetchMock = vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/status")) return new Response(JSON.stringify(unconfiguredStatus), { status: 200 });
    if (u.includes("/takeover")) return new Response(JSON.stringify(takeoverJob(state)), { status: 200 });
    if (u.includes("/dns/summary")) {
      return new Response(JSON.stringify({ window: "24h", total: 0, blocked: 0, devices: [], topBlocked: [] }), { status: 200 });
    }
    return new Response("[]", { status: 200 });
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

test("Home links to a failed set-up instead of saying no router is connected", async () => {
  mockHome("failed");
  render(<MemoryRouter><Dashboard /></MemoryRouter>);
  expect(await screen.findByText("Your router set-up did not finish")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Open it →" })).toHaveAttribute("href", "/takeover");
  expect(screen.queryByText("No router connected")).not.toBeInTheDocument();
});

test("Home with no router and no open set-up says no router is connected", async () => {
  const fetchMock = mockHome("");
  render(<MemoryRouter><Dashboard /></MemoryRouter>);
  expect(await screen.findByText("No router connected")).toBeInTheDocument();
  await waitFor(() => expect(fetchMock.mock.calls.some(([url]) => String(url).includes("/takeover"))).toBe(true));
  await act(async () => {
    await tick();
  });
  expect(screen.queryByText("Your router set-up did not finish")).not.toBeInTheDocument();
  expect(screen.queryByRole("link", { name: "Open it →" })).not.toBeInTheDocument();
});

test("Home with a configured router never reads /takeover", async () => {
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  const fetchMock = vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/status")) return new Response(JSON.stringify(status), { status: 200 });
    if (u.includes("/dns/summary")) {
      return new Response(JSON.stringify({ window: "24h", total: 0, blocked: 0, devices: [], topBlocked: [] }), { status: 200 });
    }
    return new Response("[]", { status: 200 });
  });
  vi.stubGlobal("fetch", fetchMock);
  render(<MemoryRouter><Dashboard /></MemoryRouter>);
  expect(await screen.findByText("Internet")).toBeInTheDocument();
  await waitFor(() => expect(fetchMock.mock.calls.some(([url]) => String(url).includes("/status"))).toBe(true));
  expect(fetchMock.mock.calls.some(([url]) => String(url).includes("/takeover"))).toBe(false);
});
