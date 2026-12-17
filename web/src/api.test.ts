import { vi } from "vitest";
import { api, ApiError, openStream, type ApplyProgress } from "./api";

// req()'s own behaviour (m1.md gap): it had no direct coverage, only what
// screen tests exercised in passing.

test("a non-GET request carries the CSRF token from the aw_csrf cookie; a GET does not", async () => {
  document.cookie = "aw_csrf=e2e-token-value";
  const calls: { url: string; headers: Record<string, string> }[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    calls.push({ url: String(url), headers: (init?.headers as Record<string, string>) ?? {} });
    return new Response(JSON.stringify({ id: 1, name: "ajay", totpEnabled: false }), { status: 200 });
  }));
  await api.logout(); // POST, no body
  await api.me(); // GET
  expect(calls[0].headers["X-CSRF-Token"]).toBe("e2e-token-value");
  expect(calls[1].headers["X-CSRF-Token"]).toBeUndefined();
});

test("a non-2xx response throws ApiError with the status and the server's message", async () => {
  vi.stubGlobal("fetch", vi.fn(async () =>
    new Response(JSON.stringify({ error: "the router could not be reached" }), { status: 502 })));
  await expect(api.me()).rejects.toEqual(new ApiError(502, "the router could not be reached"));
});

// A non-JSON error body (a proxy's own HTML page, say) falls back to the
// response's own statusText rather than throwing a second, unrelated error
// out of the failed .json() parse.
test("a non-2xx response with a body that is not JSON falls back to statusText", async () => {
  vi.stubGlobal("fetch", vi.fn(async () =>
    new Response("<html>Bad Gateway</html>", { status: 502, statusText: "Bad Gateway" })));
  await expect(api.me()).rejects.toEqual(new ApiError(502, "Bad Gateway"));
});

test("a 2xx response with a JSON body resolves to the parsed value", async () => {
  const user = { id: 1, name: "ajay", totpEnabled: true };
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(user), { status: 200 })));
  await expect(api.me()).resolves.toEqual(user);
});

test("a 204 resolves to undefined rather than trying to parse an empty body", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(null, { status: 204 })));
  await expect(api.logout()).resolves.toBeUndefined();
});

// req() has no 401-specific branch at all today — no redirect, no
// dispatched event; a 401 takes exactly the same path every other non-2xx
// status does. App.tsx's own catch is the one place that gives 401 any
// meaning, by checking ex.status itself once req() has thrown.
test("a 401 is an ordinary ApiError, not a redirect or an event", async () => {
  vi.stubGlobal("fetch", vi.fn(async () =>
    new Response(JSON.stringify({ error: "unauthorized" }), { status: 401 })));
  await expect(api.me()).rejects.toEqual(new ApiError(401, "unauthorized"));
});

// launch-safety spec T8: a failure to reach the router, sign in to it or
// finish talking to it answers {error, code, detail}. req() keeps the detail
// on the ApiError beside the sentence and the code, for "Technical details".
test("a router failure's detail rides on the ApiError beside its sentence and its code", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({
    error: "Amberwall could not finish talking to the router.", code: "router",
    detail: "takeover: could not read the router: EOF",
  }), { status: 502 })));
  const ex = await api.startTakeover("192.168.88.1", "admin", "").catch((e: unknown) => e);
  expect(ex).toBeInstanceOf(ApiError);
  expect((ex as ApiError).message).toBe("Amberwall could not finish talking to the router.");
  expect((ex as ApiError).code).toBe("router");
  expect((ex as ApiError).detail).toBe("takeover: could not read the router: EOF");
});

// M5c spec §2.4: a refusal carries every problem, each a path and a sentence,
// beside the first problem's sentence in error. req() keeps them all on the
// ApiError, so a screen can say each one where it belongs.
test("a refusal's problems ride on the ApiError beside its first sentence", async () => {
  const problems = [
    { path: "wifi.ssids[home].passphrase", message: "The Wi-Fi password for 'MyHome' must be 8 to 63 characters." },
    { path: "networks[guest].dhcp.rangeStart", message: "The first address to hand out on 'Guests' must be inside 192.168.20.0/24." },
  ];
  vi.stubGlobal("fetch", vi.fn(async () =>
    new Response(JSON.stringify({ error: problems[0].message, problems }), { status: 400 })));
  const ex = await api.patchNetwork({ wan: {} }).catch((e: unknown) => e);
  expect(ex).toBeInstanceOf(ApiError);
  expect((ex as ApiError).message).toBe(problems[0].message);
  expect((ex as ApiError).problems).toEqual(problems);
});

// The "apply" kind carries two things: a change's own progress, and, when a
// list sync lets go of the apply lock, the last apply's progress put back,
// marked restored. The second is not a change ending, so it goes to its own
// handler and never to onApply.
class StreamFake {
  static last: StreamFake | null = null;
  listeners: Record<string, (ev: MessageEvent) => void> = {};
  constructor() { StreamFake.last = this; }
  addEventListener(name: string, fn: (ev: MessageEvent) => void) { this.listeners[name] = fn; }
  close() {}
  emit(name: string, data: unknown) {
    this.listeners[name]?.(new MessageEvent(name, { data: JSON.stringify(data) }));
  }
}

test("a restored apply event goes to onApplyRestored, and never to onApply", () => {
  vi.stubGlobal("EventSource", StreamFake as unknown as typeof EventSource);
  const applied: ApplyProgress[] = [];
  const restored: ApplyProgress[] = [];
  const close = openStream({ onApply: (p) => applied.push(p), onApplyRestored: (p) => restored.push(p) });
  StreamFake.last!.emit("apply", { phase: "lists", index: 1, total: 2, message: "updating the router's lists" });
  StreamFake.last!.emit("apply", { phase: "aborted", index: 1, total: 1, message: "the router refused an operation", restored: true });
  StreamFake.last!.emit("apply", { phase: "done", index: 1, total: 1 });
  expect(applied.map((p) => p.phase)).toEqual(["lists", "done"]);
  expect(restored).toEqual([{ phase: "aborted", index: 1, total: 1, message: "the router refused an operation", restored: true }]);
  close();
});

test("the apply listener is there when only onApplyRestored is set", () => {
  vi.stubGlobal("EventSource", StreamFake as unknown as typeof EventSource);
  const restored: ApplyProgress[] = [];
  const close = openStream({ onApplyRestored: (p) => restored.push(p) });
  StreamFake.last!.emit("apply", { phase: "lists", index: 1, total: 1, message: "updating the router's lists" });
  StreamFake.last!.emit("apply", { phase: "", index: 0, total: 0, restored: true });
  expect(restored).toEqual([{ phase: "", index: 0, total: 0, restored: true }]);
  close();
});
