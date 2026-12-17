import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import { refuseWrites, SAYS_UNRENDERABLE, UNRENDERABLE } from "../test/refusal";
import { PauseCard } from "./PauseCard";

// jsdom has no EventSource, and the card opens the stream on mount: the
// route answers 202 and the apply it started reports on that stream.
class FakeEventSource {
  static last: FakeEventSource | null = null;
  static closed = 0;
  handlers: Record<string, (ev: MessageEvent) => void> = {};
  constructor(public url: string) { FakeEventSource.last = this; }
  addEventListener(name: string, fn: (ev: MessageEvent) => void) { this.handlers[name] = fn; }
  close() { FakeEventSource.closed++; }
  emit(name: string, data: unknown) {
    this.handlers[name]?.(new MessageEvent(name, { data: JSON.stringify(data) }));
  }
}

// The 202 body is internal/api's pauseResponse, which the card never reads:
// the apply behind the answer is what says whether it worked.
function mockPause(posted: string[] = [], opts: { status?: number; error?: string } = {}) {
  FakeEventSource.last = null;
  FakeEventSource.closed = 0;
  vi.stubGlobal("EventSource", FakeEventSource as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    posted.push(`${init?.method ?? "GET"} ${String(url)} ${String(init?.body ?? "")}`);
    if (opts.status && opts.status >= 400) {
      return new Response(JSON.stringify({ error: opts.error }), { status: opts.status });
    }
    return new Response(JSON.stringify({ paused: true, until: null }), { status: 202 });
  }));
}

const body = (entry: string) => JSON.parse(entry.split(" ").slice(2).join(" "));

// Ruling R-D-1 (Wave D): PauseCard's four one-shot actions wore the chip look
// (the .chips container's raw buttons), so actions dressed as filter toggles
// that are off. They take the library Button's look; the 44 px floor and
// Ruling N's aria-disabled behaviour come with the library component.
test("the four one-shot pauses are library buttons, not chips (R-D-1)", () => {
  mockPause();
  render(<PauseCard deviceId={7} paused={false} pausedUntil={null} onChanged={() => {}} />);
  for (const name of ["30 minutes", "1 hour", "Until tomorrow", "Until I say"]) {
    expect(screen.getByRole("button", { name })).toHaveClass("aw-btn");
  }
});

test("the four durations are D13's four, and each sends exactly one key", async () => {
  const posted: string[] = [];
  mockPause(posted);
  const { rerender } = render(<PauseCard deviceId={7} paused={false} pausedUntil={null} onChanged={() => {}} />);
  expect(screen.getAllByRole("button").map((b) => b.textContent))
    .toEqual(["30 minutes", "1 hour", "Until tomorrow", "Until I say"]);

  for (const [name, want] of [
    ["30 minutes", { minutes: 30 }],
    ["1 hour", { minutes: 60 }],
    ["Until tomorrow", { untilTomorrow: true }],
    ["Until I say", { open: true }],
  ] as const) {
    posted.length = 0;
    // A fresh card each time: one in flight disables the other three, which
    // is the point of the disabled attribute and not what this asserts.
    rerender(<PauseCard key={name} deviceId={7} paused={false} pausedUntil={null} onChanged={() => {}} />);
    await userEvent.click(screen.getByRole("button", { name }));
    await waitFor(() => expect(posted).toHaveLength(1));
    expect(posted[0].startsWith("POST /api/v1/devices/7/pause ")).toBe(true);
    expect(body(posted[0])).toEqual(want);
  }
});

test("a paused device reads until when, and Resume sends the delete", async () => {
  const posted: string[] = [];
  mockPause(posted);
  render(<PauseCard deviceId={7} paused pausedUntil="2026-09-16T15:30:00Z" onChanged={() => {}} />);
  const until = new Date("2026-09-16T15:30:00Z").toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
  expect(screen.getByText(`Paused until ${until}`)).toBeInTheDocument();
  // The four durations are not offered to a device that is already paused.
  expect(screen.queryByRole("button", { name: "30 minutes" })).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Resume" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(posted[0]).toBe("DELETE /api/v1/devices/7/pause ");
});

// "Until I say" has no deadline: GET /devices/{id} leaves `pausedUntil` off
// entirely for it (internal/api/devices.go:49's omitempty), the page coalesces
// that to null, and the card must not say "until" anything about it.
test("an open-ended pause reads Paused, with no time after it", () => {
  mockPause();
  render(<PauseCard deviceId={7} paused pausedUntil={null} onChanged={() => {}} />);
  expect(screen.getByText("Paused")).toBeInTheDocument();
  expect(screen.queryByText(/Paused until/)).not.toBeInTheDocument();
});

test("the card shows its work and settles on the apply, rather than assuming it worked", async () => {
  const posted: string[] = [];
  const changes: number[] = [];
  mockPause(posted);
  render(<PauseCard deviceId={7} paused={false} pausedUntil={null} onChanged={() => changes.push(1)} />);
  await userEvent.click(screen.getByRole("button", { name: "30 minutes" }));
  // 202 came back, and the apply has not run yet: the card says so, and the
  // parent has NOT been asked to re-read.
  expect(await screen.findByText("Pausing this device now…")).toBeInTheDocument();
  expect(changes).toHaveLength(0);
  expect(screen.getByRole("button", { name: "1 hour" })).toHaveAttribute("aria-disabled", "true");
  // A phase that is not terminal is progress, not an answer.
  act(() => FakeEventSource.last!.emit("apply", { phase: "ops", index: 1, total: 3 }));
  expect(screen.getByText("Pausing this device now…")).toBeInTheDocument();
  act(() => FakeEventSource.last!.emit("apply", { phase: "done", index: 3, total: 3 }));
  await waitFor(() => expect(changes).toHaveLength(1));
  expect(screen.queryByText("Pausing this device now…")).not.toBeInTheDocument();
});

test("an apply that did not work says so on the card", async () => {
  mockPause();
  render(<PauseCard deviceId={7} paused={false} pausedUntil={null} onChanged={() => {}} />);
  await userEvent.click(screen.getByRole("button", { name: "Until I say" }));
  await screen.findByText("Pausing this device now…");
  act(() => FakeEventSource.last!.emit("apply", { phase: "failed", index: 1, total: 1, message: "the router could not be reached" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("the router could not be reached");
});

// A list sync's end puts back the last apply's progress on the same kind,
// marked restored. No pause ended with it: an old failure is not said again,
// and the parent is not asked to re-read.
test("a list sync's end sets no error, even after a change that failed", () => {
  const changes: number[] = [];
  mockPause();
  render(<PauseCard deviceId={7} paused={false} pausedUntil={null} onChanged={() => changes.push(1)} />);
  act(() => FakeEventSource.last!.emit("apply", { phase: "lists", index: 1, total: 1, message: "updating the router's lists" }));
  act(() => FakeEventSource.last!.emit("apply",
    { phase: "aborted", index: 1, total: 1, message: "the router refused an operation", restored: true }));
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  expect(screen.queryByText(/the router refused an operation/)).not.toBeInTheDocument();
  expect(changes).toHaveLength(0);
});

test("a refusal lands on the card and nothing is left spinning", async () => {
  mockPause([], { status: 409, error: "a change is already being applied" });
  render(<PauseCard deviceId={7} paused={false} pausedUntil={null} onChanged={() => {}} />);
  await userEvent.click(screen.getByRole("button", { name: "1 hour" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("a change is already being applied");
  expect(screen.queryByText("Pausing this device now…")).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "1 hour" })).not.toHaveAttribute("aria-disabled");
});

test("the stream is closed when the card goes away", () => {
  mockPause();
  const { unmount } = render(<PauseCard deviceId={7} paused={false} pausedUntil={null} onChanged={() => {}} />);
  unmount();
  expect(FakeEventSource.closed).toBe(1);
});

// ── M5c Task 21: every problem of a refusal, in place (spec §2.4, §2.8) ─────

// A pause applies at once, so it can meet a refusal of the whole settings:
// the card says the renderer's sentence once, then every problem.
test("a refusal of the settings says every problem on the card", async () => {
  mockPause();
  const refused = refuseWrites(409, UNRENDERABLE);
  render(<PauseCard deviceId={7} paused={false} pausedUntil={null} onChanged={() => {}} />);
  await userEvent.click(screen.getByRole("button", { name: "1 hour" }));
  expect((await screen.findByRole("alert")).textContent).toBe(SAYS_UNRENDERABLE);
  expect(refused.map((r) => r.url)).toEqual(["/api/v1/devices/7/pause"]);
});
