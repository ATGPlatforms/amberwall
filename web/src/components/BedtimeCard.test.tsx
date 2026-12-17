import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import { refusal, refuseWrites } from "../test/refusal";
import { BedtimeCard, windowOf, windowString } from "./BedtimeCard";

// A bedtime as the wire carries it: intent.Schedule, one window per day key.
const schedule = { enabled: true, allow: { "mon-fri": ["07:00-20:00"], "sat-sun": ["08:00-22:00"] } };

// A refused save is refuseWrites' (test/refusal.ts), which answers it the way
// the server does.
function mockSchedule(posted: string[] = []) {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    posted.push(`${init?.method ?? "GET"} ${String(url)} ${String(init?.body ?? "")}`);
    return new Response(JSON.stringify({
      draft: { at: "", user: "ajay", source: "rules", baseVersion: 1, intent: "" }, addressed: 0,
    }), { status: 200 });
  }));
}

const body = (entry: string) => JSON.parse(entry.split(" ").slice(2).join(" "));

test("two rows only, weekdays and weekends, each with its own times", () => {
  mockSchedule();
  render(<BedtimeCard deviceId={7} schedule={schedule} onSaved={() => {}} />);
  // D12: the intent models seven windows and this card offers two. The
  // per-day form stays reachable through the YAML paste on Maintain.
  expect(screen.getAllByRole("group").map((g) => within(g).getByText(/Weekdays \(Mon–Fri\)|Weekends \(Sat–Sun\)/).textContent))
    .toEqual(["Weekdays (Mon–Fri)", "Weekends (Sat–Sun)"]);
  const nights = screen.getByRole("group", { name: "Weekdays (Mon–Fri)" });
  expect(within(nights).getByLabelText("Internet allowed from")).toHaveValue("07:00");
  expect(within(nights).getByLabelText("Internet allowed until")).toHaveValue("20:00");
  const weekends = screen.getByRole("group", { name: "Weekends (Sat–Sun)" });
  expect(within(weekends).getByLabelText("Internet allowed from")).toHaveValue("08:00");
  expect(within(weekends).getByLabelText("Internet allowed until")).toHaveValue("22:00");
  expect(screen.getByText("Outside these hours this device cannot reach the internet.")).toBeInTheDocument();
});

// Fix round 1: the day abbreviations keep their capitals wherever they
// appear, so the row's checkbox does not lower-case the legend's label.
test("the row's checkbox keeps the day abbreviations capitalised", () => {
  mockSchedule();
  render(<BedtimeCard deviceId={7} schedule={schedule} onSaved={() => {}} />);
  expect(screen.getByRole("checkbox", { name: "Bedtime on weekdays (Mon–Fri)" })).toBeInTheDocument();
  expect(screen.getByRole("checkbox", { name: "Bedtime on weekends (Sat–Sun)" })).toBeInTheDocument();
});

test("the windows go out as strings, and only the row that moved is sent", async () => {
  const posted: string[] = [];
  mockSchedule(posted);
  render(<BedtimeCard deviceId={7} schedule={schedule} onSaved={() => {}} />);
  const nights = screen.getByRole("group", { name: "Weekdays (Mon–Fri)" });
  // jsdom's time input sanitises a partial value on every keystroke, so
  // userEvent.type can never build "21:00" in one; the change event is what
  // a real picker fires anyway.
  fireEvent.change(within(nights).getByLabelText("Internet allowed until"), { target: { value: "21:00" } });
  await userEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(posted[0].startsWith("PATCH /api/v1/devices/7/schedule ")).toBe(true);
  // The device is named by the ADDRESS and is not one of the body's fields:
  // internal/api/rules.go's scheduleFieldNames answers 400 — "there is no
  // field called \"deviceId\"" — to a bedtime body that carries one, which is
  // why SchedulePatch has no deviceId for this to send.
  expect(body(posted[0])).toEqual({ weekdays: "07:00-21:00" });
});

test("switching a row off sends an empty window, and switching both off switches the bedtime off", async () => {
  const posted: string[] = [];
  mockSchedule(posted);
  render(<BedtimeCard deviceId={7} schedule={schedule} onSaved={() => {}} />);
  await userEvent.click(screen.getByLabelText("Bedtime on weekends (Sat–Sun)"));
  await userEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  // "" is how the route is told to allow all day.
  expect(body(posted[0])).toEqual({ weekends: "" });
  await userEvent.click(screen.getByLabelText("Bedtime on weekdays (Mon–Fri)"));
  await userEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted).toHaveLength(2));
  // Both rows clear: the intent's own switch goes with them.
  expect(body(posted[1])).toEqual({ weekdays: "", weekends: "", enabled: false });
});

// D12 gives the card one switch per row and no third control, so a row that
// is switched off KEEPS the times it was given: the household that switches
// it back on finds what it typed still there, and nothing was sent for any of
// it. Clearing the boxes here would send the household back to the picker for
// a bedtime the server never touched.
test("a row switched off keeps its times, and switching it back on sends nothing", async () => {
  const posted: string[] = [];
  mockSchedule(posted);
  render(<BedtimeCard deviceId={7} schedule={schedule} onSaved={() => {}} />);
  await userEvent.click(screen.getByLabelText("Bedtime on weekends (Sat–Sun)"));
  const weekends = screen.getByRole("group", { name: "Weekends (Sat–Sun)" });
  expect(within(weekends).getByLabelText("Internet allowed from")).toHaveValue("08:00");
  expect(within(weekends).getByLabelText("Internet allowed until")).toHaveValue("22:00");
  expect(within(weekends).getByLabelText("Internet allowed until")).toBeDisabled();
  await userEvent.click(screen.getByLabelText("Bedtime on weekends (Sat–Sun)"));
  await userEvent.click(screen.getByRole("button", { name: "Save" }));
  expect(posted).toHaveLength(0);
});

test("a device with no bedtime yet starts with both rows off and sends one when it is switched on", async () => {
  const posted: string[] = [];
  mockSchedule(posted);
  render(<BedtimeCard deviceId={7} schedule={null} onSaved={() => {}} />);
  expect(screen.getByLabelText("Bedtime on weekdays (Mon–Fri)")).not.toBeChecked();
  await userEvent.click(screen.getByLabelText("Bedtime on weekdays (Mon–Fri)"));
  await userEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(posted).toHaveLength(1));
  expect(body(posted[0])).toEqual({ weekdays: "07:00-20:00", enabled: true });
});

test("Save sends nothing when nothing moved", async () => {
  const posted: string[] = [];
  mockSchedule(posted);
  render(<BedtimeCard deviceId={7} schedule={schedule} onSaved={() => {}} />);
  await userEvent.click(screen.getByRole("button", { name: "Save" }));
  expect(posted).toHaveLength(0);
});

test("a save tells the page a draft is waiting, and the card offers nothing of its own", async () => {
  const saves: number[] = [];
  mockSchedule();
  render(<BedtimeCard deviceId={7} schedule={schedule} onSaved={() => saves.push(1)} />);
  await userEvent.click(screen.getByLabelText("Bedtime on weekends (Sat–Sun)"));
  await userEvent.click(screen.getByRole("button", { name: "Save" }));
  // D3: unlike the Pause card above it, this route parks a draft — nothing has
  // reached the router, so the page is told and it raises the ONE offer to
  // review. The card renders no banner of its own: the page's flag is already
  // up when a row action made the same draft, and a second one here would
  // offer that single change twice.
  await waitFor(() => expect(saves).toHaveLength(1));
  expect(screen.queryByRole("link", { name: "Review & apply" })).not.toBeInTheDocument();
});

// M5c Task 21: the card has no rule of its own about a window's order, so
// both rows ending before they start come back as two problems, and the card
// says both (spec §2.4).
test("a refusal lands on the card, and the page is not told a draft was parked", async () => {
  const saves: number[] = [];
  mockSchedule();
  const weekdays = { path: "devices[kids-ipad].schedule.allow[mon-fri]",
    message: "The schedule for 'Kids iPad' on mon-fri must be a time like 07:00-20:00, starting before it ends, not '07:00-06:00'." };
  const weekends = { path: "devices[kids-ipad].schedule.allow[sat-sun]",
    message: "The schedule for 'Kids iPad' on sat-sun must be a time like 07:00-20:00, starting before it ends, not '08:00-06:00'." };
  const refused = refuseWrites(400, refusal(weekdays, weekends));
  render(<BedtimeCard deviceId={7} schedule={schedule} onSaved={() => saves.push(1)} />);
  for (const row of ["Weekdays (Mon–Fri)", "Weekends (Sat–Sun)"]) {
    const group = screen.getByRole("group", { name: row });
    fireEvent.change(within(group).getByLabelText("Internet allowed until"), { target: { value: "06:00" } });
  }
  await userEvent.click(screen.getByRole("button", { name: "Save" }));
  expect((await screen.findByRole("alert")).textContent).toBe(`${weekdays.message} ${weekends.message}`);
  expect(refused.map((r) => r.body)).toEqual([{ weekdays: "07:00-06:00", weekends: "08:00-06:00" }]);
  // A refused patch parked nothing, so nothing is waiting to be reviewed.
  expect(saves).toHaveLength(0);
});

test("windowOf reads every shape a schedule can arrive in, and windowString is its inverse", () => {
  expect(windowOf({ enabled: true, allow: { "mon-fri": ["07:00-20:00"] } }, "mon-fri"))
    .toEqual({ on: true, from: "07:00", to: "20:00" });
  expect(windowOf({ enabled: true, allow: {} }, "sat-sun")).toEqual({ on: false, from: "07:00", to: "20:00" });
  // intent.Schedule.Allow has no omitempty, so a schedule with no window on any
  // day arrives as a null rather than as an absent key (api.ts's DeviceSchedule).
  expect(windowOf({ enabled: true, allow: null }, "mon-fri")).toEqual({ on: false, from: "07:00", to: "20:00" });
  expect(windowOf(null, "mon-fri")).toEqual({ on: false, from: "07:00", to: "20:00" });
  expect(windowString({ on: true, from: "08:00", to: "22:00" })).toBe("08:00-22:00");
  expect(windowString({ on: false, from: "08:00", to: "22:00" })).toBe("");
});
