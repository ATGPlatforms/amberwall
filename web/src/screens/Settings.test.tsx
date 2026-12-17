import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import * as QRCode from "qrcode";
import { vi } from "vitest";
import { refusal, refuseWrites } from "../test/refusal";
import { Settings } from "./Settings";

test("settings adds a channel and sends a test", async () => {
  const posts: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "POST" && u.endsWith("/notify/channels")) {
      posts.push(String(init.body));
      return new Response(JSON.stringify({ id: 1, name: "phone", url: "ntfy://ntfy.sh/aw" }), { status: 201 });
    }
    if (init?.method === "POST" && u.includes("/test")) {
      posts.push("test");
      return new Response(null, { status: 204 });
    }
    if (u.includes("/notify/channels")) return new Response("[]", { status: 200 });
    if (u.includes("/users")) return new Response(JSON.stringify([{ id: 1, name: "ajay", totpEnabled: false }]), { status: 200 });
    if (u.includes("/auth/me")) return new Response(JSON.stringify({ id: 1, name: "ajay", totpEnabled: false }), { status: 200 });
    if (u.endsWith("/groups")) return new Response("[]", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<Settings />);
  await userEvent.type(await screen.findByLabelText("Channel name"), "phone");
  await userEvent.type(screen.getByLabelText("Channel URL"), "ntfy://ntfy.sh/aw");
  await userEvent.click(screen.getByRole("button", { name: "Add channel" }));
  await waitFor(() => expect(posts.some((p) => p.includes("ntfy://ntfy.sh/aw"))).toBe(true));
});

// §4.1: the shell's app-bar title is the page's h1, so this screen renders
// none of its own — and every heading it does render is a section at h2.
// No axe sweep catches a duplicate (page-has-heading-one only checks that at
// least one h1 exists), so each screen pins its own absence here.
test("settings renders no h1 of its own; its cards start at h2", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/users")) return new Response(JSON.stringify([soleUser]), { status: 200 });
    if (u.includes("/auth/me")) return new Response(JSON.stringify(soleUser), { status: 200 });
    if (u.endsWith("/settings/retention")) return new Response(JSON.stringify({ lookupsDays: 30, lookupRollupsDays: 90, usageMinutesDays: 14, usageHoursDays: 90, usageDaysDays: 0, destinationsDays: 30 }), { status: 200 });
    if (u.endsWith("/settings/updates")) return new Response(JSON.stringify({ checkDaily: false }), { status: 200 });
    return new Response("[]", { status: 200 });
  }));
  render(<Settings />);
  await screen.findByRole("heading", { name: "Notifications" });
  expect(screen.queryAllByRole("heading", { level: 1 })).toEqual([]);
  for (const h of screen.getAllByRole("heading")) expect(h.tagName).toBe("H2");
});

// Baseline account used by every test below unless a test needs otherwise:
// one signed-in user, TOTP off.
const soleUser = { id: 1, name: "ajay", totpEnabled: false };

test("changing a routing dropdown PATCHes the full merged routing map, not just the changed key", async () => {
  const channel = { id: 9, name: "phone", routing: { wan_down: "mute" } };
  const patches: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "PATCH") {
      patches.push(String(init.body));
      return new Response(JSON.stringify(channel), { status: 200 });
    }
    if (u.includes("/notify/channels")) return new Response(JSON.stringify([channel]), { status: 200 });
    if (u.includes("/users")) return new Response(JSON.stringify([soleUser]), { status: 200 });
    if (u.includes("/auth/me")) return new Response(JSON.stringify(soleUser), { status: 200 });
    if (u.endsWith("/groups")) return new Response("[]", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<Settings />);
  const newDeviceSelect = await screen.findByLabelText("New device joins");
  expect(newDeviceSelect).toHaveValue("default"); // no routing key yet for this type
  expect(screen.getByLabelText("Internet goes down")).toHaveValue("mute"); // pre-existing key
  await userEvent.selectOptions(newDeviceSelect, "notify");
  await waitFor(() => expect(patches.length).toBe(1));
  // Whole-object assertion (not just the changed key): the pre-existing
  // wan_down:mute entry must survive untouched alongside the newly-set
  // new_device:notify entry, proving the PATCH merges rather than clobbers.
  expect(JSON.parse(patches[0])).toEqual({ routing: { wan_down: "mute", new_device: "notify" } });
});

test("send test POSTs to the channel's own test endpoint and shows the confirmation", async () => {
  const channel = { id: 9, name: "phone" };
  const testCalls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "POST" && u.includes("/notify/channels/") && u.endsWith("/test")) {
      testCalls.push(u);
      return new Response(null, { status: 204 });
    }
    if (u.includes("/notify/channels")) return new Response(JSON.stringify([channel]), { status: 200 });
    if (u.includes("/users")) return new Response(JSON.stringify([soleUser]), { status: 200 });
    if (u.includes("/auth/me")) return new Response(JSON.stringify(soleUser), { status: 200 });
    if (u.endsWith("/groups")) return new Response("[]", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<Settings />);
  await userEvent.click(await screen.findByRole("button", { name: "Send test" }));
  // Exact path, not a substring match on "somewhere in the URL": proves the
  // request hits this channel's own test endpoint, not just any endpoint.
  await waitFor(() => expect(testCalls).toEqual(["/api/v1/notify/channels/9/test"]));
  expect(await screen.findByText("Test sent — check your phone.")).toBeInTheDocument();
});

// F5 (corrected rule): DELETE /notify/channels/{id} is an instant store
// rewrite (internal/api/notify.go) and the webhook URL is write-only —
// once the channel is gone it cannot be rebuilt from anything the app
// shows. Instant and irreversible: the house confirm. Nothing is sent
// until the dialog is answered, and a decline sends nothing at all.
test("remove channel asks first, sends nothing on a decline, DELETEs the right id on a confirm", async () => {
  const channel = { id: 9, name: "phone" };
  const deleteCalls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "DELETE") {
      deleteCalls.push(u);
      return new Response(null, { status: 204 });
    }
    if (u.includes("/notify/channels")) return new Response(JSON.stringify([channel]), { status: 200 });
    if (u.includes("/users")) return new Response(JSON.stringify([soleUser]), { status: 200 });
    if (u.includes("/auth/me")) return new Response(JSON.stringify(soleUser), { status: 200 });
    if (u.endsWith("/groups")) return new Response("[]", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<Settings />);
  await userEvent.click(await screen.findByRole("button", { name: "Remove phone" }));
  const dialog = screen.getByRole("alertdialog");
  expect(within(dialog).getByRole("heading", { name: "Remove the phone channel?" })).toBeInTheDocument();
  expect(deleteCalls).toEqual([]);
  await userEvent.click(within(dialog).getByRole("button", { name: "Keep it" }));
  expect(screen.queryByRole("alertdialog")).toBeNull();
  expect(deleteCalls).toEqual([]);
  await userEvent.click(screen.getByRole("button", { name: "Remove phone" }));
  await userEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Remove phone" }));
  await waitFor(() => expect(deleteCalls).toEqual(["/api/v1/notify/channels/9"]));
});

test("the signed-in user's own row has no Remove button, and a refused delete surfaces the API's exact error text", async () => {
  const deleteCalls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (u.includes("/notify/channels")) return new Response("[]", { status: 200 });
    if (init?.method === "DELETE") {
      deleteCalls.push(u);
      // Exact wire shape from internal/api/server.go's writeErr (apiError{Error
      // string `json:"error"`}) plus handleUserDelete's self-delete guard
      // (internal/api/users.go: writeErr(w, http.StatusBadRequest, "you cannot
      // delete your own account")).
      return new Response(JSON.stringify({ error: "you cannot delete your own account" }), { status: 400 });
    }
    if (u.includes("/users")) {
      return new Response(JSON.stringify([soleUser, { id: 2, name: "sam", totpEnabled: true }]), { status: 200 });
    }
    if (u.includes("/auth/me")) return new Response(JSON.stringify(soleUser), { status: 200 });
    if (u.endsWith("/groups")) return new Response("[]", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<Settings />);
  const samRow = (await screen.findByText("sam")).closest("li");
  // Whole-row assertion (not per-node getByText): the 2-step badge sits right
  // after the name with no JSX whitespace between them, so only a real
  // separator survives this check (Task 14 glued-text postmortem).
  expect(samRow?.textContent).toContain("sam · 2-step on");
  // The app never lets you click Remove on your own row — this is the other
  // half of the guard, alongside the backend's own refusal exercised below.
  // The row's button carries the person's name, never a bare "Remove".
  expect(screen.getAllByRole("button", { name: "Remove sam" })).toHaveLength(1);
  await userEvent.click(screen.getByRole("button", { name: "Remove sam" }));
  // The dialog names the person; confirming is what reaches the wire.
  expect(within(screen.getByRole("alertdialog")).getByRole("heading", { name: "Remove sam?" })).toBeInTheDocument();
  await userEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Remove sam" }));
  await waitFor(() => expect(deleteCalls).toEqual(["/api/v1/users/2"]));
  expect(await screen.findByRole("alert")).toHaveTextContent("you cannot delete your own account");
});

// F5's open question on this screen, read from the wire: DELETE /users/{id}
// is instant — Store.Users.Delete answers 204 inside the request itself,
// with no draft and no scheduler — and it cannot be undone. So: the house
// confirm, with copy that informs and never discourages (removing a
// person's access to the household's network is a legitimate owner action),
// and focus opening on the safe answer.
test("removing an account asks first, names the person, and sends nothing on a decline", async () => {
  const deleteCalls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "DELETE") {
      deleteCalls.push(u);
      return new Response(null, { status: 204 });
    }
    if (u.includes("/notify/channels")) return new Response("[]", { status: 200 });
    if (u.includes("/users")) return new Response(JSON.stringify([soleUser, { id: 2, name: "sam", totpEnabled: false }]), { status: 200 });
    if (u.includes("/auth/me")) return new Response(JSON.stringify(soleUser), { status: 200 });
    if (u.endsWith("/groups")) return new Response("[]", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<Settings />);
  await userEvent.click(await screen.findByRole("button", { name: "Remove sam" }));
  const dialog = screen.getByRole("alertdialog");
  expect(within(dialog).getByRole("heading", { name: "Remove sam?" })).toBeInTheDocument();
  expect(dialog).toHaveTextContent("no longer be able to sign in");
  expect(deleteCalls).toEqual([]);
  await userEvent.click(within(dialog).getByRole("button", { name: "Keep them" }));
  expect(screen.queryByRole("alertdialog")).toBeNull();
  expect(deleteCalls).toEqual([]);
});

test("TOTP: setup shows the returned secret and a QR built from the returned otpauth URL; verify POSTs the entered code", async () => {
  const posts: { url: string; body?: string }[] = [];
  const secret = "JBSWY3DPEHPK3PXP";
  const uri = `otpauth://totp/Amberwall:ajay?secret=${secret}&issuer=Amberwall`;
  // QR generation is deterministic for a given input, so computing it here
  // with the real library and comparing against the rendered <img> src is a
  // direct proof the QR was built from setup's exact returned URL — not a
  // stale value, a placeholder, or silently broken.
  const expectedQR = await QRCode.toDataURL(uri, { width: 512, margin: 2 });
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (u.includes("/notify/channels")) return new Response("[]", { status: 200 });
    if (u.endsWith("/auth/totp/setup") && init?.method === "POST") {
      return new Response(JSON.stringify({ secret, uri }), { status: 200 });
    }
    if (u.endsWith("/auth/totp/verify") && init?.method === "POST") {
      posts.push({ url: u, body: init.body === undefined ? undefined : String(init.body) });
      return new Response(null, { status: 204 });
    }
    if (u.includes("/users")) return new Response(JSON.stringify([soleUser]), { status: 200 });
    if (u.includes("/auth/me")) return new Response(JSON.stringify(soleUser), { status: 200 });
    if (u.endsWith("/groups")) return new Response("[]", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<Settings />);
  await userEvent.click(await screen.findByRole("button", { name: "Set up two-step sign-in" }));
  // The pending secret setup returned is shown verbatim (manual-entry fallback).
  expect(await screen.findByText(secret)).toBeInTheDocument();
  const img = await screen.findByAltText("Scan this code with your authenticator app");
  expect(img.getAttribute("src")).toBe(expectedQR);
  // Task 15 fix round 1: the reveal is the focus-destination pattern's
  // one-step sibling — the "Set up" button that asked is gone the moment
  // the async QR draw lands. The QR's FocusOnMount wrapper is where the
  // household's place is (identity, never containment).
  await waitFor(() => expect(img.parentElement).toHaveFocus());
  // The code arrives as a text message: one-time-code lets iOS offer it
  // above the keyboard, and six is all it can be (fix wave, finding 5).
  const code = screen.getByLabelText("Code from the app");
  expect(code).toHaveAttribute("autocomplete", "one-time-code");
  expect(code).toHaveAttribute("maxlength", "6");
  await userEvent.type(screen.getByLabelText("Code from the app"), "123456");
  await userEvent.click(screen.getByRole("button", { name: "Turn on" }));
  await waitFor(() => expect(posts).toHaveLength(1));
  expect(posts[0].url).toContain("/auth/totp/verify");
  expect(JSON.parse(posts[0].body ?? "{}")).toEqual({ code: "123456" });
});

test("verify clears the pending secret/QR immediately, even if the follow-up reload fails", async () => {
  const secret = "JBSWY3DPEHPK3PXP";
  const uri = `otpauth://totp/Amberwall:ajay?secret=${secret}&issuer=Amberwall`;
  let meCalls = 0;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (u.includes("/notify/channels")) return new Response("[]", { status: 200 });
    if (u.endsWith("/auth/totp/setup") && init?.method === "POST") {
      return new Response(JSON.stringify({ secret, uri }), { status: 200 });
    }
    if (u.endsWith("/auth/totp/verify") && init?.method === "POST") {
      return new Response(null, { status: 204 });
    }
    if (u.includes("/users")) return new Response(JSON.stringify([soleUser]), { status: 200 });
    if (u.includes("/auth/me")) {
      meCalls += 1;
      if (meCalls === 1) return new Response(JSON.stringify(soleUser), { status: 200 });
      // Simulate a reload hiccup right after verify succeeds — load()'s
      // api.me() call rejects and is swallowed, so me.totpEnabled never
      // flips client-side. This is exactly the failure mode the redisplay
      // bug depends on.
      return new Response(JSON.stringify({ error: "internal error" }), { status: 500 });
    }
    if (u.endsWith("/groups")) return new Response("[]", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<Settings />);
  await userEvent.click(await screen.findByRole("button", { name: "Set up two-step sign-in" }));
  await screen.findByAltText("Scan this code with your authenticator app");
  await userEvent.type(screen.getByLabelText("Code from the app"), "123456");
  await userEvent.click(screen.getByRole("button", { name: "Turn on" }));
  await waitFor(() => expect(screen.getByText("Two-step sign-in is on.")).toBeInTheDocument());
  // The pending secret/QR/code form exists only during enrolment — it must
  // vanish the instant verify succeeds, not "whenever the next reload
  // confirms it." Otherwise a reload hiccup leaves the already-consumed
  // secret and QR on screen as if enrolment were still pending.
  expect(screen.queryByAltText("Scan this code with your authenticator app")).not.toBeInTheDocument();
  expect(screen.queryByLabelText("Code from the app")).not.toBeInTheDocument();
  expect(screen.queryByText(secret)).not.toBeInTheDocument();
});

test("groups: add POSTs the name and the new group appears in the list", async () => {
  let created: { id: number; name: string; icon: string } | null = null;
  const posts: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "POST" && u.endsWith("/groups")) {
      posts.push(String(init.body));
      created = { id: 3, name: "Family", icon: "" };
      return new Response(JSON.stringify(created), { status: 201 });
    }
    if (u.endsWith("/groups")) return new Response(JSON.stringify(created ? [created] : []), { status: 200 });
    if (u.includes("/notify/channels")) return new Response("[]", { status: 200 });
    if (u.includes("/users")) return new Response(JSON.stringify([soleUser]), { status: 200 });
    if (u.includes("/auth/me")) return new Response(JSON.stringify(soleUser), { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<Settings />);
  await userEvent.type(await screen.findByLabelText("Group name"), "Family");
  await userEvent.click(screen.getByRole("button", { name: "Add group" }));
  // Exact body: name plus the empty icon createGroup always sends today.
  await waitFor(() => expect(posts).toEqual([JSON.stringify({ name: "Family", icon: "" })]));
  expect(await screen.findByText("Family")).toBeInTheDocument();
});

test("groups: remove DELETEs the right id", async () => {
  const group = { id: 9, name: "Family", icon: "" };
  const deleteCalls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "DELETE") {
      deleteCalls.push(u);
      return new Response(null, { status: 204 });
    }
    if (u.endsWith("/groups")) return new Response(JSON.stringify([group]), { status: 200 });
    if (u.includes("/notify/channels")) return new Response("[]", { status: 200 });
    if (u.includes("/users")) return new Response(JSON.stringify([soleUser]), { status: 200 });
    if (u.includes("/auth/me")) return new Response(JSON.stringify(soleUser), { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<Settings />);
  // The row's button carries the group's name, never a bare "Remove group"
  // — same rule as the People rows.
  await userEvent.click(await screen.findByRole("button", { name: "Remove Family" }));
  const dialog = screen.getByRole("alertdialog");
  expect(within(dialog).getByRole("heading", { name: "Remove the Family group?" })).toBeInTheDocument();
  expect(deleteCalls).toEqual([]);
  await userEvent.click(within(dialog).getByRole("button", { name: "Keep it" }));
  expect(screen.queryByRole("alertdialog")).toBeNull();
  expect(deleteCalls).toEqual([]);
  await userEvent.click(screen.getByRole("button", { name: "Remove Family" }));
  await userEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Remove Family" }));
  await waitFor(() => expect(deleteCalls).toEqual(["/api/v1/groups/9"]));
});

// M2a bench run: config_drift and apply_failed alarms notify (the server
// defaults an unlisted type to push), but the routing rows only listed the
// seven M1 types, so a household could neither quieten nor confirm them.
test("the M2a alarm types have routing rows with plain-language labels", async () => {
  const channel = { id: 9, name: "phone", routing: {} };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/notify/channels")) return new Response(JSON.stringify([channel]), { status: 200 });
    if (u.includes("/users")) return new Response(JSON.stringify([soleUser]), { status: 200 });
    if (u.includes("/auth/me")) return new Response(JSON.stringify(soleUser), { status: 200 });
    if (u.endsWith("/groups")) return new Response("[]", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<Settings />);
  expect(await screen.findByLabelText("Router changed outside Amberwall")).toHaveValue("default");
  expect(screen.getByLabelText("A change to the router did not work")).toHaveValue("default");
});

// Fix round 1 (decision 5): pause_stuck notifies by default, so it needs a
// routing row like every other type a household can act on — the same gap the
// M2a test above was written for. Leaving it out bought no visibility
// guarantee either: routing only controls the PUSH, and the alarm lands on the
// Alerts screen regardless.
test("the M4a alarm type has a routing row with a plain-language label", async () => {
  const channel = { id: 9, name: "phone", routing: {} };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/notify/channels")) return new Response(JSON.stringify([channel]), { status: 200 });
    if (u.includes("/users")) return new Response(JSON.stringify([soleUser]), { status: 200 });
    if (u.includes("/auth/me")) return new Response(JSON.stringify(soleUser), { status: 200 });
    if (u.endsWith("/groups")) return new Response("[]", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<Settings />);
  expect(await screen.findByLabelText("A stuck pause")).toHaveValue("default");
});

// The routing list is how a household mutes an alarm or sends it elsewhere.
// Three types an earlier milestone added were never listed here, so they were
// routable on the wire and invisible on the screen — they pushed at the
// default and there was no way to say otherwise. This names those three; the
// bridge that keeps the list and the server's set in step is the routing map's
// own test (internal/notify's TestDefaultRoutingCoversEveryAlarmTypeAndNothingElse,
// which asserts its exact key set in both directions and tells the next person
// to update this screen too), so nothing here should claim to be that bridge.
test("the M3b alarm types have routing rows with plain-language labels", async () => {
  const channel = { id: 9, name: "phone", routing: {} };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/notify/channels")) return new Response(JSON.stringify([channel]), { status: 200 });
    if (u.includes("/users")) return new Response(JSON.stringify([soleUser]), { status: 200 });
    if (u.includes("/auth/me")) return new Response(JSON.stringify(soleUser), { status: 200 });
    if (u.endsWith("/groups")) return new Response("[]", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<Settings />);
  for (const label of ["A device tried to reach a dangerous address",
    "A device scanned other devices", "Repeated failed sign-ins to the router"]) {
    expect(await screen.findByLabelText(label)).toHaveValue("default");
  }
});

// M4b (spec §9): the check is opt-in, so routing is how the household says
// where the answer should arrive. Same gap the M2a and M4a tests above were
// written for, one milestone later.
test("the M4b alarm type has a routing row with a plain-language label", async () => {
  const channel = { id: 9, name: "phone", routing: {} };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/notify/channels")) return new Response(JSON.stringify([channel]), { status: 200 });
    if (u.includes("/users")) return new Response(JSON.stringify([soleUser]), { status: 200 });
    if (u.includes("/auth/me")) return new Response(JSON.stringify(soleUser), { status: 200 });
    if (u.endsWith("/groups")) return new Response("[]", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<Settings />);
  expect(await screen.findByLabelText("A newer RouterOS is available")).toHaveValue("default");
});

// M5b (spec §6.4): unfinished_changes pushes by default, so it gets a routing
// row like every type before it. Without one a household cannot mute it or
// send it to another phone.
test("the M5b alarm type has a routing row with a plain-language label", async () => {
  const channel = { id: 9, name: "phone", routing: {} };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/notify/channels")) return new Response(JSON.stringify([channel]), { status: 200 });
    if (u.includes("/users")) return new Response(JSON.stringify([soleUser]), { status: 200 });
    if (u.includes("/auth/me")) return new Response(JSON.stringify(soleUser), { status: 200 });
    if (u.endsWith("/groups")) return new Response("[]", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<Settings />);
  expect(await screen.findByLabelText("Earlier changes didn't fully reach the router")).toHaveValue("default");
});

// M5c (spec §3.4): both router trust alarms push by default, so each gets a
// routing row. Without one a household cannot mute it or send it to another
// phone.
test("the M5c alarm types have routing rows with plain-language labels", async () => {
  const channel = { id: 9, name: "phone", routing: {} };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/notify/channels")) return new Response(JSON.stringify([channel]), { status: 200 });
    if (u.includes("/users")) return new Response(JSON.stringify([soleUser]), { status: 200 });
    if (u.includes("/auth/me")) return new Response(JSON.stringify(soleUser), { status: 200 });
    if (u.endsWith("/groups")) return new Response("[]", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<Settings />);
  expect(await screen.findByLabelText("Router started using a new web certificate")).toHaveValue("default");
  expect(await screen.findByLabelText("Router's identity couldn't be confirmed")).toHaveValue("default");
});

// A radio that has stopped working pushes by default, as the router's other
// alerts do, so it gets a routing row. Without one a household cannot mute it
// or send it to another phone.
test("the failed radio alarm type has a routing row with a plain-language label", async () => {
  const channel = { id: 9, name: "phone", routing: {} };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/notify/channels")) return new Response(JSON.stringify([channel]), { status: 200 });
    if (u.includes("/users")) return new Response(JSON.stringify([soleUser]), { status: 200 });
    if (u.includes("/auth/me")) return new Response(JSON.stringify(soleUser), { status: 200 });
    if (u.endsWith("/groups")) return new Response("[]", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<Settings />);
  expect(await screen.findByLabelText("A Wi-Fi radio stops working")).toHaveValue("default");
});
// M4b (spec §9): the one switch behind the daily update check. Off by
// default — the server's own default, echoed here — and flipping it PATCHes
// exactly {checkDaily}; the promise that Amberwall never installs anything
// is the switch's own sub-label, where the household actually reads it.
test("the update check switch is off by default and PATCHes the flip", async () => {
  const patches: string[] = [];
  let stored = false;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (u.endsWith("/settings/updates")) {
      if (init?.method === "PATCH") {
        patches.push(String(init.body));
        stored = JSON.parse(String(init.body)).checkDaily;
        return new Response(JSON.stringify({ checkDaily: stored }), { status: 200 });
      }
      return new Response(JSON.stringify({ checkDaily: stored }), { status: 200 });
    }
    if (u.includes("/notify/channels")) return new Response("[]", { status: 200 });
    if (u.includes("/users")) return new Response(JSON.stringify([soleUser]), { status: 200 });
    if (u.includes("/auth/me")) return new Response(JSON.stringify(soleUser), { status: 200 });
    if (u.endsWith("/groups")) return new Response("[]", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<Settings />);
  const box = await screen.findByLabelText("Check for RouterOS updates daily");
  expect(box).not.toBeChecked();
  expect(screen.getByText(/Off by default\. When on, your router asks MikroTik once a day/)).toBeInTheDocument();
  await userEvent.click(box);
  await waitFor(() => expect(patches).toEqual(['{"checkDaily":true}']));
  // The reload after the patch reads the stored state back.
  await waitFor(() => expect(box).toBeChecked());
});

// M3c (spec §9, §13): the six retentions, each a number that saves on blur
// and only when it really changed — the Protect card's own field behaviour.
test("the retention section shows six numbers and saves the one that changed", async () => {
  const patches: string[] = [];
  const retention = { lookupsDays: 7, lookupRollupsDays: 90, usageMinutesDays: 30, usageHoursDays: 365, usageDaysDays: 0, destinationsDays: 90 };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (u.endsWith("/settings/retention") && init?.method === "PATCH") {
      patches.push(String(init.body));
      return new Response(JSON.stringify({ ...retention, usageHoursDays: 400 }), { status: 200 });
    }
    if (u.endsWith("/settings/retention")) return new Response(JSON.stringify(retention), { status: 200 });
    if (u.includes("/notify/channels")) return new Response("[]", { status: 200 });
    if (u.includes("/users")) return new Response(JSON.stringify([soleUser]), { status: 200 });
    if (u.includes("/auth/me")) return new Response(JSON.stringify(soleUser), { status: 200 });
    if (u.endsWith("/groups")) return new Response("[]", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<Settings />);
  expect(await screen.findByRole("heading", { name: "How long Amberwall keeps things" })).toBeInTheDocument();
  const hours = screen.getByLabelText("Usage by the hour");
  expect(hours).toHaveValue(365);
  expect(screen.getByLabelText("Usage by the day")).toHaveValue(0);
  await userEvent.clear(hours);
  await userEvent.type(hours, "400");
  await userEvent.tab();
  await waitFor(() => expect(patches).toHaveLength(1));
  expect(JSON.parse(patches[0])).toEqual({ usageHoursDays: 400 });
  // Leaving a field alone is not a save.
  await userEvent.click(screen.getByLabelText("Lookups"));
  await userEvent.tab();
  expect(patches).toHaveLength(1);
});

// The Settings card's own copy of Task 9's V ruling — same wire path, same
// engine: a retention PATCH only writes the setting, and the hourly prune
// (which reads the setting live) deletes what the new number excludes within
// the hour. "Not synchronous" is not the same as "has a later gate": the
// edit is the last moment anyone could stop it, so a lowering asks first,
// naming both numbers where a fat-fingered 9-for-90 is visible. It informs
// and never discourages — keeping less is the privacy choice.
test("lowering a retention asks first; declining restores and sends nothing; confirming saves", async () => {
  const patches: string[] = [];
  let stored = { lookupsDays: 30, lookupRollupsDays: 90, usageMinutesDays: 30, usageHoursDays: 365, usageDaysDays: 0, destinationsDays: 90 };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (u.endsWith("/settings/retention") && init?.method === "PATCH") {
      patches.push(String(init.body));
      stored = { ...stored, ...JSON.parse(String(init.body)) };
      return new Response(JSON.stringify(stored), { status: 200 });
    }
    if (u.endsWith("/settings/retention")) return new Response(JSON.stringify(stored), { status: 200 });
    if (u.includes("/notify/channels")) return new Response("[]", { status: 200 });
    if (u.includes("/users")) return new Response(JSON.stringify([soleUser]), { status: 200 });
    if (u.includes("/auth/me")) return new Response(JSON.stringify(soleUser), { status: 200 });
    if (u.endsWith("/groups")) return new Response("[]", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<Settings />);
  const lookups = await screen.findByLabelText("Lookups");
  expect(lookups).toHaveValue(30);
  await userEvent.clear(lookups);
  await userEvent.type(lookups, "7");
  await userEvent.tab();
  const dialog = screen.getByRole("alertdialog");
  expect(dialog).toHaveTextContent("from 30 days to 7 days");
  expect(patches).toEqual([]);
  // A decline is the field's own no-save path: the stored value goes back.
  await userEvent.click(within(dialog).getByRole("button", { name: "Keep 30 days" }));
  expect(screen.queryByRole("alertdialog")).toBeNull();
  expect(lookups).toHaveValue(30);
  expect(patches).toEqual([]);
  await userEvent.clear(lookups);
  await userEvent.type(lookups, "7");
  await userEvent.tab();
  await userEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Shorten to 7 days" }));
  await waitFor(() => expect(patches).toEqual(['{"lookupsDays":7}']));
});

// usageDaysDays is the one field where 0 is a VALUE — "for ever"
// (internal/store/usage.go; the engine skips the prune at 0). So 30 → 0
// deletes nothing and saves at once, while 0 → N deletes everything older
// than N and asks, in words a household can check at a glance.
test("usage by the day treats 0 as for ever: 30 to 0 saves at once, 0 to 90 asks", async () => {
  const patches: string[] = [];
  let stored = { lookupsDays: 30, lookupRollupsDays: 90, usageMinutesDays: 30, usageHoursDays: 365, usageDaysDays: 30, destinationsDays: 90 };
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (u.endsWith("/settings/retention") && init?.method === "PATCH") {
      patches.push(String(init.body));
      stored = { ...stored, ...JSON.parse(String(init.body)) };
      return new Response(JSON.stringify(stored), { status: 200 });
    }
    if (u.endsWith("/settings/retention")) return new Response(JSON.stringify(stored), { status: 200 });
    if (u.includes("/notify/channels")) return new Response("[]", { status: 200 });
    if (u.includes("/users")) return new Response(JSON.stringify([soleUser]), { status: 200 });
    if (u.includes("/auth/me")) return new Response(JSON.stringify(soleUser), { status: 200 });
    if (u.endsWith("/groups")) return new Response("[]", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<Settings />);
  const usage = await screen.findByLabelText("Usage by the day");
  await userEvent.clear(usage);
  await userEvent.type(usage, "0");
  await userEvent.tab();
  await waitFor(() => expect(patches).toEqual(['{"usageDaysDays":0}']));
  expect(screen.queryByRole("alertdialog")).toBeNull();
  await userEvent.clear(usage);
  await userEvent.type(usage, "90");
  await userEvent.tab();
  const dialog = screen.getByRole("alertdialog");
  expect(dialog).toHaveTextContent("from for ever to 90 days");
  expect(patches).toEqual(['{"usageDaysDays":0}']);
});

// m1.md gap: Channel.url is now optional (write-only secret) — a channel
// list with none must still render.
test("a channel the server sent with no url still renders", async () => {
  const channel = { id: 9, name: "phone", routing: {} }; // no url field at all
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/notify/channels")) return new Response(JSON.stringify([channel]), { status: 200 });
    if (u.includes("/users")) return new Response(JSON.stringify([soleUser]), { status: 200 });
    if (u.includes("/auth/me")) return new Response(JSON.stringify(soleUser), { status: 200 });
    if (u.endsWith("/groups")) return new Response("[]", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<Settings />);
  expect(await screen.findByText("phone")).toBeInTheDocument();
});

// The two Amberwall-password forms are the only secrets the browser's
// keychain may manage at this origin: the current one may be filled, the new
// one may replace it. A new member's password (np) is somebody else's
// secret and must never be filled from — or saved over — the Amberwall one.
test("each Amberwall password field names its secret for the browser's autofill", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/notify/channels")) return new Response("[]", { status: 200 });
    if (u.includes("/users")) return new Response(JSON.stringify([soleUser]), { status: 200 });
    if (u.includes("/auth/me")) return new Response(JSON.stringify(soleUser), { status: 200 });
    if (u.endsWith("/groups")) return new Response("[]", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<Settings />);
  expect(await screen.findByLabelText("Current password")).toHaveAttribute("autocomplete", "current-password");
  expect(screen.getByLabelText("New password")).toHaveAttribute("autocomplete", "new-password");
  expect(screen.getByLabelText("Their password")).toHaveAttribute("autocomplete", "new-password");
});

// Both are typed to match or become exactly what is stored: a new account's
// name is case-sensitive in the database like the Amberwall username, and a
// channel URL starts with a scheme ("ntfy://") the keyboard's default
// capitalises on the very first keystroke.
test("the new account name and the channel URL opt out of the keyboard's rewriting", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/notify/channels")) return new Response("[]", { status: 200 });
    if (u.includes("/users")) return new Response(JSON.stringify([soleUser]), { status: 200 });
    if (u.includes("/auth/me")) return new Response(JSON.stringify(soleUser), { status: 200 });
    if (u.endsWith("/groups")) return new Response("[]", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<Settings />);
  for (const label of ["New account name", "Channel URL"]) {
    const el = await screen.findByLabelText(label);
    expect(el).toHaveAttribute("autocapitalize", "none");
    expect(el).toHaveAttribute("autocorrect", "off");
    expect(el).toHaveAttribute("spellcheck", "false");
  }
});

// Task 15, the focus-destination guard: the confirm dialog correctly
// restores focus to the Remove button, and the reload the delete triggers
// then unmounts the row that held it — the fifth instance of the pattern
// the ledger records (KKK). The outcome sentence is where the household's
// place lives. Asserted by IDENTITY (toHaveFocus compares
// document.activeElement), never containment: <body> contains everything,
// so a containment check would pass on the very bug this pins.
test("removing a channel keeps the household's place on the outcome sentence", async () => {
  const channel = { id: 9, name: "phone" };
  let channels: typeof channel[] = [channel];
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method === "DELETE" && u.endsWith("/notify/channels/9")) {
      channels = [];
      return new Response(null, { status: 204 });
    }
    if (u.includes("/notify/channels")) return new Response(JSON.stringify(channels), { status: 200 });
    if (u.includes("/users")) return new Response(JSON.stringify([soleUser]), { status: 200 });
    if (u.includes("/auth/me")) return new Response(JSON.stringify(soleUser), { status: 200 });
    if (u.endsWith("/groups")) return new Response("[]", { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<Settings />);
  await userEvent.click(await screen.findByRole("button", { name: "Remove phone" }));
  // The dialog's own answer, not the row button it is named after.
  await userEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Remove phone" }));
  const outcome = await screen.findByText("The phone channel is removed — Amberwall can no longer send notifications there.");
  await waitFor(() => expect(outcome).toHaveFocus());
});

// ── Wave B2 §2: every card owns its outcomes ────────────────────────────────

function cardFor(name: string): Promise<HTMLElement> {
  return screen.findByRole("heading", { name }).then((h) => h.closest("section") as HTMLElement);
}

// One read table for the wave's tests: two channels? One. Groups, users,
// retention and updates all populated, so every card renders its actions.
function stubSettings(opts: { failPost?: (u: string) => boolean } = {}) {
  // The updates switch reads back stateful: the real route answers the stored
  // value either way, so a PATCH flips what the next GET answers — the same
  // turn-over mockDevicesPauseFlow models for Devices.
  let updatesOn = false;
  return vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    const method = init?.method ?? "GET";
    if (method !== "GET") {
      if (opts.failPost?.(u)) {
        return new Response(JSON.stringify({ error: "the address did not answer" }), { status: 503 });
      }
      if (u.endsWith("/settings/updates")) {
        updatesOn = true;
        return new Response(JSON.stringify({ checkDaily: true }), { status: 200 });
      }
      if (u.endsWith("/test")) return new Response(null, { status: 204 });
      // DELETE answers no body; every other write answers an empty JSON object.
      return new Response(method === "DELETE" ? null : "{}", { status: method === "DELETE" ? 204 : 200 });
    }
    if (u.endsWith("/settings/updates")) return new Response(JSON.stringify({ checkDaily: updatesOn }), { status: 200 });
    if (u.includes("/notify/channels")) return new Response(JSON.stringify([{ id: 9, name: "phone" }]), { status: 200 });
    if (u.includes("/groups")) return new Response(JSON.stringify([{ id: 3, name: "Kids" }]), { status: 200 });
    if (u.includes("/users")) return new Response(JSON.stringify([{ id: 1, name: "ajay", totpEnabled: false }, { id: 2, name: "sam", totpEnabled: false }]), { status: 200 });
    if (u.includes("/auth/me")) return new Response(JSON.stringify({ id: 1, name: "ajay", totpEnabled: false }), { status: 200 });
    if (u.endsWith("/settings/retention")) return new Response(JSON.stringify({ lookupsDays: 7, lookupRollupsDays: 90, usageMinutesDays: 30, usageHoursDays: 365, usageDaysDays: 0, destinationsDays: 90 }), { status: 200 });
    return new Response("{}", { status: 200 });
  });
}

// (a): "Send test" survives its own action — the focus stays on it, and the
// sentence is the Notifications card's own live region, not a page-foot
// paragraph that yanks the page (Task 15's regression: 0 → 2,302 px).
test("Send test keeps the focus and the sentence is the Notifications card's own", async () => {
  vi.stubGlobal("fetch", stubSettings());
  render(<Settings />);
  const card = await cardFor("Notifications");
  await userEvent.click(within(card).getByRole("button", { name: "Send test" }));
  await within(card).findByText("Test sent — check your phone.");
  expect(within(card).getByRole("button", { name: "Send test" })).toHaveFocus();
});

// A save whose control survives announces in the card and keeps the focus.
test("changing the password announces in the Your password card without moving the focus", async () => {
  vi.stubGlobal("fetch", stubSettings());
  render(<Settings />);
  const card = await cardFor("Your password");
  await userEvent.type(within(card).getByLabelText("Current password"), "old-one");
  await userEvent.type(within(card).getByLabelText("New password"), "brand-new");
  await userEvent.click(within(card).getByRole("button", { name: "Change password" }));
  await within(card).findByText("Password changed.");
  expect(within(card).getByRole("button", { name: "Change password" })).toHaveFocus();
});

// An error is announced by the card whose action produced it.
test("a failed save announces in the card it came from", async () => {
  vi.stubGlobal("fetch", stubSettings({ failPost: (u) => u.endsWith("/test") }));
  render(<Settings />);
  const card = await cardFor("Notifications");
  await userEvent.click(within(card).getByRole("button", { name: "Send test" }));
  const errEl = await within(card).findByText("the address did not answer");
  expect(errEl).toHaveAttribute("role", "alert");
});

// (c): the confirmed delete unmounts the row (and the Remove button the
// dialog restored focus to), so the sentence in the Groups card takes the
// focus — inside the card, not at the page foot.
test("removing a group lands its sentence in the Groups card and takes the focus", async () => {
  vi.stubGlobal("fetch", stubSettings());
  render(<Settings />);
  const card = await cardFor("Groups");
  await userEvent.click(within(card).getByRole("button", { name: "Remove Kids" }));
  await userEvent.click(await within(screen.getByRole("alertdialog")).getByRole("button", { name: "Remove Kids" }));
  const said = await within(card).findByText("The Kids group is gone — its devices are still here.");
  await waitFor(() => expect(document.activeElement).toBe(said));
});

// The updates switch survives its own save and says nothing new — the
// switch's own state is the announcement — and the focus never moves.
test("the updates switch keeps the focus through its own save", async () => {
  vi.stubGlobal("fetch", stubSettings());
  render(<Settings />);
  const card = await cardFor("Router updates");
  const theSwitch = within(card).getByRole("checkbox", { name: "Check for RouterOS updates daily" });
  await userEvent.click(theSwitch);
  await waitFor(() => expect(theSwitch).toBeChecked());
  expect(theSwitch).toHaveFocus();
});

// Wave B2 fix round 2, finding 1: the Groups card mixes a non-claiming
// create with a claiming confirmed delete — its outcome region must be ONE
// node through all three: claiming, announcing, claiming again.
test("one region per Settings card: the Groups card's create and delete share the same node", async () => {
  let groups: { id: number; name: string }[] = [{ id: 3, name: "Kids" }];
  let nextId = 4;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    const method = init?.method ?? "GET";
    if (method === "DELETE") {
      const id = Number(u.split("/").pop());
      groups = groups.filter((g) => g.id !== id);
      return new Response(null, { status: 204 });
    }
    if (method === "POST" && u.endsWith("/groups")) {
      const g = { id: nextId, name: init && init.body ? (JSON.parse(String(init.body)) as { name: string }).name : "group" };
      nextId += 1;
      groups.push(g);
      return new Response(JSON.stringify(g), { status: 201 });
    }
    if (u.includes("/groups")) return new Response(JSON.stringify(groups), { status: 200 });
    if (u.includes("/users")) return new Response(JSON.stringify([{ id: 1, name: "ajay", totpEnabled: false }, { id: 2, name: "sam", totpEnabled: false }]), { status: 200 });
    if (u.includes("/auth/me")) return new Response(JSON.stringify({ id: 1, name: "ajay", totpEnabled: false }), { status: 200 });
    if (u.endsWith("/settings/retention")) return new Response(JSON.stringify({ lookupsDays: 7, lookupRollupsDays: 90, usageMinutesDays: 30, usageHoursDays: 365, usageDaysDays: 0, destinationsDays: 90 }), { status: 200 });
    if (u.endsWith("/settings/updates")) return new Response(JSON.stringify({ checkDaily: false }), { status: 200 });
    if (u.includes("/notify/channels")) return new Response(JSON.stringify([{ id: 9, name: "phone" }]), { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<Settings />);
  const card = await cardFor("Groups");
  const region = within(card).getByRole("status");
  expect(region).toBeEmptyDOMElement();
  // Claiming: the confirmed delete of the only group.
  await userEvent.click(within(card).getByRole("button", { name: "Remove Kids" }));
  await userEvent.click(await within(screen.getByRole("alertdialog")).getByRole("button", { name: "Remove Kids" }));
  const said = await within(card).findByText("The Kids group is gone — its devices are still here.");
  await waitFor(() => expect(document.activeElement).toBe(said));
  expect(said.closest("p")).toBe(region);
  // Announcing: a create — same node, the focus stays on the button.
  await userEvent.type(within(card).getByLabelText("Group name"), "Den");
  await userEvent.click(within(card).getByRole("button", { name: "Add group" }));
  const said2 = await within(card).findByText("Group added.");
  expect(said2.closest("p")).toBe(region);
  expect(within(card).getByRole("button", { name: "Add group" })).toHaveFocus();
  // Claiming again: the confirmed delete of the created group.
  await userEvent.click(within(card).getByRole("button", { name: "Remove Den" }));
  await userEvent.click(await within(screen.getByRole("alertdialog")).getByRole("button", { name: "Remove Den" }));
  const said3 = await within(card).findByText("The Den group is gone — its devices are still here.");
  await waitFor(() => expect(document.activeElement).toBe(said3.closest("p")));
  expect(said3.closest("p")).toBe(region);
});

// --- Wave C (F11): a failed read must never read as emptiness --------------
//
// Settings swallowed all six of its reads, so a failed load read as data
// that is not there: "No groups yet." over a dead network, an update switch
// disabled with no reason, the retention help sentence with no fields. Each
// card now owns its read's failure — a role="alert" sentence with the
// server's own words and a Try again — and never renders its empty state
// on top of a failure. The per-card wiring is pinned per card: six reads,
// six places a future edit can misdirect.

// Every read answers unless its path fragment is in `failing` — a test that
// retries empties the array to let the re-read through.
function settingsReads(failing: string[]): void {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (failing.some((f) => u.includes(f))) return new Response(JSON.stringify({ error: "the router could not be reached" }), { status: 500 });
    if (u.includes("/users")) return new Response(JSON.stringify([soleUser]), { status: 200 });
    if (u.includes("/auth/me")) return new Response(JSON.stringify(soleUser), { status: 200 });
    if (u.endsWith("/settings/retention")) return new Response(JSON.stringify({ lookupsDays: 30, lookupRollupsDays: 90, usageMinutesDays: 14, usageHoursDays: 90, usageDaysDays: 0, destinationsDays: 30 }), { status: 200 });
    if (u.endsWith("/settings/updates")) return new Response(JSON.stringify({ checkDaily: false }), { status: 200 });
    return new Response("[]", { status: 200 });
  }));
}

test("a failed groups read says so in its own card and never reads as 'No groups yet.'", async () => {
  const failing = ["/groups"];
  settingsReads(failing);
  render(<Settings />);
  const card = await cardFor("Groups");
  const alert = await within(card).findByRole("alert");
  expect(alert).toHaveTextContent("the router could not be reached");
  expect(within(card).queryByText("No groups yet.")).toBeNull();
  failing.length = 0;
  await userEvent.click(within(card).getByRole("button", { name: "Try again" }));
  // The read succeeded this time, so the empty state is the truth again.
  await within(card).findByText("No groups yet.");
  expect(within(card).queryByRole("alert")).toBeNull();
});

test("a failed channels read says so in the Notifications card, and a failed people read in People", async () => {
  const failing = ["/notify/channels", "/users"];
  settingsReads(failing);
  render(<Settings />);
  const notifications = await cardFor("Notifications");
  expect(await within(notifications).findByRole("alert")).toHaveTextContent("the router could not be reached");
  const people = await cardFor("People");
  expect(await within(people).findByRole("alert")).toHaveTextContent("the router could not be reached");
});

test("a failed updates read says so instead of mounting a switch with no reason", async () => {
  const failing = ["/settings/updates"];
  settingsReads(failing);
  render(<Settings />);
  const card = await cardFor("Router updates");
  const alert = await within(card).findByRole("alert");
  expect(alert).toHaveTextContent("the router could not be reached");
  expect(within(card).queryByRole("checkbox")).toBeNull();
  failing.length = 0;
  await userEvent.click(within(card).getByRole("button", { name: "Try again" }));
  await within(card).findByRole("checkbox", { name: "Check for RouterOS updates daily" });
});

test("a failed retention read says so instead of the help sentence with no fields", async () => {
  const failing = ["/settings/retention"];
  settingsReads(failing);
  render(<Settings />);
  const card = await cardFor("How long Amberwall keeps things");
  const alert = await within(card).findByRole("alert");
  expect(alert).toHaveTextContent("the router could not be reached");
  expect(within(card).queryByText(/Lowering a number deletes/)).toBeNull();
  expect(within(card).queryByLabelText("Lookups")).toBeNull();
  failing.length = 0;
  await userEvent.click(within(card).getByRole("button", { name: "Try again" }));
  await within(card).findByLabelText("Lookups");
});

test("a failed two-step read says so in its card and offers no set-up", async () => {
  const failing = ["/auth/me"];
  settingsReads(failing);
  render(<Settings />);
  const card = await cardFor("Two-step sign-in");
  const alert = await within(card).findByRole("alert");
  expect(alert).toHaveTextContent("the router could not be reached");
  // Whether two-step is on is exactly what could not be read, so neither
  // state may be offered.
  expect(within(card).queryByRole("button", { name: "Set up two-step sign-in" })).toBeNull();
  expect(within(card).queryByText("On. Signing in asks for a code from your authenticator app.")).toBeNull();
});

// ── M5c Task 21: a refused group name (spec §2.3, §2.4) ─────────────────────

// A new group's name is checked where it is typed (groups.go), and the
// refusal says what is wrong with it. The advice is only any use while the
// box still holds what it is about, so the box empties on a save that worked
// and on nothing else.
test("a refused group name says why in the Groups card and stays in the box", async () => {
  vi.stubGlobal("fetch", stubSettings());
  const sentence = "The name of the group 'Family' has a hidden character in it, such as a tab or a line break: type it again without one.";
  const refused = refuseWrites(400, refusal({ path: "name", message: sentence }), (u) => u.endsWith("/groups"));
  render(<Settings />);
  const card = await cardFor("Groups");
  // Pasted, the way a tab reaches a field: typing one moves the focus instead.
  await userEvent.click(within(card).getByLabelText("Group name"));
  await userEvent.paste("Fam\tily");
  await userEvent.click(within(card).getByRole("button", { name: "Add group" }));
  expect(await within(card).findByText(sentence)).toHaveAttribute("role", "alert");
  expect(within(card).getByLabelText("Group name")).toHaveValue("Fam\tily");
  expect(refused.map((r) => r.body)).toEqual([{ name: "Fam\tily", icon: "" }]);
});

test("an added group empties the box", async () => {
  vi.stubGlobal("fetch", stubSettings());
  render(<Settings />);
  const card = await cardFor("Groups");
  await userEvent.type(within(card).getByLabelText("Group name"), "Family");
  await userEvent.click(within(card).getByRole("button", { name: "Add group" }));
  await within(card).findByText("Group added.");
  expect(within(card).getByLabelText("Group name")).toHaveValue("");
});
