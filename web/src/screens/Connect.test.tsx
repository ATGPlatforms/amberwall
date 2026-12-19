import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { vi } from "vitest";
import { Connect } from "./Connect";
import type { RouterInfo } from "../api";
import { fmtDate, trustCauseSentence } from "../format";
import { ROUTER_FAILED, SIGN_IN_REFUSED, saysNoDetails, saysWithDetails } from "../test/technicalDetails";

const unconfigured: RouterInfo = {
  configured: false, managed: false, differentRouter: false, host: "", user: "", restFingerprint: "", sshFingerprint: "",
  reachable: false, lastPollAt: "", collectors: [], trust: { state: "ok" },
};
const configured: RouterInfo = {
  ...unconfigured, configured: true, host: "192.168.88.1", user: "amberwall",
  // Real 64-hex length — a fixture fingerprint of "aa11" is the reason the
  // /router page scrolled sideways on every real visit while every test
  // stayed green (Wave A, F7): a check against short strings cannot catch
  // long ones.
  restFingerprint: "1f1d51a2672faa0260260feadc28cb1bf131c58e279edc6975248b44df970f9b",
  sshFingerprint: "1ebdf5f2ed5dfe6953c85ca5e1c67c639a7863ebd7151a74cbc4c749423c7c3b",
  reachable: true,
  collectors: [{ name: "wifi", state: "disabled", lastSuccess: "", lastError: "" }],
};
// The value typed into the admin-password field by every connect test here: a
// distinctive string, so "was it retained anywhere?" is a real question.
const TYPED_PASSWORD = "s3cret-pw-777";
// The connect card's third field, for a router that takes only a key for
// Amberwall's account.
const FINGERPRINT_LABEL = "Web certificate fingerprint (AW_ROUTER_FINGERPRINT)";
const PASTED_FINGERPRINT = "AW_ROUTER_FINGERPRINT=b8827a88ffed2e09d39a24f62a45d4fd0c46ef3118cf9063878707e08f74244d";

test("connect flow shows both pinned fingerprints", async () => {
  const fetchMock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method === "POST") return new Response(JSON.stringify(configured), { status: 200 });
    return new Response(JSON.stringify(unconfigured), { status: 200 });
  });
  vi.stubGlobal("fetch", fetchMock);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  expect(await screen.findByLabelText("Router address")).toHaveValue("192.168.88.1");
  await userEvent.type(screen.getByLabelText("Router user"), "admin");
  await userEvent.type(screen.getByLabelText("Router password"), "defadmin");
  await userEvent.click(screen.getByRole("button", { name: "Connect" }));
  // The full 64 hex, not a prefix: a truncated fixture is exactly how the
  // /router page scrolled sideways on every real visit while the tests
  // stayed green (Wave A, F7) — a prefix cannot catch a truncated render.
  await waitFor(() =>
    expect(screen.getByText(/1f1d51a2672faa0260260feadc28cb1bf131c58e279edc6975248b44df970f9b/)).toBeInTheDocument(),
  );
  expect(screen.getByText(/1ebdf5f2ed5dfe6953c85ca5e1c67c639a7863ebd7151a74cbc4c749423c7c3b/)).toBeInTheDocument();
  expect(screen.getByText(/wifi/)).toBeInTheDocument(); // collector states listed
});

// Task 15 fix round 1: connect's own success replaces the form that asked —
// the focus-destination pattern's one-step shape — so the outcome sentence
// is where the household's place lands. Identity, never containment.
test("a successful connect leaves the household's place on the outcome sentence", async () => {
  const fetchMock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method === "POST") return new Response(JSON.stringify(configured), { status: 200 });
    return new Response(JSON.stringify(unconfigured), { status: 200 });
  });
  vi.stubGlobal("fetch", fetchMock);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  expect(await screen.findByLabelText("Router address")).toHaveValue("192.168.88.1");
  await userEvent.type(screen.getByLabelText("Router password"), "defadmin");
  await userEvent.click(screen.getByRole("button", { name: "Connect" }));
  const outcome = await screen.findByText("Connected to 192.168.88.1.");
  await waitFor(() => expect(outcome).toHaveFocus());
});

// The router address starts at 192.168.88.1, where a MikroTik router on its
// factory settings answers, as the field's value: a placeholder only looked
// like one, and Connect sent an empty address for it. What the field holds is
// what is sent, so an address typed over it goes instead, and a cleared field
// shows no address it would not send.
test.each([
  { name: "left as it starts", typed: "", sent: "192.168.88.1" },
  { name: "typed over", typed: "192.168.20.1", sent: "192.168.20.1" },
])("Connect sends the router address the field holds: $name", async ({ typed, sent }) => {
  const bodies: Record<string, unknown>[] = [];
  vi.stubGlobal("fetch", vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method === "POST") {
      bodies.push(JSON.parse(String(init.body)) as Record<string, unknown>);
      return new Response(JSON.stringify({ ...configured, host: sent }), { status: 200 });
    }
    return new Response(JSON.stringify(unconfigured), { status: 200 });
  }));
  render(<MemoryRouter><Connect /></MemoryRouter>);
  const field = await screen.findByLabelText("Router address");
  expect(field).toHaveValue("192.168.88.1");
  if (typed) {
    await userEvent.clear(field);
    expect(field).not.toHaveAttribute("placeholder");
    await userEvent.type(field, typed);
  }
  await userEvent.type(screen.getByLabelText("Router password"), TYPED_PASSWORD);
  await userEvent.click(screen.getByRole("button", { name: "Connect" }));
  expect(await screen.findByText(`Connected to ${sent}.`)).toBeInTheDocument();
  expect(bodies).toEqual([
    { host: sent, username: "amberwall", password: TYPED_PASSWORD, fingerprint: "", confirmNotSetUp: false },
  ]);
});

// Bench 2026-09-27 finding 35: the Router screen told a household whose
// router Amberwall manages that Amberwall only read from it and changed
// nothing, where it applies their changes, ends pauses and keeps the lists up
// to date. The sentence follows the daemon's managed answer, one per state,
// and neither says Amberwall changes nothing. The old outcome after a connect,
// "only reading from it", is gone too: the test above reads the outcome whole.
// Launch-safety spec O1 adds the third: a router other than the one Amberwall
// set up is said to be one.
test.each([
  { managed: false, differentRouter: false,
    says: "Signed in as amberwall. Amberwall only reads from this router until you adopt its configuration." },
  { managed: true, differentRouter: false,
    says: "Signed in as amberwall. Amberwall looks after this router: it makes the changes you apply, " +
      "ends pauses when they're due and keeps the lists behind your protections up to date." },
  { managed: false, differentRouter: true,
    says: "Signed in as amberwall. This is a different router from the one Amberwall set up. " +
      "Amberwall only reads from it." },
])("a connected router with managed $managed and differentRouter $differentRouter says what Amberwall does to it", async ({ managed, differentRouter, says }) => {
  mockRouter({ ...configured, managed, differentRouter });
  render(<MemoryRouter><Connect /></MemoryRouter>);
  expect(await screen.findByText(says)).toBeInTheDocument();
  expect(document.body.textContent).not.toMatch(/changes nothing/);
});

// Launch-safety spec T11: a router that runs a RouterOS newer than any
// Amberwall has been tested with carries the daemon's warning, and the Router
// screen shows it word for word, in the warning style.
test("a router newer than any Amberwall has been tested with says so", async () => {
  const warning = "This router runs RouterOS 7.25. Amberwall has been tested with versions up to 7.24.5. " +
    "Newer versions usually work.";
  mockRouter({ ...configured, versionWarning: warning });
  render(<MemoryRouter><Connect /></MemoryRouter>);
  expect(await screen.findByText(warning)).toHaveClass("warn");
});

// Any MikroTik spec D3: the Router screen's lasting line for a model
// Amberwall has not been tested on, made from the engine's last read. Both
// halves must be on the wire — a flag without a board names no router, so it
// says nothing.
test("the Router screen says experimental", async () => {
  mockRouter({ ...configured, board: "hEX refresh", experimental: true });
  const view = render(<MemoryRouter><Connect /></MemoryRouter>);
  expect(await screen.findByText("Experimental: Amberwall hasn't been tested on the hEX refresh."))
    .toHaveClass("warn");
  view.unmount();
  mockRouter({ ...configured, experimental: true });
  render(<MemoryRouter><Connect /></MemoryRouter>);
  expect(await screen.findByText(/Signed in as amberwall/)).toBeInTheDocument();
  expect(screen.queryByText(/Experimental: Amberwall hasn't been tested/)).not.toBeInTheDocument();
});

// The Router line's other term pinned (Any MikroTik spec D3): the flag alone
// says nothing — info.experimental — so a model Amberwall HAS been tested on
// carries no line, however its board names itself.
test("a router Amberwall has been tested on says nothing experimental", async () => {
  mockRouter({ ...configured, board: "hAP ax^3", experimental: false });
  render(<MemoryRouter><Connect /></MemoryRouter>);
  expect(await screen.findByText(/Signed in as amberwall/)).toBeInTheDocument();
  expect(screen.queryByText(/Experimental: Amberwall hasn't been tested/)).not.toBeInTheDocument();
});

// A radio that has stopped working gets a line on the Router screen, in the
// warning style, with the router's reason when it gave one. A router whose
// radios all work, or one that sends no list, has no such line.
test("the Router screen says when a radio has stopped working", async () => {
  mockRouter({ ...configured, failedRadios: [
    { name: "wifi1", band: "5g", reason: "no available channels" },
    { name: "wifi2", band: "2g", reason: "" },
  ] });
  const view = render(<MemoryRouter><Connect /></MemoryRouter>);
  expect(await screen.findByText(
    "The 5 GHz radio has stopped working. Your Wi-Fi is off the air on 5 GHz. The router says: no available channels.",
  )).toHaveClass("warn");
  expect(screen.getByText("The 2.4 GHz radio has stopped working. Your Wi-Fi is off the air on 2.4 GHz."))
    .toHaveClass("warn");
  view.unmount();
  mockRouter(configured);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  expect(await screen.findByText(/Signed in as amberwall/)).toBeInTheDocument();
  expect(screen.queryByText(/radio has stopped working/)).not.toBeInTheDocument();
});
// Any MikroTik spec D3: the set-up card no longer promises a password
// printed on the router — most have it on a label, and the card says what to
// do when this one has none.
test("Connect's card no longer promises a printed password", async () => {
  mockRouter(unconfigured);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  await screen.findByRole("heading", { name: "Set up a router from scratch" });
  expect(screen.queryByText(/printed on the router/)).not.toBeInTheDocument();
  expect(screen.getByText(/sign in with the router's admin password, keep a copy/)).toBeInTheDocument();
  expect(screen.getByText(/Most MikroTik routers have it printed on a label\. If yours has none, give it one first\./))
    .toBeInTheDocument();
});

test("connect error path shows an alert and never retains the submitted password", async () => {
  const fetchMock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method === "POST") {
      return new Response(JSON.stringify({ error: "bad credentials" }), { status: 401 });
    }
    return new Response(JSON.stringify(unconfigured), { status: 200 });
  });
  vi.stubGlobal("fetch", fetchMock);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  const passwordInput = (await screen.findByLabelText("Router password")) as HTMLInputElement;
  expect(await screen.findByLabelText("Router address")).toHaveValue("192.168.88.1");
  await userEvent.type(screen.getByLabelText("Router user"), "admin");
  await userEvent.type(passwordInput, TYPED_PASSWORD);
  await userEvent.click(screen.getByRole("button", { name: "Connect" }));
  expect(await screen.findByRole("alert")).toBeInTheDocument();
  expect(passwordInput.value).toBe("");
  expect(document.body.textContent).not.toContain(TYPED_PASSWORD);
});

// D21's question. The typed password is kept only while it is on screen:
// "Connect anyway" is the same request with confirmNotSetUp, so it needs the
// value, and every path out of the question drops it.
const NOT_SET_UP = {
  status: 409,
  body: { error: "This router has not been set up by Amberwall.", code: "not-set-up" },
};

// connectWithAnswers renders the screen, fills the form and presses Connect,
// with the POST answered from answers in order (the last one repeats). It
// returns the bodies the server saw, in order.
async function connectWithAnswers(
  answers: { status: number; body: unknown }[],
  fingerprint = "",
): Promise<Record<string, unknown>[]> {
  const bodies: Record<string, unknown>[] = [];
  let i = 0;
  const fetchMock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method === "POST") {
      bodies.push(JSON.parse(String(init.body)) as Record<string, unknown>);
      const a = answers[Math.min(i, answers.length - 1)];
      i++;
      return new Response(JSON.stringify(a.body), { status: a.status });
    }
    return new Response(JSON.stringify(unconfigured), { status: 200 });
  });
  vi.stubGlobal("fetch", fetchMock);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  expect(await screen.findByLabelText("Router address")).toHaveValue("192.168.88.1");
  // "Router user" already reads "amberwall" and nothing here changes it.
  await userEvent.type(screen.getByLabelText("Router password"), TYPED_PASSWORD);
  if (fingerprint) await userEvent.type(screen.getByLabelText(FINGERPRINT_LABEL), fingerprint);
  await userEvent.click(screen.getByRole("button", { name: "Connect" }));
  return bodies;
}

test("a router Amberwall never set up asks before connecting", async () => {
  const bodies = await connectWithAnswers([NOT_SET_UP]);
  expect(await screen.findByRole("button", { name: "Connect anyway" })).toBeInTheDocument();
  // The question, verbatim — including the part that names the other door.
  expect(document.body.textContent).toContain(
    "This router has not been set up by Amberwall — did you mean Set up a router from scratch?",
  );
  const doorLinks = screen.getAllByRole("link", { name: "Set up a router from scratch" });
  expect(doorLinks.some((l) => l.getAttribute("href") === "/takeover")).toBe(true);
  expect(screen.getByRole("button", { name: "Cancel" })).toBeInTheDocument();
  // A question, not an error line.
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  expect(bodies).toHaveLength(1);
  expect(bodies[0].confirmNotSetUp).toBe(false);
});

test("Connect anyway resends the password with confirmNotSetUp, then drops it", async () => {
  const bodies = await connectWithAnswers([NOT_SET_UP, { status: 401, body: { error: "wrong password" } }]);
  await userEvent.click(await screen.findByRole("button", { name: "Connect anyway" }));
  await waitFor(() => expect(bodies).toHaveLength(2));
  expect(bodies[1]).toEqual({
    host: "192.168.88.1", username: "amberwall", password: TYPED_PASSWORD, fingerprint: "", confirmNotSetUp: true,
  });
  // The retry failed, so the question is gone, the form is back and nothing is
  // left typed in it.
  expect(await screen.findByRole("alert")).toHaveTextContent("wrong password");
  expect(screen.queryByRole("button", { name: "Connect anyway" })).not.toBeInTheDocument();
  expect((screen.getByLabelText("Router password") as HTMLInputElement).value).toBe("");
});

test("Cancel drops the question and the password with it", async () => {
  const bodies = await connectWithAnswers([NOT_SET_UP]);
  await userEvent.click(await screen.findByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("button", { name: "Connect anyway" })).not.toBeInTheDocument();
  expect((screen.getByLabelText("Router password") as HTMLInputElement).value).toBe("");
  // A connect from here sends no password at all: it was the question that
  // needed one kept, and the question is over.
  await userEvent.click(screen.getByRole("button", { name: "Connect" }));
  await waitFor(() => expect(bodies).toHaveLength(2));
  expect(bodies[1].password).toBe("");
});

// Both halves of the 409-and-code condition, one test each: the question is
// only for the answer that means "this router was never set up".
test("a 409 without the not-set-up code is an error line, not the question", async () => {
  await connectWithAnswers([{ status: 409, body: { error: "a connect or re-pin is already in progress" } }]);
  expect(await screen.findByRole("alert")).toHaveTextContent("already in progress");
  expect(screen.queryByRole("button", { name: "Connect anyway" })).not.toBeInTheDocument();
  expect((screen.getByLabelText("Router password") as HTMLInputElement).value).toBe("");
});

test("the not-set-up code on another status is an error line too", async () => {
  await connectWithAnswers([
    { status: 502, body: { error: "This router has not been set up by Amberwall.", code: "not-set-up" } },
  ]);
  expect(await screen.findByRole("alert")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Connect anyway" })).not.toBeInTheDocument();
});

// launch-safety spec T8: a failure to reach the router, sign in to it or
// finish talking to it is said in the card in a sentence, and the error's own
// words go under Technical details, closed, directly after it. The typed
// password goes, as on every failure.
test("a connect the router refused says the sentence, and keeps the router's own words under Technical details", async () => {
  const refused = {
    error: SIGN_IN_REFUSED, code: "sign-in-refused",
    detail: "ssh: ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password], " +
      "no supported methods remain",
  };
  await connectWithAnswers([{ status: 400, body: refused }]);
  await saysWithDetails(refused, screen.getByRole("button", { name: "Connect" }).closest(".card") as HTMLElement);
  expect((screen.getByLabelText("Router password") as HTMLInputElement).value).toBe("");
});

// A press of Connect starts with nothing of the last answer on the card: the
// refusal goes the moment Connect is pressed again, and what the card says
// next is that press's answer. Here the router refused the sign-in, then
// answered that Amberwall never set it up: the question shows with no alert
// under it. The second answer is held, so the refusal is seen to go before it.
test("a refused sign-in goes when Connect is pressed again, and the question that follows shows alone", async () => {
  const refused = {
    error: SIGN_IN_REFUSED, code: "sign-in-refused",
    detail: "ssh: ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password], " +
      "no supported methods remain",
  };
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = () => resolve(); });
  let posts = 0;
  vi.stubGlobal("fetch", vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method !== "POST") return new Response(JSON.stringify(unconfigured), { status: 200 });
    posts++;
    if (posts === 1) return new Response(JSON.stringify(refused), { status: 400 });
    await held;
    return new Response(JSON.stringify(NOT_SET_UP.body), { status: NOT_SET_UP.status });
  }));
  render(<MemoryRouter><Connect /></MemoryRouter>);
  await userEvent.type(await screen.findByLabelText("Router password"), TYPED_PASSWORD);
  await userEvent.click(screen.getByRole("button", { name: "Connect" }));
  await saysWithDetails(refused);
  await userEvent.type(screen.getByLabelText("Router password"), TYPED_PASSWORD);
  await userEvent.click(screen.getByRole("button", { name: "Connect" }));
  expect(await screen.findByRole("button", { name: "Connecting…" })).toBeInTheDocument();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  saysNoDetails();
  release();
  expect(await screen.findByRole("button", { name: "Connect anyway" })).toBeInTheDocument();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  saysNoDetails();
});

// The card for a router Amberwall set up asks for the details saved at
// Disconnect: the user amberwall, its password, and the web certificate
// fingerprint, which no keyboard may rewrite.
test("Connect's card asks for the sign-in details saved at Disconnect", async () => {
  mockRouter(unconfigured);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  expect(await screen.findByText(
    "For a router Amberwall has configured before. Use the sign-in details you saved before you disconnected it: " +
      "the user amberwall, its password and its web certificate fingerprint. If the router's admin account is on, " +
      "its user and password work too. Amberwall never stores the password you type.",
  )).toBeInTheDocument();
  expect((screen.getByLabelText("Router user") as HTMLInputElement).value).toBe("amberwall");
  expect(screen.getByLabelText("Router password")).toHaveAttribute("type", "password");
  const fingerprint = screen.getByLabelText(FINGERPRINT_LABEL);
  expect(fingerprint).toHaveAttribute("autocomplete", "off");
  expect(fingerprint).toHaveAttribute("spellcheck", "false");
  expect(fingerprint).toHaveAttribute("autocapitalize", "none");
  expect(fingerprint).toHaveAttribute("autocorrect", "off");
  expect(fingerprint).not.toHaveFocus();
});

// The router's password is neither the Amberwall sign-in this browser may
// have saved nor a new secret, so one line under the field says not to take
// the browser's offers, tied to the field as its description. The
// autocomplete token stays new-password.
test("Connect's password field says not to take the browser's offers", async () => {
  const browserOffers =
    "Your browser may offer your Amberwall sign-in or a strong password here. Use neither: type the router's own password.";
  mockRouter(unconfigured);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  const field = await screen.findByLabelText("Router password");
  expect(field).toHaveAccessibleDescription(browserOffers);
  expect(screen.getAllByText(browserOffers)).toHaveLength(1);
  expect(field).toHaveAttribute("autocomplete", "new-password");
});

// The fingerprint goes with the password, as pasted: the server reads it.
// The not-set-up question keeps both, for Connect anyway.
test("the fingerprint goes in the body, and Connect anyway sends it again", async () => {
  const bodies = await connectWithAnswers([NOT_SET_UP, { status: 200, body: configured }], PASTED_FINGERPRINT);
  const sent = { host: "192.168.88.1", username: "amberwall", password: TYPED_PASSWORD, fingerprint: PASTED_FINGERPRINT };
  await waitFor(() => expect(bodies).toHaveLength(1));
  expect(bodies[0]).toEqual({ ...sent, confirmNotSetUp: false });
  await userEvent.click(await screen.findByRole("button", { name: "Connect anyway" }));
  await waitFor(() => expect(bodies).toHaveLength(2));
  expect(bodies[1]).toEqual({ ...sent, confirmNotSetUp: true });
});

const FINGERPRINT_NEEDED = {
  status: 409,
  body: {
    error: "This router lets Amberwall's account in only with the key Amberwall put there before. " +
      "To clear that key, Amberwall needs the web certificate fingerprint from the sign-in details you saved, " +
      "the AW_ROUTER_FINGERPRINT line. Paste it in, then choose Connect again.",
    code: "fingerprint-needed",
  },
};

// A question, like not-set-up: the sentence goes on the card's error line,
// the password stays for the next press, and the place moves to the field
// the sentence asks for.
test("a router that takes only a key asks for the fingerprint, keeps the password and moves to the field", async () => {
  await connectWithAnswers([FINGERPRINT_NEEDED]);
  expect(await screen.findByRole("alert")).toHaveTextContent(FINGERPRINT_NEEDED.body.error);
  expect((screen.getByLabelText("Router password") as HTMLInputElement).value).toBe(TYPED_PASSWORD);
  await waitFor(() => expect(screen.getByLabelText(FINGERPRINT_LABEL)).toHaveFocus());
});

test("Connect anyway that needs the fingerprint brings the form back, with the password kept", async () => {
  const bodies = await connectWithAnswers([NOT_SET_UP, FINGERPRINT_NEEDED]);
  await userEvent.click(await screen.findByRole("button", { name: "Connect anyway" }));
  await waitFor(() => expect(bodies).toHaveLength(2));
  expect(await screen.findByRole("alert")).toHaveTextContent("the AW_ROUTER_FINGERPRINT line");
  expect(screen.queryByRole("button", { name: "Connect anyway" })).not.toBeInTheDocument();
  expect((screen.getByLabelText("Router password") as HTMLInputElement).value).toBe(TYPED_PASSWORD);
  await waitFor(() => expect(screen.getByLabelText(FINGERPRINT_LABEL)).toHaveFocus());
});

test("a fingerprint the server can't read is said, and the password stays for the next try", async () => {
  const unreadable = {
    error: "That isn't a web certificate fingerprint. " +
      "Paste the value after AW_ROUTER_FINGERPRINT= from the sign-in details you saved.",
    code: "fingerprint-unreadable",
  };
  await connectWithAnswers([{ status: 400, body: unreadable }], "not-a-fingerprint");
  expect(await screen.findByRole("alert")).toHaveTextContent(unreadable.error);
  expect((screen.getByLabelText("Router password") as HTMLInputElement).value).toBe(TYPED_PASSWORD);
  expect((screen.getByLabelText(FINGERPRINT_LABEL) as HTMLInputElement).value).toBe("not-a-fingerprint");
});

// A field left empty is refused before the router is asked, in a sentence
// that names it. The password stays, so only the empty field needs typing.
test("a refusal that names an empty field is said, and the password stays for the next try", async () => {
  const missing = { error: "Type the router's address.", code: "missing-fields" };
  vi.stubGlobal("fetch", vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method === "POST") return new Response(JSON.stringify(missing), { status: 400 });
    return new Response(JSON.stringify(unconfigured), { status: 200 });
  }));
  render(<MemoryRouter><Connect /></MemoryRouter>);
  await userEvent.clear(await screen.findByLabelText("Router address"));
  await userEvent.type(screen.getByLabelText("Router password"), TYPED_PASSWORD);
  await userEvent.click(screen.getByRole("button", { name: "Connect" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(missing.error);
  expect((screen.getByLabelText("Router password") as HTMLInputElement).value).toBe(TYPED_PASSWORD);
});

// Both halves of each condition: a code keeps the password only on its own
// status.
test.each([
  { status: 502, code: "fingerprint-needed" },
  { status: 409, code: "fingerprint-unreadable" },
  { status: 409, code: "missing-fields" },
])("the $code code on status $status forgets the password and the fingerprint", async ({ status, code }) => {
  await connectWithAnswers([{ status, body: { error: "Something else went wrong.", code } }], "pasted");
  expect(await screen.findByRole("alert")).toHaveTextContent("Something else went wrong.");
  expect((screen.getByLabelText("Router password") as HTMLInputElement).value).toBe("");
  expect((screen.getByLabelText(FINGERPRINT_LABEL) as HTMLInputElement).value).toBe("");
});

test("a refused password for Amberwall's account forgets the password and the fingerprint", async () => {
  const refused = {
    error: "The router did not accept that password for Amberwall's account. " +
      "Amberwall gives that account a new password each time it connects, " +
      "so use the password from the sign-in details you saved most recently.",
    code: "sign-in-refused",
    detail: "api: the router refused the password for Amberwall's account: ssh: ssh: handshake failed: " +
      "ssh: unable to authenticate, attempted methods [none password], no supported methods remain",
  };
  await connectWithAnswers([{ status: 400, body: refused }], PASTED_FINGERPRINT);
  await saysWithDetails(refused, screen.getByRole("button", { name: "Connect" }).closest(".card") as HTMLElement);
  expect((screen.getByLabelText("Router password") as HTMLInputElement).value).toBe("");
  expect((screen.getByLabelText(FINGERPRINT_LABEL) as HTMLInputElement).value).toBe("");
});

function mockRouter(info: Record<string, unknown>) {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) =>
    String(url).includes("/router")
      ? new Response(JSON.stringify(info), { status: 200 })
      : new Response(JSON.stringify({}), { status: 404 })));
}

test("with no router connected, the Router screen offers both doors", async () => {
  mockRouter({ configured: false, managed: false, host: "", user: "", restFingerprint: "", sshFingerprint: "",
    reachable: false, lastPollAt: "", collectors: [] });
  render(<MemoryRouter><Connect /></MemoryRouter>);
  const setUp = await screen.findByRole("link", { name: "Set up a router from scratch" });
  expect(setUp).toHaveAttribute("href", "/takeover");
  expect(screen.getByRole("heading", { name: "Connect to a router Amberwall already set up" })).toBeInTheDocument();
  // The same plain-words trust explanation on both doors (master §12).
  // On the Connect door it covers whichever password is typed, that of
  // Amberwall's account or the admin's.
  expect(screen.getAllByText(/never stores the admin password/)).toHaveLength(1);
  expect(screen.getAllByText(/never stores the password you type/)).toHaveLength(1);
  // No RouterOS jargon in either primary label.
  expect(screen.queryByText(/reset-configuration/)).not.toBeInTheDocument();
});

test("a connected router keeps the screen it had", async () => {
  mockRouter({ configured: true, managed: false, host: "192.168.88.1", user: "amberwall",
    restFingerprint: "1f1d51a2672faa0260260feadc28cb1bf131c58e279edc6975248b44df970f9b",
    sshFingerprint: "1ebdf5f2ed5dfe6953c85ca5e1c67c639a7863ebd7151a74cbc4c749423c7c3b",
    reachable: true, lastPollAt: new Date().toISOString(), collectors: [], trust: { state: "ok" } });
  render(<MemoryRouter><Connect /></MemoryRouter>);
  expect(await screen.findByText("192.168.88.1")).toBeInTheDocument();
  expect(screen.queryByRole("link", { name: "Set up a router from scratch" })).not.toBeInTheDocument();
});

// M3c (spec §13): GET /router carries the daemon's health and the page shows
// it; Connect answers without it and the card simply stays away.
test("a connected router's page shows Amberwall's own health", async () => {
  mockRouter({ ...configured, health: {
    syslog: null, lookups: { buffered: 0, dropped: 0 }, blocked: { buffered: 0, dropped: 0 },
    usage: { buffered: 0, dropped: 0, connections: 44, unreadable: 0, intervalSeconds: 10, lastPollAt: new Date().toISOString(), stale: false },
    rollups: [], feeds: { total: 3, freshLastDay: 3, failing: [] }, lists: [], problem: "",
  } });
  render(<MemoryRouter><Connect /></MemoryRouter>);
  expect(await screen.findByRole("heading", { name: "Health" })).toBeInTheDocument();
  expect(screen.getByText("Usage: 44 connections every 10 s")).toBeInTheDocument();
});

test("without a health block there is no Health card", async () => {
  mockRouter(configured);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  await screen.findByText("192.168.88.1");
  expect(screen.queryByRole("heading", { name: "Health" })).not.toBeInTheDocument();
});

// D21's second half: forgot-the-router. The confirm is the whole point of the
// action — it says out loud what is NOT undone — so the test pins its exact
// words in the dialog, that nothing is sent until it is answered, and that OK
// really forgets the router and the two doors come back.
test("disconnect says what it keeps and sends nothing until it is answered", async () => {
  const calls: string[] = [];
  let connected = true;
  const fetchMock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
    calls.push(init?.method ?? "GET");
    if (init?.method === "DELETE") {
      connected = false;
      return new Response(null, { status: 204 });
    }
    return new Response(JSON.stringify(connected ? configured : unconfigured), { status: 200 });
  });
  vi.stubGlobal("fetch", fetchMock);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  await userEvent.click(await screen.findByRole("button", { name: "Disconnect this router" }));
  const dialog = screen.getByRole("alertdialog", { name: "Disconnect this router?" });
  expect(dialog).toHaveTextContent(
    "Amberwall will forget this router. This does not undo anything already on it: the amberwall account, " +
      "its certificate and the web service it uses stay on the router. Your change history is kept.",
  );
  expect(calls).not.toContain("DELETE");
  await userEvent.click(screen.getByRole("button", { name: "Keep it connected" }));
  expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  expect(calls).not.toContain("DELETE");

  await userEvent.click(screen.getByRole("button", { name: "Disconnect this router" }));
  await userEvent.click(screen.getByRole("button", { name: "Disconnect" }));
  await waitFor(() => expect(calls).toContain("DELETE"));
  // The screen re-read the router, and with the connection gone the two doors
  // are back.
  expect(await screen.findByRole("link", { name: "Set up a router from scratch" })).toBeInTheDocument();
});

// Launch-safety spec O1: Disconnect's confirm says what waits for this router,
// when anything does: the devices that stay paused, the change waiting for
// review, and — for a router Amberwall looks after (managed, and not a
// different router) — the admin account's line, the one that says how to keep
// a way in. A different router has none of them (they belong to the router
// Amberwall set up), so its confirm says none. A read that fails leaves its
// line out (paused null: the devices can't be read).
const PAUSED_TWO = "2 devices are paused. They stay paused on the router until you connect it again: " +
  "Amberwall can't end a pause while it is disconnected.";
const PAUSED_ONE = "1 device is paused. It stays paused on the router until you connect it again: " +
  "Amberwall can't end a pause while it is disconnected.";
const CHANGE_KEPT = "Your change waiting for review is kept for this router.";
const ADMIN_OFF =
  "This router's admin account is turned off, so Amberwall's own account is the way in to it. " +
  "Before you disconnect, run docker exec amberwall /amberwalld router credentials on the computer that runs Amberwall, " +
  "and keep the sign-in details it prints. Once Amberwall has forgotten this router it can't " +
  "print them again, and without them, getting back in means resetting the router, which erases " +
  "everything on it.";
test.each([
  { name: "two devices paused and a change waiting", info: { ...configured, managed: false }, paused: [true, false, true], draft: true,
    says: [PAUSED_TWO, CHANGE_KEPT], not: [PAUSED_ONE] },
  { name: "one device paused", info: { ...configured, managed: false }, paused: [false, true], draft: false,
    says: [PAUSED_ONE], not: [PAUSED_TWO, CHANGE_KEPT] },
  { name: "a change waiting and nothing paused", info: { ...configured, managed: false }, paused: [false], draft: true,
    says: [CHANGE_KEPT], not: [PAUSED_ONE, PAUSED_TWO] },
  { name: "nothing waiting", info: { ...configured, managed: false }, paused: [false], draft: false,
    says: [], not: [PAUSED_ONE, PAUSED_TWO, CHANGE_KEPT] },
  { name: "the router Amberwall looks after", info: { ...configured, managed: true }, paused: null, draft: false,
    says: [ADMIN_OFF], not: [PAUSED_ONE, PAUSED_TWO, CHANGE_KEPT] },
  { name: "a router Amberwall only reads from", info: { ...configured, managed: false }, paused: null, draft: false,
    says: [], not: [ADMIN_OFF] },
  { name: "a different router", info: { ...configured, managed: true, differentRouter: true }, paused: [true, true], draft: true,
    says: [], not: [PAUSED_ONE, PAUSED_TWO, CHANGE_KEPT, ADMIN_OFF] },
  { name: "the devices can't be read", info: { ...configured, managed: true }, paused: null, draft: true,
    says: [CHANGE_KEPT, ADMIN_OFF], not: [PAUSED_ONE, PAUSED_TWO] },
])("Disconnect's confirm says what waits for the router: $name", async ({ info, paused, draft, says, not }) => {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/devices")) {
      return paused === null
        ? new Response(JSON.stringify({ error: "the devices could not be read" }), { status: 500 })
        : new Response(JSON.stringify(paused.map((p, i) => ({ id: i + 1, name: `device ${i + 1}`, paused: p }))), { status: 200 });
    }
    if (u.includes("/draft")) {
      return draft
        ? new Response(JSON.stringify({ at: "2026-10-02T09:00:00Z", user: "ajay", source: "network", baseVersion: 1, intent: "" }), { status: 200 })
        : new Response(JSON.stringify({ error: "there is no pending change" }), { status: 404 });
    }
    return new Response(JSON.stringify(info), { status: 200 });
  }));
  render(<MemoryRouter><Connect /></MemoryRouter>);
  await userEvent.click(await screen.findByRole("button", { name: "Disconnect this router" }));
  const dialog = await screen.findByRole("alertdialog", { name: "Disconnect this router?" });
  for (const line of says) expect(dialog).toHaveTextContent(line);
  for (const line of not) expect(dialog).not.toHaveTextContent(line);
});

// Task 15, the focus-destination guard: the dialog restores focus to the
// Disconnect button, and the re-read the delete triggers replaces the whole
// branch that held it — the pattern the ledger records (KKK), now with a
// destination. Asserted by IDENTITY (toHaveFocus compares
// document.activeElement), never containment: <body> contains everything,
// so a containment check would pass on the very bug this pins.
test("a confirmed disconnect leaves the household's place on the outcome sentence", async () => {
  let connected = true;
  const fetchMock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method === "DELETE") {
      connected = false;
      return new Response(null, { status: 204 });
    }
    return new Response(JSON.stringify(connected ? configured : unconfigured), { status: 200 });
  });
  vi.stubGlobal("fetch", fetchMock);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  await userEvent.click(await screen.findByRole("button", { name: "Disconnect this router" }));
  await userEvent.click(screen.getByRole("button", { name: "Disconnect" }));
  const outcome = await screen.findByText(
    "Disconnected. Amberwall is no longer watching this router; nothing on the router itself was changed.",
  );
  await waitFor(() => expect(outcome).toHaveFocus());
});

test("a refused disconnect says so on the screen's error line", async () => {
  const fetchMock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method === "DELETE") {
      return new Response(
        JSON.stringify({ error: "A change or a set-up is running on this router; wait for it to finish." }),
        { status: 409 },
      );
    }
    return new Response(JSON.stringify(configured), { status: 200 });
  });
  vi.stubGlobal("fetch", fetchMock);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  await userEvent.click(await screen.findByRole("button", { name: "Disconnect this router" }));
  await userEvent.click(screen.getByRole("button", { name: "Disconnect" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "A change or a set-up is running on this router; wait for it to finish.",
  );
  // Still connected: a refused disconnect must not pretend the router is gone.
  expect(screen.getByText("192.168.88.1")).toBeInTheDocument();
});

// ── F14e: the shell's title is the page's h1 ────────────────────────────────

// Task 4 ruled the app-bar title the page heading, so the screen renders no
// h1 of its own. No sweep catches a screen that forgets (axe's
// page-has-heading-one only asks for ONE h1, which the shell already
// renders), so this screen pins its own absence — in both states, since the
// connected and unconfigured views draw different cards.
test("the Router screen has no h1 of its own in either state", async () => {
  mockRouter(unconfigured);
  const { unmount } = render(<MemoryRouter><Connect /></MemoryRouter>);
  await screen.findByRole("heading", { name: "Connect to a router Amberwall already set up" });
  expect(screen.queryByRole("heading", { level: 1 })).not.toBeInTheDocument();
  expect(screen.getByRole("heading", { name: "Set up a router from scratch", level: 2 })).toBeInTheDocument();
  unmount();
  mockRouter(configured);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  await screen.findByText("192.168.88.1");
  expect(screen.queryByRole("heading", { level: 1 })).not.toBeInTheDocument();
  expect(screen.getByRole("heading", { name: "Disconnect this router", level: 2 })).toBeInTheDocument();
});

// Task 10 fix round 1: §11 says the VPN screen is "reached from Router", and
// the tab bar is already full — so the way in is this card on the configured
// view, beside the Configuration card it mirrors. The link's single label is
// deliberate: choosing between "set up" and "manage" would cost this screen
// a GET /vpn it otherwise never makes, and one word is not worth a request.
test("the configured screen offers the way in to remote access", async () => {
  const fetchMock = vi.fn(async () => new Response(JSON.stringify(configured), { status: 200 }));
  vi.stubGlobal("fetch", fetchMock);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  expect(await screen.findByRole("heading", { name: "Remote access" })).toBeInTheDocument();
  expect(screen.getByText("Reach your home network from anywhere, through a private tunnel to your router.")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Remote access" })).toHaveAttribute("href", "/vpn");
  // The screen made no request beyond its own: the fetch mock answers
  // everything, so an added /vpn read would be invisible here — assert the
  // call count instead.
  expect(fetchMock).toHaveBeenCalledTimes(1);
});

// Defect: no password field other than the Amberwall account's own said
// which secret it held, so iOS filled the saved Amberwall password into the
// router's — and then offered to save the router's over it.
// new-password suppresses both; "off" is ignored by Safari on passwords.
test("the router's password never invites the saved Amberwall credential", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(unconfigured), { status: 200 })));
  render(<MemoryRouter><Connect /></MemoryRouter>);
  expect(await screen.findByLabelText("Router password")).toHaveAttribute("autocomplete", "new-password");
});

// The router admin user is a case-sensitive RouterOS account login, typed to
// match exactly; the keyboard may not rewrite it.
test("the router user opts out of the keyboard's rewriting", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(unconfigured), { status: 200 })));
  render(<MemoryRouter><Connect /></MemoryRouter>);
  const user = await screen.findByLabelText("Router user");
  expect(user).toHaveAttribute("autocapitalize", "none");
  expect(user).toHaveAttribute("autocorrect", "off");
  expect(user).toHaveAttribute("spellcheck", "false");
});

// A router address is a dotted quad, typed digit by digit: the keyboard
// offers numbers and the dot, never capitalisation (fix wave, finding 5).
test("the router address takes a number pad that still has a dot", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(unconfigured), { status: 200 })));
  render(<MemoryRouter><Connect /></MemoryRouter>);
  expect(await screen.findByLabelText("Router address")).toHaveAttribute("inputmode", "decimal");
});

// ── B2: a failed first read must say so ─────────────────────────────────────

// The mount read's rejection used to be dropped on the floor, leaving
// "Loading…" on screen for ever. (The 409 not-set-up answer keeps its own
// door — this is only about a read that genuinely failed.)
test("a failed first read of the router says so instead of loading for ever", async () => {
  vi.stubGlobal("fetch", vi.fn(async () =>
    new Response(JSON.stringify({ error: "Amberwall could not answer" }), { status: 500 })));
  render(<MemoryRouter><Connect /></MemoryRouter>);
  expect(await screen.findByRole("alert")).toHaveTextContent("Amberwall could not answer");
  expect(screen.getByRole("button", { name: "Try again" })).toBeInTheDocument();
});

// ── Wave B2 §2 ──────────────────────────────────────────────────────────────

test("a refused disconnect says so inside the Disconnect card", async () => {
  const fetchMock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method === "DELETE") {
      return new Response(
        JSON.stringify({ error: "A change or a set-up is running on this router; wait for it to finish." }),
        { status: 409 },
      );
    }
    return new Response(JSON.stringify(configured), { status: 200 });
  });
  vi.stubGlobal("fetch", fetchMock);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  await userEvent.click(await screen.findByRole("button", { name: "Disconnect this router" }));
  await userEvent.click(screen.getByRole("button", { name: "Disconnect" }));
  const card = screen.getByRole("heading", { name: "Disconnect this router" }).closest(".card") as HTMLElement;
  const err = await within(card).findByRole("alert");
  expect(err).toHaveTextContent("A change or a set-up is running on this router; wait for it to finish.");
});

// launch-safety spec T8: Disconnect never contacts the router, so its failure
// is Amberwall's own store's, whose words stay in Amberwall's log. The card
// says the sentence, with no Technical details.
test("a disconnect Amberwall could not save says so inside the card, with no Technical details", async () => {
  const saveFailed = "Amberwall could not save that change. Nothing on the router changed. Try again.";
  vi.stubGlobal("fetch", vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) =>
    init?.method === "DELETE"
      ? new Response(JSON.stringify({ error: saveFailed }), { status: 500 })
      : new Response(JSON.stringify(configured), { status: 200 })));
  render(<MemoryRouter><Connect /></MemoryRouter>);
  await userEvent.click(await screen.findByRole("button", { name: "Disconnect this router" }));
  await userEvent.click(screen.getByRole("button", { name: "Disconnect" }));
  const card = screen.getByRole("heading", { name: "Disconnect this router" }).closest(".card") as HTMLElement;
  expect(await within(card).findByRole("alert")).toHaveTextContent(saveFailed);
  saysNoDetails();
});

// ── M5c §3.6: the router's identity ─────────────────────────────────────────

// The router's certificate before a confirmed change, and one it presented
// that Amberwall could not confirm: real 64-hex lengths, for F7's reason above.
const PREVIOUS = "74b0493e2ee94198435a01a7ae587164b16bb77614a2accff7040aac4552eab6";
const PRESENTED = "22743c1d47f4bf0ec9156c831b73cbad3ae92b9cef6ee020906c18a7436c38db";
const CHANGED_AT = "2026-09-21T08:15:00Z";
const CHECKED_AT = "2026-09-26T10:30:00Z";
const LATER = "2026-09-26T10:31:10Z";
// changed is the router after a confirmed change of its web certificate.
const changed: RouterInfo = { ...configured, previousRestFingerprint: PREVIOUS, restFingerprintChangedAt: CHANGED_AT };
// unconfirmedBy is the router while an episode is unconfirmed, for cause.
const unconfirmedBy = (cause: string, checkedAt = CHECKED_AT): RouterInfo => ({
  ...configured, trust: { state: "unconfirmed", cause, presented: PRESENTED, checkedAt },
});
const CARD_TITLE = "Amberwall couldn't confirm your router's identity";
const WAY_OUT = "If you reset the router, choose Set up again — Amberwall keeps your settings and offers to restore them.";
// A refused sign-in's way back, on the card before the way out: the newest
// saved details connect the router again.
const RECONNECT =
  "If you have a newer backup of Amberwall, restore it. Or choose Disconnect this router, then connect it again under Connect to a router Amberwall already set up, with the newest sign-in details you saved.";
const SIGN_IN_TITLE = "Amberwall can't sign in to your router";
const CONFIRMED =
  "Your router started using a new web certificate, and confirmed it over its secure connection. Amberwall now trusts the new one.";
const MATCHES = "Your router is using the web certificate Amberwall trusts.";
const STILL_UNCONFIRMED = "Checked again. Amberwall still couldn't confirm your router's identity.";
const CHECKING = "Amberwall is still checking. This page will update when the check finishes.";
const UNFINISHED = "Amberwall couldn't finish the check. Press Check again.";

// trustCard is the unconfirmed card, found by its heading.
async function trustCard(): Promise<HTMLElement> {
  return (await screen.findByRole("heading", { name: CARD_TITLE })).closest(".card") as HTMLElement;
}

type Answer = { status: number; body: unknown };
// mockCheckAgain answers POST /router/repin (Check again) with answers in
// turn, the last one repeating; an answer may be a promise, for a check the
// test finishes itself. GET /router answers before until the first press, and
// then each of after in turn, the last one repeating: a RouterInfo, or an
// Answer for a read that fails, or a promise of either, for a read the test
// lands itself. DELETE /router (Set up again) answers del,
// and the router reads as unconfigured once one has succeeded. It returns the
// requests the screen made, "METHOD path" each.
function mockCheckAgain(
  before: RouterInfo,
  answers: (Answer | Promise<Answer>)[],
  after: (RouterInfo | Answer | Promise<RouterInfo | Answer>)[] = [before],
  del: Answer = { status: 204, body: null },
): string[] {
  const calls: string[] = [];
  let presses = 0;
  let reads = 0;
  let gone = false;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const method = init?.method ?? "GET";
    const path = String(url).replace("/api/v1", "");
    calls.push(`${method} ${path}`);
    if (path === "/router/repin") {
      const a = await answers[Math.min(presses++, answers.length - 1)];
      return new Response(JSON.stringify(a.body), { status: a.status });
    }
    if (method === "DELETE") {
      gone = del.status < 300;
      return new Response(del.body === null ? null : JSON.stringify(del.body), { status: del.status });
    }
    if (gone) return new Response(JSON.stringify(unconfigured), { status: 200 });
    const r = presses === 0 ? before : await after[Math.min(reads++, after.length - 1)];
    return "status" in r
      ? new Response(JSON.stringify(r.body), { status: r.status })
      : new Response(JSON.stringify(r), { status: 200 });
  }));
  return calls;
}

// The corrected F5 rule's old confirm is gone with the button it guarded:
// nothing on this screen trusts a certificate the router did not confirm over
// its secure shell — with the identity confirmed, or unconfirmed for a cause
// that offers the way out, or for one that never does.
test("nothing on the Router screen trusts a certificate the router did not confirm", async () => {
  for (const info of [configured, unconfirmedBy("hostkey_changed"), unconfirmedBy("disagrees")]) {
    mockRouter(info);
    const { unmount } = render(<MemoryRouter><Connect /></MemoryRouter>);
    await screen.findByText("192.168.88.1");
    expect(screen.queryByRole("button", { name: /trust/i })).not.toBeInTheDocument();
    expect(document.body.textContent).not.toContain("Trust the router's new certificate");
    expect(document.body.textContent).not.toContain("re-learns the router's identity");
    unmount();
  }
});

// Spec §3.6: after a confirmed change the screen says what the certificate
// was and when it changed, under "Web certificate" — the old one shortened,
// as the daemon's logs print it, and the day in the household's own words.
test("after a confirmed change the screen says what the certificate was, and when", async () => {
  mockRouter(changed);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  const web = await screen.findByText(/^Web certificate:/);
  const previously = web.nextElementSibling as HTMLElement;
  expect(previously.textContent).toBe(`Previously 74b0493e2ee9…, changed ${fmtDate(CHANGED_AT)}`);
  expect(within(previously).getByText("74b0493e2ee9…").tagName).toBe("CODE");
  expect(document.body.textContent).not.toContain(PREVIOUS);
});

// One row per term: the line needs the certificate from before the change,
// and its ", changed <date>" needs the time of the change as well. With
// neither — no change ever confirmed — there is no line at all.
test.each<[string, RouterInfo, string | null]>([
  ["no change confirmed", configured, null],
  ["the previous certificate alone", { ...configured, previousRestFingerprint: PREVIOUS }, "Previously 74b0493e2ee9…"],
  ["the time alone", { ...configured, restFingerprintChangedAt: CHANGED_AT }, null],
])("the Previously line with %s", async (_name, info, want) => {
  mockRouter(info);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  const web = await screen.findByText(/^Web certificate:/);
  if (want === null) {
    expect(document.body.textContent).not.toContain("Previously");
  } else {
    expect((web.nextElementSibling as HTMLElement).textContent).toBe(want);
  }
});

// Spec §3.6: while an episode is unconfirmed the screen shows a card with the
// cause's sentence, the way out, Check again, and Set up again — the way out
// and Set up again only for the four causes §3.3 offers reset and restore for.
test.each(["hostkey_changed", "auth_refused", "ssh_unreachable", "answer_unreadable"])(
  "the unconfirmed card for %s offers the way out and Set up again",
  async (cause) => {
    mockRouter(unconfirmedBy(cause));
    render(<MemoryRouter><Connect /></MemoryRouter>);
    const card = await trustCard();
    expect(within(card).getByText(trustCauseSentence(cause)!)).toBeInTheDocument();
    expect(within(card).getByText(WAY_OUT)).toBeInTheDocument();
    expect(within(card).getByRole("button", { name: "Check again" })).toBeInTheDocument();
    expect(within(card).getByRole("button", { name: "Set up again" })).toBeInTheDocument();
  },
);

// Interception is never offered the way out (§3.3), and a router whose
// connection is set in the server's environment is put right there, not by a
// reset. Check again stays.
test.each(["disagrees", "env_configured"])("the unconfirmed card for %s never offers the way out", async (cause) => {
  mockRouter(unconfirmedBy(cause));
  render(<MemoryRouter><Connect /></MemoryRouter>);
  const card = await trustCard();
  expect(within(card).getByText(trustCauseSentence(cause)!)).toBeInTheDocument();
  expect(within(card).getByRole("button", { name: "Check again" })).toBeInTheDocument();
  expect(document.body.textContent).not.toContain(WAY_OUT);
  expect(screen.queryByRole("button", { name: "Set up again" })).not.toBeInTheDocument();
});

// A cause a later daemon knows and this build does not: the card still says
// the identity is unconfirmed and still offers Check again, offers no way out
// it cannot vouch for, and never prints the raw cause.
test("a cause this build does not know keeps the card and Check again, and names no cause", async () => {
  mockRouter(unconfirmedBy("a_future_cause"));
  render(<MemoryRouter><Connect /></MemoryRouter>);
  const card = await trustCard();
  expect(within(card).getByRole("button", { name: "Check again" })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Set up again" })).not.toBeInTheDocument();
  expect(document.body.textContent).not.toContain(WAY_OUT);
  expect(document.body.textContent).not.toContain("a_future_cause");
});

test("with the router's identity confirmed there is no card and no Check again", async () => {
  mockRouter(configured);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  await screen.findByText("192.168.88.1");
  expect(screen.queryByRole("heading", { name: CARD_TITLE })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Check again" })).not.toBeInTheDocument();
});

// Check again's answers (spec §3.6, ruling PW-48), each said where the
// household is. matches and confirmed end the episode, and the card goes —
// and with it the Check again that asked — so the sentence is the outcome
// that takes the focus, as a connect's is.
test("Check again that finds the pinned certificate says so, and the card goes", async () => {
  const calls = mockCheckAgain(unconfirmedBy("ssh_unreachable"), [{ status: 200, body: { state: "matches" } }], [configured]);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  await userEvent.click(within(await trustCard()).getByRole("button", { name: "Check again" }));
  const outcome = await screen.findByText(MATCHES);
  await waitFor(() => expect(outcome).toHaveFocus());
  expect(screen.queryByRole("heading", { name: CARD_TITLE })).not.toBeInTheDocument();
  expect(calls.filter((c) => c === "POST /router/repin")).toHaveLength(1);
});

test("Check again that confirms a new certificate says so, and shows the change", async () => {
  mockCheckAgain(unconfirmedBy("ssh_unreachable"), [{ status: 200, body: { state: "confirmed" } }], [changed]);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  await userEvent.click(within(await trustCard()).getByRole("button", { name: "Check again" }));
  const outcome = await screen.findByText(CONFIRMED);
  await waitFor(() => expect(outcome).toHaveFocus());
  expect(screen.queryByRole("heading", { name: CARD_TITLE })).not.toBeInTheDocument();
  expect((screen.getByText(/^Web certificate:/).nextElementSibling as HTMLElement).textContent)
    .toBe(`Previously 74b0493e2ee9…, changed ${fmtDate(CHANGED_AT)}`);
});

// The rest leave the card on screen, and Check again with it: the focus stays
// on the button, and the card's own live region — there before the answer —
// says what the check found. The card re-reads the router, so it shows the
// cause the check concluded.
test("Check again that still can't confirm says so in the card, which shows the new cause", async () => {
  mockCheckAgain(unconfirmedBy("ssh_unreachable"),
    [{ status: 200, body: { state: "unconfirmed", cause: "auth_refused" } }], [unconfirmedBy("auth_refused", LATER)]);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  const card = await trustCard();
  const button = within(card).getByRole("button", { name: "Check again" });
  await userEvent.click(button);
  expect(await within(card).findByText(STILL_UNCONFIRMED)).toHaveAttribute("role", "status");
  expect(within(card).getByText(trustCauseSentence("auth_refused")!)).toBeInTheDocument();
  expect(button).toHaveFocus();
});

test.each([
  ["busy", "Amberwall is busy changing your router. Press Check again when it has finished."],
  ["unreachable", "Your router didn't answer. Check that it is switched on, then press Check again."],
])("Check again that answers %s says so in the card", async (state, sentence) => {
  const before = unconfirmedBy("ssh_unreachable");
  mockCheckAgain(before, [{ status: 200, body: { state } }], [before]);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  const card = await trustCard();
  const button = within(card).getByRole("button", { name: "Check again" });
  await userEvent.click(button);
  expect(await within(card).findByText(sentence)).toHaveAttribute("role", "status");
  expect(button).toHaveFocus();
});

// A press that could not check is the daemon's 502 in launch-safety spec T8's
// words, with the manager's own words as its detail: said in the card, the
// detail under Technical details. The next press clears both.
test("Check again that could not check says so in the card, until the next press", async () => {
  const before = unconfirmedBy("ssh_unreachable");
  const unfinished = { error: ROUTER_FAILED, code: "router", detail: UNFINISHED };
  mockCheckAgain(before, [{ status: 502, body: unfinished }, { status: 200, body: { state: "busy" } }], [before]);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  const card = await trustCard();
  await userEvent.click(within(card).getByRole("button", { name: "Check again" }));
  await saysWithDetails(unfinished, card);
  await userEvent.click(within(card).getByRole("button", { name: "Check again" }));
  await within(card).findByText("Amberwall is busy changing your router. Press Check again when it has finished.");
  expect(within(card).queryByRole("alert")).not.toBeInTheDocument();
  saysNoDetails();
});

// The answer is said even when the re-read after it fails: the screen keeps
// what it last read, the card with it, and says in the card what the check
// found. The page's next load shows the rest.
test("Check again whose re-read fails still says what the check found", async () => {
  const calls = mockCheckAgain(unconfirmedBy("ssh_unreachable"),
    [{ status: 200, body: { state: "confirmed" } }], [{ status: 500, body: { error: "database is locked" } }]);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  const card = await trustCard();
  const button = within(card).getByRole("button", { name: "Check again" });
  await userEvent.click(button);
  expect(await within(card).findByText(CONFIRMED)).toHaveAttribute("role", "status");
  expect(calls.filter((c) => c === "GET /router")).toHaveLength(2);
  expect(within(card).queryByRole("alert")).not.toBeInTheDocument();
  expect(document.body.textContent).not.toContain("database is locked");
  expect(button).toHaveFocus();
});

// While its check runs (up to 45 s) the button says so and is unavailable:
// a second press sends nothing.
test("Check again is unavailable while its check runs", async () => {
  let finish: (a: Answer) => void = () => {};
  const pending = new Promise<Answer>((resolve) => { finish = resolve; });
  const calls = mockCheckAgain(unconfirmedBy("ssh_unreachable"), [pending], [configured]);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  const card = await trustCard();
  await userEvent.click(within(card).getByRole("button", { name: "Check again" }));
  const running = await within(card).findByRole("button", { name: "Checking…" });
  expect(running).toHaveAttribute("aria-disabled", "true");
  await userEvent.click(running);
  expect(calls.filter((c) => c === "POST /router/repin")).toHaveLength(1);
  await act(async () => { finish({ status: 200, body: { state: "matches" } }); });
  expect(await screen.findByText(MATCHES)).toBeInTheDocument();
});

// @testing-library/react only advances fake timers itself when a Jest global
// exists (Devices.test.tsx says why); this is the one method it reads.
function stubJestTimers() {
  vi.stubGlobal("jest", { advanceTimersByTime: (ms: number) => vi.advanceTimersByTime(ms) });
}

// press is a press of Check again under fake timers: the plain click inside
// an async act. A userEvent click ends with RTL's drain, a setTimeout(0)
// that stubJestTimers makes fire at once, so the drain waits for nothing. On
// Node 22, whose Response.json() takes 8 microtask hops to Node 25's 3, the
// handler was still awaiting its answer when RTL turned React's act
// environment back on, and set state outside any act. A userEvent call
// cannot sit inside act: its wrapper turns the act environment off, and
// React says so. An async act holds its scope open for a real macrotask
// (node:timers' setImmediate, which fake timers leave alone): time for
// every hop, on any runtime.
function press(button: HTMLElement) {
  return act(async () => { fireEvent.click(button); });
}

// Ruling PW-48: a check can outlast the 45 s Check again waits. The answer
// is then "checking", and the check goes on; the screen says so, and re-reads
// the router every 5 s until the router's trust record moves on, for at most
// three minutes. reads counts the screen's GET /router, the mount's included.
async function pressIntoChecking(
  after: (RouterInfo | Answer | Promise<RouterInfo | Answer>)[],
  answers: Answer[] = [{ status: 200, body: { state: "checking" } }],
  before: RouterInfo = unconfirmedBy("ssh_unreachable"),
) {
  const calls = mockCheckAgain(before, answers, after);
  const view = render(<MemoryRouter><Connect /></MemoryRouter>);
  const card = await trustCard();
  await press(within(card).getByRole("button", { name: "Check again" }));
  expect(await within(card).findByText(CHECKING)).toHaveAttribute("role", "status");
  const reads = () => calls.filter((c) => c === "GET /router").length;
  // The async advance lets each re-read's promise settle before the next
  // timer: the screen schedules its next read only once the last has answered.
  const tick = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
  return { card, reads, tick, view };
}

test("checking: the screen re-reads the router until the check concludes, then stops", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  try {
    const before = unconfirmedBy("ssh_unreachable");
    const { reads, tick } = await pressIntoChecking([before, before, changed]);
    expect(reads()).toBe(1); // the mount's: the screen waits before it re-reads
    await tick(5000);
    expect(reads()).toBe(2);
    await tick(5000);
    expect(reads()).toBe(3);
    expect(screen.queryByText(CONFIRMED)).not.toBeInTheDocument();
    await tick(5000);
    expect(reads()).toBe(4);
    const outcome = await screen.findByText(CONFIRMED);
    expect(outcome).toHaveFocus();
    expect(screen.queryByRole("heading", { name: CARD_TITLE })).not.toBeInTheDocument();
    await tick(60_000);
    expect(reads()).toBe(4);
  } finally {
    vi.useRealTimers();
  }
});

// What the watched check found is read off the record: the card gone with no
// new change of certificate is the pinned certificate again — here on a
// router whose certificate changed once before — and a new time on a card
// still unconfirmed is the check concluding it still can't confirm.
test("checking that ends at the pinned certificate says so", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  try {
    const { tick } = await pressIntoChecking([{ ...changed, trust: { state: "ok", checkedAt: LATER } }], undefined,
      { ...changed, trust: unconfirmedBy("ssh_unreachable").trust });
    await tick(5000);
    expect(await screen.findByText(MATCHES)).toHaveFocus();
  } finally {
    vi.useRealTimers();
  }
});

test("checking that ends still unconfirmed says so in the card", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  try {
    const { card, reads, tick } = await pressIntoChecking([unconfirmedBy("answer_unreadable", LATER)]);
    await tick(5000);
    expect(await within(card).findByText(STILL_UNCONFIRMED)).toHaveAttribute("role", "status");
    expect(within(card).getByText(trustCauseSentence("answer_unreadable")!)).toBeInTheDocument();
    await tick(60_000);
    expect(reads()).toBe(2);
  } finally {
    vi.useRealTimers();
  }
});

// A check that never concludes — it ended without an answer, or never ends —
// stops the re-reading at three minutes, and the card says so.
test("checking that never concludes stops after three minutes and says the check didn't finish", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  try {
    const { card, reads, tick } = await pressIntoChecking([unconfirmedBy("ssh_unreachable")]);
    await tick(175_000);
    expect(within(card).getByText(CHECKING)).toBeInTheDocument();
    await tick(5000);
    expect(await within(card).findByText(UNFINISHED)).toHaveAttribute("role", "status");
    const stopped = reads();
    await tick(60_000);
    expect(reads()).toBe(stopped);
  } finally {
    vi.useRealTimers();
  }
});

test("a failed re-read while checking does not end the watch", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  try {
    const { tick } = await pressIntoChecking([{ status: 500, body: { error: "Amberwall could not answer" } }, changed]);
    await tick(5000);
    expect(screen.queryByText(CONFIRMED)).not.toBeInTheDocument();
    await tick(5000);
    expect(await screen.findByText(CONFIRMED)).toHaveFocus();
  } finally {
    vi.useRealTimers();
  }
});

// A press while the screen is watching joins the check under way (spec
// §3.6), and its answer is the one said: the old watch ends with it.
test("Check again while checking ends the watch", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  try {
    const before = unconfirmedBy("ssh_unreachable");
    const { card, reads, tick } = await pressIntoChecking([before, configured],
      [{ status: 200, body: { state: "checking" } }, { status: 200, body: { state: "matches" } }]);
    await tick(5000);
    expect(reads()).toBe(2);
    await press(within(card).getByRole("button", { name: "Check again" }));
    expect(await screen.findByText(MATCHES)).toHaveFocus();
    const after = reads();
    await tick(60_000);
    expect(reads()).toBe(after);
  } finally {
    vi.useRealTimers();
  }
});

// A re-read the old watch had in flight when the press ended it is not said
// when it lands: the press's own answer is the one said, and stays.
test("a re-read the old watch had in flight says nothing when it lands", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  try {
    let land: (r: RouterInfo) => void = () => {};
    const inFlight = new Promise<RouterInfo>((resolve) => { land = resolve; });
    const { card, reads, tick } = await pressIntoChecking([inFlight, configured],
      [{ status: 200, body: { state: "checking" } }, { status: 200, body: { state: "matches" } }]);
    await tick(5000);
    expect(reads()).toBe(2); // the watch's re-read, still in flight
    await press(within(card).getByRole("button", { name: "Check again" }));
    const outcome = await screen.findByText(MATCHES);
    await act(async () => { land(unconfirmedBy("answer_unreadable", LATER)); });
    expect(outcome).toHaveFocus();
    expect(screen.queryByRole("heading", { name: CARD_TITLE })).not.toBeInTheDocument();
    expect(screen.queryByText(STILL_UNCONFIRMED)).not.toBeInTheDocument();
  } finally {
    vi.useRealTimers();
  }
});

test("leaving the Router screen ends the watch", async () => {
  vi.useFakeTimers();
  stubJestTimers();
  try {
    const { reads, tick, view } = await pressIntoChecking([unconfirmedBy("ssh_unreachable")]);
    view.unmount();
    await tick(60_000);
    expect(reads()).toBe(1);
  } finally {
    vi.useRealTimers();
  }
});

// Spec §3.9: Set up again explains the factory reset, then disconnects. It
// acts at once and cannot be undone — Amberwall forgets the router — so it
// is one of the app's confirms, and nothing is sent until it is answered.
const SET_UP_AGAIN =
  "Amberwall will disconnect from this router now, and keep your settings and your change history. Then, if the " +
  "router hasn't been reset already, reset it to its factory settings — its manual shows how. A reset erases " +
  "everything on the router, and your network is offline until it is set up again. When it has restarted, choose " +
  "Set up a router from scratch, and Amberwall will offer to restore your saved settings.";

test("Set up again explains the factory reset and sends nothing until it is answered", async () => {
  const calls = mockCheckAgain(unconfirmedBy("hostkey_changed"), []);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  await userEvent.click(within(await trustCard()).getByRole("button", { name: "Set up again" }));
  const dialog = screen.getByRole("alertdialog", { name: "Set up this router again?" });
  expect(dialog).toHaveTextContent(SET_UP_AGAIN);
  expect(calls).not.toContain("DELETE /router");
  await userEvent.click(within(dialog).getByRole("button", { name: "Not now" }));
  expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  expect(calls).not.toContain("DELETE /router");
});

test("confirming Set up again disconnects, and says what to do next", async () => {
  const calls = mockCheckAgain(unconfirmedBy("hostkey_changed"), []);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  await userEvent.click(within(await trustCard()).getByRole("button", { name: "Set up again" }));
  await userEvent.click(screen.getByRole("button", { name: "Disconnect" }));
  const outcome = await screen.findByText(
    "Disconnected, and your settings are kept. Once the router is reset to its factory settings, choose Set up a router from scratch.",
  );
  await waitFor(() => expect(outcome).toHaveFocus());
  expect(calls).toContain("DELETE /router");
  expect(screen.getByRole("heading", { name: "Set up a router from scratch" })).toBeInTheDocument();
});

test("a refused Set up again says so inside the card", async () => {
  mockCheckAgain(unconfirmedBy("hostkey_changed"), [], undefined,
    { status: 409, body: { error: "A change or a set-up is running on this router; wait for it to finish." } });
  render(<MemoryRouter><Connect /></MemoryRouter>);
  await userEvent.click(within(await trustCard()).getByRole("button", { name: "Set up again" }));
  await userEvent.click(screen.getByRole("button", { name: "Disconnect" }));
  const card = await trustCard();
  expect(await within(card).findByRole("alert"))
    .toHaveTextContent("A change or a set-up is running on this router; wait for it to finish.");
});

// cardSays is what the card's paragraphs say, of texts, in their order.
function cardSays(card: HTMLElement, texts: string[]): string[] {
  return [...card.querySelectorAll("p")].map((p) => p.textContent ?? "").filter((s) => texts.includes(s));
}

// A refused key: the card says how to connect the router again, before the
// way out, and still offers Set up again.
test("the unconfirmed card for auth_refused says how to connect again, before the way out", async () => {
  mockRouter(unconfirmedBy("auth_refused"));
  render(<MemoryRouter><Connect /></MemoryRouter>);
  const card = await trustCard();
  const sentence = trustCauseSentence("auth_refused")!;
  expect(cardSays(card, [sentence, RECONNECT, WAY_OUT])).toEqual([sentence, RECONNECT, WAY_OUT]);
  expect(within(card).getByRole("button", { name: "Set up again" })).toBeInTheDocument();
});

// A refused password while the key still works: the card has a title of its
// own, says how to connect again, and never offers a reset.
test("the card for password_refused says Amberwall can't sign in, and how to connect again", async () => {
  mockRouter(unconfirmedBy("password_refused"));
  render(<MemoryRouter><Connect /></MemoryRouter>);
  const card = (await screen.findByRole("heading", { name: SIGN_IN_TITLE })).closest(".card") as HTMLElement;
  const sentence = trustCauseSentence("password_refused")!;
  expect(cardSays(card, [sentence, RECONNECT, WAY_OUT])).toEqual([sentence, RECONNECT]);
  expect(within(card).getByRole("button", { name: "Check again" })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Set up again" })).not.toBeInTheDocument();
  expect(screen.queryByRole("heading", { name: CARD_TITLE })).not.toBeInTheDocument();
});

// Only a refused sign-in says how to connect again.
test.each(["hostkey_changed", "ssh_unreachable", "answer_unreadable", "disagrees", "env_configured"])(
  "the unconfirmed card for %s says nothing about connecting again",
  async (cause) => {
    mockRouter(unconfirmedBy(cause));
    render(<MemoryRouter><Connect /></MemoryRouter>);
    await trustCard();
    expect(document.body.textContent).not.toContain(RECONNECT);
  },
);

// The status dot says why the router doesn't answer when the card says its
// sign-in was refused; otherwise "unreachable", as before.
test.each<[string, string, RouterInfo]>([
  ["a refused key", "sign-in refused", { ...unconfirmedBy("auth_refused"), reachable: false }],
  ["a refused password", "sign-in refused", { ...unconfirmedBy("password_refused"), reachable: false }],
  ["a changed host key", "unreachable", { ...unconfirmedBy("hostkey_changed"), reachable: false }],
  ["no card", "unreachable", { ...configured, reachable: false }],
  ["a refused key while polls still answer", "connected", unconfirmedBy("auth_refused")],
])("the status dot with %s says %s", async (_name, label, info) => {
  mockRouter(info);
  render(<MemoryRouter><Connect /></MemoryRouter>);
  const row = (await screen.findByText("192.168.88.1")).closest(".row") as HTMLElement;
  expect(within(row).getByText(label)).toBeInTheDocument();
});

// When Check again still can't confirm the router, its answer is in the words
// of the card's title: Amberwall still can't sign in, while the router still
// refuses Amberwall's password; and for every other cause, Amberwall still
// couldn't confirm its identity. Each row is checked both ways a check
// concludes: Check again's own answer, and the record a watched check moves.
const STILL_REFUSED = "Checked again. Amberwall still can't sign in to your router.";
const STILL_SAYS: [string, string, string][] = [
  ["disagrees", CARD_TITLE, STILL_UNCONFIRMED],
  ["hostkey_changed", CARD_TITLE, STILL_UNCONFIRMED],
  ["auth_refused", CARD_TITLE, STILL_UNCONFIRMED],
  ["password_refused", SIGN_IN_TITLE, STILL_REFUSED],
  ["ssh_unreachable", CARD_TITLE, STILL_UNCONFIRMED],
  ["answer_unreadable", CARD_TITLE, STILL_UNCONFIRMED],
  ["env_configured", CARD_TITLE, STILL_UNCONFIRMED],
];

test.each(STILL_SAYS)(
  "Check again that still finds %s says so in the words of the card's title",
  async (cause, title, sentence) => {
    mockCheckAgain(unconfirmedBy(cause), [{ status: 200, body: { state: "unconfirmed", cause } }],
      [unconfirmedBy(cause, LATER)]);
    render(<MemoryRouter><Connect /></MemoryRouter>);
    const card = (await screen.findByRole("heading", { name: title })).closest(".card") as HTMLElement;
    await userEvent.click(within(card).getByRole("button", { name: "Check again" }));
    expect(await within(card).findByText(sentence)).toHaveAttribute("role", "status");
  },
);

test.each(STILL_SAYS)(
  "checking that ends still finding %s says so in the words of the card's title",
  async (cause, title, sentence) => {
    vi.useFakeTimers();
    stubJestTimers();
    try {
      const { card, tick } = await pressIntoChecking([unconfirmedBy(cause, LATER)]);
      await tick(5000);
      expect(await within(card).findByText(sentence)).toHaveAttribute("role", "status");
      expect(within(card).getByRole("heading", { name: title })).toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  },
);

function mockRouterWithTakeover(info: Record<string, unknown>, state: string) {
  const fetchMock = vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes("/takeover")) {
      return new Response(
        JSON.stringify({ active: true, state, step: "", messages: [], needsPassword: false }),
        { status: 200 },
      );
    }
    if (u.includes("/router")) return new Response(JSON.stringify(info), { status: 200 });
    return new Response(JSON.stringify({}), { status: 404 });
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

function tick(): Promise<void> {
  const { promise, resolve } = Promise.withResolvers<void>();
  setTimeout(resolve, 0);
  return promise;
}

test("an unconfigured Router screen leads to a reviewed set-up above the doors", async () => {
  mockRouterWithTakeover(unconfigured, "reviewed");
  render(<MemoryRouter><Connect /></MemoryRouter>);
  expect(await screen.findByText("A router set-up is under way")).toBeInTheDocument();
  const open = screen.getByRole("link", { name: "Open it →" });
  expect(open).toHaveAttribute("href", "/takeover");
  const scratch = screen.getByRole("heading", { name: "Set up a router from scratch" });
  expect(open.compareDocumentPosition(scratch) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
});

test("an unconfigured Router screen with no set-up shows no set-up card", async () => {
  const fetchMock = mockRouterWithTakeover(unconfigured, "");
  render(<MemoryRouter><Connect /></MemoryRouter>);
  expect(await screen.findByRole("heading", { name: "Set up a router from scratch" })).toBeInTheDocument();
  await waitFor(() => expect(fetchMock.mock.calls.some(([url]) => String(url).includes("/takeover"))).toBe(true));
  await act(async () => {
    await tick();
  });
  expect(screen.queryByText("A router set-up is under way")).not.toBeInTheDocument();
  expect(screen.queryByText("Your router set-up did not finish")).not.toBeInTheDocument();
  expect(screen.queryByRole("link", { name: "Open it →" })).not.toBeInTheDocument();
});
