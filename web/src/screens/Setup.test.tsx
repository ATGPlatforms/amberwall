import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import { Setup } from "./Setup";

// §4.1's other rule, the one that runs OPPOSITE to every shell screen: a
// gate screen renders before the shell — no app bar, no shell title — so it
// keeps its own h1. Exactly one, by name.
test("the set-up screen keeps exactly one h1 of its own", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response("{}", { status: 400 })));
  render(<Setup onDone={vi.fn()} />);
  const h1s = await screen.findAllByRole("heading", { level: 1 });
  expect(h1s).toHaveLength(1);
  expect(h1s[0]).toHaveTextContent("Welcome to Amberwall");
});

// The footer (docs spec DL2): the set-up screen names the licence and links
// to the source before anyone is signed in.
test("the set-up screen carries the footer", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response("{}", { status: 400 })));
  render(<Setup onDone={vi.fn()} />);
  expect(await screen.findByRole("contentinfo")).toHaveTextContent("Free software under the AGPL");
});

// F14f: in-flight state on the app's other bare submit. The second click
// lands on a disabled control, so the wire sees setup+login once, not twice.
test("creating the account says it is under way and cannot be submitted twice", async () => {
  let release!: () => void;
  const gate = new Promise<void>((r) => { release = r; });
  let calls = 0;
  // The footer's /healthz fetch (docs spec DL2) is answered and not counted:
  // this test is about the setup POST and the login behind it.
  const posts = vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/healthz")) return new Response("{}", { status: 200 });
    calls += 1;
    if (calls === 1) await gate; // the setup POST — hold it under way
    return new Response(JSON.stringify({ id: 1, name: "ajay" }), { status: 200 });
  });
  vi.stubGlobal("fetch", posts);
  const onDone = vi.fn();
  render(<Setup onDone={onDone} />);
  await userEvent.type(screen.getByLabelText("Username"), "ajay");
  await userEvent.type(screen.getByLabelText("Password (8+ characters)"), "a-long-password");
  await userEvent.click(screen.getByRole("button", { name: "Create account" }));
  const busy = screen.getByRole("button", { name: "Creating…" });
  expect(busy).toHaveAttribute("aria-disabled", "true");
  await userEvent.click(busy);
  release();
  await waitFor(() => expect(onDone).toHaveBeenCalled());
  // Setup, then the login behind it: the footer's /healthz fetch is the
  // third call, not a sign-in.
  expect(posts.mock.calls.filter(([u]) => !String(u).includes("/healthz"))).toHaveLength(2);
});

// B9: Setup entered its submit try without clearing err — its sibling Login
// does `setErr("")` first. A household that mistyped a password, corrected it
// and submitted again still saw the old failure while the corrected attempt
// ran, and, the realistic way round, kept seeing it forever after a submit
// that actually succeeded (nothing ever overwrote it).
test("a corrected password does not keep showing the old error", async () => {
  let attempt = 0;
  let releaseSecond!: () => void;
  // The corrected attempt's answer is held back, so the test can look at the
  // screen WHILE it runs — the state a household actually sits in. Each call
  // builds its own Response once the gate opens: a Response body reads once.
  const secondGate = new Promise<void>((resolve) => { releaseSecond = resolve; });
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    // The footer's /healthz fetch is not one of the attempts.
    if (String(url).includes("/healthz")) return new Response("{}", { status: 200 });
    attempt += 1;
    if (attempt === 1) return new Response(JSON.stringify({ error: "password must be 8+ characters" }), { status: 400 });
    await secondGate;
    return new Response(JSON.stringify({ id: 1, name: "ajay" }), { status: 200 });
  }));
  const onDone = vi.fn();
  render(<Setup onDone={onDone} />);
  await userEvent.type(screen.getByLabelText("Username"), "ajay");
  await userEvent.type(screen.getByLabelText("Password (8+ characters)"), "short");
  await userEvent.click(screen.getByRole("button", { name: "Create account" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("password must be 8+");
  await userEvent.clear(screen.getByLabelText("Password (8+ characters)"));
  await userEvent.type(screen.getByLabelText("Password (8+ characters)"), "a-long-password");
  await userEvent.click(screen.getByRole("button", { name: "Create account" }));
  // Fix wave, finding 7 (b): the old failure is gone the moment the
  // corrected attempt starts — not only once it succeeds. An implementation
  // that cleared err in the success path would pass a check made after
  // onDone while still showing the stale error through the whole retry,
  // which is the first harm the comment above names.
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  releaseSecond();
  await waitFor(() => expect(onDone).toHaveBeenCalled());
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

// S1's words: the help under the setup code field, and the 403 the server
// answers a wrong code with.
const codeHelp = "Amberwall printed it when it started. On the computer running Amberwall, run docker logs amberwall.";
const codeSentence = "That setup code is not right. Use the code Amberwall printed when it started.";

// firstRequest is the first request the stubbed fetch was asked for: the
// setup POST.
function firstRequest(): { url: string; method?: string; body: unknown } {
  // vitest's stub: globalThis.fetch carries the mock's recorded calls.
  const mocked = globalThis.fetch as unknown as { mock: { calls: [RequestInfo | URL, RequestInit?][] } };
  // The footer's /healthz fetch is not the request under test.
  const [url, init] = mocked.mock.calls.find(([u]) => !String(u).includes("/healthz")) ?? mocked.mock.calls[0];
  return { url: String(url), method: init?.method, body: JSON.parse(String(init?.body)) };
}

// describedBy is the text of each element a field's aria-describedby names,
// in order. (jsdom's accessible-description reading puts spaces around the
// <code> in the help, which a browser does not.)
function describedBy(field: HTMLElement): string[] {
  return (field.getAttribute("aria-describedby") ?? "").split(" ").filter(Boolean)
    .map((id) => document.getElementById(id)?.textContent ?? `(no element #${id})`);
}

// fillIn types the three fields and submits the form.
async function fillIn(password: string, code: string) {
  await userEvent.type(screen.getByLabelText("Username"), "ajay");
  await userEvent.type(screen.getByLabelText("Password (8+ characters)"), password);
  await userEvent.type(screen.getByLabelText("Setup code"), code);
  await userEvent.click(screen.getByRole("button", { name: "Create account" }));
}

// S1: the first account needs the setup code Amberwall printed when it
// started. The screen asks for it as a third field and sends it as typed:
// the server reads it the way a person types it.
test("the setup code is sent with the new account", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ id: 1, name: "ajay" }), { status: 201 })));
  const onDone = vi.fn();
  render(<Setup onDone={onDone} />);
  await fillIn("a-long-password", "k7qm-4x2d-9htr");
  await waitFor(() => expect(onDone).toHaveBeenCalled());
  expect(firstRequest()).toEqual({
    url: "/api/v1/auth/setup", method: "POST",
    body: { username: "ajay", password: "a-long-password", setupCode: "k7qm-4x2d-9htr" },
  });
});

// S1: the field is made for a code read off a terminal, and says where the
// code is.
test("the setup code field says where to find the code", () => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response("{}", { status: 200 })));
  render(<Setup onDone={vi.fn()} />);
  const field = screen.getByLabelText("Setup code");
  expect(field).toHaveAttribute("autocomplete", "one-time-code");
  expect(field).toHaveAttribute("autocapitalize", "characters");
  expect(field).toHaveAttribute("spellcheck", "false");
  expect(describedBy(field)).toEqual([codeHelp]);
  expect(screen.getByText("docker logs amberwall").tagName).toBe("CODE");
});

// S1: a wrong code is answered 403 setup-code. The screen says the server's
// sentence beside the field, once, and signs nobody in.
test("a wrong setup code shows the server's sentence beside the field", async () => {
  vi.stubGlobal("fetch", vi.fn(async () =>
    new Response(JSON.stringify({ error: codeSentence, code: "setup-code" }), { status: 403 })));
  const onDone = vi.fn();
  render(<Setup onDone={onDone} />);
  await fillIn("a-long-password", "WRONG-CODE-0000");
  const field = screen.getByLabelText("Setup code");
  await waitFor(() => expect(field).toHaveAttribute("aria-invalid", "true"));
  expect(describedBy(field)).toEqual([codeHelp, codeSentence]);
  expect(screen.getAllByText(codeSentence)).toHaveLength(1);
  expect(screen.getByRole("alert")).toHaveTextContent(codeSentence);
  expect(onDone).not.toHaveBeenCalled();
  // No sign-in behind a refused setup: the footer's /healthz fetch is the
  // only other call the page makes.
  const calls = (globalThis.fetch as unknown as { mock: { calls: [RequestInfo | URL, RequestInit?][] } }).mock.calls;
  expect(calls.filter(([u]) => !String(u).includes("/healthz"))).toHaveLength(1);
});

// S1: every other refusal stays on the form's line, and the code field is
// not marked wrong for it.
test("another refusal stays on the form's line", async () => {
  const weak = "username and a password of at least 8 characters are required";
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ error: weak }), { status: 400 })));
  render(<Setup onDone={vi.fn()} />);
  await fillIn("short", "K7QM-4X2D-9HTR");
  expect(await screen.findByRole("alert")).toHaveTextContent(weak);
  const field = screen.getByLabelText("Setup code");
  expect(field).not.toHaveAttribute("aria-invalid");
  expect(describedBy(field)).toEqual([codeHelp]);
});

// S1, as B9 for the form's line: a corrected code does not keep showing the
// old sentence while the next attempt runs.
test("a corrected setup code does not keep showing the old sentence", async () => {
  let attempt = 0;
  let releaseSecond!: () => void;
  const secondGate = new Promise<void>((resolve) => { releaseSecond = resolve; });
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    // The footer's /healthz fetch is not one of the attempts.
    if (String(url).includes("/healthz")) return new Response("{}", { status: 200 });
    attempt += 1;
    if (attempt === 1) return new Response(JSON.stringify({ error: codeSentence, code: "setup-code" }), { status: 403 });
    await secondGate;
    return new Response(JSON.stringify({ id: 1, name: "ajay" }), { status: 201 });
  }));
  const onDone = vi.fn();
  render(<Setup onDone={onDone} />);
  await fillIn("a-long-password", "WRONG-CODE-0000");
  expect(await screen.findByRole("alert")).toHaveTextContent(codeSentence);
  await userEvent.clear(screen.getByLabelText("Setup code"));
  await userEvent.type(screen.getByLabelText("Setup code"), "K7QM-4X2D-9HTR");
  await userEvent.click(screen.getByRole("button", { name: "Create account" }));
  expect(screen.queryByText(codeSentence)).not.toBeInTheDocument();
  expect(screen.getByLabelText("Setup code")).not.toHaveAttribute("aria-invalid");
  releaseSecond();
  await waitFor(() => expect(onDone).toHaveBeenCalled());
});
