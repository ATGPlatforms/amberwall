import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import { Login } from "./Login";

function mockFetch(status: number, body: unknown) {
  return vi.fn(async () => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }));
}

// §4.1's other rule, the one that runs OPPOSITE to every shell screen: a
// gate screen renders before the shell — no app bar, no shell title — so it
// keeps its own h1. Removing it would leave the page with no heading at all
// (page-has-heading-one, on in the final task). Exactly one, by name.
test("the gate screen keeps exactly one h1 of its own", async () => {
  vi.stubGlobal("fetch", mockFetch(200, { user: { id: 1, name: "ajay", totpEnabled: false } }));
  render(<Login onDone={vi.fn()} />);
  const h1s = await screen.findAllByRole("heading", { level: 1 });
  expect(h1s).toHaveLength(1);
  expect(h1s[0]).toHaveTextContent("Amberwall");
});

// The footer (docs spec DL2): the sign-in screen names the licence and links
// to the source even before anyone is signed in.
test("the sign-in screen carries the footer", async () => {
  vi.stubGlobal("fetch", mockFetch(200, { user: { id: 1, name: "ajay", totpEnabled: false } }));
  render(<Login onDone={vi.fn()} />);
  expect(await screen.findByRole("contentinfo")).toHaveTextContent("Free software under the AGPL");
});

// F14f: the gate screens' submits were the app's only ones with no in-flight
// state — no disabled, no label change — so a slow link could sign in twice.
// Connect's pattern: the button disables, the label names what is running.
test("signing in says it is under way and cannot be submitted twice", async () => {
  let release!: () => void;
  const gate = new Promise<void>((r) => { release = r; });
  // The footer's /healthz fetch (docs spec DL2) is answered and not counted.
  const logins = vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/healthz")) return new Response("{}", { status: 200 });
    await gate;
    return new Response(JSON.stringify({ user: { id: 1, name: "ajay", totpEnabled: false } }), { status: 200 });
  });
  vi.stubGlobal("fetch", logins);
  const onDone = vi.fn();
  render(<Login onDone={onDone} />);
  await userEvent.type(screen.getByLabelText("Username"), "ajay");
  await userEvent.type(screen.getByLabelText("Password"), "a-long-password");
  await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
  const busy = screen.getByRole("button", { name: "Signing in…" });
  expect(busy).toHaveAttribute("aria-disabled", "true");
  await userEvent.click(busy);
  release();
  await waitFor(() => expect(onDone).toHaveBeenCalled());
  expect(logins.mock.calls.filter(([u]) => !String(u).includes("/healthz"))).toHaveLength(1);
});

test("successful login calls onDone", async () => {
  vi.stubGlobal("fetch", mockFetch(200, { user: { id: 1, name: "ajay", totpEnabled: false } }));
  const onDone = vi.fn();
  render(<Login onDone={onDone} />);
  await userEvent.type(screen.getByLabelText("Username"), "ajay");
  await userEvent.type(screen.getByLabelText("Password"), "a-long-password");
  await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
  await waitFor(() => expect(onDone).toHaveBeenCalled());
});

// The server's refusal that asks for the code (launch-safety spec S6c): a
// sentence, with the old word as its code.
const totpRequired = { error: "Enter the 6-digit code from your authenticator app.", code: "totp_required" };

test("totp_required reveals the code field", async () => {
  vi.stubGlobal("fetch", mockFetch(401, totpRequired));
  render(<Login onDone={vi.fn()} />);
  await userEvent.type(screen.getByLabelText("Username"), "ajay");
  await userEvent.type(screen.getByLabelText("Password"), "a-long-password");
  await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
  expect(await screen.findByLabelText("Authenticator code")).toBeInTheDocument();
});

// S6c: Login answered a bare word, which this screen showed as it was. Each
// refusal is the server's sentence now, with the word as its code; the screen
// says the sentence, never the word, and asks for the authenticator code only
// when the code is totp_required.
test.each([
  [401, "bad_credentials", "That user name and password don't match.", false],
  [429, "rate_limited", "Too many sign-in attempts. Wait a minute, then try again.", false],
  [401, "totp_required", "Enter the 6-digit code from your authenticator app.", true],
])("a %i %s refusal says the server's sentence", async (status, code, sentence, asksForTheCode) => {
  vi.stubGlobal("fetch", mockFetch(status, { error: sentence, code }));
  render(<Login onDone={vi.fn()} />);
  await userEvent.type(screen.getByLabelText("Username"), "ajay");
  await userEvent.type(screen.getByLabelText("Password"), "a-long-password");
  await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(sentence);
  expect(document.body).not.toHaveTextContent(code);
  if (asksForTheCode) expect(screen.getByLabelText("Authenticator code")).toBeInTheDocument();
  else expect(screen.queryByLabelText("Authenticator code")).not.toBeInTheDocument();
});

// A refused sign-in that carried a code (final review, M2): the server's
// sentence names the code too, because the password may have been right, and
// the screen says it with the code field still there.
test("a wrong code says the server's sentence and keeps the code field", async () => {
  const wrongCode = { error: "That user name, password or code doesn't match.", code: "bad_credentials" };
  const answers = [totpRequired, wrongCode];
  // The footer's /healthz fetch is answered separately, so the sequence of
  // sign-in answers belongs to the sign-ins alone.
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    if (String(url).includes("/healthz")) return new Response("{}", { status: 200 });
    return new Response(JSON.stringify(answers.shift()), { status: 401, headers: { "Content-Type": "application/json" } });
  }));
  render(<Login onDone={vi.fn()} />);
  await userEvent.type(screen.getByLabelText("Username"), "ajay");
  await userEvent.type(screen.getByLabelText("Password"), "a-long-password");
  await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
  await userEvent.type(await screen.findByLabelText("Authenticator code"), "123456");
  await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
  await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent(wrongCode.error));
  expect(screen.getByLabelText("Authenticator code")).toBeInTheDocument();
  expect(document.body).not.toHaveTextContent(wrongCode.code);
});

// The code arrives as a text message: one-time-code is what lets iOS offer
// it above the keyboard, and six is all it can be (fix wave, finding 5).
test("the authenticator code is offered as a one-time code, six digits", async () => {
  vi.stubGlobal("fetch", mockFetch(401, totpRequired));
  render(<Login onDone={vi.fn()} />);
  await userEvent.type(screen.getByLabelText("Username"), "ajay");
  await userEvent.type(screen.getByLabelText("Password"), "a-long-password");
  await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
  const code = await screen.findByLabelText("Authenticator code");
  expect(code).toHaveAttribute("autocomplete", "one-time-code");
  expect(code).toHaveAttribute("maxlength", "6");
});

// Fix wave round 2, finding 1 continued: a sign-in attempt with no network
// fails at the fetch, not the server — a TypeError, and the old inline
// ternary strung it up as "TypeError: Load failed" on the first screen the
// product ever shows. errMsg says the household sentence for exactly that
// state; this is the same test the Home screen got.
test("a failed network request at sign-in reads as the household sentence, never a TypeError", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => Promise.reject(new TypeError("Load failed"))));
  render(<Login onDone={vi.fn()} />);
  await userEvent.type(screen.getByLabelText("Username"), "ajay");
  await userEvent.type(screen.getByLabelText("Password"), "a-long-password");
  await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Amberwall can't be reached from this browser");
  expect(screen.queryByText(/TypeError/)).not.toBeInTheDocument();
});

// Amberwall usernames are case-sensitive in the database: users.name is
// UNIQUE with no COLLATE NOCASE and looked up with WHERE name = ?, so a
// keyboard that capitalises "jane" into "Jane" fails at every later sign-in
// — indistinguishable from a wrong password, with nothing on screen to
// explain it.
test("the username is typed to match exactly and opts out of the keyboard's rewriting", async () => {
  vi.stubGlobal("fetch", mockFetch(200, { user: { id: 1, name: "ajay", totpEnabled: false } }));
  render(<Login onDone={vi.fn()} />);
  const lu = await screen.findByLabelText("Username");
  expect(lu).toHaveAttribute("autocapitalize", "none");
  expect(lu).toHaveAttribute("autocorrect", "off");
  expect(lu).toHaveAttribute("spellcheck", "false");
});
