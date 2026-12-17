import { act, render, screen, waitFor } from "@testing-library/react";
import { StrictMode } from "react";
import type { ReactElement } from "react";
import { vi } from "vitest";
import App from "../App";
import { Footer, footerLinks } from "./Footer";
import { Login } from "../screens/Login";
import { Setup } from "../screens/Setup";
import { Unreachable } from "./Unreachable";

const healthz = (body: unknown, status = 200) =>
  vi.fn(async () => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }));

const plainWords = "Amberwall · Free software under the AGPL · Source code";

test("the footer names the running version", async () => {
  vi.stubGlobal("fetch", healthz({ status: "ok", version: "0.1.0", commit: "1a2b3c4" }));
  render(<Footer />);
  const footer = await screen.findByRole("contentinfo");
  await waitFor(() => expect(footer.textContent).toBe("Amberwall 0.1.0 · Free software under the AGPL · Source code"));
});

// The versionless words cover can't-reach, a dev server without a backend,
// and any proxy or stub that answers /healthz with something that is not
// Amberwall — every existing test stub does exactly that.
test("a fetch that fails names no version", async () => {
  const calls = vi.fn(async () => Promise.reject(new Error("network")));
  vi.stubGlobal("fetch", calls);
  const error = vi.spyOn(console, "error").mockImplementation(() => {});
  render(<Footer />);
  await waitFor(() => expect(calls).toHaveBeenCalled());
  // Settle the refusal before asserting: the pre-fetch footer names no
  // version either, and only the settled footer proves the failure was
  // accepted rather than merely not yet answered.
  await act(async () => { await delay(20); });
  expect(screen.getByRole("contentinfo").textContent).toBe(plainWords);
  expect(error).not.toHaveBeenCalled();
  error.mockRestore();
});

test("a non-JSON answer names no version", async () => {
  const calls = vi.fn(async () => new Response("not json", { status: 200 }));
  vi.stubGlobal("fetch", calls);
  render(<Footer />);
  await waitFor(() => expect(calls).toHaveBeenCalled());
  // Settle, as the 500 row does: the unparseable body must have landed and
  // been refused before the words are asserted — waitFor's first check is
  // synchronous, and the pre-fetch words already match.
  await act(async () => { await delay(20); });
  expect(screen.getByRole("contentinfo").textContent).toBe(plainWords);
});

test("a 500 names no version", async () => {
  // The body carries a version on purpose: only the status can refuse it.
  const calls = healthz({ status: "ok", version: "9.9.9" }, 500);
  vi.stubGlobal("fetch", calls);
  render(<Footer />);
  // Flush the answer before asserting: the first render has no version
  // either, and only the settled footer proves the status was refused.
  await waitFor(() => expect(calls).toHaveBeenCalled());
  await act(async () => {});
  expect(screen.getByRole("contentinfo").textContent).toBe(plainWords);
});

// Review Focus 2: a 200 whose JSON has no version in it is unknown, never
// garbage — every reverse proxy, and every existing test stub, can answer
// /healthz with a JSON body that is not Amberwall's.
test("a 200 whose JSON has no version names no version", async () => {
  vi.stubGlobal("fetch", healthz({ some: "proxy" }));
  render(<Footer />);
  await waitFor(() => expect(screen.getByRole("contentinfo").textContent).toBe(plainWords));
  expect(screen.getByRole("contentinfo").textContent).not.toMatch(/\[|undefined/);
});

// ⚑4: a final release links to its tag; an RC, a development build and the
// unknown version link to the repository's front page.
test("the links follow the version", () => {
  const repo = "https://github.com/ATGPlatforms/amberwall";
  expect(footerLinks("0.1.0")).toEqual({ licence: `${repo}/blob/v0.1.0/LICENSE`, source: `${repo}/tree/v0.1.0` });
  for (const v of ["0.1.0-rc.1", "0.1.0-4-g1a2b3c4", null]) {
    expect(footerLinks(v)).toEqual({ licence: `${repo}/blob/main/LICENSE`, source: repo });
  }
});

test("the links a rendered footer carries follow the version", async () => {
  vi.stubGlobal("fetch", healthz({ status: "ok", version: "0.1.0", commit: "1a2b3c4" }));
  render(<Footer />);
  // Await the version text, not the links: the pre-fetch footer's links are
  // the main-branch ones, and only the version proves 0.1.0 landed. (An RC's
  // links equal the pre-fetch ones, which is why this row once could not
  // fail; 0.1.0's tag links cannot.)
  await screen.findByText(/Amberwall 0\.1\.0/);
  expect(screen.getByRole("link", { name: "Source code" })).toHaveAttribute("href", "https://github.com/ATGPlatforms/amberwall/tree/v0.1.0");
  expect(screen.getByRole("link", { name: "Free software under the AGPL" })).toHaveAttribute(
    "href",
    "https://github.com/ATGPlatforms/amberwall/blob/v0.1.0/LICENSE",
  );
});

test("exactly one contentinfo landmark per page", async () => {
  vi.stubGlobal("fetch", healthz({ user: { id: 1, name: "ajay", totpEnabled: false } }));
  render(<Login onDone={vi.fn()} />);
  await screen.findAllByRole("button", { name: "Sign in" });
  expect(screen.getAllByRole("contentinfo")).toHaveLength(1);
});

// HTML-AAM scopes a <footer> to contentinfo only outside sectioning
// elements: inside <main> it is a generic, so a gate screen exposed no
// contentinfo landmark at all (DL2: exactly one contentinfo landmark per
// page). @testing-library/dom's role query skips that scoping rule — the row
// above stays green on a broken screen — so this one checks the structure
// the role is computed from: exactly one footer, and no sectioning
// ancestor. That is how axe-core, and so every browser and the e2e axe
// sweep, computes it.
const landmarkScreens: Array<[string, () => ReactElement]> = [
  ["Login", () => <Login onDone={vi.fn()} />],
  ["Setup", () => <Setup onDone={vi.fn()} />],
  ["Unreachable", () => <Unreachable />],
];

test.each(landmarkScreens)("%s's footer is a page-level contentinfo landmark", (_name, make) => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response("{}", { status: 200 })));
  render(make());
  const footers = document.querySelectorAll("footer");
  expect(footers).toHaveLength(1);
  expect(footers[0].closest("main, article, aside, nav, section")).toBeNull();
});

test("the shell's footer is a page-level contentinfo landmark", async () => {
  window.history.pushState({}, "", "/rules");
  vi.stubGlobal("EventSource", class { addEventListener() {} close() {} } as unknown as typeof EventSource);
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.endsWith("/auth/me")) return new Response(JSON.stringify({ id: 1, name: "ajay", totpEnabled: false }), { status: 200 });
    if (u.endsWith("/status")) return new Response(JSON.stringify({ alarms: { new: 0 } }), { status: 200 });
    if (u.endsWith("/rules")) return new Response(JSON.stringify({ rules: [], pending: false }), { status: 200 });
    return new Response("{}", { status: 200 });
  }));
  render(<App />);
  await screen.findByRole("heading", { level: 1 });
  const footers = document.querySelectorAll("footer");
  expect(footers).toHaveLength(1);
  expect(footers[0].closest("main, article, aside, nav, section")).toBeNull();
  window.history.pushState({}, "", "/");
});

test("the unreachable screen carries the footer too", () => {
  vi.stubGlobal("fetch", vi.fn(async () => Promise.reject(new Error("gone"))));
  render(<Unreachable />);
  expect(screen.getByRole("contentinfo").textContent).toBe(plainWords);
  expect(screen.getAllByRole("contentinfo")).toHaveLength(1);
});

// The settled rows wait one macrotask inside act so the answer's state
// update has landed before asserting (the way the 500 row does): the delay
// is the act flush, never a race on the clock.
const delay = (ms: number) => {
  const p = Promise.withResolvers<void>();
  setTimeout(p.resolve, ms);
  return p.promise;
};

// StrictMode's dev double mount runs the effect twice, and the first fetch
// is cleaned up before the second runs. When the stale first answer lands
// after the second, only the alive flag stops it overwriting the newer
// version with the older one. (A late answer after a real unmount is
// different: React 19.2 writes nothing to any console method for it, with or
// without the flag, so the row that "covered" that case could never fail and
// is gone — the flag's job is exactly the StrictMode overlap below.)
test("under StrictMode a stale late answer never overwrites the newer one", async () => {
  const answer = (version: string) =>
    new Response(JSON.stringify({ status: "ok", version }), { status: 200, headers: { "Content-Type": "application/json" } });
  const pending: Array<PromiseWithResolvers<Response>> = [];
  vi.stubGlobal("fetch", vi.fn(() => {
    const p = Promise.withResolvers<Response>();
    pending.push(p);
    return p.promise;
  }));
  render(
    <StrictMode>
      <Footer />
    </StrictMode>,
  );
  expect(pending).toHaveLength(2); // StrictMode ran the effect twice: two fetches
  await act(async () => {
    pending[1].resolve(answer("2.0.0"));
    await delay(10);
  });
  await act(async () => {
    pending[0].resolve(answer("1.0.0-stale"));
    await delay(10);
  });
  expect(screen.getByRole("contentinfo").textContent).toBe("Amberwall 2.0.0 · Free software under the AGPL · Source code");
});
