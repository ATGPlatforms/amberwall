import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { StrictMode, useEffect, useRef, useState } from "react";
import { Link, MemoryRouter, Navigate, Route, Routes } from "react-router-dom";
import { useDialogTrap } from "./useDialogTrap";
import { useRouteFocus } from "./useRouteFocus";

// M5c (W4): where a route change puts the focus. A shell in miniature, built
// from the pieces the real one uses (App.tsx): the h1 the hook is handed;
// header links that stay mounted through a navigation (tabs); a menu whose
// panel closes in the same tap its link navigates, handing the focus back to
// its opener through useDialogTrap (the drawer); and a <main> per route (a
// screen), one of which takes the focus itself as it mounts. The real-browser
// pins are e2e/route-focus.spec.ts; these pin each rule's own term.

function Menu({ onClose }: { onClose: () => void }) {
  const panel = useRef<HTMLDivElement>(null);
  useDialogTrap(panel, onClose, true);
  return (
    <div ref={panel} role="dialog" aria-label="Menu" tabIndex={-1}>
      <Link to="/b" onClick={onClose}>Page B</Link>
    </div>
  );
}

function ClaimsOnMount() {
  const ref = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    ref.current?.focus();
  }, []);
  return <main><h2 ref={ref} tabIndex={-1}>Its own step</h2></main>;
}

// Takes the focus a moment after it mounts, once its first read has landed,
// as the take-over's StepHeading does: after the shell's effects have run.
function ClaimsOnceRead() {
  const ref = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    void Promise.resolve().then(() => ref.current?.focus());
  }, []);
  return <main><h2 ref={ref} tabIndex={-1}>Read, then claimed</h2></main>;
}

function Shell() {
  const title = useRef<HTMLHeadingElement>(null);
  useRouteFocus(title);
  const [open, setOpen] = useState(false);
  return (
    <>
      <header>
        <button type="button" onClick={() => setOpen(true)}>Open menu</button>
        <h1 ref={title} tabIndex={-1}>Page name</h1>
        <nav>
          <Link to="/b">Tab B</Link>
          <Link to="/b#people">People</Link>
          <Link to="/b#own">Own</Link>
          <Link to="/b#nowhere">Nowhere</Link>
          <Link to="/b#plain">Plain</Link>
          <Link to="/b#%E0%A4%A">Malformed</Link>
          <Link to="/claims">Claims</Link>
          <Link to="/later">Later</Link>
        </nav>
      </header>
      <Routes>
        <Route path="/" element={<Navigate to="/a" replace />} />
        <Route
          path="/a"
          element={
            <main>
              <Link to="/b">Leave for B</Link>
              <Link to="/a#details">Details</Link>
              <section id="details"><h2>Details</h2></section>
            </main>
          }
        />
        <Route
          path="/b"
          element={
            <main>
              <section id="people"><h2>People</h2></section>
              <section id="own"><h2 tabIndex={0}>Its own stop</h2></section>
              <p id="plain">A paragraph with no heading of its own.</p>
            </main>
          }
        />
        <Route path="/claims" element={<ClaimsOnMount />} />
        <Route path="/later" element={<ClaimsOnceRead />} />
      </Routes>
      {open && <Menu onClose={() => setOpen(false)} />}
    </>
  );
}

// useTransitions: undefined is BrowserRouter's own way (the navigation is a
// transition, committed after the menu's close); false commits both in one.
function show(at: string, useTransitions?: boolean) {
  render(<MemoryRouter initialEntries={[at]} useTransitions={useTransitions}><Shell /></MemoryRouter>);
}

const pageName = () => screen.getByRole("heading", { level: 1, name: "Page name" });

// The hook runs in a passive effect: flush, then assert once, by identity.
async function settled() {
  await act(async () => {});
}

test("the arrival moves nothing: the shell's first location is not a route change", async () => {
  show("/a");
  await settled();
  expect(document.activeElement).toBe(document.body);
});

test("under StrictMode, which runs the shell's first effects twice (main.tsx), the arrival still moves nothing", async () => {
  render(<StrictMode><MemoryRouter initialEntries={["/a"]}><Shell /></MemoryRouter></StrictMode>);
  await settled();
  expect(document.activeElement).toBe(document.body);
});

test("a redirect on arrival moves nothing (/ to /dashboard is how the installed app starts)", async () => {
  show("/");
  await screen.findByRole("heading", { name: "Details" });
  await settled();
  expect(document.activeElement).toBe(document.body);
});

test("a hash that cannot be decoded, on arrival, blanks nothing", async () => {
  show("/b#%E0%A4%A");
  expect(await screen.findByRole("heading", { name: "People" })).toBeInTheDocument();
  await settled();
  expect(pageName()).toBeInTheDocument();
});

test("a link that leaves the page lands the focus on the page's name, never on <body>", async () => {
  show("/a");
  await userEvent.click(screen.getByRole("link", { name: "Leave for B" }));
  await screen.findByRole("heading", { name: "People" });
  await settled();
  expect(document.activeElement).toBe(pageName());
});

test("a link that stays mounted (a tab) hands the focus on to the page's name", async () => {
  show("/a");
  await userEvent.click(screen.getByRole("link", { name: "Tab B" }));
  await screen.findByRole("heading", { name: "People" });
  await settled();
  expect(document.activeElement).toBe(pageName());
});

test("a hash that names a section lands the focus on the section's heading, made focusable", async () => {
  show("/a");
  await userEvent.click(screen.getByRole("link", { name: "People" }));
  const people = await screen.findByRole("heading", { name: "People" });
  await settled();
  expect(document.activeElement).toBe(people);
  expect(people).toHaveAttribute("tabindex", "-1");
});

test("a section heading already in the tab order keeps its place in it", async () => {
  show("/a");
  await userEvent.click(screen.getByRole("link", { name: "Own" }));
  const own = await screen.findByRole("heading", { name: "Its own stop" });
  await settled();
  expect(document.activeElement).toBe(own);
  expect(own).toHaveAttribute("tabindex", "0");
});

test("a hash link inside the page hands the focus on from the link to the section's heading", async () => {
  show("/a");
  await userEvent.click(screen.getByRole("link", { name: "Details" }));
  await settled();
  expect(document.activeElement).toBe(screen.getByRole("heading", { name: "Details" }));
});

test.each([
  ["names nothing on the page", "Nowhere"],
  ["names something with no heading", "Plain"],
  ["cannot be decoded", "Malformed"],
])("a hash that %s lands the focus on the page's name", async (_what, link) => {
  show("/a");
  await userEvent.click(screen.getByRole("link", { name: link }));
  await screen.findByRole("heading", { name: "People" });
  await settled();
  expect(document.activeElement).toBe(pageName());
});

test("a screen that takes the focus as it mounts keeps it", async () => {
  show("/a");
  await userEvent.click(screen.getByRole("link", { name: "Claims" }));
  const own = await screen.findByRole("heading", { name: "Its own step" });
  await settled();
  expect(document.activeElement).toBe(own);
});

test("a screen that takes the focus once its first read lands keeps it: the page's name never waits", async () => {
  show("/a");
  await userEvent.click(screen.getByRole("link", { name: "Later" }));
  const own = await screen.findByRole("heading", { name: "Read, then claimed" });
  // Long enough for a focus that waited for a timer to land on top.
  await act(() => new Promise<void>((resolve) => setTimeout(resolve, 100)));
  expect(document.activeElement).toBe(own);
});

test("the page it is on, tapped again (a replace), moves the focus again", async () => {
  show("/a");
  await userEvent.click(screen.getByRole("link", { name: "People" }));
  const people = await screen.findByRole("heading", { name: "People" });
  await settled();
  // The tap focuses the link first, as a real one does; the same location
  // again is a replace, and it still lands on the section.
  await userEvent.click(screen.getByRole("link", { name: "People" }));
  await settled();
  expect(document.activeElement).toBe(people);
});

test.each([
  ["in a commit of its own, as BrowserRouter makes it", undefined],
  ["in the same commit as the menu's close", false],
])("a menu link lands the focus on the page's name, not back on the opener: the navigation %s", async (_when, useTransitions) => {
  show("/a", useTransitions);
  await userEvent.click(screen.getByRole("button", { name: "Open menu" }));
  await userEvent.click(within(screen.getByRole("dialog", { name: "Menu" })).getByRole("link", { name: "Page B" }));
  await screen.findByRole("heading", { name: "People" });
  await settled();
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(document.activeElement).toBe(pageName());
});
