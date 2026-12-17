import { fireEvent, render, screen } from "@testing-library/react";
import type { MouseEvent as ReactMouseEvent } from "react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { LinkAnchor } from "./LinkAnchor";

// Every linked surface in the app routes through this one anchor — the
// linked cards, the row links, and every screen after them. Its guard
// clause (modifier-clicks, middle-clicks, external and protocol-relative
// hrefs fall through to the browser) is what lets a household cmd-click a
// device tile to open it beside another; a simplification of that condition
// would break it with nothing to notice.

test("a plain click navigates in-app", () => {
  render(
    <MemoryRouter initialEntries={["/"]}>
      <Routes>
        <Route path="/" element={<LinkAnchor href="/devices/3">Kids iPad</LinkAnchor>} />
        <Route path="/devices/3" element={<p>On the device</p>} />
      </Routes>
    </MemoryRouter>,
  );
  fireEvent.click(screen.getByRole("link", { name: "Kids iPad" }));
  expect(screen.getByText("On the device")).toBeInTheDocument();
});

test("modifier and middle clicks are never intercepted — the browser keeps them", () => {
  // ctrl/cmd/shift/alt and middle are the browser's own gestures: open in
  // new tab, new window, and friends. The anchor must not preventDefault
  // them, and the SPA must not navigate.
  const variants = [
    { label: "ctrl", init: { ctrlKey: true } },
    { label: "cmd", init: { metaKey: true } },
    { label: "shift", init: { shiftKey: true } },
    { label: "alt", init: { altKey: true } },
    { label: "middle", init: { button: 1 } },
  ];
  for (const v of variants) {
    const events: ReactMouseEvent<HTMLAnchorElement>[] = [];
    const { unmount } = render(
      <MemoryRouter initialEntries={["/"]}>
        <Routes>
          <Route
            path="/"
            element={<LinkAnchor href="/devices/3" onClick={(e) => events.push(e)}>Kids iPad</LinkAnchor>}
          />
          <Route path="/devices/3" element={<p>On the device</p>} />
        </Routes>
      </MemoryRouter>,
    );
    fireEvent.click(screen.getByRole("link", { name: "Kids iPad" }), v.init);
    expect(events, `${v.label}: the handler ran`).toHaveLength(1);
    expect(events[0].defaultPrevented, `${v.label}: left to the browser`).toBe(false);
    expect(screen.queryByText("On the device"), `${v.label}: no in-app navigation`).toBeNull();
    unmount();
  }
});

test("external and protocol-relative hrefs are never intercepted", () => {
  for (const href of ["https://example.com", "//example.com"]) {
    const events: ReactMouseEvent<HTMLAnchorElement>[] = [];
    const { unmount } = render(
      <MemoryRouter initialEntries={["/"]}>
        <LinkAnchor href={href} onClick={(e) => events.push(e)}>Off site</LinkAnchor>
      </MemoryRouter>,
    );
    fireEvent.click(screen.getByRole("link", { name: "Off site" }));
    expect(events[0].defaultPrevented, href).toBe(false);
    // jsdom logs a navigation attempt for the un-prevented click; the
    // assertion is that the SPA did not treat it as its own route.
    expect(screen.queryByText("On the device")).toBeNull();
    unmount();
  }
});

test("a caller's preventDefault still stops the navigation", () => {
  render(
    <MemoryRouter initialEntries={["/"]}>
      <Routes>
        <Route
          path="/"
          element={
            <LinkAnchor href="/devices/3" onClick={(e) => e.preventDefault()}>Kids iPad</LinkAnchor>
          }
        />
        <Route path="/devices/3" element={<p>On the device</p>} />
      </Routes>
    </MemoryRouter>,
  );
  fireEvent.click(screen.getByRole("link", { name: "Kids iPad" }));
  expect(screen.queryByText("On the device")).toBeNull();
});
