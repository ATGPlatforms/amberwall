import { fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import { ConfirmLink } from "./ConfirmLink";

// The download ConfirmLink starts is a detached anchor's .click() — so the
// spy sees exactly what a household's browser would navigate, while the
// link's own click (a dispatched event) never passes through the prototype
// and cannot self-capture. Assert what is started, never what is shown.
function downloadSpy() {
  const started: { href: string; download: string | null }[] = [];
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
    started.push({ href: this.getAttribute("href") ?? "", download: this.getAttribute("download") });
  });
  return started;
}

function mount(confirmVariant?: "danger" | "primary") {
  return render(
    <ConfirmLink
      href="/api/v1/versions/1/intent?reveal=1"
      download
      confirmVariant={confirmVariant}
      title="Save a copy of your settings?"
      body="This saves a copy of your settings, including your Wi-Fi passwords, and records that you did."
      confirmLabel="Save a copy"
      cancelLabel="Not now"
    >
      Save a copy
    </ConfirmLink>,
  );
}

test("the click cancels its default and asks; declining starts nothing", async () => {
  const started = downloadSpy();
  mount();
  expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  const link = screen.getByRole("link", { name: "Save a copy" });
  expect(link).toHaveAttribute("href", "/api/v1/versions/1/intent?reveal=1");
  // ALWAYS cancelled — the ask replaces the navigation, it never rides
  // beside one: false means the event's default was prevented.
  expect(fireEvent.click(link)).toBe(false);
  expect(await screen.findByRole("alertdialog")).toBeInTheDocument();
  expect(screen.getByText("This saves a copy of your settings, including your Wi-Fi passwords, and records that you did.")).toBeInTheDocument();
  expect(started).toHaveLength(0);
  await userEvent.click(screen.getByRole("button", { name: "Not now" }));
  expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  expect(started).toHaveLength(0);
});

test("confirming starts the download itself, carrying the href and the download attribute", async () => {
  const started = downloadSpy();
  mount();
  fireEvent.click(screen.getByRole("link", { name: "Save a copy" }));
  await userEvent.click(await screen.findByRole("button", { name: "Save a copy" }));
  expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  expect(started).toHaveLength(1);
  expect(started[0].href).toBe("/api/v1/versions/1/intent?reveal=1");
  // The attribute is what makes the browser save instead of navigate; the
  // bare form carries no filename, leaving the suggestion to the server.
  expect(started[0].download).toBe("");
});

// Ruling III (Wave B3 §6): a download discloses and destroys nothing, so its
// confirm confirms in PRIMARY — the danger button is the loudest element in
// the app, and its one signal is for actions that destroy or lower a guard.
// Rendered red for its first year, every download asked in danger.
test("a download's confirm confirms in primary when asked (Ruling III)", async () => {
  mount("primary");
  fireEvent.click(screen.getByRole("link", { name: "Save a copy" }));
  expect(await screen.findByRole("button", { name: "Save a copy" })).toHaveClass("aw-btn-primary");
  expect(screen.getByRole("button", { name: "Save a copy" })).not.toHaveClass("aw-btn-danger");
});

// ConfirmDialog's own default is danger, and ConfirmLink keeps it: a future
// ConfirmLink whose navigation DESTROYS something must not inherit the
// downloads' primary by accident.
test("a confirm link defaults to the danger confirm", async () => {
  mount();
  fireEvent.click(screen.getByRole("link", { name: "Save a copy" }));
  expect(await screen.findByRole("button", { name: "Save a copy" })).toHaveClass("aw-btn-danger");
});
