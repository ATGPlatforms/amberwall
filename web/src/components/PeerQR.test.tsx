import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import * as QRCode from "qrcode";
import { vi } from "vitest";
import { PeerQR } from "./PeerQR";

// The namespace is not spyable in ESM, so the module is wrapped once here:
// every call forwards to the real library unless a test overrides it with
// mockReturnValueOnce (fix wave, finding 7c). PeerQR imports the DEFAULT
// export, so the mocked toDataURL has to sit on both paths or the mock
// never reaches the component.
vi.mock("qrcode", async (importOriginal) => {
  const actual = await importOriginal<typeof import("qrcode")>();
  const toDataURL = vi.fn(actual.toDataURL);
  // For the CJS interop the default export IS the module's exports, so both
  // paths carry the same mock.
  const both = { ...actual, toDataURL };
  return { ...both, toDataURL, default: both };
});

// A stand-in for the config text internal/vpnkeys.ClientConfig builds: the
// component takes the text as a prop and never learns where it came from,
// which is the point — the response that carried it is the only network call
// there will ever be.
const CONFIG = [
  "[Interface]",
  "PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
  "Address    = 10.44.0.2/32",
  "DNS        = 10.44.0.1",
  "",
  "[Peer]",
  "PublicKey           = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
  "Endpoint            = abc123.sn.mynetname.net:13231",
  "AllowedIPs          = 0.0.0.0/0",
  "PersistentKeepalive = 25",
].join("\n");

// getByText compares the expected string against the element's
// whitespace-collapsed text, so the multiline config is matched in its
// collapsed form.
const CONFIG_FLAT = CONFIG.replace(/\s+/g, " ");

// The QR is drawn from the config text in this browser, and nothing is
// fetched — the private key inside the text must never leave the page.
test("renders the QR from the config text alone, without fetching", async () => {
  const fetchSpy = vi.fn();
  vi.stubGlobal("fetch", fetchSpy);
  render(<PeerQR config={CONFIG} deviceName="Ada's phone" onClose={() => {}} />);
  const img = await screen.findByRole("img");
  expect(img).toHaveAttribute("src", await QRCode.toDataURL(CONFIG, { width: 512, margin: 2 }));
  expect(screen.getByText(CONFIG_FLAT)).toBeInTheDocument();
  expect(fetchSpy).not.toHaveBeenCalled();
});

// The panel's warning is the promise the screen has to keep, and closing is
// the panel's own button and nothing else: a panel lost to Escape or a
// mis-click costs the household that device's access for good.
test("says this is the only time the configuration is shown, and closes only through I've scanned it", async () => {
  const onClose = vi.fn();
  render(<PeerQR config={CONFIG} deviceName="Ada's phone" onClose={onClose} />);
  expect(screen.getByRole("heading", { name: "Scan this with the WireGuard app" })).toBeInTheDocument();
  expect(
    screen.getByText(
      "This is the only time this configuration is shown. If you close it before scanning, remove the device and add it again.",
    ),
  ).toBeInTheDocument();
  // The config's text itself is on the page beside the code.
  expect(screen.getByText(CONFIG_FLAT)).toBeInTheDocument();
  await userEvent.keyboard("{Escape}");
  expect(onClose).not.toHaveBeenCalled();
  await userEvent.click(document.body);
  expect(onClose).not.toHaveBeenCalled();
  await userEvent.click(screen.getByRole("button", { name: "I've scanned it" }));
  expect(onClose).toHaveBeenCalledTimes(1);
});

// Replace mints a fresh config while the panel is still openable for the old
// one's successor; a code that froze on the first config it saw would put a
// dead private key in front of the household.
test("redraws when a different config arrives", async () => {
  vi.stubGlobal("fetch", vi.fn());
  const second = CONFIG.replace("AAAAAAAAAA", "CCCCCCCCCC");
  const secondExpected = await QRCode.toDataURL(second, { width: 512, margin: 2 });
  const { rerender } = render(<PeerQR config={CONFIG} deviceName="Ada's phone" onClose={() => {}} />);
  rerender(<PeerQR config={second} deviceName="Ada's phone" onClose={() => {}} />);
  await waitFor(() => expect(screen.getByRole("img")).toHaveAttribute("src", secondExpected));
});

// F6: the warning is the sentence the household must read BEFORE the moment
// it describes. It precedes the code in document order — a screen reader
// meets it first, and a phone shows it above the fold instead of under it in
// a block that scrolled sideways.
test("the only-time warning sits above the QR image, not below it", async () => {
  render(<PeerQR config={CONFIG} deviceName="Ada's phone" onClose={() => {}} />);
  const warning = await screen.findByText(
    "This is the only time this configuration is shown. If you close it before scanning, remove the device and add it again.",
  );
  const img = await screen.findByRole("img", { name: "WireGuard configuration QR code" });
  // Document order, not pixel position: the image FOLLOWS the warning.
  expect(warning.compareDocumentPosition(img) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
});

// The Replace hand-off (Task 10): the screen opts the panel in to taking
// focus on its heading, so a screen reader announces the new shown-once code
// instead of leaving focus on the button that asked for it. The heading is
// inert — tabIndex -1 and no handler — so the announcement cannot act.
test("focusHeading lands on the panel's heading, an element that cannot act", async () => {
  render(<PeerQR config={CONFIG} deviceName="Ada's phone" onClose={() => {}} focusHeading />);
  const heading = await screen.findByRole("heading", { name: "Scan this with the WireGuard app" });
  await waitFor(() => expect(document.activeElement).toBe(heading));
  expect(heading).toHaveAttribute("tabindex", "-1");
});

// Without the opt-in the panel takes nothing: the standalone panel's
// long-standing no-auto-focus contract is unchanged.
test("without focusHeading the panel takes no focus", async () => {
  render(<PeerQR config={CONFIG} deviceName="Ada's phone" onClose={() => {}} />);
  const heading = await screen.findByRole("heading", { name: "Scan this with the WireGuard app" });
  expect(document.activeElement).not.toBe(heading);
});

// Fix round 1: the panel is one screen-level slot, and before this line
// nothing on it said whose code was showing — a second mint replacing an
// earlier panel would have been indistinguishable from the first device's
// code, to a sighted household and a screen reader alike.
test("names the device whose code this is", async () => {
  render(<PeerQR config={CONFIG} deviceName="Ada's phone" onClose={() => {}} />);
  expect(await screen.findByText("This is the code for Ada's phone.")).toBeInTheDocument();
});

// Fix wave, finding 7 (c): qrcode rejects if the payload exceeds its
// capacity. The panel degrades on purpose — no code, and the config's text
// below is still the whole truth — but the rejection must be handled, not
// left to surface as an unhandled rejection in the console.
test("a config the QR library refuses leaves the text and no unhandled rejection", async () => {
  // A promise beyond QR capacity rejects. The observable contract is that
  // the component's chain carries a rejection handler — without one, the
  // rejection lands in the console as unhandled. The recording thenable
  // passes through on exactly that: every link of the chain is itself a
  // recorder, so a `.catch` on the derived promise is seen too.
  const calls: Array<{ onFulfilled?: unknown; onRejected?: unknown }> = [];
  const makeRecording = (): Promise<string> => {
    const link = {
      then: (onFulfilled?: unknown, onRejected?: unknown): Promise<string> => {
        calls.push({ onFulfilled, onRejected });
        return makeRecording();
      },
      // Promise.prototype.catch is this.then(undefined, onRejected); each
      // link carries the same, so a `.catch` on the derived promise is
      // recorded too.
      catch: (onRejected?: unknown): Promise<string> => link.then(undefined, onRejected),
      finally: (onFinally?: unknown): Promise<string> => link.then(onFinally, onFinally),
    };
    // A stand-in for the library's own promise: one unchecked cast, with a
    // reason — the compiler cannot know a plain thenable stands for it here.
    return link as unknown as Promise<string>;
  };
  vi.mocked(QRCode.toDataURL).mockImplementationOnce(() => makeRecording());
  render(<PeerQR config={CONFIG} deviceName="Ada's phone" onClose={() => {}} />);
  expect(await screen.findByText(CONFIG_FLAT)).toBeInTheDocument();
  expect(screen.queryByRole("img")).not.toBeInTheDocument();
  expect(calls.some((c) => typeof c.onRejected === "function")).toBe(true);
});
