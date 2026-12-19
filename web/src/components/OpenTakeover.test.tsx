import { act, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { vi } from "vitest";
import { OpenTakeoverCard, useOpenTakeover, type OpenTakeover } from "./OpenTakeover";

function Probe({ enabled }: { enabled: boolean }) {
  const kind = useOpenTakeover(enabled);
  return <p data-testid="kind">{kind ?? "none"}</p>;
}

function takeoverAnswer(state: string, status = 200): Response {
  return new Response(
    JSON.stringify({ active: true, state, step: "", messages: [], needsPassword: false }),
    { status },
  );
}

function tick(): Promise<void> {
  const { promise, resolve } = Promise.withResolvers<void>();
  setTimeout(resolve, 0);
  return promise;
}

// answered lets every promise the answer takes to reach the hook's state settle.
async function answered() {
  await act(async () => {
    await tick();
  });
}

test.each([
  ["preflight", "underway"],
  ["configured", "underway"],
  ["reviewed", "underway"],
  ["running", "underway"],
  ["failed", "unfinished"],
  ["restored", "unfinished"],
  ["done", "none"],
  ["abandoned", "none"],
  ["", "none"],
])("GET /takeover answering %j reads as %s", async (state, want) => {
  let asked = "";
  const fetchMock = vi.fn(async (url: RequestInfo | URL) => {
    asked = String(url);
    return takeoverAnswer(state);
  });
  vi.stubGlobal("fetch", fetchMock);
  render(<Probe enabled />);
  if (want === "none") {
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    await answered();
    expect(screen.getByTestId("kind")).toHaveTextContent("none");
  } else {
    expect(await screen.findByText(want)).toBeInTheDocument();
  }
  expect(fetchMock).toHaveBeenCalledTimes(1);
  expect(asked).toBe("/api/v1/takeover");
});

test("a 500 from GET /takeover is no set-up", async () => {
  const fetchMock = vi.fn(async () => takeoverAnswer("failed", 500));
  vi.stubGlobal("fetch", fetchMock);
  render(<Probe enabled />);
  await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
  await answered();
  expect(screen.getByTestId("kind")).toHaveTextContent("none");
});

test("a fetch that rejects is no set-up", async () => {
  const fetchMock = vi.fn(async () => {
    throw new TypeError("Load failed");
  });
  vi.stubGlobal("fetch", fetchMock);
  render(<Probe enabled />);
  await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
  await answered();
  expect(screen.getByTestId("kind")).toHaveTextContent("none");
});

test("disabled sends no /takeover request at all", async () => {
  const fetchMock = vi.fn(async () => takeoverAnswer("failed"));
  vi.stubGlobal("fetch", fetchMock);
  render(<Probe enabled={false} />);
  await answered();
  expect(screen.getByTestId("kind")).toHaveTextContent("none");
  expect(fetchMock).not.toHaveBeenCalled();
});

test.each<[OpenTakeover, string]>([
  ["underway", "A router set-up is under way"],
  ["unfinished", "Your router set-up did not finish"],
])("the %s card names the set-up and links to the wizard", async (kind, title) => {
  render(
    <MemoryRouter>
      <OpenTakeoverCard kind={kind} />
    </MemoryRouter>,
  );
  expect(await screen.findByText(title)).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Open it →" })).toHaveAttribute("href", "/takeover");
});
