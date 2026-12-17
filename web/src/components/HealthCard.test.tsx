import { render, screen } from "@testing-library/react";
import { HealthCard } from "./HealthCard";
import type { DaemonHealth } from "../api";

const fine: DaemonHealth = {
  syslog: { accepted: 1200, droppedSource: 0, droppedRate: 0, droppedOversize: 0, droppedGateway: 0, lastLineAt: new Date(Date.now() - 3000).toISOString() },
  lookups: { buffered: 2, dropped: 0 },
  blocked: { buffered: 0, dropped: 0 },
  usage: { buffered: 12, dropped: 0, connections: 312, unreadable: 0, intervalSeconds: 10, lastPollAt: new Date().toISOString(), stale: false },
  rollups: [
    { name: "usage_1h", through: "2026-09-10T14:00:00Z", lastError: "" },
    { name: "usage_1d", through: "2026-09-09T18:30:00Z", lastError: "" },
    { name: "dns_1h", through: "2026-09-10T14:00:00Z", lastError: "" },
  ],
  feeds: { total: 8, freshLastDay: 8, failing: [] },
  lists: [
    { menu: "/ip/firewall/address-list", list: "aw-threat-feodo", wanted: 5, present: 5, lastOk: new Date().toISOString(), failures: 0, failingSince: "0001-01-01T00:00:00Z", error: "" },
    { menu: "/ip/firewall/address-list", list: "aw-doh-resolvers", wanted: 2014, present: 2014, lastOk: new Date().toISOString(), failures: 0, failingSince: "0001-01-01T00:00:00Z", error: "" },
  ],
  problem: "",
};

test("every row reads as a sentence with a word beside its dot when all is well", () => {
  render(<HealthCard health={fine} />);
  const rows = screen.getAllByRole("listitem").map((li) => li.textContent);
  expect(rows).toEqual([
    "Router log: last line just nowfine",
    "Lookups: 0 droppedfine",
    "Blocked connections: 0 droppedfine",
    "Usage: 312 connections every 10 sfine",
    "Rollups: up to date through " + new Date("2026-09-10T14:00:00Z").toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" }) + "fine",
    "Lists: all 2 completefine",
    "Feeds: 8 of 8 fetched in the last dayfine",
  ]);
});

test("each problem gets its own words and the warning word", () => {
  const trouble: DaemonHealth = {
    ...fine,
    syslog: { ...fine.syslog!, droppedRate: 40, lastLineAt: new Date(Date.now() - 20 * 60_000).toISOString() },
    lookups: { buffered: 0, dropped: 15 },
    usage: { ...fine.usage, dropped: 3 },
    rollups: [{ name: "usage_1h", through: "2026-09-10T14:00:00Z", lastError: "no such table: usage_1h" }],
    feeds: { total: 8, freshLastDay: 6, failing: ["feodo", "dshield"] },
    lists: [{ ...fine.lists[0], failures: 3, failingSince: "2026-09-10T12:10:00Z", error: "the router could not be reached" }],
  };
  render(<HealthCard health={trouble} />);
  const rows = screen.getAllByRole("listitem").map((li) => li.textContent);
  expect(rows[0]).toBe("Router log: last line 20 min ago, 40 droppedneeds a look");
  expect(rows[1]).toBe("Lookups: 15 droppedneeds a look");
  expect(rows[3]).toBe("Usage: 312 connections every 10 s, 3 droppedneeds a look");
  expect(rows[4]).toBe("Rollups: usage_1h failed: no such table: usage_1hneeds a look");
  expect(rows[5]).toBe("Lists: aw-threat-feodo has failed 3 times since " +
    new Date("2026-09-10T12:10:00Z").toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" }) + "needs a look");
  expect(rows[6]).toBe("Feeds: feodo, dshield failingneeds a look");
});

test("lines dropped from Docker's own address, with none accepted, are a warning", () => {
  const docker: DaemonHealth = {
    ...fine,
    syslog: { accepted: 0, droppedSource: 17, droppedRate: 0, droppedOversize: 0, droppedGateway: 17, lastLineAt: "0001-01-01T00:00:00Z" },
  };
  const { unmount } = render(<HealthCard health={docker} />);
  expect(screen.getAllByRole("listitem")[0].textContent).toBe("Router log: 17 dropped from Docker's own address, not the router'sneeds a look");
  unmount();
  // Nothing dropped from there: still waiting for a first line.
  const { unmount: unmountQuiet } = render(<HealthCard health={{ ...docker, syslog: { ...docker.syslog!, droppedSource: 0, droppedGateway: 0 } }} />);
  expect(screen.getAllByRole("listitem")[0].textContent).toBe("Router log: nothing received yetwaiting");
  unmountQuiet();
  // Once the router's own lines arrive, the row is the usual one.
  render(<HealthCard health={{ ...docker, syslog: { ...docker.syslog!, accepted: 40, lastLineAt: new Date(Date.now() - 3000).toISOString() } }} />);
  expect(screen.getAllByRole("listitem")[0].textContent).toBe("Router log: last line just now, 17 droppedneeds a look");
});

test("unreadable rows turn the usage row amber", () => {
  const { unmount } = render(<HealthCard health={{ ...fine, usage: { ...fine.usage, unreadable: 4 } }} />);
  let rows = screen.getAllByRole("listitem").map((li) => li.textContent);
  expect(rows[3]).toBe("Usage: 312 connections every 10 s, 4 rows unreadableneeds a look");
  unmount();
  render(<HealthCard health={{ ...fine, usage: { ...fine.usage, unreadable: 1 } }} />);
  rows = screen.getAllByRole("listitem").map((li) => li.textContent);
  expect(rows[3]).toBe("Usage: 312 connections every 10 s, 1 row unreadableneeds a look");
});

test("the oldest rollup mark is the earliest instant, not the earliest string", () => {
  // dns_1h's mark carries the household's offset (+05:30) while usage_1h's
  // carries Z: 18:30Z is before 20:00Z, which a string sort picks wrong.
  // usage_1d is excluded below regardless, so it no longer needs to be here.
  render(<HealthCard health={{ ...fine, rollups: [
    { name: "usage_1h", through: "2026-09-09T20:00:00Z", lastError: "" },
    { name: "dns_1h", through: "2026-09-10T00:00:00+05:30", lastError: "" },
  ] }} />);
  const rows = screen.getAllByRole("listitem").map((li) => li.textContent);
  expect(rows[4]).toBe("Rollups: up to date through " +
    new Date("2026-09-09T18:30:00Z").toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" }) + "fine");
});

// Six minutes into a router reset, the last poll's numbers are not news: the
// rows say since when Amberwall has not polled the router, as the Lost contact
// alarm does two minutes after the last poll. The server says when the last
// poll is stale.
test("a poll the server calls stale: the usage and lists rows say since when, as a time of day", () => {
  const sixMinutesAgo = new Date(Date.now() - 6 * 60_000).toISOString();
  const since = new Date(sixMinutesAgo).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
  const { unmount } = render(<HealthCard health={{ ...fine, usage: { ...fine.usage, connections: 8, lastPollAt: sixMinutesAgo, stale: true } }} />);
  let rows = screen.getAllByRole("listitem").map((li) => li.textContent);
  expect(rows[3]).toBe(`Usage: not polled since ${since}needs a look`);
  expect(rows[5]).toBe(`Lists: no word from the router since ${since}needs a look`);
  unmount();
  // A list that is failing says so, with or without the router.
  const failing = { ...fine.lists[0], failures: 3, failingSince: "2026-09-10T12:10:00Z", error: "the router could not be reached" };
  const { unmount: unmountFailing } = render(<HealthCard health={{ ...fine, usage: { ...fine.usage, lastPollAt: sixMinutesAgo, stale: true }, lists: [failing] }} />);
  rows = screen.getAllByRole("listitem").map((li) => li.textContent);
  expect(rows[5]).toBe("Lists: aw-threat-feodo has failed 3 times since " +
    new Date("2026-09-10T12:10:00Z").toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" }) + "needs a look");
  unmountFailing();
  // This browser's clock decides nothing: a poll that looks six minutes old
  // here, but that the server calls fresh, is still news.
  render(<HealthCard health={{ ...fine, usage: { ...fine.usage, lastPollAt: sixMinutesAgo, stale: false } }} />);
  rows = screen.getAllByRole("listitem").map((li) => li.textContent);
  expect(rows[3]).toBe("Usage: 312 connections every 10 sfine");
  expect(rows[5]).toBe("Lists: all 2 completefine");
});

test("until Amberwall's first poll since it started, the usage and lists rows wait, with no time from before", () => {
  const justStarted: DaemonHealth = {
    ...fine,
    usage: { buffered: 0, dropped: 0, connections: 0, unreadable: 0, intervalSeconds: 0, lastPollAt: "0001-01-01T00:00:00Z", stale: false },
    // The lists as Amberwall last saw them, before it restarted.
    lists: [{ ...fine.lists[0], failures: 3, failingSince: "2026-09-10T12:10:00Z", error: "the router could not be reached" }, fine.lists[1]],
  };
  render(<HealthCard health={justStarted} />);
  const rows = screen.getAllByRole("listitem").map((li) => li.textContent);
  expect(rows[3]).toBe("Usage: not polled yetwaiting");
  expect(rows[5]).toBe("Lists: not checked yetwaiting");
});

test("lines dropped before the first one Amberwall accepts are counted, and need a look", () => {
  render(<HealthCard health={{ ...fine, syslog: { accepted: 0, droppedSource: 5, droppedRate: 0, droppedOversize: 2, droppedGateway: 0, lastLineAt: "0001-01-01T00:00:00Z" } }} />);
  expect(screen.getAllByRole("listitem")[0].textContent).toBe("Router log: nothing accepted yet, 7 droppedneeds a look");
});

test("a subsystem with nothing to say yet is waiting, and a receiver that is off says so", () => {
  const quiet: DaemonHealth = {
    ...fine, syslog: null,
    rollups: [], feeds: { total: 0, freshLastDay: 0, failing: [] }, lists: [],
    usage: { buffered: 0, dropped: 0, connections: 0, unreadable: 0, intervalSeconds: 0, lastPollAt: "0001-01-01T00:00:00Z", stale: false },
  };
  render(<HealthCard health={quiet} />);
  const rows = screen.getAllByRole("listitem").map((li) => li.textContent);
  expect(rows[0]).toBe("Router log: switched offoff");
  expect(rows[3]).toBe("Usage: not polled yetwaiting");
  expect(rows[4]).toBe("Rollups: nothing to fold yetwaiting");
  expect(rows[5]).toBe("Lists: none yetwaiting");
  expect(rows[6]).toBe("Feeds: none yetwaiting");
});

// M3d gap: the day job's mark must never drag the row
// behind the hour jobs', and alone it still reads "nothing to fold yet".
test("the Rollups row ignores the day job's own mark", () => {
  const { unmount } = render(<HealthCard health={{ ...fine, rollups: [
    { name: "usage_1h", through: "2026-09-10T14:00:00Z", lastError: "" },
    { name: "dns_1h", through: "2026-09-10T14:00:00Z", lastError: "" },
    { name: "usage_1d", through: "2026-09-09T00:00:00Z", lastError: "" },
  ] }} />);
  expect(screen.getAllByRole("listitem").map((li) => li.textContent)[4]).toBe("Rollups: up to date through " +
    new Date("2026-09-10T14:00:00Z").toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" }) + "fine");
  unmount();
  render(<HealthCard health={{ ...fine, rollups: [
    { name: "usage_1d", through: "2026-09-09T18:30:00Z", lastError: "" },
  ] }} />);
  expect(screen.getAllByRole("listitem").map((li) => li.textContent)[4]).toBe("Rollups: nothing to fold yetwaiting");
});
