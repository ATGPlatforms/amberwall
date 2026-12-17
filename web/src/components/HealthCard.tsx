import type { DaemonHealth } from "../api";
import { fmtAgo, fmtClock, fmtCount } from "../format";
import { StatusDot } from "./StatusDot";

type Tone = "ok" | "warn" | "muted";
type Row = { text: string; tone: Tone; word: string };

const word: Record<Tone, string> = { ok: "fine", warn: "needs a look", muted: "waiting" };
const fifteenMinutes = 15 * 60_000;
const zeroTime = (iso: string) => !iso || iso.startsWith("0001-01-01");
const dropped = (n: number) => (n > 0 ? `, ${fmtCount(n)} dropped` : "");

// healthRows turns the health block into one sentence per subsystem (M3c
// spec §13): a warn tone for anything spec §11 calls a problem, muted for a
// subsystem with nothing to say yet. Every row's dot has a word beside it.
export function healthRows(h: DaemonHealth): Row[] {
  const rows: Row[] = [];
  const lost = h.syslog ? h.syslog.droppedSource + h.syslog.droppedRate + h.syslog.droppedOversize : 0;
  if (h.syslog === null) {
    rows.push({ text: "Router log: switched off", tone: "muted", word: "off" });
  } else if (zeroTime(h.syslog.lastLineAt) && h.syslog.droppedGateway > 0) {
    // Docker Desktop hands every line over from its own address, which
    // Amberwall drops: the router's own address is the only one it trusts.
    rows.push({ text: `Router log: ${fmtCount(h.syslog.droppedGateway)} dropped from Docker's own address, not the router's`, tone: "warn", word: word.warn });
  } else if (zeroTime(h.syslog.lastLineAt)) {
    // Lines dropped before the first one Amberwall accepts count too.
    const tone: Tone = lost > 0 ? "warn" : "muted";
    rows.push({ text: lost > 0 ? `Router log: nothing accepted yet${dropped(lost)}` : "Router log: nothing received yet", tone, word: word[tone] });
  } else {
    const stale = Date.now() - new Date(h.syslog.lastLineAt).getTime() >= fifteenMinutes;
    const tone: Tone = stale || lost > 0 ? "warn" : "ok";
    rows.push({ text: `Router log: last line ${fmtAgo(h.syslog.lastLineAt)}${dropped(lost)}`, tone, word: word[tone] });
  }
  for (const [label, log] of [["Lookups", h.lookups], ["Blocked connections", h.blocked]] as const) {
    const tone: Tone = log.dropped > 0 ? "warn" : "ok";
    rows.push({ text: `${label}: ${fmtCount(log.dropped)} dropped`, tone, word: word[tone] });
  }
  // lastPollAt is zero until Amberwall's first poll since it started. The
  // server says when the last poll is stale, by its own clock, so a browser
  // whose clock is off can't make a fresh poll look stale; and the rows give
  // the poll's time of day, which that clock can't change either.
  const since = fmtClock(h.usage.lastPollAt);
  if (zeroTime(h.usage.lastPollAt)) {
    rows.push({ text: "Usage: not polled yet", tone: "muted", word: word.muted });
  } else if (h.usage.stale) {
    rows.push({ text: `Usage: not polled since ${since}`, tone: "warn", word: word.warn });
  } else {
    const bad = h.usage.dropped > 0 || h.usage.unreadable > 0;
    const tone: Tone = bad ? "warn" : "ok";
    const unreadable = h.usage.unreadable > 0
      ? `, ${fmtCount(h.usage.unreadable)} ${h.usage.unreadable === 1 ? "row" : "rows"} unreadable`
      : "";
    rows.push({ text: `Usage: ${fmtCount(h.usage.connections)} connections every ${h.usage.intervalSeconds} s${dropped(h.usage.dropped)}${unreadable}`, tone, word: word[tone] });
  }
  const failed = h.rollups.find((r) => r.lastError !== "");
  if (h.rollups.length === 0) {
    rows.push({ text: "Rollups: nothing to fold yet", tone: "muted", word: word.muted });
  } else if (failed) {
    rows.push({ text: `Rollups: ${failed.name} failed: ${failed.lastError}`, tone: "warn", word: word.warn });
  } else {
    // usage_1d folds once a local day, so its mark is by nature up to a day
    // behind — it never sets this clock; with nothing
    // else folded, marks is then empty, still reading "nothing to fold yet".
    const marks = h.rollups.filter((r) => r.name !== "usage_1d").map((r) => r.through)
      .filter((t) => !zeroTime(t)).map((t) => new Date(t).getTime()).filter((n) => !Number.isNaN(n));
    const oldest = marks.length > 0 ? new Date(Math.min(...marks)).toISOString() : "";
    rows.push(oldest
      ? { text: `Rollups: up to date through ${fmtClock(oldest)}`, tone: "ok", word: word.ok }
      : { text: "Rollups: nothing to fold yet", tone: "muted", word: word.muted });
  }
  const failing = h.lists.find((l) => l.failures > 0);
  if (h.lists.length === 0) {
    rows.push({ text: "Lists: none yet", tone: "muted", word: word.muted });
  } else if (zeroTime(h.usage.lastPollAt)) {
    // What the store says about the lists is from before Amberwall started.
    rows.push({ text: "Lists: not checked yet", tone: "muted", word: word.muted });
  } else if (failing) {
    rows.push({ text: `Lists: ${failing.list} has failed ${failing.failures} times since ${fmtClock(failing.failingSince)}`, tone: "warn", word: word.warn });
  } else if (h.usage.stale) {
    rows.push({ text: `Lists: no word from the router since ${since}`, tone: "warn", word: word.warn });
  } else {
    const complete = h.lists.filter((l) => l.present === l.wanted).length;
    const tone: Tone = complete === h.lists.length ? "ok" : "warn";
    rows.push({ text: complete === h.lists.length ? `Lists: all ${h.lists.length} complete` : `Lists: ${complete} of ${h.lists.length} complete`, tone, word: word[tone] });
  }
  if (h.feeds.total === 0) {
    rows.push({ text: "Feeds: none yet", tone: "muted", word: word.muted });
  } else if (h.feeds.failing.length > 0) {
    rows.push({ text: `Feeds: ${h.feeds.failing.join(", ")} failing`, tone: "warn", word: word.warn });
  } else {
    const tone: Tone = h.feeds.freshLastDay === h.feeds.total ? "ok" : "warn";
    rows.push({ text: `Feeds: ${h.feeds.freshLastDay} of ${h.feeds.total} fetched in the last day`, tone, word: word[tone] });
  }
  return rows;
}

// HealthCard is the router page's Health card: is Amberwall itself keeping up.
export function HealthCard({ health }: { health: DaemonHealth }) {
  return (
    <div className="card">
      <h2>Health</h2>
      <ul className="plain">
        {healthRows(health).map((r) => (
          <li key={r.text} className="row">
            <span>{r.text}</span>
            <StatusDot tone={r.tone} label={r.word} />
          </li>
        ))}
      </ul>
    </div>
  );
}
