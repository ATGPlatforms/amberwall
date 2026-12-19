import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { api, openStream, type Alarm, type DNSSummary, type Status } from "../api";
import { Avatar } from "../components/Avatar";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { type IconName } from "../components/Icons";
import { LoadFailed } from "../components/LoadFailed";
import { OpenTakeoverCard, useOpenTakeover } from "../components/OpenTakeover";
import { Pill } from "../components/Pill";
import { Row } from "../components/Row";
import { Section } from "../components/Section";
import { Sparkline } from "../components/Sparkline";
import { Stat } from "../components/Stat";
import { errMsg } from "../errMsg";
import { alarmSubject, alarmTitle, fmtAgo, fmtBps, fmtCount, fmtUptime, usageTodayLine } from "../format";

// The sprite word for an alert row's avatar, from the mockup's icon set.
// An unknown alarm type is still an alarm: it gets the bell.
const alarmIcons: Record<string, IconName> = {
  wan_down: "wifi",
  device_offline: "devices",
  login_failure_burst: "shield",
};

export function Dashboard() {
  const [status, setStatus] = useState<Status | null>(null);
  const [alarms, setAlarms] = useState<Alarm[]>([]);
  const [dns, setDNS] = useState<DNSSummary | null>(null);
  const [err, setErr] = useState("");
  const history = useRef<number[]>([]);
  const [, bump] = useState(0);
  // loadStatus is the initial GET /status, reused by the mount effect and by
  // the "Try again" button on a failed first load — a load that fails must
  // not leave the screen stuck on "Loading…" for ever (B2). It is also the
  // ONLY read whose failure gates the screen: alarms and the DNS summary
  // feed cards and keep failing quietly, because a missing DNS summary must
  // not blank the whole dashboard.
  const loadStatus = () => api.status().then(setStatus).catch((ex) => setErr(errMsg(ex)));
  // The alarms read's failure (F11): the tile's "N new" comes from /status
  // and stays true, but "All quiet." under it would be the failed read
  // speaking — so the failure is a state, said below the tile, with a way
  // to try again. The tile is a link card, so nothing interactive renders
  // inside it; the slot lives in the tile's own Section.
  const [alarmsErr, setAlarmsErr] = useState("");
  const loadAlarms = () =>
    api.alarms("?state=new&limit=5")
      .then((a) => { setAlarms(a); setAlarmsErr(""); })
      .catch((ex) => setAlarmsErr(errMsg(ex)));
  useEffect(() => {
    loadStatus();
    loadAlarms();
    api.dnsSummary().then(setDNS).catch(() => {});
    const close = openStream({
      onStatus: (s) => {
        history.current = [...history.current.slice(-59), s.wan.rxBps + s.wan.txBps];
        bump((n) => n + 1);
        setStatus(s);
      },
      onAlarms: (a) => setAlarms((prev) => [a, ...prev.filter((x) => x.id !== a.id)].slice(0, 5)),
    });
    return close;
  }, []);
  const openTakeover = useOpenTakeover(!!status && !status.router.configured);
  if (!status) {
    if (err) return <LoadFailed message={err} onRetry={() => { setErr(""); loadStatus(); }} />;
    return <main aria-busy="true">Loading…</main>;
  }
  // Avatar and Pill speak the component library's tones; the WAN's third
  // state, which StatusDot calls "muted", is the same neutral word here.
  const wanTone = status.wan.state === "up" ? "ok" : status.wan.state === "down" ? "bad" : "neutral";
  const wanLabel = status.wan.state === "up" ? "connected" : status.wan.state === "down" ? "down" : "unknown";
  // The blocked tile's sentence (see the comment there). M is the devices
  // with at least one blocked lookup; the summary files the lookups of
  // addresses nobody owns under device 0 (Protect's "Addresses nobody owns"),
  // and that is not a device. Every count takes its singular, and the
  // sentence is whole in every case (bench 2026-09-27 finding 40g).
  const blockedDevices = dns ? dns.devices.filter((d) => d.deviceId !== 0 && d.blocked > 0).length : 0;
  const threats = status.threats.blockedLastDay;
  const count = (n: number, one: string, many: string) => `${fmtCount(n)} ${n === 1 ? one : many}`;
  let blockedTitle = "";
  if (dns && dns.blocked > 0) {
    blockedTitle = `${count(dns.blocked, "lookup", "lookups")} blocked in the last day`;
    if (blockedDevices > 0) blockedTitle += ` across ${count(blockedDevices, "device", "devices")}`;
    if (threats > 0) blockedTitle += `, and ${count(threats, "threat connection", "threat connections")}`;
  } else if (threats > 0) {
    blockedTitle = `${count(threats, "threat connection", "threat connections")} blocked in the last day`;
  }
  return (
    <main className="aw-grid">
      {/* The page's h1 is the shell's — the bar above names this screen
          (spec §4.1); the screen renders none of its own. The grid is the
          stack's wide cousin (§4.4): same 12px rhythm, and the column
          thresholds are measured ones that live in the sheet (spec §6)
          because they have moved twice against real content — this screen
          only swapped the class and owns no number. */}
      {!status.router.configured && (
        openTakeover !== null ? (
          <OpenTakeoverCard kind={openTakeover} />
        ) : (
          <Card>
            <Row title="No router connected" action={<Link to="/router" className="aw-link">Connect →</Link>} />
          </Card>
        )
      )}
      <Card>
        <Row
          hero
          avatar={<Avatar icon="globe" tone={wanTone} />}
          title="Internet"
          subtitle={<>↓ {fmtBps(status.wan.rxBps)} · ↑ {fmtBps(status.wan.txBps)}</>}
          action={<Pill tone={wanTone} label={wanLabel} />}
        />
        {/* The rolling 60-sample buffer is accumulated outside React by the SSE
            handler above and read here; bump is what re-renders. */}
        <Sparkline points={history.current} />
      </Card>
      {status.health && (
        <Card>
          <Row
            hero
            avatar={<Avatar icon="router" tone={status.router.reachable ? "ok" : "bad"} />}
            title="Router health"
            subtitle={
              <>
                CPU {status.health.cpu}% · {Math.round(status.health.memFree / 1048576)} MB free · up{" "}
                {fmtUptime(status.health.uptimeSeconds)}
                {status.health.temperature !== null && <> · {status.health.temperature}°C</>}
              </>
            }
            action={
              <Pill
                tone={status.router.reachable ? "ok" : "bad"}
                label={status.router.reachable ? "responding" : "unreachable"}
              />
            }
          />
          {/* The daemon's own worst problem (spec §11, P14): one sentence,
              the numbers behind it on the router page. */}
          {status.amberwall.problem && (
            <p className="muted"><Link to="/router">{status.amberwall.problem}</Link></p>
          )}
        </Card>
      )}
      {/* The whole tile is the tap target (Card as="a"), so nothing
          interactive may sit inside it. */}
      <Card as="a" href="/devices">
        <Stat
          label="Devices"
          value={`${status.devices.online} of ${status.devices.total} online`}
          bar={status.devices.total > 0 ? status.devices.online / status.devices.total : undefined}
          barTone="ok"
        />
      </Card>
      {/* Composition (spec §6): the heroes take one column each, Talking
          now spans two beside Recent alerts, and the blocked-lookups tile
          takes the full width — the desktop reads as the mockup's rows
          instead of tiling a vertical stack flat. */}
      {/* M3c (spec §13): who is using the internet right now, and the day
          so far. Every number is wire bytes as the router counted them (D3);
          the footer says both figures only when Amberwall's total and the
          router's disagree by more than ten percent (P16). */}
      <Section label="Talking now" span={2}>
        <Card>
          <ul className="aw-list">
            {status.usage.topTalkers.map((tk) => (
              <li key={tk.deviceId}>
                {/* The reviewer's ruling on finding 10: a pause here could
                    not show its state — /status carries no per-talker
                    paused flag and no default duration exists outside
                    PAUSE_CHOICES — so the row links to the device's page
                    instead: the whole row the tap target, chevron and all
                    (F14b). Pause lives on Devices (Task 8), whose list
                    carries `paused`. The row takes its accessible name from
                    its content — title and subtitle — so the rates a
                    sighted person reads are part of the name (WCAG 2.5.3;
                    a short aria-label omitting them is what axe flags). */}
                <Row
                  as="a"
                  href={`/devices/${tk.deviceId}`}
                  avatar={<Avatar icon="devices" />}
                  title={tk.name || "Unknown device"}
                  subtitle={<>↓ {fmtBps(tk.downBps)} · ↑ {fmtBps(tk.upBps)}</>}
                />
              </li>
            ))}
            {status.usage.topTalkers.length === 0 && <li className="muted">Nothing is talking right now.</li>}
          </ul>
          <p className="muted">{usageTodayLine(status.usage.today)}</p>
          <p className="muted">As counted by the router.</p>
        </Card>
      </Section>
      <Section label="Recent alerts">
        <Card as="a" href="/alerts">
          <p className="muted">{status.alarms.new} new</p>
          {/* D8 (finding 20): the row is a subject then the words that finish its
              sentence, from the same two helpers Alerts.tsx uses. Home used to
              fall back from payload.name straight to alarmTitle, so an alarm
              whose payload names no device — a login burst's from/via/count —
              read its whole sentence twice as the subject and the title, and
              said nowhere which address it came from. Subject and sentence
              share one line (one text flow, space between), exactly as on
              Alerts: splitting them across a title and a subtitle would drop
              the space the row reads with. */}
          <ul className="aw-list">
            {alarms.map((a) => (
              <li key={a.id}>
                <Row
                  avatar={<Avatar icon={alarmIcons[a.type] ?? "bell"} />}
                  title={
                    <>
                      <span>{alarmSubject(a.payload)}</span>{" "}
                      <span className="muted">{alarmTitle(a.type, a.payload)} · {fmtAgo(a.at)}</span>
                    </>
                  }
                />
              </li>
            ))}
            {alarms.length === 0 && alarmsErr === "" && <li className="muted">All quiet.</li>}
          </ul>
        </Card>
        {/* The tile's read failed (F11): the sentence and the retry live in
            the tile's own Section — inside the link card is invalid HTML. */}
        {alarmsErr !== "" && (
          <div className="stack">
            <p className="err" role="alert">{alarmsErr}</p>
            <Button variant="quiet" onClick={loadAlarms}>Try again</Button>
          </div>
        )}
      </Section>
      {/* One tile for both, because both answer the same question: what did
          the router stop today. "in the last day" is the rolling 24 hours
          spec §10 defines (decision 9), not the calendar day "today" would
          have a household reading it as. M is the devices with at least one
          blocked lookup, because the sentence says the blocking happened
          across them and the summary's table also lists devices that only
          looked things up (R22), and never device 0, the addresses nobody
          owns (blockedDevices above); and one of them is a device (decision 6).
          The sentence IS the tile (its link's accessible name — pinned by
          test), so the old "Blocked" header word folds into the verb the
          sentence already carries. Full width (span "all"): it closes the
          composition — one sentence, one row — until a later task gives it
          a neighbour to sit beside. */}
      {blockedTitle !== "" ? (
        <Card as="a" href="/protect" span="all">
          <Row avatar={<Avatar icon="shield" tone="bad" />} title={blockedTitle} />
        </Card>
      ) : null}
    </main>
  );
}
