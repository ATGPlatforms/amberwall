import { Fragment, useEffect, useRef, useState } from "react";
import {
  api, openStream,
  type AdlistView, type CacheView, type DNSQuery, type DNSSummary, type DomainView, type ListState,
  type ProtectPatch, type ProtectView, type ThreatFeedView, type UpstreamPatch,
} from "../api";
import { errMsg } from "../errMsg";
import { fmtAgo, fmtCount } from "../format";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { FocusOnMount } from "../components/FocusOnMount";
import { LookupRows } from "../components/LookupRows";
import { PendingBanner, usePendingCount } from "../components/PendingBanner";
import { Row } from "../components/Row";
import { StatusDot } from "../components/StatusDot";

// Quad9's two plain addresses, the ones its encrypted choice starts from.
const QUAD9_PLAIN = ["9.9.9.9", "149.112.112.112"];

// The six choices the "Where lookups go" card offers: plain lookups to Quad9,
// which Amberwall sets up (launch-safety spec T10), then the five spec §11
// lists, in its order. The label is what a household reads; the rest is what
// the intent stores. A choice with servers of its own is known by them too,
// exactly, so plain to Quad9 needs no schema of its own.
const UPSTREAM_CHOICES: { id: string; label: string; mode: string; provider: string; servers?: string[] }[] = [
  { id: "quad9-plain", label: "Plain, to Quad9", mode: "plain", provider: "", servers: QUAD9_PLAIN },
  { id: "quad9", label: "Encrypted, to Quad9", mode: "doh", provider: "quad9" },
  { id: "cloudflare", label: "Encrypted, to Cloudflare", mode: "doh", provider: "cloudflare" },
  { id: "mullvad", label: "Encrypted, to Mullvad", mode: "doh", provider: "mullvad" },
  { id: "custom", label: "Encrypted, to an address I give", mode: "doh", provider: "custom" },
  { id: "plain", label: "Plain, to servers I give", mode: "plain", provider: "" },
];

// 64 MiB, the same number internal/feeds calls WarnKiB.
const WARN_KIB = 65536;

// searchDelay is how long the search box waits for the typing to stop. Every
// keystroke is a LIKE '%…%' scan over the whole log on router-class hardware,
// so "facebook" must be one search rather than eight. Only the search box is
// debounced: the two selects fire once per choice and should feel immediate.
const SEARCH_DELAY = 300;

// D11/P6: the router's own counters move while the screen is open, and a
// minute is the counters poller's own cadence. Only the numbers are re-read;
// see the merge in the effect that runs on this clock.
const COUNTS_EVERY = 60_000;

// D17: the two names the router refuses while "Send every lookup through the
// router" is on (internal/intent's privateRelayNames, which render/dns.go
// writes through DNS.PrivateRelayRows). A household that allowed one of them
// has taken that refusal back, and the sentence under the switch must not
// claim the router turned Private Relay off.
const PRIVATE_RELAY_NAMES = ["mask.icloud.com", "mask-h2.icloud.com"];

// mb is what the closing sentence says: KiB rounded to the nearest MB, the
// same arithmetic reconcile's review line does.
const mb = (kib: number) => Math.round(kib / 1024);

// dayWord is the retention dialog's count in the household's words — "1 day"
// never "1 days", and both numbers of a shortening carry it so a fat-finger
// is visible at a glance (Task 9 fix round 2).
const dayWord = (n: number) => `${n} day${n === 1 ? "" : "s"}`;

// listCount is "about N names" until a fetch has landed, then "N names"
// (spec §4: the catalogue's rough size stands in and the copy says "about").
// Both numbers come off the row: the catalogue lives in Go and this screen
// does not keep a second copy of it.
function listCount(a: AdlistView): string {
  // A custom list has no catalogue size, so before its first fetch there is
  // no number to print at all — never "about 0 names".
  if (a.hostEntries === 0 && a.roughEntries === 0) return "size unknown until it is fetched";
  return a.hostEntries > 0 ? `${fmtCount(a.hostEntries)} names` : `about ${fmtCount(a.roughEntries)} names`;
}

// fetchState is spec §12's sentences about a list's own copy. The two whens
// are two different timestamps: lastOk is when a fetch last succeeded (which
// is what the copy on disk is), lastFetch is when one was last tried.
//
// The error is read FIRST, because a list that has failed every attempt since
// it was added has both a zero lastOk and a reason to show: SetError writes
// last_fetch and the error and deliberately leaves last_ok alone. Testing
// "never fetched" first would have swallowed the one sentence §12's fourth
// bullet is about — the custom address that is not a list.
function fetchState(a: AdlistView): string {
  const never = a.lastOk.startsWith("0001-01-01");
  if (a.error !== "") {
    return never
      ? `Not fetched yet. Failing since ${fmtAgo(a.lastFetch)}: ${a.error}.`
      : `Last fetched ${fmtAgo(a.lastOk)}. Failing since ${fmtAgo(a.lastFetch)}: ${a.error}.`;
  }
  if (never) return "Not fetched yet.";
  return `Fetched ${fmtAgo(a.lastOk)}.`;
}

// feedCount is what the row says about the list's size (D9). The router's own
// number comes first, because it is the number the card's total adds up from
// (the rows of the enabled feeds sum to budget.used); the fetched count is
// what Amberwall's copy holds before overlap removal and the budget. A feed
// the router holds nothing of falls back to that count, and one that has
// never fetched to the catalogue's rough size with the word "about"
// (spec §11); every threat feed has a catalogue size, so — unlike a custom
// adlist — there is always a number to print.
function feedCount(f: ThreatFeedView): string {
  if (f.rows > 0) return `${fmtCount(f.rows)} addresses on the router`;
  return f.entries > 0 ? `${fmtCount(f.entries)} addresses` : `about ${fmtCount(f.roughEntries)} addresses`;
}

// feedState is spec §11's state sentence, in the precedence decision P35
// fixes: the thing to act on first, the fetch time last. An error is the
// sentence to act on; a feed contributing nothing is next; when it last
// fetched is the least urgent thing on the row.
function feedState(f: ThreatFeedView): string {
  if (f.error !== "") return f.error;
  if (f.overBudget) return "Over budget, nothing loaded";
  if (f.cutShort) return `Cut short at ${fmtCount(f.rows)} of ${fmtCount(f.entries)} to stay inside the budget`;
  if (f.lastFetch.startsWith("0001-01-01")) return "Not fetched yet.";
  return `Fetched ${fmtAgo(f.lastFetch)}.`;
}

// syncLine is spec §11's sync sentence. Its four states come from three
// different places (decision P44), because none of them can be derived from
// the stored rows alone: `present` is only written at sync time, so a router
// that rebooted a second ago still has the last sync's count in the database.
function syncLine(lists: ListState[], syncing: boolean, rebooted: boolean): string {
  if (syncing) return "Updating the router's lists…";
  if (rebooted) return "The router restarted; lists reloading";
  const failed = lists.find((l) => l.error !== "");
  if (failed) return failed.error;
  // Decision P45: spec §5 says the card reads "loading" until the first sync
  // lands, without giving the words.
  const ok = lists.map((l) => l.lastOk).filter((t) => !t.startsWith("0001-01-01")).sort();
  if (ok.length === 0) return "Amberwall is still putting these lists on the router.";
  return `Lists updated ${fmtAgo(ok[ok.length - 1])}`;
}

// lastDayLine is the card's closing sentence. "across 1 device" for one, and
// "1 connection" for one, because a household reads a sentence rather than a
// row of numbers.
function lastDayLine(d: { outbound: number; inbound: number; devices: number }): string {
  const total = d.outbound + d.inbound;
  return `${fmtCount(total)} connection${total === 1 ? "" : "s"} blocked in the last day, ` +
    `${fmtCount(d.inbound)} of them from the internet, across ${d.devices} ${d.devices === 1 ? "device" : "devices"}`;
}

// cacheLine is the Ads and trackers card's sentence about the memory these
// lists need. Its "after the next apply" half is D12's: it appears only
// while the router is not running the size the next apply would write,
// because a list that refetched a few thousand names no longer moves the
// size the router holds — and the card must not read as though a change the
// household never made is waiting (evening finding 25).
function cacheLine(c: CacheView): string {
  return c.pending
    ? `Your router will set aside ${c.approximate ? "about " : ""}${mb(c.kib)} MB of memory for these lists after the next apply.`
    : `Your router sets aside ${mb(c.kib)} MB of memory for these lists.`;
}

// NameList is the blocked list and the allowed list: the same row and the
// same remove control, differing only in which section of the patch the
// removal belongs to — which is the caller's to know, so that the typed
// ProtectPatch union is built at the call site rather than from a computed
// key here (a cast would defeat the whole point of that union).
//
// label is the list's accessible name. Without it the card holds two unnamed
// lists of names with nothing but the form after each to say which is which,
// and the reading order implies the wrong one.
//
// The rows are the library's Row in its plain (div) form — a name and its
// remove control, the exact shape §6's workhorse wraps — never a link: a
// control inside an anchor is invalid HTML, and these names go nowhere.
function NameList({ entries, label, disabled, onRemove }: {
  entries: DomainView[];
  label: string;
  disabled: boolean;
  onRemove: (domain: string) => void;
}) {
  return (
    <ul className="aw-list" aria-label={label}>
      {entries.map((d) => (
        <li key={d.domain}>
          <Row
            title={d.domain}
            action={
              <Button variant="quiet" disabled={disabled} onClick={() => onRemove(d.domain)}>
                Remove {d.domain}
              </Button>
            }
          />
        </li>
      ))}
    </ul>
  );
}

export function Protect() {
  const [view, setView] = useState<ProtectView | null>(null);
  // pending mirrors the view's own flag. A successful save sets it directly
  // too — PatchProtect always leaves a draft behind, so the offer to review
  // The offer to review is the shell's tray now (Wave C §2): a save calls
  // the shared refreshCount() instead of raising a local flag, and the tray
  // renders from the one count — the draft is one document, so any parked
  // change is the change, on a fresh load too. (refreshCount, not refresh:
  // this screen's feed refresh owns that name.)
  const { refresh: refreshCount } = usePendingCount();
  // One refusal per card, keyed by the card that caused it, so a message
  // never appears next to a card nobody touched. "screen" is the whole view's
  // own failure.
  const [err, setErr] = useState<{ card: string; message: string } | null>(null);
  // saving is the card whose save is in flight. Its controls are disabled
  // while it is, and a second dispatch from the same card is dropped: every
  // toggle is controlled from the server's answer, so nothing moves until the
  // round trip lands, and the second click would re-send the same value —
  // which PatchProtect answers with "There's nothing new to save.", a
  // refusal for a change that did happen. The ref is what makes that true
  // within one tick, before React has re-rendered the disabled attribute.
  const [saving, setSaving] = useState("");
  const savingRef = useRef("");
  // fetching is the "Fetch all lists now" button's own state: true from the
  // moment the request is made until the cycle reports back on the "protect"
  // event. It drives both the sentence and the disabled button, because both
  // are answering the same question — is a cycle running?
  const [fetching, setFetching] = useState(false);
  // The sync's own two live states (decision P44). `syncing` is true for
  // exactly the span the sync holds the apply lock, which it reports as the
  // phase "lists"; `rebooted` is set by a router_reboot alarm and cleared by
  // the next "protect" event, which is what the sync publishes when it lands.
  const [syncing, setSyncing] = useState(false);
  const [rebooted, setRebooted] = useState(false);
  const [newName, setNewName] = useState("");
  const [newURL, setNewURL] = useState("");
  // Nothing is selected until the server's own upstream has been read: a
  // radio selected before then would be this screen's guess.
  const [choice, setChoice] = useState("");
  const [customURL, setCustomURL] = useState("");
  const [bootstrap, setBootstrap] = useState("");
  const [servers, setServers] = useState("");
  const [blockName, setBlockName] = useState("");
  const [allowName, setAllowName] = useState("");
  const [days, setDays] = useState("7");
  // Wave B2 §1 + §2: a removed list or name takes its row with it, so the
  // outcome sentence lives in the card whose row vanished, keyed per event —
  // never a programmatic focus on an add field, which would raise the phone
  // keyboard for an action that typed nothing.
  const seq = useRef(0);
  const [note, setNote] = useState<{ card: "lists" | "names"; text: string; n: number } | null>(null);
  // §1(a): the Lookups card's own live region. It exists BEFORE the outcome
  // — empty until it has something to say — because a role="status"
  // paragraph inserted already populated is not reliably announced. The
  // OFF save is the deletion; turning the log back on empties the region.
  const [logOffNote, setLogOffNote] = useState(false);
  // The lookup log's off-confirm (Task 9 fix round, owner ruling). logOff is
  // whether the dialog is open — the switch itself never moves until the
  // server answers, so "Keep it on" is a pure close. shorten is the retention
  // dialog's pending number: a LOWERED retention deletes the days it excludes
  // at the next hourly sweep (the PATCH writes the setting; engine/dns.go's
  // Prune reads it live at every hour boundary), so the edit is the last
  // checkpoint — the same confirm case by the corrected F5 rule, ruled in
  // Task 9's second fix round. Raising (or the field restoring itself)
  // deletes nothing and prompts nothing.
  const [logOff, setLogOff] = useState(false);
  const [shorten, setShorten] = useState<number | null>(null);
  // The retention field, so a declined shorten can hand focus back to the
  // number the household was editing — the same anchor the drawer's close
  // owes its hamburger. The refocus waits for the dialog's own close (the
  // trap restores its opener as it unmounts) — refocusing synchronously in
  // onCancel would be undone by that restore, and the blur it caused saved
  // the restored number: the bug this deferred effect exists to prevent.
  const daysInput = useRef<HTMLInputElement>(null);
  const restoreDaysFocus = useRef(false);
  useEffect(() => {
    if (restoreDaysFocus.current) {
      restoreDaysFocus.current = false;
      daysInput.current?.focus();
    }
  }, [shorten]);
  const [rows, setRows] = useState<DNSQuery[]>([]);
  const [next, setNext] = useState(0);
  const [device, setDevice] = useState("");
  const [verdict, setVerdict] = useState("");
  const [search, setSearch] = useState("");
  // searched is the search text the log has actually been read for: the box
  // itself changes on every keystroke, this follows it once the typing stops.
  const [searched, setSearched] = useState("");
  // summary is read for one thing only: the devices the log has rows for,
  // which is what the device filter offers.
  const [summary, setSummary] = useState<DNSSummary | null>(null);
  // Two generation counters, one per read: the newest request wins, whatever
  // order the answers arrive in. Without them a slow answer to an older
  // filter can overwrite the newer one and leave the rows on screen answering
  // a question nobody is asking any more.
  const viewGen = useRef(0);
  const logGen = useRef(0);
  // The forms focus is moved to after a removal, so the click that unmounted
  // (Wave B2: the list/name removals' add-field refs are gone — the outcome
  // sentence in the card is the destination now, never a focus that raises
  // the phone keyboard for an action that typed nothing.)
  // What the retention field held when it was focused, so that leaving it
  // untouched is not a save.
  const daysAtFocus = useRef("");

  const load = async () => {
    const mine = ++viewGen.current;
    try {
      const v = await api.protect();
      if (mine !== viewGen.current) return;
      setView(v);
    } catch (ex) {
      if (mine !== viewGen.current) return;
      // The last good view stays on screen: a failure after a successful save
      // must not leave a household unable to tell whether the change landed.
      setErr({ card: "screen", message: errMsg(ex) });
    }
  };
  useEffect(() => {
    void load();
    // The device filter's own options. Read once, beside the view: a device
    // that starts looking things up while this screen is open appears the
    // next time it is opened, and every row is still shown until then.
    api.dnsSummary().then(setSummary).catch(() => setSummary(null));
    // The "protect" kind is published after every fetch cycle with the
    // refreshed counts (spec §10). The payload is only a nudge: the screen
    // re-reads the whole view instead of trusting it, which is also how it
    // recovers from an event the service dropped when its buffer was full.
    // The same event is what ends "Fetching the lists now." — the cycle it
    // announces is the one the button asked for.
    return openStream({
      onProtect: () => {
        setFetching(false);
        setRebooted(false);
        // The sync publishes this when it lands, success or failure, so it is
        // also the belt for a dropped "apply" event: without it a lost
        // restore-progress event would leave "Updating the router's lists…"
        // on the card until the next cycle.
        setSyncing(false);
        void load();
      },
      // The sync reports the phase "lists" for exactly the span it holds the
      // apply lock, and its release puts back the progress it displaced,
      // marked restored: the first raises the flag, the second lowers it.
      onApply: (p) => setSyncing(p.phase === "lists"),
      onApplyRestored: () => setSyncing(false),
      onAlarms: (a) => {
        if (a.type === "router_reboot") setRebooted(true);
      },
    });
  }, []);

  // D11 (P6): the router's own numbers move while the page is open, so they
  // are re-read every minute. Only those numbers are merged into what is on
  // screen — each list's own counts, each feed's dropped connections, the
  // closing sentence's day, and the two things about the upstream that are
  // the SERVER's to decide: whether the router's encrypted lookups have
  // stopped and it has fallen back to the plain servers (D28, which is
  // exactly the state the household must not have to reload a page to hear
  // about), and whether it can still look a name up.
  // Everything else a household may be in the middle of (an upstream
  // half-typed, a name not yet saved) is theirs, and a read nobody asked for
  // must not rewrite it. A hidden tab is not being read at all, and a read
  // that fails changes nothing and says nothing — nobody asked for it, so
  // there is nothing to report.
  useEffect(() => {
    const timer = setInterval(() => {
      if (document.visibilityState !== "visible") return;
      void api.protect()
        .then((v) => {
          setView((prev) => {
            if (!prev) return prev;
            const lists = new Map(v.adlists.map((a) => [a.key, a]));
            const feeds = new Map(v.threats.feeds.map((f) => [f.key, f]));
            return {
              ...prev,
              upstream: { ...prev.upstream, failing: v.upstream.failing, lookups: v.upstream.lookups },
              adlists: prev.adlists.map((a) => {
                const read = lists.get(a.key);
                return read ? { ...a, routerNames: read.routerNames, routerMatches: read.routerMatches } : a;
              }),
              threats: {
                ...prev.threats,
                feeds: prev.threats.feeds.map((f) => {
                  const read = feeds.get(f.key);
                  return read ? { ...f, routerDrops: read.routerDrops } : f;
                }),
                lastDay: v.threats.lastDay,
              },
            };
          });
        })
        .catch(() => {});
    }, COUNTS_EVERY);
    return () => clearInterval(timer);
  }, []);

  // The upstream form is seeded from the server's own values and from nothing
  // else. Seeding it inside load() re-seeded it after every save on any card
  // and on every fetch cycle's event, throwing away a half-typed address at a
  // moment the household could not predict.
  const up = view?.upstream;
  useEffect(() => {
    if (!up) return;
    const c = UPSTREAM_CHOICES.find((x) => x.mode === up.mode && x.provider === up.provider &&
      (x.servers === undefined || x.servers.join(",") === up.servers.join(",")));
    // An upstream these six do not cover — an imported or adopted document —
    // is shown as the one choice that can carry it, not as Quad9: a radio
    // selected for a configuration the router does not have would write that
    // provider on the household's behalf at the next Save.
    setChoice(c ? c.id : "custom");
    setCustomURL(up.url);
    setBootstrap(up.bootstrap.join(", "));
    setServers(up.servers.join(", "));
    // `up` itself is deliberately left out: a fetch cycle's own fresh object
    // would re-seed the form and throw a half-typed address away (above).
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [up?.mode, up?.provider, up?.url, up?.bootstrap.join(","), up?.servers.join(",")]);

  // The retention field follows the server's value the same way.
  const retentionDays = view?.log.retentionDays;
  useEffect(() => {
    if (retentionDays !== undefined) setDays(String(retentionDays));
  }, [retentionDays]);

  // The search box waits for the typing to stop before the log is read again.
  useEffect(() => {
    const t = setTimeout(() => setSearched(search), SEARCH_DELAY);
    return () => clearTimeout(t);
  }, [search]);

  // logFailed puts a failed read of the log on the card. An empty list would
  // otherwise read as "nothing was looked up", which is a different thing.
  const logFailed = (ex: unknown) =>
    setErr({ card: "lookups", message: errMsg(ex) });

  // loadLog reads a page. before = 0 replaces the list ("Show more" appends).
  // device is sent as it is, so "0" — the addresses nobody owns (P15) — is a
  // filter like any other, not an absent one.
  const loadLog = async (before: number) => {
    const mine = ++logGen.current;
    const params = new URLSearchParams();
    if (device !== "") params.set("device", device);
    if (verdict !== "") params.set("verdict", verdict);
    if (searched !== "") params.set("q", searched);
    if (before > 0) params.set("before", String(before));
    const page = await api.dnsQueries("?" + params.toString());
    // A newer read has started since: this answer is about a filter the
    // screen has moved on from.
    if (mine !== logGen.current) return;
    setRows((prev) => {
      if (before === 0) return page.items;
      // A page can overlap the one before it when a row lands mid-read: keep
      // the first sighting of each id, so no lookup is listed twice.
      const seen = new Set(prev.map((r) => r.id));
      return [...prev, ...page.items.filter((r) => !seen.has(r.id))];
    });
    setNext(page.next);
  };
  useEffect(() => {
    if (view?.log.enabled) {
      void loadLog(0).catch((ex) => {
        setRows([]);
        logFailed(ex);
      });
    }
    // loadLog and logFailed are fresh closures every render; every value
    // that should retrigger this read is already in the array above.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [view?.log.enabled, device, verdict, searched]);

  // save sends exactly one section and, on success, re-reads the view. On a
  // refusal the message lands on the card that sent it and nowhere else. It
  // reports whether the server accepted, so a form clears only when there is
  // nothing left to correct.
  const save = async (card: string, patch: ProtectPatch): Promise<boolean> => {
    if (savingRef.current === card) return false;
    savingRef.current = card;
    setSaving(card);
    setErr(null);
    try {
      await api.patchProtect(patch);
      refreshCount();
      await load();
      return true;
    } catch (ex) {
      setErr({ card, message: errMsg(ex) });
      return false;
    } finally {
      savingRef.current = "";
      setSaving("");
    }
  };

  // act runs one of the log's two row actions. Both land in the one pending
  // change like every other edit (D4), so the banner appears the same way.
  const act = async (fn: () => Promise<unknown>) => {
    if (savingRef.current === "lookups") return;
    savingRef.current = "lookups";
    setSaving("lookups");
    setErr(null);
    // The reset-at-start convention (as Rules' setOutcome(null) and
    // Settings' setNote(null)): a save in flight clears its card's outcome
    // slot first, so a later change cannot leave a stale sentence behind.
    setLogOffNote(false);
    try {
      await fn();
      refreshCount();
      await load();
    } catch (ex) {
      setErr({ card: "lookups", message: errMsg(ex) });
    } finally {
      savingRef.current = "";
      setSaving("");
    }
  };

  // saveLog is the Lookups card's own switch and retention. It is a host
  // setting, applied at once, so it raises no pending change (D3).
  const saveLog = async (body: { enabled?: boolean; retentionDays?: number }) => {
    if (savingRef.current === "lookups") return;
    savingRef.current = "lookups";
    setSaving("lookups");
    setErr(null);
    // The reset-at-start convention (as Rules' setOutcome(null) and
    // Settings' setNote(null)): a save in flight clears its card's outcome
    // slot first, so a later change cannot leave a stale sentence behind.
    setLogOffNote(false);
    try {
      await api.patchProtectLog(body);
      // Wave B2 fix round 1: the announcement is earned — the region fills
      // only once the server really holds the off (and empties only once it
      // really holds the on). An optimistic fill claimed data was deleted
      // when the save had failed.
      if (body.enabled === false) setLogOffNote(true);
      if (body.enabled === true) setLogOffNote(false);
      await load();
    } catch (ex) {
      setErr({ card: "lookups", message: errMsg(ex) });
    } finally {
      savingRef.current = "";
      setSaving("");
    }
  };

  // refresh is spec §10's "fetch every list now". The server answers 202
  // before the work is done — a cycle is up to sixty seconds a list — so the
  // card says a fetch is under way rather than pretending the counts on
  // screen are already the new ones (ruling R19). A refusal (409 while a
  // cycle is already running) is the card's own alert, like every save.
  //
  // The flag goes up BEFORE the request is awaited: a cycle that finishes and
  // publishes its event first would otherwise clear a flag that had not been
  // set, and the awaited setFetching(true) would land afterwards with nothing
  // left to clear it until the next cycle.
  const refresh = async () => {
    setErr(null);
    setFetching(true);
    try {
      await api.refreshFeeds();
    } catch (ex) {
      setFetching(false);
      setErr({ card: "lists", message: errMsg(ex) });
    }
  };

  const alertFor = (card: string) =>
    err?.card === card ? <p className="err" role="alert">{err.message}</p> : null;
  // "Loading…" only before the first successful read: after that the last
  // good view stays on screen and the failure is said out loud.
  if (!view) {
    return (
      <main aria-busy={err?.card !== "screen"}>
        {err?.card === "screen" ? <p className="err" role="alert">{err.message}</p> : "Loading…"}
      </main>
    );
  }
  const v = view;
  const list = (s: string) => s.split(",").map((x) => x.trim()).filter((x) => x !== "");
  // Both families: the household pays for every address the router carries,
  // and a v4 source that failed while v6 succeeded has still fetched a list.
  const resolverAddresses = v.resolvers.v4Entries + v.resolvers.v6Entries;

  return (
    <main className="aw-stack">
      {/* The docked tray (§5.1) sits at the top of the page on every screen
          that can park a change; the sheet fixes it above the tab bar. */}
      <PendingBanner />
      {/* The page's h1 is the shell's — the app bar names this screen
          (spec §4.1); the screen renders none of its own. */}
      {alertFor("screen")}

      <Card as="section">
        <h2>Ads and trackers</h2>
        <ul className="plain">
          {v.adlists.map((a) => (
            <li key={a.key}>
              <label>
                <input
                  type="checkbox"
                  name={a.key}
                  checked={a.enabled}
                  // Ruling N's raw-control half (Wave B1): while this card's
                  // save is in flight the box — the control that was just
                  // activated — stays focusable via aria-disabled instead of
                  // gaining `disabled` (which would drop focus to <body> in a
                  // real browser), and the change is ignored: `checked` comes
                  // from the server's view, so the box snaps back on its own
                  // when the save lands.
                  aria-disabled={saving === "lists" ? "true" : undefined}
                  onChange={(e) => {
                    if (saving === "lists") return;
                    void save("lists", { adlist: { key: a.key, enabled: e.target.checked } });
                  }}
                />{" "}
                {a.name}
              </label>
              <p className="muted">{a.description}</p>
              <p className="muted">
                <span>{listCount(a)}</span>
                {/* Not "> 0": routerMatches is a *int, null only when the
                    router did not report, so a loaded list with nothing
                    matched today says so with a zero (ruling R18). */}
                {a.routerMatches !== null && (
                  <> · <span>the router has matched {fmtCount(a.routerMatches)} lookups since it loaded the list</span></>
                )}
                {a.routerNames === 0 && <> · <span>The router has not loaded this list yet.</span></>}
              </p>
              <p className="muted">{fetchState(a)}</p>
              {!a.curated && (
                <Button
                  variant="quiet"
                  disabled={saving === "lists"}
                  onClick={() => void save("lists", { adlist: { key: a.key, remove: true } })
                    .then((ok) => { if (ok) setNote({ card: "lists", text: `Amberwall will stop using the ${a.name} list — the change is waiting for your review.`, n: ++seq.current }); })}
                >
                  Remove
                </Button>
              )}
            </li>
          ))}
        </ul>
        <Button variant="quiet" disabled={fetching} onClick={() => void refresh()}>
          Fetch all lists now
        </Button>
        {fetching && <p>Fetching the lists now.</p>}
        <form
          className="stack"
          onSubmit={(e) => {
            e.preventDefault();
            void save("lists", { adlist: { name: newName, url: newURL } }).then((ok) => {
              // Only once the server has taken it: a refusal a household has
              // to act on ("a list you add needs an address") is unactionable
              // beside an empty form.
              if (!ok) return;
              setNewName("");
              setNewURL("");
            });
          }}
        >
          <label htmlFor="ln">Name</label>
          <input id="ln" value={newName} onChange={(e) => setNewName(e.target.value)} />
          <label htmlFor="lu">Address</label>
          <input id="lu" value={newURL} placeholder="https://" onChange={(e) => setNewURL(e.target.value)}
            autoCapitalize="none" autoCorrect="off" spellCheck={false} />
          <Button type="submit" variant="primary" disabled={saving === "lists"}>Add a list</Button>
        </form>
        <p>{cacheLine(v.cache)}</p>
        {v.cache.kib >= WARN_KIB && (
          <p className="warn">
            <StatusDot tone="warn" label="a lot of memory" /> That is a lot for a small router.
          </p>
        )}
        {alertFor("lists")}
        {note !== null && note.card === "lists" && (
          <FocusOnMount key={note.n} role="status">{note.text}</FocusOnMount>
        )}
      </Card>

      <Card as="section">
        <h2>Where lookups go</h2>
        <form
          className="stack"
          onSubmit={(e) => {
            e.preventDefault();
            const c = UPSTREAM_CHOICES.find((x) => x.id === choice)!;
            const p: UpstreamPatch = { mode: c.mode };
            if (c.mode === "doh") {
              p.provider = c.provider;
              if (c.provider === "custom") {
                p.url = customURL;
                p.bootstrap = list(bootstrap);
              }
            } else {
              p.servers = c.servers ?? list(servers);
            }
            void save("upstream", { upstream: p });
          }}
        >
          {UPSTREAM_CHOICES.map((c) => (
            <Fragment key={c.id}>
              {/* Above the first encrypted choice (launch-safety spec T10):
                  the hAP ax3's DoH fails with "SSL: internal error (6)". */}
              {c.id === "quad9" && <p className="muted">Encrypted lookups may not work on every router.</p>}
              <label>
                {/* In flight: aria-disabled + ignored change, as the adlist
                    boxes above — the radio the household just chose keeps the
                    focus. */}
                <input
                  type="radio"
                  name="upstream"
                  value={c.id}
                  checked={choice === c.id}
                  aria-disabled={saving === "upstream" ? "true" : undefined}
                  onChange={() => {
                    if (saving === "upstream") return;
                    setChoice(c.id);
                  }}
                />{" "}
                {c.label}
              </label>
            </Fragment>
          ))}
          {choice === "custom" && (
            <>
              <label htmlFor="du">Address</label>
              <input id="du" value={customURL} onChange={(e) => setCustomURL(e.target.value)}
                autoCapitalize="none" autoCorrect="off" spellCheck={false} />
              <label htmlFor="db">Bootstrap addresses</label>
              <input id="db" value={bootstrap} onChange={(e) => setBootstrap(e.target.value)} />
            </>
          )}
          {choice === "plain" && (
            <>
              <label htmlFor="ds">Servers</label>
              <input id="ds" value={servers} onChange={(e) => setServers(e.target.value)} />
            </>
          )}
          <Button type="submit" variant="primary" disabled={saving === "upstream"}>Save</Button>
        </form>
        <p className="muted">
          Encrypted lookups are checked against the certificate bundle Amberwall installed on the router.
        </p>
        {/* D28: the router logs its DoH failures and then answers from the
            plain servers the renderer wrote beside use-doh-server, so the
            form above still reads "Encrypted" while the encryption is gone.
            The fallback is the rule, not a law: a router whose clock is
            behind its provider's certificate gets no answers at all. The
            server decides which — it counts the log and asks the router for
            a name — and the sentence only appears while the log is failing. */}
        {v.upstream.failing &&
          (v.upstream.lookups === "answered" ? (
            <p className="warn">
              <StatusDot tone="warn" label="Falling back" /> Encrypted lookups are failing, so the router is using
              plain DNS. Lookups still work.
            </p>
          ) : v.upstream.lookups === "failed" ? (
            <p className="err">
              <StatusDot tone="bad" label="Not working" /> Encrypted lookups are failing, and the router can't look
              up names, so websites won't open. To get them back now, choose “Plain, to Quad9” above, save, then
              review and apply the change.
            </p>
          ) : (
            <p className="warn">
              <StatusDot tone="warn" label="Failing" /> Encrypted lookups are failing. Amberwall could not ask the
              router for a name, so it can't tell whether lookups still work. If websites won't open, choose
              “Plain, to Quad9” above, save, then review and apply the change.
            </p>
          ))}
        {alertFor("upstream")}
      </Card>

      <Card as="section">
        <h2>Protection</h2>
        <label>
          <input
            type="checkbox"
            checked={v.switches.safeSearch}
            aria-disabled={saving === "protection" ? "true" : undefined}
            onChange={(e) => {
              if (saving === "protection") return;
              void save("protection", { switches: { safeSearch: e.target.checked } });
            }}
          />{" "}
          Safe search
        </label>
        <p className="muted">Google, YouTube, Bing and DuckDuckGo show restricted results on every device.</p>
        <label>
          <input
            type="checkbox"
            checked={v.switches.forceLocalDns}
            aria-disabled={saving === "protection" ? "true" : undefined}
            onChange={(e) => {
              if (saving === "protection") return;
              void save("protection", { switches: { forceLocalDns: e.target.checked } });
            }}
          />{" "}
          Send every lookup through the router
        </label>
        <p className="muted">A device that sets its own DNS server is redirected to the router.</p>
        {/* D17: while the switch above is on and neither name is allowed
            back, the router also refuses iCloud Private Relay, so an
            iPhone's Safari lookups come back under these protections
            instead of Apple's. */}
        {v.switches.forceLocalDns && !v.allowedDomains.some((d) => PRIVATE_RELAY_NAMES.includes(d.domain)) && (
          <p className="muted">
            iPhones' iCloud Private Relay is turned off on this network, so these protections apply to Safari too.
          </p>
        )}
        <label>
          <input
            type="checkbox"
            checked={v.switches.blockDnsBypass}
            aria-disabled={saving === "protection" ? "true" : undefined}
            onChange={(e) => {
              if (saving === "protection") return;
              void save("protection", { switches: { blockDnsBypass: e.target.checked } });
            }}
          />{" "}
          Block encrypted DNS to other providers
        </label>
        <p className="muted">
          DNS over TLS and known DNS-over-HTTPS resolvers are blocked; an app that insists on its own may fail
          until it falls back.
        </p>
        <p className="muted">
          {resolverAddresses > 0
            ? `${fmtCount(resolverAddresses)} resolver addresses, fetched ${fmtAgo(v.resolvers.lastFetch)}`
            : "The resolver list has not been fetched yet; DNS over TLS is still blocked."}
        </p>
        {alertFor("protection")}
      </Card>

      <Card as="section">
        <h2>Threats</h2>
        <ul className="plain">
          {v.threats.feeds.map((f) => (
            <li key={f.key}>
              <label>
                <input
                  type="checkbox"
                  name={f.key}
                  checked={f.enabled}
                  aria-disabled={saving === "threats" ? "true" : undefined}
                  onChange={(e) => {
                    if (saving === "threats") return;
                    void save("threats", { threats: { feeds: [{ key: f.key, enabled: e.target.checked }] } });
                  }}
                />{" "}
                {f.name}
              </label>
              <p className="muted">{f.description}</p>
              <p className="muted">
                <span>{feedCount(f)}</span>
                {/* Not "> 0": routerDrops is null only when nobody has read
                    the counters, so a loaded list with nothing dropped says
                    so with a zero. */}
                {f.routerDrops !== null && (
                  <> · <span>the router has dropped {fmtCount(f.routerDrops.packets)} connections on this list since it loaded it</span></>
                )}
              </p>
              <p className="muted">{feedState(f)}</p>
            </li>
          ))}
        </ul>
        <p>{fmtCount(v.threats.budget.used)} of {fmtCount(v.threats.budget.max)} addresses</p>
        <label>
          <input
            type="checkbox"
            checked={v.threats.logHits}
            aria-disabled={saving === "threats" ? "true" : undefined}
            onChange={(e) => {
              if (saving === "threats") return;
              void save("threats", { threats: { logHits: e.target.checked } });
            }}
          />{" "}
          Tell me about hits
        </label>
        <p className="muted">Every blocked connection is logged and a device that reaches a listed address raises an alert.</p>
        <label>
          <input
            type="checkbox"
            checked={v.threats.portScanDetection}
            aria-disabled={saving === "threats" ? "true" : undefined}
            onChange={(e) => {
              if (saving === "threats") return;
              void save("threats", { threats: { portScanDetection: e.target.checked } });
            }}
          />{" "}
          Watch for port scans
        </label>
        {/* D5 (finding 16): the psd rule lives in the IPv4 forward chain, and
            a frame from one LAN device to another is bridged past it, so the
            sentence promises only what the rule can see. */}
        <p className="muted">A device that probes addresses beyond your network raises an alert.</p>
        <p className="muted">{syncLine(v.threats.lists, syncing, rebooted)}</p>
        <p>{lastDayLine(v.threats.lastDay)}</p>
        <p className="muted">Connections from the internet are blocked and counted here, but they never raise an alert. A home internet line is knocked on all day, and there is nothing to do about it.</p>
        {alertFor("threats")}
      </Card>

      <Card as="section">
        <h2>Blocked and allowed names</h2>
        <NameList
          entries={v.blockedDomains}
          label="Blocked names"
          disabled={saving === "names"}
          onRemove={(domain) => void save("names", { blockedDomain: { domain, remove: true } })
            .then((ok) => { if (ok) setNote({ card: "names", text: `Amberwall will stop blocking ${domain} — the change is waiting for your review.`, n: ++seq.current }); })}
        />
        <form
          className="stack"
          onSubmit={(e) => {
            e.preventDefault();
            void save("names", { blockedDomain: { domain: blockName, includeSubdomains: true } })
              .then((ok) => { if (ok) setBlockName(""); });
          }}
        >
          <label htmlFor="bn">Block a name</label>
          <input id="bn" value={blockName} onChange={(e) => setBlockName(e.target.value)} />
          <Button type="submit" variant="primary" disabled={saving === "names"}>Block</Button>
        </form>
        <NameList
          entries={v.allowedDomains}
          label="Allowed names"
          disabled={saving === "names"}
          onRemove={(domain) => void save("names", { allowedDomain: { domain, remove: true } })
            .then((ok) => { if (ok) setNote({ card: "names", text: `Amberwall will stop allowing ${domain} — the change is waiting for your review.`, n: ++seq.current }); })}
        />
        {/* Beside the list it is about: at the foot of the card, after both
            forms, "here" could mean either of them. */}
        <p className="muted">A name here resolves even if a blocklist has it.</p>
        <form
          className="stack"
          onSubmit={(e) => {
            e.preventDefault();
            void save("names", { allowedDomain: { domain: allowName } })
              .then((ok) => { if (ok) setAllowName(""); });
          }}
        >
          <label htmlFor="an">Allow a name</label>
          <input id="an" value={allowName} onChange={(e) => setAllowName(e.target.value)} />
          <Button type="submit" variant="primary" disabled={saving === "names"}>Allow</Button>
        </form>
        {alertFor("names")}
        {note !== null && note.card === "names" && (
          <FocusOnMount key={note.n} role="status">{note.text}</FocusOnMount>
        )}
      </Card>

      <Card as="section">
        <h2>Lookups</h2>
        {/* The log switch is a host setting, not intent (D3): it takes effect
            at once, so this card never raises the pending banner. D3's other
            half is the deletion: switching it off empties what is stored
            (DNSRepo.DeleteAll clears dns_queries and the dns_1h rollup), and
            that is instant and cannot be undone — exactly what spec §9's
            corrected F5 rule says to confirm ("confirm what acts instantly
            and cannot be undone; never confirm what parks a draft"). Ruled
            by the owner, 2026-09-21, from Task 9's finding: the OFF
            direction passes through the house confirm; turning the log ON
            deletes nothing and prompts nothing. The dialog informs and must
            never discourage — a household switching the log off is
            exercising the privacy choice the product deliberately offers
            (D3's own comment: nobody agreed to keep a year of hourly
            counts), so the sentence states what happens and its count comes
            off the view's own storedRows, never a fetch. Recorded here so
            nobody later removes the dialog as "friction on a settings
            toggle" or softens it into a nag. */}
        <label>
          <input
            type="checkbox"
            checked={v.log.enabled}
            aria-disabled={saving === "lookups" ? "true" : undefined}
            onChange={(e) => {
              if (saving === "lookups") return;
              if (e.target.checked) {
                void saveLog({ enabled: true });
                return;
              }
              setLogOff(true);
            }}
          />{" "}
          Keep a log of lookups per device
        </label>{" "}
        {logOff && (
          <ConfirmDialog
            title="Turn off the lookup log?"
            confirmLabel="Turn off and delete"
            cancelLabel="Keep it on"
            onCancel={() => setLogOff(false)}
            onConfirm={() => {
              setLogOff(false);
              void saveLog({ enabled: false });
            }}
          >
            Turning this off also deletes{" "}
            {v.log.storedRows > 0
              ? <>the {fmtCount(v.log.storedRows)} lookups </>
              : "the lookups "}
            Amberwall has kept so far, and the hour-by-hour summary built from
            them. They can&apos;t be brought back.
          </ConfirmDialog>
        )}
        {/* "for N days" is the only place spec §11 gives a household to set
            the retention §10 exposes (ruling R27), so the number is the
            control. It saves when the field is left or Enter is pressed, and
            only when it has really changed. A LOWER number is also a delete
            — the days the new number excludes go at the next hourly sweep
            (the PATCH only writes the setting; the Prune reads it live) — so
            a lowering asks first, below; a raise deletes nothing and saves
            at once. */}
        <span className="muted">
          for{" "}
          <input
            type="number"
            min={1}
            max={365}
            ref={daysInput}
            value={days}
            aria-label="Days to keep the log"
            // Wave B1 §2: a text-entry field that could hold focus while this
            // card's save is in flight goes readOnly (focusable, not
            // editable) rather than disabled — and while it is read-only it
            // cannot have changed, so the blur handler sends nothing.
            readOnly={saving === "lookups"}
            onChange={(e) => setDays(e.target.value)}
            onFocus={(e) => { daysAtFocus.current = e.currentTarget.value; }}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                e.currentTarget.blur();
              }
            }}
            onBlur={() => {
              // Only a number the household really changed is a save; leaving
              // the field alone, or leaving it empty, puts the stored value
              // back rather than sending anything. The server is the judge of
              // the range (1–365) and its refusal is this card's alert.
              const n = Number(days);
              if (days === daysAtFocus.current || days.trim() === "" || !Number.isFinite(n)) {
                setDays(String(v.log.retentionDays));
                return;
              }
              // The confirm rule's second case on this card (Task 9 fix
              // round 2): shortening the log deletes the lookups the new
              // number excludes within the hour, and the edit is the last
              // moment anyone could stop it — so it asks first, naming both
              // numbers where a fat-fingered 9-for-90 is visible at a
              // glance. It informs and never discourages: keeping fewer
              // days is the same privacy choice switching the log off is.
              if (n < v.log.retentionDays) {
                setShorten(n);
                return;
              }
              void saveLog({ retentionDays: n });
            }}
          />{" "}
          days
        </span>
        {/* The Lookups card's own announcement (Wave B2 §1): persistent,
            empty until the OFF save completes, so the deletion is announced
            where the switch is — which keeps the focus, per B1. */}
        <p role="status">{logOffNote ? "The lookup log is off, and the lookups it had kept are deleted." : ""}</p>
        {shorten !== null && (
          <ConfirmDialog
            title="Keep fewer days of lookups?"
            confirmLabel={`Shorten to ${dayWord(shorten)}`}
            cancelLabel={`Keep ${dayWord(v.log.retentionDays)}`}
            onCancel={() => {
              setShorten(null);
              // A decline is the field's own no-save path: the stored value
              // goes back, and focus follows it — after the dialog's trap
              // has restored its own opener (the effect above).
              setDays(String(v.log.retentionDays));
              restoreDaysFocus.current = true;
            }}
            onConfirm={() => {
              const n = shorten;
              setShorten(null);
              void saveLog({ retentionDays: n });
            }}
          >
            This shortens the log from {dayWord(v.log.retentionDays)} to{" "}
            {dayWord(shorten)}. Lookups older than {dayWord(shorten)} are
            deleted within the hour and can&apos;t be brought back.
          </ConfirmDialog>
        )}
        {!v.log.enabled ? (
          <p className="muted">Amberwall is not keeping a log of lookups.</p>
        ) : (
          <>
            <label htmlFor="ld">Device</label>
            {/* One option per device the log has rows for. The row the
                summary reports as id 0 is the addresses no device owns
                (P15), and ?device=0 asks the server for exactly those
                (ruling R14) — so it is a device you can choose, not a row
                you can only read. */}
            <select id="ld" value={device} onChange={(e) => setDevice(e.target.value)}>
              <option value="">All devices</option>
              {summary?.devices.map((d) => (
                <option key={d.deviceId} value={d.deviceId}>
                  {d.deviceId === 0 ? "Addresses nobody owns" : d.name}
                </option>
              ))}
            </select>
            <label htmlFor="lv">Show</label>
            <select id="lv" value={verdict} onChange={(e) => setVerdict(e.target.value)}>
              <option value="">All</option>
              <option value="blocked">Blocked</option>
              <option value="allowed">Allowed</option>
            </select>
            <label htmlFor="lq">Search</label>
            <input id="lq" value={search} onChange={(e) => setSearch(e.target.value)} />
            <LookupRows
              rows={rows}
              showDevice
              disabled={saving === "lookups"}
              onAllow={(name) => void act(() => api.dnsAllow(name))}
              onBlock={(name) => void act(() => api.dnsBlock(name))}
            />
            {next > 0 && (
              <Button variant="quiet" onClick={() => void loadLog(next).catch(logFailed)}>
                Show more
              </Button>
            )}
          </>
        )}
        {alertFor("lookups")}
      </Card>
    </main>
  );
}
