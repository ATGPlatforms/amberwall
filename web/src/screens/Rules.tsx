import { useEffect, useRef, useState, type Ref } from "react";
import {
  api, openStream, PAUSE_CHOICES,
  type Device, type Group, type RulePatch, type RuleTimePatch, type RuleView,
  type RulesResult, type RulesView, type TargetPatch,
} from "../api";
import { errMsg } from "../errMsg";
import { OutcomeRegion } from "../components/OutcomeRegion";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { PendingBanner, usePendingCount } from "../components/PendingBanner";
import { StatusDot } from "../components/StatusDot";
import { fmtClock, fmtCount, isTerminalApplyPhase } from "../format";
import { same } from "../forms/dirty";

// D11/P6: the counters move while the screen is open, and a minute is the
// counters poller's own cadence. Only the counts are re-read; see the merge
// in the effect that runs on this clock.
const COUNTS_EVERY = 60_000;

// stateLine is spec §7's state, in the household's words. Paused is read
// FIRST: a paused rule is a disabled rule (D8), so `enabled` is false for
// both and only this order tells the two apart on screen.
export function stateLine(r: RuleView): string {
  if (r.paused) return r.pausedUntil ? `Paused until ${fmtClock(r.pausedUntil)}` : "Paused";
  return r.enabled ? "On" : "Off";
}

// stateTone pairs that word with a colour that is never the only signal.
export function stateTone(r: RuleView): "ok" | "warn" | "muted" {
  if (r.paused) return "warn";
  return r.enabled ? "ok" : "muted";
}

// hitsLine is spec §7's count, and there are four different facts behind
// it. A rule that reaches nobody (finding 23) is loaded and matches no
// packet at all, so "Matched 0 times" — a rule that is working and quiet —
// would be a lie about it, and that is why it is read FIRST. A rule that is
// not countable has no row the router counts on (finding 40i: an allow on a
// website name, or a block on a name for every device with no times, is a
// lookup row alone), so its count could only ever say nothing. null is "the
// counters have never reported this rule", which M3b documents as the first
// minute after a restart, and 0 is "it has matched nothing".
export function hitsLine(r: RuleView): string {
  if (r.reachesNobody) return "Matches no device yet";
  if (!r.countable) return "The router doesn't count this kind of rule";
  if (r.hits === null) return "Not counted yet";
  return `Matched ${fmtCount(r.hits)} time${r.hits === 1 ? "" : "s"}`;
}

// The four target kinds the form offers (D15). `label` is what the select
// says, `field` names the box under it and `hint` is its placeholder: a
// household chooses "a range of addresses", and the intent hears `cidr`.
const TARGET_TYPES = [
  { id: "domain", label: "A website name", field: "Website name", hint: "example.com" },
  { id: "ip", label: "An address", field: "Address", hint: "192.168.88.40" },
  { id: "cidr", label: "A range of addresses", field: "Range", hint: "192.168.4.0/24" },
  { id: "port", label: "A port", field: "Port", hint: "25565" },
];

const DAYS = [
  { id: "mon", label: "Mon" }, { id: "tue", label: "Tue" }, { id: "wed", label: "Wed" },
  { id: "thu", label: "Thu" }, { id: "fri", label: "Fri" }, { id: "sat", label: "Sat" },
  { id: "sun", label: "Sun" },
];

// GONE is the scope of a rule whose store row has been deleted: the view
// gives scopeKind "device" or "group" with a null scopeId (spec §4.1), and
// there is no option in the select that can stand for it. It is its own
// value so that the form can SHOW it, refuse to save until a real scope is
// picked, and never silently widen the rule to every device.
const GONE = "gone";

// RuleFormValue is what both forms edit: the create form and the edit form
// are the same fields, so they are the same component. `scope` encodes the
// store row the way a <select> can carry it — "all", "group:3", "device:7".
export type RuleFormValue = {
  name: string; action: string;
  targetType: string; targetValue: string; includeSubdomains: boolean; protocol: string;
  scope: string;
  when: string; // any | times
  days: string[]; from: string; to: string;
};

export const BLANK: RuleFormValue = {
  name: "", action: "block", targetType: "domain", targetValue: "",
  includeSubdomains: true, protocol: "tcp", scope: "all",
  when: "any", days: ["mon", "tue", "wed", "thu", "fri"], from: "09:00", to: "17:00",
};

// seedFrom is the edit form's starting value, and it fills EVERY field: the
// view carries each rule twice, phrased for the card and in parts for exactly
// this. includeSubdomains and protocol are omitempty on the Go side, so an
// absent one is read as its own default rather than as undefined; the days
// and times come from scheduleRaw, and a rule with none opens on "at any
// time" with BLANK's own sensible window behind it.
export function seedFrom(r: RuleView): RuleFormValue {
  const scope = r.scopeKind === "all" ? "all" : r.scopeId === null ? GONE : `${r.scopeKind}:${r.scopeId}`;
  return {
    ...BLANK,
    name: r.name,
    action: r.action,
    targetType: r.targetRaw.type,
    targetValue: r.targetRaw.value,
    includeSubdomains: r.targetRaw.includeSubdomains ?? false,
    protocol: r.targetRaw.protocol ?? BLANK.protocol,
    scope,
    when: r.scheduleRaw === null ? "any" : "times",
    days: r.scheduleRaw?.days ?? BLANK.days,
    from: r.scheduleRaw?.from ?? BLANK.from,
    to: r.scheduleRaw?.to ?? BLANK.to,
  };
}

// targetOf is the form's target as the wire carries it, built the same way
// for both sides of the comparison below — so "did the target move?" is asked
// of the shape that would actually be sent, not of four fields two of which
// only matter for one kind of target.
function targetOf(v: RuleFormValue): TargetPatch {
  const t: TargetPatch = { type: v.targetType, value: v.targetValue };
  if (v.targetType === "domain") t.includeSubdomains = v.includeSubdomains;
  if (v.targetType === "port") t.protocol = v.protocol;
  return t;
}

// scheduleOf is a rule's times as the wire carries them. "At any time" is a
// present but EMPTY window, not a null: RulePatch.Schedule is a pointer on
// the server, so a null and an absent key decode to the same nil and read as
// "not touched" — the emptied window is the only clear that exists
// (reconcile's applyRulePatch).
const scheduleOf = (v: RuleFormValue): RuleTimePatch =>
  v.when === "times" ? { days: v.days, from: v.from, to: v.to } : { days: [], from: "", to: "" };

// websiteAllow reports whether a rule is an allow on a website name. The
// router gives one a lookup row alone, which has no time and no scope
// (render/firewall.go's rule), so it lets the name through for every device
// at all times, whatever the rule says (launch-safety spec O5).
export const websiteAllow = (action: string, targetType: string): boolean =>
  action === "allow" && targetType === "domain";

// asSent is a form's value as a save sends it. A website allow goes for every
// device and at all times, as the form shows it, whatever its hidden
// questions still hold: so a block for one group with times, turned into an
// allow, is saved as what the router will do, and a save of a website allow
// kept with times or a scope from before O5 clears them, because they were
// never used. A scope whose store row is gone is no exception: the rule
// already reaches every device.
function asSent(v: RuleFormValue): RuleFormValue {
  return websiteAllow(v.action, v.targetType) ? { ...v, scope: "all", when: "any" } : v;
}

// rulePatchFrom builds what a form sends. `before` is null for a new rule —
// everything the form collected goes — and the edit form's own starting value
// otherwise, when only what moved goes: the server reads an absent field as
// "not touched", and re-sending an unchanged scope would set promotion and
// address allocation running again for nothing (spec §5). `same` is the
// comparison the Network screen's own cards already diff with. What goes is
// the value as sent (asSent), and what it is compared with is the rule as
// stored, so a website allow kept with times or a scope sends their clear.
export function rulePatchFrom(form: RuleFormValue, before: RuleFormValue | null): RulePatch {
  const v = asSent(form);
  const p: RulePatch = {};
  const isNew = before === null;
  if (isNew || v.name !== before.name) p.name = v.name;
  if (isNew || v.action !== before.action) p.action = v.action;
  if (isNew || !same(targetOf(v), targetOf(before))) p.target = targetOf(v);
  // A scope the select cannot represent is never sent: the rule keeps the one
  // it has until somebody picks a real one.
  if (v.scope !== GONE && (isNew || v.scope !== before.scope)) {
    const [kind, id] = v.scope.split(":");
    p.scope = { type: kind };
    if (kind === "group") p.scope.groupId = Number(id);
    if (kind === "device") p.scope.deviceId = Number(id);
  }
  // Only what moved goes: an edit that never touched the times sends nothing,
  // and a new rule with no times just has none. An edit that moved from times
  // to "at any time" sends the empty window above, which is the clear.
  const sched = scheduleOf(v);
  if (isNew) {
    if (v.when === "times") p.schedule = sched;
  } else if (!same(sched, scheduleOf(before))) {
    p.schedule = sched;
  }
  return p;
}

// Small counts read as words in a sentence a household is asked to agree to;
// a big one reads as a figure, because "forty-two" is harder than "42".
const NUMBER_WORDS = ["no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"];
const inWords = (n: number) => (n < NUMBER_WORDS.length ? NUMBER_WORDS[n] : fmtCount(n));
const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

// addressLine is spec §5's sentence. The answer carries a COUNT and no names,
// so the screen names the one device it can recognise — the one scoped to, or
// the first in the group scoped to — and counts the rest.
export function addressLine(count: number, named: string): string {
  if (count <= 0) return "";
  if (count === 1) return `${named === "" ? "One device" : named} will be given a fixed address.`;
  if (named === "") return `${cap(inWords(count))} devices will be given fixed addresses.`;
  const rest = count - 1;
  return `${named} and ${inWords(rest)} other device${rest === 1 ? "" : "s"} will be given fixed addresses.`;
}

// nextJoinLine is D2's other sentence, said beside addressLine's. A device
// the router holds no lease for is given an address out of the band, and
// that address only lands when the device next joins the network — so the
// household is told which devices the rule is waiting on, and why nothing is
// on the router for them yet. One device "next joins", more than one "next
// join"; an empty list is no sentence at all, because the answer leaves the
// field out rather than sending an empty one (api.ts's RulesResult).
export function nextJoinLine(names: string[]): string {
  if (names.length === 0) return "";
  const list = names.length === 1
    ? names[0]
    : `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
  return `This rule reaches ${list} when ${names.length === 1 ? "it next joins" : "they next join"} the network.`;
}

// namedFor is the device addressLine can name, read from the scope the
// household just chose: the device itself, or the first device the store
// lists in that group.
export function namedFor(scope: string, devices: Device[]): string {
  const [kind, id] = scope.split(":");
  const label = (d: Device) => d.name || d.hostname || d.mac;
  if (kind === "device") {
    const d = devices.find((x) => x.id === Number(id));
    return d ? label(d) : "";
  }
  if (kind === "group") {
    const d = devices.find((x) => x.groupId === Number(id));
    return d ? label(d) : "";
  }
  return "";
}

// RuleFields is the create form and the edit form, which are the same fields
// — the edit form opens with every one of them already filled from the rule's
// own parts (seedFrom). `id` prefixes every control's own id, because both
// can be on screen at once and a duplicate id would hand one label two inputs.
// `firstFieldRef` is where a form's opener hands the focus (Wave B2 §1(b)):
// the first field of the form that replaced the button that asked.
function RuleFields({ id, value, onChange, groups, devices, firstFieldRef }: {
  id: string;
  value: RuleFormValue;
  onChange: (v: RuleFormValue) => void;
  groups: Group[];
  devices: Device[];
  firstFieldRef?: Ref<HTMLInputElement>;
}) {
  const t = TARGET_TYPES.find((x) => x.id === value.targetType) ?? TARGET_TYPES[0];
  const set = (patch: Partial<RuleFormValue>) => onChange({ ...value, ...patch });
  const deviceLabel = (d: Device) => d.name || d.hostname || d.mac;
  return (
    <>
      <label htmlFor={`${id}-name`}>Name</label>
      <input id={`${id}-name`} ref={firstFieldRef} value={value.name} onChange={(e) => set({ name: e.target.value })} />

      <label htmlFor={`${id}-action`}>What this rule does</label>
      <select id={`${id}-action`} value={value.action} onChange={(e) => set({ action: e.target.value })}>
        <option value="block">Blocks it</option>
        <option value="allow">Allows it</option>
      </select>

      <label htmlFor={`${id}-type`}>What to block or allow</label>
      <select id={`${id}-type`} value={value.targetType} onChange={(e) => set({ targetType: e.target.value })}>
        {TARGET_TYPES.map((x) => (<option key={x.id} value={x.id}>{x.label}</option>))}
      </select>

      <label htmlFor={`${id}-value`}>{t.field}</label>
      <input
        id={`${id}-value`}
        value={value.targetValue}
        placeholder={t.hint}
        onChange={(e) => set({ targetValue: e.target.value })}
        autoCapitalize="none" autoCorrect="off" spellCheck={false}
        // inputMode is chosen from the target kind's FULL accepted grammar,
        // never from one example value: only a bare address (ip) gets the
        // decimal pad. A port accepts comma-separated hyphenated ranges
        // (validate.go validPorts) and a CIDR needs its slash — decimal
        // offers digits and one separator, numeric digits alone, so neither
        // may claim an inputMode at all; a domain needs letters. This wave's
        // numeric on port and decimal on cidr hid the ",", "-" and "/"
        // those values need.
        inputMode={value.targetType === "ip" ? "decimal" : undefined}
      />

      {value.targetType === "domain" && (
        <label htmlFor={`${id}-subs`}>
          <input
            id={`${id}-subs`}
            type="checkbox"
            checked={value.includeSubdomains}
            onChange={(e) => set({ includeSubdomains: e.target.checked })}
          />{" "}
          Everything under it too
        </label>
      )}
      {value.targetType === "port" && (
        <>
          <label htmlFor={`${id}-proto`}>Protocol</label>
          <select id={`${id}-proto`} value={value.protocol} onChange={(e) => set({ protocol: e.target.value })}>
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
          </select>
        </>
      )}

      {/* O5 of the launch-safety spec: a website allow applies to every
          device at all times, so neither question is asked of one. The
          answers stay in the form, for a rule turned back into a block, and
          rulePatchFrom never sends them (asSent). */}
      {websiteAllow(value.action, value.targetType) ? (
        <p className="muted">
          Website allows apply to every device, at all times: they let the name through Amberwall's blocklists.
        </p>
      ) : (
        <>
          <label htmlFor={`${id}-scope`}>Who it applies to</label>
          <select id={`${id}-scope`} value={value.scope} onChange={(e) => set({ scope: e.target.value })}>
            {/* Only ever rendered for a rule whose store row has gone: without it
                the select would fall back to its first option and a Save would
                quietly widen that rule to every device. Disabled, because it is
                not a choice — it is the state the rule is in, and the only way
                out of it is picking a real scope below. */}
            {value.scope === GONE && (
              <option value={GONE} disabled>Something Amberwall no longer knows</option>
            )}
            <option value="all">Every device</option>
            {groups.map((g) => (<option key={g.id} value={`group:${g.id}`}>Everyone in {g.name}</option>))}
            {devices.map((d) => (<option key={d.id} value={`device:${d.id}`}>{deviceLabel(d)}</option>))}
          </select>
          {value.scope === GONE && (
            <p className="muted">
              The device or group this rule was for is no longer in your list. It still applies on the
              router; choose who it is for to change that.
            </p>
          )}

          <label htmlFor={`${id}-when`}>When it applies</label>
          <select id={`${id}-when`} value={value.when} onChange={(e) => set({ when: e.target.value })}>
            <option value="any">At any time</option>
            <option value="times">Only at certain times</option>
          </select>
          {value.when === "times" && (
            <fieldset>
              <legend>Days and times</legend>
              {DAYS.map((d) => (
                <label key={d.id} htmlFor={`${id}-day-${d.id}`}>
                  <input
                    id={`${id}-day-${d.id}`}
                    type="checkbox"
                    checked={value.days.includes(d.id)}
                    onChange={(e) =>
                      // Kept in DAYS' own order, whichever order they were
                      // ticked in: the server renders mon..sun and the summary
                      // reads better for it.
                      set({ days: DAYS.map((x) => x.id).filter((x) => (x === d.id ? e.target.checked : value.days.includes(x))) })
                    }
                  />{" "}
                  {d.label}
                </label>
              ))}
              <label htmlFor={`${id}-from`}>From</label>
              <input id={`${id}-from`} type="time" value={value.from} onChange={(e) => set({ from: e.target.value })} />
              <label htmlFor={`${id}-to`}>To</label>
              <input id={`${id}-to`} type="time" value={value.to} onChange={(e) => set({ to: e.target.value })} />
            </fieldset>
          )}
        </>
      )}
    </>
  );
}

// Spec §10's Rules screen, and D14's own tab. One card per rule, each with
// the phrasing §7 defines, a switch, a pause control and an edit affordance;
// one card to add a rule. Saving parks a draft, so the screen ends with the
// same offer to review Protect and Network make (D3).
export function Rules() {
  const [view, setView] = useState<RulesView | null>(null);
  const [err, setErr] = useState<{ card: string; message: string } | null>(null);
  // The offer to review is the shell's tray now (Wave C §2): a save calls
  // the shared refresh() instead of raising a local flag, and the tray
  // renders from the one count — the draft is one document, so any parked
  // change is the change, on a fresh load too.
  const { refresh } = usePendingCount();
  // saving is the card whose write is in flight; the ref makes that true
  // within one tick, before React has re-rendered the disabled attribute.
  const [saving, setSaving] = useState("");
  const savingRef = useRef("");

  // working holds the rules whose pause or resume is in flight AND whose apply
  // has not landed yet: the route answers 202 before the work is done (D3).
  // Keyed by rule rather than one shared slot, because what it disables is
  // per-row: a single slot meant pausing rule A and then rule B wiped A's own
  // "Pausing…" line while A's apply was still running, so the card that had
  // only just been asked looked settled.
  const [working, setWorking] = useState<Record<string, boolean>>({});
  // The duration each card's select is showing, keyed by rule.
  const [choice, setChoice] = useState<Record<string, string>>({});
  const [groups, setGroups] = useState<Group[]>([]);
  const [devices, setDevices] = useState<Device[]>([]);
  const [adding, setAdding] = useState(false);
  const [form, setForm] = useState<RuleFormValue>(BLANK);
  // Wave B2 §2: the sentences a save's own answer carries — addressed (spec
  // §5), nextJoin (D2) and the server's blocklist warning (decision 6) —
  // live in the card of the save that produced them, keyed per save (§1).
  // `claims` says whether the control that saved was unmounted by its own
  // action (a form closing): only then does the outcome TAKE the focus; a
  // control that survives its save — the switch, Pause, Remove — announces
  // and keeps the household where they are (rule a). The seq keys the
  // event, never the content.
  const seq = useRef(0);
  const [outcome, setOutcome] = useState<{
    card: string; n: number; addressed: string; nextJoin: string; warning: string; claims: boolean;
  } | null>(null);
  // The forms' focus requests: "Add a rule"/"Edit" hand the focus to the
  // first field of the form they open; each Cancel hands it back to the
  // opener that asked (§1(b)). Set in the handler, served by the effect
  // once the destination has mounted.
  const newFormFirst = useRef<HTMLInputElement>(null);
  const newOpener = useRef<HTMLButtonElement>(null);
  const editFormFirst = useRef<HTMLInputElement>(null);
  const editOpeners = useRef<Record<string, HTMLButtonElement | null>>({});
  const focusRequest = useRef<"" | "new-form" | "new-opener" | "edit-form" | `edit-opener:${string}`>("");
  useEffect(() => {
    const req = focusRequest.current;
    if (req === "new-form") newFormFirst.current?.focus();
    else if (req === "new-opener") newOpener.current?.focus();
    else if (req === "edit-form") editFormFirst.current?.focus();
    else if (req.startsWith("edit-opener:")) editOpeners.current[req.slice("edit-opener:".length)]?.focus();
    focusRequest.current = "";
  });
  // editing is the rule whose form is open — one at a time, because the form
  // it opens is the same component the create card uses.
  const [editing, setEditing] = useState("");
  const [edit, setEdit] = useState<RuleFormValue>(BLANK);
  const [editBase, setEditBase] = useState<RuleFormValue>(BLANK);

  // override runs a pause or a resume. Neither parks a draft — an override
  // applies at once (D3) — so neither touches `pending`.
  const override = async (key: string, fn: () => Promise<unknown>) => {
    setErr(null);
    setWorking((w) => ({ ...w, [key]: true }));
    try {
      await fn();
    } catch (ex) {
      // A refusal never starts an apply, so nothing is coming on the stream to
      // settle this row: it stops waiting here, and only this row.
      setWorking((w) => {
        const next = { ...w };
        delete next[key];
        return next;
      });
      setErr({ card: key, message: errMsg(ex) });
    }
  };

  const load = async () => {
    try {
      const v = await api.rules();
      setView(v);
    } catch (ex) {
      // The last good view stays on screen: a failure after a save must never
      // leave a household unable to tell whether the change landed.
      setErr({ card: "screen", message: errMsg(ex) });
    }
  };

  // save sends one write and, on success, re-reads the view. A refusal lands
  // on the card that sent it and nowhere else.
  const save = async (card: string, fn: () => Promise<RulesResult>, onSuccess?: () => void, scope = "") => {
    if (savingRef.current === card) return;
    savingRef.current = card;
    setSaving(card);
    setErr(null);
    setOutcome(null);
    try {
      const res = await fn();
      refresh();
      // The count can only exist in the answer that also parks the draft, so
      // the sentence is rendered with the offer to review: spec §5 asks for
      // it "before the draft is parked", and the offer itself is the docked
      // tray. Wave B2: the sentences live in the card of THIS save, keyed
      // per save; they claim the focus exactly when the control that saved
      // was unmounted by its own action (the form closing).
      setOutcome({
        card, n: ++seq.current,
        addressed: addressLine(res.addressed, namedFor(scope, devices)),
        nextJoin: nextJoinLine(res.nextJoin ?? []),
        warning: res.warning ?? "",
        claims: onSuccess !== undefined,
      });
      onSuccess?.();
      await load();
    } catch (ex) {
      setErr({ card, message: errMsg(ex) });
    } finally {
      savingRef.current = "";
      setSaving("");
    }
  };

  const alertFor = (card: string) =>
    err?.card === card ? <p className="err" role="alert">{err.message}</p> : null;
  // Wave B2 (fix round 1 + fix round 2): each card's outcome region is ONE
  // node for the life of the card — empty before any outcome, same element
  // through every one. A save that unmounted its own control (a form
  // closing) claims the focus for its event; a save whose control survived
  // (the switch, Pause, Remove) is announced where the household already
  // is. OutcomeRegion keeps the identity; the claim is an effect keyed to
  // the event, never a swap of component types.
  const outcomeFor = (card: string) => (
    <OutcomeRegion
      claim={outcome !== null && outcome.card === card && outcome.claims ? outcome.n : undefined}
    >
      {outcome !== null && outcome.card === card ? (
        <>
          {outcome.addressed !== "" && <span>{outcome.addressed}</span>}
          {outcome.nextJoin !== "" && <span> {outcome.nextJoin}</span>}
          {outcome.warning !== "" && (
            <span>
              <br />
              <StatusDot tone="warn" label="Already blocked" /> {outcome.warning}
            </span>
          )}
        </>
      ) : (
        ""
      )}
    </OutcomeRegion>
  );
  useEffect(() => {
    api.groups().then(setGroups).catch(() => setGroups([]));
    api.devices().then(setDevices).catch(() => setDevices([]));
    void load();
    // The stream carries no id to say WHICH apply finished, so any terminal
    // phase settles the card and re-reads: re-reading is the right answer
    // whichever apply it was, and the alternative is a card that waits for
    // ever on an event it cannot recognise.
    return openStream({
      onApply: (p) => {
        if (!isTerminalApplyPhase(p.phase)) return;
        setWorking({});
        void load();
      },
    });
  }, []);

  // D11 (P6): the counters move while the page is open, so the cards' own
  // numbers are re-read every minute. What is merged is the COUNTERS and the
  // facts behind the sentence they feed: hits, reachesNobody — which
  // hitsLine reads first, because "Matched 0 times" is a lie about a rule
  // loaded and matching no packet at all (finding 23) — and countable (finding
  // 40i). All three are the server's own answer, and a rule starts reaching
  // somebody through an apply this page never made (a device reserved into the
  // group it scopes), so a read that left reachesNobody behind would keep
  // saying "Matches no device yet" over a rule that is matching packets.
  // countable moves the same way, when another session gives a block for
  // every device its times. A rule's words, an open form and a
  // half-typed field belong to the household, and a read nobody asked for must
  // not rewrite them. A hidden tab is not being read at all, and a read that
  // fails changes nothing and says nothing — nobody asked for it, so there is
  // nothing to report.
  useEffect(() => {
    const timer = setInterval(() => {
      if (document.visibilityState !== "visible") return;
      void api.rules()
        .then((v) => {
          setView((prev) => {
            if (!prev) return prev;
            const read = new Map(v.rules.map((r) => [r.key, r]));
            return {
              ...prev,
              rules: prev.rules.map((r) => {
                const fresh = read.get(r.key);
                return fresh
                  ? { ...r, hits: fresh.hits, reachesNobody: fresh.reachesNobody, countable: fresh.countable }
                  : r;
              }),
            };
          });
        })
        .catch(() => {});
    }, COUNTS_EVERY);
    return () => clearInterval(timer);
  }, []);
  if (!view) {
    return (
      <main aria-busy={err?.card !== "screen"}>
        {err?.card === "screen" ? <p className="err" role="alert">{err.message}</p> : "Loading…"}
      </main>
    );
  }
  const v = view;
  return (
    <main className="aw-stack">
      {/* The docked tray (§5.1) sits at the top of the page on every screen
          that can park a change; the sheet fixes it above the tab bar. */}
      <PendingBanner />
      {/* The page's h1 is the shell's — the app bar names this screen
          (spec §4.1); the screen renders none of its own. */}
      {err?.card === "screen" && <p className="err" role="alert">{err.message}</p>}
      {v.rules.map((r) => (
        <Card as="section" key={r.key}>
          <h2>{r.name}</h2>
          <div className="row">
            <StatusDot tone={stateTone(r)} label={stateLine(r)} />
            <span className="muted">{hitsLine(r)}</span>
          </div>
          <p>{r.action === "allow" ? "Allows" : "Blocks"} <span>{r.target}</span></p>
          <p className="muted">For <span>{r.scope}</span></p>
          {/* A website allow kept with a scope or times from before O5 of
              the launch-safety spec: each line it had stays, with what the
              router does under it. */}
          {websiteAllow(r.action, r.targetRaw.type) && r.scopeKind !== "all" && (
            <p className="muted">Who it's for isn't used: website allows apply to every device.</p>
          )}
          {r.schedule !== "" && <p className="muted">{r.schedule}</p>}
          {websiteAllow(r.action, r.targetRaw.type) && r.schedule !== "" && (
            <p className="muted">Times aren't used: website allows apply at all times.</p>
          )}
          <label htmlFor={`on-${r.key}`}>
            <input
              id={`on-${r.key}`}
              name={r.key}
              type="checkbox"
              checked={r.enabled}
              // In flight: aria-disabled + ignored change (Wave B1 §2) — the
              // box the household just toggled keeps the focus, and `checked`
              // comes from the server's view, so it snaps back on its own.
              aria-disabled={saving === r.key ? "true" : undefined}
              onChange={(e) => {
                if (saving === r.key) return;
                void save(r.key, () => api.patchRule(r.key, { enabled: e.target.checked }));
              }}
            />{" "}
            On
          </label>
          {alertFor(r.key)}
          {r.paused ? (
            <Button
              variant="quiet"
              disabled={!!working[r.key]}
              onClick={() => void override(r.key, () => api.resumeRule(r.key))}
            >
              Resume
            </Button>
          ) : (
            <>
              <label htmlFor={`pause-${r.key}`}>Pause for</label>
              <select
                id={`pause-${r.key}`}
                value={choice[r.key] ?? PAUSE_CHOICES[0].id}
                onChange={(e) => setChoice({ ...choice, [r.key]: e.target.value })}
              >
                {PAUSE_CHOICES.map((c) => (<option key={c.id} value={c.id}>{c.label}</option>))}
              </select>
              <Button
                variant="quiet"
                disabled={!!working[r.key]}
                onClick={() => {
                  const id = choice[r.key] ?? PAUSE_CHOICES[0].id;
                  const c = PAUSE_CHOICES.find((x) => x.id === id) ?? PAUSE_CHOICES[0];
                  void override(r.key, () => api.pauseRule(r.key, c.body));
                }}
              >
                Pause
              </Button>
            </>
          )}
          {working[r.key] && <p aria-live="polite">{r.paused ? "Letting this rule run again now…" : "Pausing this rule now…"}</p>}
          {/* Edit sits between the pause control and Remove: §7's floor is
              that two opposite actions are never adjacent, and the
              temporary (pause) and the destructive (remove) are the pair
              this card carries. The edit form opens between them too, so
              with the form open the two are a card apart. Edit and Remove
              are themselves opposite actions (Wave B3 §3), so they ride as
              ONE group at the sheet's 12 px rhythm — never touching at 0 px
              as bare siblings. Remove parks a draft, so the separation is
              its only guard (spec §9's corrected F5). */}
          <div className="aw-row-actions">
            <Button
              variant="quiet"
              ref={(el) => { editOpeners.current[r.key] = el; }}
              onClick={() => {
                const seeded = seedFrom(r);
                focusRequest.current = editing === r.key ? "" : "edit-form";
                setEditing(editing === r.key ? "" : r.key);
                setEdit(seeded);
                setEditBase(seeded);
              }}
            >
              Edit
            </Button>
            {/* No dialog in front of this: deleteRule parks a draft, so the
                removal passes through the same review-and-apply gate as every
                other change (spec §9's corrected F5, pinned by test). */}
            <Button
              variant="danger"
              disabled={saving === r.key}
              onClick={() => void save(r.key, () => api.deleteRule(r.key))}
            >
              Remove
            </Button>
          </div>
          {/* The save's outcome lands in THIS card (§2), keyed per save (§1):
              the form's submit unmounted with the form, so the sentence takes
              the focus; a switch/pause/remove save announces without moving
              the focus its control still holds. */}
          {outcomeFor(r.key)}
          {editing === r.key && (
            <form
              className="stack"
              onSubmit={(e) => {
                e.preventDefault();
                void save(r.key, () => api.patchRule(r.key, rulePatchFrom(edit, editBase)), () => setEditing(""), edit.scope);
              }}
            >
              <RuleFields id={`e-${r.key}`} value={edit} onChange={setEdit} groups={groups} devices={devices} firstFieldRef={editFormFirst} />
              {/* An untouched Save would send an empty patch, which the
                  server answers "There's nothing new to save." — a refusal
                  for a change nobody made. The M2a bench run found that the
                  hard way (forms/dirty.ts), so the button is off until something
                  really moved, and off again if the target box was emptied:
                  the form opens with the rule's own target in it, and a rule
                  with no target at all is not a rule. */}
              <Button
                type="submit"
                variant="primary"
                disabled={
                  saving === r.key ||
                  edit.targetValue.trim() === "" ||
                  Object.keys(rulePatchFrom(edit, editBase)).length === 0
                }
              >
                Save
              </Button>
              <Button
                variant="quiet"
                onClick={() => {
                  focusRequest.current = `edit-opener:${r.key}`;
                  setEditing("");
                }}
              >
                Cancel
              </Button>
            </form>
          )}
        </Card>
      ))}
      {v.rules.length === 0 && (
        <Card as="section">
          <p>No rules yet. A rule blocks or allows something for some of your devices.</p>
        </Card>
      )}
      <Card as="section">
        <h2>New rule</h2>
        {!adding ? (
          <Button
            variant="quiet"
            ref={newOpener}
            onClick={() => {
              focusRequest.current = "new-form";
              setAdding(true);
              setForm(BLANK);
            }}
          >
            Add a rule
          </Button>
        ) : (
          <form
            className="stack"
            onSubmit={(e) => {
              e.preventDefault();
              void save("new", () => api.createRule(rulePatchFrom(form, null)), () => {
                setAdding(false);
                setForm(BLANK);
              }, form.scope);
            }}
          >
            <RuleFields id="new" value={form} onChange={setForm} groups={groups} devices={devices} firstFieldRef={newFormFirst} />
            <Button type="submit" variant="primary" disabled={saving === "new" || form.targetValue.trim() === ""}>Add this rule</Button>
            <Button
              variant="quiet"
              onClick={() => {
                focusRequest.current = "new-opener";
                setAdding(false);
              }}
            >
              Cancel
            </Button>
          </form>
        )}
        {alertFor("new")}
        {outcomeFor("new")}
      </Card>
    </main>
  );
}
