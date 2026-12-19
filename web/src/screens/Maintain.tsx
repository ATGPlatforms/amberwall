import { Fragment, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  api, ApiError, openStream,
  type AdoptResult, type ApplyProgress, type AuditReport, type Draft, type DriftItem, type DriftReport,
  type FindingDevice, type Preview, type PreviewLine, type Problem, type RouterInfo, type Version,
} from "../api";
import { placeOf } from "../attention";
import { AuditCard } from "../components/AuditCard";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { ConfirmLink } from "../components/ConfirmLink";
import { Diff } from "../components/Diff";
import { usePendingCount } from "../components/PendingBanner";
import { FocusOnMount } from "../components/FocusOnMount";
import { LoadFailed } from "../components/LoadFailed";
import { StatusDot } from "../components/StatusDot";
import { TechnicalDetails } from "../components/TechnicalDetails";
import { errMsg, placeRefusal } from "../errMsg";
import { alarmTitle, checkedLabel, fmtAgo, fmtClock, isTerminalApplyPhase } from "../format";

// SOURCE_LABELS keeps RouterOS/engine vocabulary out of the primary label: the
// history reads as sentences, not as enum values.
const SOURCE_LABELS: Record<string, string> = {
  adopt: "Adopted as it was",
  "adopt-converge": "Adopted and brought into line",
  import: "Configuration replaced",
  network: "Network settings changed",
  protect: "Protection settings changed",
  rules: "Rules or bedtime changed",
  // M5c (M5b-2): remote access records its own source (reconcile/vpn.go).
  vpn: "Remote access settings changed",
  reassert: "Router put back the way it was",
  // M5b (spec §6.5): Finish drafts the current version's own choices, so the
  // earlier changes that never reached the router go with the next apply.
  finish: "Finished earlier changes",
  takeover: "Set up from scratch",
  "audit-fix": "Security fix applied",
  // An override records its own source (spec §4.2). These rows are hidden by
  // default (decision 1), so these labels are what a household reads once they
  // have asked to see them — the version's own summary, "Paused Kids iPad",
  // says which subject on the muted line beneath.
  pause: "Something was paused",
  resume: "A pause ended",
};

export function sourceLabel(source: string): string {
  if (SOURCE_LABELS[source]) return SOURCE_LABELS[source];
  if (source.startsWith("rollback:")) return `Undone back to change ${source.slice("rollback:".length)}`;
  return source;
}

// ApplyProgressLine is the one sentence an apply's progress reads as,
// shared (fix round 1, Important 2) by the pending-change card below and the
// standalone "Applying a change" card that shows the same progress when a
// maintenance-kind audit fix is running with no draft behind it at all.
// Fix round 1 (Task 13): the line is a FocusOnMount slot — the confirm
// dialog's restore lands on an Apply button the same commit disabled, and
// without this the household's place was <body> while the apply ran. The
// focus is the reading position on the live region (role=status is
// implicitly aria-live=polite), so every phase update announces where they
// already are. A change that did not work says what is known of the router
// (failedChangeSentence), then the server's own sentence for the error, when
// it has one (words). The error itself waits in a closed Technical details
// directly after the line, outside the live region, as the take-over shows its
// errors, unless it says no more than those words. A change with nothing to
// send to the router says the router already had it. The apply's warnings
// follow as a list: each says its sentence, and the error behind it, when
// there is one, waits in the warning's own closed Technical details.
// pendingAbove is set in the pending change's card when the apply was that
// change's own: the change above the line is then what is still to do.
// pendingEmpty is set in that card too, when the pending change, read again
// from the router, now alters nothing: the whole change was kept.
function ApplyProgressLine({ progress, claimFocus = true, pendingAbove = false, pendingEmpty = false }: {
  progress: ApplyProgress | null; claimFocus?: boolean; pendingAbove?: boolean; pendingEmpty?: boolean;
}) {
  if (!progress) return null;
  const ended = progress.phase === "aborted" || progress.phase === "failed";
  const warnings = progress.warnings ?? [];
  const line = (
    <FocusOnMount role="status" claimFocus={claimFocus}>
      {progress.phase === "op" && `Change ${progress.index} of ${progress.total}`}
      {progress.phase === "probe" && "Checking that your router is still healthy…"}
      {progress.phase === "committing" && "Keeping the change…"}
      {/* M3b (spec §5): the list sync holds the same lock an apply does and
          reports this phase for exactly that span, on the same event. */}
      {progress.phase === "lists" && "Amberwall is updating the router's lists…"}
      {progress.phase === "done" && (progress.total === 0
        ? "Your router already had this change, and it is healthy."
        : "The change was applied and your router is healthy.")}
      {/* The server waits for the router to finish putting a failed change
          back before it says "aborted", and says "reverting" meanwhile. */}
      {progress.phase === "reverting" && "The change did not work. Putting your router back…"}
      {ended && failedChangeSentence(progress, pendingAbove, pendingEmpty)}
      {ended && progress.words && ` ${progress.words}`}
    </FocusOnMount>
  );
  return (
    <>
      {line}
      {ended && <TechnicalDetails detail={progress.message === progress.words ? "" : progress.message ?? ""} />}
      {warnings.length > 0 && (
        <ul className="plain">
          {warnings.map((w, i) => (
            <li key={i} className="row">
              <StatusDot tone="warn" label="Check this" />
              <span>{w.words}</span>
              <TechnicalDetails detail={w.detail ?? ""} />
            </li>
          ))}
        </ul>
      )}
    </>
  );
}

// failedChangeSentence is what a change that did not work says, by what is
// known of the router afterwards: the outcome the server sends with the event
// that ends it. Only a change safe mode was seen to put back says it was put
// back, and an end with no outcome says only that the change did not work.
// After a restart, the pending change, its review read again from the router,
// is what is still to do when the apply was its own; otherwise the change is
// tried again. Keeping a change can fail before the scheduler guard has
// removed its restore, so a change that could not be kept gives the restore's
// time when there is one. When the pending change, read again, alters nothing,
// the restart kept the whole change, and the line says so.
function failedChangeSentence(p: ApplyProgress, pendingAbove: boolean, pendingEmpty: boolean): string {
  switch (p.outcome) {
    case "put-back":
      return "The change did not work, so your router was put back.";
    case "restarted":
      if (pendingAbove && pendingEmpty) {
        return "Your router restarted during the change, but it kept the whole change.";
      }
      return pendingAbove
        ? "Your router restarted during the change, so it may have kept part of it. The pending change above is " +
          "what is still to do: apply it to finish the change. Discarding it leaves your router as the restart left it."
        : "Your router restarted during the change, so it may have kept part of it. Try the change again to finish it.";
    case "unconfirmed":
      return "The change did not work, and Amberwall could not confirm your router was put back.";
    case "scheduled":
      return `The change did not work. Your router will put it back${p.restoreAt ? ` at ${fmtClock(p.restoreAt)}` : ""} ` +
        "by restarting with the settings it had before.";
    case "unprotected":
      return "The change did not work. It was made without protection, so your router keeps whatever part of it went " +
        "through.";
    case "not-started":
      return "The change could not start, so nothing on your router was changed.";
    case "release-failed":
      return p.restoreAt
        ? "The change passed its checks, but Amberwall could not finish keeping it, so your router may put it back at " +
          `${fmtClock(p.restoreAt)} by restarting with the settings it had before.`
        : "The change passed its checks, but Amberwall could not finish keeping it, so your router may undo it by " +
          "itself.";
    case "nothing-sent":
      return "Nothing was sent; your router failed its health check.";
  }
  return "The change did not work.";
}

// FindingDevices is the line under a finding's sentence naming the devices
// connected there now (M5c spec §4.5): who is there, not who will fail, since
// the sentence carries the consequence. Five at most, each a link to its own
// page, then how many more; a device set up for remote access has no page,
// so its name is not a link. With nothing known, no line at all. The links
// sit inline in the sentence, never as .aw-link: running text is the one
// place a link may be smaller than a finger (targets.spec.ts).
const SHOWN_DEVICES = 5;

function FindingDevices({ devices }: { devices?: FindingDevice[] }) {
  if (!devices || devices.length === 0) return null;
  const shown = devices.slice(0, SHOWN_DEVICES);
  const more = devices.length - shown.length;
  return (
    <div className="muted">
      Connected there now:{" "}
      {shown.map((d, i) => (
        <Fragment key={i}>
          {i > 0 && (i === shown.length - 1 && more === 0 ? " and " : ", ")}
          {d.id !== undefined ? <Link to={`/devices/${d.id}`}>{d.name}</Link> : d.name}
        </Fragment>
      ))}
      {more > 0 && ` and ${more} more`}
    </div>
  );
}

// adoptField is where the Adopt form says each problem of a refusal (M5c
// Task 17): the address beside its box; the names of the router's certificate
// and of Amberwall's key file on the screen's alert line, because the form
// never sends them and has no box for them; and everything else, which is the
// document's, beside the document.
function adoptField(path: string): string {
  if (path === "hostIp") return "host";
  if (path === "certName" || path === "sshKeyFile") return "";
  return "doc";
}

// frozenSentence is the frozen pending change's sentence (launch-safety spec
// O1): the change was made for the router Amberwall set up, and a different
// one is connected now. The serial shows only when the router Amberwall set
// up has one: a host key means nothing to a household.
function frozenSentence(serial?: string): string {
  const setUp = serial ? `the router Amberwall set up (serial ${serial})` : "the router Amberwall set up";
  return `This change was made for ${setUp}. The router connected now is a different one, so Amberwall won't send it anything. Connect the first router again to apply this change, or discard it.`;
}

export function Maintain() {
  // A discard empties the draft: the shell's count must hear about it (Wave
  // C §2) or the top-bar button would go on offering a review of nothing.
  const { refresh } = usePendingCount();
  const [versions, setVersions] = useState<Version[] | null>(null);
  // reload's failure has its own state (fix wave finding 6): it renders at
  // the gate while versions is still null, and at the foot beside the shared
  // err afterwards — never IN the shared err, which nine other writers fill.
  const [versionsErr, setVersionsErr] = useState("");
  // Launch-safety spec O1: whether Amberwall manages the router connected now
  // is the router's own answer (GET /router), not the history's length. A
  // Disconnect keeps the versions, so a history no longer means a router
  // Amberwall looks after. router stays null until a read succeeds, and a
  // failed first read says so at the gate, as a failed version load does
  // (B3): a failure is never "unmanaged".
  const [router, setRouter] = useState<RouterInfo | null>(null);
  const [routerErr, setRouterErr] = useState("");
  const [intent, setIntent] = useState("");
  const [hostIp, setHostIp] = useState("");
  // The Adopt form's refused problems beside their fields, keyed by
  // adoptField's names.
  const [adoptFields, setAdoptFields] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  // The drift row's ignore note, asked in the house (Task 15 fix round 1):
  // window.prompt was the last browser dialog in web/src — the same class
  // the confirms were banned for (focus defaults into the browser's own
  // UI, nothing in the app carries the question), and no-alert finally
  // caught it because every earlier grep only ever said "confirm". The
  // inline form replaces it; the item is the form's key, so only one row
  // asks at a time.
  const [ignoring, setIgnoring] = useState<string | null>(null);
  const [ignoreNote, setIgnoreNote] = useState("");
  const [adopt, setAdopt] = useState<AdoptResult | null>(null);
  const [script, setScript] = useState("");
  const [exported, setExported] = useState<{ text: string; revealed: boolean } | null>(null);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [plan, setPlan] = useState<Preview | null>(null);
  // frozen is launch-safety spec O1's frozen pending change: its review was
  // refused because the router connected is not the one Amberwall set up.
  // The change is kept for that router, so its card stays, with no plan and
  // no Apply button.
  const [frozen, setFrozen] = useState(false);
  const [progress, setProgress] = useState<ApplyProgress | null>(null);
  // applying holds from the moment Apply is clicked (or a running apply is
  // caught up on mount) until a terminal SSE phase arrives, or the apply
  // request itself fails synchronously — never derived from `progress` alone
  // (fix round 1, item 1): progress?.phase === "op" was false during "probe"
  // and "committing" too, so the button re-enabled mid-apply and a second
  // click could reach the server while the first apply was still running.
  const [applying, setApplying] = useState(false);
  // Wave B1 fix round 1: whether THIS client started the apply. Only a local
  // start (the Apply click, the confirm dialog, or the mount catch-up, where
  // focus has no household claim yet) lets the progress line claim focus; a
  // foreign apply — any other client's, straight off the stream — announces
  // through the live region and leaves the household's focus where it is.
  const [applyIsLocal, setApplyIsLocal] = useState(false);
  // A local claim lasts for ONE attempt's outcome. It survives the terminal
  // event on purpose: the standalone card's line mounts only after the
  // terminal event's draft reload has unmounted the pending card, and that
  // line is the household's own outcome — the button they pressed has
  // unmounted. But once the outcome itself is gone — progress cleared by
  // Dismiss or a superseding audit, and nothing applying — the flag returns
  // to false, so the NEXT apply is judged on its own and a foreign one
  // cannot take a focus a household control holds. (Wave B1 fix round 2.)
  useEffect(() => {
    if (progress === null && !applying) setApplyIsLocal(false);
  }, [progress, applying]);

  // A list sync holds the apply lock and reports the phase "lists" on the
  // apply stream. Its end puts back the last apply's progress, marked
  // restored, and no change ended with it: the page shows again what it
  // showed before the sync. beforeSync holds that from the sync's first
  // "lists" event to its end (null when there was nothing to show, or the
  // page opened during the sync), and is undefined at any other time.
  // shownProgress is `progress` for the stream's handlers, which are
  // registered once; every handler that changes progress also sets it at
  // once, so a sync that starts the moment a change or another sync ends, or
  // an audit clears a change's line, remembers what the page then showed,
  // even when both events arrive before the page renders.
  const shownProgress = useRef<ApplyProgress | null>(null);
  useEffect(() => {
    shownProgress.current = progress;
  }, [progress]);
  const beforeSync = useRef<ApplyProgress | null | undefined>(undefined);
  const [applyErr, setApplyErr] = useState("");
  // Wave B2 §1: the progress line is keyed PER APPLY ATTEMPT this client
  // starts — a repeated attempt is a new event, and its line claims the
  // focus the way the first one did, even when the line stayed mounted
  // through the failure it follows (a terminal failed phase keeps
  // `progress` non-null). The mount catch-up (applyCurrent) does NOT bump
  // the attempt: it renders the line for the first time on this client, so
  // the mount itself is the claim, and the running apply is not this
  // client's event.
  const [applyAttempt, setApplyAttempt] = useState(0);
  // ...and the error slot is keyed per failure for the same reason.
  const applyErrSeq = useRef(0);
  const seq = useRef(0);
  // §1: the standalone "Applying a change" card leaves while holding the
  // focus (the audit clearing a done line, or its own Dismiss). The
  // household's place goes to the security card's heading, which takes the
  // leaving card's place on screen — but ONLY when the focus was inside the
  // leaving card: an audit from the daily scheduler must never move a focus
  // the household holds elsewhere.
  const securityHeading = useRef<HTMLHeadingElement>(null);
  const standaloneHadFocus = useRef(false);
  // §1: Discard's outcome stands where the pending card was, keyed per
  // discard. `discarded > 0 && no pending card` is the render condition: a
  // NEW draft (a rollback parking one) replaces the sentence with the card.
  const [discarded, setDiscarded] = useState(0);
  // §1 + §2: the drift card's outcomes, keyed per event — a successful
  // Ignore and a Stop ignoring both unmount the control that asked (the
  // form closes; the row re-renders to its other state).
  const [driftOutcome, setDriftOutcome] = useState<{ n: number; verb: "leave" | "point"; summary: string } | null>(null);
  // The drift-ignore form's Cancel hands the focus back to that item's
  // "Ignore this" — the opener the form replaced.
  const ignoreOpeners = useRef<Record<number, HTMLButtonElement | null>>({});
  const ignoreOpenerRow = useRef(-1);
  const focusRequest = useRef<"" | "ignore-opener">("");
  useEffect(() => {
    if (focusRequest.current === "ignore-opener") {
      ignoreOpeners.current[ignoreOpenerRow.current]?.focus();
    }
    focusRequest.current = "";
  });
  // The standalone card's shown-ness, and the effect that serves the
  // hand-off when it ends.
  const standaloneShown = (!!progress || applying) && !(draft && plan);
  useEffect(() => {
    if (!standaloneShown && standaloneHadFocus.current) {
      standaloneHadFocus.current = false;
      securityHeading.current?.focus();
    }
  }, [standaloneShown]);
  // applyEpoch/applyError are fix round 2's own seam into AuditCard (ruling
  // R48): the epoch bumps on every terminal apply phase, which is the one
  // thing a maintenance-kind audit fix's own outcome actually waits on (the
  // audit itself may never re-run at all — a failed apply — or may re-run
  // and read an unchanged level/reason regardless — a time-based check).
  // `applyError` carries that phase's own message when it was aborted/failed,
  // distinct from `applyErr` above, which is the *synchronous* apply-request
  // failure the pending-change card's own alert shows. `applyWords` carries
  // that phase's own household sentence beside it, when it has one.
  const [applyEpoch, setApplyEpoch] = useState(0);
  const [applyError, setApplyError] = useState<string | undefined>(undefined);
  const [applyWords, setApplyWords] = useState<string | undefined>(undefined);
  const [force, setForce] = useState(false);
  // diffs holds each history row's "What changed?" state, keyed by version id:
  // closed until first clicked, fetched once and cached from then on (a
  // second click only toggles visibility), with a failure kept as the row's
  // own plain sentence rather than a page-wide alert.
  const [diffs, setDiffs] = useState<Record<number, { open: boolean; lines?: PreviewLine[]; err?: string }>>({});
  const [rollbackErr, setRollbackErr] = useState<Record<number, string>>({});
  const [rollbackNotice, setRollbackNotice] = useState("");
  // rollbackWarning is the server's own sentence about what undoing to a
  // version brings back with it, or "". It is the server's and not this
  // screen's for the reason Rules.tsx's blocklist warning is: only the server
  // holds the document being restored — and, for whether a pause in it still
  // has an end behind it, the deadline table beside it.
  const [rollbackWarning, setRollbackWarning] = useState("");
  const [drift, setDrift] = useState<DriftReport | null>(null);
  const [removeAdds, setRemoveAdds] = useState(false);
  // The house confirms (Task 13). confirmingForce is the apply-without-
  // protection door: the one confirm on this screen whose tone is
  // CAUTIONARY (follow-up JJ) — it lowers the rollback guard, the thing
  // that stops a household locking themselves out, so its copy must say
  // what is being given up, not merely inform. confirming is the audited
  // reveal, which informs without discouraging.
  const [confirmingForce, setConfirmingForce] = useState(false);
  // The discard door (Wave B3 §3): Discard destroys the waiting change at
  // once, so it asks — unlike every action that only parks a draft.
  const [confirmingDiscard, setConfirmingDiscard] = useState(false);
  const [confirming, setConfirming] = useState<null | "reveal">(null);
  // reassertNotice is D25's answer to a silent press: re-assert only parks a
  // draft elsewhere on the page, so the button has to say something happened.
  // It clears on the next press and whenever a fresh drift report arrives — a
  // report is newer news than the press it followed.
  const [reassertNotice, setReassertNotice] = useState("");
  // finishedAt is the time of the draft "Finish these changes" parked (M5b
  // spec §6.6). The press answers as Put back's does (D25), "Ready to review
  // above", but its button leaves as the draft arrives, so the sentence is
  // where the household's place lands. It belongs to that draft alone: it
  // goes when the draft is applied, discarded or replaced, and a draft
  // parked before this visit never shows it.
  const [finishedAt, setFinishedAt] = useState("");
  const [audit, setAudit] = useState<AuditReport | null>(null);

  // showOverrides is the household's choice about the pause and resume rows.
  // showRef carries it into the mount-only stream effect below, which can
  // otherwise only ever call the reload it captured at mount — Alerts.tsx
  // keeps its own filter reachable the same way (P18). Without it, the next
  // versions event silently re-hides what they just asked to see.
  const [showOverrides, setShowOverrides] = useState(false);
  const showRef = useRef(false);
  // A failed load must never be read as "no versions": an empty array is
  // what managed (below) is computed from, so the old catch handed a network
  // blip the whole adopt form — the screen claimed Amberwall was not
  // managing the router it was managing (B3). versions stays null until a
  // load succeeds; a failed FIRST load says so at the gate with LoadFailed,
  // and an empty-but-successful load keeps the adopt form, which is correct
  // there. The failure goes to versionsErr, not the shared err: the clear
  // used to sit on the shared err, which adopt, drift, re-assert and
  // show/export/reveal also write — a background apply finishing fired
  // reload and wiped a failure the household was reading. Clearing
  // versionsErr on every call still lets a later successful reload take a
  // stale versions failure with it, and nothing else's.
  const reload = (overrides = showRef.current) => {
    setVersionsErr("");
    return api.versions(overrides).then(setVersions).catch((ex) => setVersionsErr(errMsg(ex)));
  };
  const toggleOverrides = () => {
    const next = !showOverrides;
    showRef.current = next;
    setShowOverrides(next);
    void reload(next);
  };
  // loadRouter re-reads whether Amberwall manages the router (O1): on mount,
  // and after the two things that make it managed, an adopt and an apply.
  const loadRouter = () => {
    setRouterErr("");
    return api.router().then(setRouter).catch((ex) => setRouterErr(errMsg(ex)));
  };
  useEffect(() => {
    reload();
    loadRouter();
  }, []);

  // The sentence belongs to the report it was said beside: a newer report — a
  // fetch, "Check now", the stream's own "drift" event — retires it, so no
  // path that stores one has to remember to (D25).
  useEffect(() => {
    setReassertNotice("");
  }, [drift]);

  // loadDrift re-reads the stored drift report (GET /drift never touches the
  // router — that is what "Check now" is for). A router that is not managed
  // yet has no drift card at all (gated on `managed` below); a read failure
  // on a managed router used to be treated as "nothing to show", which the
  // card rendered as "Last checked never." over an empty list — a failed
  // read speaking as emptiness on the security surface (F11). The failure is
  // now a state the card says; a last good report, labelled by its own
  // checkedAt, still outranks it.
  const [driftErr, setDriftErr] = useState("");
  const loadDrift = () =>
    api.drift()
      .then((d) => { setDrift(d); setDriftErr(""); })
      .catch((ex) => setDriftErr(errMsg(ex)));

  // loadAudit re-reads the stored hardening-audit report (GET /audit never
  // touches the router, same as loadDrift above) — unlike the drift card,
  // this one is not gated on `managed`: the card itself renders "has not
  // checked your router yet" before any router is even adopted, which is
  // honest with no round trip at all. A FAILED read is not honest in that
  // sentence — the card says the failure instead (F11), via loadError.
  const [auditErr, setAuditErr] = useState("");
  const loadAudit = () =>
    api.audit()
      .then((r) => { setAudit(r); setAuditErr(""); })
      .catch((ex) => { setAudit(null); setAuditErr(errMsg(ex)); });

  // loadAttention re-reads the settings in the current version that need
  // attention (spec §2.5). null is "not known": a failed read is never an
  // empty list (F11), so the card can say the read failed instead.
  const [attention, setAttention] = useState<Problem[] | null>(null);
  const [attentionErr, setAttentionErr] = useState("");
  const loadAttention = () =>
    api.attention()
      .then((a) => { setAttention(a.problems ?? []); setAttentionErr(""); })
      .catch((ex) => { setAttention(null); setAttentionErr(errMsg(ex)); });

  // ignoreIdFor finds the stored ignore row behind an ignored item, so "Stop
  // ignoring" can delete it: DriftItem itself only carries `ignored: true`,
  // not which ignore it corresponds to — that identity lives in the report's
  // separate `ignores` list, matched by menu plus whichever of key/fingerprint
  // the item actually has (an item is one or the other, never both — see
  // DriftItem.Ident on the Go side).
  const ignoreIdFor = (item: DriftItem): number | undefined =>
    drift?.ignores.find((ig) => ig.menu === item.menu &&
      (item.key ? ig.key === item.key : ig.fingerprint === item.fingerprint))?.id;

  // loadDraft re-reads the pending change and its preview together: a stale
  // plan (built from a draft that has since been discarded or superseded) is
  // worse than briefly showing nothing, so both are cleared together on any
  // failure (no draft, router unmanaged, etc.) rather than left mismatched.
  // fix round 1, item 4: a freshly loaded preview that is no longer refused
  // also resets `force` — a checkbox ticked for an earlier, larger or
  // differently-refused plan must never silently carry over and force an
  // apply that does not need it.
  const loadDraft = async () => {
    try {
      setDraft(await api.draft());
      const p = await api.preview();
      setPlan(p);
      setFrozen(false);
      if (!p.refused) setForce(false);
    } catch (ex) {
      // O1: a review refused because a different router is connected keeps
      // the change, frozen. Any other failure clears both, as before.
      const isFrozen = ex instanceof ApiError && ex.code === "different-router";
      setFrozen(isFrozen);
      if (!isFrozen) setDraft(null);
      setPlan(null);
    }
  };

  // doApply is the apply the Apply button starts — directly for a protected
  // change, or from the house dialog's confirm when the change cannot be
  // protected (Task 13). The old window.confirm ran mid-click; the dialog is
  // async, so the click only opens it and the confirm resumes here.
  const doApply = async (p: Preview) => {
    setApplyErr("");
    setApplying(true);
    setApplyIsLocal(true);
    setApplyAttempt((a) => a + 1);
    setProgress({ phase: "started", index: 0, total: p.opCount });
    try {
      await api.apply(p.liveHash, force);
    } catch (ex) {
      // fix round 1, item 1: this is "the apply request fails
      // synchronously" half of holding `applying` — the click
      // never actually started a run, so it must not leave the
      // button stuck disabled. But a live progress display is only
      // ever trustworthy from SSE/applyCurrent, so a 409 (most
      // often: an apply really is already running, from another
      // click or another client) must not blank it out here. A 409
      // that carries problems is the settings refused (M5c spec
      // §2.4): nothing started, and nothing would replace the line.
      setApplying(false);
      if (!(ex instanceof ApiError && ex.status === 409 && ex.problems.length === 0)) setProgress(null);
      setApplyErr(errMsg(ex));
      applyErrSeq.current += 1;
    }
  };

  // toggleDiff opens/closes a history row's inline diff, fetching it only on
  // first open (a version's rendered history never changes once written, so
  // there is nothing to refresh on a later click).
  const toggleDiff = async (id: number) => {
    if (diffs[id]) {
      setDiffs((prev) => ({ ...prev, [id]: { ...prev[id], open: !prev[id].open } }));
      return;
    }
    setDiffs((prev) => ({ ...prev, [id]: { open: true } }));
    try {
      const { lines } = await api.versionDiff(id);
      setDiffs((prev) => ({ ...prev, [id]: { open: true, lines } }));
    } catch (ex) {
      setDiffs((prev) => ({ ...prev, [id]: { open: true, err: errMsg(ex) } }));
    }
  };

  // doRollback fills the draft with version id's configuration and lets the
  // ordinary preview/apply pipeline take it from there (loadDraft is what
  // makes the pending-change card appear next). The answer also carries what
  // that configuration brings back with it — a pause with no end time behind
  // it, which is the one thing the parked draft's own diff cannot show.
  // doRollback clears all three of its own outcomes on entry, not just the
  // error: a failed undo beside the previous undo's notice and warning would
  // read as though the failure had parked that change and brought those
  // pauses back, and the warning is about a pause in a change that was never
  // parked at all.
  const doRollback = async (id: number) => {
    setRollbackErr((prev) => ({ ...prev, [id]: "" }));
    setRollbackNotice("");
    setRollbackWarning("");
    try {
      const res = await api.rollback(id);
      setRollbackNotice(`Undoing back to change ${id}`);
      setRollbackWarning(res.warning ?? "");
      await loadDraft();
    } catch (ex) {
      setRollbackErr((prev) => ({ ...prev, [id]: errMsg(ex) }));
    }
  };
  useEffect(() => {
    loadDraft();
    loadDrift();
    loadAudit();
    loadAttention();
    // fix round 1, item 2: catch up on a running apply immediately, so a
    // client that mounts (or reloads) mid-apply shows its real progress and
    // a disabled Apply button from the first render, rather than looking
    // idle until the next SSE event happens to arrive.
    api
      .applyCurrent()
      .then((s) => {
        if (s.running) {
          setApplying(true);
          setApplyIsLocal(true);
          setProgress(s.progress);
        }
      })
      .catch(() => {});
    const close = openStream({
      onApply: (p) => {
        if (p.phase === "lists" && beforeSync.current === undefined) {
          const shown = shownProgress.current;
          beforeSync.current = shown && shown.phase !== "lists" ? shown : null;
        }
        shownProgress.current = p;
        setProgress(p);
        const terminal = isTerminalApplyPhase(p.phase);
        setApplying(!terminal);
        if (terminal) {
          reload();
          loadRouter();
          loadDraft();
          setApplyEpoch((e) => e + 1);
          setApplyError(p.phase === "done" ? undefined : (p.message ?? ""));
          setApplyWords(p.phase === "done" ? undefined : p.words);
        }
      },
      // A list sync's end. No change ended, so nothing is read again and
      // the audit card hears of no apply. An end whose start the page never
      // saw clears only a sync's line.
      onApplyRestored: () => {
        const before = beforeSync.current;
        beforeSync.current = undefined;
        setApplying(false);
        if (before === undefined) {
          if (shownProgress.current?.phase === "lists") shownProgress.current = null;
          setProgress((p) => (p && p.phase === "lists" ? null : p));
          return;
        }
        shownProgress.current = before;
        setProgress(before);
      },
      // A version that became current has its own settings that need
      // attention (spec §2.5), so the list is read again with the history.
      onVersions: () => {
        reload();
        loadAttention();
      },
      onDrift: setDrift,
      onAudit: (a) => {
        setAudit(a);
        // Ruling R49 (amends R48): an audit event does not mean "an apply
        // just succeeded" — Manager.Audit also runs from the daily
        // scheduler, the wizard's step 9 and any client's own "Check now"
        // (round 2's premise was wrong). It only ever supersedes a `done`
        // sentence, which is the one a post-apply audit genuinely follows;
        // an aborted/failed sentence must survive an unrelated audit even
        // though the draft it explains stays mounted and unresolved
        // (manager_apply.go leaves a failed apply's draft in place). A
        // `done` sentence with the apply's warnings under it survives too,
        // until the household dismisses it: the audit follows every change
        // that worked within seconds, and would take them away unread. The
        // functional form reads whatever `progress` currently holds, not a
        // value captured when this handler was registered.
        const superseded = (p: ApplyProgress | null) => p?.phase === "done" && !p.warnings?.length;
        if (superseded(shownProgress.current)) shownProgress.current = null;
        setProgress((p) => (superseded(p) ? null : p));
      },
    });
    return close;
  }, []);

  if (versions === null || router === null) {
    // Try again reads again whichever of the two failed.
    const failed = versionsErr || routerErr;
    if (failed) {
      return (
        <LoadFailed message={failed} onRetry={() => {
          if (versions === null) void reload();
          if (router === null) void loadRouter();
        }} />
      );
    }
    return <main aria-busy="true">Loading…</main>;
  }
  const managed = router.managed;
  // The drift card's read failed and no report stands behind it (F11): the
  // card says so and omits the "Last checked" line, whose "never" would be
  // the failed read speaking.
  const driftUnread = driftErr !== "" && drift === null;
  // Discard's confirm, which both pending cards open: a frozen change can be
  // discarded too (O1). The default danger confirm is right here: discarding
  // destroys.
  const discardDialog = confirmingDiscard && (
    <ConfirmDialog
      title="Discard this change?"
      confirmLabel="Discard it"
      cancelLabel="Keep it"
      onConfirm={() => {
        setConfirmingDiscard(false);
        // B7: this was the one promise chain in the app with no .catch — a
        // failed delete looked like a click that did nothing.
        api.deleteDraft()
          .then(() => { setDiscarded((n) => n + 1); refresh(); return loadDraft(); })
          .catch((ex) => { setApplyErr(errMsg(ex)); applyErrSeq.current += 1; });
      }}
      onCancel={() => setConfirmingDiscard(false)}
    >
      Nothing has been sent to your router. Discarding deletes this waiting change, and it can&apos;t be brought
      back — you would have to make it again.
    </ConfirmDialog>
  );

  return (
    <main className="aw-stack">
      {!managed && (
        <Card as="section">
          <p>Amberwall is not managing this router's configuration yet.</p>
          <p className="muted">
            Paste the configuration document for this router. If the router already matches it, Amberwall
            simply starts keeping track. If it does not, you will see exactly what would change before
            anything is sent.
          </p>
          <form
            className="stack"
            onSubmit={async (e) => {
              e.preventDefault();
              setBusy(true);
              setErr("");
              setAdoptFields({});
              setAdopt(null);
              try {
                const res = await api.adopt({ intent, hostIp });
                setAdopt(res);
                if (res.managed) {
                  setIntent("");
                  // O1: the router is managed now, and the screen reads that
                  // from the router, as it reads the history. The change kept
                  // for the router Amberwall set up went with the adoption, so
                  // its frozen card goes too.
                  await Promise.all([reload(), loadRouter(), loadDraft()]);
                } else {
                  // The server parked the converge plan as the draft: show
                  // it (and its Apply button) now, not after a reload.
                  await loadDraft();
                }
              } catch (ex) {
                const placed = placeRefusal(ex, adoptField);
                setErr(placed.line);
                setAdoptFields(placed.fields);
              } finally {
                setBusy(false);
              }
            }}
          >
            <label htmlFor="mi">Your configuration document</label>
            <textarea id="mi" rows={10} value={intent} onChange={(e) => setIntent(e.target.value)}
              aria-invalid={adoptFields.doc ? true : undefined} aria-describedby={adoptFields.doc ? "mi-problem" : undefined} />
            {adoptFields.doc && <p id="mi-problem" className="err" role="alert">{adoptFields.doc}</p>}
            <label htmlFor="mh">Amberwall's address on your network</label>
            <input id="mh" value={hostIp} onChange={(e) => setHostIp(e.target.value)} placeholder="192.168.88.10" inputMode="decimal"
              aria-invalid={adoptFields.host ? true : undefined} aria-describedby={adoptFields.host ? "mh-problem" : undefined} />
            {adoptFields.host && <p id="mh-problem" className="err" role="alert">{adoptFields.host}</p>}
            <Button type="submit" variant="primary" disabled={busy || !intent || !hostIp}>
              {busy ? "Checking…" : "Adopt this router"}
            </Button>
          </form>
        </Card>
      )}

      {adopt && !adopt.managed && adopt.preview && (
        <Card as="section">
          <h2>Changes needed</h2>
          <p>
            Your router does not match this configuration yet —{" "}
            {adopt.preview.opCount === 1 ? "1 change is needed" : `${adopt.preview.opCount} changes are needed`}.
          </p>
          {/* Task 13: Diff's first real consumers. The sentences lead; the
              raw commands ride behind the collapsed disclosure, never on the
              surface (spec §1, the ruling the take-over wizard's wording
              serves). */}
          <Diff lines={adopt.preview.lines ?? []} changes={adopt.preview.changes ?? []} details />
          <p className="muted">Nothing has been sent to your router. Review and apply it below.</p>
        </Card>
      )}

      {draft && plan && (
        <Card as="section">
          <h2>Pending change</h2>
          <p className="muted">
            {plan.opCount} change{plan.opCount === 1 ? "" : "s"} · started from your {draft.source === "network" ? "network settings" : "configuration document"}
          </p>
          {/* Task 13: the review surface leads with the sentences and
              supplements with the change rows (§5.2); the raw commands ride
              behind the collapsed disclosure. A password-only draft (changes
              empty — the only changed property is write-only) still shows its
              sentence, which is the whole constraint §5.2 states. */}
          <Diff lines={plan.lines ?? []} changes={plan.changes ?? []} details />
          {plan.opCount === 0 && <p className="muted">This change would not alter anything on your router.</p>}
          {plan.findings.length > 0 && (
            <ul className="plain">
              {plan.findings.map((f, i) => (
                <li key={i} className="row">
                  <StatusDot tone={f.level === "fatal" ? "bad" : "warn"} label={f.level === "fatal" ? "Blocked" : "Check this"} />
                  <div>
                    <span>{f.message}</span>
                    <FindingDevices devices={f.devices} />
                  </div>
                </li>
              ))}
            </ul>
          )}
          {plan.refused ? (
            <>
              <p className="err">This change cannot be applied safely: {plan.refused}.</p>
              {/* M5c spec §4.1: the review judges exactly as the forced apply
                  will. Forced, a change with a Blocked finding is refused all
                  the same, and Apply stays disabled, so the box is offered
                  only when nothing blocks. */}
              {!plan.findings.some((f) => f.level === "fatal") && (
                <label htmlFor="force">
                  <input id="force" type="checkbox" checked={force}
                    // Wave B1 fix round 1: `applying` also flips from the apply
                    // stream (any client's apply) and the mount-time catch-up,
                    // so it can change while this box holds focus — the §2
                    // raw-control contract: aria-disabled while in flight,
                    // never `disabled`, and the change ignored while applying
                    // (the controlled box snaps back).
                    aria-disabled={applying ? "true" : undefined}
                    onChange={(e) => {
                      if (applying) return;
                      setForce(e.target.checked);
                    }} />{" "}
                  Apply it anyway, without protection
                </label>
              )}
            </>
          ) : (
            <p className="muted">{plan.guardText}</p>
          )}
          {/* §7/F13 (Wave B3 §3): Apply and Discard are opposite actions —
              one sends the change, the other destroys it — so they ride as
              ONE group at the sheet's 12 px rhythm, Apply first, instead of
              touching at 0 px as bare siblings. */}
          <div className="aw-row-actions">
            <Button
              variant="primary"
              // A review with nothing to do is a change the router already
              // has, after a restart that kept the whole change or a change
              // without protection that went through. The button records it,
              // so Amberwall's history keeps up with the router: the server
              // runs the empty apply as any other.
              disabled={plan.findings.some((f) => f.level === "fatal") || (!!plan.refused && !force) || applying}
              onClick={() => {
                // The Apply button is itself the confirmation for a protected
                // change (the preview already showed everything it will do).
                // Forcing an apply that could not be protected automatically
                // is a bigger step than a stray click should be able to take,
                // so it asks in the house dialog — which opens on the safe
                // answer, where a window.confirm's focus defaulted to OK and a
                // reflex Enter applied the change unprotected. The tone is the
                // cautionary one (follow-up JJ): this lowers the rollback
                // guard, the thing that stops a household locking themselves
                // out, so the copy says what is being given up.
                if (force) {
                  setConfirmingForce(true);
                  return;
                }
                void doApply(plan);
              }}
            >
              {plan.opCount === 0 ? "Record this change" : "Apply this change"}
            </Button>
            {/* Discard destroys the waiting change outright — deleteDraft is
                req<void>, it takes effect at once and never parks a draft —
                so, alone of this card's actions, it asks first (§9's rule).
                The dialog opens on the safe answer, "Keep it". */}
            <Button variant="quiet" disabled={applying} onClick={() => setConfirmingDiscard(true)}>
              Discard this change
            </Button>
          </div>
          {confirmingForce && (
            <ConfirmDialog
              title="Apply without protection?"
              confirmLabel="Apply it anyway"
              cancelLabel="Go back"
              onConfirm={() => {
                setConfirmingForce(false);
                void doApply(plan);
              }}
              onCancel={() => setConfirmingForce(false)}
            >
              This will be applied without protection — if it goes wrong, the router will not undo it for you. Only continue
              if you understand why this change cannot be applied safely.
            </ConfirmDialog>
          )}
          {discardDialog}
          <ApplyProgressLine key={applyAttempt} progress={progress} claimFocus={applyIsLocal}
            pendingAbove={progress?.draft === true} pendingEmpty={plan.opCount === 0} />
          {applyErr && (
            <>
              {/* Keyed per failure (§1): a second failed attempt is a new
                  event, and the sentence takes the focus again. */}
              <FocusOnMount key={applyErrSeq.current} role="alert" className="err">{applyErr}</FocusOnMount>
              <Button variant="quiet" onClick={loadDraft}>Review again</Button>
            </>
          )}
        </Card>
      )}

      {/* Launch-safety spec O1: the change waiting for the router Amberwall
          set up, while a different router is connected. It is kept for that
          router: it can be discarded here, and there is no Apply to press. */}
      {draft && frozen && (
        <Card as="section">
          <h2>Pending change</h2>
          <p>{frozenSentence(router.setUpSerial)}</p>
          <div className="aw-row-actions">
            <Button variant="quiet" onClick={() => setConfirmingDiscard(true)}>Discard this change</Button>
          </div>
          {discardDialog}
          {applyErr && <FocusOnMount key={applyErrSeq.current} role="alert" className="err">{applyErr}</FocusOnMount>}
        </Card>
      )}

      {/* §1: Discard's outcome stands where the pending card was. It yields
          to the card the moment a new draft exists (a rollback parking one),
          and it is keyed per discard so a second one says so again. */}
      {discarded > 0 && !(draft && plan) && (
        <FocusOnMount key={discarded} role="status">
          The change was discarded. Nothing was sent to your router.
        </FocusOnMount>
      )}

      {/* Ruling R47 (fix round 1, Important 2): a maintenance-kind audit fix
          never creates a draft, so the pending-change card above never
          mounts for it — but the same guarded apply pipeline still runs, and
          still emits the same `apply` SSE progress this card's own copy
          reads. Without this, that progress had nowhere to show at all.
          Ruling R48 (fix round 2), amended by R49 (fix round 3): a terminal
          phase used to sit here forever with nothing to clear it — now it
          grows a Dismiss button on any terminal phase. Only a `done`
          sentence with no warnings under it auto-dismisses on its own when
          the next `audit` SSE event arrives (the onAudit handler above only
          clears such a progress — an audit is not itself proof the apply
          succeeded, since it also runs from the daily scheduler, the wizard
          and any "Check now"). An aborted/failed sentence, or a `done` one
          with warnings, waits for the user's own Dismiss click, or for the
          next apply to start and overwrite it. */}
      {(progress || applying) && !(draft && plan) && (
        <Card
          as="section"
          onFocusCapture={() => { standaloneHadFocus.current = true; }}
          onBlurCapture={() => { standaloneHadFocus.current = false; }}
        >
          <h2>Applying a change</h2>
          <ApplyProgressLine key={applyAttempt} progress={progress} claimFocus={applyIsLocal} />
          {progress && isTerminalApplyPhase(progress.phase) && (
            <Button variant="quiet" onClick={() => setProgress(null)}>Dismiss</Button>
          )}
        </Card>
      )}

      <AuditCard
        headingRef={securityHeading}
        report={audit}
        loadError={auditErr}
        onReload={() => { setAuditErr(""); loadAudit(); }}
        // Wave D: an apply-kind fix parks a draft (audit_fix answers kind
        // "apply" with one) — the count must hear about it now, or the tray
        // and the desktop review button stay hidden until the next
        // navigation happens to re-read the preview.
        onChanged={() => { loadDraft(); loadAudit(); refresh(); }}
        applyEpoch={applyEpoch}
        applyError={applyError}
        applyWords={applyWords}
      />

      {managed && (
        <Card as="section" id="drift">
          <h2>Changes made outside Amberwall</h2>
          {driftUnread ? (
            <div className="stack">
              <p className="err" role="alert">{driftErr}</p>
              <Button variant="quiet" onClick={() => { setDriftErr(""); loadDrift(); }}>Try again</Button>
            </div>
          ) : drift?.error ? (
            // A failed check must never look like a clean one (I6,
            // whole-branch review): the items below (if any) are whatever
            // the last check that actually completed found, not this one,
            // so "Matches" would be a false all-clear the moment a read
            // fails.
            <p className="row">
              <StatusDot tone="warn" label="Could not check" /> <span>The last check could not complete: {drift.error}</span>
            </p>
          ) : drift?.items?.length === 0 ? (
            <p className="row">
              <StatusDot tone="ok" label="Matches" /> <span>Your router matches the configuration Amberwall has.</span>
            </p>
          ) : (
            <ul className="plain">
              {drift?.items?.map((d, i) => (
                <li key={i} className={d.ignored ? "row muted" : "row"}>
                  <StatusDot tone={d.ignored ? "muted" : "warn"} label={d.ignored ? "Ignored" : "Changed"} />{" "}
                  <span>{d.summary}</span>
                  {d.ignored ? (
                    <Button
                      variant="quiet"
                      onClick={() => {
                        const id = ignoreIdFor(d);
                        // §1 + §2: the row re-renders to its other state, so
                        // the control that asked is gone; the point-it-out
                        // sentence is the outcome, keyed per event.
                        if (id) {
                          api.unignoreDrift(id)
                            .then(() => {
                              loadDrift();
                              setDriftOutcome({ n: ++seq.current, verb: "point", summary: d.summary ?? "" });
                            })
                            .catch((ex) => setErr(errMsg(ex)));
                        }
                      }}
                    >
                      Stop ignoring
                    </Button>
                  ) : ignoring === String(i) ? (
                    <form
                      className="stack"
                      onSubmit={(e) => {
                        e.preventDefault();
                        api.ignoreDrift(d, ignoreNote.trim())
                          .then(() => {
                            setIgnoring(null);
                            setIgnoreNote("");
                            loadDrift();
                            // §1 + §2: the form's submit unmounted with the
                            // form; the leave-alone sentence is the outcome,
                            // in the drift card, keyed per event.
                            setDriftOutcome({ n: ++seq.current, verb: "leave", summary: d.summary ?? "" });
                          })
                          .catch((ex) => setErr(errMsg(ex)));
                      }}
                    >
                      {/* The question, verbatim from the prompt it replaced.
                          FocusOnMount is the destination (Task 15): the
                          "Ignore this" button that asked unmounted when the
                          form replaced it, and the question is where the
                          household's place lands — one Tab from the input. */}
                      <FocusOnMount role="status" className="muted">Why should Amberwall leave this alone?</FocusOnMount>
                      <div className="row">
                        <input
                          aria-label="Why Amberwall should leave this alone"
                          value={ignoreNote}
                          onChange={(e) => setIgnoreNote(e.target.value)}
                          placeholder="e.g. my VPN box needs it"
                        />
                        <Button type="submit" variant="quiet">Ignore it</Button>
                        <Button
                          variant="quiet"
                          onClick={() => {
                            focusRequest.current = "ignore-opener";
                            ignoreOpenerRow.current = i;
                            setIgnoring(null);
                            setIgnoreNote("");
                          }}
                        >
                          Cancel
                        </Button>
                      </div>
                    </form>
                  ) : (
                    <Button
                      variant="quiet"
                      ref={(el) => { ignoreOpeners.current[i] = el; }}
                      onClick={() => { setIgnoring(String(i)); setIgnoreNote(""); }}
                    >
                      Ignore this
                    </Button>
                  )}
                </li>
              ))}
            </ul>
          )}
          {driftOutcome !== null && (
            <FocusOnMount key={driftOutcome.n} role="status">
              {driftOutcome.verb === "leave"
                ? `Amberwall will leave this alone: ${driftOutcome.summary}.`
                : `Amberwall will point this out again: ${driftOutcome.summary}.`}
            </FocusOnMount>
          )}
          {!driftUnread && <p className="muted">Last checked {checkedLabel(drift?.checkedAt)}.</p>}
          <Button variant="quiet" onClick={() => api.checkDrift().then(setDrift).catch((ex) => setErr(errMsg(ex)))}>
            Check now
          </Button>
          {drift?.items?.some((d) => !d.ignored) && (
            <>
              <label htmlFor="rmadds">
                <input id="rmadds" type="checkbox" checked={removeAdds} onChange={(e) => setRemoveAdds(e.target.checked)}
                  aria-describedby={removeAdds ? "rmadds-note" : undefined} />{" "}
                Also remove anything that was added
              </label>
              {/* Launch-safety spec O4: the box also removes what someone
                  added by hand, which Amberwall can't put back. */}
              {removeAdds && (
                <p id="rmadds-note" className="muted">
                  This also removes things Amberwall didn't make. The review lists each one.
                </p>
              )}
              <Button
                variant="primary"
                onClick={() => {
                  // D25: clear on the press itself, then answer with the
                  // sentence once the server has taken the re-assert.
                  setReassertNotice("");
                  api
                    .reassert(removeAdds)
                    .then(() => {
                      setReassertNotice("Ready to review above");
                      // M5c (M5b-1): the press parked a draft, as Finish's
                      // does, so it tells the count now, as Finish does, or
                      // the tray and the review button wait for the next
                      // navigation.
                      refresh();
                    })
                    .then(loadDraft)
                    .catch((ex) => setErr(errMsg(ex)));
                }}
              >
                Put the router back
              </Button>
              {reassertNotice && <p aria-live="polite">{reassertNotice}</p>}
            </>
          )}
        </Card>
      )}

      {/* M5b (spec §6.6): the earlier changes that never reached the router,
          beside the drift card and under the alarm's own title. Each line is
          the review's own sentence for it. Only a managed router has any, so
          the card needs no gate of its own. It goes with the first check that
          finds none; a failed check keeps the stored list (Review Focus 4), so
          the card stays. */}
      {(drift?.leftovers?.length ?? 0) > 0 && (
        <Card as="section">
          <h2>{alarmTitle("unfinished_changes")}</h2>
          <ul className="plain">
            {drift?.leftovers?.map((l, i) => <li key={i}>{l.sentence}</li>)}
          </ul>
          {draft ? (
            // Finish would overwrite the waiting change (§6.5), and applying
            // that change finishes these too: every apply renders the whole
            // document.
            <p>You have a change waiting for review. Applying it will finish these too.</p>
          ) : (
            <Button
              variant="primary"
              onClick={() => {
                api
                  .finish()
                  .then((d) => {
                    setFinishedAt(d.at);
                    // A parked draft must reach the count now, as an
                    // apply-kind audit fix's does (Wave D), or the tray and
                    // the review button wait for the next navigation.
                    refresh();
                    return loadDraft();
                  })
                  .catch((ex) => setErr(errMsg(ex)));
              }}
            >
              Finish these changes
            </Button>
          )}
          {draft !== null && draft.at === finishedAt && (
            <FocusOnMount role="status">Ready to review above</FocusOnMount>
          )}
        </Card>
      )}

      {/* Spec §2.5: the settings in the current version that need
          attention, each with where it is changed, and nothing when none
          do. A failed read is not "none" (F11): the card says so instead,
          and offers the read again. */}
      {managed && attention !== null && attention.length > 0 && (
        <Card as="section">
          <h2>Some settings need attention</h2>
          <ul className="plain">
            {attention.map((p, i) => (
              <li key={i}>{p.message} {placeOf(p.path)}</li>
            ))}
          </ul>
        </Card>
      )}
      {managed && attentionErr !== "" && (
        <Card as="section">
          <h2>Settings that need attention</h2>
          <div className="stack">
            <p className="err">Amberwall could not check your settings: {attentionErr}</p>
            <Button variant="quiet" onClick={() => { setAttentionErr(""); loadAttention(); }}>Try again</Button>
          </div>
        </Card>
      )}

      {managed && (
        <Card as="section">
          <h2>Change history</h2>
          <div className="row">
            <span className="muted">
              {showOverrides ? "Pauses and resumes are shown." : "Pauses and resumes are hidden."}
            </span>
            <Button variant="quiet" onClick={toggleOverrides}>
              {showOverrides ? "Hide pauses and resumes" : "Show pauses and resumes"}
            </Button>
          </div>
          {rollbackNotice && <p aria-live="polite">{rollbackNotice}</p>}
          {rollbackWarning !== "" && (
            // The same warn-toned line Rules.tsx gives the blocklist warning:
            // a dot plus the server's sentence, never colour alone. No fourth
            // confirm door — the household reads this where it decides
            // whether to apply what the rollback parked.
            <p className="warn" aria-live="polite">
              <StatusDot tone="warn" label="No end time" /> {rollbackWarning}
            </p>
          )}
          <ul className="plain">
            {versions.map((v) => (
              <li key={v.id} className="row">
                <span>
                  <strong>{sourceLabel(v.source)}</strong>
                  <br />
                  <span className="muted">{v.summary.join("; ") || "no summary"}</span>
                  <br />
                  <span className="muted">
                    {fmtAgo(v.at)} · {v.user || "amberwall"}
                  </span>
                </span>
                {v.current ? (
                  <StatusDot tone="ok" label="Current" />
                ) : (
                  <StatusDot tone={v.state === "applied" ? "muted" : "bad"} label={v.state === "applied" ? "Earlier" : "Did not apply"} />
                )}
                {/* R57: the whole document — passphrases and the WireGuard
                    key — so the door is ConfirmLink (Task 13): the ask is a
                    dialog, the click is always cancelled, and the download
                    starts only on a yes. The aw-btn-quiet anchor is the row's
                    44 px action, matching the buttons beside it. */}
                <ConfirmLink
                  href={api.versionIntentUrl(v.id)}
                  download
                  className="aw-btn aw-btn-quiet"
                  title="Save a copy of your settings?"
                  body="This saves a copy of your settings, including your Wi-Fi passwords, and records that you did."
                  confirmLabel="Save a copy"
                  cancelLabel="Not now"
                  confirmVariant="primary"
                >
                  Save a copy
                </ConfirmLink>
                <Button variant="quiet" onClick={() => toggleDiff(v.id)}>What changed?</Button>
                {!v.current && v.state === "applied" && (
                  <Button variant="quiet" onClick={() => doRollback(v.id)}>Undo back to this</Button>
                )}
                {diffs[v.id]?.open && diffs[v.id]?.err && <p className="err" role="alert">{diffs[v.id]?.err}</p>}
                {diffs[v.id]?.open && !diffs[v.id]?.err && (
                  // History renders sentence-only: versionDiff carries no
                  // changes at all (api.ts), and the ruling adds no Go work
                  // to give history rows. Diff handles that; the commands
                  // still ride behind the disclosure.
                  <Diff lines={diffs[v.id]?.lines ?? []} changes={[]} details />
                )}
                {rollbackErr[v.id] && <p className="err" role="alert">{rollbackErr[v.id]}</p>}
              </li>
            ))}
          </ul>
        </Card>
      )}

      <Card as="section">
        <h2>What Amberwall tells your router</h2>
        <p className="muted">
          Passwords and Wi-Fi keys are hidden. This is the exact set of RouterOS commands your
          configuration turns into.
        </p>
        <Button
          variant="quiet"
          onClick={() =>
            api
              .rendered()
              .then((r) => {
                setErr("");
                setScript(r.script);
              })
              .catch((ex) => setErr(errMsg(ex)))
          }
        >
          Show what Amberwall tells your router
        </Button>
        <Button
          variant="quiet"
          onClick={() =>
            api
              .routerExport(false)
              .then((r) => {
                setErr("");
                setExported({ text: r.export, revealed: r.revealed });
              })
              .catch((ex) => setErr(errMsg(ex)))
          }
        >
          Show the router's own configuration
        </Button>
        {script && <pre>{script}</pre>}
        {exported && (
          <>
            <pre>{exported.text}</pre>
            <Button variant="quiet" onClick={() => setConfirming("reveal")}>
              Reveal passwords
            </Button>
            {exported.revealed && <p className="muted">Passwords are visible. This was recorded in the activity log.</p>}
          </>
        )}
        {/* The audited reveal (Task 13). A reveal, not destruction — the
            tone informs without discouraging (follow-up JJ), and the copy is
            the one window.confirm carried. The dialog opens on the safe
            answer, so a reflex Enter hides rather than reveals; the fetch
            starts only from the confirm. */}
        {confirming === "reveal" && (
          <ConfirmDialog
            title="Reveal the passwords?"
            confirmLabel="Show them"
            cancelLabel="Keep them hidden"
            confirmVariant="primary"
            onConfirm={() => {
              setConfirming(null);
              api
                .routerExport(true)
                .then((r) => {
                  setErr("");
                  setExported({ text: r.export, revealed: r.revealed });
                })
                .catch((ex) => {
                  // A confirmed reveal can still fail (network blip, router
                  // unreachable). That must not become an unhandled
                  // rejection, and it needs the same alert every other
                  // failure on this screen uses.
                  setErr(errMsg(ex));
                });
            }}
            onCancel={() => setConfirming(null)}
          >
            This shows the router's real passwords and Wi-Fi keys on screen, and records that you did.
          </ConfirmDialog>
        )}
      </Card>
      {versionsErr && <p className="err" role="alert">{versionsErr}</p>}
      {err && <p className="err" role="alert">{err}</p>}
    </main>
  );
}
