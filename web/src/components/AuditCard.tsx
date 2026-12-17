import { useEffect, useState, type Ref } from "react";
import { Link } from "react-router-dom";
import { api, ApiError, type AuditItem, type AuditReport } from "../api";
import { errMsg } from "../errMsg";
import { auditLevelLabel, auditLevelTone, auditSummary, checkedLabel } from "../format";
import { Button } from "./Button";
import { StatusDot } from "./StatusDot";
import { TechnicalDetails } from "./TechnicalDetails";

// NOT_CHECKED_PREFIX is the exact prefix reconcile.AuditChecks puts on the
// reason of every check that could not read what it needed (audit.go's
// addItem contract). Ruling R39: within auditLevelLabel/auditLevelTone's own
// three-tone signatures — which take only the level, never the reason — such
// a row reads "Not checked" here rather than "Worth fixing", and the reason
// shown strips the prefix; the tone stays whatever the level already gives
// (warn), because the word carries the signal, not the colour. A Go test
// reads the line below and compares it with audit.go's cannotCheckPrefix.
const NOT_CHECKED_PREFIX = "Amberwall could not check this: ";

// DRIFT_CARD_NAME is "Changes made outside Amberwall" — Maintain.tsx's own
// drift-card heading. Ruling R44: five items' instruction names that card
// (the server's own words already say so); this turns exactly that phrase
// into a link/anchor rather than leaving it as prose repeating a heading the
// person cannot click.
const DRIFT_CARD_NAME = "Changes made outside Amberwall";

// fixErrMsg is errMsg for the audit's own POST calls. Every status
// reconcileError maps for /audit/check and /audit/fix/{id} already carries a
// plain sentence (no such check, the invalid-intent text, nothing-to-fix,
// a restore pending, already being applied, not managed) — except the
// default 502, which forwards whatever the underlying router client failed
// with verbatim. That one case alone gets a fixed sentence instead, since it
// is the one status this pair of routes cannot guarantee is fit to read.
function fixErrMsg(ex: unknown): string {
  if (ex instanceof ApiError && ex.status === 502) return "the router could not be reached";
  return errMsg(ex);
}

// isChecked is false for every shape "no audit has ever run" can take: the
// prop this card is given before its own parent's first load resolves
// (`null`), the real zero-time report the server sends once it has loaded
// but before any check has run (Task 21 review: GET /audit answers items: []
// and checkedAt at Go's zero time, never null), and — defensively — a
// response with no checkedAt at all. Any of these reads as "has not checked
// your router yet", never "0 problems" or a crash on a malformed report, and
// the type predicate is what lets the render below use `report.items`
// without a non-null assertion once this has returned true.
function isChecked(r: AuditReport | null): r is AuditReport {
  return !!r && typeof r.checkedAt === "string" && !r.checkedAt.startsWith("0001-01-01");
}

// rowDisplay resolves ruling R39's label/reason pair for one item: the reason
// prefix is the only signal a check could not run rather than found nothing
// wrong, so both the label and the shown reason come from the same check. The
// server's words after the prefix follow a colon, so they start in lower case;
// shown on their own they are a sentence and start with a capital letter
// (bench 2026-09-27 finding 42). Only a warn reads "Not checked", by the same
// rule the server counts the summary's "not checked" with, so a fail always
// reads as one.
function rowDisplay(item: AuditItem): { label: string; reason: string } {
  if (item.level === "warn" && item.reason.startsWith(NOT_CHECKED_PREFIX)) {
    const why = item.reason.slice(NOT_CHECKED_PREFIX.length);
    return { label: "Not checked", reason: why.charAt(0).toUpperCase() + why.slice(1) };
  }
  return { label: auditLevelLabel(item.level), reason: item.reason };
}

// withoutId is Record<string, T> minus one key, immutably — used to drop a
// per-item entry (a stale fix error, a finished fix's own busy flag) without
// mutating the state map in place.
function withoutId<T>(rec: Record<string, T>, id: string): Record<string, T> {
  return Object.fromEntries(Object.entries(rec).filter(([k]) => k !== id));
}

// InstructionText renders an instruction-kind item's words, turning the one
// substring that names the drift card into a link to it (ruling R44) rather
// than leaving the card's own heading as unclickable prose repeating itself.
// Every other instruction (e.g. the device-mode-guard item's SSH steps)
// renders as plain text — this is a link only when the instruction's own
// words say so. `driftCardHref` decides the link's shape (fix round 1,
// Important 3): a same-page anchor ("#drift", the default — Maintain.tsx's
// own drift card carries that id) is a plain `<a>`; anything else (the
// wizard's done step, which has no drift card of its own and is passed
// "/maintain#drift") is a router `Link`, since only that library knows how
// to navigate there.
function InstructionText({ text, driftCardHref }: { text: string; driftCardHref: string }) {
  const i = text.indexOf(DRIFT_CARD_NAME);
  if (i < 0) return <span>{text}</span>;
  const before = text.slice(0, i);
  const after = text.slice(i + DRIFT_CARD_NAME.length);
  return (
    <span>
      {before}
      {driftCardHref.startsWith("#") ? (
        <a href={driftCardHref}>{DRIFT_CARD_NAME}</a>
      ) : (
        <Link to={driftCardHref}>{DRIFT_CARD_NAME}</Link>
      )}
      {after}
    </span>
  );
}

// Outcome/FixErr are a fix's own success/failure, discriminated by kind (fix
// round 2, ruling R48). An apply-kind row is pinned to the level/reason the
// item read at fix time (fix round 1, Important 1) and cleared once a fresh
// report shows that pair has moved on — nothing else ever re-checks an
// applied draft's own item. A maintenance-kind row has no such pin: its own
// eventual pass or fail is signalled by the apply pipeline itself, not by the
// audit re-running (a failed guarded apply never triggers one at all,
// manager_apply.go), so it clears on ANY fresh report/"Check now" result, or
// when the parent's `applyEpoch` changes (every terminal `apply` phase).
//
// An instruction answer to an apply-kind row (D23, reconcile's
// alreadyRightInstruction: the document already says what the fix would
// write, so the router is what moved) is pinned to the same pair and clears
// the same way: what it says is about the drift this row read, and it is
// wrong the moment that reading changes.
type Outcome =
  | { kind: "apply"; level: string; reason: string }
  | { kind: "maintenance" }
  | { kind: "instruction"; level: string; reason: string; text: string };

type FixErr =
  | { kind: "apply"; message: string; level: string; reason: string }
  | { kind: "maintenance"; message: string; detail?: string };

// AuditCard is spec §6's "Is my router secure?" card: the one component both
// Maintain and the take-over wizard's done step render (Task 22). `report`
// is owned by the parent (its own GET /audit plus the `audit` SSE event);
// `onChanged` is called only after an apply-kind fix parks a draft, so the
// parent can reload whatever shows its own pending-change card — a
// maintenance-kind fix's progress already streams into that card on its own
// (the `apply` SSE kind), and an instruction-kind fix changes nothing at all.
// `driftCardHref` defaults to "#drift" (see InstructionText above).
// `applyEpoch`/`applyError` are fix round 2's own seam (ruling R48): Maintain
// increments `applyEpoch` on every terminal apply phase and passes the
// phase's own message as `applyError` when that phase was aborted/failed,
// and the take-over wizard's done step does the same. `applyWords` comes
// with `applyError`: the phase's own household sentence, when it has one,
// which the row's alert says after "The fix did not work.". An `applyError`
// that says no more than those words gets no Technical details.
export function AuditCard(p: {
  /** Wave B2: the parent focuses this heading when a card that held the
      household's focus leaves in favour of this one (Maintain's standalone
      apply card). Inert — tabIndex -1 — the same contract as PeerQR's. */
  headingRef?: Ref<HTMLHeadingElement>;
  report: AuditReport | null;
  /** F11 (Wave C): the parent's GET /audit failing. The card says so in its
      own slot — the "has not checked your router yet." sentence is a claim
      about a read that never landed, and "Last checked never." with it. */
  loadError?: string;
  /** The parent's own re-read, behind the failure slot's Try again. */
  onReload?: () => void;
  onChanged: () => void;
  driftCardHref?: string;
  applyEpoch?: number;
  applyError?: string;
  applyWords?: string;
}) {
  const driftCardHref = p.driftCardHref ?? "#drift";

  // override is this card's own record of what Check Now most recently
  // returned, so a click updates the screen immediately rather than waiting
  // on the parent to also be listening for the `audit` SSE event — which
  // Maintain.tsx does, but is not the only screen this card renders on. Any
  // fresh `report` prop (the parent's own load, or that same SSE event)
  // resets it, so a stale local answer can never outlive the prop that
  // superseded it.
  const [override, setOverride] = useState<AuditReport | null>(null);
  useEffect(() => setOverride(null), [p.report]);
  const report = override ?? p.report;

  const [checking, setChecking] = useState(false);
  const [checkErr, setCheckErr] = useState("");
  // fixingIds tracks every row's own in-flight fix independently (fix round
  // 1, minor 5): a single shared id could only ever disable one row's button
  // at a time, even though nothing stops two different rows being fixed at
  // once.
  const [fixingIds, setFixingIds] = useState<Record<string, boolean>>({});
  const [outcomes, setOutcomes] = useState<Record<string, Outcome>>({});
  const [fixErrs, setFixErrs] = useState<Record<string, FixErr>>({});

  // Reconcile outcomes/fixErrs against whatever the current report now says
  // (fix round 1, Important 1; narrowed by kind in fix round 2, ruling R48).
  // An apply-kind entry drops once the item it was pinned to is missing or
  // its level/reason has moved on, and an instruction answer drops with it:
  // both are about the reading this card had in hand. A maintenance-kind
  // entry drops on this fresh report regardless — its own row may never move
  // (a "nothing has arrived in 30 hours" reason can reproduce identically on
  // the very next audit even after a real fix), so level/reason can never be
  // trusted to signal it moved on; `applyEpoch` below is what actually does.
  // for both ways `report` can change: a new `p.report` (the parent's own
  // load or the `audit` SSE event) and a fresh `override` (this card's own
  // "Check now").
  useEffect(() => {
    const byId = new Map(isChecked(report) ? report.items.map((it) => [it.id, it] as const) : []);
    const stale = (id: string, level: string, reason: string) => {
      const it = byId.get(id);
      return !it || it.level !== level || it.reason !== reason;
    };
    setOutcomes((prev) => Object.fromEntries(
      Object.entries(prev).filter(([id, o]) => o.kind !== "maintenance" && !stale(id, o.level, o.reason)),
    ));
    setFixErrs((prev) => Object.fromEntries(
      Object.entries(prev).filter(([id, e]) => (e.kind === "apply" ? !stale(id, e.level, e.reason) : false)),
    ));
  }, [report]);

  // Ruling R48: `applyEpoch` is Maintain's own signal that a guarded apply
  // has just reached a terminal phase — the one thing a maintenance-kind
  // outcome/error actually waits on, since the audit itself may never re-run
  // (a failed apply) or may re-run and read the same level/reason regardless
  // (a time-based check, fixed or not). Every maintenance-kind entry is
  // dropped, restoring that row's own Fix button; if the apply failed,
  // whichever row(s) had one gets its own "did not work" alert instead,
  // which says `applyWords` when there are any, with `applyError` under
  // Technical details unless it says no more than those words. `outcomes` is
  // read from the closure rather than from inside the setOutcomes updater
  // below, so each state update stays a pure function of its own previous
  // value.
  useEffect(() => {
    if (p.applyEpoch === undefined) return;
    const failedIds = Object.entries(outcomes).filter(([, o]) => o.kind === "maintenance").map(([id]) => id);
    setOutcomes((prev) => Object.fromEntries(Object.entries(prev).filter(([, o]) => o.kind !== "maintenance")));
    if (p.applyError && failedIds.length > 0) {
      const words = p.applyWords ?? "";
      const message = words ? `The fix did not work. ${words}` : "The fix did not work.";
      const detail = p.applyError === words ? "" : p.applyError;
      setFixErrs((prev) => {
        const next = { ...prev };
        for (const id of failedIds) next[id] = { kind: "maintenance", message, detail };
        return next;
      });
    }
    // outcomes, p.applyError and p.applyWords are read as of whenever
    // applyEpoch itself changes — the one signal this effect reacts to — not
    // re-run just because outcomes changed for an unrelated reason (an audit
    // event).
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [p.applyEpoch]);

  const doCheck = async () => {
    setChecking(true);
    setCheckErr("");
    try {
      setOverride(await api.checkAudit());
    } catch (ex) {
      setCheckErr(fixErrMsg(ex));
    } finally {
      setChecking(false);
    }
  };

  const doFix = async (item: AuditItem) => {
    setFixingIds((prev) => ({ ...prev, [item.id]: true }));
    setFixErrs((prev) => withoutId(prev, item.id));
    try {
      const res = await api.fixAudit(item.id);
      if (res.kind === "apply") {
        setOutcomes((prev) => ({ ...prev, [item.id]: { kind: "apply", level: item.level, reason: item.reason } }));
        // The parent's own pending-change card must reload now: applyFix
        // already parked the draft synchronously, so there is something to
        // show the moment this resolves, not only once the next SSE event
        // happens to arrive.
        p.onChanged();
      } else if (res.kind === "maintenance") {
        setOutcomes((prev) => ({ ...prev, [item.id]: { kind: "maintenance" } }));
      } else if (res.kind === "instruction") {
        // The apply-kind fix found the document already right, so the router
        // is what moved: the server answers with the drift card's own words
        // and parks nothing (D23).
        setOutcomes((prev) => ({
          ...prev,
          [item.id]: { kind: "instruction", level: item.level, reason: item.reason, text: res.text ?? "" },
        }));
      }
    } catch (ex) {
      const message = fixErrMsg(ex);
      setFixErrs((prev) => ({
        ...prev,
        [item.id]: item.fixKind === "maintenance"
          ? { kind: "maintenance", message }
          : { kind: "apply", message, level: item.level, reason: item.reason },
      }));
    } finally {
      setFixingIds((prev) => withoutId(prev, item.id));
    }
  };

  return (
    <div className="card">
      <h2 ref={p.headingRef} tabIndex={-1}>Is my router secure?</h2>
      {p.loadError ? (
        <div className="stack">
          <p className="err" role="alert">{p.loadError}</p>
          {p.onReload && <Button variant="quiet" onClick={p.onReload}>Try again</Button>}
        </div>
      ) : isChecked(report) ? (
        <>
          <p>{auditSummary(report)}</p>
          <ul className="plain">
            {(report.items ?? []).map((item) => {
              const { label, reason } = rowDisplay(item);
              const outcome = outcomes[item.id];
              const fixErr = fixErrs[item.id];
              return (
                <li key={item.id} className="row">
                  <StatusDot tone={auditLevelTone(item.level)} label={label} />
                  <span>{item.title}</span>
                  {reason && <span className="muted">{reason}</span>}
                  {item.fixKind === "instruction" && (
                    <InstructionText text={item.instruction ?? ""} driftCardHref={driftCardHref} />
                  )}
                  {(item.fixKind === "apply" || item.fixKind === "maintenance") && !outcome && (
                    // The §1 contract, carried by the library (Ruling N):
                    // this button is the control that was just activated and
                    // would disable itself in flight, so `disabled` renders
                    // aria-disabled and swallows the click.
                    <Button disabled={!!fixingIds[item.id]} onClick={() => void doFix(item)}>
                      Fix this
                    </Button>
                  )}
                  {outcome?.kind === "instruction" && (
                    <InstructionText text={outcome.text} driftCardHref={driftCardHref} />
                  )}
                  {outcome?.kind === "apply" && (
                    <p aria-live="polite">
                      This is ready to review on <Link to="/maintain">Manage configuration</Link>.
                    </p>
                  )}
                  {outcome?.kind === "maintenance" && <p aria-live="polite">Amberwall is fixing this now.</p>}
                  {fixErr && (
                    <p className="err" role="alert">
                      {fixErr.message}
                    </p>
                  )}
                  {fixErr?.kind === "maintenance" && <TechnicalDetails detail={fixErr.detail ?? ""} />}
                </li>
              );
            })}
          </ul>
        </>
      ) : (
        <p>Amberwall has not checked your router yet.</p>
      )}
      {!p.loadError && <p className="muted">Last checked {checkedLabel(report?.checkedAt)}.</p>}
      {/* Same library contract as the Fix button above (Ruling N): Check
          now is the control that was just activated. */}
      <Button variant="quiet" disabled={checking} onClick={() => void doCheck()}>
        Check now
      </Button>
      {checkErr && (
        <p className="err" role="alert">
          {checkErr}
        </p>
      )}
    </div>
  );
}
