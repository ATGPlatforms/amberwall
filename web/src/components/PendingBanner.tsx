import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useLocation } from "react-router-dom";
import { api, openStream } from "../api";
import { isTerminalApplyPhase } from "../format";
import { Button } from "./Button";
import { Icon } from "./Icons";
import { LinkAnchor } from "./LinkAnchor";
import "./hearth.css";

// The draft tray (spec §5.1): the one offer to review the change that is
// waiting, docked above the tab bar on the phone and banded above the
// content on the desktop, where the shell's top bar also carries
// PendingReviewButton. The Protect, Rules, VPN, Network and DeviceDetail
// screens each render this one component, and the count is ONE fact the
// shell owns: the draft is one document, so ANY parked change is the change
// (Wave C §2) — a screen neither raises nor owns a local pending flag any
// more, and a fresh load onto a parked change offers the review exactly
// where the change was parked.
//
// The count comes from the same read Maintain confirms with (POST
// /draft/preview — a read, never audited, never touches the router). A count
// that cannot be read renders NOTHING: a tray claiming no count, a stale
// one, or a bare "changes are waiting" is the lying-affordance class of bug.
// "Not now" defers for this visit only — it hides the tray and touches
// nothing; the draft stays parked and the count keeps refreshing underneath.

// One pending count, shared by the tray and the top-bar button and kept
// fresh by the shell. Zero means "nothing to say": no draft, a failed read,
// or a preview whose opCount is absent — each renders identically as
// nothing. refresh() is what the screens call after a save that parks a
// draft, and what the shell calls after a discard; the provider itself
// re-reads on every navigation and on every terminal apply stream event,
// because an apply finishing (here or from another device) is the one moment
// the count can move without this client saving anything.
const PendingCountContext = createContext<{ count: number; refresh: () => void }>({ count: 0, refresh: () => {} });

export function PendingCountProvider({ children }: { children: ReactNode }) {
  const [count, setCount] = useState(0);
  // Only the newest read may land: a navigation and a save can both refresh
  // inside one preview's flight time, and an older answer must not overwrite
  // a newer one (the shell's `live`-flag rule, ref-shaped).
  const seq = useRef(0);
  const refresh = useCallback(() => {
    const mine = ++seq.current;
    api
      .preview()
      .then((p) => {
        if (seq.current !== mine) return;
        setCount(typeof p.opCount === "number" && p.opCount > 0 ? p.opCount : 0);
      })
      .catch(() => {
        if (seq.current !== mine) return;
        setCount(0);
      });
  }, []);
  const location = useLocation();
  // One read per navigation — location.key is new even when the destination
  // equals the current path — and one for the first mount.
  useEffect(() => {
    refresh();
  }, [refresh, location.key]);
  // A fresh EventSource per openStream() call, so the shell's subscription
  // is a second, independent connection beside any screen's: the daemon
  // broadcasts to both, and neither can starve the other.
  useEffect(
    () =>
      openStream({
        onApply: (p) => {
          if (isTerminalApplyPhase(p.phase)) refresh();
        },
      }),
    [refresh],
  );
  const state = useMemo(() => ({ count, refresh }), [count, refresh]);
  return <PendingCountContext.Provider value={state}>{children}</PendingCountContext.Provider>;
}

// The screens' handle on the count's freshness: call refresh() after a save
// that parks a draft, instead of raising a local flag the tray used to read.
export function usePendingCount(): { count: number; refresh: () => void } {
  return useContext(PendingCountContext);
}

// The count's copy contract, shared by the tray's headline and the desktop
// button's label — singular verb agreement and all, in one place.
function changesNoun(count: number): string {
  return `${count} ${count === 1 ? "change" : "changes"}`;
}

function waitingSentence(count: number): string {
  return count === 1 ? "1 change is waiting" : `${count} changes are waiting`;
}

// While the docked tray is mounted it measures itself and publishes the
// room the page must keep clear — its own box plus one 12 px card gap — as
// `--aw-tray-clearance` on the document root; the shell's `main` (hearth.css)
// pads for the tab bar AND this clearance together. Without it the tray's
// ~154 px of fixed chrome permanently covered the bottom of every screen
// that showed it: content scrolled underneath where no one could read or
// reach it (whole-branch review, Wave A finding 1). The height is measured,
// never hard-coded — the copy is one line or two, and the actions wrap at
// 320 px — and it is re-measured by a ResizeObserver, so a font metric or
// wrap change moves the clearance with it. Unmounting ("Not now", a zero
// count, a failed read) removes the property again. Phone widths only: past
// 1023 px the tray is an in-flow band (§5.1) and must contribute nothing.
// jsdom lays nothing out and has no ResizeObserver, so the observer is
// guarded; the unit test pins the set-while-mounted / clear-on-unmount
// mechanism, and the geometry lives where it is true, in
// web/e2e/pending-tray.spec.ts.
function useTrayClearance(ref: React.RefObject<HTMLDivElement | null>): void {
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const root = document.documentElement;
    const phone = window.matchMedia("(max-width: 1023.98px)");
    const apply = () => {
      if (phone.matches) {
        root.style.setProperty(
          "--aw-tray-clearance",
          `${Math.ceil(el.getBoundingClientRect().height) + 12}px`,
        );
      } else {
        root.style.removeProperty("--aw-tray-clearance");
      }
    };
    apply();
    const ro = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(apply);
    ro?.observe(el);
    phone.addEventListener("change", apply);
    return () => {
      ro?.disconnect();
      phone.removeEventListener("change", apply);
      root.style.removeProperty("--aw-tray-clearance");
    };
  }, [ref]);
}

// The tray's own component, split from PendingBanner so the measuring
// effect runs on a real mount: the banner renders null until the count
// arrives, and an effect at banner level would run once against nothing.
function Tray({ count, onDefer }: { count: number; onDefer: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  useTrayClearance(ref);
  return (
    <div ref={ref} className="aw-card aw-tray" role="status">
      <p className="aw-tray-title">
        <Icon name="clock" size={20} className="aw-tray-icon" />
        {waitingSentence(count)}
      </p>
      <p className="aw-tray-body">They are saved here. Your router is still running what it had before.</p>
      <div className="aw-tray-actions">
        <LinkAnchor href="/maintain" className="aw-btn aw-btn-primary">
          Review &amp; apply
        </LinkAnchor>
        <Button variant="outline" onClick={onDefer}>
          Not now
        </Button>
      </div>
    </div>
  );
}

export function PendingBanner() {
  const { count } = usePendingCount();
  const [deferred, setDeferred] = useState(false);
  if (deferred || count === 0) return null;
  return (
    <Tray
      count={count}
      onDefer={() => {
        // Wave B2 (hunt 2): this click unmounts the control that was
        // clicked, so it hands the focus to what replaces it — the screen's
        // own heading, the shell h1 (§4.1, focusable programmatically) —
        // never to <body>. The move is the household's own (the click
        // caused it); a tray that leaves on its own — an apply landing, the
        // count reaching zero, a failed read — still takes no focus.
        (document.querySelector("h1") as HTMLElement | null)?.focus();
        setDeferred(true);
      }}
    />
  );
}

// §4.4: the desktop top bar's review button, with the count in its name the
// way the bell carries its count in words.
export function PendingReviewButton() {
  const { count } = usePendingCount();
  if (count === 0) return null;
  return (
    <LinkAnchor href="/maintain" className="aw-btn aw-btn-primary">
      Review &amp; apply {changesNoun(count)}
    </LinkAnchor>
  );
}
