import { useEffect, useRef, useState } from "react";
import {
  BrowserRouter,
  Link,
  NavLink,
  Navigate,
  Route,
  Routes,
  useLocation,
  useNavigate,
} from "react-router-dom";
import { api, ApiError } from "./api";
import { Drawer } from "./components/Drawer";
import { Icon, type IconName } from "./components/Icons";
import { IconButton } from "./components/IconButton";
import { PendingCountProvider, PendingReviewButton } from "./components/PendingBanner";
import { Section } from "./components/Section";
import { Unreachable } from "./components/Unreachable";
import { Footer } from "./components/Footer";
import { useRouteFocus } from "./components/useRouteFocus";
import { Alerts } from "./screens/Alerts";
import { Connect } from "./screens/Connect";
import { Dashboard } from "./screens/Dashboard";
import { DeviceDetail } from "./screens/DeviceDetail";
import { Devices } from "./screens/Devices";
import { Login } from "./screens/Login";
import { Maintain } from "./screens/Maintain";
import { Network } from "./screens/Network";
import { Protect } from "./screens/Protect";
import { Rules } from "./screens/Rules";
import { Settings } from "./screens/Settings";
import { Setup } from "./screens/Setup";
import { Takeover } from "./screens/Takeover";
import { VPN } from "./screens/VPN";

type Gate = "loading" | "setup" | "login" | "in" | "unreachable";

// §4.4's desktop breakpoint. hearth.css owns the layout side of 1024 px
// (the sidebar's @media block); this query only decides what MOUNTS, and
// the two must move together: the sheet cannot unmount anything, and above
// 1024 px the drawer must be unmounted, not hidden — a display:none drawer
// leaves a keyboard user a focus trap with no visible panel (the failure
// desktop.spec.ts pins). The grid's three-up threshold is separate and
// later (1197 px, measured with scrollbar slack — see .aw-grid): the
// sidebar is where the shell has room, the third column is where the
// content does with room to spare.
const DESKTOP = "(min-width: 1024px)";

// The four destinations a household lives in (§0, §4.2). Everything else is
// reachable through the drawer — including the three screens that until now
// had no navigation entry at all.
const TABS = [
  { to: "/dashboard", label: "Home", icon: "home" },
  { to: "/devices", label: "Devices", icon: "devices" },
  { to: "/protect", label: "Protect", icon: "shield" },
  { to: "/rules", label: "Rules", icon: "rules" },
] as const satisfies ReadonlyArray<{ to: string; label: string; icon: IconName }>;

// The sidebar's primary list (§4.4): the four tabs plus Alerts, which joins
// because the sidebar has the room a phone bar does not — on a phone it is
// the bell, and the bell stays there even on the desktop (it is the live
// count; the sidebar entry does not make it redundant). Deliberately NO
// badge on the Alerts row, though the desktop mockup drew one: one count,
// one place. The bell re-reads /status on navigation, so a second badge fed
// by anything else would eventually disagree with the bell three
// centimetres away, and both are in the same viewport on a desktop — the
// second badge adds nothing but a chance to be wrong.
const SIDEBAR_PRIMARY: ReadonlyArray<{ to: string; label: string; icon: IconName }> = [
  ...TABS,
  { to: "/alerts", label: "Alerts", icon: "bell" },
];

// The drawer's three groups (§4.3), which the sidebar repeats row for row
// (§4.4). "Manage configuration" is Maintain; "Remote access" is VPN; "Set up
// a router" is Takeover. Ruling E: People stays on Settings, and its row
// points at that page's People SECTION (`section`, a hash target on the
// Settings card) rather than at the route — two rows to one route carried
// aria-current together.
const GROUPS: ReadonlyArray<{ label: string; rows: ReadonlyArray<{ to: string; label: string; icon: IconName; section?: string }> }> = [
  {
    label: "Your network",
    rows: [
      { to: "/network", label: "Network", icon: "wifi" },
      { to: "/router", label: "Router", icon: "router" },
      { to: "/vpn", label: "Remote access", icon: "key" },
    ],
  },
  {
    label: "Looking after it",
    rows: [
      { to: "/maintain", label: "Manage configuration", icon: "wrench" },
      { to: "/takeover", label: "Set up a router", icon: "up" },
    ],
  },
  {
    label: "This app",
    rows: [
      { to: "/settings", label: "People", icon: "users", section: "people" },
      { to: "/settings", label: "Settings", icon: "gear" },
    ],
  },
];

// The app bar names the page the household is on, in the same household
// words the drawer navigates by (§4.3): "Manage configuration" is Maintain,
// "Remote access" is VPN, "Set up a router" is Takeover. Longest prefix
// wins, so /devices/:id still reads "Devices".
const TITLES: ReadonlyArray<readonly [string, string]> = [
  ["/dashboard", "Home"],
  ["/devices", "Devices"],
  ["/protect", "Protect"],
  ["/rules", "Rules"],
  ["/network", "Network"],
  ["/alerts", "Alerts"],
  ["/router", "Router"],
  ["/vpn", "Remote access"],
  ["/maintain", "Manage configuration"],
  ["/takeover", "Set up a router"],
  ["/settings", "Settings"],
];

// rowIsCurrent: is this row the page the household is on? The drawer's and
// the sidebar's rows share one rule so the two can never disagree, and so a
// route/section pair (People and Settings) is never current together. A
// section row is current only when the hash names its section; a plain row
// is current when the pathname is the row's route or beneath it (a device
// under Devices) and no hash names a section instead.
function rowIsCurrent(pathname: string, hash: string, to: string, section?: string): boolean {
  if (section) return pathname === to && hash === `#${section}`;
  return (pathname === to || pathname.startsWith(`${to}/`)) && hash === "";
}

// A drawer row: icon, household label, destination. onClick closes the panel
// — a tap on the row the user is already on must dismiss it, and the panel
// must not survive into the page the tap chose. `section` deep-links to a
// section of the destination page (the People row, ruling E). The row marks
// the current page (fix round 1: it was a plain Link and never carried
// aria-current, so on a phone only the tab bar knew where you were).
function RowLink({ icon, label, to, section, onClose }: { icon: IconName; label: string; to: string; section?: string; onClose: () => void }) {
  const { pathname, hash } = useLocation();
  return (
    <Link
      className="aw-drawer-link"
      to={section ? `${to}#${section}` : to}
      aria-current={rowIsCurrent(pathname, hash, to, section) ? "page" : undefined}
      onClick={onClose}
    >
      <Icon name={icon} size={20} className="aw-drawer-link-icon" />
      {label}
    </Link>
  );
}

// The sidebar's row (§4.4): the drawer row's classes, minus the onClose — a
// permanent sidebar has no panel to dismiss. aria-current is computed here
// rather than left to NavLink, for one reason: NavLink matches by pathname
// only, so the People row — pointing at a SECTION of /settings — and the
// Settings row would carry aria-current together. The shared rowIsCurrent
// rule keeps the sidebar and the drawer in lockstep. The sheet keys the
// amber text and tint off the attribute exactly as it does for tabs.
function SidebarLink({ icon, label, to, section }: { icon: IconName; label: string; to: string; section?: string }) {
  const { pathname, hash } = useLocation();
  return (
    <Link
      className="aw-drawer-link"
      to={section ? `${to}#${section}` : to}
      aria-current={rowIsCurrent(pathname, hash, to, section) ? "page" : undefined}
    >
      <Icon name={icon} size={20} className="aw-drawer-link-icon" />
      {label}
    </Link>
  );
}

function Shell() {
  const location = useLocation();
  const navigate = useNavigate();
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [newAlarms, setNewAlarms] = useState<number | null>(null);
  const [routerHost, setRouterHost] = useState("");
  // The desktop shell mounts on the first read — the initializer runs before
  // the first paint, so a desktop load never flashes the phone chrome — and
  // tracks the query across resizes, which is what makes the boundary a
  // live one: open the drawer at 1023 px, cross 1024, and the dialog must
  // leave the document, not the viewport.
  const [desktop, setDesktop] = useState(() => window.matchMedia(DESKTOP).matches);
  useEffect(() => {
    const mq = window.matchMedia(DESKTOP);
    const onChange = (e: MediaQueryListEvent) => setDesktop(e.matches);
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, []);
  // A drawer open when the desktop arrives would be a dialog whose opener
  // (the hamburger) no longer exists, surviving into a shell that has no
  // route back to it; and crossing back to the tablet must not resurrect a
  // panel the user cannot see the state of. Close it on the transition —
  // the shell every resize lands on opens closed, like every page load.
  useEffect(() => {
    if (desktop) setDrawerOpen(false);
  }, [desktop]);

  // The bell's count (§4.1) rides on /status, the read every screen already
  // stands on. It re-reads on navigation, not on a timer: the acknowledgement
  // happens on Alerts, and a count that stuck after acking is exactly the
  // lying button this redesign keeps out. A failed read is quiet — the bell
  // stays, named plainly, claiming no number rather than a wrong one.
  useEffect(() => {
    let live = true;
    api.status().then((s) => { if (live) setNewAlarms(s.alarms.new); }).catch(() => {});
    return () => { live = false; };
  }, [location.pathname]);

  // The drawer's identity line (§4.3) is the router this Amberwall serves.
  // Fetched once the panel that shows it first needs it — the drawer on
  // open, the sidebar from the moment the desktop mounts — not on mount:
  // the line has no other reader. A failed or unconfigured read leaves the
  // line off.
  useEffect(() => {
    if ((!drawerOpen && !desktop) || routerHost) return;
    let live = true;
    api.router().then((r) => { if (live && r.configured) setRouterHost(r.host); }).catch(() => {});
    return () => { live = false; };
  }, [drawerOpen, desktop, routerHost]);

  const title = TITLES.find(([prefix]) => location.pathname.startsWith(prefix))?.[1] ?? "Amberwall";
  // M5c (W4): every navigation scrolls to the section its hash names (the
  // People row, ruling E), and a route change moves the focus to this page's
  // name, the h1 below, or to that section's heading. useRouteFocus says
  // when, and why never on arrival.
  const heading = useRef<HTMLHeadingElement>(null);
  useRouteFocus(heading);
  return (
    <div className="aw-app">
      <header className="aw-appbar">
        {/* The hamburger is the phone shell's opener (§4.1); the desktop has
            no drawer to open, so it does not render there at all. */}
        {!desktop && (
          <IconButton
            icon="menu"
            label="Menu"
            aria-haspopup="dialog"
            aria-expanded={drawerOpen}
            onClick={() => setDrawerOpen(true)}
          />
        )}
        {/* The bar that names the screen IS the screen's heading (§4.1): one
            h1 per page, the shell's — screens do not render their own, so a
            screen-reader user lands on the name the bar shows and no page
            ever has two h1s or none. F14d's loading-branch survival is free:
            this title sits outside every screen's loading gate. The gate
            screens render without the shell and keep their own h1s.
            tabIndex -1: focusable programmatically only — where a route
            change lands (useRouteFocus, M5c W4), and the landing spot for a
            control whose action unmounts it with nothing of its own to hand
            focus to (the tray's "Not now", Wave B2): the top of the page the
            household is still on. */}
        <h1 ref={heading} className="aw-appbar-title" tabIndex={-1}>{title}</h1>
        {/* §5.1: on the desktop the tray's review affordance also lives in
            the top bar, with the count in words — the band sits above the
            content, the bar is always in view. Mounted only on the desktop,
            next to the bell, and only when a readable draft is parked; the
            component itself renders nothing otherwise. */}
        {desktop && <PendingReviewButton />}
        <IconButton
          icon="bell"
          label="Alerts"
          badge={newAlarms ?? undefined}
          onClick={() => navigate("/alerts")}
        />
      </header>
      <Routes>
        <Route path="/" element={<Navigate to="/dashboard" replace />} />
        <Route path="/dashboard" element={<Dashboard />} />
        <Route path="/devices" element={<Devices />} />
        <Route path="/devices/:id" element={<DeviceDetail />} />
        <Route path="/protect" element={<Protect />} />
        <Route path="/rules" element={<Rules />} />
        <Route path="/network" element={<Network />} />
        <Route path="/alerts" element={<Alerts />} />
        <Route path="/router" element={<Connect />} />
        <Route path="/vpn" element={<VPN />} />
        <Route path="/maintain" element={<Maintain />} />
        <Route path="/takeover" element={<Takeover />} />
        <Route path="/settings" element={<Settings />} />
      </Routes>
      <Footer />
      {!desktop && (
        <nav className="aw-tabs" aria-label="Main">
          {TABS.map((t) => (
            <NavLink key={t.to} to={t.to} className="aw-tab">
              <span className="aw-tab-glyph">
                <Icon name={t.icon} size={22} />
              </span>
              <span className="aw-tab-label">{t.label}</span>
            </NavLink>
          ))}
        </nav>
      )}
      {/* The phone's secondary navigation (§4.3). Below the desktop only —
          the drawer is unmounted, not hidden, above 1024 px: a mounted
          drawer behind display:none is a focus trap with no visible panel. */}
      {!desktop && (
        <Drawer open={drawerOpen} onClose={() => setDrawerOpen(false)} label="Menu">
          <div className="aw-drawer-head">
            <span className="aw-drawer-mark">
              <Icon name="shield" size={24} />
            </span>
            <div>
              <div className="aw-drawer-title">Amberwall</div>
              {routerHost && <div className="aw-drawer-meta">{routerHost}</div>}
            </div>
          </div>
          {GROUPS.map((g) => (
            <Section key={g.label} label={g.label}>
              {g.rows.map((r) => (
                <RowLink key={r.label} icon={r.icon} label={r.label} to={r.to} section={r.section} onClose={() => setDrawerOpen(false)} />
              ))}
            </Section>
          ))}
        </Drawer>
      )}
      {/* The desktop's permanent navigation (§4.4): the brand block, the
          four tabs plus Alerts, then the drawer's three groups — twelve
          destinations, the active one marked by aria-current. Mounted only
          here; below 1024 px the phone shell's tab bar and drawer are the
          navigation, and a second Main landmark would be a lie to every
          screen reader and the axe sweep. */}
      {desktop && (
        <nav className="aw-sidebar" aria-label="Main">
          <div className="aw-drawer-head">
            <span className="aw-drawer-mark">
              <Icon name="shield" size={24} />
            </span>
            <div>
              <div className="aw-drawer-title">Amberwall</div>
              {routerHost && <div className="aw-drawer-meta">{routerHost}</div>}
            </div>
          </div>
          {SIDEBAR_PRIMARY.map((t) => (
            <SidebarLink key={t.to} icon={t.icon} label={t.label} to={t.to} />
          ))}
          {GROUPS.map((g) => (
            <Section key={g.label} label={g.label}>
              {g.rows.map((r) => (
                <SidebarLink key={r.label} icon={r.icon} label={r.label} to={r.to} section={r.section} />
              ))}
            </Section>
          ))}
        </nav>
      )}
    </div>
  );
}

export default function App() {
  const [gate, setGate] = useState<Gate>("loading");
  useEffect(() => {
    (async () => {
      try {
        await api.me();
        setGate("in");
      } catch (ex) {
        if (!(ex instanceof ApiError)) {
          // D20: the fetch itself failed, so no HTTP status ever arrived —
          // the browser cannot reach Amberwall at all. A cached page (iOS
          // Safari serving the old copy through a rebuilt data folder's new
          // certificate) lands here, and a sign-in form is no answer to it.
          setGate("unreachable");
        } else if (ex.status === 401) {
          // P16: read the dedicated route instead of probing POST
          // /auth/setup with empty credentials.
          try {
            const { setupDone } = await api.authState();
            setGate(setupDone ? "login" : "setup");
          } catch {
            // Safer read as "an account exists" — worst case a working
            // household sees the sign-in form, not an unusable set-up one.
            setGate("login");
          }
        } else {
          setGate("login");
        }
      }
    })();
  }, []);
  // The gate screens return before the shell, deliberately: none of them is
  // a page inside the app, so none carries the app bar, the tab bar, or the
  // tab bar's bottom clearance.
  if (gate === "loading") return <main aria-busy="true">Loading…</main>;
  if (gate === "unreachable") return <Unreachable />;
  if (gate === "setup") return <Setup onDone={() => setGate("in")} />;
  if (gate === "login") return <Login onDone={() => setGate("in")} />;
  return (
    <BrowserRouter>
      {/* The pending count (§5.1) is the shell's: one provider owns it and
          its refresh, the tray and the top-bar button render from it, and
          the screens call its refresh() after a save that parks a draft
          (Wave C §2). Inside the router: its navigation effect reads
          useLocation. */}
      <PendingCountProvider>
        <Shell />
      </PendingCountProvider>
    </BrowserRouter>
  );
}
