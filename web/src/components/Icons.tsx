// The icon sprite: one inline <symbol> set, rendered once near the app root,
// and an <Icon> that points at it with <use>. No icon library — package.json
// has four runtime dependencies and keeps four (spec §1).
//
// The strokes are presentation attributes on the <Icon> svg, not the symbols:
// stroke="currentColor" inherits the colour the call site puts around it,
// which is what makes theming free. The symbols carry only their viewBox and
// their shapes, so what you read below is what the mockup shipped.
//
// The symbols are the reference set from /tmp/amberwall-redesign.html (the
// <symbol> block near the top), visually checked there — including gear,
// which is a real cog and not a circle with radial spokes (that renders as a
// sun), verbatim but for the mockup's `chev` being renamed to the catalogue's
// `chevron`. play comes from the direction-B mockup /tmp/b-hearth.html. plus
// and clock are not in either reference and are drawn here in the same style
// (clock for the draft tray's "waiting" mark, spec §5.1).

export const ICON_NAMES = [
  "home", "devices", "shield", "rules", "bell", "menu", "wifi", "router",
  "key", "wrench", "gear", "users", "chevron", "up", "pause", "play",
  "globe", "plus", "clock",
] as const;

export type IconName = (typeof ICON_NAMES)[number];

export function IconSprite() {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" style={{ display: "none" }} aria-hidden="true">
      <symbol id="home" viewBox="0 0 24 24"><path d="M3 10.7 12 3.5l9 7.2V20a1.5 1.5 0 0 1-1.5 1.5H15V15H9v6.5H4.5A1.5 1.5 0 0 1 3 20Z"/></symbol>
      <symbol id="devices" viewBox="0 0 24 24"><rect x="5.5" y="2.5" width="13" height="19" rx="2.5"/><path d="M10.5 18.5h3"/></symbol>
      <symbol id="shield" viewBox="0 0 24 24"><path d="M12 2.8 19.5 5.8v6.4c0 4.6-3.2 8.3-7.5 9.5-4.3-1.2-7.5-4.9-7.5-9.5V5.8Z"/><path d="M9 12.2l2.1 2.1L15.2 10"/></symbol>
      <symbol id="rules" viewBox="0 0 24 24"><path d="M4 7h8M17.5 7H20M4 17h3.5M13 17h7"/><circle cx="14.5" cy="7" r="2.5"/><circle cx="10" cy="17" r="2.5"/></symbol>
      <symbol id="bell" viewBox="0 0 24 24"><path d="M18 8.6a6 6 0 1 0-12 0c0 5.4-2 6.9-2 6.9h16s-2-1.5-2-6.9Z"/><path d="M13.7 19.2a2 2 0 0 1-3.4 0"/></symbol>
      <symbol id="menu" viewBox="0 0 24 24"><path d="M4 7h16M4 12h16M4 17h16"/></symbol>
      <symbol id="wifi" viewBox="0 0 24 24"><path d="M2.6 9.3a13.5 13.5 0 0 1 18.8 0M6.2 13a8.5 8.5 0 0 1 11.6 0M9.7 16.6a3.5 3.5 0 0 1 4.6 0"/><circle cx="12" cy="20" r="1"/></symbol>
      <symbol id="router" viewBox="0 0 24 24"><rect x="3" y="13" width="18" height="7.5" rx="2"/><path d="M7 17h.01M10.5 17h.01M12 13V9M8.6 7.4a4.8 4.8 0 0 1 6.8 0"/></symbol>
      <symbol id="key" viewBox="0 0 24 24"><circle cx="7.5" cy="14.5" r="4"/><path d="M10.5 11.5 20 2M17 5l2.4 2.4M14.6 7.4 17 9.8"/></symbol>
      <symbol id="wrench" viewBox="0 0 24 24"><path d="M15.6 3.7a5.5 5.5 0 0 0-5 8.6L3.8 19l2.9 2.9 6.7-6.8a5.5 5.5 0 0 0 7.2-6.9l-3 3-2.8-2.8 3-3a5.5 5.5 0 0 0-2.2-1.7Z"/></symbol>
      <symbol id="gear" viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2Z"/></symbol>
      <symbol id="users" viewBox="0 0 24 24"><circle cx="9" cy="8" r="3.4"/><path d="M2.8 20a6.4 6.4 0 0 1 12.4 0M16.5 5.2a3.4 3.4 0 0 1 0 6.6M17.5 13.6a6.4 6.4 0 0 1 3.8 6.4"/></symbol>
      <symbol id="chevron" viewBox="0 0 24 24"><path d="m9.5 5.5 7 6.5-7 6.5"/></symbol>
      <symbol id="up" viewBox="0 0 24 24"><path d="M12 20V5M6 11l6-6 6 6"/></symbol>
      <symbol id="pause" viewBox="0 0 24 24"><path d="M9.5 5.5v13M14.5 5.5v13"/></symbol>
      <symbol id="play" viewBox="0 0 24 24"><path d="M7 4.5 19 12 7 19.5z"/></symbol>
      <symbol id="globe" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3.3 9.5h17.4M3.3 14.5h17.4M12 3a15 15 0 0 1 0 18A15 15 0 0 1 12 3Z"/></symbol>
      <symbol id="plus" viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></symbol>
      <symbol id="clock" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/></symbol>
    </svg>
  );
}

export function Icon({ name, size = 20, className }: { name: IconName; size?: number; className?: string }) {
  return (
    <svg
      width={size}
      height={size}
      fill="none"
      stroke="currentColor"
      strokeWidth={1.7}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      className={className}
    >
      <use href={`#${name}`} />
    </svg>
  );
}
