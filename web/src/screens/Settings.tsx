import { useEffect, useRef, useState } from "react";
import * as QRCode from "qrcode";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { FocusOnMount } from "../components/FocusOnMount";
import { OutcomeRegion } from "../components/OutcomeRegion";
import { Row } from "../components/Row";
import { api, type Channel, type Group, type RetentionSettings, type UpdatesSettings, type User } from "../api";
import { errMsg } from "../errMsg";

const alarmTypes = ["new_device", "device_online", "device_offline", "wan_down", "wan_up", "router_reboot", "telemetry_gap",
  "config_drift", "unfinished_changes", "apply_failed", "pause_stuck", "threat_hit", "port_scan", "login_failure_burst",
  "update_available", "router_certificate_changed", "router_identity_unconfirmed", "radio_failed"];
const alarmLabels: Record<string, string> = {
  new_device: "New device joins", device_online: "Device comes online", device_offline: "Device goes offline",
  wan_down: "Internet goes down", wan_up: "Internet comes back", router_reboot: "Router restarts",
  telemetry_gap: "Lost contact with router",
  config_drift: "Router changed outside Amberwall", apply_failed: "A change to the router did not work",
  // M5b (spec §6.4): earlier changes that never reached the router.
  unfinished_changes: "Earlier changes didn't fully reach the router",
  pause_stuck: "A stuck pause",
  // M3b (spec §7): routable on the wire since the three alarms were added, and
  // absent from the list above until the M4a sweep, so a household could not
  // mute them or send them to another phone — they pushed at the default.
  // A routing label stands alone beside its dropdown, unlike format.ts's
  // entries, which finish the sentence a bold subject has already started.
  threat_hit: "A device tried to reach a dangerous address",
  port_scan: "A device scanned other devices",
  login_failure_burst: "Repeated failed sign-ins to the router",
  // M4b (spec §9): the check is opt-in, so routing is how the household says
  // where the answer should arrive.
  update_available: "A newer RouterOS is available",
  // M5c (spec §3.4): the router's identity.
  router_certificate_changed: "Router started using a new web certificate",
  router_identity_unconfirmed: "Router's identity couldn't be confirmed",
  // A radio that has stopped working.
  radio_failed: "A Wi-Fi radio stops working",
};

// The six retentions (M3c spec §9), in the order the route lists them. The
// ranges are the server's (P5); the client only reads them for the inputs.
const retentionFields: { key: keyof RetentionSettings; label: string; min: number; max: number }[] = [
  { key: "lookupsDays", label: "Lookups", min: 1, max: 365 },
  { key: "lookupRollupsDays", label: "Lookup summaries", min: 1, max: 3650 },
  { key: "usageMinutesDays", label: "Usage by the minute", min: 1, max: 3650 },
  { key: "usageHoursDays", label: "Usage by the hour", min: 1, max: 3650 },
  { key: "usageDaysDays", label: "Usage by the day", min: 0, max: 3650 },
  { key: "destinationsDays", label: "Destinations", min: 1, max: 3650 },
];

// keepWord: the retention number in the household's words — "1 day" never
// "1 days", and both numbers of a shortening carry it, so a fat-fingered
// 9-for-90 is visible at a glance (the same words Protect's retention
// dialog says). usageDaysDays is the one field where 0 is a VALUE — "for
// ever" (internal/store/usage.go; the engine skips that prune at 0) — so it
// is said, never printed as a bare 0.
const keepWord = (key: keyof RetentionSettings, n: number) =>
  key === "usageDaysDays" && n === 0 ? "for ever" : `${n} day${n === 1 ? "" : "s"}`;

// deletesRows: would moving this retention from `from` to `to` make kept
// rows newly expiring? A lowering does — the hourly prune reads the setting
// live, so the rows the new number excludes go within the hour, with the
// edit the last moment anyone could stop them. A raise never does. On
// usageDaysDays, TO 0 deletes nothing (for ever) and FROM 0 to any number
// of days deletes everything older than that number.
function deletesRows(key: keyof RetentionSettings, from: number, to: number): boolean {
  if (key === "usageDaysDays") return to !== 0 && (from === 0 || to < from);
  return to < from;
}

// Wave B2 §2: the card a Settings outcome belongs to.
type NoteCard = "notifications" | "groups" | "people" | "password" | "totp" | "updates" | "retention";

// The cards whose own READ can fail (Wave C, F11): the password card reads
// nothing. A failed read is said in its card — role="alert", the server's
// own words, a Try again — and the card's empty state never renders on top
// of it: "No groups yet." over a dead network is a lie, and an update
// switch disabled with no reason is a question the household cannot answer.
type ReadCard = Exclude<NoteCard, "password">;

export function Settings() {
  const [channels, setChannels] = useState<Channel[]>([]);
  const [groups, setGroups] = useState<Group[]>([]);
  const [users, setUsers] = useState<User[]>([]);
  const [me, setMe] = useState<User | null>(null);
  const [chName, setChName] = useState("");
  const [chURL, setChURL] = useState("");
  const [groupName, setGroupName] = useState("");
  const [newUser, setNewUser] = useState("");
  const [newUserPw, setNewUserPw] = useState("");
  const [oldPw, setOldPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [totp, setTotp] = useState<{ secret: string; uri: string; qr: string } | null>(null);
  const [totpCode, setTotpCode] = useState("");
  const [note, setNote] = useState<{ card: NoteCard; text: string; n: number; claims: boolean } | null>(null);
  const [err, setErr] = useState<{ card: NoteCard; text: string; n: number } | null>(null);
  const [retention, setRetention] = useState<RetentionSettings | null>(null);
  const [days, setDays] = useState<Record<string, string>>({});
  const [updates, setUpdates] = useState<UpdatesSettings | null>(null);
  const daysAtFocus = useRef("");
  // The three instant deletes of this screen — an account, a group, a
  // notification channel — each wait for their answer here. F5's corrected
  // rule: all three act at once on the wire and none parks a draft, so the
  // dialog is the only gate; and it informs rather than discourages, since
  // each is a legitimate owner action. Rendered conditionally at the foot
  // of the page: mounted is open, unmounted is closed.
  const [confirming, setConfirming] = useState<
    | { kind: "channel"; id: number; name: string }
    | { kind: "group"; id: number; name: string }
    | { kind: "user"; id: number; name: string }
    | null
  >(null);
  // The retention card's one destructive case: a lowering. Held here while
  // its dialog asks, with both numbers, then either saved or given back.
  const [shorten, setShorten] = useState<
    { key: keyof RetentionSettings; label: string; from: number; to: number } | null
  >(null);
  // The six reads, each owned by its card (F11): a failure lands the
  // server's own sentence in that card's slot and clears on the next good
  // read. Try again re-runs the whole load — six cheap reads, one button.
  const [loadErr, setLoadErr] = useState<Partial<Record<ReadCard, string>>>({});
  const readFor = (card: ReadCard, f: () => Promise<void>) => {
    f()
      .then(() => { setLoadErr((prev) => { if (!(card in prev)) return prev; const rest = { ...prev }; delete rest[card]; return rest; }); })
      .catch((ex) => { setLoadErr((prev) => ({ ...prev, [card]: errMsg(ex) })); });
  };
  const load = () => {
    readFor("notifications", () => api.channels().then(setChannels));
    readFor("groups", () => api.groups().then(setGroups));
    readFor("people", () => api.users().then(setUsers));
    readFor("totp", () => api.me().then(setMe));
    readFor("retention", () => api.retention().then((r) => { setRetention(r); setDays(Object.fromEntries(retentionFields.map((f) => [f.key, String(r[f.key])]))); }));
    readFor("updates", () => api.updates().then(setUpdates));
  };
  // The card's own failure slot: the sentence and the way out of it.
  const loadErrFor = (card: ReadCard) =>
    loadErr[card] !== undefined ? (
      <div className="stack">
        <p className="err" role="alert">{loadErr[card]}</p>
        <Button variant="quiet" onClick={load}>Try again</Button>
      </div>
    ) : null;
  useEffect(load, []);
  // Wave B2 §2: every card owns its outcomes. `card` is the card whose
  // control acted; `claims` says whether that control was unmounted by its
  // own action (the three confirmed deletes, the two-step "Turn on") — only
  // those take the focus, as a keyed sentence in their card. A control that
  // survives its save — Send test, the routing selects, the creates' forms,
  // the password form, the updates switch, retention — keeps the focus, and
  // the card's own live region (present before the outcome, empty until it
  // has something to say) announces. The updates switch and the retention
  // fields save without a sentence: the control's own state is the
  // announcement, and the region stays empty.
  const seq = useRef(0);
  const act = async (card: NoteCard, fn: () => Promise<unknown>, done = "", claims = false) => {
    setErr(null);
    setNote(null);
    try {
      await fn();
      if (done) setNote({ card, text: done, n: ++seq.current, claims });
      load();
    } catch (ex) {
      setErr({ card, text: errMsg(ex), n: ++seq.current });
    }
  };
  const noteFor = (card: NoteCard) => (
    <OutcomeRegion
      claim={note !== null && note.card === card && note.claims ? note.n : undefined}
    >
      {note !== null && note.card === card ? note.text : ""}
    </OutcomeRegion>
  );
  const errFor = (card: NoteCard) =>
    err !== null && err.card === card ? <p className="err" role="alert">{err.text}</p> : null;
  const saveRetention = (key: keyof RetentionSettings, n: number) =>
    act("retention", async () => {
      const r = await api.patchRetention({ [key]: n });
      setRetention(r);
      setDays(Object.fromEntries(retentionFields.map((g) => [g.key, String(r[g.key])])));
    });
  return (
    <main className="aw-stack">
      {/* The shell's app-bar title is the page's h1 (§4.1); this screen
          renders none of its own, and its cards start at h2 — pinned by the
          screen's own test, because no axe sweep catches a duplicate. */}
      <Card as="section">
        <h2>Notifications</h2>
        {loadErrFor("notifications") ?? channels.map((c) => (
          <div key={c.id}>
            <Row
              title={c.name}
              action={
                // §7/F13 (Wave B3 §3, the hunt): Send test and Remove were
                // separated by a bare whitespace node — the exact spacing
                // the sheet condemns — with one of them destructive. They
                // ride as ONE group at the sheet's 12 px rhythm, the way
                // VPN's Remove/Replace pair does.
                <div className="aw-row-actions">
                  <Button onClick={() => void act("notifications", () => api.testChannel(c.id), "Test sent — check your phone.")}>Send test</Button>
                  <Button variant="danger" onClick={() => setConfirming({ kind: "channel", id: c.id, name: c.name })}>Remove {c.name}</Button>
                </div>
              }
            />
            {alarmTypes.map((t) => (
              <div className="row" key={t}>
                <label htmlFor={`r-${c.id}-${t}`}>{alarmLabels[t]}</label>
                <select id={`r-${c.id}-${t}`} value={c.routing?.[t] ?? "default"}
                  onChange={(e) => {
                    const routing: Record<string, string> = { ...(c.routing ?? {}) };
                    if (e.target.value === "default") delete routing[t];
                    else routing[t] = e.target.value;
                    void act("notifications", () => api.patchChannel(c.id, { routing }));
                  }}>
                  <option value="default">Default</option>
                  <option value="notify">Push</option>
                  <option value="alarm_only">List only</option>
                  <option value="mute">Mute</option>
                </select>
              </div>
            ))}
          </div>
        ))}
        <form className="stack" onSubmit={(e) => {
          e.preventDefault();
          void act("notifications", () => api.createChannel({ name: chName, url: chURL }), "Channel added.");
          setChName(""); setChURL("");
        }}>
          <label htmlFor="cn">Channel name</label>
          <input id="cn" value={chName} onChange={(e) => setChName(e.target.value)} placeholder="My phone" />
          <label htmlFor="cu2">Channel URL</label>
          <input id="cu2" value={chURL} onChange={(e) => setChURL(e.target.value)} placeholder="ntfy://ntfy.sh/your-topic or discord://token@id"
            autoCapitalize="none" autoCorrect="off" spellCheck={false} />
          <Button type="submit" variant="primary">Add channel</Button>
        </form>
        {noteFor("notifications")}
        {errFor("notifications")}
      </Card>
      <Card as="section">
        <h2>Groups</h2>
        <p className="muted">Group devices so you can filter them together — assign a device to a group from its
          own page. Removing a group here does not remove its devices, it just takes them out of the group.</p>
        <ul className="aw-list">
          {loadErr.groups !== undefined ? null : groups.map((g) => (
            <li key={g.id}>
              <Row
                title={g.name}
                action={
                  <Button variant="danger" onClick={() => setConfirming({ kind: "group", id: g.id, name: g.name })}>Remove {g.name}</Button>
                }
              />
            </li>
          ))}
          {loadErr.groups === undefined && groups.length === 0 && <li className="muted">No groups yet.</li>}
        </ul>
        {loadErrFor("groups")}
        <form className="stack" onSubmit={(e) => {
          e.preventDefault();
          // The box empties once the group is made, never on a refusal: what
          // the household typed stays for them to correct (M5c spec §2.4).
          void act("groups", async () => {
            await api.createGroup(groupName, "");
            setGroupName("");
          }, "Group added.");
        }}>
          <label htmlFor="gn">Group name</label>
          <input id="gn" value={groupName} onChange={(e) => setGroupName(e.target.value)} placeholder="Family" />
          <Button type="submit" variant="primary">Add group</Button>
        </form>
        {noteFor("groups")}
        {errFor("groups")}
      </Card>
      {/* id="people" is the drawer's and the sidebar's People row's target
          (ruling E): that row points at this section, not at the route. */}
      <Card as="section" id="people">
        <h2>People</h2>
        {loadErrFor("people")}
        <ul className="aw-list">
          {users.map((u) => (
            <li key={u.id}>
              <Row
                title={<>{u.name}{u.totpEnabled && <span className="muted"> · 2-step on</span>}</>}
                action={me && u.id !== me.id && (
                  <Button variant="danger" onClick={() => setConfirming({ kind: "user", id: u.id, name: u.name })}>Remove {u.name}</Button>
                )}
              />
            </li>
          ))}
        </ul>
        <form className="stack" onSubmit={(e) => {
          e.preventDefault();
          void act("people", () => api.createUser(newUser, newUserPw), "Account created.");
          setNewUser(""); setNewUserPw("");
        }}>
          <label htmlFor="nu">New account name</label>
          <input id="nu" value={newUser} onChange={(e) => setNewUser(e.target.value)} autoComplete="off"
            autoCapitalize="none" autoCorrect="off" spellCheck={false} />
          <label htmlFor="np">Their password</label>
          <input id="np" type="password" value={newUserPw} onChange={(e) => setNewUserPw(e.target.value)} autoComplete="new-password" />
          <Button type="submit" variant="primary">Add account</Button>
        </form>
        {noteFor("people")}
        {errFor("people")}
      </Card>
      <Card as="section">
        <h2>Your password</h2>
        <form className="stack" onSubmit={(e) => {
          e.preventDefault();
          void act("password", () => api.changePassword(oldPw, newPw), "Password changed.");
          setOldPw(""); setNewPw("");
        }}>
          <label htmlFor="op">Current password</label>
          <input id="op" type="password" value={oldPw} onChange={(e) => setOldPw(e.target.value)} autoComplete="current-password" />
          <label htmlFor="npw">New password</label>
          <input id="npw" type="password" value={newPw} onChange={(e) => setNewPw(e.target.value)} autoComplete="new-password" />
          <Button type="submit" variant="primary">Change password</Button>
        </form>
        {noteFor("password")}
        {errFor("password")}
      </Card>
      <Card as="section">
        <h2>Two-step sign-in</h2>
        {me ? (
          me.totpEnabled ? (
            <p className="muted">On. Signing in asks for a code from your authenticator app.</p>
          ) : totp ? (
          <div className="stack">
            {/* The reveal is the wizard's done-step shape (follow-up KKK):
                the "Set up" button that asked for the code is gone the
                moment the async QR draw lands, and without a destination
                the focus it left fell to <body> — on the one screen where
                the household must now find the code input. FocusOnMount
                gives the QR the focus, and the input is one Tab away. */}
            <FocusOnMount role="status">
              <img src={totp.qr} alt="Scan this code with your authenticator app" className="aw-qr" />
            </FocusOnMount>
            <p className="muted">Or enter the key by hand: <code>{totp.secret}</code></p>
            <label htmlFor="tc">Code from the app</label>
            <input id="tc" inputMode="numeric" autoComplete="one-time-code" maxLength={6} value={totpCode} onChange={(e) => setTotpCode(e.target.value)} />
            <Button variant="primary" onClick={() => void act(
              "totp",
              // The pending secret/QR/code form exists only during enrolment:
              // clear it the instant verify succeeds, not only once the
              // follow-up reload confirms totpEnabled — that reload's
              // api.me() can fail (swallowed by load()'s .catch), which would
              // otherwise leave the already-consumed secret and QR on screen
              // as if enrolment were still pending.
              () => api.totpVerify(totpCode).then(() => {
                setTotp(null);
                setTotpCode("");
              }),
              "Two-step sign-in is on.",
              // §1(c): the enrolment block unmounts with the Turn on button
              // that asked — the sentence in this card takes the focus.
              true,
            )}>Turn on</Button>
          </div>
        ) : (
          <Button variant="primary" onClick={() => void act("totp", async () => {
            const t = await api.totpSetup();
            setTotp({ ...t, qr: await QRCode.toDataURL(t.uri, { width: 512, margin: 2 }) });
          })}>Set up two-step sign-in</Button>
        )
        ) : loadErr.totp !== undefined ? (
          // Whether two-step is on is exactly what the failed read could not
          // say, so neither state may be offered: no set-up button that would
          // enrol an already-on account, no "On." that would.
          loadErrFor("totp")
        ) : null}
              {noteFor("totp")}
        {errFor("totp")}
      </Card>
      {/* M4b (spec §9): the check is opt-in. The switch reads its state from
          the server and PATCHes the flip — the routing dropdowns' own
          controlled pattern, so the box never lies about what is stored. */}
      <Card as="section">
        <h2>Router updates</h2>
        {/* The switch mounts only on a good read: a disabled box with no
            reason was F11's named defect, and while the read is in flight
            there is nothing to switch yet. On failure the card's slot says
            so instead. */}
        {updates !== null && (
          <div className="row">
            {/* Wrapped, not htmlFor-beside: a wrapping label is the switch's
                tap target, and the sheet's rule for labels that wrap a
                checkbox is what carries it to the 44px floor (Task 15) — the
                one checkbox on this screen whose label was not the target. */}
            <label>
              <input
                id="upd-daily"
                type="checkbox"
                checked={updates.checkDaily}
                onChange={(e) => {
                  const on = e.target.checked;
                  void act("updates", async () => setUpdates(await api.patchUpdates({ checkDaily: on })));
                }}
              />{" "}
              Check for RouterOS updates daily
            </label>
          </div>
        )}
        {loadErrFor("updates")}
        <p className="muted">Off by default. When on, your router asks MikroTik once a day whether a newer version
          exists. Amberwall never installs one.</p>
        {noteFor("updates")}
        {errFor("updates")}
      </Card>
      {/* M3c (spec §13): each number saves when the field is left or Enter
          is pressed, and only when it really changed — the Protect card's
          own field behaviour. The server judges the range; its refusal is
          this screen's alert. */}
      <Card as="section">
        <h2>How long Amberwall keeps things</h2>
        {/* The fields and the help sentence about them are one unit: both
            mount on a good read, so a failed read never leaves the sentence
            describing fields that are not there (F11). */}
        {retention && (
          <ul className="plain">
            {retentionFields.map((f) => (
              <li key={f.key} className="row">
                <label htmlFor={`ret-${f.key}`}>{f.label}</label>
                <span className="muted">
                  <input
                    id={`ret-${f.key}`}
                    type="number"
                    min={f.min}
                    max={f.max}
                    value={days[f.key] ?? ""}
                    onChange={(e) => setDays({ ...days, [f.key]: e.target.value })}
                    onFocus={(e) => { daysAtFocus.current = e.currentTarget.value; }}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        e.currentTarget.blur();
                      }
                    }}
                    onBlur={() => {
                      const raw = days[f.key] ?? "";
                      const n = Number(raw);
                      if (raw === daysAtFocus.current || raw.trim() === "" || !Number.isFinite(n)) {
                        setDays({ ...days, [f.key]: String(retention[f.key]) });
                        return;
                      }
                      // A lower number is also a delete: the hourly prune
                      // reads the setting live, so the rows the new number
                      // excludes go within the hour and the edit is the
                      // last moment anyone could stop it (the V ruling). It
                      // asks first, below; a raise deletes nothing and
                      // saves at once.
                      if (deletesRows(f.key, retention[f.key], n)) {
                        setShorten({ key: f.key, label: f.label, from: retention[f.key], to: n });
                        return;
                      }
                      void saveRetention(f.key, n);
                    }}
                  />{" "}
                  days
                </span>
              </li>
            ))}
          </ul>
        )}
        {retention && (
          <p className="muted">Lowering a number deletes what is older on the next hour. Zero keeps usage by the day for ever.</p>
        )}
        {loadErrFor("retention")}
        {noteFor("retention")}
        {errFor("retention")}
      </Card>

      {/* The three instant deletes' one gate each. ConfirmDialog opens
          focus on the safe answer, so a stray Enter declines; the copy
          states what happens and never frames a legitimate owner action as
          a danger. */}
      {confirming && (
        <ConfirmDialog
          title={
            confirming.kind === "user" ? `Remove ${confirming.name}?`
            : confirming.kind === "channel" ? `Remove the ${confirming.name} channel?`
            : `Remove the ${confirming.name} group?`
          }
          confirmLabel={`Remove ${confirming.name}`}
          cancelLabel={confirming.kind === "user" ? "Keep them" : "Keep it"}
          onCancel={() => setConfirming(null)}
          onConfirm={() => {
            const c = confirming;
            setConfirming(null);
            // Instant deletes on the wire (F5's corrected rule), each
            // answered within its own request: the account
            // (Store.Users.Delete), the group, the channel. None parks a
            // draft, so this dialog is the only gate. Each names its
            // outcome: the row the Remove button sat in unmounts with the
            // reload, and the sentence is what the household's place
            // becomes (the focus-destination pattern, Task 15).
            // §1(c): all three rows unmount with their Remove buttons — the
            // keyed sentence in the row's own card takes the focus.
            if (c.kind === "user") void act("people", () => api.deleteUser(c.id), `${c.name} can no longer sign in to this Amberwall.`, true);
            else if (c.kind === "group") void act("groups", () => api.deleteGroup(c.id), `The ${c.name} group is gone — its devices are still here.`, true);
            else void act("notifications", () => api.deleteChannel(c.id), `The ${c.name} channel is removed — Amberwall can no longer send notifications there.`, true);
          }}
        >
          {confirming.kind === "user" && (
            <>{confirming.name} will no longer be able to sign in to this Amberwall. Their devices and everything else stay.</>
          )}
          {confirming.kind === "group" && (
            <>The group goes, and its devices simply leave it — removing a group does not remove its devices.</>
          )}
          {confirming.kind === "channel" && (
            <>Amberwall can no longer send notifications there, and the channel&rsquo;s address is kept nowhere else.</>
          )}
        </ConfirmDialog>
      )}
      {shorten && retention && (
        <ConfirmDialog
          title={`Keep fewer days of ${shorten.label.toLowerCase()}?`}
          confirmLabel={`Shorten to ${keepWord(shorten.key, shorten.to)}`}
          cancelLabel={`Keep ${keepWord(shorten.key, shorten.from)}`}
          onCancel={() => {
            const s = shorten;
            setShorten(null);
            // A decline is the field's own no-save path: the stored value
            // goes back. No refocus here — the dialog's trap restores the
            // opener, and this field saves on blur, so focus is moved only
            // by the trap's own restore (Task 9's Cancel-committed trap).
            setDays({ ...days, [s.key]: String(retention[s.key]) });
          }}
          onConfirm={() => {
            const s = shorten;
            setShorten(null);
            void saveRetention(s.key, s.to);
          }}
        >
          This shortens {shorten.label.toLowerCase()} from {keepWord(shorten.key, shorten.from)} to{" "}
          {keepWord(shorten.key, shorten.to)}. Entries older than {keepWord(shorten.key, shorten.to)} are
          deleted within the hour and can&apos;t be brought back.
        </ConfirmDialog>
      )}
    </main>
  );
}
