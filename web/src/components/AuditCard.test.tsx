import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { vi } from "vitest";
import {
  REFUSED, refuseWrites, SAYS_REFUSED, SAYS_UNRENDERABLE, UNRENDERABLE, type RefusalBody,
} from "../test/refusal";
import { saysNoDetails, saysOnlyInDetails, saysWithDetails } from "../test/technicalDetails";
import { AuditCard } from "./AuditCard";

const report = {
  checkedAt: "2026-09-04T10:00:00Z", pass: 14, warn: 2, fail: 1, notChecked: 0,
  items: [
    { id: "admin-disabled", title: "The router's built-in admin account is switched off", level: "pass", reason: "", fixKind: "none" },
    { id: "services-restricted", title: "Only the services you need are switched on, and only from your network",
      level: "fail", reason: "telnet is switched on and reachable from anywhere", fixKind: "apply" },
    { id: "syslog-arriving", title: "The router is telling Amberwall what it is doing",
      level: "warn", reason: "nothing has arrived in 30 hours", fixKind: "maintenance" },
    { id: "device-mode-guard", title: "The router allows Amberwall to protect a large change",
      level: "warn", reason: "this router is locked to its most restricted mode", fixKind: "instruction",
      instruction: "Run /system/device-mode/update mode=advanced over SSH, then press the reset or mode button within 5m." },
  ],
};

// mockFix answers every GET with the report and every POST with `result`, so a
// test only has to say what the fix came back as.
function mockFix(posted: string[], result: unknown) {
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    if (init?.method && init.method !== "GET") {
      posted.push(u);
      return new Response(JSON.stringify(result), { status: 200 });
    }
    return new Response(JSON.stringify(report), { status: 200 });
  }));
}

test("the card counts, lists and never shows a colour without a word", async () => {
  render(<AuditCard report={report} onChanged={() => {}} />);
  expect(screen.getByRole("heading", { name: "Is my router secure?" })).toBeInTheDocument();
  expect(screen.getByText("1 needs fixing, 2 worth fixing, 14 fine")).toBeInTheDocument();
  const row = screen.getByText(/telnet is switched on/).closest("li") as HTMLElement;
  // Whole-row assertion: the title, the reason and the level word are all there.
  expect(row.textContent).toContain("Only the services you need are switched on");
  expect(row.textContent).toContain("Needs fixing");
  expect(row.textContent).toContain("telnet is switched on and reachable from anywhere");
  // Every dot is paired with a label.
  for (const dot of Array.from(document.querySelectorAll(".dot"))) {
    expect(dot.parentElement!.textContent!.trim().length).toBeGreaterThan(0);
  }
  // The raw enums never reach the screen.
  expect(screen.queryByText("fail")).not.toBeInTheDocument();
  expect(screen.queryByText("maintenance")).not.toBeInTheDocument();
});

test("an apply-kind fix offers a review, not an apply", async () => {
  const posted: string[] = [];
  mockFix(posted, { kind: "apply", draft: { at: "", user: "ajay", source: "network", baseVersion: 1, intent: "" } });
  const onChanged = vi.fn();
  render(<MemoryRouter><AuditCard report={report} onChanged={onChanged} /></MemoryRouter>);
  const row = screen.getByText(/telnet is switched on/).closest("li") as HTMLElement;
  await userEvent.click(within(row).getByRole("button", { name: "Fix this" }));
  await waitFor(() => expect(posted[0]).toContain("/audit/fix/services-restricted"));
  expect(await screen.findByText(/ready to review/)).toBeInTheDocument();
  expect(onChanged).toHaveBeenCalled();
});

// Fix round 1, Important 1: `outcomes` used to be set once in `doFix` and
// never reset, so "This is ready to review…" outlived the row itself moving
// on. A fresh report — the post-apply audit landing as a new `report` prop —
// must drop a stale outcome once the item it was pinned to no longer reads
// the same level/reason.
test("a fix outcome clears once a fresh report shows the row has moved on", async () => {
  mockFix([], { kind: "apply", draft: { at: "", user: "ajay", source: "network", baseVersion: 1, intent: "" } });
  const { rerender } = render(
    <MemoryRouter>
      <AuditCard report={report} onChanged={() => {}} />
    </MemoryRouter>,
  );
  const row = screen.getByText(/telnet is switched on/).closest("li") as HTMLElement;
  await userEvent.click(within(row).getByRole("button", { name: "Fix this" }));
  expect(await screen.findByText(/ready to review/)).toBeInTheDocument();

  // The post-apply audit's own fresh report: the row now passes.
  const fixed = {
    ...report, fail: 0, pass: 15,
    items: report.items.map((it) => (it.id === "services-restricted" ? { ...it, level: "pass", reason: "" } : it)),
  };
  rerender(
    <MemoryRouter>
      <AuditCard report={fixed} onChanged={() => {}} />
    </MemoryRouter>,
  );
  await waitFor(() => expect(screen.queryByText(/ready to review/)).not.toBeInTheDocument());
});

// alreadyRight is reconcile's alreadyRightInstruction (D23), verbatim: an
// apply-kind fix whose document already says what it would write answers with
// this rather than with a draft — the router was changed outside Amberwall,
// and the drift card's re-assert is the repair.
const alreadyRight = "Your settings already say this, so the router was changed outside Amberwall. " +
  "Open “Changes made outside Amberwall” below and choose “Put the router back”.";

test("an apply-kind fix that found nothing to change points at the drift card", async () => {
  mockFix([], { kind: "instruction", text: alreadyRight });
  render(
    <MemoryRouter>
      <AuditCard report={report} onChanged={() => {}} />
    </MemoryRouter>,
  );
  const row = screen.getByText(/telnet is switched on/).closest("li") as HTMLElement;
  await userEvent.click(within(row).getByRole("button", { name: "Fix this" }));
  // The card's own answer, shown under the row like an instruction-kind
  // item's words — and "Changes made outside Amberwall" is the link to the
  // card that would put the router back, not prose repeating a heading.
  expect(await within(row).findByText(/router was changed outside Amberwall/)).toBeInTheDocument();
  expect(within(row).getByText("Changes made outside Amberwall").closest("a")).toHaveAttribute("href", "#drift");
  // Nothing was drafted, so there is nothing to review and nothing to press
  // a second time.
  expect(screen.queryByText(/ready to review/)).not.toBeInTheDocument();
  expect(within(row).queryByRole("button", { name: "Fix this" })).not.toBeInTheDocument();
});

// The other half of that outcome: it is pinned to the level/reason the row
// read at fix time, exactly as an apply-kind outcome is — kept while a fresh
// report still reads the same, dropped once the row has moved on, so the
// words never outlive the reading they are about.
test("a drift-card instruction clears once a fresh report shows the row has moved on", async () => {
  mockFix([], { kind: "instruction", text: alreadyRight });
  const { rerender } = render(
    <MemoryRouter>
      <AuditCard report={report} onChanged={() => {}} />
    </MemoryRouter>,
  );
  const row = screen.getByText(/telnet is switched on/).closest("li") as HTMLElement;
  await userEvent.click(within(row).getByRole("button", { name: "Fix this" }));
  expect(await within(row).findByText(/router was changed outside Amberwall/)).toBeInTheDocument();

  // A fresh report that reads exactly the same — this card's own "Check now",
  // say — keeps it: the words still describe what the row says.
  rerender(
    <MemoryRouter>
      <AuditCard report={{ ...report, items: [...report.items] }} onChanged={() => {}} />
    </MemoryRouter>,
  );
  expect(screen.getByText(/router was changed outside Amberwall/)).toBeInTheDocument();

  // The post-repair audit's own fresh report: the row now passes.
  const fixed = {
    ...report, fail: 0, pass: 15,
    items: report.items.map((it) => (it.id === "services-restricted" ? { ...it, level: "pass", reason: "" } : it)),
  };
  rerender(
    <MemoryRouter>
      <AuditCard report={fixed} onChanged={() => {}} />
    </MemoryRouter>,
  );
  await waitFor(() => expect(screen.queryByText(/router was changed outside Amberwall/)).not.toBeInTheDocument());
});

test("a maintenance fix says the change is being made and needs no review", async () => {
  const posted: string[] = [];
  mockFix(posted, { kind: "maintenance", started: true });
  render(<AuditCard report={report} onChanged={() => {}} />);
  const row = screen.getByText(/nothing has arrived in 30 hours/).closest("li") as HTMLElement;
  await userEvent.click(within(row).getByRole("button", { name: "Fix this" }));
  expect(await screen.findByText(/Amberwall is fixing this now/)).toBeInTheDocument();
});

// Fix round 2, ruling R48 (item 1): a maintenance-kind outcome cannot be
// reconciled by level/reason the way an apply-kind one is — a failed guarded
// apply never triggers an audit at all, so the row's level/reason never
// moves. Maintain signals a terminal apply phase through `applyEpoch`
// instead, plus `applyError` when that phase was aborted/failed. The alert
// says the fix did not work, and the error waits under Technical details.
test("a failed maintenance apply restores the Fix button and shows what went wrong", async () => {
  mockFix([], { kind: "maintenance", started: true });
  const { rerender } = render(<AuditCard report={report} onChanged={() => {}} applyEpoch={0} />);
  const row = screen.getByText(/nothing has arrived in 30 hours/).closest("li") as HTMLElement;
  await userEvent.click(within(row).getByRole("button", { name: "Fix this" }));
  expect(await screen.findByText(/Amberwall is fixing this now/)).toBeInTheDocument();

  // Maintain's own terminal "aborted"/"failed" apply phase: the epoch bumps
  // and carries the phase's own message.
  rerender(<AuditCard report={report} onChanged={() => {}} applyEpoch={1} applyError="the router did not answer" />);
  await waitFor(() => expect(screen.queryByText(/Amberwall is fixing this now/)).not.toBeInTheDocument());
  await saysWithDetails({ error: "The fix did not work.", detail: "the router did not answer" }, row);
  saysOnlyInDetails(row, "the router did not answer");
  expect(within(row).getByRole("button", { name: "Fix this" })).not.toHaveAttribute("aria-disabled");
});

// Some failures have the server's own sentence: the router was still putting
// a change back, say. The alert says it after "The fix did not work.", in the
// open. An error that is those same words offers no Technical details, and
// one that says more waits under them.
const stillHeld = "The router was still undoing a change that didn't go through, so Amberwall changed nothing. " +
  "Try again in a few minutes.";
test("a failed maintenance apply says the server's own words in the open", async () => {
  mockFix([], { kind: "maintenance", started: true });
  const { rerender } = render(<AuditCard report={report} onChanged={() => {}} applyEpoch={0} />);
  const row = screen.getByText(/nothing has arrived in 30 hours/).closest("li") as HTMLElement;
  await userEvent.click(within(row).getByRole("button", { name: "Fix this" }));
  expect(await screen.findByText(/Amberwall is fixing this now/)).toBeInTheDocument();

  rerender(<AuditCard report={report} onChanged={() => {}} applyEpoch={1} applyError={stillHeld} applyWords={stillHeld} />);
  expect((await within(row).findByRole("alert")).textContent).toBe(`The fix did not work. ${stillHeld}`);
  saysNoDetails();
});

test("a failed maintenance apply keeps an error that says more than its words under Technical details", async () => {
  const error = "reconcile: could not put the router into safe mode: routeros: safe mode is still held by another session";
  mockFix([], { kind: "maintenance", started: true });
  const { rerender } = render(<AuditCard report={report} onChanged={() => {}} applyEpoch={0} />);
  const row = screen.getByText(/nothing has arrived in 30 hours/).closest("li") as HTMLElement;
  await userEvent.click(within(row).getByRole("button", { name: "Fix this" }));
  expect(await screen.findByText(/Amberwall is fixing this now/)).toBeInTheDocument();

  rerender(<AuditCard report={report} onChanged={() => {}} applyEpoch={1} applyError={error} applyWords={stillHeld} />);
  await saysWithDetails({ error: `The fix did not work. ${stillHeld}`, detail: error }, row);
  saysOnlyInDetails(row, error);
});

// The other half of item 1: a successful maintenance fix whose own check is
// time-based (this exact item's reason, "nothing has arrived in 30 hours")
// can reproduce identically on the very next audit even though the fix
// worked — the sentence must still clear on that fresh report, not wait
// forever for a level/reason change that may never come.
test("a successful maintenance fix's sentence clears on the next audit even with the same level and reason", async () => {
  mockFix([], { kind: "maintenance", started: true });
  const { rerender } = render(<AuditCard report={report} onChanged={() => {}} />);
  const row = screen.getByText(/nothing has arrived in 30 hours/).closest("li") as HTMLElement;
  await userEvent.click(within(row).getByRole("button", { name: "Fix this" }));
  expect(await screen.findByText(/Amberwall is fixing this now/)).toBeInTheDocument();

  // A fresh report — the post-apply audit's own — with the identical item.
  rerender(<AuditCard report={{ ...report, items: [...report.items] }} onChanged={() => {}} />);
  await waitFor(() => expect(screen.queryByText(/Amberwall is fixing this now/)).not.toBeInTheDocument());
  expect(screen.getByText(/nothing has arrived in 30 hours/).closest("li")).toBe(row);
});

test("an instruction item shows what to do and offers no button", () => {
  render(<AuditCard report={report} onChanged={() => {}} />);
  const row = screen.getByText(/locked to its most restricted mode/).closest("li") as HTMLElement;
  expect(within(row).getByText(/press the reset or mode button/)).toBeInTheDocument();
  expect(within(row).queryByRole("button", { name: "Fix this" })).not.toBeInTheDocument();
});

// Item eighteen on a router that can't look names up: a fail whose way out is
// words, not a button.
test("the encrypted-lookups row of a router that can't look up names says what to do", () => {
  const r = {
    ...report,
    items: [{ id: "encrypted-dns-working", title: "Lookups leave the router encrypted", level: "fail",
      reason: "Encrypted lookups are failing, and the router can't look up names, so websites won't open.",
      fixKind: "instruction",
      instruction: "On Protect, under “Where lookups go”, choose “Plain, to Quad9”, save, then review and apply " +
        "the change. Websites open again straight away, and you can go back to encrypted lookups later." }],
  };
  render(<AuditCard report={r} onChanged={() => {}} />);
  const row = screen.getByText("Lookups leave the router encrypted").closest("li") as HTMLElement;
  expect(within(row).getByText("Needs fixing")).toBeInTheDocument();
  expect(within(row).getByText(/choose “Plain, to Quad9”, save, then review and apply/)).toBeInTheDocument();
  expect(within(row).queryByRole("button", { name: "Fix this" })).not.toBeInTheDocument();
});

test("a drift-linked item points at the drift card", () => {
  const r = { ...report, items: [{ id: "firewall-matches", title: "The firewall matches what Amberwall set up",
    level: "fail", reason: "1 rule changed outside Amberwall", fixKind: "instruction",
    instruction: "Open “Changes made outside Amberwall” below and choose “Put the router back”." }] };
  render(<AuditCard report={r} onChanged={() => {}} />);
  expect(screen.getByText(/Changes made outside Amberwall/)).toBeInTheDocument();
});

// Fix round 1, Important 3: the wizard's done step has no drift card of its
// own (no `id="drift"` exists there), so the default "#drift" anchor was
// dead on that screen. `driftCardHref` lets the caller say where the drift
// card actually lives; the wizard passes "/maintain#drift", rendered as a
// router Link (the plain "#drift" anchor stays for Maintain's own default).
test("a drift-linked item on the wizard's done step links to Maintain's drift card", () => {
  const r = { ...report, items: [{ id: "firewall-matches", title: "The firewall matches what Amberwall set up",
    level: "fail", reason: "1 rule changed outside Amberwall", fixKind: "instruction",
    instruction: "Open “Changes made outside Amberwall” below and choose “Put the router back”." }] };
  render(
    <MemoryRouter>
      <AuditCard report={r} onChanged={() => {}} driftCardHref="/maintain#drift" />
    </MemoryRouter>,
  );
  const link = screen.getByText("Changes made outside Amberwall");
  expect(link.closest("a")).toHaveAttribute("href", "/maintain#drift");
});

test("Check now re-reads and shows when it last ran", async () => {
  const posted: string[] = [];
  mockFix(posted, report);
  render(<AuditCard report={report} onChanged={() => {}} />);
  expect(screen.getByText(/Last checked/)).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Check now" }));
  await waitFor(() => expect(posted.some((p) => p.includes("/audit/check"))).toBe(true));
});

test("a report that has never run says so rather than reading as all-clear", () => {
  render(<AuditCard report={null} onChanged={() => {}} />);
  expect(screen.getByText(/has not checked your router yet/)).toBeInTheDocument();
  expect(screen.queryByText(/0 need/)).not.toBeInTheDocument();
});

// A GET /audit before the very first check ever runs is a real object, not
// null (Task 21 review) — checkedAt is Go's own zero time. This must read
// exactly the same as the null-report case above, never as "0 problems".
test("a report at Go's zero time reads as never checked, the same as no report at all", () => {
  const zero = { checkedAt: "0001-01-01T00:00:00Z", pass: 0, warn: 0, fail: 0, notChecked: 0, items: [] };
  render(<AuditCard report={zero} onChanged={() => {}} />);
  expect(screen.getByText(/has not checked your router yet/)).toBeInTheDocument();
  expect(screen.queryByText(/0 need/)).not.toBeInTheDocument();
  expect(screen.getByText("Last checked never.")).toBeInTheDocument();
});

// Ruling R39: a row whose reason the server prefixes with "Amberwall could
// not check this: " reads as "Not checked", never "Worth fixing" — the word
// is the signal a check could not run rather than found nothing wrong — and
// the reason shown strips the prefix.
test("a could-not-check row reads Not checked, not Worth fixing, with the prefix stripped", () => {
  const r = {
    ...report,
    items: [{ id: "rest-certificate", title: "Amberwall's own certificate is on the router", level: "warn",
      reason: "Amberwall could not check this: the certificate menu did not answer", fixKind: "none" }],
  };
  render(<AuditCard report={r} onChanged={() => {}} />);
  const row = screen.getByText(/certificate menu did not answer/).closest("li") as HTMLElement;
  expect(within(row).getByText("Not checked")).toBeInTheDocument();
  expect(within(row).queryByText("Worth fixing")).not.toBeInTheDocument();
  expect(row.textContent).not.toContain("Amberwall could not check this:");
});

// Bench 2026-09-27 finding 42, item 16: the server's reason after the prefix
// is a clause that starts in lower case, because a colon comes before it.
// Shown on its own it is a sentence, so it starts with a capital letter.
test("a could-not-check reason reads as a sentence once its prefix is stripped", () => {
  const r = {
    ...report,
    items: [{ id: "routeros-update", title: "The router's software is up to date", level: "warn",
      reason: "Amberwall could not check this: the router has not looked for newer software yet. " +
        "It looks once a day while “Check for RouterOS updates daily” is on in Settings.",
      fixKind: "none" }],
  };
  render(<AuditCard report={r} onChanged={() => {}} />);
  const row = screen.getByText("The router's software is up to date").closest("li") as HTMLElement;
  expect(within(row).getByText("The router has not looked for newer software yet. " +
    "It looks once a day while “Check for RouterOS updates daily” is on in Settings.")).toBeInTheDocument();
});

// The summary counts the rows the audit could not check on their own: a
// household looking for "2 worth fixing" finds exactly two rows that say so,
// and the two "Not checked" rows have a count of their own.
test("the summary counts Not checked rows apart", () => {
  const warn = (id: string, title: string, reason: string) => ({ id, title, level: "warn", reason, fixKind: "none" });
  const r = {
    ...report, pass: 14, warn: 2, fail: 0, notChecked: 2,
    items: [
      warn("syslog-arriving", "The router is telling Amberwall what it is doing", "nothing has arrived in 30 hours"),
      warn("wifi-security", "Your Wi-Fi uses modern encryption and guests are kept apart",
        "the guest network can reach your own devices."),
      warn("routerboard-firmware", "The router's firmware matches its software",
        "Amberwall could not check this: the router did not report its firmware — a virtual router has none."),
      warn("routeros-update", "The router's software is up to date",
        "Amberwall could not check this: the router has not looked for newer software yet."),
    ],
  };
  render(<AuditCard report={r} onChanged={() => {}} />);
  expect(screen.getByText("Nothing needs fixing, 2 worth fixing, 2 not checked, 14 fine")).toBeInTheDocument();
  expect(screen.getAllByText("Worth fixing")).toHaveLength(2);
  expect(screen.getAllByText("Not checked")).toHaveLength(2);
});

// Only a warn reads "Not checked", by the same rule the summary counts with:
// a fail whose reason starts with the could-not-check words is still a
// failure, and it reads as one.
test("a fail row whose reason starts with the prefix still reads Needs fixing", () => {
  const r = {
    ...report,
    items: [{ id: "rest-certificate", title: "Amberwall's connection to the router is still trusted", level: "fail",
      reason: "Amberwall could not check this: the router reported an expiry date Amberwall cannot read.", fixKind: "none" }],
  };
  render(<AuditCard report={r} onChanged={() => {}} />);
  const row = screen.getByText("Amberwall's connection to the router is still trusted").closest("li") as HTMLElement;
  expect(within(row).getByText("Needs fixing")).toBeInTheDocument();
  expect(within(row).queryByText("Not checked")).not.toBeInTheDocument();
});

// A pass row can still carry a non-empty reason (e.g. "this router does not
// use encrypted DNS, so it does not need to") — the card must show it rather
// than assuming an empty reason is the only shape a pass takes.
test("a passing item's own reason is still shown", () => {
  const r = { ...report, items: [{ id: "doh-not-needed", title: "This router does not need encrypted DNS",
    level: "pass", reason: "this router does not use encrypted DNS, so it does not need to", fixKind: "none" }] };
  render(<AuditCard report={r} onChanged={() => {}} />);
  expect(screen.getByText(/does not use encrypted DNS/)).toBeInTheDocument();
});

// Error copy per status (POST /audit/fix/{id}): every status but 502 already
// carries a plain server sentence (reconcileError's own mapping), so the row
// shows it verbatim — scoped to that item, so a second row's own button and
// state are unaffected — and it stays visible so the person can retry.
test("a fix that could not reach the router reads as unreachable, not a raw transport error", async () => {
  vi.stubGlobal("fetch", vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method && init.method !== "GET") {
      return new Response(JSON.stringify({ error: "dial tcp 10.0.0.1:443: i/o timeout" }), { status: 502 });
    }
    return new Response(JSON.stringify(report), { status: 200 });
  }));
  render(<AuditCard report={report} onChanged={() => {}} />);
  const row = screen.getByText(/telnet is switched on/).closest("li") as HTMLElement;
  await userEvent.click(within(row).getByRole("button", { name: "Fix this" }));
  const alert = await within(row).findByRole("alert");
  expect(alert).toHaveTextContent("the router could not be reached");
});

test("a fix the server refuses as already fixed shows its own sentence and stays retryable", async () => {
  vi.stubGlobal("fetch", vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method && init.method !== "GET") {
      return new Response(JSON.stringify({ error: 'there is nothing to fix: "services-restricted"' }), { status: 409 });
    }
    return new Response(JSON.stringify(report), { status: 200 });
  }));
  render(<AuditCard report={report} onChanged={() => {}} />);
  const row = screen.getByText(/telnet is switched on/).closest("li") as HTMLElement;
  await userEvent.click(within(row).getByRole("button", { name: "Fix this" }));
  const alert = await within(row).findByRole("alert");
  expect(alert).toHaveTextContent("there is nothing to fix");
  expect(within(row).getByRole("button", { name: "Fix this" })).not.toHaveAttribute("aria-disabled");
});

test("a failed Check now is announced with an alert carrying the server's sentence", async () => {
  vi.stubGlobal("fetch", vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method === "POST") {
      return new Response(JSON.stringify({ error: "a change is already being applied" }), { status: 409 });
    }
    return new Response(JSON.stringify(report), { status: 200 });
  }));
  render(<AuditCard report={report} onChanged={() => {}} />);
  await userEvent.click(screen.getByRole("button", { name: "Check now" }));
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent("a change is already being applied");
});

// --- Wave C (F11): a failed read must never read as emptiness --------------
//
// The parent's GET /audit used to die into `null`, and the card answered
// "Amberwall has not checked your router yet." — false whenever the wizard's
// audit step or an earlier visit really did check. A failed read now arrives
// as `loadError` and is said in the card, with the parent's reload behind
// Try again, and the never-checked sentence waits for a read that actually
// returned nothing.

test("a failed report read says so in the card, and never reads as 'not checked yet'", async () => {
  const reload = vi.fn();
  render(<AuditCard report={null} loadError="the router could not be reached" onReload={reload} onChanged={() => {}} />);
  expect(await screen.findByRole("alert")).toHaveTextContent("the router could not be reached");
  expect(screen.queryByText("Amberwall has not checked your router yet.")).toBeNull();
  expect(screen.queryByText(/Last checked/)).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(reload).toHaveBeenCalledTimes(1);
  // "Check now" still works beside the failure: it checks, it does not read.
  expect(screen.getByRole("button", { name: "Check now" })).toBeInTheDocument();
});

// A card whose read succeeded renders exactly as before — loadError alone
// must not suppress the report.
test("a good report renders normally even while a loadError prop is present", () => {
  render(<AuditCard report={report} loadError="" onReload={() => {}} onChanged={() => {}} />);
  expect(screen.getByText("1 needs fixing, 2 worth fixing, 14 fine")).toBeInTheDocument();
  expect(screen.getByText(/Last checked/)).toBeInTheDocument();
});

// ── M5c Task 21: every problem of a refusal, in place (spec §2.4, §2.8) ─────

// An apply-kind fix parks a change, and a maintenance-kind one applies at
// once; either can meet a refusal of the whole settings. The row says every
// problem, where it used to stop at the first.
test.each([
  ["an apply-kind fix", /telnet is switched on/, 400, REFUSED, SAYS_REFUSED],
  ["a maintenance-kind fix", /nothing has arrived in 30 hours/, 409, UNRENDERABLE, SAYS_UNRENDERABLE],
] as [string, RegExp, number, RefusalBody, string][])("%s refused says every problem on its row", async (_what, reason, status, body, says) => {
  mockFix([], {});
  const refused = refuseWrites(status, body);
  render(<MemoryRouter><AuditCard report={report} onChanged={() => {}} /></MemoryRouter>);
  const row = screen.getByText(reason).closest("li") as HTMLElement;
  await userEvent.click(within(row).getByRole("button", { name: "Fix this" }));
  expect((await within(row).findByRole("alert")).textContent).toBe(says);
  expect(refused).toHaveLength(1);
});
