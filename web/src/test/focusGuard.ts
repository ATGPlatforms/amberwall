// The focus guard (Wave B1 §3). In a real browser a focused control that
// gains `disabled` drops focus to <body>, and `.focus()` on a disabled
// element does nothing — the two mechanisms behind roughly half the review's
// twelve focus escapes. jsdom applies no focus fix-up, so document
// .activeElement keeps pointing at the disabled control and no unit test has
// ever seen the class. This guard makes it visible: it fails any test in
// which
//
//   1. a focused element gains `disabled` (including a fieldset gaining
//      `disabled` around the focused element), or
//   2. `.focus()` is called on an element that matches `:disabled`.
//
// Catches happen at the moment of mutation — a MutationObserver's microtask
// can run after React has flushed a passive effect that moved focus
// elsewhere, and the guard would miss exactly the cases it exists for. This
// repo's react-dom (19.x) writes `disabled` through the ATTRIBUTE path
// (setAttribute/removeAttribute; see its boolean-attribute switch), so
// Element.prototype.setAttribute is the primary interception; the property
// setters on each control interface are patched too, in case anything (test
// code, a future react-dom, a helper) sets `.disabled = true` directly.
//
// Hits are recorded with the element's tag, its accessible name or text, and
// the current test's name, and afterEach fails the test with those
// descriptions. takeFocusViolations() drains the recorder — it is exported
// for the guard's own test, which triggers each condition and must pass its
// own afterEach.

type Violation = { test: string; description: string };

const violations: Violation[] = [];

export function recordFocusViolation(description: string): void {
  // expect is global under vitest (`globals: true`); getState reads the
  // running test even from inside a patched native.
  let test = "outside any test";
  try {
    test = expect.getState().currentTestName ?? test;
  } catch {
    // No vitest context (e.g. imported outside a test run) — keep the
    // placeholder.
  }
  violations.push({ test, description });
}

export function takeFocusViolations(): Violation[] {
  return violations.splice(0, violations.length);
}

// A checkbox or radio carries its name in its <label> — wrapping, or beside
// it via for/id — not in its own textContent (which is empty), so the
// description resolves the label chain before falling back to text.
function labelText(el: Element): string {
  const id = el.getAttribute("id");
  const forLabel = id !== null ? el.ownerDocument.querySelector(`label[for="${id}"]`) : null;
  return (forLabel?.textContent ?? el.closest("label")?.textContent ?? "").trim();
}

function describe(el: Element): string {
  const tag = el.tagName.toLowerCase();
  const named = [
    el.getAttribute("aria-label"),
    el.getAttribute("placeholder"),
    labelText(el),
    (el.textContent ?? "").trim(),
  ].find((s) => s !== null && s !== "");
  return named ? `<${tag}> "${named.slice(0, 60)}"` : `<${tag}>`;
}

// React writes the disabled LOOK through the disabled ATTRIBUTE on the one
// element; jsdom's focus fix-up absence is what hides the class, so any
// element the focus may sit on matters. A fieldset's `disabled` disables its
// descendants, so a fieldset gaining it is checked over its contained
// focused element too.
function checkGainedDisabled(el: Element): void {
  const focused = el.matches(":focus")
    ? el
    : el.tagName === "FIELDSET"
      ? el.querySelector(":focus")
      : null;
  if (focused !== null) {
    recordFocusViolation(
      el === focused
        ? `${describe(el)} gained disabled while focused`
        : `${describe(el)} (fieldset) gained disabled around focused ${describe(focused)}`,
    );
  }
}

const CONTROL_IFACES = [
  "HTMLButtonElement",
  "HTMLInputElement",
  "HTMLSelectElement",
  "HTMLTextAreaElement",
  "HTMLFieldSetElement",
  "HTMLOptGroupElement",
  "HTMLOptionElement",
] as const;

let installed = false;

export function installFocusGuard(): void {
  if (installed) return;
  installed = true;

  // Path 1 — the attribute write react-dom actually uses for `disabled`.
  const setAttribute = Element.prototype.setAttribute;
  Element.prototype.setAttribute = function (name: string, value: string) {
    if (name === "disabled" && !this.hasAttribute("disabled")) {
      checkGainedDisabled(this);
    }
    return setAttribute.call(this, name, value);
  };

  // Path 2 — direct property writes, per control interface (each interface
  // defines its own `disabled` accessor, so HTMLElement is not enough).
  for (const iface of CONTROL_IFACES) {
    const proto = (globalThis as Record<string, unknown>)[iface] as
      | { prototype: Record<string, unknown> }
      | undefined;
    if (proto === undefined) continue;
    const desc = Object.getOwnPropertyDescriptor(proto.prototype, "disabled");
    if (desc?.set === undefined) continue;
    Object.defineProperty(proto.prototype, "disabled", {
      configurable: true,
      enumerable: desc.enumerable,
      get: desc.get,
      set(this: Element, value: boolean) {
        if (value && !this.hasAttribute("disabled")) {
          checkGainedDisabled(this);
        }
        (desc.set as (v: boolean) => void).call(this, value);
      },
    });
  }

  // Condition 2 — focusing a disabled element is a no-op in a real browser;
  // a trap or effect doing it is the "restore focus to a disabled opener"
  // failure.
  const focus = HTMLElement.prototype.focus;
  HTMLElement.prototype.focus = function (this: HTMLElement, ...args: unknown[]) {
    if (this.matches(":disabled")) {
      recordFocusViolation(`.focus() called on disabled ${describe(this)}`);
    }
    return (focus as (...a: unknown[]) => void).apply(this, args);
  };
}

installFocusGuard();
