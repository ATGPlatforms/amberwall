import { vi } from "vitest";
import type { Problem } from "../api";

// M5c spec §2.4 and §2.8: a refusal carries every problem's sentence, and the
// web says all of them where it already says a refusal. These are the two
// answers internal/api/refusal.go sends for settings: writeRefusal's 400,
// whose error is the first problem's sentence, and writeUnrenderable's 409,
// whose error puts the renderer's own sentence before it.
//
// WIFI_PASSWORD and GUEST_RANGE are two of Validate's own rules, at their
// real paths, about the settings the screens' fixtures show ('MyHome' and
// 'Guests'). Validate runs on the whole document, so any write can meet both
// when the stored settings break them: which change the test makes does not
// matter to where the sentences land.

export const CANNOT_RENDER = "Amberwall can't turn these settings into a configuration for the router.";

export const WIFI_PASSWORD: Problem = {
  path: "wifi.ssids[home].passphrase",
  message: "The Wi-Fi password for 'MyHome' must be 8 to 63 characters.",
};

export const GUEST_RANGE: Problem = {
  path: "networks[guest].dhcp.rangeStart",
  message: "The first address to hand out on 'Guests' must be inside 192.168.20.0/24.",
};

export type RefusalBody = { error: string; problems: Problem[] };

// refusal is writeRefusal's body: settings that break the rules.
export function refusal(...problems: Problem[]): RefusalBody {
  return { error: problems[0].message, problems };
}

// unrenderable is writeUnrenderable's body: settings the renderer cannot turn
// into a configuration, which every write that renders can meet.
export function unrenderable(...problems: Problem[]): RefusalBody {
  return { error: `${CANNOT_RENDER} ${problems[0].message}`, problems };
}

export const REFUSED = refusal(WIFI_PASSWORD, GUEST_RANGE);
export const UNRENDERABLE = unrenderable(WIFI_PASSWORD, GUEST_RANGE);

// What a screen says for each, written out: every sentence once, in the
// server's order. The screens used to say `error` alone, which is the first
// problem and, for a 409, the renderer's sentence before it.
export const SAYS_REFUSED = `${WIFI_PASSWORD.message} ${GUEST_RANGE.message}`;
export const SAYS_UNRENDERABLE = `${CANNOT_RENDER} ${WIFI_PASSWORD.message} ${GUEST_RANGE.message}`;

// A write refuseWrites answered: where it went and what it sent.
export type Refused = { method: string; url: string; body: unknown };

// refuseWrites answers the writes the test's own fetch stub would have
// answered with the refusal, and hands every read to that stub, including
// the docked tray's preview, which is a POST that only reads. `only` narrows
// it to some of the writes. It returns the writes it refused, in order.
export function refuseWrites(
  status: number,
  body: RefusalBody,
  only: (url: string, method: string) => boolean = () => true,
): Refused[] {
  const refused: Refused[] = [];
  const inner = globalThis.fetch;
  vi.stubGlobal("fetch", vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    const method = init?.method ?? "GET";
    if (method !== "GET" && !u.includes("/draft/preview") && only(u, method)) {
      refused.push({ method, url: u, body: init?.body ? JSON.parse(String(init.body)) : undefined });
      return new Response(JSON.stringify(body), { status });
    }
    return inner(url, init);
  }));
  return refused;
}
