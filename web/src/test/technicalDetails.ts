import { screen, within } from "@testing-library/react";

// launch-safety spec T8: a failure to reach the router, sign in to it or
// finish talking to it answers with a sentence, a code and the error behind
// them, masked. These are the sentences, word for word as
// internal/api/routererr.go writes them, that the screens' tests answer with.
export const SIGN_IN_REFUSED = "The router did not accept that user name and password. " +
  "A router fresh from a reset uses the password on its label. Older routers have none.";
export const ROUTER_FAILED = "Amberwall could not finish talking to the router.";
export const REVIEW_FAILED = "The router stopped answering while Amberwall was sending the new settings. " +
  "Nothing on it has changed. Try again.";

// saysWithDetails checks that a screen says answer's sentence as an alert,
// inside where, with a closed "Technical details" directly after it that holds
// the error's own words. The alert says the sentence alone.
export async function saysWithDetails(answer: { error: string; detail: string }, where: HTMLElement = document.body) {
  const said = await within(where).findByText(answer.error);
  expect(said).toHaveAttribute("role", "alert");
  const summary = within(where).getByText("Technical details");
  expect(summary.tagName).toBe("SUMMARY");
  const details = summary.parentElement as HTMLDetailsElement;
  expect(details.tagName).toBe("DETAILS");
  expect(details.open).toBe(false);
  expect(said.nextElementSibling).toBe(details);
  expect(details).toHaveTextContent(answer.detail);
  expect(said).not.toHaveTextContent(answer.detail);
}

// saysNoDetails checks that nothing on the screen offers Technical details.
export function saysNoDetails() {
  expect(screen.queryByText("Technical details")).not.toBeInTheDocument();
}

// saysOnlyInDetails checks that where holds detail, an error's own words, and
// only under a Technical details: with every details element taken out, none
// of it is left.
export function saysOnlyInDetails(where: HTMLElement, detail: string) {
  expect(where).toHaveTextContent(detail);
  const outside = where.cloneNode(true) as HTMLElement;
  outside.querySelectorAll("details").forEach((d) => d.remove());
  expect(outside).not.toHaveTextContent(detail);
}
