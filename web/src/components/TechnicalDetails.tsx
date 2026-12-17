// TechnicalDetails is what a failure said behind its sentence: when Amberwall
// could not reach the router, sign in to it or finish talking to it, the
// server sends the error's own words, masked, beside the sentence
// (launch-safety spec T8). They are for whoever helps the household, so they
// start closed. A screen puts this directly after the sentence's
// role="alert", never inside it, so a screen reader announces the sentence
// alone. A failure with no detail draws nothing.
export function TechnicalDetails({ detail }: { detail: string }) {
  if (detail === "") return null;
  return (
    <details>
      <summary>Technical details</summary>
      <p className="muted"><code>{detail}</code></p>
    </details>
  );
}
