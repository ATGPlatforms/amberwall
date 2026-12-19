import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { Card } from "./Card";
import { Row } from "./Row";

// P3: a set-up that is under way or ended without finishing is shown on Home
// and Router, with the way back to the wizard.
export type OpenTakeover = "underway" | "unfinished";

// The states a set-up reads as while it is open, and the two endings that
// leave it for the household to finish or close. A finished or abandoned job,
// a closed one's "" and a read that failed are no set-up at all.
function openTakeover(state: string): OpenTakeover | null {
  switch (state) {
    case "preflight":
    case "configured":
    case "reviewed":
    case "running":
      return "underway";
    case "failed":
    case "restored":
      return "unfinished";
    default:
      return null;
  }
}

export function useOpenTakeover(enabled: boolean): OpenTakeover | null {
  const [kind, setKind] = useState<OpenTakeover | null>(null);
  useEffect(() => {
    if (!enabled) return;
    let cancelled = false;
    api
      .takeover()
      .then((s) => {
        if (!cancelled) setKind(openTakeover(s.state));
      })
      .catch(() => {
        // A failed read is no set-up: today's card stays.
      });
    return () => {
      cancelled = true;
    };
  }, [enabled]);
  return kind;
}

export function OpenTakeoverCard({ kind }: { kind: OpenTakeover }) {
  return (
    <Card>
      <Row
        title={kind === "underway" ? "A router set-up is under way" : "Your router set-up did not finish"}
        action={<Link to="/takeover" className="aw-link">Open it →</Link>}
      />
    </Card>
  );
}
