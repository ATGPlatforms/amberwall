import { type DNSQuery } from "../api";
import { fmtAgo, verdictTone, verdictWord } from "../format";
import { Button } from "./Button";
import { Row } from "./Row";
import { StatusDot } from "./StatusDot";

// LookupRows is the log itself, shared by the Protect screen and the device
// page so one row means the same thing on both. showDevice is false on the
// device page, where every row is that device's. The rows are the library's
// Row in its plain (div) form — the name is the title; the device (when
// shown), the verdict's dot and word and the time are its subtitle; the two
// controls ride in the action slot, outside any anchor (these rows go
// nowhere).
export function LookupRows({
  rows,
  showDevice,
  disabled = false,
  onAllow,
  onBlock,
}: {
  rows: DNSQuery[];
  showDevice: boolean;
  // disabled while this card's own save is in flight, so one row action is
  // not sent twice.
  disabled?: boolean;
  onAllow: (name: string) => void;
  onBlock: (name: string) => void;
}) {
  if (rows.length === 0) return <p className="muted">Nothing looked up yet.</p>;
  return (
    <ul className="aw-list">
      {rows.map((q) => (
        <li key={q.id}>
          <Row
            title={q.name}
            subtitle={
              <>
                {/* An address nobody owns has no name to show, so the row
                    shows the address itself rather than a blank where a
                    device should be. */}
                {showDevice && <span>{q.deviceName || q.clientIp}</span>}
                {" · "}
                <StatusDot tone={verdictTone(q.verdict)} label={verdictWord(q)} />
                {" · "}
                <span className="muted">{fmtAgo(q.at)}</span>
              </>
            }
            action={
              // The F13 group, not two bare buttons on a whitespace node:
              // the group carries the sheet's 12 px rhythm and wraps as one
              // slot, which is what keeps the pair inside a 320 px line
              // (whole-branch review, Wave A finding 2's +2 px tail).
              <div className="aw-row-actions">
                {/* The visible words stay exactly as they are (WCAG 2.5.3),
                    and the accessible name says which name the button is
                    for: a page is 50 rows, "Show more" appends, and a
                    screen-reader user pulling up the button list would
                    otherwise get a hundred buttons with two names between
                    them — on the control that decides what resolves in the
                    house. NameList already names its own rows this way. */}
                <Button
                  aria-label={`Allow this name, ${q.name}`}
                  disabled={disabled}
                  onClick={() => onAllow(q.name)}
                >
                  Allow this name
                </Button>
                <Button
                  aria-label={`Block this name, ${q.name}`}
                  disabled={disabled}
                  onClick={() => onBlock(q.name)}
                >
                  Block this name
                </Button>
              </div>
            }
          />
        </li>
      ))}
    </ul>
  );
}
