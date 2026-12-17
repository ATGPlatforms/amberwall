import { useState, type MouseEvent, type ReactNode } from "react";
import { ConfirmDialog } from "./ConfirmDialog";

// A link that asks before it navigates — the async-safe replacement for the
// `onClick={() => window.confirm(...)}` pattern on download links (Task 13;
// Takeover's before-Amberwall downloads are the next consumers). A
// synchronous window.confirm can preventDefault mid-click; ConfirmDialog
// cannot, so the link must ALWAYS cancel its default, ask, and on "yes"
// start the navigation itself — otherwise the dialog would open on top of
// the download it was meant to guard. The started download is a detached
// anchor click carrying the same href and download attribute, which is the
// one way to re-enter the browser's own download path without re-firing
// this link's handler (React's delegated listener never sees an element
// outside the root, so it cannot re-open the dialog).
export function ConfirmLink({
  href,
  download,
  className,
  title,
  body,
  confirmLabel,
  cancelLabel,
  confirmVariant,
  children,
}: {
  href: string;
  /** the browser saves instead of navigating; a string suggests a filename */
  download?: string | true;
  className?: string;
  title: string;
  body: ReactNode;
  confirmLabel: string;
  cancelLabel: string;
  /** Straight through to ConfirmDialog. Ruling III (Wave B3 §6): a download
      discloses and destroys nothing, so the download confirms pass
      "primary" — the danger confirm is for actions that destroy or lower a
      guard, and the download asks were spending it on an audited read. */
  confirmVariant?: "danger" | "primary";
  children: ReactNode;
}) {
  const [asking, setAsking] = useState(false);
  const dl = download === undefined ? undefined : typeof download === "string" ? download : "";
  const ask = (e: MouseEvent<HTMLAnchorElement>) => {
    e.preventDefault();
    setAsking(true);
  };
  const start = () => {
    const a = document.createElement("a");
    a.href = href;
    if (dl !== undefined) a.download = dl;
    document.body.appendChild(a);
    a.click();
    a.remove();
  };
  return (
    <>
      <a href={href} download={dl} className={className} onClick={ask}>
        {children}
      </a>
      {asking && (
        <ConfirmDialog
          title={title}
          confirmLabel={confirmLabel}
          cancelLabel={cancelLabel}
          confirmVariant={confirmVariant}
          onConfirm={() => {
            setAsking(false);
            start();
          }}
          onCancel={() => setAsking(false)}
        >
          {body}
        </ConfirmDialog>
      )}
    </>
  );
}
