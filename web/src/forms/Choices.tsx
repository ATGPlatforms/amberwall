// Choices is the options of a select that offers a list (M5c spec §2.8): the
// list, and the stored value after it when the list does not have it, named
// the same way. A value an older Amberwall saved, or one the file holds,
// stays on show as it is, never silently replaced by the list's first entry.
// With nothing stored the select says so, and "Not chosen yet" cannot be
// chosen again: it is never a value to send.
export function Choices({ list, stored, label = (c) => c }: {
  list: string[];
  stored: string;
  label?: (choice: string) => string;
}) {
  const shown = stored === "" || list.includes(stored) ? list : [...list, stored];
  return (
    <>
      {stored === "" && <option value="" disabled>Not chosen yet</option>}
      {shown.map((c) => (
        <option key={c} value={c}>
          {label(c)}
        </option>
      ))}
    </>
  );
}
