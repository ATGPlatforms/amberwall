import { useState } from "react";

// same is a structural comparison over the plain values these forms edit
// (strings, booleans and arrays of strings). It is what decides whether a
// card has anything to save, so it must never answer "different" for two
// values a person would call the same.
export function same(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (typeof a !== "object" || typeof b !== "object" || a === null || b === null) return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  const ka = Object.keys(a as object);
  const kb = Object.keys(b as object);
  if (ka.length !== kb.length) return false;
  return ka.every(
    (k) =>
      Object.prototype.hasOwnProperty.call(b, k) &&
      same((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k]),
  );
}

// useDirty holds a form's edited copy of `initial` and answers whether it
// still matches. `initial` is what the router has right now, so "dirty" is
// measured against the *current* prop rather than a baseline frozen at
// mount: once a save has landed and the caller re-reads the router, the
// same typed value stops counting as a change and Save goes back to
// disabled by itself.
//
// The rule exists because the M2a bench run found the alternative the hard
// way: an untouched Save sent an empty patch, which parked an empty pending
// change and crashed the Maintain screen.
export function useDirty<T>(initial: T): [T, (v: T) => void, boolean, () => void] {
  const [value, setValue] = useState<T>(initial);
  return [value, setValue, !same(value, initial), () => setValue(initial)];
}
