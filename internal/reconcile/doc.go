// Package reconcile reads a router's live configuration, diffs it against the
// rendered desired state, predicts lock-outs, and applies the difference under
// a transaction guard (master spec §7; M2a design §3).
//
// Import rule (master §4.3): reconcile may import routeros, render and store —
// plus intent, for the *intent.Document value it hands to render.Render. That
// is a type-only exception of the same shape as engine's import of collect in
// M1: render's own key interface in §4.3 is Render(doc, profile), so the
// document type is unavoidable at this boundary. No behaviour is imported.
package reconcile
