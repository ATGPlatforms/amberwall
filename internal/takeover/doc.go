// Package takeover configures a fresh or factory-reset router from scratch:
// preflight, snapshot, render, reset with run-after-reset, wait, verify, clean
// up, record and audit (design §4).
//
// The job is server-side, persisted and resumable, and the browser only
// watches over SSE (design decision D1). The reset drops the network for about
// a minute and a phone on the old Wi-Fi drops with it, so nothing here may
// depend on a browser staying connected, and a server restart mid-job resumes
// at the step it reached.
//
// takeover imports routeros, render, intent, store and reconcile. reconcile
// never imports takeover: the edge is one-way so the reconcile engine stays
// testable without the wizard (plan decision P1).
package takeover
