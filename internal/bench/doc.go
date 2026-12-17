// Package bench holds opt-in tests against the spare bench hAP ax3. Every
// test skips unless AW_BENCH_HOST and AW_BENCH_PASSWORD are set (CLAUDE.md
// convention). Nothing here may write to the router beyond the Phase 0
// bootstrap objects — that is exactly what readonly_test.go proves.
//
// REST credentials (the amberwall user's password and its certificate
// fingerprint) are never read from a file a CLI bootstrap wrote: once a
// server has connected to the bench, only that server's own data directory
// holds the credential that still matches the router (design decision D7) —
// `amberwalld router bootstrap` rotates the password, so a file it wrote
// earlier is stale the moment a server connects. Set AW_BENCH_DATA_DIR to
// the server's data directory and the tests read it through `amberwalld
// router credentials --data-dir` (benchCreds, in creds_test.go); without it
// they fall back to AW_ROUTER_PASSWORD and AW_ROUTER_FINGERPRINT from the
// environment, which is what a bench with no server running uses.
//
// Bench prerequisite (owner-run, before a live run of this package): the
// bench ax3 currently runs the Phase 0 take-over configuration, in which the
// stock "admin" user is DISABLED — only the "amberwall" key user exists
// (design spec §6.2 item 2, §7.1 step 10). TestBenchReadOnlyProof dials SSH
// as "admin" with AW_BENCH_PASSWORD, so the owner must re-enable it on the
// bench first:
//
//	/user enable admin
//
// routeros.Bootstrap itself is idempotent (find-or-add the amberwall user, a
// guarded certificate step, a www-ssl set), so the already-bootstrapped
// bench needs no reset before the proof runs — only admin needs re-enabling.
package bench
