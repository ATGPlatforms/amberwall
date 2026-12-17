// The REAL derivation's wire shape, captured during the m5a Task 7 work
// (internal/reconcile's buildPreview on the hap-ax3-home fixture): the draft
// that accompanies most screens' pending flag — a Wi-Fi password change.
// Its only changed property is write-only, so `changes` is empty and
// opCount is 1; the tray's count and the Diff's sentence both ride on the
// same read. Screen-test fetch mocks answer /draft/preview with this.
export const passwordOnlyPreview = {
  opCount: 1,
  lines: [
    {
      text: "Change Wi-Fi password 'MyHome'",
      detail: "/interface/wifi/security set aw:wifi:sec:home passphrase=***",
      kind: "set",
    },
  ],
  ops: ["/interface/wifi/security set aw:wifi:sec:home passphrase=***"],
  changes: [],
  findings: [],
  guard: "safe-mode",
  guardText: "Protected by safe mode — if anything goes wrong, the router undoes every change by itself.",
  liveHash: "abc123",
  drift: [],
};
