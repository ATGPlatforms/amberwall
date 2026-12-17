// Flat config (P13): @eslint/js's recommended rules, typescript-eslint's
// recommended rules, and eslint-plugin-react-hooks's two hook rules — the
// pair P13 names, and only those two. The plugin's own flat "recommended"
// preset is not that pair as of 7.x: it is the whole React Compiler lint set,
// whose findings on this codebase (set-state-in-effect ×8, refs ×1 — see
// Task 9's report) are the work of a refactor this milestone does not do.
// Registering the plugin and pinning the pair keeps exactly the checks P13
// asks for. Scoped by "lint": "eslint src e2e" in package.json; no separate
// files/ignores block is needed for that reason.
import js from "@eslint/js";
import reactHooks from "eslint-plugin-react-hooks";
import tseslint from "typescript-eslint";

export default tseslint.config(
  js.configs.recommended,
  tseslint.configs.recommended,
  {
    files: ["**/*.{ts,tsx}"],
    plugins: { "react-hooks": reactHooks },
    rules: {
      // TypeScript's own compiler already checks this, and checks it better:
      // no-undef has no idea about the browser and Vitest globals (window,
      // fetch, EventSource, test, expect, vi, …) this project relies on
      // without importing, and this milestone adds no "globals" package to
      // teach it. typescript-eslint's own guidance is to turn the rule off
      // for TS files for exactly this reason.
      "no-undef": "off",
      // Task 15, the window.confirm ban's second line of defence: the
      // structural vitest in window-confirm.test.ts matches call
      // expressions by hand (comment-immune, but it hard-codes spellings),
      // while no-alert resolves identifiers through ESLint's own scope
      // analysis and also bans alert() and prompt() — the two guards miss
      // different spellings, and neither is assumed complete alone (the
      // test file documents who covers what).
      "no-alert": "error",
      "react-hooks/rules-of-hooks": "error",
      "react-hooks/exhaustive-deps": "warn",
    },
  },
);
