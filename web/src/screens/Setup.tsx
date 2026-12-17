import { useState } from "react";
import { api, ApiError } from "../api";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { Footer } from "../components/Footer";
import { errMsg } from "../errMsg";

export function Setup({ onDone }: { onDone: () => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [setupCode, setSetupCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  // codeErr is the server's sentence for a wrong setup code (S1), said
  // beside the field rather than on the form's line.
  const [codeErr, setCodeErr] = useState("");
  return (
    <>
      <main className="aw-stack">
        <h1>Welcome to Amberwall</h1>
        <Card>
          <p>Create the admin account for this Amberwall. There are no default logins.</p>
          <form
            className="stack"
            onSubmit={async (e) => {
              e.preventDefault();
              if (busy) return;
              setErr("");
              setCodeErr("");
              setBusy(true);
              try {
                await api.setup(username, password, setupCode);
                await api.login(username, password);
                onDone();
              } catch (ex) {
                if (ex instanceof ApiError && ex.code === "setup-code") setCodeErr(errMsg(ex));
                else setErr(errMsg(ex));
              } finally {
                setBusy(false);
              }
            }}
          >
            <label htmlFor="su">Username</label>
            <input id="su" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username"
              autoCapitalize="none" autoCorrect="off" spellCheck={false} />
            <label htmlFor="sp">Password (8+ characters)</label>
            <input id="sp" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" />
            {/* S1: the code Amberwall printed when it started, read off a
                terminal: capitals on, and no spelling fixes. */}
            <label htmlFor="sc">Setup code</label>
            <input id="sc" value={setupCode} onChange={(e) => setSetupCode(e.target.value)} autoComplete="one-time-code"
              autoCapitalize="characters" autoCorrect="off" spellCheck={false}
              aria-invalid={codeErr ? true : undefined} aria-describedby={codeErr ? "sc-help sc-problem" : "sc-help"} />
            <p id="sc-help" className="muted">
              Amberwall printed it when it started. On the computer running Amberwall, run <code>docker logs amberwall</code>.
            </p>
            {codeErr && <p id="sc-problem" className="err" role="alert">{codeErr}</p>}
            {/* F14f, as Login's: the second bare submit in the app. */}
            <Button type="submit" variant="primary" disabled={busy}>
              {busy ? "Creating…" : "Create account"}
            </Button>
            {err && <p className="err" role="alert">{err}</p>}
          </form>
        </Card>
      </main>
      <Footer />
    </>
  );
}
