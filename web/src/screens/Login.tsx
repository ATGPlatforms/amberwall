import { useState } from "react";
import { api, ApiError } from "../api";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { Footer } from "../components/Footer";
import { errMsg } from "../errMsg";

export function Login({ onDone }: { onDone: () => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [needTotp, setNeedTotp] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  return (
    <>
      <main className="aw-stack">
        <h1>Amberwall</h1>
        <Card>
          <form
            className="stack"
            onSubmit={async (e) => {
              e.preventDefault();
              if (busy) return;
              setErr("");
              setBusy(true);
              try {
                await api.login(username, password, totp || undefined);
                onDone();
              } catch (ex) {
                // Every refusal is the server's own sentence (launch-safety
                // spec S6c); its code says when to ask for the authenticator
                // code.
                if (ex instanceof ApiError && ex.code === "totp_required") setNeedTotp(true);
                setErr(errMsg(ex));
              } finally {
                setBusy(false);
              }
            }}
          >
            <label htmlFor="lu">Username</label>
            {/* Usernames are case-sensitive in the database (no COLLATE
                NOCASE), so a capitalised first character fails at every later
                sign-in, indistinguishable from a wrong password. */}
            <input id="lu" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username"
              autoCapitalize="none" autoCorrect="off" spellCheck={false} />
            <label htmlFor="lp">Password</label>
            <input id="lp" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" />
            {needTotp && (
              <>
                <label htmlFor="lt">Authenticator code</label>
                <input id="lt" inputMode="numeric" autoComplete="one-time-code" maxLength={6} value={totp} onChange={(e) => setTotp(e.target.value)} />
              </>
            )}
            {/* F14f: in-flight state on the app's first submit — it had none,
                so a slow link could sign in twice. Connect's pattern. */}
            <Button type="submit" variant="primary" disabled={busy}>
              {busy ? "Signing in…" : "Sign in"}
            </Button>
            {err && <p className="err" role="alert">{err}</p>}
          </form>
        </Card>
      </main>
      <Footer />
    </>
  );
}
