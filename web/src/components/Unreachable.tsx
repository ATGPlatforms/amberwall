import { Button } from "./Button";
import { Footer } from "./Footer";

// Bench 2026-09-27 finding 36: the service worker answers every page load
// from what it holds, so a bare reload never reached Amberwall and the
// browser never met the new certificate — and never offered to accept it.
// Try again (tryAgain below) now removes the worker and its caches first, and
// only then reloads, so the reload is the browser's own and it can warn about
// the certificate. The worker cannot tell a certificate failure from being
// offline, so it cannot do this itself. And on the bench an iPhone's old
// worker outlived its Website Data until Safari was closed completely, which
// is why the iPhone steps end there.
//
// tryAgain's two steps each sit in their own try: a browser that refuses one
// (Firefox with storage off throws on the service worker, for one) still gets
// the other, and the reload. The ?. and the "caches" check cover a browser
// that has neither at all (a page served without TLS has no service worker).
async function tryAgain() {
  try {
    const registrations = (await navigator.serviceWorker?.getRegistrations()) ?? [];
    await Promise.all(registrations.map((r) => r.unregister()));
  } catch {
    // Nothing that can be said here would help; the reload still runs.
  }
  try {
    if ("caches" in window) {
      const names = await caches.keys();
      await Promise.all(names.map((name) => caches.delete(name)));
    }
  } catch {
    // The same: a cache the browser will not open must not stop the reload.
  }
  window.location.reload();
}

// D20, from the bench: Amberwall's data folder was rebuilt, its certificate
// changed with it, and iOS Safari served its cached copy of this page while
// every call to Amberwall failed at the network level. No HTTP status ever
// arrived, so the sign-in screen could not explain anything and was itself
// unusable — the household saw an app that simply did nothing. This screen is
// the honest reading of that state: the page is the browser's own, and the
// one repair that works from inside the browser is clearing what it
// remembers about the old certificate.
export function Unreachable() {
  return (
    <>
      <main>
        <h1>Amberwall can't be reached from this browser</h1>
        <p>This page came from your browser's own copy, but the browser could not reach Amberwall itself. There are two usual reasons:</p>
        <ul>
          <li>Amberwall is stopped or restarting. Wait a minute, then try again.</li>
          <li>Amberwall's certificate changed — after a reinstall, a rebuilt data folder or a replaced certificate — and this browser still expects the old one. Press Try again first: your browser should then warn you about the new certificate, and you can accept it. If it doesn't, clear this site's data, then open Amberwall again and accept its certificate.</li>
        </ul>
        <h2>How to clear this site's data</h2>
        <ul>
          <li>Safari on a Mac: Safari → Settings → Privacy → Manage Website Data, find this address, then Remove. Then quit Safari and open it again.</li>
          <li>Safari on iPhone or iPad: Settings → Safari → Advanced → Website Data, find this address, then Delete. Then close Safari completely — swipe it away in the app switcher — and open Amberwall again.</li>
          <li>Chrome: click the icon to the left of the address, choose Site settings, then Delete data.</li>
          <li>Firefox: click the padlock to the left of the address, then Clear cookies and site data.</li>
        </ul>
        <Button variant="primary" onClick={() => void tryAgain()}>Try again</Button>
      </main>
      <Footer />
    </>
  );
}
