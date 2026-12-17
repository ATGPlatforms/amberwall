package api

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// clientKey is the context key resolveClient stores the client's address
// under.
type clientKey struct{}

// resolveClient is S7's root middleware. It works out the client's address
// once per request and puts it in the request's context, where clientIP and
// limiterKey read it:
//  1. the peer is RemoteAddr, IPv4-mapped forms unmapped; a peer that is not
//     a trusted proxy is the client;
//  2. for a trusted peer, every X-Forwarded-For header is read in order and
//     split on commas, and the walk goes from the right, past trusted
//     addresses: the first untrusted one is the client;
//  3. a malformed entry stops the walk, and the last good hop is the client;
//     when every hop is trusted, the left-most one is.
//
// Only X-Forwarded-For is read (decisions DS3): a proxy that writes only that
// header passes a client's own Forwarded or X-Real-IP through untouched.
func (s *Server) resolveClient(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ap, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil {
			next.ServeHTTP(w, r) // clientIP falls back to RemoteAddr as it is
			return
		}
		peer := ap.Addr().Unmap().WithZone("")
		client := peer
		forwarded := r.Header.Values("X-Forwarded-For")
		if s.trustedProxy(peer) {
			client = s.forwardedClient(peer, forwarded)
		} else if len(forwarded) > 0 && s.proxyHint.allow("", time.Hour) {
			slog.Warn("a request came through a proxy that is not trusted (from " + peer.String() +
				"); if that is your reverse proxy, add it to AW_TRUSTED_PROXIES")
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), clientKey{}, client)))
	})
}

// trustedProxy reports whether a is inside one of Config.TrustedProxies.
func (s *Server) trustedProxy(a netip.Addr) bool {
	for _, p := range s.cfg.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// forwardedClient walks X-Forwarded-For from the right, as resolveClient
// describes. Each proxy appends the address it got the request from, so the
// right-hand entries are the ones a trusted proxy wrote, and everything to the
// left of the first untrusted one is the client's own say-so.
func (s *Server) forwardedClient(peer netip.Addr, headers []string) netip.Addr {
	var hops []string
	for _, h := range headers {
		hops = append(hops, strings.Split(h, ",")...)
	}
	client := peer
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			return client // malformed: the last good hop
		}
		client = a.Unmap().WithZone("")
		if !s.trustedProxy(client) {
			return client
		}
	}
	return client // every hop trusted: the left-most
}

// clientIP is the client's address (S7): the one resolveClient found, or,
// for a request that never went through it (a handler test calling a handler
// directly), the connection's peer without its port.
func clientIP(r *http.Request) string {
	if a, ok := r.Context().Value(clientKey{}).(netip.Addr); ok {
		return a.String()
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// limiterKey is the key a rate limit counts under (S7, decisions DS3): the
// client's address for IPv4, and its /64 for IPv6, because one host controls
// a whole /64 and could otherwise take a fresh address, and a fresh budget,
// for every attempt.
func limiterKey(r *http.Request) string {
	ip := clientIP(r)
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is6() || a.Is4In6() {
		return ip
	}
	p, err := a.WithZone("").Prefix(64)
	if err != nil {
		return ip
	}
	return p.String()
}

// throttle answers yes at most once per window for each key. It keeps the
// proxy hint to once an hour, the wrong-setup-code Warn to once a minute an
// address (S1), and a failed or refused sign-in's audit row and Warn to once
// a minute an address (S6c). Its zero value is ready to use; now is a seam
// for tests.
type throttle struct {
	mu   sync.Mutex
	now  func() time.Time
	last map[string]time.Time
	shed time.Time
}

func (t *throttle) allow(key string, window time.Duration) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	if t.now != nil {
		now = t.now()
	}
	if t.last == nil {
		t.last = map[string]time.Time{}
	}
	// Once a window, drop every key that has run out, so a caller stepping
	// through addresses cannot grow the map without end.
	if now.Sub(t.shed) >= window {
		for k, at := range t.last {
			if now.Sub(at) >= window {
				delete(t.last, k)
			}
		}
		t.shed = now
	}
	if at, ok := t.last[key]; ok && now.Sub(at) < window {
		return false
	}
	t.last[key] = now
	return true
}
