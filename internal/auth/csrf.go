package auth

import (
	"crypto/subtle"
	"net/http"
)

// CSRF enforces the double-submit pattern on mutating methods: the
// X-CSRF-Token header must equal the aw_csrf cookie (master §9). Safe methods
// pass through; the SSE stream and all GETs are unaffected.
func CSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		c, err := r.Cookie(CSRFCookie)
		header := r.Header.Get("X-CSRF-Token")
		if err != nil || c.Value == "" || subtle.ConstantTimeCompare([]byte(header), []byte(c.Value)) != 1 {
			jsonError(w, http.StatusForbidden, "csrf token missing or wrong")
			return
		}
		next.ServeHTTP(w, r)
	})
}
