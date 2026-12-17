package routeros

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// newTestServer returns a TLS test server that records requests and replies from handler.
func newTestServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *REST) {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	fp := Fingerprint(srv.Certificate())
	c, err := NewREST(RESTConfig{Host: srv.Listener.Addr().String(), User: "amberwall", Password: "pw", Fingerprint: fp})
	if err != nil {
		t.Fatal(err)
	}
	return srv, c
}

// otherFingerprint returns a fingerprint guaranteed to differ from fp, for
// tests that need a pin the real key can never match. The naive
// "00"+fp[2:] is wrong: a freshly generated key whose fingerprint already
// starts with 00 (~1 run in 256) makes the "wrong" pin byte-identical to the
// real one, so the dial meant to be rejected succeeds — the intermittent
// TestSSHHostKeyPinning / TestFingerprintMismatchRefused flake that survived
// two milestones unidentified.
func otherFingerprint(fp string) string {
	if strings.HasSuffix(fp, "0") {
		return fp[:len(fp)-1] + "1"
	}
	return fp[:len(fp)-1] + "0"
}

// TestOtherFingerprintNeverReturnsItsInput pins the property the naive
// "00"+fp[2:] overwrite lacked: even for a fingerprint that already starts
// with 00 (fresh keys produce one roughly 1 run in 256, which made the
// "wrong" pin identical to the real one), otherFingerprint must return
// something different from its input, still fingerprint-shaped.
func TestOtherFingerprintNeverReturnsItsInput(t *testing.T) {
	const fp = "00e1f3aff4b39a1d6c0d1c88ab4a1f4c7be0f24a6e8c1b5a2d9e7f30c4b6a815"
	got := otherFingerprint(fp)
	if got == fp {
		t.Fatal("otherFingerprint returned its input unchanged for a 00-prefixed fingerprint")
	}
	if len(got) != len(fp) {
		t.Fatalf("otherFingerprint(%q) = %q: length changed", fp, got)
	}
	if otherFingerprint("ff"+fp[2:]) == "ff"+fp[2:] {
		t.Fatal("otherFingerprint returned its input unchanged for a non-00 fingerprint")
	}
}

func TestPrintGETReturnsArray(t *testing.T) {
	var gotAuth, gotPath string
	_, c := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		io.WriteString(w, `[{".id":"*1","name":"ether1"},{".id":"*2","name":"ether2"}]`)
	})
	objs, err := c.Print(context.Background(), "interface", nil)
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/rest/interface" {
		t.Errorf("path = %q", gotPath)
	}
	if gotAuth != "Basic YW1iZXJ3YWxsOnB3" { // base64("amberwall:pw")
		t.Errorf("auth = %q", gotAuth)
	}
	if len(objs) != 2 || objs[1]["name"] != "ether2" {
		t.Errorf("objs = %v", objs)
	}
}

func TestPrintSingletonObjectIsWrapped(t *testing.T) {
	_, c := newTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"version":"7.24.1 (stable)","cpu-count":"4"}`)
	})
	objs, err := c.Print(context.Background(), "system/resource", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(objs) != 1 || objs[0]["version"] != "7.24.1 (stable)" {
		t.Errorf("objs = %v", objs)
	}
}

func TestPrintWithOptionsUsesPOST(t *testing.T) {
	var body map[string]any
	var method, path string
	_, c := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		method, path = r.Method, r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&body)
		io.WriteString(w, `[]`)
	})
	_, err := c.Print(context.Background(), "ip/firewall/connection", &PrintOptions{PropList: []string{"src-address", "orig-bytes"}, Query: []string{"protocol=tcp"}})
	if err != nil {
		t.Fatal(err)
	}
	if method != "POST" || path != "/rest/ip/firewall/connection/print" {
		t.Errorf("%s %s", method, path)
	}
	if pl, _ := body[".proplist"].([]any); len(pl) != 2 || pl[0] != "src-address" {
		t.Errorf(".proplist = %v", body[".proplist"])
	}
	if q, _ := body[".query"].([]any); len(q) != 1 || q[0] != "protocol=tcp" {
		t.Errorf(".query = %v", body[".query"])
	}
}

func TestAddSetRemoveMoveCommand(t *testing.T) {
	type call struct{ method, path, body string }
	var calls []call
	_, c := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		calls = append(calls, call{r.Method, r.URL.Path, string(b)})
		switch {
		case r.Method == "PUT":
			io.WriteString(w, `{".id":"*A3","list":"aw-mgmt","address":"192.168.88.10"}`)
		case r.URL.Path == "/rest/system/package/update/check-for-updates":
			io.WriteString(w, `[{"status":"finding out latest version..."}]`)
		default:
			io.WriteString(w, `[]`)
		}
	})
	ctx := context.Background()
	id, err := c.Add(ctx, "ip/firewall/address-list", map[string]string{"list": "aw-mgmt", "address": "192.168.88.10"})
	if err != nil || id != "*A3" {
		t.Fatalf("Add: id=%q err=%v", id, err)
	}
	if err := c.Set(ctx, "ip/firewall/address-list", "*A3", map[string]string{"comment": "aw:fw:mgmt:host"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Move(ctx, "ip/firewall/filter", "*A3", "*A1"); err != nil {
		t.Fatal(err)
	}
	if err := c.Remove(ctx, "ip/firewall/address-list", "*A3"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Command(ctx, "system/package/update/check-for-updates", nil); err != nil {
		t.Fatal(err)
	}
	want := []call{
		{"PUT", "/rest/ip/firewall/address-list", `{"address":"192.168.88.10","list":"aw-mgmt"}`},
		{"PATCH", "/rest/ip/firewall/address-list/*A3", `{"comment":"aw:fw:mgmt:host"}`},
		{"POST", "/rest/ip/firewall/filter/move", `{"destination":"*A1","numbers":"*A3"}`},
		{"DELETE", "/rest/ip/firewall/address-list/*A3", ""},
		{"POST", "/rest/system/package/update/check-for-updates", `{}`},
	}
	if len(calls) != len(want) {
		t.Fatalf("calls = %+v", calls)
	}
	for i := range want {
		if calls[i] != want[i] {
			t.Errorf("call %d = %+v, want %+v", i, calls[i], want[i])
		}
	}
}

func TestNilPropsSendEmptyObject(t *testing.T) {
	type call struct{ method, path, body string }
	var calls []call
	_, c := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		calls = append(calls, call{r.Method, r.URL.Path, string(b)})
		switch r.Method {
		case "PUT":
			io.WriteString(w, `{".id":"*1"}`)
		default:
			io.WriteString(w, `[]`)
		}
	})
	ctx := context.Background()
	if err := c.Set(ctx, "ip/dns", "*1", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Add(ctx, "ip/address", nil); err != nil {
		t.Fatal(err)
	}
	want := []call{
		{"PATCH", "/rest/ip/dns/*1", "{}"},
		{"PUT", "/rest/ip/address", "{}"},
	}
	if len(calls) != len(want) {
		t.Fatalf("calls = %+v", calls)
	}
	for i := range want {
		if calls[i] != want[i] {
			t.Errorf("call %d = %+v, want %+v", i, calls[i], want[i])
		}
	}
}

func TestErrorMapping(t *testing.T) {
	_, c := newTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(400)
		io.WriteString(w, `{"error":400,"message":"Bad Request","detail":"unknown parameter"}`)
	})
	_, err := c.Print(context.Background(), "ip/address", nil)
	rerr, ok := err.(*Error)
	if !ok {
		t.Fatalf("err = %T %v", err, err)
	}
	if rerr.Status != 400 || rerr.Detail != "unknown parameter" {
		t.Errorf("err = %+v", rerr)
	}
}

func TestFingerprintMismatchRefused(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `[]`) }))
	defer srv.Close()
	fp := Fingerprint(srv.Certificate())
	bad := otherFingerprint(fp)
	if bad == fp {
		t.Fatalf("wrong pin %q equals the real fingerprint; the dial below would wrongly succeed", bad)
	}
	c, err := NewREST(RESTConfig{Host: srv.Listener.Addr().String(), User: "u", Password: "p", Fingerprint: bad})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Print(context.Background(), "interface", nil)
	var mismatch *CertificateMismatchError
	if !errors.As(err, &mismatch) {
		t.Fatalf("err = %v (%T), want a *CertificateMismatchError inside it", err, err)
	}
	if mismatch.Pinned != bad || mismatch.Presented != fp {
		t.Errorf("mismatch = %+v, want Pinned %q and Presented %q", *mismatch, bad, fp)
	}
	// It reaches the caller the way a real request's does: inside the
	// *url.Error that http.Client.Do returns.
	var uerr *url.Error
	if !errors.As(err, &uerr) {
		t.Errorf("err = %T, want it inside http.Client.Do's *url.Error", err)
	}
	if want := "routeros: certificate fingerprint " + fp + " does not match pinned " + bad; mismatch.Error() != want {
		t.Errorf("Error() = %q, want today's words, %q", mismatch.Error(), want)
	}
}

func TestFetchReturnsCertificateWithoutPin(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `[]`) }))
	defer srv.Close()
	c, _ := NewREST(RESTConfig{Host: srv.Listener.Addr().String(), User: "u", Password: "p"})
	cert, err := c.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if Fingerprint(cert) != Fingerprint(srv.Certificate()) {
		t.Error("fetched certificate differs from server certificate")
	}
}
