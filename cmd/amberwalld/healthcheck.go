package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// healthcheckTimeout bounds the probe (docs spec DL1): the image's
// HEALTHCHECK allows 5 s, and the probe must fail on its own well before
// Docker fails it on ours.
const healthcheckTimeout = 3 * time.Second

// healthcheckCmd is the image's HEALTHCHECK (docs spec DL1). Distroless has
// no shell and no curl, so the binary probes itself: it resolves the listen
// address and plain-or-TLS exactly as serve does (loadServeConfig: flag,
// then env, then the data directory's config.yaml, then :8443), dials
// 127.0.0.1 when the address's host part is empty or unspecified — the
// container's own loopback is the only place the server is guaranteed — and
// asks GET /healthz over HTTPS unless AW_INSECURE_HTTP is set. Certificate
// verification is skipped: it only ever talks to its own server, whose
// certificate is self-signed by design.
//
// It exits 0 on a 200 whose status is "ok"; on anything else it prints one
// line to stderr and exits 1. loadServeConfig has no side effects, so this
// is safe to run every 30 s beside the server.
func healthcheckCmd(args []string, _, stderr io.Writer) int {
	cfg, err := loadServeConfig(args, stderr)
	if err != nil {
		return 1
	}
	host, port, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		fmt.Fprintf(stderr, "healthcheck: %q is not a listen address: %v\n", cfg.Listen, err)
		return 1
	}
	host = healthHost(host)
	scheme := "https"
	if cfg.InsecureHTTP {
		scheme = "http"
	}
	client := &http.Client{
		Timeout: healthcheckTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // its own server's self-signed certificate
		},
	}
	resp, err := client.Get(scheme + "://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		fmt.Fprintf(stderr, "healthcheck: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if err != nil {
		fmt.Fprintf(stderr, "healthcheck: reading the answer: %v\n", err)
		return 1
	}
	var out struct {
		Status string `json:"status"`
	}
	// A body that is not JSON leaves Status empty, which the check below
	// refuses — so two terms cover every way the answer can be wrong.
	_ = json.Unmarshal(body, &out)
	if resp.StatusCode != http.StatusOK || out.Status != "ok" {
		fmt.Fprintf(stderr, "healthcheck: %s %s answered %d %s\n", scheme, net.JoinHostPort(host, port), resp.StatusCode, strings.TrimSpace(string(body)))
		return 1
	}
	return 0
}

// healthHost is where the probe dials when the listen address's host part
// is empty or unspecified: the container's own loopback, the only place the
// server is guaranteed to be. Any host a household set on purpose is dialled
// as given.
func healthHost(host string) string {
	if host == "" || host == "0.0.0.0" || host == "::" {
		return "127.0.0.1"
	}
	return host
}
