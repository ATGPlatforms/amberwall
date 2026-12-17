package main

import (
	"crypto/sha256"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/auth"
)

// certFingerprint is the SHA-256 of the leaf certificate, the first
// CERTIFICATE block in certPEM, in upper case with colons, as
// `openssl x509 -noout -fingerprint -sha256` prints it (S1, S6f).
func certFingerprint(certPEM []byte) (string, error) {
	for {
		var block *pem.Block
		block, certPEM = pem.Decode(certPEM)
		if block == nil {
			return "", errors.New("no certificate in it")
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		sum := sha256.Sum256(block.Bytes)
		hexes := make([]string, len(sum))
		for i, b := range sum {
			hexes[i] = fmt.Sprintf("%02X", b)
		}
		return strings.Join(hexes, ":"), nil
	}
}

// certFileFingerprint is certFingerprint of the certificate file serve is
// about to use.
func certFileFingerprint(path string) (string, error) {
	certPEM, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	fp, err := certFingerprint(certPEM)
	if err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	return fp, nil
}

// setupBanner is the text serve prints while the first account does not
// exist (S1). With a certificate fingerprint it is the HTTPS form, which
// names the port Amberwall listens on; without one it is the plain-HTTP
// form, which runs behind the owner's own TLS proxy and names no address.
func setupBanner(code, listen, fingerprint string) string {
	var b strings.Builder
	b.WriteString("Amberwall is ready to be set up.\n")
	if fingerprint == "" {
		b.WriteString("Open Amberwall in a browser and enter this setup code:\n")
	} else {
		_, port, _ := net.SplitHostPort(listen) // 8443 unless AW_LISTEN says otherwise
		fmt.Fprintf(&b, "Open https://<this computer's address>:%s in a browser and enter this setup code:\n", port)
	}
	fmt.Fprintf(&b, "    %s\n", code)
	if fingerprint != "" {
		fmt.Fprintf(&b, "Certificate SHA-256: %s\n", fingerprint)
	}
	b.WriteString("The code works once, and changes when Amberwall restarts.\n")
	return b.String()
}

// showSetupBanner prints the setup banner to w now, when there is a code,
// and has the auth service print it again whenever the code is wanted (at
// most once a minute). It writes with fmt, not slog, so AW_LOG_LEVEL=error
// cannot hide it, and in one write, so no log line lands inside it.
func showSetupBanner(w io.Writer, svc *auth.Service, listen, fingerprint string) {
	show := func(code string) { fmt.Fprint(w, setupBanner(code, listen, fingerprint)) }
	svc.OnSetupCodeWanted(show)
	if code := svc.SetupCode(); code != "" {
		show(code)
	}
}
