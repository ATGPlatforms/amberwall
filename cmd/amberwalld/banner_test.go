package main

import (
	"strings"
	"testing"
)

// testCertPEM is a self-signed certificate made with openssl for this test.
// testCertSHA256 is what `openssl x509 -noout -fingerprint -sha256` prints
// for it.
const (
	testCertPEM = `-----BEGIN CERTIFICATE-----
MIIBiTCCAS+gAwIBAgIUQYmIdwhu7qmZjOWQJkyH5KJCqBQwCgYIKoZIzj0EAwIw
GTEXMBUGA1UEAwwOYW1iZXJ3YWxsLXRlc3QwIBcNMjYxMDAxMjI1NzIxWhgPMjEy
NjA5MDcyMjU3MjFaMBkxFzAVBgNVBAMMDmFtYmVyd2FsbC10ZXN0MFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAEwsvpz0pjVCXPlTs29gBlLJMQA6JcAg2psQND7VF3
/+LK5D1oQkSHH8bl2kZSk6I/ejfYz4hYddCEsfK0l4FCdaNTMFEwHQYDVR0OBBYE
FHZAhDbIvpVhEPUFGcVmcaaBgLVHMB8GA1UdIwQYMBaAFHZAhDbIvpVhEPUFGcVm
caaBgLVHMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIhAJeV1qS3
G5E4GgPBQR19gtVPQMNGakWrd56tuFxbzuF5AiBZn9I8ZkUIUj8NVU7GondTq9hm
URMWm6mIIRpm5idKhQ==
-----END CERTIFICATE-----
`
	testCertSHA256 = "CA:91:9F:8A:B2:BF:87:5A:23:EF:96:D1:9C:88:89:E0:E1:5B:68:EB:EB:6C:26:81:7D:70:53:51:44:16:F9:CE"
)

// TestCertFingerprintIsOpenSSLs (S1, S6f): the fingerprint is the leaf's
// SHA-256 as openssl prints it, upper case with colons; the leaf is the
// first CERTIFICATE block, whatever comes before or after it.
func TestCertFingerprintIsOpenSSLs(t *testing.T) {
	const keyBlock = "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n"
	const otherCert = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	for _, tc := range []struct {
		name, pem string
	}{
		{"the certificate alone", testCertPEM},
		{"after a key in the same file", keyBlock + testCertPEM},
		{"first in a chain", testCertPEM + otherCert},
	} {
		got, err := certFingerprint([]byte(tc.pem))
		if err != nil || got != testCertSHA256 {
			t.Errorf("%s: certFingerprint = %q, %v, want %q", tc.name, got, err, testCertSHA256)
		}
	}
	for _, bad := range []string{"", "not PEM at all", keyBlock} {
		if got, err := certFingerprint([]byte(bad)); err == nil {
			t.Errorf("certFingerprint(%q) = %q, want an error: there is no certificate", bad, got)
		}
	}
}

// TestSetupBannerIsTheSpecsWords (S1): both forms of the banner, word for
// word, and the HTTPS form names the port Amberwall listens on.
func TestSetupBannerIsTheSpecsWords(t *testing.T) {
	const https = "Amberwall is ready to be set up.\n" +
		"Open https://<this computer's address>:8443 in a browser and enter this setup code:\n" +
		"    K7QM-4X2D-9HTR\n" +
		"Certificate SHA-256: " + testCertSHA256 + "\n" +
		"The code works once, and changes when Amberwall restarts.\n"
	const plain = "Amberwall is ready to be set up.\n" +
		"Open Amberwall in a browser and enter this setup code:\n" +
		"    K7QM-4X2D-9HTR\n" +
		"The code works once, and changes when Amberwall restarts.\n"
	for _, tc := range []struct {
		name, listen, fingerprint, want string
	}{
		{"HTTPS on the default port", ":8443", testCertSHA256, https},
		{"HTTPS on another port", "192.168.88.2:9443", testCertSHA256, strings.Replace(https, ":8443 ", ":9443 ", 1)},
		{"plain HTTP", ":8080", "", plain},
	} {
		if got := setupBanner("K7QM-4X2D-9HTR", tc.listen, tc.fingerprint); got != tc.want {
			t.Errorf("%s:\n%s\nwant:\n%s", tc.name, got, tc.want)
		}
	}
}
