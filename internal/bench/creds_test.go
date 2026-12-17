package bench

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// benchCreds loads the credentials the *server* holds, via `amberwalld router
// credentials --data-dir`, rather than any file a CLI bootstrap wrote. Running
// `router bootstrap` against a bench a server is connected to rotates the
// amberwall password out from under that server; reading them is the only
// safe path once a server exists.
//
// Set AW_BENCH_DATA_DIR to the server's data directory. Without it the tests
// fall back to AW_ROUTER_PASSWORD/AW_ROUTER_FINGERPRINT from the environment,
// which is what a bench with no server running uses.
func benchCreds(t *testing.T) (password, fingerprint string) {
	t.Helper()
	dir := os.Getenv("AW_BENCH_DATA_DIR")
	if dir == "" {
		return os.Getenv("AW_ROUTER_PASSWORD"), os.Getenv("AW_ROUTER_FINGERPRINT")
	}
	out, err := exec.Command("../../bin/amberwalld", "router", "credentials", "--data-dir", dir).Output()
	if err != nil {
		t.Fatalf("router credentials --data-dir %s: %v (run `make build` first)", dir, err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "AW_ROUTER_PASSWORD":
			password = v
		case "AW_ROUTER_FINGERPRINT":
			fingerprint = v
		}
	}
	if password == "" {
		t.Fatalf("router credentials printed no password:\n%s", out)
	}
	return password, fingerprint
}
