package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestServeConfigPrecedence(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"),
		[]byte("listen: \":9999\"\nlogLevel: debug\nbaseURL: https://file.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AW_LISTEN", ":7777")
	t.Setenv("AW_BASE_URL", "")
	t.Setenv("AW_LOG_LEVEL", "error") // flag also set below: flag must win over both env and file
	cfg, err := loadServeConfig([]string{"--data-dir", dir, "--log-level", "warn"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != ":7777" { // env beats file
		t.Fatalf("Listen = %q", cfg.Listen)
	}
	if cfg.LogLevel != "warn" { // flag beats env beats file
		t.Fatalf("LogLevel = %q", cfg.LogLevel)
	}
	if cfg.BaseURL != "https://file.example" { // file fills the gap
		t.Fatalf("BaseURL = %q", cfg.BaseURL)
	}
	if cfg.DataDir != dir {
		t.Fatalf("DataDir = %q", cfg.DataDir)
	}
}

// TestServeConfigSyslogOffDisablesTheReceiver covers fix round 3: an operator
// who cannot expose the syslog port (a host already running its own syslog
// daemon, or a deployment that only wants polling) needs an explicit way to
// switch the receiver off. AW_SYSLOG_LISTEN=off (case-insensitive) is that
// switch; syslogDisabled(cfg) is the small predicate that makes the outcome
// testable independently of runServe's full wiring. Fix round 2's
// empty-means-default merge semantics are untouched: an empty value must
// still resolve to the ordinary default, not to "disabled".
func TestServeConfigSyslogOffDisablesTheReceiver(t *testing.T) {
	dir := t.TempDir()
	for _, v := range []string{"off", "OFF", "Off", " off "} {
		t.Setenv("AW_SYSLOG_LISTEN", v)
		cfg, err := loadServeConfig([]string{"--data-dir", dir}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if !syslogDisabled(cfg) {
			t.Errorf("AW_SYSLOG_LISTEN=%q: SyslogListen = %q, want syslogDisabled true", v, cfg.SyslogListen)
		}
	}
	// unset (fix round 2's merge semantics: empty means "use the default",
	// never "disabled") must resolve to the ordinary default, not disabled.
	t.Setenv("AW_SYSLOG_LISTEN", "")
	cfg, err := loadServeConfig([]string{"--data-dir", dir}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if syslogDisabled(cfg) {
		t.Fatalf("default SyslogListen = %q must not be reported as disabled", cfg.SyslogListen)
	}
	if cfg.SyslogListen != ":1514" {
		t.Fatalf("default SyslogListen = %q, want :1514", cfg.SyslogListen)
	}
}

// TestSyslogPortForTreatsOffLikeUnset covers fix round 3: the rendered
// syslog remote-port the router is told to use must be unaffected by the
// receiver being switched off locally — the router still logs, amberwalld
// just isn't listening for it right now.
func TestSyslogPortForTreatsOffLikeUnset(t *testing.T) {
	for _, v := range []string{"off", "OFF", "Off", " off "} {
		if got := syslogPortFor(v); got != 514 {
			t.Errorf("syslogPortFor(%q) = %d, want 514", v, got)
		}
	}
}

// TestSyslogPortForTellsTheRouterThePublishedPort: the compose file listens on
// 5514 and publishes 5514, so the router is told 5514. A compose file that
// publishes this computer's port 514 onto 1514 keeps the router on 514.
func TestSyslogPortForTellsTheRouterThePublishedPort(t *testing.T) {
	for _, tc := range []struct {
		listen string
		want   int
	}{
		{":5514", 5514},
		{":1514", 514},
		{"", 514},
	} {
		if got := syslogPortFor(tc.listen); got != tc.want {
			t.Errorf("syslogPortFor(%q) = %d, want %d", tc.listen, got, tc.want)
		}
	}
}

// TestTLSProvidedNeedsBothHalves is Task 26: HSTS (and item seventeen's
// certificate reading) may only trust a certificate ensureTLS did not
// generate itself, and ensureTLS only skips generation when both the
// certificate and the key are supplied — one without the other still falls
// back to the self-signed pair.
func TestTLSProvidedNeedsBothHalves(t *testing.T) {
	for _, tc := range []struct {
		cert, key string
		want      bool
	}{
		{"", "", false},
		{"/etc/tls.crt", "", false},
		{"", "/etc/tls.key", false},
		{"/etc/tls.crt", "/etc/tls.key", true},
	} {
		if got := tlsProvided(serveConfig{TLSCert: tc.cert, TLSKey: tc.key}); got != tc.want {
			t.Errorf("cert=%q key=%q → %v, want %v", tc.cert, tc.key, got, tc.want)
		}
	}
}

// TestBoundToLANNeedsAHostAddress is Task 26's third reading behind audit item
// seventeen: a listen address with no host binds every interface, and so does
// every spelling of the wildcard address — IPv4's 0.0.0.0 and IPv6's :: (and
// its equivalent, ::0) — since net.IP.IsUnspecified is what actually answers
// "every interface" rather than a fixed list of string prefixes (review round
// 1, important 1: the prefix-only version false-passed [::]:8443).
func TestBoundToLANNeedsAHostAddress(t *testing.T) {
	for _, tc := range []struct {
		listen string
		want   bool
	}{
		{":8443", false},
		{"0.0.0.0:8443", false},
		{"[::]:8443", false},
		{"[::0]:8443", false},
		{"192.168.88.10:8443", true},
		{"[fd00::1]:8443", true},
		{"router.lan:8443", true}, // a hostname is not an IP at all: ParseIP fails, so it counts as chosen
	} {
		if got := boundToLAN(serveConfig{Listen: tc.listen}); got != tc.want {
			t.Errorf("listen=%q → %v, want %v", tc.listen, got, tc.want)
		}
	}
}

// TestBoundToLANCountsAWBindAddrWhenThePortIsBare is docs spec §6.7 N1: under
// the compose file the container listens on :8443 and Docker publishes the
// port on AW_BIND_ADDR alone, so that address — judged by the same rule a
// listen host is — is what says who can reach Amberwall. A wildcard
// AW_BIND_ADDR is still every interface, and a listen address that names a
// host of its own still decides alone, as it always did.
func TestBoundToLANCountsAWBindAddrWhenThePortIsBare(t *testing.T) {
	for _, tc := range []struct {
		listen, bind string
		want         bool
	}{
		{":8443", "192.168.88.20", true},
		{":8443", "router.lan", true},
		{":8443", "0.0.0.0", false},
		{":8443", "::", false},
		{":8443", "[::]", false},
		{":8443", "[2001:db8::5]", true},
		{":8443", "", false},
		{"0.0.0.0:8443", "192.168.88.20", false},
		{"192.168.88.20:8443", "", true},
		// A listen address that does not parse is not a bare port either.
		{"8443", "192.168.88.20", false},
	} {
		if got := boundToLAN(serveConfig{Listen: tc.listen, BindAddr: tc.bind}); got != tc.want {
			t.Errorf("listen=%q bind=%q → %v, want %v", tc.listen, tc.bind, got, tc.want)
		}
	}
}

// TestBindAddrUnspecificIsAWildcardNotAnUnsetValue pins both terms of the
// advice's condition (docs spec §6.7 N1): only an AW_BIND_ADDR that is set
// AND a wildcard switches item seventeen's advice — unset keeps the AW_LISTEN
// words for every install outside the compose file, and a specific address
// never reaches the advice at all (BoundToLAN already holds).
func TestBindAddrUnspecificIsAWildcardNotAnUnsetValue(t *testing.T) {
	for _, tc := range []struct {
		listen, bind string
		want         bool
	}{
		{":8443", "", false},
		{":8443", "192.168.88.20", false},
		{":8443", "router.lan", false},
		{":8443", "0.0.0.0", true},
		{":8443", "::", true},
		{":8443", "[::]", true},
		// A listen address that names a host decides alone, so the advice
		// never switches to AW_BIND_ADDR beside one.
		{"0.0.0.0:8443", "0.0.0.0", false},
		// A listen address that does not parse is not a bare port either.
		{"8443", "0.0.0.0", false},
	} {
		if got := bindAddrUnspecific(serveConfig{Listen: tc.listen, BindAddr: tc.bind}); got != tc.want {
			t.Errorf("listen=%q bind=%q → %v, want %v", tc.listen, tc.bind, got, tc.want)
		}
	}
}

// TestLoadServeConfigReadsAWBindAddrFromTheEnvironmentAlone pins the plumbing
// (docs spec §6.7 N1): AW_BIND_ADDR reaches serveConfig from the environment
// only — no flag, no config.yaml key — because it belongs to the compose
// file's port mappings, and the security check reads it on every health
// check, so loading it must stay free of side effects.
func TestLoadServeConfigReadsAWBindAddrFromTheEnvironmentAlone(t *testing.T) {
	t.Setenv("AW_BIND_ADDR", " 192.168.88.20 ")
	dir := t.TempDir()
	cfg, err := loadServeConfig([]string{"--data-dir", dir}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BindAddr != "192.168.88.20" {
		t.Errorf("BindAddr = %q, want the trimmed environment value", cfg.BindAddr)
	}
	// And no config.yaml key of that shape feeds it: BindAddr comes from the
	// environment alone, so with the variable empty even a file that spells
	// the name both ways leaves it unset (the file schema has no such key,
	// and an unknown one is ignored).
	t.Setenv("AW_BIND_ADDR", "")
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("bindAddr: 0.0.0.0\nbindaddr: 0.0.0.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = loadServeConfig([]string{"--data-dir", dir}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BindAddr != "" {
		t.Errorf("BindAddr = %q after a config.yaml read, want it untouched at empty", cfg.BindAddr)
	}
}

// TestComposePassesAWBindAddrIntoTheContainer pins the other half of N1
// (docs spec §6.7): boundToLAN can only honour AW_BIND_ADDR if the compose
// file passes it into the container, so the environment line is part of the
// fix, and this test reads the shipped file to keep it.
func TestComposePassesAWBindAddrIntoTheContainer(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "compose", "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Services map[string]struct {
			Environment map[string]string `yaml:"environment"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	if got := f.Services["amberwall"].Environment["AW_BIND_ADDR"]; got != "${AW_BIND_ADDR}" {
		t.Errorf("the compose file's environment passes AW_BIND_ADDR = %q, want \"${AW_BIND_ADDR}\"", got)
	}
	// N1 adds one entry and replaces none: the list's other entries stay,
	// TZ above all, which "today" on the screens is read in.
	for _, name := range []string{"AW_LISTEN", "AW_SYSLOG_LISTEN", "TZ", "AW_MASTER_KEY", "AW_TRUSTED_PROXIES"} {
		if _, ok := f.Services["amberwall"].Environment[name]; !ok {
			t.Errorf("the compose file's environment no longer passes %s", name)
		}
	}
}

// TestComposePublishesThePortTheLogListensOn: the router's log comes in on the
// port the compose file publishes, onto the port Amberwall listens on in the
// container, and the router is told to send to the published one. 5514 on both
// sides needs no privileged port, which Docker Desktop refuses by default.
func TestComposePublishesThePortTheLogListensOn(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "compose", "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Services map[string]struct {
			Ports       []string          `yaml:"ports"`
			Environment map[string]string `yaml:"environment"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	svc := f.Services["amberwall"]
	var udp []string
	for _, p := range svc.Ports {
		if strings.HasSuffix(p, "/udp") {
			udp = append(udp, p)
		}
	}
	if len(udp) != 1 {
		t.Fatalf("the compose file publishes %q over UDP, want one port for the router's log", udp)
	}
	fields := strings.Split(strings.TrimSuffix(udp[0], "/udp"), ":")
	host, container := fields[len(fields)-2], fields[len(fields)-1]
	listen := svc.Environment["AW_SYSLOG_LISTEN"]
	if _, port, err := net.SplitHostPort(listen); err != nil || port != container {
		t.Errorf("the compose file publishes onto port %s in the container, but AW_SYSLOG_LISTEN is %q", container, listen)
	}
	if told := strconv.Itoa(syslogPortFor(listen)); told != host {
		t.Errorf("the compose file publishes port %s, but the router is told to send to port %s", host, told)
	}
	if host != "5514" || container != "5514" {
		t.Errorf("the compose file publishes %s:%s/udp, want 5514:5514/udp", host, container)
	}
}

func TestEnsureTLSGeneratesAndRespectsOverride(t *testing.T) {
	// A runServe earlier in the run leaves the umask at 077, which would make
	// the key 0600 whatever mode ensureTLS asks for (final review, M7).
	withUmask(t, 0o022)
	dir := t.TempDir()
	cert, key, err := ensureTLS(dir, serveConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cert); err != nil {
		t.Fatalf("cert not written: %v", err)
	}
	fi, err := os.Stat(key)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key perms: %v %v", fi, err)
	}
	// Second call reuses; override wins without touching disk.
	cert2, _, err := ensureTLS(dir, serveConfig{})
	if err != nil || cert2 != cert {
		t.Fatalf("reuse = %q %v", cert2, err)
	}
	c3, k3, err := ensureTLS(dir, serveConfig{TLSCert: "/etc/aw/c.pem", TLSKey: "/etc/aw/k.pem"})
	if err != nil || c3 != "/etc/aw/c.pem" || k3 != "/etc/aw/k.pem" {
		t.Fatalf("override = %q %q %v", c3, k3, err)
	}
}

// TestServeConfigRefusesABadTrustedProxy is S7: a trusted-proxy entry that is
// neither an address nor a CIDR stops start-up with one plain sentence,
// whether it came from the flag, the environment or config.yaml. A setting
// that was quietly dropped would leave every client sharing the proxy's
// sign-in budget, with nothing to say why.
func TestServeConfigRefusesABadTrustedProxy(t *testing.T) {
	for _, tc := range []struct {
		name, flag, env, file, want string
	}{
		{name: "the environment", env: "x",
			want: `AW_TRUSTED_PROXIES: "x" is not an address or CIDR`},
		{name: "a prefix longer than the address", env: "10.0.0.0/33",
			want: `AW_TRUSTED_PROXIES: "10.0.0.0/33" is not an address or CIDR`},
		{name: "one bad entry among good ones", env: "10.0.0.1, garbage",
			want: `AW_TRUSTED_PROXIES: "garbage" is not an address or CIDR`},
		{name: "the flag", flag: "172.18.0.5/",
			want: `AW_TRUSTED_PROXIES: "172.18.0.5/" is not an address or CIDR`},
		{name: "config.yaml", file: "trustedProxies: \"proxy.lan\"\n",
			want: `AW_TRUSTED_PROXIES: "proxy.lan" is not an address or CIDR`},
		{name: "an IPv4-mapped prefix shorter than /96", env: "::ffff:0:0/80",
			want: `AW_TRUSTED_PROXIES: "::ffff:0:0/80" is an IPv4-mapped prefix shorter than /96: write it as an IPv4 CIDR`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.file != "" {
				if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(tc.file), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("AW_TRUSTED_PROXIES", tc.env)
			args := []string{"--data-dir", dir}
			if tc.flag != "" {
				args = append(args, "--trusted-proxies", tc.flag)
			}
			var stderr bytes.Buffer
			_, err := loadServeConfig(args, &stderr)
			if err == nil || err.Error() != tc.want {
				t.Fatalf("loadServeConfig error = %v, want %s", err, tc.want)
			}
			if got := strings.TrimSpace(stderr.String()); got != tc.want {
				t.Errorf("stderr = %q, want the one line %q", got, tc.want)
			}
		})
	}
}

// TestServeConfigTrustedProxiesPrecedence is S7's setting, resolved in the
// order every other setting is: the flag, then AW_TRUSTED_PROXIES, then
// trustedProxies: in config.yaml.
func TestServeConfigTrustedProxiesPrecedence(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"),
		[]byte("trustedProxies: \"10.0.0.0/8\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, env, flag, want string
	}{
		{"config.yaml alone", "", "", "[10.0.0.0/8]"},
		{"the environment beats config.yaml", "172.18.0.5", "", "[172.18.0.5/32]"},
		{"the flag beats the environment", "172.18.0.5", "192.168.1.0/24", "[192.168.1.0/24]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("AW_TRUSTED_PROXIES", tc.env)
			args := []string{"--data-dir", dir}
			if tc.flag != "" {
				args = append(args, "--trusted-proxies", tc.flag)
			}
			cfg, err := loadServeConfig(args, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			if got := fmt.Sprint(cfg.TrustedProxies); got != tc.want {
				t.Errorf("TrustedProxies = %s, want %s", got, tc.want)
			}
		})
	}
}

// TestParseTrustedProxies: comma-separated addresses and CIDRs, with spaces
// and empty entries ignored. A bare address is a prefix of its own length, a
// CIDR is its network, and an IPv4-mapped address or CIDR is the IPv4 address
// or CIDR it carries, because the API compares peers unmapped (final review,
// M4).
func TestParseTrustedProxies(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", "[]"},
		{"172.18.0.5", "[172.18.0.5/32]"},
		{"10.1.2.3/8", "[10.0.0.0/8]"},
		{"::ffff:172.18.0.5", "[172.18.0.5/32]"},
		{"::ffff:172.18.0.0/120", "[172.18.0.0/24]"},
		{"::ffff:172.18.0.5/128", "[172.18.0.5/32]"},
		{"::ffff:10.1.2.3/104", "[10.0.0.0/8]"},
		{"fd00::1", "[fd00::1/128]"},
		{"fd00::/8", "[fd00::/8]"},
		{" 10.0.0.1 , ,192.168.0.0/16 ", "[10.0.0.1/32 192.168.0.0/16]"},
	} {
		got, err := parseTrustedProxies(tc.in)
		if err != nil {
			t.Errorf("parseTrustedProxies(%q): %v", tc.in, err)
			continue
		}
		if s := fmt.Sprint(got); s != tc.want {
			t.Errorf("parseTrustedProxies(%q) = %s, want %s", tc.in, s, tc.want)
		}
	}
}

// TestLogTrustedProxies is S7's start-up lines: the list, when there is one,
// and a Warn for an entry that covers every address, IPv4's or IPv6's.
func TestLogTrustedProxies(t *testing.T) {
	const warn = "every client can then choose its own address"
	for _, tc := range []struct {
		in, info string // info: the Info line's proxies= value, "" for no line
		warns    int
	}{
		{"", "", 0},
		{"172.18.0.5", "proxies=172.18.0.5/32", 0},
		{"0.0.0.0/1", "proxies=0.0.0.0/1", 0},
		{"0.0.0.0/0", "proxies=0.0.0.0/0", 1},
		{"::/0", "proxies=::/0", 1},
		{"10.0.0.0/8, ::/0", "proxies=10.0.0.0/8,::/0", 1},
	} {
		t.Run(tc.in, func(t *testing.T) {
			proxies, err := parseTrustedProxies(tc.in)
			if err != nil {
				t.Fatal(err)
			}
			buf := withCapturedDefaultLog(t)
			logTrustedProxies(proxies)
			out := buf.String()
			const msg = `msg="trusting X-Forwarded-For from these proxies"`
			if tc.info == "" {
				if out != "" {
					t.Errorf("logged %q, want nothing when no proxy is trusted", out)
				}
				return
			}
			if want := msg + " " + tc.info + "\n"; strings.Count(out, msg) != 1 || !strings.Contains(out, want) {
				t.Errorf("log = %q, want one line ending %q", out, want)
			}
			if got := strings.Count(out, warn); got != tc.warns {
				t.Errorf("%d warnings saying %q, want %d:\n%s", got, warn, tc.warns, out)
			}
			if got := strings.Count(out, "level=WARN"); got != tc.warns {
				t.Errorf("%d Warn lines, want %d:\n%s", got, tc.warns, out)
			}
		})
	}
}

// TestServeAndHealthcheckNameABadConfigYaml (F10): a malformed config.yaml
// is not a silent exit — both serve (2) and healthcheck (1) print its error
// as exactly one stderr line naming the file, so a container restarting in a
// loop says why in docker logs. The flag package already prints its own
// parse errors; this line must not double them.
func TestServeAndHealthcheckNameABadConfigYamlOnStderr(t *testing.T) {
	for _, tc := range []struct {
		name, content string
	}{
		{"malformed", "listen: [unclosed\n"},
		// Docs spec §6.3 (V-a3): a type error's yaml message runs over
		// several lines; the one-line promise F10 made has to hold for it
		// too.
		{"wrong type", "listen: [a, b]\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, cmd := range []struct {
				name     string
				wantExit int
			}{
				{"serve", 2},
				{"healthcheck", 1},
			} {
				t.Run(cmd.name, func(t *testing.T) {
					var stderr bytes.Buffer
					exit := run([]string{cmd.name, "--data-dir", dir}, os.Stdout, &stderr)
					if exit != cmd.wantExit {
						t.Fatalf("%s exit = %d, want %d (stderr %q)", cmd.name, exit, cmd.wantExit, stderr.String())
					}
					lines := strings.Split(strings.TrimRight(stderr.String(), "\n"), "\n")
					if len(lines) != 1 || !strings.Contains(lines[0], "config.yaml") {
						t.Fatalf("%s stderr = %q, want exactly one line naming config.yaml", cmd.name, stderr.String())
					}
				})
			}
		})
	}
}

// TestLoadServeConfigRefusesAnUnreadableConfigYaml is docs spec §6.3 (V-a4):
// every read error except not-exist is a config error, printed the way a
// malformed file is. At the base a file Amberwall could not read was skipped
// without a word, and listen, tlsCert and trustedProxies fell back to their
// defaults — under the image's nonroot user that is a root-owned 0600
// config.yaml.
func TestLoadServeConfigRefusesAnUnreadableConfigYaml(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read a 0o000 file")
	}
	dir := t.TempDir()
	name := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(name, []byte("listen: \":9999\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(name, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(name, 0o600) })
	var stderr bytes.Buffer
	if _, err := loadServeConfig([]string{"--data-dir", dir}, &stderr); err == nil {
		t.Fatal("an unreadable config.yaml must refuse to load")
	}
	lines := strings.Split(strings.TrimRight(stderr.String(), "\n"), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], "config.yaml") {
		t.Fatalf("stderr = %q, want exactly one line naming config.yaml", stderr.String())
	}
}
