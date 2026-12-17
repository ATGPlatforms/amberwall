package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/spike"
)

func spikeCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: amberwalld spike <conntrack|syslog|safemode> [flags]")
		return 2
	}
	switch args[0] {
	case "conntrack":
		return spikeConntrack(args[1:], stdout, stderr)
	case "syslog":
		return spikeSyslog(args[1:], stdout, stderr)
	case "safemode":
		return spikeSafeMode(args[1:], stdout, stderr)
	}
	fmt.Fprintf(stderr, "unknown spike %q\n", args[0])
	return 2
}

func restFlags(fs *flag.FlagSet) *routeros.RESTConfig {
	cfg := &routeros.RESTConfig{}
	fs.StringVar(&cfg.Host, "host", os.Getenv("AW_ROUTER_HOST"), "router address")
	fs.StringVar(&cfg.User, "user", envOr("AW_ROUTER_USER", "amberwall"), "REST user")
	fs.StringVar(&cfg.Password, "password", os.Getenv("AW_ROUTER_PASSWORD"), "REST password")
	fs.StringVar(&cfg.Fingerprint, "fingerprint", os.Getenv("AW_ROUTER_FINGERPRINT"), "pinned certificate fingerprint")
	fs.BoolVar(&cfg.Insecure, "insecure", false, "skip pinning")
	return cfg
}

// sshFlags registers the SSH connection flags and returns the config plus the
// --ssh-key file path (read separately, after Parse, via loadSSHKey - a plain
// flag.StringVar can't populate SSHConfig.PrivateKey's []byte directly). A key
// is required in practice for any account RouterOS's own
// password-authentication=yes-if-no-key setting locks to publickey-only once it
// has an imported key - confirmed against the bench's "amberwall" user (Task 19
// spike S2): RouterOS refuses password auth for it outright, and the product's
// own SSH mode for that account is key auth, not password.
func sshFlags(fs *flag.FlagSet) (cfg *routeros.SSHConfig, keyFile *string) {
	cfg = &routeros.SSHConfig{}
	fs.StringVar(&cfg.Host, "ssh-host", os.Getenv("AW_ROUTER_HOST"), "router SSH address")
	fs.StringVar(&cfg.User, "ssh-user", envOr("AW_ROUTER_SSH_USER", "admin"), "SSH user")
	fs.StringVar(&cfg.Password, "ssh-password", os.Getenv("AW_ROUTER_SSH_PASSWORD"), "SSH password")
	fs.StringVar(&cfg.HostKeyFingerprint, "ssh-fingerprint", os.Getenv("AW_ROUTER_SSH_FINGERPRINT"), "pinned SSH host key fingerprint")
	keyFile = fs.String("ssh-key", os.Getenv("AW_ROUTER_SSH_KEY"), "SSH private key file (PEM/OpenSSH, e.g. ed25519) - use when the account has no usable SSH password")
	return cfg, keyFile
}

// loadSSHKey reads keyFile into cfg.PrivateKey; a blank keyFile is a no-op so
// password-only auth keeps working exactly as before this flag existed.
func loadSSHKey(cfg *routeros.SSHConfig, keyFile string) error {
	if keyFile == "" {
		return nil
	}
	data, err := os.ReadFile(keyFile)
	if err != nil {
		return err
	}
	cfg.PrivateKey = data
	return nil
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func spikeConntrack(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("spike conntrack", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfg := restFlags(fs)
	interval := fs.Duration("interval", 10*time.Second, "poll interval")
	duration := fs.Duration("duration", 2*time.Minute, "total duration")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	c, err := newClient(*cfg)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := spike.Conntrack(context.Background(), c, *interval, *duration, stdout); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func spikeSyslog(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("spike syslog", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("listen", ":1514", "UDP+TCP listen address")
	duration := fs.Duration("duration", 5*time.Minute, "how long to listen")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if err := spike.Listen(*addr, *duration, stdout); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

// spikeSafeMode enters safe mode over SSH, adds a marker address-list entry over
// REST, then aborts or commits and reports whether the entry survived.
func spikeSafeMode(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("spike safemode", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rcfg := restFlags(fs)
	scfg, sshKeyFile := sshFlags(fs)
	mode := fs.String("mode", "abort", "abort | commit")
	entries := fs.Int("entries", 1, "how many entries to add (use 120 to probe the 100-action limit)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if err := loadSSHKey(scfg, *sshKeyFile); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	ctx := context.Background()
	rest, err := newClient(*rcfg)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	s, err := routeros.DialSSH(ctx, *scfg)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer func() { _ = s.Close() }()
	m, err := s.SafeMode(ctx)
	if err != nil {
		fmt.Fprintln(stderr, "enter safe mode:", err)
		return 1
	}
	fmt.Fprintln(stdout, "safe mode taken")
	for i := 0; i < *entries; i++ {
		if _, err := rest.Add(ctx, "ip/firewall/address-list", map[string]string{"list": "aw-spike", "address": fmt.Sprintf("192.0.2.%d", i%250+1), "comment": fmt.Sprintf("aw-spike-%d", i)}); err != nil {
			fmt.Fprintln(stderr, "add:", err)
			return 1
		}
	}
	if *mode == "commit" {
		err = m.Commit(ctx)
	} else {
		err = m.Abort()
	}
	if err != nil {
		fmt.Fprintln(stderr, *mode, "failed:", err)
		return 1
	}
	time.Sleep(3 * time.Second)
	left, err := rest.Print(ctx, "ip/firewall/address-list", &routeros.PrintOptions{Query: []string{"list=aw-spike"}})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "mode=%s entries-added=%d entries-remaining=%d\n", *mode, *entries, len(left))
	for _, o := range left {
		_ = rest.Remove(ctx, "ip/firewall/address-list", o[".id"])
	}
	return 0
}
