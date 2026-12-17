package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// newClient is swapped in tests.
var newClient = defaultNewClient

func defaultNewClient(cfg routeros.RESTConfig) (routeros.Client, error) { return routeros.NewREST(cfg) }

// routerSubcommands is `amberwalld router`'s dispatch table, a table
// rather than a switch so the documentation's command check can read it
// (docs spec §4, check 3): the names the documents show and the names the
// CLI takes cannot drift apart.
var routerSubcommands = map[string]command{
	"facts":       routerFacts,
	"bootstrap":   routerBootstrap,
	"upload":      routerUpload,
	"credentials": routerCredentials,
}

func routerCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: amberwalld router <facts|bootstrap|upload|credentials> [flags]")
		return 2
	}
	sub, ok := routerSubcommands[args[0]]
	if !ok {
		fmt.Fprintf(stderr, "unknown router subcommand %q\n", args[0])
		return 2
	}
	return sub(args[1:], stdout, stderr)
}

func routerFacts(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("router facts", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var cfg routeros.RESTConfig
	fs.StringVar(&cfg.Host, "host", "", "router address (required)")
	fs.StringVar(&cfg.User, "user", "amberwall", "REST user")
	fs.StringVar(&cfg.Password, "password", "", "REST password (or AW_ROUTER_PASSWORD)")
	fs.StringVar(&cfg.Fingerprint, "fingerprint", "", "pinned SHA-256 certificate fingerprint (hex)")
	fs.BoolVar(&cfg.Insecure, "insecure", false, "skip certificate pinning (test rigs only)")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if cfg.Password == "" {
		cfg.Password = os.Getenv("AW_ROUTER_PASSWORD")
	}
	if cfg.Host == "" || (cfg.Fingerprint == "" && !cfg.Insecure) {
		fmt.Fprintln(stderr, "router facts: --host and either --fingerprint or --insecure are required")
		return 2
	}
	c, err := newClient(cfg)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	facts, err := routeros.GetFacts(ctx, c)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(facts)
		return 0
	}
	fmt.Fprintf(stdout, "board: %s\nmodel: %s\nserial: %s\narch: %s\nversion: %s (%s)\ncpu: %d cores\nmemory: %d MiB total, %d MiB free\nuptime: %s\ndevice-mode: %s (flagged=%v)\nwifi-driver: %s\n",
		facts.BoardName, facts.Model, facts.Serial, facts.Architecture, facts.Version, facts.Channel, facts.CPUCount,
		facts.TotalMemory>>20, facts.FreeMemory>>20, facts.Uptime, facts.DeviceMode, facts.DeviceModeFlagged, facts.WifiDriver())
	fmt.Fprintln(stdout, "interfaces:")
	for _, i := range facts.Interfaces {
		fmt.Fprintf(stdout, "  %-12s %-6s %-18s running=%v disabled=%v\n", i.Name, i.Type, i.MAC, i.Running, i.Disabled)
	}
	for _, r := range facts.Radios {
		fmt.Fprintf(stdout, "radio %s on %s: %v\n", r.Name, r.Interface, r.Bands)
	}
	return 0
}

func routerBootstrap(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("router bootstrap", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var cfg routeros.SSHConfig
	fs.StringVar(&cfg.Host, "host", "", "router address (required)")
	fs.StringVar(&cfg.User, "user", "admin", "SSH user with full rights")
	fs.StringVar(&cfg.Password, "password", "", "SSH password (or AW_ROUTER_PASSWORD)")
	fs.StringVar(&cfg.HostKeyFingerprint, "ssh-fingerprint", "", "pinned SSH host key fingerprint (learned and printed when empty)")
	pubkey := fs.String("pubkey", "", "ed25519 public key file for the amberwall user (required)")
	certName := fs.String("cert-name", routeros.DefaultCertName, "certificate name for www-ssl")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if cfg.Password == "" {
		cfg.Password = os.Getenv("AW_ROUTER_PASSWORD")
	}
	if cfg.Host == "" || *pubkey == "" {
		fmt.Fprintln(stderr, "router bootstrap: --host and --pubkey are required")
		return 2
	}
	key, err := os.ReadFile(*pubkey)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	s, err := routeros.DialSSH(ctx, cfg)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer func() { _ = s.Close() }()
	res, err := routeros.Bootstrap(ctx, s, routeros.BootstrapOptions{CertName: *certName, PublicKey: string(key)})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	rest, err := routeros.NewREST(routeros.RESTConfig{Host: cfg.Host, User: res.User, Password: res.Password})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	cert, err := rest.Fetch(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "bootstrap ran, but fetching the REST certificate failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "AW_ROUTER_HOST=%s\nAW_ROUTER_USER=%s\nAW_ROUTER_PASSWORD=%s\nAW_ROUTER_FINGERPRINT=%s\nAW_ROUTER_SSH_FINGERPRINT=%s\n",
		cfg.Host, res.User, res.Password, routeros.Fingerprint(cert), s.HostKeyFingerprint())
	return 0
}

// routerUpload copies one local file to the router's file store over SCP.
func routerUpload(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("router upload", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var cfg routeros.SSHConfig
	fs.StringVar(&cfg.Host, "host", "", "router address (required)")
	fs.StringVar(&cfg.User, "user", "admin", "SSH user")
	fs.StringVar(&cfg.Password, "password", "", "SSH password (or AW_ROUTER_PASSWORD)")
	file := fs.String("file", "", "local file to upload (required)")
	as := fs.String("as", "", "name on the router (default: the file's base name)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if cfg.Password == "" {
		cfg.Password = os.Getenv("AW_ROUTER_PASSWORD")
	}
	if cfg.Host == "" || *file == "" {
		fmt.Fprintln(stderr, "router upload: --host and --file are required")
		return 2
	}
	data, err := os.ReadFile(*file)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	name := *as
	if name == "" {
		name = filepath.Base(*file)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	s, err := routeros.DialSSH(ctx, cfg)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer func() { _ = s.Close() }()
	if err := s.Upload(ctx, name, data); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "uploaded %s as %s\n", *file, name)
	return 0
}

// routerCredentials prints the router credentials a running server holds, in
// the same five AW_ROUTER_* lines `router bootstrap` prints, and a sixth,
// AW_ROUTER_BACKUP_PASSWORD, once a take-over has locked the before-Amberwall
// backup it left on the router (launch-safety spec T12). It reads and
// rotates nothing, which is the whole point: `router bootstrap` against a
// router a server is already connected to rotates the amberwall password out
// from under that server (design decision D7, and the M2a bench run that
// found it). Needs the data directory's master key, so it only works locally.
func routerCredentials(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("router credentials", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := fs.String("data-dir", "", "the server's data directory (AW_DATA_DIR)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	// The data directory resolves exactly as backup's and restore's do (docs
	// spec §6.7 N2): --data-dir, then AW_DATA_DIR, then data. The image sets
	// AW_DATA_DIR=/data, so the bare `docker exec amberwall /amberwalld
	// router credentials` the screens show works in the container.
	dir := dataDirFrom(*dataDir)
	if _, err := os.Stat(dir); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	// Before ensureMasterKey, which would make a key in a folder that holds
	// no database, as backup's guard says; the words are the read-only
	// open's own.
	if _, err := os.Stat(filepath.Join(dir, "amberwall.db")); os.IsNotExist(err) {
		fmt.Fprintf(stderr, "store: there is no database in %s\n", dir)
		return 1
	}
	key, err := ensureMasterKey(dir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st, err := store.Open(ctx, dir, key, store.ReadOnly())
	if err != nil {
		fmt.Fprintln(stderr, openFailure(err, dir))
		return 1
	}
	defer func() { _ = st.Close() }()
	host, ok, err := st.Settings.Get(ctx, "router.host")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if !ok || host == "" {
		fmt.Fprintln(stderr, "router credentials: no router is connected in this data directory — connect one from the Router screen first")
		return 1
	}
	user, _, err := st.Settings.Get(ctx, "router.user")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	password, _, err := st.Settings.GetSecret(ctx, "router.password")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	backupPassword, _, err := st.Settings.GetSecret(ctx, reconcile.SettingBackupPassword)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	restFP, _, _ := st.Settings.Get(ctx, "router.rest_fingerprint")
	sshFP, _, _ := st.Settings.Get(ctx, "router.ssh_fingerprint")
	fmt.Fprintf(stdout, "AW_ROUTER_HOST=%s\nAW_ROUTER_USER=%s\nAW_ROUTER_PASSWORD=%s\nAW_ROUTER_FINGERPRINT=%s\nAW_ROUTER_SSH_FINGERPRINT=%s\n",
		host, user, password, restFP, sshFP)
	// Only when there is one: a take-over from before T12 left its copy
	// unlocked, and a router connected rather than taken over has no copy.
	if backupPassword != "" {
		fmt.Fprintf(stdout, "AW_ROUTER_BACKUP_PASSWORD=%s\n", backupPassword)
	}
	return 0
}
