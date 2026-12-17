package main

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// serveManagingARouter starts runServe with AW_SYSLOG_LISTEN set to listen, on
// a store whose router is 192.0.2.1, and returns the manager's config and the
// log. The router is never dialled, and runServe stops when the test ends.
func serveManagingARouter(t *testing.T, listen string) (reconcile.ManagerConfig, *safeBuffer) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("AW_MASTER_KEY", strings.Repeat("ab", 32))
	t.Setenv("AW_INSECURE_HTTP", "1")
	t.Setenv("AW_SYSLOG_LISTEN", listen)
	ctx := context.Background()
	key, err := ensureMasterKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, dir, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Settings.Set(ctx, "router.host", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadServeConfig([]string{"--data-dir", dir, "--listen", freePort(t)}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	oldClient, oldNew := newClient, newReconcileManager
	newClient = func(routeros.RESTConfig) (routeros.Client, error) { return routeros.NewFake(), nil }
	configs := make(chan reconcile.ManagerConfig, 1)
	newReconcileManager = func(mc reconcile.ManagerConfig) *reconcile.Manager {
		configs <- mc
		return oldNew(mc)
	}
	logs := &safeBuffer{}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan int, 1)
	go func() { done <- runServe(ctx, cfg, logs) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Error("runServe did not return after its context was cancelled")
		}
		newClient, newReconcileManager = oldClient, oldNew
	})
	select {
	case mc := <-configs:
		return mc, logs
	case <-time.After(15 * time.Second):
		t.Fatalf("runServe never built a manager: %s", logs.String())
	}
	return reconcile.ManagerConfig{}, nil
}

// TestServeTellsTheSecurityCheckWhenTheLogIsDroppedAsDockers: the receiver
// counts the lines it drops from this computer's default gateway, and the
// manager reads its counters each time the security check runs, because the
// receiver starts after the manager is built.
func TestServeTellsTheSecurityCheckWhenTheLogIsDroppedAsDockers(t *testing.T) {
	oldGateway := defaultGateway
	t.Cleanup(func() { defaultGateway = oldGateway })
	// This test's own address stands in for Docker's.
	defaultGateway = func() (netip.Addr, bool) { return netip.MustParseAddr("127.0.0.1"), true }
	listen := freeSyslogAddr(t)
	mc, logs := serveManagingARouter(t, listen)
	if mc.LogDroppedAsDocker == nil {
		t.Fatal("ManagerConfig.LogDroppedAsDocker is nil: the security check would never say why the router's log is dropped")
	}
	// The receiver's counters are wired before this line is logged.
	waitForCond(t, 15*time.Second, "the syslog receiver", func() bool {
		return strings.Contains(logs.String(), "syslog receiver starting")
	})
	if mc.LogDroppedAsDocker() {
		t.Fatal("the router's log reads as dropped as Docker's before a line has arrived")
	}
	conn, err := net.Dial("udp", listen)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	waitForCond(t, 10*time.Second, "a line dropped as Docker's", func() bool {
		_, _ = conn.Write([]byte("<30>Sep 10 14:00:00 home-router system started"))
		return mc.LogDroppedAsDocker()
	})
}

// TestServeSaysNothingAboutDockerWithTheReceiverOff: with the receiver switched
// off there are no counters to read, and nothing to say.
func TestServeSaysNothingAboutDockerWithTheReceiverOff(t *testing.T) {
	mc, _ := serveManagingARouter(t, "off")
	if mc.LogDroppedAsDocker == nil || mc.LogDroppedAsDocker() {
		t.Fatal("with the receiver off, ManagerConfig.LogDroppedAsDocker must be set and answer false")
	}
}
