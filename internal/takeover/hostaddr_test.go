package takeover

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
)

// activePrint is what RouterOS answers for
// `/user/active print terse where name="admin" via="ssh"` with two sessions
// open: an older console one and the wizard's own, newest last.
const activePrint = ` 0 when=sep/04/2026 10:14:02 name="admin" address=10.73.31.9 via=ssh
 1 when=sep/04/2026 10:15:00 name="admin" address=10.73.31.204 via=ssh
`

func TestDefaultHostAddressAsksTheRouter(t *testing.T) {
	srv := sshtest.Start(t, "pw")
	srv.Exec = func(cmd string) (string, int) {
		if !strings.Contains(cmd, "/user/active print terse") {
			t.Errorf("unexpected command %q", cmd)
		}
		return activePrint, 0
	}
	s := dialJobSSH(t, srv)
	got, err := DefaultHostAddress(context.Background(), s, "admin")
	if err != nil {
		t.Fatal(err)
	}
	// The newest row is this session: the older one belongs to somebody else.
	if got != "10.73.31.204" {
		t.Errorf("address = %q, want the newest session's", got)
	}
}

func TestDefaultHostAddressPrefersTheOverride(t *testing.T) {
	t.Setenv("AW_HOST_IP", "10.9.9.9")
	srv := sshtest.Start(t, "pw")
	srv.Exec = func(string) (string, int) {
		t.Error("AW_HOST_IP must short-circuit the router query")
		return "", 0
	}
	got, err := DefaultHostAddress(context.Background(), dialJobSSH(t, srv), "admin")
	if err != nil || got != "10.9.9.9" {
		t.Fatalf("address = %q %v", got, err)
	}
}

func TestDefaultHostAddressFallsBackToTheOutboundRoute(t *testing.T) {
	// The fallback warns by design, so the operator knows to set AW_HOST_IP;
	// capture it rather than letting it out into the test output.
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	srv := sshtest.Start(t, "pw")
	// A router that answers SSH but not this menu: nothing here carries an
	// address= field, so the parse cannot produce one and the fallback is the
	// only path that can return anything at all.
	srv.Exec = func(string) (string, int) { return "no such command or directory\n", 0 }
	got, err := DefaultHostAddress(context.Background(), dialJobSSH(t, srv), "admin")
	if err != nil {
		t.Fatal(err)
	}
	if got == "" {
		t.Fatal("with no answer from the router the host's own outbound address is the fallback")
	}
	if want := outboundAddress(); got != want {
		t.Fatalf("address = %q, want this host's own outbound address %q", got, want)
	}
	if !strings.Contains(logs.String(), "AW_HOST_IP") {
		t.Error("a guessed address must say so, and say how to override it")
	}
}

// TestDefaultHostAddressEscapesTheTypedUser is the second of M5c spec §2.4's
// two raw splices. The admin user typed into the wizard goes into a command
// in the router's own language, inside where name="…", and was spliced in
// raw. Inside that string RouterOS ends the string at a ", reads a \ as an
// escape and a $ as a variable, so each is escaped, the same way Bootstrap
// quotes the password it sends. A plain name is sent exactly as before.
func TestDefaultHostAddressEscapesTheTypedUser(t *testing.T) {
	t.Setenv("AW_HOST_IP", "") // the override would skip the router
	for _, tc := range []struct{ name, user, want string }{
		{"a plain name is sent as before", "admin",
			`/user/active print terse where name="admin" via="ssh"`},
		{"a double quote", `ad"min`,
			`/user/active print terse where name="ad\"min" via="ssh"`},
		{"a backslash", `ad\min`,
			`/user/active print terse where name="ad\\min" via="ssh"`},
		{"a dollar sign", "ad$min",
			`/user/active print terse where name="ad\$min" via="ssh"`},
		{"a command in the name", `x" ; /system reboot ; :put "`,
			`/user/active print terse where name="x\" ; /system reboot ; :put \"" via="ssh"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := sshtest.Start(t, "pw")
			srv.Exec = func(string) (string, int) { return activePrint, 0 }
			if _, err := DefaultHostAddress(context.Background(), dialJobSSH(t, srv), tc.user); err != nil {
				t.Fatal(err)
			}
			got := srv.Commands()
			if len(got) != 1 || got[0] != tc.want {
				t.Errorf("the router was asked %s, want %s", strings.Join(got, " | "), tc.want)
			}
		})
	}
}

// TestDefaultHostAddressLooksUpTheUserBeforeItsFlags: RouterOS signs a user
// typed as name+flags in as name. The flags pick the console's options (+ct
// turns off its colours and terminal detection), and a user's name cannot
// hold a +. So /user/active lists the session under name, and a query for the
// user as typed finds nothing and falls back to this host's own address,
// which behind Docker's bridge is one the router has never seen. The query
// looks up the user cut at its first +; a user with no + is looked up as
// typed. Measured on the CHR by plan Task 23.
func TestDefaultHostAddressLooksUpTheUserBeforeItsFlags(t *testing.T) {
	t.Setenv("AW_HOST_IP", "") // the override would skip the router
	// A miss falls back to this host's own address, with a warning: capture
	// it, so the address never reaches the test output.
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	const asked = `/user/active print terse where name="admin" via="ssh"`
	for _, tc := range []struct{ name, user string }{
		{"flags after a +", "admin+ct"},
		{"no + at all", "admin"},
		{"a second + is one of the flags", "admin+ct+x"},
		{"a command after the +", `admin+x" ; /system reboot ; :put "`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := sshtest.Start(t, "pw")
			srv.Exec = func(cmd string) (string, int) {
				if cmd == asked {
					return ` 0 when=sep/26/2026 10:15:00 name="admin" address=192.0.2.10 via=ssh` + "\n", 0
				}
				return "", 0
			}
			got, err := DefaultHostAddress(context.Background(), dialJobSSH(t, srv), tc.user)
			if err != nil {
				t.Fatal(err)
			}
			if cmds := srv.Commands(); len(cmds) != 1 || cmds[0] != asked {
				t.Errorf("the router was asked %s, want %s", strings.Join(cmds, " | "), asked)
			}
			// got is not printed: on a miss it is this host's own address.
			if got != "192.0.2.10" {
				t.Error("the address is not the session's: the router's answer went unused")
			}
		})
	}
}
