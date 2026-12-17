package routeros

import (
	"context"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
)

// activeSessions is what RouterOS answers for
// `/user/active print terse where name="amberwall" via="ssh"` with two
// sessions open: an older one, and the one just opened, newest last.
const activeSessions = ` 0 when=oct/02/2026 09:00:00 name="amberwall" address=10.73.31.9 via=ssh
 1 when=oct/02/2026 10:15:00 name="amberwall" address=10.73.31.204 via=ssh
`

// TestSessionAddressIsTheNewestSessions: SessionAddress asks for the user's
// SSH sessions and answers the newest one's address, the session the caller
// has just opened.
func TestSessionAddressIsTheNewestSessions(t *testing.T) {
	srv := sshtest.Start(t, "pw")
	srv.Exec = func(string) (string, int) { return activeSessions, 0 }
	got, err := SessionAddress(context.Background(), dial(t, srv), "amberwall")
	if err != nil {
		t.Fatal(err)
	}
	if got != "10.73.31.204" {
		t.Errorf("address = %q, want the newest session's, 10.73.31.204", got)
	}
	const asked = `/user/active print terse where name="amberwall" via="ssh"`
	if cmds := srv.Commands(); len(cmds) != 1 || cmds[0] != asked {
		t.Errorf("the router was asked %q, want only %q", cmds, asked)
	}
}

// TestSessionAddressFailsWithoutASession: a read that lists no session, or
// fails, is an error, so a caller can tell it from an answer.
func TestSessionAddressFailsWithoutASession(t *testing.T) {
	for _, tc := range []struct {
		name   string
		out    string
		status int
	}{
		{"no session listed", "", 0},
		{"an unknown menu", "no such command or directory\n", 0},
		{"the command failed", activeSessions, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := sshtest.Start(t, "pw")
			srv.Exec = func(string) (string, int) { return tc.out, tc.status }
			if got, err := SessionAddress(context.Background(), dial(t, srv), "amberwall"); err == nil {
				t.Errorf("address = %q and no error, want an error", got)
			}
		})
	}
}

func TestLastActiveAddress(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{activeSessions, "10.73.31.204"},
		{` 0 when=sep/04/2026 10:15:00 name="admin" address="10.0.2.2" via=ssh`, "10.0.2.2"},
		{` 0 name="admin" address=fd00::5 via=ssh`, "fd00::5"},
		{"", ""},
		{"no such command or directory", ""},
	} {
		if got := lastActiveAddress(tc.in); got != tc.want {
			t.Errorf("lastActiveAddress(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
