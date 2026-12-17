package routeros

import (
	"context"
	"errors"
	"strings"
)

// SessionAddress reports the address the router sees user's newest SSH
// session come from: Amberwall's own address, as the router sees it, when s
// is a connection Amberwall has just opened as user. It asks
// /user/active print terse where name=<user> via="ssh" and returns the last
// row's address=. The take-over reads it to learn Amberwall's address
// (internal/takeover.DefaultHostAddress), and every review reads it again
// (reconcile's Manager.hostAddress, launch-safety spec T4).
//
// The user is quoted and escaped (M5c spec §2.4): a " in it would end the
// string, and what followed would run as a command of its own. It is cut at
// its first + before that: RouterOS signs "name+flags" in as name, and a
// user's name cannot hold a +, so the session is listed under name.
//
// It fails when the command fails or lists no session. ExecRaw, not Exec: a
// router with no matching session prints nothing, and an unknown menu prints
// "no such command or directory", which is a script-error marker. Both are
// "no address" here, not an error of the command's.
func SessionAddress(ctx context.Context, s *SSH, user string) (string, error) {
	name, _, _ := strings.Cut(user, "+")
	out, err := s.ExecRaw(ctx, `/user/active print terse where name=`+Quote(name)+` via="ssh"`)
	if err != nil {
		return "", err
	}
	addr := lastActiveAddress(out)
	if addr == "" {
		return "", errors.New("routeros: the router lists no ssh session for " + Quote(name))
	}
	return addr, nil
}

// lastActiveAddress reads the address= field from the last row of a
// /user/active terse print. Terse output is one row per line, fields separated
// by spaces, values optionally quoted. The last row is this session: it was
// opened moments ago, and RouterOS lists /user/active oldest first.
func lastActiveAddress(out string) string {
	addr := ""
	for _, line := range strings.Split(out, "\n") {
		for _, field := range strings.Fields(line) {
			if v, ok := strings.CutPrefix(field, "address="); ok {
				addr = strings.Trim(v, `"`)
			}
		}
	}
	return addr
}
