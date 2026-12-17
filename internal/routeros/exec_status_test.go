package routeros

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
)

// RouterOS 7.24.1 ends the same console error with exit status 0 on one run
// and 1 on the next: on the CHR rig, a missing certificate's "no such item"
// (noSuchItemAnswer, cert_ssh_test.go) ended with 1 in 37 of 60 runs (M5c
// Task 25). These tests pin what ExecRaw and Exec make of that.

// TestExecRawTypesANonZeroExitStatus: ExecRaw reads no words. It returns
// every non-zero exit status as an *ExitStatusError, so a caller finds the
// status and the router's words by type. The message keeps the words it had
// before it had a type.
func TestExecRawTypesANonZeroExitStatus(t *testing.T) {
	srv := sshtest.Start(t, "pw")
	srv.Exec = func(string) (string, int) { return noSuchItemAnswer, 1 }
	out, err := dial(t, srv).ExecRaw(context.Background(), "/certificate get")
	var exit *ExitStatusError
	if !errors.As(err, &exit) {
		t.Fatalf("err = %T %v, want *ExitStatusError", err, err)
	}
	if exit.Cmd != "/certificate get" || exit.Status != 1 || exit.Output != noSuchItemAnswer {
		t.Errorf("ExitStatusError = %+v, want the command, status 1 and %q", *exit, noSuchItemAnswer)
	}
	if want := `routeros: "/certificate get": exit status 1: no such item (/certificate/get; line 1)`; err.Error() != want {
		t.Errorf("Error() = %q, want %q", err.Error(), want)
	}
	if out != noSuchItemAnswer {
		t.Errorf("ExecRaw returned %q beside the error, want what the router printed", out)
	}
}

// TestExecReadsTheConsoleBeforeTheExitStatus: what the router printed
// decides, not the exit status. A console error is a *ScriptError whatever
// the status, and a non-zero status with no console error in the output is an
// *ExitStatusError. A session that ended with no exit status at all is the
// session's own error, even after a console error: that is how the session
// ends when the router reboots under a reset, and it is how a reset succeeds.
func TestExecReadsTheConsoleBeforeTheExitStatus(t *testing.T) {
	const (
		console = "a *ScriptError"
		status  = "an *ExitStatusError"
		session = "the session's own error"
	)
	for _, c := range []struct {
		name, printed string
		exit          int
		noExitStatus  bool
		want          string
	}{
		{"a console error, exit status 1", noSuchItemAnswer, 1, false, console},
		{"a console error, exit status 0", noSuchItemAnswer, 0, false, console},
		{"no console error, exit status 1", "  name: home-router\n", 1, false, status},
		{"a console error, then no exit status", noSuchItemAnswer, 0, true, session},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := sshtest.Start(t, "pw")
			srv.Exec = func(string) (string, int) { return c.printed, c.exit }
			srv.ExecNoExitStatus = c.noExitStatus
			out, err := dial(t, srv).Exec(context.Background(), "/certificate get")
			var script *ScriptError
			var exit *ExitStatusError
			var missing *ssh.ExitMissingError
			got := fmt.Sprintf("%T", err)
			switch {
			case errors.As(err, &script):
				got = console
			case errors.As(err, &exit):
				got = status
			case errors.As(err, &missing):
				got = session
			}
			if got != c.want {
				t.Fatalf("Exec's error is %s, want %s: %v", got, c.want, err)
			}
			if script != nil && (script.Cmd != "/certificate get" || script.Marker != "no such item" || script.Output != c.printed) {
				t.Errorf("ScriptError = %+v, want the command, the marker and what the router printed", *script)
			}
			if exit != nil && (exit.Cmd != "/certificate get" || exit.Status != 1 || exit.Output != c.printed) {
				t.Errorf("ExitStatusError = %+v, want the command, status 1 and what the router printed", *exit)
			}
			if out != c.printed {
				t.Errorf("Exec returned %q beside the error, want what the router printed, %q", out, c.printed)
			}
		})
	}
}

// TestSafeReasonNamesTheKindOfFailureOnly is S5 of the launch-safety spec.
// ExecRaw's errors carry whatever the router printed, so a warning or a log
// line about a failed export is built from SafeReason, which reads the
// error's kind and never its text. One row per kind, and per term of the
// timeout's OR.
func TestSafeReasonNamesTheKindOfFailureOnly(t *testing.T) {
	const printed = `add name=aw-home passphrase="dummy value`
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"a non-zero exit status", &ExitStatusError{Cmd: "/export terse show-sensitive", Status: 1, Output: printed},
			"the router ended the export with status 1"},
		{"another exit status, wrapped", fmt.Errorf("reading: %w",
			&ExitStatusError{Cmd: "/export terse show-sensitive", Status: 255, Output: printed}),
			"the router ended the export with status 255"},
		{"a deadline", context.DeadlineExceeded, "the router took too long"},
		{"a cancel", context.Canceled, "the router took too long"},
		{"a session that ended with no exit status", fmt.Errorf("routeros: %q: %w: %s",
			"/export terse show-sensitive", &ssh.ExitMissingError{}, printed),
			"the connection to the router failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SafeReason(tc.err); got != tc.want {
				t.Errorf("SafeReason(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}
