package takeover

import (
	"context"

	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/routeros/sshtest"
)

// Test-only accessors for the two fields a Job keeps to itself. They live in a
// _test.go file so they never ship, and both exist because what they read is
// exactly what the job must not leak: the admin password the user typed, and
// where the job opened a connection.

// adminPasswordForTest returns the admin password the job is still holding.
// Callers compare it against "" and never print it: the point of every test
// that uses it is that this value goes nowhere.
func (j *Job) adminPasswordForTest() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.admin.Password
}

// dialedHostsForTest reports every address the job has opened an SSH
// connection to, in order.
func (j *Job) dialedHostsForTest() []string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return append([]string(nil), j.dialed...)
}

// forgetAdminPasswordForTest models a restart: the typed password was never
// written down, so a job that outlives the process no longer has it.
func (j *Job) forgetAdminPasswordForTest() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.admin.Password = ""
}

// redirectSSHForTest points the job at a different sshtest server, for the
// "the router came back somewhere else" case.
func (j *Job) redirectSSHForTest(srv *sshtest.Server) {
	j.cfg.DialSSH = func(ctx context.Context, sc routeros.SSHConfig) (*routeros.SSH, error) {
		sc.Host, sc.HostKeyFingerprint = srv.Addr, srv.HostKeyFingerprint
		return routeros.DialSSH(ctx, sc)
	}
	j.testSSH = srv
}

// onEmitForTest has f called with every event the job emits, in the emitting
// goroutine and before the job goes on. Set it before the operation it
// watches starts: the job's own goroutine reads it.
func (j *Job) onEmitForTest(f func(reconcile.Event)) {
	j.emitted = f
}
