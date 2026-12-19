package takeover

import (
	"context"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// Close hides a set-up that has ended. After a failed take-over nothing
// linked back to it, and nothing in the app could close it (P3, bench 2).
// Close is the ending's own way out, as a Disconnect's CloseFinished is the
// router's, and only a set-up that has ended — failed or put back — can take
// it. Nothing on the router changes.
//
// The job keeps its credentials (a failed job keeps its backup's password,
// keepsBackupPassword) and its before-copy (Snapshot reads latest): closing
// hides the ending, it does not throw away the way back. CloseFinished closes
// every row that has ended; every earlier row already has.
func (j *Job) Close(ctx context.Context) error {
	j.opMu.Lock()
	defer j.opMu.Unlock()
	job, ok, err := j.current(ctx)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNoJob
	}
	if State(job.State) != StateFailed && State(job.State) != StateRestored {
		return ErrWrongState
	}
	if err := j.cfg.Store.Takeover.CloseFinished(ctx); err != nil {
		return err
	}
	j.mu.Lock()
	j.admin = routeros.SSHConfig{}
	j.mu.Unlock()
	return nil
}
