package takeover

import (
	"context"
	"log/slog"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/store"
)

// A review that passed leaves the set-up file on the router, with every
// password the script sets, until a Confirm runs it. One nobody confirms
// expires (launch-safety spec T3): ReviewExpiry after it passed, its job
// stands back down to configured and its file comes off the router. Review
// arms a timer for that; Status, Resume and Confirm stand down an expired
// review that no timer has, which is every review that outlived the process
// that passed it.

// reviewExpiredMessage is the step message an expired review is stood down
// with. It is what tells Confirm that a configured job was stood down by the
// expiry, and so answers ErrReviewExpired rather than ErrWrongState: the step
// is recorded failed, so persistStep writes the message into the row's error
// column too, where Confirm reads it. A review that passes clears it.
const reviewExpiredMessage = "the review expired"

// reviewTimer arms the timer that expires a passed review. A variable so a
// test can hold the timer and fire it itself rather than wait half an hour;
// production never changes it.
var reviewTimer = time.AfterFunc

// reviewExpired reports whether job is a reviewed job whose review is
// ReviewExpiry old, counted from the UpdatedAt it was written with when it
// became reviewed. Review makes the row reviewed and stamps UpdatedAt; G2's
// refusal writes the reviewed row again with UpdatedAt kept, so the half hour
// still counts from the review and expireIfStill's same-second check still
// matches. An edit stands the job down to configured, and so does a review
// that fails.
func (j *Job) reviewExpired(job store.TakeoverJob) bool {
	return State(job.State) == StateReviewed && j.cfg.Now().Sub(job.UpdatedAt) >= ReviewExpiry
}

// stoodDownByExpiry reports whether job is a configured job that an expiry
// stood down, by its timer or otherwise, and that no review has failed since.
func stoodDownByExpiry(job store.TakeoverJob) bool {
	return State(job.State) == StateConfigured && job.Error == reviewExpiredMessage
}

// armExpiry starts the timer for the review that has just passed, in place of
// the one an earlier review armed. Review calls it under opMu as soon as the
// row says reviewed, so ReviewExpiry from now is ReviewExpiry from the row's
// UpdatedAt.
func (j *Job) armExpiry(job store.TakeoverJob) {
	id, at := job.ID, job.UpdatedAt
	t := reviewTimer(ReviewExpiry, func() { j.expireIfStill(id, at) })
	j.mu.Lock()
	old := j.expiry
	j.expiry = t
	j.mu.Unlock()
	if old != nil {
		old.Stop()
	}
}

// stopExpiry stops the review's timer, if one is armed.
func (j *Job) stopExpiry() {
	j.mu.Lock()
	t := j.expiry
	j.expiry = nil
	j.mu.Unlock()
	if t != nil {
		t.Stop()
	}
}

// expireIfStill is the timer's own work. It takes opMu and reads the row
// again, so a timer that fired as a Confirm, a new Review, an edit or an
// Abandon took the job on does nothing: only the job the timer was armed for,
// still reviewed and written at the same second (the row keeps UpdatedAt to
// the second), is stood down.
func (j *Job) expireIfStill(id int64, reviewedAt time.Time) {
	ctx := context.Background()
	j.opMu.Lock()
	defer j.opMu.Unlock()
	job, ok, err := j.cfg.Store.Takeover.Active(ctx)
	if err != nil {
		slog.Error("could not read the set-up whose review expired", "job", id, "err", err)
		return
	}
	if !ok || job.ID != id || State(job.State) != StateReviewed || job.UpdatedAt.Unix() != reviewedAt.Unix() {
		return
	}
	j.expireReview(ctx, &job)
}

// expireStale is Status's half: the latest job, read again under opMu, stood
// down when it is still an expired review. Status takes the lock only when its
// own read found one, so a Review or a Confirm may have moved the job on
// meanwhile.
func (j *Job) expireStale(ctx context.Context) (store.TakeoverJob, bool, error) {
	j.opMu.Lock()
	defer j.opMu.Unlock()
	job, ok, err := j.latest(ctx)
	if err == nil && ok && j.reviewExpired(job) {
		j.expireReview(ctx, &job)
	}
	return job, ok, err
}

// expireReview stands an expired review down to configured, with the step
// message reviewExpiredMessage, and takes its set-up file off the router
// (launch-safety spec T3). The caller holds opMu and read the row under it.
//
// The row is written first and the file comes off after, as Abandon does it,
// so the review is stood down whatever the removal meets: a router that
// cannot be reached costs one ProbeTimeout and a log line, and the job is
// back at its settings all the same. opMu, held across both, keeps every
// other writer of the row out until the removal has returned. The step is
// written but not emitted: the wizard reads the job again on a step's
// event, and that read would take a household on the confirm step back to the
// settings without a word. Left alone, the confirm step meets the expiry when
// Set up my router is pressed, and offers Check it again.
//
// A job that outlived the process that reviewed it holds no typed password:
// a retry's job signs in with the previous set the row keeps and takes the
// file off, and any other job's file stays until the next Review replaces it
// or the job ends.
func (j *Job) expireReview(ctx context.Context, job *store.TakeoverJob) {
	job.State = string(StateConfigured)
	if _, err := j.persistStep(ctx, job, StepRender, "failed", reviewExpiredMessage); err != nil {
		slog.Error("could not record that the review expired", "job", job.ID, "err", err)
		return
	}
	slog.Info("a review nobody confirmed has expired; the set-up is back at its settings", "job", job.ID)
	j.stopExpiry()
	j.removeScriptBestEffort(ctx, job)
}
