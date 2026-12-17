package takeover

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// TestASaveAtTheReviewsExpiryIsNotLost is window (a) of owner's-list item 1:
// expireReview writes back the row it read before the save, so a save that
// lands while the expiry is between its read and its write is lost. The
// expiry is parked exactly there: its one row write goes through
// persistStep, which asks the job's clock first, so the first Now call after
// the timer fires is the seam.
func TestASaveAtTheReviewsExpiryIsNotLost(t *testing.T) {
	ctx := context.Background()
	timers := holdReviewTimers(t)
	var clock handClock
	j, srv, _ := reviewedJobWith(t, func(c *Config) { c.Now = clock.now })
	first := armed(t, timers)
	if _, ok := srv.File(ScriptName); !ok {
		t.Fatal("the review should have left its set-up file on the router")
	}
	entered, release, expired := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	j.cfg.Now = func() time.Time {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
		return clock.now()
	}
	go func() { first.fire(); close(expired) }()
	<-entered
	edited := editedIntent(t, j, "The Smiths")
	yErr := make(chan error, 1)
	go func() { _, err := j.PutIntent(ctx, "ajay", string(edited)); yErr <- err }()
	var putErr error
	parked := false
	select {
	case putErr = <-yErr:
	case <-time.After(time.Second):
		parked = true
	}
	close(release)
	<-expired
	if parked {
		putErr = <-yErr
	}
	if putErr != nil {
		t.Fatalf("the save = %v", putErr)
	}
	job := mustActive(t, j)
	if State(job.State) != StateConfigured {
		t.Errorf("state = %q, want configured", job.State)
	}
	stored, err := intent.Load(job.Intent)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Wifi.SSIDs[0].Name != "The Smiths" {
		t.Errorf("the expiry swallowed the save: the stored network is still %q", stored.Wifi.SSIDs[0].Name)
	}
}

// TestAnAbandonAtTheReviewsExpiryIsNotUndone is window (b): an Abandon that
// lands in the same window is undone by the expiry's stale write.
func TestAnAbandonAtTheReviewsExpiryIsNotUndone(t *testing.T) {
	ctx := context.Background()
	timers := holdReviewTimers(t)
	var clock handClock
	j, _, _ := reviewedJobWith(t, func(c *Config) { c.Now = clock.now })
	first := armed(t, timers)
	entered, release, expired := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	j.cfg.Now = func() time.Time {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
		return clock.now()
	}
	go func() { first.fire(); close(expired) }()
	<-entered
	abandoned := make(chan error, 1)
	go func() { abandoned <- j.Abandon(ctx, "ajay") }()
	var abandonErr error
	parked := false
	select {
	case abandonErr = <-abandoned:
	case <-time.After(time.Second):
		parked = true
	}
	close(release)
	<-expired
	if parked {
		abandonErr = <-abandoned
	}
	if abandonErr != nil {
		t.Fatalf("the Abandon = %v", abandonErr)
	}
	job := lastJob(t, j)
	if State(job.State) != StateAbandoned {
		t.Errorf("state = %q, want abandoned: the expiry undid the Abandon", job.State)
	}
	if !job.Creds.Empty() {
		t.Error("an abandoned set-up kept credentials for a router that never heard them")
	}
}

// TestASecondTabsSaveSurvivesAReview is window (c), the widest one: Review
// writes back the row it read at its start, so a save made while it runs is
// dropped. Review is parked after its row read and before its first write:
// its first act on the router is the admin dial.
func TestASecondTabsSaveSurvivesAReview(t *testing.T) {
	ctx := context.Background()
	j, _, _ := reviewedJob(t)
	entered, release, reviewed := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	var dials atomic.Int32
	orig := j.cfg.DialSSH
	j.cfg.DialSSH = func(ctx context.Context, sc routeros.SSHConfig) (*routeros.SSH, error) {
		if dials.Add(1) == 1 {
			close(entered)
			<-release
		}
		return orig(ctx, sc)
	}
	go func() { _, err := j.Review(ctx, "ajay", ""); reviewed <- err }()
	<-entered
	edited := editedIntent(t, j, "The Smiths")
	yErr := make(chan error, 1)
	go func() { _, err := j.PutIntent(ctx, "ajay", string(edited)); yErr <- err }()
	var putErr error
	parked := false
	select {
	case putErr = <-yErr:
	case <-time.After(time.Second):
		parked = true
	}
	close(release)
	if err := <-reviewed; err != nil {
		t.Fatalf("the review = %v", err)
	}
	if parked {
		putErr = <-yErr
	}
	if putErr != nil {
		t.Fatalf("the save = %v", putErr)
	}
	job := mustActive(t, j)
	stored, err := intent.Load(job.Intent)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Wifi.SSIDs[0].Name != "The Smiths" {
		t.Errorf("the review swallowed the second tab's save: the stored network is still %q", stored.Wifi.SSIDs[0].Name)
	}
}

// TestAnAbandonDuringAReviewIsNotUndone is window (c′): Abandon has the same
// window against a Review that a save has. On the base the resumed Review
// uploads its set-up script again — every password on it in clear text — and
// writes its own row back over the abandoned one.
func TestAnAbandonDuringAReviewIsNotUndone(t *testing.T) {
	ctx := context.Background()
	j, srv, _ := reviewedJobWith(t, nil)
	if _, ok := srv.File(ScriptName); !ok {
		t.Fatal("the review should have left its set-up file on the router")
	}
	entered, release, reviewed := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	var dials atomic.Int32
	orig := j.cfg.DialSSH
	j.cfg.DialSSH = func(ctx context.Context, sc routeros.SSHConfig) (*routeros.SSH, error) {
		if dials.Add(1) == 1 {
			close(entered)
			<-release
		}
		return orig(ctx, sc)
	}
	go func() { _, err := j.Review(ctx, "ajay", ""); reviewed <- err }()
	<-entered
	abandoned := make(chan error, 1)
	go func() { abandoned <- j.Abandon(ctx, "ajay") }()
	var abandonErr error
	parked := false
	select {
	case abandonErr = <-abandoned:
	case <-time.After(time.Second):
		parked = true
	}
	close(release)
	if err := <-reviewed; err != nil {
		t.Fatalf("the review = %v", err)
	}
	if parked {
		abandonErr = <-abandoned
	}
	if abandonErr != nil {
		t.Fatalf("the Abandon = %v", abandonErr)
	}
	job := lastJob(t, j)
	if State(job.State) != StateAbandoned {
		t.Errorf("state = %q, want abandoned: the review undid the Abandon", job.State)
	}
	if !job.Creds.Empty() {
		t.Error("an abandoned set-up kept credentials for a router that never heard them")
	}
	if _, ok := srv.File(ScriptName); ok {
		t.Error("the resumed review put the set-up file, and every password on it, back on the router")
	}
}

// TestARestoreDuringAReviewIsRefusedNotDropped is window (c) for the first
// screen's "Restore your saved settings": Review writes back the row it read
// at its start, so a restore made while it runs is dropped — the review puts
// its own settings back, the job reads reviewed, and a Confirm would set the
// router up with the defaults instead of the household's kept settings. On the
// fixed build the restore waits for the Review, finds the row reviewed, and is
// refused, so the household is told rather than silently ignored.
//
// Review is parked after its row read and before its first write, which is its
// first act on the router (the admin dial), as in
// TestASecondTabsSaveSurvivesAReview. Review refuses Start's offered defaults
// at the strict tier before it ever dials — no country, no time zone — so the
// two are chosen first, exactly as startPlaced chooses them for every other
// Review test: the job stays at its first screen and the saved settings stay
// kept.
func TestARestoreDuringAReviewIsRefusedNotDropped(t *testing.T) {
	ctx := context.Background()
	j, _, _ := savedJob(t, savedAx3(nil), nil, nil)
	saveUnchecked(t, j, choosePlace)
	entered, release, reviewed := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	var dials atomic.Int32
	orig := j.cfg.DialSSH
	j.cfg.DialSSH = func(ctx context.Context, sc routeros.SSHConfig) (*routeros.SSH, error) {
		if dials.Add(1) == 1 {
			close(entered)
			<-release
		}
		return orig(ctx, sc)
	}
	go func() { _, err := j.Review(ctx, "ajay", ""); reviewed <- err }()
	<-entered
	rErr := make(chan error, 1)
	go func() { _, err := j.RestoreSaved(ctx, "ajay"); rErr <- err }()
	var restoreErr error
	parked := false
	select {
	case restoreErr = <-rErr:
	case <-time.After(time.Second):
		parked = true
	}
	close(release)
	if err := <-reviewed; err != nil {
		t.Fatalf("the review = %v", err)
	}
	if parked {
		restoreErr = <-rErr
	}
	if !errors.Is(restoreErr, ErrWrongState) {
		t.Fatalf("the restore beside the review = %v, want ErrWrongState", restoreErr)
	}
	if job := mustActive(t, j); State(job.State) != StateReviewed {
		t.Errorf("the row is %s, want reviewed: the household is told, not silently ignored", job.State)
	}
}

// TestASaveThatRacesAConfirmIsRefusedNotSwallowed is window (d): a save that
// passes its state check just before Confirm writes `running` overwrites
// `running` while the job goroutine carries on. Confirm is parked between its
// read and its `running` write — its first clock call, the stale-review
// check, is the seam, and it comes before persistStep's `running` write — and
// the job goroutine itself is parked on Config.Pause so the row stands still
// for the assertions. The parked clock reads the job's own clock: a later one
// would make the row look expired and Confirm would stand the job down
// instead of running it.
func TestASaveThatRacesAConfirmIsRefusedNotSwallowed(t *testing.T) {
	ctx := context.Background()
	pause := make(chan struct{})
	var clock handClock
	j, srv, _ := reviewedJobWith(t, func(c *Config) {
		c.Now = clock.now
		c.Pause = func() { <-pause }
	})
	srv.Exec = afterResetConsole(srv)
	entered, release, confirmed := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	var calls atomic.Int32
	j.cfg.Now = func() time.Time {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
		return clock.now()
	}
	go func() { confirmed <- j.Confirm(ctx, "ajay", ConfirmPhrase, "", false) }()
	<-entered
	edited := editedIntent(t, j, "The Smiths")
	yErr := make(chan error, 1)
	go func() { _, err := j.PutIntent(ctx, "ajay", string(edited)); yErr <- err }()
	var putErr error
	parked := false
	select {
	case putErr = <-yErr:
	case <-time.After(time.Second):
		parked = true
	}
	close(release)
	if err := <-confirmed; err != nil {
		t.Fatalf("the confirm = %v", err)
	}
	if parked {
		putErr = <-yErr
	}
	if !errors.Is(putErr, ErrWrongState) {
		t.Errorf("a save that raced the confirm = %v, want ErrWrongState: it must be refused, not swallowed", putErr)
	}
	if got := mustActive(t, j); State(got.State) != StateRunning {
		t.Errorf("state = %q, want running: the confirm the household pressed must stand", got.State)
	}
	close(pause)
	waitForFinish(t, j, StateDone)
}

// TestAnAbandonThatRacesAConfirmIsRefused is window (d′): an Abandon that
// passes its state check just before Confirm writes `running` is overwritten
// by it, and the job goroutine carries on configuring a router the household
// just stopped. Abandon refuses only StateRunning (job.go:653). The password
// is typed again, as the wizard's field does, because an Abandon beside the
// Confirm clears the copy the job holds: without a fresh one the Confirm is
// refused before it ever reaches its running write, and the window goes
// untested.
func TestAnAbandonThatRacesAConfirmIsRefused(t *testing.T) {
	ctx := context.Background()
	pause := make(chan struct{})
	var clock handClock
	j, srv, _ := reviewedJobWith(t, func(c *Config) {
		c.Now = clock.now
		c.Pause = func() { <-pause }
	})
	srv.Exec = afterResetConsole(srv)
	entered, release, confirmed := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	var calls atomic.Int32
	j.cfg.Now = func() time.Time {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
		return clock.now()
	}
	go func() { confirmed <- j.Confirm(ctx, "ajay", ConfirmPhrase, "pw", false) }()
	<-entered
	abandoned := make(chan error, 1)
	go func() { abandoned <- j.Abandon(ctx, "ajay") }()
	var abandonErr error
	parked := false
	select {
	case abandonErr = <-abandoned:
	case <-time.After(time.Second):
		parked = true
	}
	close(release)
	if err := <-confirmed; err != nil {
		t.Fatalf("the confirm = %v", err)
	}
	if parked {
		abandonErr = <-abandoned
	}
	if !errors.Is(abandonErr, ErrWrongState) {
		t.Errorf("an Abandon that raced the confirm = %v, want ErrWrongState: it must be refused, not overwritten", abandonErr)
	}
	if got := mustActive(t, j); State(got.State) != StateRunning {
		t.Errorf("state = %q, want running: the confirm the household pressed must stand", got.State)
	}
	close(pause)
	waitForFinish(t, j, StateDone)
}

// TestASaveDuringTheExpirysRemovalLandsAfterIt is the review-focus pin for
// the row-first order in expireReview: the row is written before the file
// comes off, so a save that arrives while the removal is still waiting on
// the router lands after the expiry's write and survives. While PutIntent
// holds opMu the lock alone keeps the save; this pin guards the order for
// the day that lock goes. Parked at the removal's dial, which is after the
// expiry's last row write: nothing races.
func TestASaveDuringTheExpirysRemovalLandsAfterIt(t *testing.T) {
	ctx := context.Background()
	timers := holdReviewTimers(t)
	var clock handClock
	j, _, _ := reviewedJobWith(t, func(c *Config) { c.Now = clock.now })
	first := armed(t, timers)
	entered, release, expired := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var dials atomic.Int32
	orig := j.cfg.DialSSH
	j.cfg.DialSSH = func(ctx context.Context, sc routeros.SSHConfig) (*routeros.SSH, error) {
		if dials.Add(1) == 1 {
			close(entered)
			<-release
		}
		return orig(ctx, sc)
	}
	go func() { first.fire(); close(expired) }()
	<-entered
	edited := editedIntent(t, j, "The Smiths")
	yErr := make(chan error, 1)
	go func() { _, err := j.PutIntent(ctx, "ajay", string(edited)); yErr <- err }()
	close(release)
	<-expired
	if putErr := <-yErr; putErr != nil {
		t.Fatalf("the save = %v", putErr)
	}
	job := mustActive(t, j)
	stored, err := intent.Load(job.Intent)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Wifi.SSIDs[0].Name != "The Smiths" {
		t.Errorf("a save that landed after the expiry's write was still lost: the stored network is %q", stored.Wifi.SSIDs[0].Name)
	}
}

// editedIntent loads the active job's settings, renames the first network,
// and hands back the YAML a second tab would save.
func editedIntent(t *testing.T, j *Job, name string) []byte {
	t.Helper()
	doc, err := intent.Load(mustActive(t, j).Intent)
	if err != nil {
		t.Fatal(err)
	}
	doc.Wifi.SSIDs[0].Name = name
	y, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	return y
}
