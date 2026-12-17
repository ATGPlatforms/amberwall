package takeover

import (
	"errors"

	"github.com/ATGPlatforms/amberwall/internal/store"
)

// ErrFactsOutOfDate refuses the steps an unconfirmed take-over could take
// on a look at the router that predates the hardware part (Any MikroTik
// spec D5): Amberwall has been updated underneath it and needs to look
// again. The API answers it 409 with its own sentence and the code
// facts-out-of-date, and the wizard's Check again stops the set-up and
// returns to sign-in.
var ErrFactsOutOfDate = errors.New("takeover: Amberwall has been updated since it looked at this router, so it needs to look again")

// staleFacts reports whether job is an unconfirmed take-over whose facts
// carry no ports — a look from before the upgrade. Facts read after it
// always have ports: FromFacts fills them, and a router with no Ethernet
// port at all is stopped by a gate (D3, Task 11). A job with a blocker is
// never stale: the blocker is the answer to give, and the stale card's look
// again would only meet it again. A confirmed job is never stale: everything
// after the reset reads the document, whose part the upgrade filled (spec
// D5).
func staleFacts(job store.TakeoverJob) bool {
	switch State(job.State) {
	case StatePreflight, StateConfigured, StateReviewed:
	default:
		return false
	}
	pf, ok := preflightOf(&job)
	return ok && pf.Board != "" && pf.Blocker == "" && len(pf.Hardware.Ports) == 0
}
