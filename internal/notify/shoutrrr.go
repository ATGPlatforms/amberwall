package notify

import (
	"context"
	"net/http"
	"time"

	"github.com/nicholas-fedor/shoutrrr"
	"github.com/nicholas-fedor/shoutrrr/pkg/types"
)

// sendTimeout bounds each HTTP request a shoutrrr service makes (launch-safety
// spec S2): shoutrrr hands the client below to every service that takes one.
// A variable rather than a const, so a test can wait a fraction of it.
var sendTimeout = 20 * time.Second

// shoutrrrSender delivers through the maintained shoutrrr fork (see the plan's
// pinned technology decisions).
type shoutrrrSender struct{}

// NewShoutrrrSender returns the production Sender.
func NewShoutrrrSender() Sender { return shoutrrrSender{} }

func (shoutrrrSender) Send(ctx context.Context, serviceURL string, m Message) error {
	// CreateSender is deprecated in favour of CreateSenderWithOptions as of
	// shoutrrr v0.18.0 (post-dates this brief). The options carry the client
	// with sendTimeout: shoutrrr's own default client has no timeout.
	sr, err := shoutrrr.CreateSenderWithOptions(
		types.SenderOptions{HTTPClient: &http.Client{Timeout: sendTimeout}}, serviceURL)
	if err != nil {
		return err
	}
	body := m.Body
	if m.Link != "" {
		if body != "" {
			body += "\n"
		}
		body += m.Link
	}
	if body == "" {
		body = m.Title
	}
	params := types.Params{"title": m.Title}
	// shoutrrr's Send takes no context (I7, whole-branch review). The client
	// above ends a request that a black-holed webhook host never answers, in
	// every service that takes the client; for a service that does not, run
	// the send on a goroutine and bound the *wait* by ctx. That goroutine
	// (and its in-flight request) may still finish later on its own, but the
	// caller is never held past ctx.
	done := make(chan error, 1)
	go func() {
		for _, sendErr := range sr.Send(body, &params) {
			if sendErr != nil {
				done <- sendErr
				return
			}
		}
		done <- nil
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}
