package api

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"syscall"

	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// The operations routerFailure words a failure for (launch-safety spec T8):
// the take-over's first look at the router, its review, the same review sent
// by the confirm step's Check it again, and its other steps; Connect; and the
// Router screen's Check again.
const (
	opTakeoverStart       = "takeover-start"
	opTakeoverReview      = "takeover-review"
	opTakeoverReviewAgain = "takeover-review-again"
	opTakeoverOther       = "takeover-other"
	opConnect             = "connect"
	opRepin               = "repin"
)

// The sentences of routerFailure's rows that name nothing from the error, word
// for word as launch-safety spec T8 gives them.
const (
	signInRefusedMessage = "The router did not accept that user name and password. " +
		"A router fresh from a reset uses the password on its label. Older routers have none."
	connectRESTMessage  = "Amberwall signed in to the router but could not reach its secure web service."
	reviewFailedMessage = "The router stopped answering while Amberwall was sending the new settings. " +
		"Nothing on it has changed. Try again."
	routerFailedMessage = "Amberwall could not finish talking to the router."
)

// The sentences of Connect's refusals about Amberwall's own account. None of
// them sends the household to the label's password, which is the admin's.
const (
	servicePasswordRefusedMessage = "The router did not accept that password for Amberwall's account. " +
		"Amberwall gives that account a new password each time it connects, " +
		"so use the password from the sign-in details you saved most recently."
	fingerprintMismatchMessage = "The router's web certificate doesn't match that fingerprint, so Amberwall sent it nothing. " +
		"Check that you pasted the AW_ROUTER_FINGERPRINT line, not the SSH one. " +
		"If you did, something on your network may be answering in the router's place."
	unlockRESTMessage = "The router takes only a key for Amberwall's account over SSH, " +
		"and Amberwall couldn't reach the router's secure web service to clear it. " +
		"Check the address, and that the router's www-ssl service is on in WinBox (IP → Services), then try again."
	stillKeyOnlyMessage = "The router still won't take a password over SSH for Amberwall's account, " +
		"though Amberwall's own old key is gone. Someone may have added a key of their own to that account, " +
		"or set the router's SSH to take keys only (IP → SSH)."
)

// routerFailure words a failure to reach the router, sign in to it or finish
// talking to it, for the household (launch-safety spec T8). op is what was
// under way, one of the op constants. It answers the status, the code a screen
// tells the rows apart by, the sentence to show, and the error's own words with
// every secret masked, which a screen shows under "Technical details". Every
// row logs the op, the code and those words, at Warn.
//
// The rows are checked in the spec's order, and the table depends on one
// order: a refused connection is a net.Error too, which ClassifySSHError calls
// unreachable, so row 1 stays before row 3. Rows 6 and 7 are the switch's
// default, where the take-over's review has its own sentence, whichever step
// sent it.
//
// Connect's four refusals about Amberwall's own account come straight after
// row 1. Two of them keep a refused sign-in in their chain, which row 2 would
// otherwise take; the other two drop their chains.
//
// A router that stopped answering comes straight before row 3, which would
// otherwise take it: a read that ran out of time is a net.Error too. The
// connection opened, so the address was right, and the sign-in then heard
// nothing in time. A dial that ran out of time stays row 3. Only the
// take-over's first two steps lead to More settings. On the network step,
// whose Continue is takeover-review, the range comes before the retry: a
// Continue that works goes on to the review, which has no More settings. So
// the review's own Check it again, takeover-review-again, says the way back:
// a reload, which lands on the network step. The Router screen's Check again
// is for a router Amberwall has already signed in to, so it gives no cable
// advice: on a router Amberwall set up, the security check reports an
// internet address inside the router's own networks.
//
// Two of the spec's rows name their errors in two ways, and each is one check
// here:
//   - row 2 asks for an *AuthRefusedError, which is what ClassifySSHError's
//     SSHFailureAuthRefused finds;
//   - row 3 asks ClassifySSHError, which calls a context deadline unreachable:
//     context.DeadlineExceeded is a net.Error.
func routerFailure(op string, err error) (status int, code, sentence, detail string) {
	detail = reconcile.MaskSecrets(err.Error())
	var refused *routeros.AuthRefusedError
	var opErr *net.OpError
	var tooOld *routeros.VersionError
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		at := "the router's address"
		if addr := dialedAddress(err); addr != "" {
			at = addr
		}
		status, code = http.StatusBadGateway, "ssh-refused"
		// On a Mac, Docker turns macOS's Local Network block into this same
		// refusal, which never reaches the router.
		sentence = "Something answered at " + at + " but would not take a secure-shell connection. " +
			"The router's SSH service may be switched off. Turn it on in WinBox (IP → Services → ssh), then try again. " +
			"If Amberwall runs on a Mac, macOS may be blocking it instead: " +
			"allow Docker in System Settings → Privacy & Security → Local Network, then try again."
	case errors.Is(err, ErrServicePasswordRefused):
		status, code, sentence = http.StatusBadRequest, "sign-in-refused", servicePasswordRefusedMessage
	case errors.Is(err, ErrStillKeyOnly):
		status, code, sentence = http.StatusBadRequest, "ssh-key-only", stillKeyOnlyMessage
	case errors.Is(err, ErrFingerprintMismatch):
		status, code, sentence = http.StatusBadGateway, "fingerprint-mismatch", fingerprintMismatchMessage
	case errors.Is(err, ErrUnlockREST):
		status, code, sentence = http.StatusBadGateway, "unlock-rest", unlockRESTMessage
	case errors.As(err, &refused):
		status, code, sentence = http.StatusBadRequest, "sign-in-refused", signInRefusedMessage
	case errors.As(err, &opErr) && opErr.Op == "read" && opErr.Timeout():
		router := "The router"
		if addr := dialedAddress(err); addr != "" {
			router = "A router at " + addr
		}
		status, code = http.StatusBadGateway, "stopped-answering"
		sentence = router + " answered, then stopped answering while Amberwall signed in. "
		const cable = "This can happen when its internet cable goes to another router that uses the same addresses. "
		switch op {
		case opTakeoverStart:
			sentence += cable + "Unplug this router's internet cable and try again, then choose another range, " +
				"such as 192.168.89.0/24, under More settings."
		case opTakeoverReview:
			sentence += cable + "Unplug this router's internet cable, choose another range, such as 192.168.89.0/24, " +
				"under More settings, then try again."
		case opTakeoverReviewAgain:
			sentence += cable + "Unplug this router's internet cable and reload the page. Then, on Your network, " +
				"choose another range, such as 192.168.89.0/24, under More settings, and press Continue."
		case opRepin:
			sentence += "Check that it is switched on and connected, then try again."
		default:
			sentence += cable + "Unplug this router's internet cable and try again."
		}
	case routeros.ClassifySSHError(err) == routeros.SSHFailureUnreachable:
		router := "the router"
		if addr := dialedAddress(err); addr != "" {
			router = "a router at " + addr
		}
		status, code = http.StatusBadGateway, "unreachable"
		sentence = "Amberwall could not reach " + router + ". " +
			"Check the address, and that the router is switched on and connected."
	case errors.As(err, &tooOld):
		status, code, sentence = http.StatusConflict, "routeros-too-old", tooOld.Error()
	case errors.Is(err, ErrConnectREST):
		status, code, sentence = http.StatusBadGateway, "rest", connectRESTMessage
	default:
		status, code, sentence = http.StatusBadGateway, "router", routerFailedMessage
		if op == opTakeoverReview || op == opTakeoverReviewAgain {
			sentence = reviewFailedMessage
		}
	}
	slog.Warn("a router operation failed", "op", op, "code", code, "detail", detail)
	return status, code, sentence, detail
}

// dialedAddress is the address the failed connection went to, from err's
// *net.OpError, without its port. It is "" when err carries none.
func dialedAddress(err error) string {
	var opErr *net.OpError
	if !errors.As(err, &opErr) || opErr.Addr == nil {
		return ""
	}
	// A dial's address is host:port. SplitHostPort answers "" for any other.
	host, _, _ := net.SplitHostPort(opErr.Addr.String())
	return host
}

// ConnectRESTError wraps err in ErrConnectREST, for the bootstrap's web
// service, fingerprint and certificate failures (launch-safety spec T8). It
// keeps err's words, which routerFailure's detail shows, and drops err's
// chain. A web service that refused the connection, or never answered, fails
// with a network error, and routerFailure checks those rows before
// ErrConnectREST's: with the chain kept, a refused web service would read as
// an SSH service switched off, when the secure shell is what worked.
func ConnectRESTError(err error) error {
	return fmt.Errorf("%w: %v", ErrConnectREST, err)
}
