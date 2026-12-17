package render

import (
	"fmt"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

// UnrenderableError is Render's refusal of a document it cannot turn into a
// configuration: either the document breaks intent.Validate's rules, and
// Problems holds every one, or the rendered set carries the NotSet marker
// where no way to clear a property is proven, and Err wraps
// ErrMisplacedNotSet. The API answers it 409 with a sentence (spec §2.4, N1).
// Err wraps ErrOpenWifi instead when the rendered set would put a Wi-Fi
// network on the air open.
type UnrenderableError struct {
	Problems []intent.Problem
	Err      error
}

// Error keeps the text Render always gave, which `amberwalld render` prints.
func (e *UnrenderableError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	msgs := make([]string, len(e.Problems))
	for i, p := range e.Problems {
		msgs[i] = p.String()
	}
	return fmt.Sprintf("intent: %d problem(s): %s", len(e.Problems), strings.Join(msgs, "; "))
}

// Unwrap lets errors.Is find ErrMisplacedNotSet or ErrOpenWifi through the
// refusal.
func (e *UnrenderableError) Unwrap() error { return e.Err }

// Render validates the document and produces the complete resource set in
// lockout-safe order: master spec §6.2's, with its first three items in the
// order M5c spec §2.6 gives them.
func Render(doc *intent.Document, params Params) (*ResourceSet, error) {
	if problems := intent.Validate(doc); len(problems) > 0 {
		return nil, &UnrenderableError{Problems: problems}
	}
	b := newBuilder(doc, params)
	// The order is what makes a line the router refuses recoverable (M5c spec
	// §2.6). The router stops a take-over script at the first line it refuses,
	// and what ran before it is what the household is left with, so the
	// service user and its key come first, then the LAN core: a script that
	// stops anywhere after it leaves a router Amberwall can sign in to from the
	// LAN, and "Put back what you had" can reach it. Admin's password comes
	// straight after the key, so admin is without a password only while the
	// script adds the service user and its key, and the last line switches
	// admin off. The early guard comes
	// next (launch-safety spec T2): aw-mgmt, the input chain, the IPv6
	// firewall or, while IPv6 is off, IPv6 switched off, and the MAC and
	// discovery limits, so the router is guarded before the WAN brings its
	// internet side up. The set's content is unchanged by it; only the order
	// moved. The WAN comes next, then identity, clock, NTP and the
	// certificate, and the rest after them. REST applies follow the managed
	// catalogue's order instead (managed.go).
	b.serviceUser()
	b.adminPassword()
	b.lanCore()
	b.earlyGuard()
	b.wan()
	b.system()
	b.network()
	b.wifi()
	b.dns()
	b.firewall()
	b.vpn()
	b.bridgeVLANFiltering()
	b.hardening()
	b.adminDisable()
	if err := checkMarkers(b.set); err != nil {
		return nil, &UnrenderableError{Err: err}
	}
	if err := checkWifiSecurity(b.set); err != nil {
		return nil, &UnrenderableError{Err: err}
	}
	return b.set, nil
}

// Header is the comment block at the top of a rendered script.
func Header(doc *intent.Document) string {
	return fmt.Sprintf("amberwall take-over script\nboard: %s\nschema: %d\nmanaged by amberwall - do not edit by hand", doc.Router.Hardware.Board, doc.SchemaVersion)
}

// TakeoverScript renders the full .rsc used with /system/reset-configuration run-after-reset.
func TakeoverScript(doc *intent.Document, params Params) (string, error) {
	set, err := Render(doc, params)
	if err != nil {
		return "", err
	}
	return set.Script(Header(doc)), nil
}
