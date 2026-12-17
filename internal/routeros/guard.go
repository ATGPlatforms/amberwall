package routeros

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/rosprop"
)

// ErrMarkerValue is returned, before anything is sent, when a write carries the
// not-set marker anywhere. Only reconcile's set path may turn the marker into
// an unset; a write that reaches here with it would store it on the router as
// a literal value.
var ErrMarkerValue = errors.New("routeros: a not-set marker reached a write")

// ErrUnsetKey is returned when a "!prop" key reaches anything but a set, or
// carries a value. RouterOS has no row to unset on in an add or a menu command.
var ErrUnsetKey = errors.New("routeros: an unset is only valid in a set, with an empty value")

// checkWrite refuses a write that would put the not-set marker on a router, or
// an unset where RouterOS has no row to unset it on (M5b spec §3.2). It names
// the path and the key, never the value: a value can be a secret.
func checkWrite(path string, props map[string]string, allowUnset bool) error {
	keys := make([]string, 0, len(props))
	for k := range props {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := props[k]
		if rosprop.HasMarker(k) || rosprop.HasMarker(v) {
			return fmt.Errorf("%w: %s %q", ErrMarkerValue, path, k)
		}
		if strings.HasPrefix(k, "!") && (!allowUnset || v != "") {
			return fmt.Errorf("%w: %s %q", ErrUnsetKey, path, k)
		}
	}
	return nil
}
