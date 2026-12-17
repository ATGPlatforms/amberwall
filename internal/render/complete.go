package render

import (
	"errors"
	"fmt"

	"github.com/ATGPlatforms/amberwall/internal/rosprop"
)

// NotSet is a property value meaning "this property must not be set" (spec
// §3.2). A set sends it as "!prop" inside the same PATCH; an add and the
// take-over script leave it out. It is valid only on a property its menu lists
// in Unsettable, and Render refuses it anywhere else.
const NotSet = rosprop.NotSet

// ErrMisplacedNotSet is Render's refusal of a marker where no clearing form has
// been proven: on a property not in its menu's Unsettable, on a menu Amberwall
// does not manage, or hidden inside a longer value, a key or a raw line.
var ErrMisplacedNotSet = errors.New("render: not set on a property with no proven way to clear it")

// checkMarkers refuses a set that carries the marker anywhere but a whole
// value of an Unsettable property on a managed menu. The error names the
// menu, the property and the key, never the value.
func checkMarkers(set *ResourceSet) error {
	for _, o := range set.Objects {
		if o.Op == "raw" {
			if rosprop.HasMarker(o.Raw) {
				return fmt.Errorf("%w: a raw line", ErrMisplacedNotSet)
			}
			continue
		}
		m, managed := MenuFor(o.Menu)
		for k, v := range o.Props {
			if rosprop.HasMarker(k) {
				return fmt.Errorf("%w: %s key %q", ErrMisplacedNotSet, o.Menu, k)
			}
			if !rosprop.HasMarker(v) {
				continue
			}
			if v != NotSet || !managed || !m.IsUnsettable(k) {
				return fmt.Errorf("%w: %s %s (aw:%s)", ErrMisplacedNotSet, o.Menu, k, o.Key)
			}
		}
	}
	return nil
}

// ErrOpenWifi is Render's refusal of a set that would put a Wi-Fi network on
// the air open, so anyone nearby could join it.
var ErrOpenWifi = errors.New("render: a Wi-Fi network with no password")

// checkWifiSecurity refuses a set that would put a Wi-Fi network on the air
// open: a security profile with no authentication-types or no passphrase, or
// a switched-on /interface/wifi row (disabled is anything but yes) whose
// configuration names no security profile, or isn't in the set at all. The
// idle configuration names none, which is safe only because the radio that
// carries it is always switched off. The error names the menu, the property
// or the configuration, and the key, never a value.
func checkWifiSecurity(set *ResourceSet) error {
	configurations := map[string]Object{}
	for _, o := range set.Objects {
		switch o.Menu {
		case "/interface/wifi/security":
			for _, k := range []string{"authentication-types", "passphrase"} {
				if o.Props[k] == "" {
					return fmt.Errorf("%w: %s %s (aw:%s)", ErrOpenWifi, o.Menu, k, o.Key)
				}
			}
		case "/interface/wifi/configuration":
			configurations[o.Props["name"]] = o
		}
	}
	for _, o := range set.Objects {
		if o.Menu != "/interface/wifi" || o.Props["disabled"] == "yes" {
			continue
		}
		if c, ok := configurations[o.Props["configuration"]]; !ok || c.Props["security"] == "" {
			return fmt.Errorf("%w: %s (aw:%s) carries %s", ErrOpenWifi, o.Menu, o.Key, o.Props["configuration"])
		}
	}
	return nil
}
