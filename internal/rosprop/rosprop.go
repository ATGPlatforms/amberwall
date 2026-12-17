// Package rosprop holds the one value render and routeros must agree on without
// importing each other: the marker for a RouterOS property that must not be set
// (M5b spec §3.2).
package rosprop

import "strings"

// NotSet is a property value meaning "this property must not be set". It
// contains a control character, so it equals no RouterOS value and nothing a
// household can type (M5c refuses control characters in the intent outright).
const NotSet = "\x1faw:not-set"

// UnsetKey is the REST body key that clears prop inside a PATCH: {"!prop": ""}.
func UnsetKey(prop string) string { return "!" + prop }

// HasMarker reports whether s carries the marker anywhere, not only as all of it.
func HasMarker(s string) bool { return strings.Contains(s, NotSet) }
