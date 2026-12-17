package rosprop

import (
	"strings"
	"testing"
	"unicode"
)

func TestNotSetContainsAControlCharacter(t *testing.T) {
	if !strings.ContainsFunc(NotSet, unicode.IsControl) {
		t.Fatalf("NotSet = %q carries no control character, so a household could type it", NotSet)
	}
}

func TestHasMarkerFindsTheMarkerInsideAValue(t *testing.T) {
	for _, s := range []string{NotSet, "x" + NotSet + "y"} {
		if !HasMarker(s) {
			t.Errorf("HasMarker(%q) = false, want true", s)
		}
	}
	if HasMarker("aw:not-set") {
		t.Error(`HasMarker("aw:not-set") = true: without its control character it is a value anyone can type`)
	}
}

func TestUnsetKey(t *testing.T) {
	if got := UnsetKey("time"); got != "!time" {
		t.Errorf(`UnsetKey("time") = %q, want "!time"`, got)
	}
}
