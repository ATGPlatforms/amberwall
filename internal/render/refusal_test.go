package render

import (
	"errors"
	"slices"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

// TestRenderRefusesWithOneTypedError is spec §2.4 (N1): both of Render's
// refusals are one type, which the API answers 409 with a sentence rather
// than the raw 502 an unwrapped error got. A document that breaks the rules
// carries every problem; the marker carries ErrMisplacedNotSet. The text is
// unchanged, because `amberwalld render` prints it. TakeoverScript refuses
// the same way, being Render underneath.
func TestRenderRefusesWithOneTypedError(t *testing.T) {
	type result struct {
		name string
		err  error
	}
	renders := func(doc *intent.Document) []result {
		_, rerr := Render(doc, testParams)
		_, serr := TakeoverScript(doc, testParams)
		return []result{{"Render", rerr}, {"TakeoverScript", serr}}
	}
	t.Run("the rules", func(t *testing.T) {
		doc := loadDoc(t, "hap-ax3-home.yaml")
		doc.Router.Identity = ""
		doc.DNS.Upstream.Mode = ""
		for _, r := range renders(doc) {
			var u *UnrenderableError
			if !errors.As(r.err, &u) {
				t.Fatalf("%s: err = %v, want *UnrenderableError", r.name, r.err)
			}
			var paths []string
			for _, p := range u.Problems {
				paths = append(paths, p.Path)
			}
			if want := []string{"router.identity", "dns.upstream.mode"}; !slices.Equal(paths, want) {
				t.Errorf("%s: problems at %q, want every one: %q", r.name, paths, want)
			}
			if errors.Is(r.err, ErrMisplacedNotSet) {
				t.Errorf("%s: a document that breaks the rules reads as the marker: %v", r.name, r.err)
			}
			want := "intent: 2 problem(s): router.identity: The router needs a name.; " +
				"dns.upstream.mode: Lookups must be doh (encrypted) or plain, not ''."
			if r.err.Error() != want {
				t.Errorf("%s: text = %q, want %q", r.name, r.err, want)
			}
		}
	})
	t.Run("the marker", func(t *testing.T) {
		doc := loadDoc(t, "hap-ax3-home.yaml")
		doc.Router.Identity = NotSet
		for _, r := range renders(doc) {
			var u *UnrenderableError
			if !errors.As(r.err, &u) {
				t.Fatalf("%s: err = %v, want *UnrenderableError", r.name, r.err)
			}
			if len(u.Problems) != 0 {
				t.Errorf("%s: the marker carries problems %v", r.name, u.Problems)
			}
			if !errors.Is(r.err, ErrMisplacedNotSet) {
				t.Errorf("%s: err = %v, want it to wrap ErrMisplacedNotSet", r.name, r.err)
			}
			// The marker's own text, as `amberwalld render` has always
			// printed it.
			if inner := errors.Unwrap(r.err); inner == nil || r.err.Error() != inner.Error() {
				t.Errorf("%s: text = %q, want the marker's own", r.name, r.err)
			}
		}
	})
}
