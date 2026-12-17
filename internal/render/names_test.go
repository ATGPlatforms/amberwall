package render

import (
	"slices"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/google/go-cmp/cmp"
)

// TestALocalNameLoadsLowerCasedAndRendersUnderItsNewKey is spec §9 R2 for a
// local name, and Review Focus 1, at the renderer. A local record's key on
// the router is its name (dns.go), so a name Load makes small renders under
// a new key: the next apply removes the record and adds it again. Two names
// that differ only in case load as two records under one name, which still
// validate and render: both records, in their order, under the one key the
// name gives them. Nothing else in the render moves.
func TestALocalNameLoadsLowerCasedAndRendersUnderItsNewKey(t *testing.T) {
	for _, c := range []struct {
		name     string
		records  []intent.LocalRecord
		was, now []string // the local records' rows: key, name and address
	}{
		{"a name in capitals", []intent.LocalRecord{{Name: "NAS.Home", Address: "192.168.88.10"}},
			[]string{"dns:local:NAS.Home NAS.Home 192.168.88.10"},
			[]string{"dns:local:nas.home nas.home 192.168.88.10"}},
		{"two names that differ only in case", []intent.LocalRecord{{Name: "NAS.home", Address: "192.168.88.10"}, {Name: "nas.home", Address: "192.168.88.11"}},
			[]string{"dns:local:NAS.home NAS.home 192.168.88.10", "dns:local:nas.home nas.home 192.168.88.11"},
			[]string{"dns:local:nas.home nas.home 192.168.88.10", "dns:local:nas.home nas.home 192.168.88.11"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			stored := loadDoc(t, "hap-ax3-home.yaml")
			stored.DNS.LocalRecords = c.records
			was, err := Render(stored, testParams)
			if err != nil {
				t.Fatalf("the stored document does not render as stored: %v", err)
			}
			data, err := stored.YAML()
			if err != nil {
				t.Fatal(err)
			}
			doc, err := intent.Load(data)
			if err != nil {
				t.Fatal(err)
			}
			if problems := intent.Validate(doc); len(problems) > 0 {
				t.Fatalf("loaded, the document no longer validates: %v", problems)
			}
			now, err := Render(doc, testParams)
			if err != nil {
				t.Fatalf("loaded, the document no longer renders: %v", err)
			}
			wasRows, wasRest := localRows(was)
			nowRows, nowRest := localRows(now)
			if !slices.Equal(wasRows, c.was) {
				t.Errorf("stored, the local records render as %q, want %q", wasRows, c.was)
			}
			if !slices.Equal(nowRows, c.now) {
				t.Errorf("loaded, the local records render as %q, want %q", nowRows, c.now)
			}
			if diff := cmp.Diff(wasRest, nowRest); diff != "" {
				t.Errorf("loading moved more than the local records (-stored +loaded):\n%s", diff)
			}
		})
	}
}

// localRows splits a render into its local records' rows, each as its key,
// its name and its address, and every other object.
func localRows(set *ResourceSet) (rows []string, rest []Object) {
	for _, o := range set.Objects {
		if strings.HasPrefix(o.Key, "dns:local:") {
			rows = append(rows, o.Key+" "+o.Props["name"]+" "+o.Props["address"])
			continue
		}
		rest = append(rest, o)
	}
	return rows, rest
}
