package render

import (
	"os"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/google/go-cmp/cmp"
)

// testParams carries a real cache size. The resolver addresses are gone: the
// list sync owns those rows now (spec §5, §6), and the renderer emits none.
// 23289 KiB is what feeds.CacheKiB reports for HaGeZi Light's own 79 491
// names, so the number in the goldens is one a household could really have.
var testParams = Params{HostIP: "192.168.88.10", SyslogPort: 514,
	AmberwallPassword: "aw-test-password", AdminPassword: "admin-test-password",
	DNSCacheKiB: 23289}

func loadDoc(t *testing.T, name string) *intent.Document {
	t.Helper()
	data, err := os.ReadFile("../intent/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := intent.Load(data)
	if err != nil {
		t.Fatal(err)
	}
	if p := intent.Validate(doc); len(p) != 0 {
		t.Fatalf("fixture invalid: %v", p)
	}
	return doc
}

func fixtureBuilder(t *testing.T) *builder {
	t.Helper()
	return newBuilder(loadDoc(t, "hap-ax3-home.yaml"), testParams)
}

func assertLines(t *testing.T, b *builder, want []string) {
	t.Helper()
	if diff := cmp.Diff(want, b.set.Lines()); diff != "" {
		t.Errorf("lines mismatch (-want +got):\n%s", diff)
	}
}
