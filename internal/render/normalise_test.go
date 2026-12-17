package render

import (
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/google/go-cmp/cmp"
)

// TestAStoredShapeStillRendersOnceNormalised pins spec §2.2 against the
// renderer. A stored document that holds a value Load now normalises still
// loads, validates and renders, and it renders exactly as it did when it was
// stored, except for the properties its row names. No channel and no power
// were automatic already. A fractional power now renders as RouterOS stores
// it, which M5b's leftovers pass may show once as unfinished changes (spec §9
// R2). A task that normalises something more adds its row.
func TestAStoredShapeStillRendersOnceNormalised(t *testing.T) {
	for _, c := range []struct {
		name  string
		store func(d *intent.Document)
		moves map[[2]string]string // {row key, property} → what it renders as once normalised
	}{
		{"no channel on the 2.4 GHz radio", editRadio("2g", func(r *intent.Radio) { r.Channel = "" }), nil},
		{"no channel on the 5 GHz radio", editRadio("5g", func(r *intent.Radio) { r.Channel = "" }), nil},
		{"no power on the 5 GHz radio", editRadio("5g", func(r *intent.Radio) { r.TxPower = "" }), nil},
		{"a fractional power", editRadio("5g", func(r *intent.Radio) { r.TxPower = "17.5" }), map[[2]string]string{
			{"wifi:cfg:home:5g", "tx-power"}:  "17",
			{"wifi:cfg:guest:5g", "tx-power"}: "17",
		}},
		// The case fix. A country the renderer now reads as the UK's keeps a
		// 5 GHz radio left to choose off the UK's low-power band again.
		{"a country in lower case", inCountry("united kingdom"), map[[2]string]string{
			{"wifi:cfg:home:2g", "country"}:  "United Kingdom",
			{"wifi:cfg:home:5g", "country"}:  "United Kingdom",
			{"wifi:cfg:guest:2g", "country"}: "United Kingdom",
			{"wifi:cfg:guest:5g", "country"}: "United Kingdom",
			{"wifi:ch:5g", "frequency"}:      auto5GHz("United Kingdom"),
		}},
		{"a time zone in lower case", func(d *intent.Document) { d.Router.Timezone = "europe/london" }, map[[2]string]string{
			{"", "time-zone-name"}: "Europe/London",
		}},
		// A rule's website renders as the name its lookup row asks for. A
		// website that is a dot alone is left as it is: emptied, it would be
		// Validate's problem, and the document would stop rendering.
		{"a rule's website in capitals with a dot at its end", func(d *intent.Document) { d.Rules[0].Target.Value = "TikTok.COM." }, map[[2]string]string{
			{"rule:no-tiktok-kids:dns", "name"}: "tiktok.com",
		}},
		{"a rule's website that is a dot alone", func(d *intent.Document) { d.Rules[0].Target.Value = "." }, nil},
		{"a lease time RouterOS keeps in another form", func(d *intent.Document) { d.Networks[0].DHCP.LeaseTime = "24h" }, map[[2]string]string{
			{"net:main:dhcp", "lease-time"}: "1d",
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			stored := loadDoc(t, "hap-ax3-home.yaml")
			c.store(stored)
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
				t.Fatalf("normalised, the document no longer validates: %v", problems)
			}
			now, err := Render(doc, testParams)
			if err != nil {
				t.Fatalf("normalised, the document no longer renders: %v", err)
			}
			want := make([]Object, len(was.Objects))
			moved := 0
			for i, o := range was.Objects {
				o.Props = maps.Clone(o.Props)
				for prop, v := range o.Props {
					if m, ok := c.moves[[2]string{o.Key, prop}]; ok {
						if v == m {
							t.Errorf("%s %s already rendered %q before Load normalised it: the row proves nothing", o.Key, prop, v)
						}
						o.Props[prop] = m
						moved++
					}
				}
				want[i] = o
			}
			if moved != len(c.moves) {
				t.Errorf("%d of the row's %d properties were rendered at all", moved, len(c.moves))
			}
			if diff := cmp.Diff(want, now.Objects); diff != "" {
				t.Errorf("normalising moved the render (-want +got):\n%s", diff)
			}
		})
	}
}

// TestEveryCommittedFixtureIsItsOwnNormalisation: Load normalises, so every
// document this repository ships is, once loaded, its own normalisation (spec
// §2.2, §6.2). A task that adds a step to Normalise is held to it here, over
// every fixture, without a line of its own.
func TestEveryCommittedFixtureIsItsOwnNormalisation(t *testing.T) {
	intentFixtures, err := filepath.Glob("../intent/testdata/*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	webFixtures, err := filepath.Glob("../../web/src/testdata/*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	visited := map[string]bool{}
	for _, path := range append(intentFixtures, webFixtures...) {
		name := strings.TrimSuffix(filepath.Base(path), ".yaml")
		visited[name] = true
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			doc, err := intent.Load(data)
			if err != nil {
				t.Fatal(err)
			}
			once, err := doc.CanonicalJSON()
			if err != nil {
				t.Fatal(err)
			}
			intent.Normalise(doc)
			twice, err := doc.CanonicalJSON()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(once, twice) {
				t.Errorf("normalising the loaded document again changed it:\n%s\nloaded, it was\n%s", twice, once)
			}
		})
	}
	for _, name := range []string{"hap-ax3-home", "rb5009-home", "chr-ci", "defaults-hap-ax3"} {
		if !visited[name] {
			t.Errorf("the walk never reached %s.yaml", name)
		}
	}
}
