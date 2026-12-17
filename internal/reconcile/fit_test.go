package reconcile

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// anotherRouterIntent is the ax3 fixture's YAML with another router's part:
// a sixth port and the 5 GHz radio on wifi3.
func anotherRouterIntent(t *testing.T) string {
	t.Helper()
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.Router.Hardware.Ports = append(doc.Router.Hardware.Ports, "ether6")
	doc.Router.Hardware.Radios["5g"] = intent.HardwareRadio{Interface: "wifi3", Band: "5ghz-ax"}
	raw, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// TestAnImportRefusesAnotherRoutersHardware: the draft import starts from the
// document Amberwall holds, and fits what it is given against that document's
// part — the fit's problem first (Any MikroTik spec D1's doors table).
func TestAnImportRefusesAnotherRoutersHardware(t *testing.T) {
	ctx := context.Background()
	m, _ := testManager(t, fakeFromDoc(t, loadDoc(t, "hap-ax3-home.yaml")))
	if _, err := m.Adopt(ctx, "ajay", adoptRequest(t, "hap-ax3-home.yaml")); err != nil {
		t.Fatal(err)
	}
	_, err := m.PutDraft(ctx, "ajay", anotherRouterIntent(t))
	if err == nil {
		t.Fatal("an import for another router must be refused")
	}
	if !strings.Contains(err.Error(), "The hardware lines in these settings are for another router") {
		t.Fatalf("err = %v, want the hardware refusal first", err)
	}
}

// TestAnImportWithNothingToStartFromStandsOnItsOwnPart: with no document to
// fit against, the import's own part stands, and a document without one is
// Validate's to refuse.
func TestAnImportWithNothingToStartFromStandsOnItsOwnPart(t *testing.T) {
	ctx := context.Background()
	m, _ := testManager(t, routeros.NewFake())
	own := loadDoc(t, "hap-ax3-home.yaml")
	raw, err := own.YAML()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PutDraft(ctx, "ajay", string(raw)); err != nil {
		t.Fatalf("a document with its own part must import: %v", err)
	}
	// The first import parks a draft; without discarding it, importStart
	// would fit the second import against it instead of leaving it to
	// Validate.
	if err := m.DeleteDraft(ctx); err != nil {
		t.Fatal(err)
	}
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.Router.Hardware = intent.Hardware{}
	raw, err = doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.PutDraft(ctx, "ajay", string(raw))
	if err == nil || !strings.Contains(err.Error(), "don't say which ports") {
		t.Fatalf("err = %v, want Validate's hardware refusal", err)
	}
}

// TestAdoptFitsTheDocumentToTheRouterItReads: Adopt builds its part from the
// router's own REST answer, adopts the router's board when the shape matches,
// and refuses another router's otherwise — the fit's problem first.
func TestAdoptFitsTheDocumentToTheRouterItReads(t *testing.T) {
	ctx := context.Background()
	fake := fakeFromDoc(t, loadDoc(t, "hap-ax3-home.yaml"))
	// The router renames its first port; default-name carries the truth, so
	// the part the adoption builds still names ether1 (FromFacts names every
	// Ethernet port by its default name).
	for i, row := range fake.Tables["interface"] {
		if row["name"] == "ether1" {
			row["name"] = "wan"
			fake.Tables["interface"][i] = row
		}
	}
	m, st := testManager(t, fake)

	// Same shape, another board: accepted, and the router's board wins.
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.Router.Hardware.Board = "Some Other Board"
	raw, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	res, err := m.Adopt(ctx, "ajay", adoptRequestOf(t, string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if res.Board != "hAP ax^3" {
		t.Errorf("AdoptResult.Board = %q, want the router's own", res.Board)
	}
	cur, _, err := st.Versions.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	adopted, err := intent.Load(cur.Intent)
	if err != nil {
		t.Fatal(err)
	}
	if adopted.Router.Hardware.Board != "hAP ax^3" {
		t.Errorf("the adopted document's board = %q, want the router's", adopted.Router.Hardware.Board)
	}
	// The part the adoption built names every port the way the fit compares
	// them — by default name — so the renamed port is still this port: the
	// part names ether1, the port's default name, not the router's name for
	// it.
	if !slices.Contains(adopted.Router.Hardware.Ports, "ether1") ||
		slices.Contains(adopted.Router.Hardware.Ports, "wan") {
		t.Errorf("the adopted part's ports = %v, want ether1 (the default name), not wan", adopted.Router.Hardware.Ports)
	}
}

// TestAdoptRefusesAnotherRoutersHardware.
func TestAdoptRefusesAnotherRoutersHardware(t *testing.T) {
	ctx := context.Background()
	m, _ := testManager(t, fakeFromDoc(t, loadDoc(t, "hap-ax3-home.yaml")))
	_, err := m.Adopt(ctx, "ajay", adoptRequestOf(t, anotherRouterIntent(t)))
	if err == nil {
		t.Fatal("an adoption for another router must be refused")
	}
	if !strings.Contains(err.Error(), "The hardware lines in these settings are for another router") {
		t.Fatalf("err = %v, want the hardware refusal first", err)
	}
}
