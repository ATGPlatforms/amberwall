package intent

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode"
)

// fillStrings is the test's own walk, written apart from the one it checks.
// It gives every list one entry and every map one key, sets every string it
// reaches to a text of its own that carries a control character, and records
// each text with the pattern it sits at: its path with every entry written
// [], a map's keys at the map's own pattern, and the times under a day at the
// day.
func fillStrings(rv reflect.Value, pattern string, placed map[string]string) {
	text := func(pattern string) string {
		s := fmt.Sprintf("\x01%d", len(placed))
		placed[s] = pattern
		return s
	}
	switch rv.Kind() {
	case reflect.String:
		rv.SetString(text(pattern))
	case reflect.Pointer:
		rv.Set(reflect.New(rv.Type().Elem()))
		fillStrings(rv.Elem(), pattern, placed)
	case reflect.Struct:
		for i := range rv.NumField() {
			name, _, _ := strings.Cut(rv.Type().Field(i).Tag.Get("json"), ",")
			if pattern != "" {
				name = pattern + "." + name
			}
			fillStrings(rv.Field(i), name, placed)
		}
	case reflect.Slice:
		rv.Set(reflect.MakeSlice(rv.Type(), 1, 1))
		fillStrings(rv.Index(0), pattern+"[]", placed)
	case reflect.Map:
		key := text(pattern)
		el := reflect.New(rv.Type().Elem()).Elem()
		if el.Kind() == reflect.Slice {
			el.Set(reflect.MakeSlice(el.Type(), 1, 1))
			el.Index(0).SetString(text(pattern + "[]"))
		} else {
			fillStrings(el, pattern+"[]", placed)
		}
		rv.Set(reflect.MakeMap(rv.Type()))
		rv.SetMapIndex(reflect.ValueOf(key), el)
	}
}

// TestTheStringWalkReachesEveryString is the floor under the every-string
// rule (spec §6.2): a document with a control character in every string it
// can hold — every field, every list, every map key — draws exactly one
// problem for each, under a key-based path, in a sentence that names the
// thing the household's way. A field added later is filled and walked
// without a line here; this test then asks for its noun, and holds the noun
// to the house style.
func TestTheStringWalkReachesEveryString(t *testing.T) {
	var d Document
	placed := map[string]string{} // text → the pattern it sits at
	fillStrings(reflect.ValueOf(&d).Elem(), "", placed)
	// 77 strings at this task: one per string field, list of strings and map
	// key. A filler that stopped short would let a walk that stops short pass.
	if len(placed) < 77 {
		t.Fatalf("the filler placed %d strings, want at least 77", len(placed))
	}
	reported := map[string]int{}
	for _, p := range Check(&d) {
		if p.Rule != "text-control" {
			continue
		}
		reported[p.value]++
		if strings.Contains(p.Path, "[#") || indexPath.MatchString(p.Path) {
			t.Errorf("%q: the walk names a list entry by its position", p.Path)
		}
		if strings.IndexFunc(p.Message, control) >= 0 {
			t.Errorf("%q: the sentence carries the character it refuses: %q", p.Path, p.Message)
		}
		// Every noun, in the house style TestValidateRejects holds Validate's
		// sentences to.
		for _, bad := range []string{"%!", `"`, "VPN", "WireGuard", "wireguard", "RouterOS"} {
			if strings.Contains(p.Message, bad) {
				t.Errorf("%q: %q carries %q", p.Path, p.Message, bad)
			}
		}
		// The words before the entry's name, which the test cannot know.
		lead, _, _ := strings.Cut(textNouns[placed[p.value]], "%s")
		if !strings.HasPrefix(p.Message, strings.TrimSuffix(lead, "'")) {
			t.Errorf("%q: %q does not start with the noun for %s", p.Path, p.Message, placed[p.value])
		}
	}
	for _, s := range slices.Sorted(maps.Keys(placed)) {
		if reported[s] != 1 {
			t.Errorf("%s: the walk reported the string placed there %d times, want once", placed[s], reported[s])
		}
	}
	patterns := map[string]bool{}
	for _, pattern := range placed {
		patterns[pattern] = true
	}
	for _, pattern := range slices.Sorted(maps.Keys(patterns)) {
		if _, ok := textNouns[pattern]; !ok {
			t.Errorf("%s has no noun in textNouns", pattern)
		}
	}
	for _, pattern := range slices.Sorted(maps.Keys(textNouns)) {
		if !patterns[pattern] {
			t.Errorf("textNouns names %s, which the document does not have", pattern)
		}
	}
}

// TestTheWalkReadsAMapInOrder: reflection hands a map's keys over in no
// order, so the walk sorts them, as Validate does, and the same document names
// its problems in the same order every time. Two radios in no order come out
// in this one 7 times in 8, so the test asks 200 times.
func TestTheWalkReadsAMapInOrder(t *testing.T) {
	d := loadFixture(t)
	for band, r := range d.Wifi.Radios {
		r.Country = "Ireland\t"
		d.Wifi.Radios[band] = r
	}
	want := []string{"wifi.radios[2g].country", "wifi.radios[5g].country"}
	for range 200 {
		var got []string
		for _, p := range Check(d) {
			if p.Rule == "text-control" {
				got = append(got, p.Path)
			}
		}
		if !slices.Equal(got, want) {
			t.Fatalf("Check = %q, want %q", got, want)
		}
	}
}

// TestControlIsC0DELAndC1 pins the every-string rule's three terms at their
// edges, and against the standard library's reading of a control character
// over every rune there is. A line separator or a zero-width space is not
// one: the spec names C0, DEL and C1.
func TestControlIsC0DELAndC1(t *testing.T) {
	for _, c := range []struct {
		r    rune
		want bool
	}{
		{0x00, true}, {'\t', true}, {'\n', true}, {0x1f, true}, {' ', false},
		{'~', false}, {0x7f, true},
		{0x80, true}, {0x85, true}, {0x9f, true}, {0xa0, false},
		{'é', false}, {0x200b, false}, {0x2028, false},
	} {
		if got := control(c.r); got != c.want {
			t.Errorf("control(%U) = %v, want %v", c.r, got, c.want)
		}
	}
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if control(r) != unicode.IsControl(r) {
			t.Fatalf("control(%U) = %v, but unicode.IsControl says %v", r, control(r), unicode.IsControl(r))
		}
	}
}

// TestATextProblemsSecretIsComparedButNeverShown pins spec §2.1 ⚑7 for the
// every-string rule: the value a problem carries is the whole secret, so a
// changed secret is a new problem, and no text shows it — not the sentence,
// not String, not a fmt verb, not JSON — whole, in pieces, or with its hidden
// character taken out.
func TestATextProblemsSecretIsComparedButNeverShown(t *testing.T) {
	d := loadFixture(t)
	d.Wifi.SSIDs[0].Passphrase = "s3cr3t\tpa55"
	d.WAN.Type, d.WAN.PPPoE = "pppoe", &PPPoE{Username: "user@isp", Password: "pr0v1d3r\npw"}
	d.VPN.WireGuard.PrivateKey = "c2VjcmV0\x7fLWtleQ=="
	secrets := map[string]string{
		"wifi.ssids[home].passphrase": d.Wifi.SSIDs[0].Passphrase,
		"wan.pppoe.password":          d.WAN.PPPoE.Password,
		"vpn.wireguard.privateKey":    d.VPN.WireGuard.PrivateKey,
	}
	found := 0
	for _, p := range Check(d) {
		secret, ok := secrets[p.Path]
		if !ok || p.Rule != "text-control" {
			continue
		}
		found++
		if p.value != secret {
			t.Errorf("%s: value = %q, want the whole secret %q", p.Path, p.value, secret)
		}
		js, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		pieces := append(strings.FieldsFunc(secret, control), secret, readable(secret))
		for _, shown := range []string{p.String(), p.Message, fmt.Sprintf("%v", p), fmt.Sprintf("%+v", p),
			fmt.Sprintf("%#v", p), fmt.Sprint([]Problem{p}), string(js)} {
			for _, piece := range pieces {
				if strings.Contains(shown, piece) {
					t.Errorf("%s: %q shows in %q", p.Path, piece, shown)
				}
			}
		}
	}
	if found != len(secrets) {
		t.Fatalf("found %d text problems on the secrets, want %d; Check raised:%s", found, len(secrets), describeQuoted(Check(d)))
	}
}
