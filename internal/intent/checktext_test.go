package intent

import (
	"reflect"
	"testing"
)

// TestCheckTextIsWhatCheckFindsThere: CheckText on a value that is not in a
// document yet is the problem Check finds once the value is there, path,
// rule, sentence and value alike, so a screen that refuses a value where it
// is typed says what a later save would say. A row for each place the Devices
// and Groups screens ask about, one for each of the rule's two sentences, and
// one for a value with nothing wrong in it.
func TestCheckTextIsWhatCheckFindsThere(t *testing.T) {
	for _, tc := range []struct {
		name, path, pattern, entry, value string
		put                               func(d *Document, s string)
	}{
		{"a tab in a device's name", "devices[old-tv].name", "devices[].name", "Old\tTV", "Old\tTV",
			func(d *Document, s string) { d.Devices[1].Name = s }},
		{"a line break in a device's note", "devices[old-tv].notes", "devices[].notes", "Old TV",
			"moved to the loft\nin May", func(d *Document, s string) { d.Devices[1].Notes = s }},
		{"a C1 character in a group's name", "groups[kids].name", "groups[].name", "Kids\u0085", "Kids\u0085",
			func(d *Document, s string) { d.Groups[0].Name = s }},
		{"a group name that is not UTF-8", "groups[kids].name", "groups[].name", "Kids\xff", "Kids\xff",
			func(d *Document, s string) { d.Groups[0].Name = s }},
		{"a name with nothing wrong in it", "groups[kids].name", "groups[].name", "Kids and teens",
			"Kids and teens", func(d *Document, s string) { d.Groups[0].Name = s }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := loadFixture(t)
			tc.put(d, tc.value)
			want := Check(d)
			got := CheckText(tc.path, tc.pattern, tc.entry, tc.value)
			if len(got)+len(want) > 0 && !reflect.DeepEqual(got, want) {
				t.Errorf("CheckText found %d, Check found %d:%s\nwant:%s",
					len(got), len(want), describeQuoted(got), describeQuoted(want))
			}
		})
	}
}
