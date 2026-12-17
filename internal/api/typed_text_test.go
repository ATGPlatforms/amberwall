package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/store"
)

// typedHidden is the every-string rule's sentence (spec §2.3) after the
// thing's name, as intent.Check words it.
const typedHidden = " has a hidden character in it, such as a tab or a line break: type it again without one."

// typedFixture is what each row's store holds: a device named Old TV, a
// device with a hostname and no name of its own, and a group named Kids.
type typedFixture struct {
	tv, unnamed store.Device
	kids        store.Group
}

// typedStore is everything a Devices or Groups write can store: every device,
// every group, and how long the audit log is.
type typedStore struct {
	Devices []store.Device
	Groups  []store.Group
	Audit   int
}

func typedStoreOf(t *testing.T, st *store.Store) typedStore {
	t.Helper()
	ctx := context.Background()
	devices, err := st.Devices.List(ctx, store.DeviceFilter{IncludeMerged: true})
	if err != nil {
		t.Fatal(err)
	}
	groups, err := st.Groups.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	audit, err := st.Audit.List(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	return typedStore{Devices: devices, Groups: groups, Audit: len(audit)}
}

// TestTheDevicesAndGroupsScreensRefuseAHiddenCharacter is spec §2.3's
// every-string rule where a name or a note is typed. A promote copies a
// device's name and note, and a group's name, into the document, so a hidden
// character in one would otherwise be refused by a later save that never
// touched it: a pause, the Bedtime card, a rule. Each is refused here, with
// the sentence intent.Check gives it in the document, in the refusal every
// refused write answers, and nothing is stored: not the value, not a field
// sent beside it, not an audit line. A row per field for a tab, a line break
// and a C1 character. Text that is not UTF-8 cannot arrive here:
// encoding/json hands the handler U+FFFD in its place. No route sets a
// device's icon, and a group's never reaches the document, so neither is
// checked.
func TestTheDevicesAndGroupsScreensRefuseAHiddenCharacter(t *testing.T) {
	ctx := context.Background()
	const (
		tvName   = "The name of the device 'Old TV'" + typedHidden
		tvNote   = "The note on 'Old TV'" + typedHidden
		kidsName = "The name of the group 'Kids'" + typedHidden
	)
	tv := func(f typedFixture) string { return fmt.Sprintf("/api/v1/devices/%d", f.tv.ID) }
	unnamed := func(f typedFixture) string { return fmt.Sprintf("/api/v1/devices/%d", f.unnamed.ID) }
	groups := func(typedFixture) string { return "/api/v1/groups" }
	kids := func(f typedFixture) string { return fmt.Sprintf("/api/v1/groups/%d", f.kids.ID) }
	for _, tc := range []struct {
		name, method string
		url          func(typedFixture) string
		body         string // %s is the typed value, as JSON writes it
		value        string
		path, want   string
	}{
		// A device's new name, sent with a note that is fine.
		{"a tab in a device's name", "PATCH", tv, `{"name":%s,"notes":"moved to the loft"}`,
			"Living room\tTV", "name", tvName},
		{"a line break in a device's name", "PATCH", tv, `{"name":%s,"notes":"moved to the loft"}`,
			"Living room TV\n", "name", tvName},
		{"a C1 character in a device's name", "PATCH", tv, `{"name":%s,"notes":"moved to the loft"}`,
			"Living room TV\u0085", "name", tvName},
		// A device's note, sent with a name that is fine.
		{"a tab in a device's note", "PATCH", tv, `{"name":"Living room TV","notes":%s}`,
			"moved to the\tloft", "notes", tvNote},
		{"a line break in a device's note", "PATCH", tv, `{"name":"Living room TV","notes":%s}`,
			"moved to the loft\nin May", "notes", tvNote},
		{"a C1 character in a device's note", "PATCH", tv, `{"name":"Living room TV","notes":%s}`,
			"moved to the loft\u0085", "notes", tvNote},
		// The device is named as its page names it: its own name, else its
		// hostname, else its hardware address.
		{"a device with no name of its own is called what its page calls it", "PATCH", unnamed, `{"name":%s}`,
			"Ella's\ttablet", "name", "The name of the device 'ellas-tablet'" + typedHidden},
		// A new group is named as it was typed, without the character.
		{"a tab in a new group's name", "POST", groups, `{"name":%s,"icon":"book"}`,
			"Homework\tclub", "name", "The name of the group 'Homeworkclub'" + typedHidden},
		{"a line break in a new group's name", "POST", groups, `{"name":%s,"icon":"book"}`,
			"Homework club\n", "name", "The name of the group 'Homework club'" + typedHidden},
		{"a C1 character in a new group's name", "POST", groups, `{"name":%s,"icon":"book"}`,
			"Homework club\u0085", "name", "The name of the group 'Homework club'" + typedHidden},
		// A group's new name, sent with a new icon. The group is named as it
		// is now.
		{"a tab in a group's new name", "PATCH", kids, `{"name":%s,"icon":"star"}`,
			"Kids and\tteens", "name", kidsName},
		{"a line break in a group's new name", "PATCH", kids, `{"name":%s,"icon":"star"}`,
			"Kids and teens\n", "name", kidsName},
		{"a C1 character in a group's new name", "PATCH", kids, `{"name":%s,"icon":"star"}`,
			"Kids and teens\u0085", "name", kidsName},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, c, st := testServer(t)
			setupAndLogin(t, c, ts.URL)
			f := typedFixture{
				tv:      seedDevice(t, st, "AA:BB:CC:DD:EE:10", "tv-host", true),
				unnamed: seedDevice(t, st, "AA:BB:CC:DD:EE:11", "ellas-tablet", true),
			}
			if err := st.Devices.Rename(ctx, f.tv.ID, "Old TV"); err != nil {
				t.Fatal(err)
			}
			var err error
			if f.kids, err = st.Groups.Create(ctx, "Kids", "kids"); err != nil {
				t.Fatal(err)
			}
			before := typedStoreOf(t, st)
			value, err := json.Marshal(tc.value)
			if err != nil {
				t.Fatal(err)
			}
			resp, out := doJSON(t, c, tc.method, ts.URL+tc.url(f), fmt.Sprintf(tc.body, value))
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", resp.StatusCode)
			}
			want := map[string]any{"error": tc.want,
				"problems": []any{map[string]any{"path": tc.path, "message": tc.want}}}
			if !reflect.DeepEqual(out, want) {
				t.Errorf("body = %v, want %v", out, want)
			}
			if after := typedStoreOf(t, st); !reflect.DeepEqual(after, before) {
				t.Errorf("a refused write stored something:\n got %+v\nwant %+v", after, before)
			}
		})
	}
}
