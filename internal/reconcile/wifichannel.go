package reconcile

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/render"
)

// inlineChannel reports the channel values row prints that differ from the
// channel profile its configuration names. The printed values alone cannot
// tell a radio's own setting from its profile's: RouterOS reports the
// profile's values on the radio too. Equal values are not drift. A radio set
// to its profile's own value is harmless until the profile changes; then it
// differs and shows.
//
// It returns nil when the radio names a channel profile itself, when its
// configuration row is missing or names no channel, or when that channel
// profile is missing. It also returns nil when every printed value equals its
// profile's.
//
// Live.Hash includes what this returns for each radio, so a channel set by
// hand on a radio between a review and its apply makes the apply refuse as out
// of date (the review of #17, C3). An inline value that appears after the
// apply's own read is the next drift check's.
func inlineChannel(live Live, row Row) map[string]string {
	if row.Profiles["channel"] != "" {
		return nil
	}
	cfg, ok := wifiRowNamed(live, "/interface/wifi/configuration", row.Props["configuration"])
	if !ok {
		return nil
	}
	channel, ok := wifiRowNamed(live, "/interface/wifi/channel", cfg.Props["channel"])
	if !ok {
		return nil
	}
	var out map[string]string
	for key, printed := range row.Inherited {
		prop := strings.TrimPrefix(key, "channel.")
		if printed == channel.Props[prop] {
			continue
		}
		if out == nil {
			out = make(map[string]string)
		}
		out[key] = printed
	}
	return out
}

// isRadioRow reports whether ref names a managed physical radio in menu m.
func isRadioRow(m render.Menu, ref Ref) bool {
	return m.Script == "/interface/wifi" && strings.HasPrefix(awKey(ref), "wifi:radio:")
}

func wifiRowNamed(live Live, menu, name string) (Row, bool) {
	if name == "" {
		return Row{}, false
	}
	st, ok := live.Menu(menu)
	if !ok {
		return Row{}, false
	}
	for _, row := range st.Rows {
		if row.Props["name"] == name {
			return row, true
		}
	}
	return Row{}, false
}

// radioFingerprint is the stable identity of a radio row whose own channel
// values differ from its profile's. With no inline values it is exactly
// Fingerprint(m, props). Otherwise it is the hex SHA-256 of Fingerprint(m,
// props) followed by one k=v line per inline key, in sorted key order.
func radioFingerprint(m render.Menu, props, inline map[string]string) string {
	base := Fingerprint(m, props)
	if len(inline) == 0 {
		return base
	}
	keys := make([]string, 0, len(inline))
	for k := range inline {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	h.Write([]byte(base))
	for _, k := range keys {
		fmt.Fprintf(h, "%s=%s\n", k, inline[k])
	}
	return hex.EncodeToString(h.Sum(nil))
}
