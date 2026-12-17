package intent

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"unicode/utf8"
)

// text is the every-string rule (spec §2.3): no string in the document may
// hold a control character, or bytes that are not UTF-8. No household types
// either, and the renderer's own marker for a cleared setting (render's
// NotSet) is made of one, so a document that carries it is refused here
// rather than sent to the router as a clear. The walk is reflection over the
// whole document: a field added later is checked without a line here, and
// TestTheStringWalkReachesEveryString asks for its noun.
func (v *validator) text(d *Document) {
	v.walkText(reflect.ValueOf(d).Elem(), "", "", "")
}

// walkText visits every string reachable from rv: every string field, every
// string in a list, and every map key and value. path is the key-based path,
// in Task 1's grammar (item builds its list entries). pattern is the same path
// with every entry written [], which is what textNouns is keyed by; a map's
// keys sit at the map's own pattern. entry is what the household calls the
// entry the string belongs to.
func (v *validator) walkText(rv reflect.Value, path, pattern, entry string) {
	switch rv.Kind() {
	case reflect.String:
		v.textValue(path, pattern, entry, rv.String())
	case reflect.Pointer:
		// A nil pointer's Elem is the zero Value, which no case takes.
		v.walkText(rv.Elem(), path, pattern, entry)
	case reflect.Struct:
		for i := range rv.NumField() {
			name, _, _ := strings.Cut(rv.Type().Field(i).Tag.Get("json"), ",")
			if path != "" {
				name = "." + name
			}
			v.walkText(rv.Field(i), path+name, pattern+name, entry)
		}
	case reflect.Slice:
		for i := range rv.Len() {
			id, label := entryOf(rv.Index(i), entry)
			v.walkText(rv.Index(i), item(path, id, i), pattern+"[]", label)
		}
	case reflect.Map:
		keys := rv.MapKeys()
		slices.SortFunc(keys, func(a, b reflect.Value) int { return strings.Compare(a.String(), b.String()) })
		for _, k := range keys {
			p := path + "[" + k.String() + "]"
			v.textValue(p, pattern, entry, k.String())
			el := rv.MapIndex(k)
			if el.Kind() == reflect.Slice {
				// The times under a day sit at the day, as Validate's do.
				for i := range el.Len() {
					v.textValue(p, pattern+"[]", entry, el.Index(i).String())
				}
				continue
			}
			v.walkText(el, p, pattern+"[]", mapEntry(pattern, k.String()))
		}
	}
}

// entryOf names one list entry for its path: by its key, else its name, else
// its domain, and a string in a list by its own text, as Validate's paths
// do. label is what the household calls the entry: its name, else its key or
// its domain. A string in a list keeps the label of the entry the list
// belongs to.
func entryOf(el reflect.Value, outer string) (id, label string) {
	if el.Kind() == reflect.String {
		return el.String(), outer
	}
	field := func(name string) (string, bool) {
		f := el.FieldByName(name)
		if !f.IsValid() {
			return "", false
		}
		return f.String(), true
	}
	name, hasName := field("Name")
	if key, ok := field("Key"); ok {
		return key, called(name, key)
	}
	if hasName {
		return name, name
	}
	domain, _ := field("Domain")
	return domain, domain
}

// mapEntry is what the household calls one entry of the map at pattern: a
// radio by its band, a service by its name, as the lockout rules name it, and
// anything else by its key. The times under a day never come here: they keep
// the name of the device the schedule belongs to.
func mapEntry(pattern, key string) string {
	switch pattern {
	case "wifi.radios":
		return bandName(key)
	case "security.services":
		if name, ok := serviceNames[key]; ok {
			return strings.ToLower(name[:1]) + name[1:]
		}
	}
	return key
}

// textValue checks one string. The problem's value is the whole string, which
// Introduced compares. No sentence quotes it, because it can be a secret, and
// the entry's name, which a sentence does quote, is made readable first.
func (v *validator) textValue(path, pattern, entry, s string) {
	noun := textNouns[pattern]
	if strings.Contains(noun, "%s") {
		noun = fmt.Sprintf(noun, readable(entry))
	}
	v.plainText(path, noun, s)
}

// plainText is the every-string rule on s, a string the household calls
// noun: it raises the rule's problem and reports false when s has a control
// character in it or is not UTF-8, and reports true when s is plain text.
// A value that is not in a document (CheckAdopt) names its own noun.
func (v *validator) plainText(path, noun, s string) bool {
	switch {
	case !utf8.ValidString(s):
		v.addf(path, "text-utf8", s, "%s has characters Amberwall can't read: type it again.", noun)
	case strings.IndexFunc(s, control) >= 0:
		v.addf(path, "text-control", s, "%s has a hidden character in it, such as a tab or a line break: type it again without one.", noun)
	default:
		return true
	}
	return false
}

// CheckText is the every-string rule (spec §2.3) on one value that is not in
// a document yet: the problem Check will find once s sits at pattern, the
// value's place in the document as textNouns keys it ("devices[].name"), in
// the entry the household calls entry. path places the problem. A screen that
// saves a value a promote later copies into the document asks this where the
// value is typed, so a hidden character is refused there, in the words a
// later save would use.
func CheckText(path, pattern, entry, s string) []Problem {
	v := &validator{}
	v.textValue(path, pattern, entry, s)
	return v.problems
}

// control reports whether r is a control character: C0 (U+0000 to U+001F,
// which holds the tab and the line breaks), DEL (U+007F) or C1 (U+0080 to
// U+009F).
func control(r rune) bool {
	return r <= 0x1f || r == 0x7f || (r >= 0x80 && r <= 0x9f)
}

// readable is s with its control characters, and the bytes that are not
// UTF-8, taken out, so a sentence can quote a name whose text is broken
// without carrying the break to a screen.
func readable(s string) string {
	return strings.Map(func(r rune) rune {
		if r == utf8.RuneError || control(r) {
			return -1
		}
		return r
	}, s)
}

// textNouns names every string in the document the way the household does,
// keyed by its pattern. %s is the entry's name: a list entry's name or key, a
// radio's band, a service's name. TestTheStringWalkReachesEveryString keeps
// it complete, and keeps it from naming a string the document no longer has.
var textNouns = map[string]string{
	"router.profile":                     "The router model",
	"router.identity":                    "The router's name",
	"router.timezone":                    "The time zone",
	"router.hardware.board":              "The router's board name",
	"router.hardware.ports[]":            "A port the router has",
	"router.hardware.radios":             "The band of a radio the router has",
	"router.hardware.radios[].interface": "The interface of the %s radio",
	"router.hardware.radios[].band":      "The band of the %s radio",
	"wan.interface":                      "The internet port",
	"wan.type":                           "The kind of internet connection",
	"wan.pppoe.username":                 "The username from your provider",
	"wan.pppoe.password":                 "The password from your provider",
	"wan.static.address":                 "The fixed address from your provider",
	"wan.static.gateway":                 "The gateway from your provider",
	"wan.static.dns[]":                   "A lookup server from your provider",
	"networks[].key":                     "The key of the network '%s'",
	"networks[].name":                    "The name of the network '%s'",
	"networks[].kind":                    "The kind of the network '%s'",
	"networks[].subnet":                  "The subnet of '%s'",
	"networks[].gateway":                 "The gateway of '%s'",
	"networks[].dhcp.rangeStart":         "The first address to hand out on '%s'",
	"networks[].dhcp.rangeEnd":           "The last address to hand out on '%s'",
	"networks[].dhcp.leaseTime":          "The time a device on '%s' keeps its address",
	"networks[].ports[]":                 "A port on '%s'",
	"wifi.radios":                        "The band of a radio",
	"wifi.radios[].channelWidth":         "The channel width of the %s radio",
	"wifi.radios[].channel":              "The channel of the %s radio",
	"wifi.radios[].txPower":              "The transmit power of the %s radio",
	"wifi.radios[].country":              "The country of the %s radio",
	"wifi.ssids[].key":                   "The key of the Wi-Fi network '%s'",
	"wifi.ssids[].name":                  "The name of the Wi-Fi network '%s'",
	"wifi.ssids[].passphrase":            "The Wi-Fi password for '%s'",
	"wifi.ssids[].security":              "The security of the Wi-Fi network '%s'",
	"wifi.ssids[].network":               "The network the Wi-Fi network '%s' is for",
	"wifi.ssids[].bands[]":               "A band of the Wi-Fi network '%s'",
	"dns.upstream.mode":                  "The way lookups are made",
	"dns.upstream.provider":              "The provider for encrypted lookups",
	"dns.upstream.url":                   "The address for encrypted lookups",
	"dns.upstream.servers[]":             "A lookup server",
	"dns.adlists[].key":                  "The key of the blocklist '%s'",
	"dns.adlists[].url":                  "The address of the blocklist '%s'",
	"dns.localRecords[].name":            "The local name '%s'",
	"dns.localRecords[].address":         "The address of the local name '%s'",
	"dns.blockedDomains[].domain":        "'%s' on the blocked list",
	"dns.allowedDomains[].domain":        "'%s' on the allowed list",
	"protect.threatFeeds[].key":          "The threat list '%s'",
	"devices[].key":                      "The key of the device '%s'",
	"devices[].mac":                      "The hardware address of '%s'",
	"devices[].name":                     "The name of the device '%s'",
	"devices[].icon":                     "The icon of '%s'",
	"devices[].group":                    "The group of '%s'",
	"devices[].reservedIp":               "The fixed address of '%s'",
	"devices[].notes":                    "The note on '%s'",
	"devices[].schedule.allow":           "A day in the schedule for '%s'",
	"devices[].schedule.allow[]":         "A time in the schedule for '%s'",
	"groups[].key":                       "The key of the group '%s'",
	"groups[].name":                      "The name of the group '%s'",
	"rules[].key":                        "The key of the rule '%s'",
	"rules[].name":                       "The name of the rule '%s'",
	"rules[].action":                     "What the rule '%s' does",
	"rules[].target.type":                "What the rule '%s' is about",
	"rules[].target.value":               "What the rule '%s' names",
	"rules[].target.protocol":            "The port type of the rule '%s'",
	"rules[].scope.type":                 "Who the rule '%s' applies to",
	"rules[].scope.ref":                  "The group or device the rule '%s' applies to",
	"rules[].direction":                  "The direction of the rule '%s'",
	"rules[].schedule.days[]":            "A day of the rule '%s'",
	"rules[].schedule.from":              "The start time of the rule '%s'",
	"rules[].schedule.to":                "The end time of the rule '%s'",
	"vpn.wireguard.subnet":               "The remote-access range",
	"vpn.wireguard.privateKey":           "The router's remote-access key",
	"vpn.wireguard.endpoint.mode":        "The way remote access is reached",
	"vpn.wireguard.endpoint.host":        "The name remote access is reached through",
	"vpn.wireguard.peers[].key":          "The key of the remote-access device '%s'",
	"vpn.wireguard.peers[].name":         "The name of the remote-access device '%s'",
	"vpn.wireguard.peers[].publicKey":    "The public key of the remote-access device '%s'",
	"vpn.wireguard.peers[].address":      "The address of the remote-access device '%s'",
	"vpn.wireguard.peers[].createdAt":    "The date the remote-access device '%s' was added",
	"security.services":                  "The name of one of the router's services",
	"security.services[]":                "The setting for %s",
	"security.managementSources[]":       "A place the router may be managed from",
	"security.neighborDiscovery":         "Neighbor discovery",
}
