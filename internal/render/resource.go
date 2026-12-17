// Package render turns an intent document into RouterOS objects and scripts.
package render

import (
	"regexp"
	"sort"
	"strings"
)

// Object is one RouterOS command: an add, a set on a target, or a raw line.
type Object struct {
	Menu   string // e.g. "/ip/firewall/filter"
	Op     string // "add" | "set" | "raw"
	Target string // set only: item name/identifier; empty for singleton menus
	Key    string // stable Amberwall key; emitted as comment=aw:<key> when non-empty
	Props  map[string]string
	Raw    string // raw only
}

// ResourceSet is an ordered list of objects.
type ResourceSet struct{ Objects []Object }

// Add appends an "add" object under menu, keyed by key (comment=aw:<key> when key != "").
func (s *ResourceSet) Add(menu, key string, props map[string]string) {
	s.Objects = append(s.Objects, Object{Menu: menu, Op: "add", Key: key, Props: copyProps(props)})
}

// Set appends a "set" object under menu targeting target (or the menu's singleton item when empty).
func (s *ResourceSet) Set(menu, target, key string, props map[string]string) {
	s.Objects = append(s.Objects, Object{Menu: menu, Op: "set", Target: target, Key: key, Props: copyProps(props)})
}

// Raw appends a line emitted verbatim, with no menu, op, or key.
func (s *ResourceSet) Raw(line string) { s.Objects = append(s.Objects, Object{Op: "raw", Raw: line}) }

func copyProps(p map[string]string) map[string]string {
	out := make(map[string]string, len(p))
	for k, v := range p {
		out[k] = v
	}
	return out
}

var bare = regexp.MustCompile(`^[A-Za-z0-9_.:/,!*+@-]+$`)

// Quote renders a property value for a RouterOS script.
func Quote(v string) string {
	if bare.MatchString(v) {
		return v
	}
	return forceQuote(v)
}

// forceQuote quotes and escapes v unconditionally, skipping Quote's bare check.
func forceQuote(v string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`)
	return `"` + r.Replace(v) + `"`
}

// alwaysQuoted marks property keys whose values are quoted even when bare:
// they carry arbitrary secrets, and a secret's incidental bare-safety isn't
// something callers should have to reason about.
var alwaysQuoted = map[string]bool{
	"password":      true,
	"passphrase":    true,
	"private-key":   true,
	"public-key":    true,
	"preshared-key": true,
}

// quoteProp renders one property's value, honoring alwaysQuoted overrides.
func quoteProp(key, v string) string {
	if alwaysQuoted[key] {
		return forceQuote(v)
	}
	return Quote(v)
}

var (
	firstKeys = []string{"name", "chain", "action"}
	weekdays  = []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}
)

func indexOf(list []string, s string) int {
	for i, x := range list {
		if x == s {
			return i
		}
	}
	return -1
}

// orderKeys: name/chain/action, weekdays in week order, others alphabetically, comment last.
func orderKeys(props map[string]string) []string {
	var head, days, rest []string
	for k := range props {
		switch {
		case indexOf(firstKeys, k) >= 0:
			head = append(head, k)
		case indexOf(weekdays, k) >= 0:
			days = append(days, k)
		case k == "comment":
		default:
			rest = append(rest, k)
		}
	}
	sort.Slice(head, func(i, j int) bool { return indexOf(firstKeys, head[i]) < indexOf(firstKeys, head[j]) })
	sort.Slice(days, func(i, j int) bool { return indexOf(weekdays, days[i]) < indexOf(weekdays, days[j]) })
	sort.Strings(rest)
	out := append(append(head, days...), rest...)
	if _, ok := props["comment"]; ok {
		out = append(out, "comment")
	}
	return out
}

// noComment lists RouterOS menus confirmed (Task 19 spike S3, against a real
// hAP ax3 on RouterOS 7.24.1's own command parser: "bad parameter comment") to
// reject a comment= property outright. Add still records Key on the Object for
// the render package's own bookkeeping; these two menus just can't carry it as
// a RouterOS comment=, so their rendered name= (already "aw-kc-<device>" /
// prefixed with the device's own key) is the closest thing to an aw: tag they
// have - flagged in the spikes doc for M1's reconcile to account for.
var noComment = map[string]bool{
	"/ip/kid-control":        true,
	"/ip/kid-control/device": true,
}

// Line renders one object as a RouterOS command. A property RouterOS has
// renamed (Menu.RESTAlias) goes under RouterOS's own name, as apply writes it
// over REST; o.Props keeps the name the set stores.
func (o Object) Line() string {
	if o.Op == "raw" {
		return o.Raw
	}
	props := copyProps(o.Props)
	for k, v := range props {
		if v == NotSet {
			delete(props, k)
		}
	}
	if i, ok := menuIndex[o.Menu]; ok {
		for name, routerName := range managed[i].RESTAlias {
			if v, ok := props[name]; ok {
				delete(props, name)
				props[routerName] = v
			}
		}
	}
	if o.Key != "" && !noComment[o.Menu] {
		props["comment"] = "aw:" + o.Key
	}
	var b strings.Builder
	b.WriteString(o.Menu)
	b.WriteByte(' ')
	b.WriteString(o.Op)
	if o.Op == "set" && o.Target != "" {
		b.WriteByte(' ')
		b.WriteString(o.Target)
	}
	for _, k := range orderKeys(props) {
		b.WriteByte(' ')
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(quoteProp(k, props[k]))
	}
	return b.String()
}

// Lines renders every object.
func (s *ResourceSet) Lines() []string {
	out := make([]string, 0, len(s.Objects))
	for _, o := range s.Objects {
		out = append(out, o.Line())
	}
	return out
}

// Script renders a complete .rsc with a commented header.
func (s *ResourceSet) Script(header string) string {
	var b strings.Builder
	for _, h := range strings.Split(strings.TrimRight(header, "\n"), "\n") {
		b.WriteString("# ")
		b.WriteString(h)
		b.WriteByte('\n')
	}
	for _, l := range s.Lines() {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return b.String()
}
