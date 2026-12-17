package routeros

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Fake is an in-memory Client. Tables maps a menu path to its rows; missing paths
// return a 404 *Error like a RouterOS menu that does not exist on this device.
type Fake struct {
	mu     sync.Mutex
	Tables map[string][]Object
	Calls  []string
	nextID int
}

// NewFake returns an empty Fake.
func NewFake() *Fake { return &Fake{Tables: map[string][]Object{}, nextID: 1} }

func (f *Fake) record(s string) { f.Calls = append(f.Calls, s) }

// Print returns rows from Tables[path], filtered by opts.Query and trimmed to
// opts.PropList; a missing path is a 404 *Error, as on a real router.
func (f *Fake) Print(_ context.Context, path string, opts *PrintOptions) ([]Object, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("print " + path)
	rows, ok := f.Tables[path]
	if !ok {
		return nil, &Error{Status: 404, Message: "Not Found", Detail: "no such command or directory (" + path + ")"}
	}
	var out []Object
	for _, stored := range rows {
		row := withDynamic(path, stored)
		if opts != nil && !matchQuery(row, opts.Query) {
			continue
		}
		cp := Object{}
		for k, v := range row {
			if opts == nil || len(opts.PropList) == 0 || contains(opts.PropList, k) || k == ".id" {
				cp[k] = v
			}
		}
		out = append(out, cp)
	}
	return out, nil
}

// dynamicMenus are the menus a real RouterOS reports its read-only "dynamic"
// flag on every row of — and so the only two menus a ".query dynamic=false"
// narrows rather than empties: /ip/firewall/address-list and its IPv6 twin,
// where Amberwall's own rows are static and the list sync's number in the tens
// of thousands (render.Menu.ReadQuery, decision D4). A table seeded without
// the flag is not a router state that can exist, so Print has to answer for it
// the way the device would: the static probe row read back "dynamic":"false"
// on the bench ax3 (2026-09-19).
var dynamicMenus = map[string]bool{
	"ip/firewall/address-list":   true,
	"ipv6/firewall/address-list": true,
}

// withDynamic returns row as the router would report it in path, and row
// itself on every other menu. A row of the two address-list menus that carries
// no flag is static, so it answers dynamic=false and reports dynamic="false"
// when the proplist asks for it — without this, every row a test seeds or
// Add's would vanish from the live reader, which asks for exactly that query,
// and the differ would add Amberwall's own rows back on top of themselves.
//
// Deliberately not generalised to every menu: on a menu that has no dynamic
// property at all, a dynamic=false query matches no row whatsoever — the
// hazard ReadQuery's own doc comment warns about — and the fake must keep
// saying so rather than papering over a query set on the wrong menu.
func withDynamic(path string, row Object) Object {
	if !dynamicMenus[path] {
		return row
	}
	if _, ok := row["dynamic"]; ok {
		return row
	}
	out := make(Object, len(row)+1)
	for k, v := range row {
		out[k] = v
	}
	out["dynamic"] = "false"
	return out
}

// matchQuery supports the "key=value" and "key" (exists) forms of .query words.
func matchQuery(row Object, query []string) bool {
	for _, q := range query {
		k, v, hasEq := strings.Cut(q, "=")
		got, ok := row[k]
		if !ok || (hasEq && got != v) {
			return false
		}
	}
	return true
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Add appends a new row with a generated .id to Tables[path] and returns that id.
func (f *Fake) Add(_ context.Context, path string, props map[string]string) (string, error) {
	if err := checkWrite(path, props, false); err != nil {
		return "", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("add " + path)
	// Skip over any id already present at path: a test may seed a fixed .id
	// ahead of time (e.g. "*1"), and RouterOS itself never reuses an id
	// within a menu, so a freshly generated one must not collide with it.
	var id string
	for {
		id = fmt.Sprintf("*%X", f.nextID)
		f.nextID++
		if _, err := f.find(path, id); err != nil {
			break
		}
	}
	row := Object{".id": id}
	for k, v := range props {
		row[k] = kept(path, k, v)
	}
	f.Tables[path] = append(f.Tables[path], row)
	return id, nil
}

// scheduledMenus are the menus whose time= matcher RouterOS keeps with its
// days Sunday first, each day once, whatever order they were written in, on
// an add and on a set alike (CHR 7.24.1, M5b probes 11 to 14). Only the
// menus probed are listed.
var scheduledMenus = map[string]bool{"ip/firewall/filter": true, "ipv6/firewall/filter": true}

// kept is what RouterOS keeps when value is written to prop at path.
func kept(path, prop, value string) string {
	if path == "ip/dhcp-server" && prop == "lease-time" {
		return keptLeaseTime(value)
	}
	if prop != "time" || !scheduledMenus[path] {
		return value
	}
	window, list, ok := strings.Cut(value, ",")
	if !ok {
		return value
	}
	// The renderer writes days this way too (render.CanonicalTime). This is
	// the Fake's own copy, so that neither can hide a mistake in the other.
	written := strings.Split(list, ",")
	out := []string{window}
	for _, day := range []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"} {
		if contains(written, day) {
			out = append(out, day)
		}
	}
	return strings.Join(out, ",")
}

// leaseSpelling is a lease time in RouterOS's grammar: weeks, days, hours,
// minutes and seconds, each a number and its letter, in that order, and each
// at most once.
var leaseSpelling = regexp.MustCompile(`^(?:(\d+)w)?(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$`)

// leaseUnits are a lease time's units, longest first.
var leaseUnits = []struct {
	letter byte
	secs   uint64
}{{'w', 7 * 24 * 3600}, {'d', 24 * 3600}, {'h', 3600}, {'m', 60}, {'s', 1}}

// keptLeaseTime is what RouterOS keeps when value is written to a DHCP
// server's lease-time: each unit, weeks first, as many times as it fits,
// with no zero part and no leading zero, so 24h is kept as 1d. This is the
// Fake's own copy of that form, and it doesn't call intent, so that neither
// can hide a mistake in the other, as for time=. A value outside the
// grammar, a number past 32 bits or nothing at all is kept as written:
// RouterOS refuses each, and Amberwall's rules refuse each first.
func keptLeaseTime(value string) string {
	m := leaseSpelling.FindStringSubmatch(value)
	if m == nil {
		return value
	}
	var total uint64
	for i, u := range leaseUnits {
		n, err := strconv.ParseUint("0"+m[i+1], 10, 32) // a unit not written reads as 0
		if err != nil {
			return value
		}
		total += n * u.secs
	}
	if total == 0 {
		return value
	}
	var out []byte
	for _, u := range leaseUnits {
		if total >= u.secs {
			out = strconv.AppendUint(out, total/u.secs, 10)
			out = append(out, u.letter)
			total %= u.secs
		}
	}
	return string(out)
}

func (f *Fake) find(path, id string) (int, error) {
	for i, row := range f.Tables[path] {
		if row[".id"] == id {
			return i, nil
		}
	}
	return -1, &Error{Status: 404, Message: "Not Found", Detail: "no such item"}
}

// Set merges props into the row at path/id, or returns a 404 *Error if it is absent.
func (f *Fake) Set(_ context.Context, path, id string, props map[string]string) error {
	if err := checkWrite(path, props, true); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("set " + path + " " + id)
	i, err := f.find(path, id)
	if err != nil {
		return err
	}
	for k, v := range props {
		if prop, ok := strings.CutPrefix(k, "!"); ok {
			delete(f.Tables[path][i], prop)
			continue
		}
		f.Tables[path][i][k] = kept(path, k, v)
	}
	return nil
}

// Remove deletes the row at path/id, or returns a 404 *Error if it is absent.
func (f *Fake) Remove(_ context.Context, path, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("remove " + path + " " + id)
	i, err := f.find(path, id)
	if err != nil {
		return err
	}
	f.Tables[path] = append(f.Tables[path][:i], f.Tables[path][i+1:]...)
	return nil
}

// Move reorders path so id sits immediately before the row `before`.
func (f *Fake) Move(_ context.Context, path, id, before string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("move " + path + " " + id + " before " + before)
	i, err := f.find(path, id)
	if err != nil {
		return err
	}
	row := f.Tables[path][i]
	rows := make([]Object, 0, len(f.Tables[path])-1)
	rows = append(rows, f.Tables[path][:i]...)
	rows = append(rows, f.Tables[path][i+1:]...)
	j, err := f.find(path, before)
	if err != nil {
		return err
	}
	if j > i {
		j--
	}
	rows = append(rows[:j], append([]Object{row}, rows[j:]...)...)
	f.Tables[path] = rows
	return nil
}

// Command returns Tables[path] verbatim, or applies args to the sole row of
// Tables[base] when path is base+"/set" — RouterOS's REST convention for a
// "settings"-style singleton menu with no .id at all (see
// reconcile.execOp's OpSet case). Any other path ignores args (there is no
// other argument-dependent behaviour to fake), or returns nil if never seeded.
func (f *Fake) Command(_ context.Context, path string, args map[string]string) ([]Object, error) {
	if err := checkWrite(path, args, false); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("command " + path)
	if base, ok := strings.CutSuffix(path, "/set"); ok {
		if len(f.Tables[base]) == 0 {
			f.Tables[base] = []Object{{}}
		}
		for k, v := range args {
			f.Tables[base][0][k] = v
		}
		return nil, nil
	}
	if rows, ok := f.Tables[path]; ok {
		return rows, nil
	}
	return nil, nil
}

// SortedPaths lists table paths deterministically (handy in tests).
func (f *Fake) SortedPaths() []string {
	paths := make([]string, 0, len(f.Tables))
	for p := range f.Tables {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	return paths
}

var _ Client = (*Fake)(nil)
