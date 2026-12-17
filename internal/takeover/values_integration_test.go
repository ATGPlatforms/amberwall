//go:build integration

// The values the strict tier relies on, read on a real RouterOS 7.24.1 CHR
// (M5c spec §6.4, "The values rig reads": the validation report's Appendix B,
// reads 7 to 12, and what RouterOS makes of a quoted value).
//
// Each test here keeps two things in step. On one side is Amberwall code that
// relies on RouterOS: the lists Check takes a time zone and a country from,
// Check itself, which promises that RouterOS takes a value it accepts and
// reads it back as Amberwall wrote it, and the quoting that keeps a typed
// value a value. On the other is the router's own answer, asked the two ways
// Amberwall writes: over REST, as reconcile does, and in a script run with
// /import, which reads a line the way the take-over's script is read. A change
// on either side fails a test: a RouterOS that answers differently, or a rule
// that starts to accept a value RouterOS refuses.
//
// They are `make integration`'s, on a CHR nothing has taken over: they sign in
// as admin and bootstrap the service user, as M1's own tests there do. Each
// writes only to rows it adds and takes away, or to one row it puts back as it
// was, so they run in any order.

package takeover

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

const (
	// valuesMark is the comment on every row these tests add. It is not an
	// Amberwall marker (aw:<section>:<key>), so nothing Amberwall reads takes
	// one of them for its own.
	valuesMark = "aw-values"
	// valuesScript is the file the /import way runs.
	valuesScript = "aw-values.rsc"
	// valuesEnd is what every script prints last. /import stops at the first
	// line RouterOS refuses, so a script that printed it ran every line.
	valuesEnd = "aw-values: every line ran"
	// valuesCert is the name the render's certificate is given here, so that
	// aw-rest, which the router serves REST with, is never touched.
	valuesCert = "aw-values-cert"
	// valuesRan is the name a payload below adds to the router if it ever
	// gets out of its quotes. The tests look for it: a quote that stops
	// holding shows as a row, where a payload that reboots would take the rig
	// away mid-suite.
	valuesRan = "aw-values-ran.example"
)

// ── the rig ────────────────────────────────────────────────────────────────

// valuesRig is a fresh CHR as these tests reach it: admin over SSH, for the
// console and /import, and over REST the service user Bootstrap makes.
type valuesRig struct {
	rig   *chrRig
	ctx   context.Context
	admin *routeros.SSH
	rest  routeros.Client
}

func newValuesRig(t *testing.T) *valuesRig {
	t.Helper()
	rig := freshCHR(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel)
	admin := dialCHR(t, rig, asAdmin(rig))
	t.Cleanup(func() { _ = admin.Close() })
	creds, err := generateCreds()
	if err != nil {
		t.Fatal(err)
	}
	res, err := routeros.Bootstrap(ctx, admin, routeros.BootstrapOptions{PublicKey: creds.SSHPublicKey})
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	r := &valuesRig{rig: rig, ctx: ctx, admin: admin, rest: chrClientAs(t, rig, res.User, res.Password)}
	t.Cleanup(func() { _, _ = admin.ExecRaw(ctx, removeFileCommand(valuesScript)) })
	return r
}

// run imports lines as one script, and gives what it printed and whether
// every line ran.
func (r *valuesRig) run(t *testing.T, lines ...string) (string, bool) {
	t.Helper()
	script := strings.Join(lines, "\n") + "\n:put \"" + valuesEnd + "\"\n"
	if err := r.admin.Upload(r.ctx, valuesScript, []byte(script)); err != nil {
		t.Fatalf("uploading the script: %v", err)
	}
	out, err := r.admin.ExecRaw(r.ctx, "/import file-name="+valuesScript)
	ran := strings.Contains(out, valuesEnd)
	if !ran && strings.TrimSpace(out) == "" {
		// A line RouterOS refuses always says why, so a script that printed
		// nothing did not run.
		t.Fatalf("/import printed nothing: %v", err)
	}
	return out, ran
}

// scratch adds a row to menu for a test to write to, and takes it away when
// the test ends.
func (r *valuesRig) scratch(t *testing.T, menu string, props map[string]string) string {
	t.Helper()
	path := strings.TrimPrefix(menu, "/")
	id, err := r.rest.Add(r.ctx, path, props)
	if err != nil {
		t.Fatalf("adding a row to %s: %v", menu, err)
	}
	t.Cleanup(func() {
		if err := r.rest.Remove(r.ctx, path, id); err != nil {
			t.Errorf("taking the row away from %s: %v", menu, err)
		}
	})
	return id
}

// rows is every row of path that query matches.
func (r *valuesRig) rows(t *testing.T, path string, query ...string) []routeros.Object {
	t.Helper()
	rows, err := r.rest.Print(r.ctx, path, &routeros.PrintOptions{Query: query})
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	return rows
}

// drop takes away every row of path that query matches, and says how many
// there were.
func (r *valuesRig) drop(t *testing.T, path string, query ...string) int {
	t.Helper()
	rows := r.rows(t, path, query...)
	for _, row := range rows {
		if err := r.rest.Remove(r.ctx, path, row[".id"]); err != nil {
			t.Errorf("taking %s %s away: %v", path, row[".id"], err)
		}
	}
	return len(rows)
}

// refusal fails t unless err is RouterOS refusing a value over REST, a 400,
// and gives RouterOS's reason.
func refusal(t *testing.T, err error) string {
	t.Helper()
	var re *routeros.Error
	if !errors.As(err, &re) || re.Status != http.StatusBadRequest {
		t.Fatalf("RouterOS did not answer over REST: %v", err)
	}
	return err.Error()
}

// valuesDocument is the document a household starts from on a hAP ax3 with
// both radios and a guest network, as the wizard builds it with Defaults,
// with the country and the time zone the household chose (launch-safety spec
// T9). Check finds nothing in it, so what Check finds once a row has typed
// its value is the row's.
func valuesDocument(t *testing.T) *intent.Document {
	t.Helper()
	// The ax3's ports and radios, as the take-over reads them from the router
	// (Any MikroTik spec D1 removed intent.ProfilePorts with the model table).
	d := intent.Defaults(intent.DefaultsInput{Hardware: intent.Hardware{Board: "hAP ax^3",
		Ports: []string{"ether1", "ether2", "ether3", "ether4", "ether5"},
		Radios: map[string]intent.HardwareRadio{
			"2g": {Interface: "wifi2", Band: "2ghz-ax"},
			"5g": {Interface: "wifi1", Band: "5ghz-ax"},
		}},
		WANInterface: "ether1", Guest: true,
		Country: testCountry, Timezone: testTimezone})
	if problems := intent.Check(d); len(problems) > 0 {
		t.Fatalf("Check finds problems in the document Defaults builds: %v", problems)
	}
	return d
}

// ── keeping Check and RouterOS in step ─────────────────────────────────────

// valuesRow is one value a household might type, Check's verdict on it, and
// RouterOS 7.24.1's answer, measured on the CHR, to the value Amberwall
// writes for it.
type valuesRow struct {
	name  string // the subtest's
	value string // what the household types
	// checkRefuses is Check's verdict. A row Check accepts is one that asks
	// RouterOS something: that it takes the value, and reads it back as
	// written.
	checkRefuses bool
	// routerRefuses and kept are RouterOS's answer: it refuses the value,
	// or reads it back as kept ("" when as written).
	routerRefuses bool
	kept          string
	// own marks a value Amberwall writes of its own accord, a default or an
	// entry of one of its own lists, which must read back as written on any
	// field.
	own bool
}

// valuesField is one field of the document: how a row types a value into it,
// and what Amberwall then writes for it, after Normalise, the way each
// write normalises (spec §2.2). verbatim says every value Check accepts must
// read back as written.
type valuesField struct {
	put      func(d *intent.Document, v string)
	get      func(d *intent.Document) string
	verbatim bool
	sinks    []valuesSink
}

// valuesSink writes a value to the router one way, and reads back what the
// router kept. said is the router's reason when it refused.
type valuesSink struct {
	way   string
	write func(t *testing.T, v string) (kept string, refused bool, said string)
}

// keepInStep asks Check and RouterOS about every row, and fails where they
// part: a value Check accepts that RouterOS refuses, or reads back changed
// where it may not, which the differ would report as drift for ever; and an
// answer from RouterOS that is not the one 7.24.1 gave.
func keepInStep(t *testing.T, f valuesField, rows []valuesRow) {
	t.Helper()
	for _, row := range rows {
		if row.checkRefuses && !row.routerRefuses && row.kept == "" {
			t.Fatalf("the row %q says Check refuses a value RouterOS keeps as written: that is Amberwall's own choice, and no answer from RouterOS can hold it", row.name)
		}
		t.Run(row.name, func(t *testing.T) {
			d := valuesDocument(t)
			f.put(d, row.value)
			intent.Normalise(d)
			written := f.get(d)
			problems := intent.Check(d)
			accepted := len(problems) == 0
			if !accepted && !row.checkRefuses {
				t.Errorf("Check refuses %q, which this row says it accepts: %v", row.value, problems)
			}
			want := row.kept
			if want == "" {
				want = written
			}
			for _, s := range f.sinks {
				kept, refused, said := s.write(t, written)
				switch {
				case accepted && refused:
					t.Errorf("Check accepts %q, and RouterOS refuses %q over %s: %s", row.value, written, s.way, said)
				case accepted && (f.verbatim || row.own) && kept != written:
					t.Errorf("Check accepts %q, and RouterOS reads %q back as %q over %s", row.value, written, kept, s.way)
				case refused && !row.routerRefuses:
					t.Errorf("RouterOS has changed: it refuses %q over %s, which 7.24.1 took: %s", written, s.way, said)
				case !refused && row.routerRefuses:
					t.Errorf("RouterOS has changed: it takes %q over %s, which 7.24.1 refused, and reads it back as %q", written, s.way, kept)
				case !refused && kept != want:
					t.Errorf("RouterOS has changed: it reads %q back as %q over %s, where 7.24.1 read back %q", written, kept, s.way, want)
				}
			}
		})
	}
}

// valuesTarget is where a field lands on the router: prop on one row of
// menu. id is the row's .id and find is the row as a script names it; both
// are empty on a menu of one row with no .id (/system/identity). Before each
// value the sinks write base, which no row keeps, so a value that does not
// land leaves base behind.
type valuesTarget struct {
	menu, id, find, prop, base string
}

// valuesProp is a valuesTarget on the rig.
type valuesProp struct {
	valuesTarget
	r              *valuesRig
	path, restProp string
}

// prop is tg on r. Over REST the property goes by the name RouterOS's REST
// gives it (render.Menu.RESTAlias), as reconcile's translateForWrite writes
// it and its live reader reads it.
func (r *valuesRig) prop(tg valuesTarget) *valuesProp {
	p := &valuesProp{valuesTarget: tg, r: r, path: strings.TrimPrefix(tg.menu, "/"), restProp: tg.prop}
	if m, ok := render.MenuFor(tg.menu); ok && m.RESTAlias[tg.prop] != "" {
		p.restProp = m.RESTAlias[tg.prop]
	}
	return p
}

// set writes v over REST: a PATCH of the row, or on a menu with no .id the
// menu's own set, as reconcile writes a singleton.
func (p *valuesProp) set(v string) error {
	props := map[string]string{p.restProp: v}
	if p.id == "" {
		_, err := p.r.rest.Command(p.r.ctx, p.path+"/set", props)
		return err
	}
	return p.r.rest.Set(p.r.ctx, p.path, p.id, props)
}

// read is the property as RouterOS reads it back over REST.
func (p *valuesProp) read(t *testing.T) string {
	t.Helper()
	var query []string
	if p.id != "" {
		query = []string{".id=" + p.id}
	}
	rows := p.r.rows(t, p.path, query...)
	if len(rows) != 1 {
		t.Fatalf("reading %s back: %d rows", p.menu, len(rows))
	}
	return rows[0][p.restProp]
}

// putBackAtEnd writes back, when the test ends, the value the property has
// now.
func (p *valuesProp) putBackAtEnd(t *testing.T) {
	t.Helper()
	was := p.read(t)
	t.Cleanup(func() {
		if err := p.set(was); err != nil {
			t.Errorf("putting %s %s back to %q: %v", p.menu, p.prop, was, err)
		}
	})
}

// sinks are the property's two ways in: REST, and a script with the line the
// renderer writes.
func (p *valuesProp) sinks() []valuesSink {
	base := func(t *testing.T) {
		t.Helper()
		if err := p.set(p.base); err != nil {
			t.Fatalf("writing %s=%q before the value: %v", p.prop, p.base, err)
		}
	}
	landed := func(t *testing.T, v, way string) string {
		t.Helper()
		kept := p.read(t)
		if kept != p.base {
			t.Errorf("RouterOS refused %q over %s, and still changed %s to %q", v, way, p.prop, kept)
		}
		return kept
	}
	rest := func(t *testing.T, v string) (string, bool, string) {
		base(t)
		if err := p.set(v); err != nil {
			said := refusal(t, err)
			landed(t, v, "REST")
			return "", true, said
		}
		return p.read(t), false, ""
	}
	script := func(t *testing.T, v string) (string, bool, string) {
		base(t)
		line := render.Object{Menu: p.menu, Op: "set", Target: p.find, Props: map[string]string{p.prop: v}}.Line()
		out, ran := p.r.run(t, line)
		if !ran {
			landed(t, v, "/import")
			return "", true, strings.TrimSpace(out)
		}
		return p.read(t), false, ""
	}
	return []valuesSink{{"REST", rest}, {"/import", script}}
}

// dnsSinks add the static row a rule that blocks a website renders (render's
// ruleLookup), a name at a time, and read the name back.
func (r *valuesRig) dnsSinks() []valuesSink {
	props := func(v string) map[string]string {
		return map[string]string{"name": v, "type": "NXDOMAIN", "comment": valuesMark}
	}
	back := func(t *testing.T, way string) (string, bool) {
		t.Helper()
		rows := r.rows(t, "ip/dns/static", "comment="+valuesMark)
		r.drop(t, "ip/dns/static", "comment="+valuesMark)
		if len(rows) > 1 {
			t.Fatalf("%d static rows over %s, where one was added", len(rows), way)
		}
		if len(rows) == 0 {
			return "", false
		}
		return rows[0]["name"], true
	}
	rest := func(t *testing.T, v string) (string, bool, string) {
		if _, err := r.rest.Add(r.ctx, "ip/dns/static", props(v)); err != nil {
			return "", true, refusal(t, err)
		}
		name, _ := back(t, "REST")
		return name, false, ""
	}
	script := func(t *testing.T, v string) (string, bool, string) {
		out, ran := r.run(t, render.Object{Menu: "/ip/dns/static", Op: "add", Props: props(v)}.Line())
		name, found := back(t, "/import")
		if !ran {
			if found {
				t.Errorf("RouterOS refused %q over /import, and still added the row", v)
			}
			return "", true, strings.TrimSpace(out)
		}
		return name, false, ""
	}
	return []valuesSink{{"REST", rest}, {"/import", script}}
}

// certSinks give the router the render's own certificate (render/system.go)
// under valuesCert, with the common name the router's name gives it, sign it,
// and read the common name back: over REST, as the audit's fix makes one
// (reconcile/audit_fix.go: an add, then certificate/sign), and over /import,
// with the render's own add and sign lines, as the take-over does.
func (r *valuesRig) certSinks(t *testing.T) []valuesSink {
	t.Helper()
	set, err := render.Render(valuesDocument(t), render.Params{HostIP: chrHostIP, CertName: valuesCert})
	if err != nil {
		t.Fatal(err)
	}
	var add render.Object
	var sign string
	for _, o := range set.Objects {
		switch {
		case o.Menu == "/certificate" && o.Op == "add":
			add = o
		case o.Op == "raw" && strings.HasPrefix(o.Raw, "/certificate sign "):
			sign = o.Raw
		}
	}
	if add.Props["name"] != valuesCert || sign != "/certificate sign "+valuesCert {
		t.Fatalf("the render has no certificate %s to add and sign: %q, %q", valuesCert, add.Line(), sign)
	}
	withName := func(v string) render.Object {
		o := add
		o.Props = maps.Clone(add.Props)
		o.Props["common-name"] = v
		return o
	}
	// signed is the common name of the certificate the router holds, which
	// must be signed, and takes it away.
	signed := func(t *testing.T, v, way string) (string, bool) {
		t.Helper()
		rows := r.rows(t, "certificate", "name="+valuesCert)
		r.drop(t, "certificate", "name="+valuesCert)
		if len(rows) == 0 {
			return "", false
		}
		if rows[0]["fingerprint"] == "" {
			t.Errorf("RouterOS took the common name %q over %s, and the certificate is not signed", v, way)
		}
		return rows[0]["common-name"], true
	}
	rest := func(t *testing.T, v string) (string, bool, string) {
		if _, err := r.rest.Add(r.ctx, "certificate", withName(v).Props); err != nil {
			return "", true, refusal(t, err)
		}
		if _, err := r.rest.Command(r.ctx, "certificate/sign", map[string]string{"number": valuesCert}); err != nil {
			t.Errorf("RouterOS took the common name %q over REST, and would not sign the certificate: %v", v, err)
		}
		name, _ := signed(t, v, "REST")
		return name, false, ""
	}
	script := func(t *testing.T, v string) (string, bool, string) {
		out, ran := r.run(t, withName(v).Line(), sign)
		name, found := signed(t, v, "/import")
		switch {
		case ran:
			return name, false, ""
		case found:
			t.Errorf("RouterOS took the common name %q over /import, and would not sign the certificate: %s", v, strings.TrimSpace(out))
			return name, false, ""
		}
		return "", true, strings.TrimSpace(out)
	}
	return []valuesSink{{"REST", rest}, {"/import", script}}
}

// ── the lists ──────────────────────────────────────────────────────────────

// TestIntegrationValueListsAreRouterOSs compares the lists Check takes a time
// zone and a country from (intent/lists.go) with the router's own: the values
// RouterOS completes after time-zone-name= and after a Wi-Fi configuration's
// country=, which is where the lists were read from. A RouterOS that adds a
// value, drops one or orders them another way fails it, and the lists are
// read again.
func TestIntegrationValueListsAreRouterOSs(t *testing.T) {
	r := newValuesRig(t)
	for _, l := range []struct {
		name, input string
		ours        []string
	}{
		{"time zones", "/system/clock/set time-zone-name=", intent.TimeZones()},
		{"countries", "/interface/wifi/configuration/add country=", intent.Countries()},
	} {
		t.Run(l.name, func(t *testing.T) {
			theirs := r.completions(t, l.input)
			if len(theirs) == 0 {
				t.Fatalf("RouterOS completes nothing after %s", l.input)
			}
			if slices.Equal(theirs, l.ours) {
				return
			}
			onlyTheirs, onlyOurs := without(theirs, l.ours), without(l.ours, theirs)
			if len(onlyTheirs) == 0 && len(onlyOurs) == 0 {
				i := 0
				for i < len(theirs) && i < len(l.ours) && theirs[i] == l.ours[i] {
					i++
				}
				t.Fatalf("RouterOS has the %s Amberwall has, in another order: %d of them, and Amberwall %d, and the first to differ is at %d: %q, and Amberwall's %q", l.name, len(theirs), len(l.ours), i+1, at(theirs, i), at(l.ours, i))
			}
			t.Errorf("RouterOS has %d %s, and Amberwall %d. Only RouterOS has %q. Only Amberwall has %q.", len(theirs), l.name, len(l.ours), onlyTheirs, onlyOurs)
		})
	}
}

// completions is every value RouterOS completes at the end of input, as its
// console offers them: the entries it shows as plain values, without the
// quotes it puts round a value with a space in it ("Aland Islands").
func (r *valuesRig) completions(t *testing.T, input string) []string {
	t.Helper()
	objs, err := r.rest.Command(r.ctx, "console/inspect", map[string]string{"request": "completion", "input": input})
	if err != nil {
		t.Fatalf("asking RouterOS to complete %q: %v", input, err)
	}
	var out []string
	for _, o := range objs {
		if o["type"] != "completion" || o["style"] != "none" || o["show"] != "true" {
			continue
		}
		c := o["completion"]
		if len(c) >= 2 && c[0] == '"' && c[len(c)-1] == '"' {
			c = c[1 : len(c)-1]
		}
		out = append(out, c)
	}
	return out
}

// at is list's entry i, or nothing past its end.
func at(list []string, i int) string {
	if i < len(list) {
		return list[i]
	}
	return ""
}

// without is every entry of a that b does not have, in a's order.
func without(a, b []string) []string {
	var out []string
	for _, s := range a {
		if !slices.Contains(b, s) {
			out = append(out, s)
		}
	}
	return out
}

// ── the values ─────────────────────────────────────────────────────────────

// TestIntegrationLeaseTimesAreRouterOSs holds the lease-time rule
// (intent/lease.go) and the lease times Defaults gives to RouterOS's own
// reading of a lease time. RouterOS keeps a lease time its own way, 24h as
// 1d, and Amberwall writes it that way (intent.CanonicalLeaseTime), so every
// lease time Check accepts must read back as written. A RouterOS that keeps
// one another way fails here first.
func TestIntegrationLeaseTimesAreRouterOSs(t *testing.T) {
	r := newValuesRig(t)
	id := r.scratch(t, "/ip/dhcp-server", map[string]string{"name": valuesMark, "interface": "ether2", "disabled": "yes", "lease-time": "3h"})
	lease := r.prop(valuesTarget{menu: "/ip/dhcp-server", id: id, find: "[find name=" + valuesMark + "]", prop: "lease-time", base: "3h"})
	d := valuesDocument(t)
	keepInStep(t, valuesField{
		put:      func(d *intent.Document, v string) { d.Network("guest").DHCP.LeaseTime = v },
		get:      func(d *intent.Document) string { return d.Network("guest").DHCP.LeaseTime },
		verbatim: true,
		sinks:    lease.sinks(),
	}, []valuesRow{
		{name: "the main network default", value: d.Network("main").DHCP.LeaseTime, own: true},
		{name: "the guest network default", value: d.Network("guest").DHCP.LeaseTime, own: true},
		{name: "weeks and days", value: "1w2d"},
		{name: "52 weeks the longest Check takes", value: "52w"},
		{name: "a day in hours", value: "24h"},
		{name: "an hour and a half in minutes", value: "90m"},
		{name: "two days in hours", value: "48h"},
		{name: "a day and a day in hours", value: "1d24h"},
		{name: "three days in hours", value: "72h"},
		{name: "a week in days", value: "7d"},
		{name: "two weeks in days", value: "14d"},
		{name: "an hour in minutes", value: "60m"},
		{name: "an hour in seconds", value: "3600s"},
		{name: "two hours in minutes", value: "120m"},
		{name: "a day in seconds", value: "86400s"},
		{name: "a day with a leading zero", value: "01d"},
		{name: "a day after no weeks", value: "0w1d"},
		{name: "seven hours with two leading zeros", value: "007h"},
		{name: "a second", value: "1s"},
		{name: "every unit", value: "1w2d3h4m5s"},
		{name: "nothing", value: "0s", checkRefuses: true, routerRefuses: true},
		{name: "a second past the most RouterOS counts", value: "4294967296s", checkRefuses: true, routerRefuses: true},
		{name: "a capital D", value: "1D", checkRefuses: true, routerRefuses: true},
		{name: "a space after", value: "1d ", checkRefuses: true, routerRefuses: true},
	})
}

// TestIntegrationAddressesStartAtTheirFirstAddress holds the two host-bit
// rules and the IPv4 rule (intent/address.go) to what RouterOS makes of a
// range written from past its first address, or as IPv6: a network's subnet,
// which its DHCP network carries, and a place the router may be managed
// from, which /ip/service's address carries.
func TestIntegrationAddressesStartAtTheirFirstAddress(t *testing.T) {
	r := newValuesRig(t)
	t.Run("a subnet", func(t *testing.T) {
		id := r.scratch(t, "/ip/dhcp-server/network", map[string]string{"address": "192.0.2.0/24", "comment": valuesMark})
		subnet := r.prop(valuesTarget{menu: "/ip/dhcp-server/network", id: id, find: "[find comment=" + valuesMark + "]", prop: "address", base: "192.0.2.0/24"})
		d := valuesDocument(t)
		keepInStep(t, valuesField{
			put:      func(d *intent.Document, v string) { d.Network("guest").Subnet = v },
			get:      func(d *intent.Document) string { return d.Network("guest").Subnet },
			verbatim: true,
			sinks:    subnet.sinks(),
		}, []valuesRow{
			{name: "the guest network default", value: d.Network("guest").Subnet, own: true},
			{name: "from the gateway", value: "192.168.20.1/24", checkRefuses: true, routerRefuses: true},
		})
	})
	t.Run("a place to manage from", func(t *testing.T) {
		// The api service, which no test signs in through: www-ssl carries
		// REST and ssh the scripts. Every service reads its address alike.
		apis := r.rows(t, "ip/service", "name=api")
		if len(apis) != 1 {
			t.Fatalf("%d api services", len(apis))
		}
		source := r.prop(valuesTarget{menu: "/ip/service", id: apis[0][".id"], find: "api", prop: "address", base: ""})
		source.putBackAtEnd(t)
		keepInStep(t, valuesField{
			put:      func(d *intent.Document, v string) { d.Security.ManagementSources = []string{v} },
			get:      func(d *intent.Document) string { return d.Security.ManagementSources[0] },
			verbatim: true,
			sinks:    source.sinks(),
		}, []valuesRow{
			{name: "a subnet", value: "10.9.8.0/24"},
			{name: "from an address in it", value: "10.9.8.7/24", checkRefuses: true, routerRefuses: true},
			{name: "an IPv4 range written as IPv6", value: "::ffff:10.9.8.0/120", checkRefuses: true, kept: "10.9.8.0/24"},
		})
	})
}

// TestIntegrationRulePortsAreRouterOSs holds the rule-ports rules
// (intent/validate.go's validPorts, and intent/ruleports.go's rulePorts, which
// takes a port only as plain digits) to RouterOS's reading of a filter rule's
// dst-port. validPorts reads a port as strconv does, sign, leading zeros and
// all. RouterOS refuses 080, and reads +80 and 80-80 back as 80, so rulePorts
// refuses all three.
func TestIntegrationRulePortsAreRouterOSs(t *testing.T) {
	r := newValuesRig(t)
	id := r.scratch(t, "/ip/firewall/filter", map[string]string{"chain": "forward", "action": "drop", "protocol": "tcp", "dst-port": "9", "disabled": "yes", "comment": valuesMark})
	ports := r.prop(valuesTarget{menu: "/ip/firewall/filter", id: id, find: "[find comment=" + valuesMark + "]", prop: "dst-port", base: "9"})
	keepInStep(t, valuesField{
		put: func(d *intent.Document, v string) {
			d.Rules = append(d.Rules, intent.Rule{Key: "values", Name: "Values", Enabled: true, Action: "block",
				Target: intent.Target{Type: "port", Value: v, Protocol: "tcp"}, Scope: intent.Scope{Type: "all"}, Direction: "outbound"})
		},
		get:      func(d *intent.Document) string { return d.Rules[len(d.Rules)-1].Target.Value },
		verbatim: true,
		sinks:    ports.sinks(),
	}, []valuesRow{
		{name: "one port", value: "443"},
		{name: "a range", value: "8000-8080"},
		{name: "a list", value: "80,443,8000-8080"},
		{name: "the highest port", value: "65535"},
		{name: "past the highest port", value: "65536", checkRefuses: true, routerRefuses: true},
		{name: "a range the wrong way round", value: "8080-8000", checkRefuses: true, routerRefuses: true},
		{name: "a plus sign", value: "+80", checkRefuses: true, kept: "80"},
		{name: "a leading zero", value: "080", checkRefuses: true, routerRefuses: true},
		{name: "a range of one port", value: "80-80", checkRefuses: true, kept: "80"},
		{name: "a plus sign and a leading zero", value: "+80,080", checkRefuses: true, routerRefuses: true},
	})
}

// TestIntegrationBlockedWebsitesAreRouterOSNames holds the rule-domain rules
// (intent/names.go's nameShape) and Normalise's form of a website to what
// RouterOS takes as a static DNS name, the row a rule that blocks a website
// renders.
func TestIntegrationBlockedWebsitesAreRouterOSNames(t *testing.T) {
	r := newValuesRig(t)
	part := strings.Repeat("a", 63)
	keepInStep(t, valuesField{
		put: func(d *intent.Document, v string) {
			d.Rules = append(d.Rules, intent.Rule{Key: "values", Name: "Values", Enabled: true, Action: "block",
				Target: intent.Target{Type: "domain", Value: v}, Scope: intent.Scope{Type: "all"}, Direction: "outbound"})
		},
		get:      func(d *intent.Document) string { return d.Rules[len(d.Rules)-1].Target.Value },
		verbatim: true,
		sinks:    r.dnsSinks(),
	}, []valuesRow{
		{name: "in capitals with a dot at the end", value: "TikTok.COM."},
		{name: "a part of 63", value: part + ".com"},
		{name: "a part of 64", value: part + "a.com", checkRefuses: true, routerRefuses: true},
		{name: "253 in all", value: strings.Repeat(part+".", 3) + strings.Repeat("a", 61)},
		{name: "254 in all", value: strings.Repeat(part+".", 3) + strings.Repeat("a", 62), checkRefuses: true, routerRefuses: true},
	})
}

// TestIntegrationTheRouterNameFitsTheRouter holds the router-name rule
// (intent/names.go's routerName) to what RouterOS takes as the router's name
// and as the common name of the certificate the name is given to, which must
// then sign. Both count bytes, not letters: they take 64 plain letters, 32
// accented ones or 16 emoji, and refuse one more.
func TestIntegrationTheRouterNameFitsTheRouter(t *testing.T) {
	r := newValuesRig(t)
	identity := r.prop(valuesTarget{menu: "/system/identity", prop: "name", base: "aw-values-base"})
	identity.putBackAtEnd(t)
	d := valuesDocument(t)
	keepInStep(t, valuesField{
		put:      func(d *intent.Document, v string) { d.Router.Identity = v },
		get:      func(d *intent.Document) string { return d.Router.Identity },
		verbatim: true,
		sinks:    append(identity.sinks(), r.certSinks(t)...),
	}, []valuesRow{
		{name: "the default", value: d.Router.Identity, own: true},
		{name: "64 letters", value: strings.Repeat("a", 64)},
		{name: "65 letters", value: strings.Repeat("a", 65), checkRefuses: true, routerRefuses: true},
		{name: "32 letters of two bytes", value: strings.Repeat("é", 32)},
		{name: "33 letters of two bytes", value: strings.Repeat("é", 33), checkRefuses: true, routerRefuses: true},
		{name: "16 emoji of four bytes", value: strings.Repeat("🏠", 16)},
		{name: "17 emoji of four bytes", value: strings.Repeat("🏠", 17), checkRefuses: true, routerRefuses: true},
		{name: "none", value: "", checkRefuses: true, routerRefuses: true},
	})
}

// TestIntegrationNoneIsNotAValue holds the rules that refuse no time zone and
// no channel width (intent/lists.go's timeZone, intent/radio.go's
// channelWidth) to what RouterOS does with an empty one, and every width
// intent offers to the widths RouterOS takes.
func TestIntegrationNoneIsNotAValue(t *testing.T) {
	r := newValuesRig(t)
	t.Run("a time zone", func(t *testing.T) {
		clock := r.prop(valuesTarget{menu: "/system/clock", prop: "time-zone-name", base: "Etc/GMT+1"})
		clock.putBackAtEnd(t)
		d := valuesDocument(t)
		keepInStep(t, valuesField{
			put:      func(d *intent.Document, v string) { d.Router.Timezone = v },
			get:      func(d *intent.Document) string { return d.Router.Timezone },
			verbatim: true,
			sinks:    clock.sinks(),
		}, []valuesRow{
			{name: "a zone from Amberwall's list", value: d.Router.Timezone, own: true},
			{name: "UTC", value: "UTC"},
			{name: "in small letters", value: "europe/london"},
			{name: "none", value: "", checkRefuses: true, routerRefuses: true},
		})
	})
	for _, band := range []struct {
		key, routerBand string
		floor           int
	}{
		{"2g", "2ghz-ax", 2},
		{"5g", "5ghz-ax", 3},
	} {
		t.Run("a channel width at "+band.key, func(t *testing.T) {
			name := valuesMark + "-" + band.key
			id := r.scratch(t, "/interface/wifi/channel", map[string]string{"name": name, "band": band.routerBand, "width": "20/40/80/160mhz"})
			width := r.prop(valuesTarget{menu: "/interface/wifi/channel", id: id, find: "[find name=" + name + "]", prop: "width", base: "20/40/80/160mhz"})
			rows := []valuesRow{{name: "none", value: "", checkRefuses: true, routerRefuses: true}}
			for _, w := range intent.Widths(band.key) {
				rows = append(rows, valuesRow{name: "offered " + strings.ReplaceAll(w, "/", "-"), value: w, own: true})
			}
			// A list that shrank would ask RouterOS about fewer widths, and
			// pass on none.
			if len(rows)-1 < band.floor {
				t.Fatalf("intent offers %d widths at %s, where it offered %d when RouterOS was read", len(rows)-1, band.key, band.floor)
			}
			keepInStep(t, valuesField{
				put: func(d *intent.Document, v string) {
					radio := d.Wifi.Radios[band.key]
					radio.ChannelWidth = v
					d.Wifi.Radios[band.key] = radio
				},
				get:      func(d *intent.Document) string { return d.Wifi.Radios[band.key].ChannelWidth },
				verbatim: true,
				sinks:    width.sinks(),
			}, rows)
		})
	}
}

// ── the quotes ─────────────────────────────────────────────────────────────

// quotedPayloads are the values cmd/amberwalld's
// TestRenderAndRouterOSEscapeValuesAlike holds the two copies of RouterOS's
// escape to, with one change: where a payload would reboot the router if it
// got out of its quotes, it adds the row valuesRan instead, which a test can
// look for. And one more: a backslash and an n, which RouterOS reads as a
// line break inside quotes unless the backslash is escaped.
var quotedPayloads = []struct{ name, in string }{
	{"a plain name", "ether1"},
	{"a double quote", `ad"min`},
	{"a backslash", `ether\1`},
	{"a dollar sign", "$ether1"},
	{"all three side by side", `a\"b\$c`},
	{"the interface payload", "ether1] ; /ip/dns/static add name=" + valuesRan + " type=NXDOMAIN comment=" + valuesMark + " ; [find"},
	{"the user payload", `x" ; /ip/dns/static add name=` + valuesRan + ` type=NXDOMAIN comment=` + valuesMark + ` ; :put "`},
	{"empty", ""},
	{"a non-ASCII name", "Küche"},
	{"a backslash then n", `a\nb`},
}

// TestIntegrationQuotedValuesReadBackUnchanged puts each payload on the
// router the two ways Amberwall quotes a value, and reads it back unchanged:
// in a console command over SSH, quoted by routeros.Quote, and in a script
// run with /import, quoted by render.Quote. Nothing in a payload may run.
func TestIntegrationQuotedValuesReadBackUnchanged(t *testing.T) {
	r := newValuesRig(t)
	for _, tc := range quotedPayloads {
		t.Run(tc.name, func(t *testing.T) {
			// RouterOS drops every byte outside ASCII from a command it is
			// given over SSH, so :put "Küche" prints Kche there, and that
			// row is asked over /import alone. No command Amberwall sends over
			// SSH carries such a byte: the passwords it makes are ASCII, and
			// RouterOS refuses a user name that is not.
			if isASCII(tc.in) {
				out, err := r.admin.ExecRaw(r.ctx, ":put "+routeros.Quote(tc.in))
				if got := strings.TrimSuffix(out, "\n"); err != nil || got != tc.in {
					t.Errorf(":put %s over SSH printed %q, want %q (%v)", routeros.Quote(tc.in), got, tc.in, err)
				}
			}
			out, ran := r.run(t, `:put "aw-values<"`, ":put "+render.Quote(tc.in), `:put ">aw-values"`)
			_, rest, _ := strings.Cut(out, "aw-values<\n")
			got, _, _ := strings.Cut(rest, "\n>aw-values\n")
			if !ran || got != tc.in {
				t.Errorf(":put %s over /import printed %q, want %q: %s", render.Quote(tc.in), got, tc.in, strings.TrimSpace(out))
			}
			if n := r.drop(t, "ip/dns/static", "name="+valuesRan); n > 0 {
				t.Errorf("the value ran a command on the router: it added %s %d times", valuesRan, n)
			}
		})
	}
}

// isASCII reports whether every byte of s is ASCII.
func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// TestIntegrationTheTypedUserRunsNothingOnTheRouter signs in as the user a
// household types, and looks the session's own address up with it, as the
// take-over's preflight does (DefaultHostAddress). RouterOS signs in anything
// after a + in a user name as the user before it, so any text at all can
// reach the lookup; here it is a payload that would add valuesRan if it got
// out of its quotes. The lookup cuts the user at the +, so it finds the
// session, under the user before it, and the payload never reaches the
// router.
func TestIntegrationTheTypedUserRunsNothingOnTheRouter(t *testing.T) {
	r := newValuesRig(t)
	payload := `x" ; /ip/dns/static add name=` + valuesRan + ` type=NXDOMAIN comment=` + valuesMark + ` ; /user/active print where name="x`
	cfg := asAdmin(r.rig)
	signedIn := cfg.User
	cfg.User += "+" + payload
	s := dialCHR(t, r.rig, cfg)
	defer func() { _ = s.Close() }()
	t.Setenv("AW_HOST_IP", "")
	// A lookup that misses falls back to this host's own address, with a
	// warning: capture it, so the address never reaches the test output.
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	got, err := DefaultHostAddress(r.ctx, s, cfg.User)
	if err != nil {
		t.Fatalf("DefaultHostAddress: %v", err)
	}
	// got is not printed: on a miss it is this host's own address.
	if got != chrHostIP {
		t.Errorf("the lookup did not find this session, which RouterOS lists under %s", signedIn)
	}
	if n := r.drop(t, "ip/dns/static", "name="+valuesRan); n > 0 {
		t.Errorf("the typed user ran a command on the router: it added %s %d times", valuesRan, n)
	}
}
