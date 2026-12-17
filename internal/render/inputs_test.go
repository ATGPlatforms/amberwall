package render

import (
	"encoding/json"
	"reflect"
	"testing"
)

// secretParams are the Params a version's inputs leave out. A version stores
// its inputs in the clear (M5b spec §6.1), so these two never join them.
var secretParams = map[string]bool{"AmberwallPassword": true, "AdminPassword": true}

// TestInputsCarryEveryParamButTheSecrets holds Params and Inputs together. The
// leftovers pass re-renders a version from the inputs it recorded, so a
// parameter Params gains and Inputs lacks would re-render every version with
// that parameter's zero value, and a secret Inputs gains would be written to
// the database in the clear.
func TestInputsCarryEveryParamButTheSecrets(t *testing.T) {
	pt, it := reflect.TypeFor[Params](), reflect.TypeFor[Inputs]()
	if pt.NumField() < 7 {
		t.Fatalf("Params has %d fields, want at least 7: this check lost its input", pt.NumField())
	}
	for i := range pt.NumField() {
		f := pt.Field(i)
		g, ok := it.FieldByName(f.Name)
		switch {
		case secretParams[f.Name] && ok:
			t.Errorf("Inputs carries %s, a secret: a version's inputs are stored in the clear", f.Name)
		case !secretParams[f.Name] && !ok:
			t.Errorf("Params.%s is not in Inputs: a version would re-render without it", f.Name)
		case ok && g.Type != f.Type:
			t.Errorf("Inputs.%s is a %s, Params.%s a %s", f.Name, g.Type, f.Name, f.Type)
		}
	}
	for i := range it.NumField() {
		if _, ok := pt.FieldByName(it.Field(i).Name); !ok {
			t.Errorf("Inputs.%s is not a Params field", it.Field(i).Name)
		}
	}
}

// TestInputsRoundTrip takes the secrets out and puts them back. Every field
// of the fixture is set, so a field either method forgets to copy comes back
// zero and fails here.
func TestInputsRoundTrip(t *testing.T) {
	p := Params{HostIP: "192.168.88.10", SyslogTarget: "192.168.88.254", SyslogPort: 5514, AmberwallPassword: "service-password",
		AdminPassword: "admin-password", SSHPublicKeyFile: "aw-7.pub", CertName: "aw-rest-7", DNSCacheKiB: 65536}
	v := reflect.ValueOf(p)
	for i := range v.NumField() {
		if v.Field(i).IsZero() {
			t.Fatalf("the fixture leaves Params.%s zero, so a forgotten copy of it would pass", v.Type().Field(i).Name)
		}
	}
	if got := p.Inputs().Params(p.AmberwallPassword, p.AdminPassword); got != p {
		t.Fatalf("round trip = %+v\nwant         %+v", got, p)
	}
	// What the caller built, not what withDefaults makes of it: a default a
	// later Amberwall changes has to re-render as the new default, because
	// that is what the later Amberwall writes.
	if got := (Params{}).Inputs(); got != (Inputs{}) {
		t.Errorf("Params{}.Inputs() = %+v, want the zero Inputs: the defaults were recorded", got)
	}
}

// TestInputsStoredForm pins the JSON a version stores. The names are a stored
// format: renaming one makes every recorded version read back without that
// input.
func TestInputsStoredForm(t *testing.T) {
	in := Inputs{HostIP: "192.168.88.10", SyslogTarget: "192.168.88.254", SyslogPort: 5514, SSHPublicKeyFile: "aw-7.pub",
		CertName: "aw-rest-7", DNSCacheKiB: 65536}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"hostIP":"192.168.88.10","syslogTarget":"192.168.88.254","syslogPort":5514,"sshPublicKeyFile":"aw-7.pub","certName":"aw-rest-7","dnsCacheKiB":65536}`
	if string(b) != want {
		t.Fatalf("stored form = %s\nwant          %s", b, want)
	}
	var back Inputs
	if err := json.Unmarshal([]byte(want), &back); err != nil || back != in {
		t.Fatalf("reading %s back = %+v (%v), want %+v", want, back, err, in)
	}
}
