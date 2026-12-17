package render

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

func TestLineOmitsNotSet(t *testing.T) {
	add := Object{Menu: "/ip/firewall/filter", Op: "add", Key: "rule:x",
		Props: map[string]string{"chain": "forward", "action": "drop", "time": NotSet}}
	set := Object{Menu: "/interface/wifi/configuration", Op: "set", Target: "[find name=aw-cfg-home-2g]",
		Key: "wifi:cfg:home:2g", Props: map[string]string{"ssid": "MyHome", "tx-power": NotSet}}
	for _, c := range []struct {
		o    Object
		want string
	}{
		{add, "/ip/firewall/filter add chain=forward action=drop comment=aw:rule:x"},
		{set, "/interface/wifi/configuration set [find name=aw-cfg-home-2g] ssid=MyHome comment=aw:wifi:cfg:home:2g"},
	} {
		got := c.o.Line()
		if got != c.want {
			t.Errorf("line:\n got %q\nwant %q", got, c.want)
		}
		if strings.Contains(got, "\x1f") {
			t.Errorf("line %q carries the marker's control character", got)
		}
	}
}

func TestCheckMarkersAcceptsNotSetOnlyWhereItCanBeCleared(t *testing.T) {
	filter := func(props map[string]string) Object {
		return Object{Menu: "/ip/firewall/filter", Op: "add", Key: "rule:x", Props: props}
	}
	for _, c := range []struct {
		name  string
		o     Object
		clear bool
	}{
		{"an Unsettable property of a managed row", filter(map[string]string{"time": NotSet}), true},
		// RouterOS ignores "!log" without an error (spec §2).
		{"a property RouterOS cannot clear", filter(map[string]string{"log": NotSet}), false},
		{"a singleton", Object{Menu: "/ip/dns", Op: "set", Props: map[string]string{"use-doh-server": NotSet}}, false},
		{"a menu Amberwall does not manage",
			Object{Menu: "/certificate", Op: "add", Props: map[string]string{"name": NotSet}}, false},
		{"the marker inside a longer value", filter(map[string]string{"time": "9h-17h" + NotSet}), false},
		{"the marker as a key", filter(map[string]string{NotSet: ""}), false},
		{"the marker in a raw line", Object{Op: "raw", Raw: "/system/note set note=" + NotSet}, false},
	} {
		err := checkMarkers(&ResourceSet{Objects: []Object{c.o}})
		if c.clear && err != nil {
			t.Errorf("%s: refused: %v", c.name, err)
		}
		if !c.clear && !errors.Is(err, ErrMisplacedNotSet) {
			t.Errorf("%s: err = %v, want ErrMisplacedNotSet", c.name, err)
		}
	}
}

// TestRenderRefusesAMarkerTypedIntoTheDocument: Validate only requires the
// identity to be non-empty, so a typed marker reaches the renderer, which must
// refuse it rather than send it.
func TestRenderRefusesAMarkerTypedIntoTheDocument(t *testing.T) {
	for _, identity := range []string{"home" + NotSet, NotSet} {
		doc := loadDoc(t, "hap-ax3-home.yaml")
		doc.Router.Identity = identity
		if _, err := Render(doc, testParams); !errors.Is(err, ErrMisplacedNotSet) {
			t.Errorf("identity %q: Render err = %v, want ErrMisplacedNotSet", identity, err)
		}
		if _, err := TakeoverScript(doc, testParams); !errors.Is(err, ErrMisplacedNotSet) {
			t.Errorf("identity %q: TakeoverScript err = %v, want ErrMisplacedNotSet", identity, err)
		}
	}
}

// TestCheckWifiSecurityRefusesAnOpenNetwork: a set that would put a Wi-Fi
// network on the air open is refused, whatever built it: a security profile
// with no authentication types or no password, or a switched-on radio or
// interface whose configuration names no security profile, or one the set
// doesn't hold. The idle configuration names none, and passes only because
// the radio that carries it is switched off. The refusal never names the
// password.
func TestCheckWifiSecurityRefusesAnOpenNetwork(t *testing.T) {
	const passphrase = "a long passphrase"
	security := func(props map[string]string) Object {
		return Object{Menu: "/interface/wifi/security", Op: "add", Key: "wifi:sec:home", Props: props}
	}
	home := Object{Menu: "/interface/wifi/configuration", Op: "add", Key: "wifi:cfg:home:2g",
		Props: map[string]string{"name": "aw-cfg-home-2g", "ssid": "MyHome", "security": "aw-sec-home"}}
	idle := Object{Menu: "/interface/wifi/configuration", Op: "add", Key: "wifi:idle:2g",
		Props: map[string]string{"name": "aw-idle-2g", "mode": "ap", "ssid": "aw-idle-2g"}}
	radio := func(configuration, disabled string) Object {
		return Object{Menu: "/interface/wifi", Op: "set", Target: "[find default-name=wifi2]", Key: "wifi:radio:2g",
			Props: map[string]string{"configuration": configuration, "disabled": disabled}}
	}
	complete := security(map[string]string{"name": "aw-sec-home", "authentication-types": "wpa2-psk", "passphrase": passphrase})
	for _, c := range []struct {
		name    string
		objects []Object
		open    bool
	}{
		{"a network with its security", []Object{complete, home, radio("aw-cfg-home-2g", "no")}, false},
		{"no authentication types",
			[]Object{security(map[string]string{"name": "aw-sec-home", "authentication-types": "", "passphrase": passphrase})}, true},
		{"authentication types left out",
			[]Object{security(map[string]string{"name": "aw-sec-home", "passphrase": passphrase})}, true},
		{"no password",
			[]Object{security(map[string]string{"name": "aw-sec-home", "authentication-types": "wpa2-psk", "passphrase": ""})}, true},
		{"the idle configuration on a radio switched off", []Object{idle, radio("aw-idle-2g", "yes")}, false},
		{"the idle configuration on a radio switched on", []Object{idle, radio("aw-idle-2g", "no")}, true},
		{"a radio switched on that doesn't say it is", []Object{idle,
			{Menu: "/interface/wifi", Op: "set", Target: "[find default-name=wifi2]", Key: "wifi:radio:2g",
				Props: map[string]string{"configuration": "aw-idle-2g"}}}, true},
		{"a network's own interface on a configuration with no security", []Object{idle,
			{Menu: "/interface/wifi", Op: "add", Key: "wifi:if:guest:2g",
				Props: map[string]string{"name": "wifi2-guest", "master-interface": "wifi2", "configuration": "aw-idle-2g", "disabled": "no"}}}, true},
		{"a radio switched on, on a configuration the set doesn't hold", []Object{complete, radio("aw-cfg-gone-2g", "no")}, true},
	} {
		err := checkWifiSecurity(&ResourceSet{Objects: c.objects})
		if !c.open && err != nil {
			t.Errorf("%s: refused: %v", c.name, err)
		}
		if c.open && !errors.Is(err, ErrOpenWifi) {
			t.Errorf("%s: err = %v, want ErrOpenWifi", c.name, err)
		}
		if err != nil && strings.Contains(err.Error(), passphrase) {
			t.Errorf("%s: the refusal names the password: %v", c.name, err)
		}
	}
}

// TestRenderChecksTheSetForAnOpenNetwork: no document the rules accept renders
// an open network, so no document can show that Render runs checkWifiSecurity.
// Its source does: Render refuses with an UnrenderableError when it does, as
// it does for checkMarkers, on the condition that the check's error is set.
func TestRenderChecksTheSetForAnOpenNetwork(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "render.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	// refused holds each check whose error Render hands back as an
	// UnrenderableError: if err := check(...); err != nil { return nil, &UnrenderableError{...} }.
	refused := map[string]bool{}
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Name.Name != "Render" {
			continue
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			s, ok := n.(*ast.IfStmt)
			if !ok || len(s.Body.List) != 1 {
				return true
			}
			init, ok := s.Init.(*ast.AssignStmt)
			ret, isReturn := s.Body.List[0].(*ast.ReturnStmt)
			if !ok || !isReturn || len(init.Rhs) != 1 || len(ret.Results) != 2 {
				return true
			}
			call, ok := init.Rhs[0].(*ast.CallExpr)
			ref, isRef := ret.Results[1].(*ast.UnaryExpr)
			if !ok || !isRef {
				return true
			}
			id, ok := call.Fun.(*ast.Ident)
			lit, isLit := ref.X.(*ast.CompositeLit)
			if !ok || !isLit {
				return true
			}
			// A guard that tests anything but the check's error != nil has
			// the same shape, and refuses when it shouldn't, or never.
			if types.ExprString(s.Cond) != types.ExprString(init.Lhs[0])+" != nil" {
				return true
			}
			if typ, ok := lit.Type.(*ast.Ident); ok && typ.Name == "UnrenderableError" {
				refused[id.Name] = true
			}
			return true
		})
	}
	for _, check := range []string{"checkMarkers", "checkWifiSecurity"} {
		if !refused[check] {
			t.Errorf("Render does not refuse with an UnrenderableError when %s does", check)
		}
	}
}

// TestRenderPutsAnUnusedBandOnTheIdleConfiguration: a band no network uses,
// or no network at all, renders. Its radio carries the idle configuration,
// which has no security profile, and is switched off.
func TestRenderPutsAnUnusedBandOnTheIdleConfiguration(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(*intent.Document)
	}{
		{"no network on 2.4 GHz", func(d *intent.Document) {
			for i := range d.Wifi.SSIDs {
				d.Wifi.SSIDs[i].Bands = []string{"5g"}
			}
		}},
		{"no network at all", func(d *intent.Document) { d.Wifi.SSIDs = nil }},
	} {
		doc := loadDoc(t, "hap-ax3-home.yaml")
		c.edit(doc)
		set, err := Render(doc, testParams)
		if err != nil {
			t.Errorf("%s: Render: %v", c.name, err)
			continue
		}
		found := false
		for _, o := range set.Objects {
			if o.Key == "wifi:radio:2g" {
				found = true
				if o.Props["configuration"] != "aw-idle-2g" || o.Props["disabled"] != "yes" {
					t.Errorf("%s: the 2.4 GHz radio states %v, want the idle configuration, switched off", c.name, o.Props)
				}
			}
		}
		if !found {
			t.Errorf("%s: no 2.4 GHz radio row in %v", c.name, set.Lines())
		}
	}
}
