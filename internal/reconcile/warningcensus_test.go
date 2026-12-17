package reconcile

// The warning census (M5c spec §4.1). Every rule id this package raises is
// classed here, and a rule's class is the method that raises it:
//
//   - p.fatal: "Blocked", guarded or not;
//   - p.risky: "Check this", and "Blocked" when the apply would run unguarded
//     (PredictInput.Strict). Only the rules that existed before M5c;
//   - p.strand: "Check this", even unguarded. A warning about other devices
//     is not a lockout.
//
// A rule the census does not class fails, and so does a row whose class the
// code disagrees with, or that no rule matches any more, and so does a
// promoted rule that promotedBeforeM5c does not list. To add a rule, raise it
// through p.fatal or p.strand, with its rule id and its sentence each written
// as one string literal, and add its row to warningCensus in the same commit.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// ruleClass is how a finding method levels the findings it raises.
type ruleClass string

const (
	classFatal         ruleClass = "fatal"
	classPromoted      ruleClass = "promoted under Strict"
	classNeverPromoted ruleClass = "never promoted"
)

// findingMethods is every predictor method that raises a finding, and the
// class of the rules it raises. The census and the household-words scan both
// walk exactly these calls.
var findingMethods = map[string]ruleClass{
	"fatal":  classFatal,
	"risky":  classPromoted,
	"strand": classNeverPromoted,
}

// warningCensus classes every rule id this package raises.
var warningCensus = map[string]ruleClass{
	// Blocked, guarded or not (p.fatal).
	"host-network":        classFatal,
	"mgmt-rule":           classFatal,
	"management-services": classFatal,
	"amberwall-user":      classFatal,
	"main-dhcp":           classFatal,
	"wan-addressing":      classFatal,
	"management-vlan":     classFatal,
	"ssid-network":        classFatal,
	"host-network-kind":   classFatal,
	"router-address":      classFatal,
	"host-wifi":           classFatal,
	"host-port":           classFatal,
	"held-value":          classFatal,

	// Check this, and Blocked when the apply would run unguarded (p.risky).
	"guest-dhcp":         classPromoted,
	"host-dhcp-range":    classPromoted,
	"main-subnet-change": classPromoted,
	"winbox-off":         classPromoted,
	"no-ssids":           classPromoted,
	"ssid-master-off":    classPromoted,
	"vpn-overlap":        classPromoted,

	// Check this, even unguarded (p.strand): Amberwall's own address, read
	// again at every review (launch-safety spec T4). Neither is a lockout.
	"host-address-changed": classNeverPromoted,
	"host-address-unread":  classNeverPromoted,

	// Check this, even unguarded (p.strand): what putting the router back
	// removes that someone added outside Amberwall (launch-safety spec O4).
	// It is not a lockout.
	"removes-additions": classNeverPromoted,

	// Check this, even unguarded (p.strand): a change to the radio the
	// Amberwall computer is connected through. It may drop off for a moment,
	// which is not a lockout.
	"host-radio": classNeverPromoted,

	// Check this, even unguarded (p.strand): a warning about other devices.
	"radio-off":      classNeverPromoted,
	"band-dropped":   classNeverPromoted,
	"wifi-off":       classNeverPromoted,
	"wifi-reconnect": classNeverPromoted,
	// A network's addresses, and remote access.
	"dhcp-range":       classNeverPromoted,
	"network-renumber": classNeverPromoted,
	"gateway-change":   classNeverPromoted,
	"vpn-reconnect":    classNeverPromoted,
	// The network ports.
	"port-removed": classNeverPromoted,
	"port-moved":   classNeverPromoted,
}

// promotedBeforeM5c is the promoted class as M5c found it, sorted. It is
// closed: a rule promoted before M5c keeps its promotion, and every rule M5c
// adds is fatal or never promoted (M5c spec §4.1).
var promotedBeforeM5c = []string{
	"guest-dhcp",
	"host-dhcp-range",
	"main-subnet-change",
	"no-ssids",
	"ssid-master-off",
	"vpn-overlap",
	"winbox-off",
}

// builtElsewhere is every function outside the finding methods that builds a
// Finding, and why the census does not class what it builds. An entry that
// builds no Finding any more fails, so it cannot outlive its reason. The
// household-words scan still reads what each one builds.
var builtElsewhere = map[string]string{
	"cacheSizeNote": "the review's memory note (dns-cache-size): Preview appends it after Predict, it is never promoted, and StartApply never checks it",
}

// findingCallFloor is how many finding calls this package held when the census
// was written (M5c Task 9): nine p.fatal and seven p.risky, raising 15 rule ids.
// A walk that finds fewer has stopped seeing them.
const findingCallFloor = 16

// findingCall is one call to a finding method in this package's code.
type findingCall struct {
	method string         // a key of findingMethods
	at     token.Position // where the call is
	rule   *ast.BasicLit  // the rule id; nil unless it is a string literal
	format *ast.BasicLit  // the sentence; nil unless it is a string literal
}

// packageFiles parses every Go file in this package that is not a test.
func packageFiles(t *testing.T, fset *token.FileSet) []*ast.File {
	t.Helper()
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		files = append(files, f)
	}
	return files
}

// packageFindingCalls is every call to a finding method in this package's
// code, in file order. It fails the test when it finds fewer than
// findingCallFloor, so no scan built on it can pass by seeing nothing.
func packageFindingCalls(t *testing.T) []findingCall {
	t.Helper()
	fset := token.NewFileSet()
	var calls []findingCall
	for _, file := range packageFiles(t, fset) {
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if _, ok := findingMethods[sel.Sel.Name]; !ok {
				return true
			}
			c := findingCall{method: sel.Sel.Name, at: fset.Position(call.Pos())}
			if len(call.Args) > 0 {
				c.rule = stringLit(call.Args[0])
			}
			if len(call.Args) > 1 {
				c.format = stringLit(call.Args[1])
			}
			calls = append(calls, c)
			return true
		})
	}
	if len(calls) < findingCallFloor {
		t.Fatalf("the walk found %d finding calls in this package, want at least %d: it has stopped seeing them", len(calls), findingCallFloor)
	}
	return calls
}

// stringLit is e when e is a string literal, and nil otherwise: a constant, a
// concatenation or a variable is not something a scan can read.
func stringLit(e ast.Expr) *ast.BasicLit {
	if lit, ok := e.(*ast.BasicLit); ok && lit.Kind == token.STRING {
		return lit
	}
	return nil
}

// isFindingMethod reports whether decl is one of the predictor's finding
// methods.
func isFindingMethod(decl ast.Decl) bool {
	fn, ok := decl.(*ast.FuncDecl)
	if !ok || fn.Recv == nil || len(fn.Recv.List) != 1 {
		return false
	}
	star, ok := fn.Recv.List[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	recv, ok := star.X.(*ast.Ident)
	_, method := findingMethods[fn.Name.Name]
	return ok && recv.Name == "predictor" && method
}

// buildsFinding reports whether lit is a Finding, or a []Finding with
// elements.
func buildsFinding(lit *ast.CompositeLit) bool {
	switch typ := lit.Type.(type) {
	case *ast.Ident:
		return typ.Name == "Finding"
	case *ast.ArrayType:
		elt, ok := typ.Elt.(*ast.Ident)
		return ok && elt.Name == "Finding" && len(lit.Elts) > 0
	}
	return false
}

// findingLiteral is one Finding built outside the finding methods. Only the
// functions builtElsewhere names may build one.
type findingLiteral struct {
	owner   string         // the function that builds it
	at      token.Position // where the literal is
	rule    *ast.BasicLit  // its Rule; nil unless it is a string literal
	message *ast.BasicLit  // its Message; nil unless it is a string literal
}

// packageFindingLiterals is every Finding this package's code builds outside
// the finding methods. It fails the test unless it also finds one inside each
// finding method, and one in each function builtElsewhere names, so no scan
// built on it can pass by seeing nothing, and no exemption outlives its
// reason.
func packageFindingLiterals(t *testing.T) []findingLiteral {
	t.Helper()
	fset := token.NewFileSet()
	inMethods := 0
	built := map[string]bool{}
	var elsewhere []findingLiteral
	for _, file := range packageFiles(t, fset) {
		for _, decl := range file.Decls {
			owner := "a package-level declaration"
			if fn, ok := decl.(*ast.FuncDecl); ok {
				owner = fn.Name.Name
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				lit, ok := n.(*ast.CompositeLit)
				if !ok || !buildsFinding(lit) {
					return true
				}
				if isFindingMethod(decl) {
					inMethods++
					return true
				}
				built[owner] = true
				elsewhere = append(elsewhere, findingLiteral{owner: owner, at: fset.Position(lit.Pos()),
					rule: literalField(lit, "Rule"), message: literalField(lit, "Message")})
				return true
			})
		}
	}
	if inMethods < len(findingMethods) {
		t.Fatalf("the walk found %d Finding literals inside the finding methods, want at least %d: it has stopped seeing them",
			inMethods, len(findingMethods))
	}
	for _, owner := range slices.Sorted(maps.Keys(builtElsewhere)) {
		if !built[owner] {
			t.Fatalf("builtElsewhere exempts %s, which builds no Finding: delete the exemption", owner)
		}
	}
	return elsewhere
}

// literalField is lit's value for the field key when that value is a string
// literal, and nil otherwise.
func literalField(lit *ast.CompositeLit, key string) *ast.BasicLit {
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if id, ok := kv.Key.(*ast.Ident); ok && id.Name == key {
			return stringLit(kv.Value)
		}
	}
	return nil
}

func TestWarningCensus(t *testing.T) {
	calls := packageFindingCalls(t)

	t.Run("every rule is classed by the method that raises it", func(t *testing.T) {
		raisedBy := map[string][]findingCall{}
		for _, c := range calls {
			if c.rule == nil {
				t.Errorf("p.%s at %s: the rule id is not a string literal, so the census cannot class it", c.method, c.at)
				continue
			}
			id, err := strconv.Unquote(c.rule.Value)
			if err != nil {
				t.Fatalf("p.%s at %s: %v", c.method, c.at, err)
			}
			raisedBy[id] = append(raisedBy[id], c)
		}
		for _, id := range slices.Sorted(maps.Keys(raisedBy)) {
			class, ok := warningCensus[id]
			if !ok {
				c := raisedBy[id][0]
				t.Errorf("rule %q (p.%s at %s) is not in warningCensus: class it %s, %s or %s (M5c spec §4.1)",
					id, c.method, c.at, classFatal, classPromoted, classNeverPromoted)
				continue
			}
			for _, c := range raisedBy[id] {
				if got := findingMethods[c.method]; got != class {
					t.Errorf("rule %q is raised by p.%s at %s, which makes it %s, but warningCensus classes it %s",
						id, c.method, c.at, got, class)
				}
			}
		}
		for _, id := range slices.Sorted(maps.Keys(warningCensus)) {
			if _, ok := raisedBy[id]; !ok {
				t.Errorf("warningCensus classes %q, but nothing in this package raises it: delete the row, or raise the rule", id)
			}
		}
	})

	t.Run("only the rules promoted before M5c are promoted", func(t *testing.T) {
		var promoted []string
		for _, id := range slices.Sorted(maps.Keys(warningCensus)) {
			if warningCensus[id] == classPromoted {
				promoted = append(promoted, id)
			}
		}
		if !slices.Equal(promoted, promotedBeforeM5c) {
			t.Errorf("the promoted rules are %q, want %q: a rule M5c adds raises through p.fatal or p.strand, and a rule promoted before M5c keeps its promotion (M5c spec §4.1)",
				promoted, promotedBeforeM5c)
		}
	})

	t.Run("every finding method levels as its class says", func(t *testing.T) {
		raise := map[string]func(p *predictor){
			"fatal":  func(p *predictor) { p.fatal("census-probe", "a sentence") },
			"risky":  func(p *predictor) { p.risky("census-probe", "a sentence") },
			"strand": func(p *predictor) { p.strand("census-probe", "a sentence") },
		}
		// Each class's level without Strict, then with it.
		levels := map[ruleClass][2]string{
			classFatal:         {"fatal", "fatal"},
			classPromoted:      {"risky", "fatal"},
			classNeverPromoted: {"risky", "risky"},
		}
		for _, method := range slices.Sorted(maps.Keys(findingMethods)) {
			class := findingMethods[method]
			call, ok := raise[method]
			if !ok {
				t.Errorf("findingMethods names p.%s, but this test cannot raise it: add it to raise", method)
				continue
			}
			for i, strict := range []bool{false, true} {
				p := &predictor{in: PredictInput{Strict: strict}}
				call(p)
				if len(p.findings) != 1 || p.findings[0].Level != levels[class][i] {
					t.Errorf("p.%s with Strict=%v raised %+v, want one %q finding: it is %s",
						method, strict, p.findings, levels[class][i], class)
				}
			}
		}
	})

	t.Run("a finding is only built inside a finding method", func(t *testing.T) {
		for _, f := range packageFindingLiterals(t) {
			if builtElsewhere[f.owner] == "" {
				t.Errorf("%s: %s builds a Finding outside p.fatal, p.risky and p.strand, so the census cannot see its rule: raise it through one of them",
					f.at, f.owner)
			}
		}
	})
}
