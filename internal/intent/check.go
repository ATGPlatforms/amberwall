package intent

// Check is the strict tier (spec §2.1): Validate's problems, first and all of
// them, then every rule of spec §2.3 that Validate does not hold. Validate
// stays the render gate and never tightens; Check is what a write asks. The
// take-over and Adopt refuse every problem Check finds; every other write
// asks CheckChange. Check never changes d.
func Check(d *Document) []Problem {
	return append(Validate(d), strictProblems(d)...)
}

// CheckChange is what a write must refuse (spec §2.1, ⚑7): every problem
// Validate finds in after, as today, and every problem of the strict tier that
// after has and before, the document the write started from, does not. So an
// edit beside a grandfathered value is saved, and a write that brings a
// problem, or changes a refused value to another, is refused. A write with no
// document to start from passes a nil before, and is refused for every
// problem Check finds.
func CheckChange(before, after *Document) []Problem {
	var had []Problem
	if before != nil {
		had = strictProblems(before)
	}
	problems := append(Validate(after), Introduced(had, strictProblems(after))...)
	return append(problems, WANMoved(before, after)...)
}

// Introduced is the problems in after that before does not have (spec §2.1
// ⚑7). The same problem is the same path, the same rule and the same value.
// The sentence is not compared: renaming a network changes the words of a
// problem inside it, not the problem. Each problem in before accounts for one
// in after, so a second copy of a grandfathered problem is a new one. A
// secret's value is compared here, and shown nowhere.
func Introduced(before, after []Problem) []Problem {
	type same struct{ path, rule, value string }
	had := map[same]int{}
	for _, p := range before {
		had[same{p.Path, p.Rule, p.value}]++
	}
	var out []Problem
	for _, p := range after {
		if k := (same{p.Path, p.Rule, p.value}); had[k] > 0 {
			had[k]--
			continue
		}
		out = append(out, p)
	}
	return out
}

// strictProblems is the strict tier's own problems, without Validate's.
func strictProblems(d *Document) []Problem {
	v := &validator{}
	v.strict(d)
	return v.problems
}

// HardwareProblems is the strict tier's three hardware rules alone (Any
// MikroTik spec D1): the document checked against its own part. Rollback
// calls it on its own, after grafting the current router's part into the
// version it was asked to roll back to (Task 9).
func HardwareProblems(d *Document) []Problem {
	v := &validator{}
	v.hardware(d)
	return v.problems
}

// WANMoved is the strict tier's rule that the internet port is fixed once
// the router is set up (Any MikroTik spec D1): a write that starts from a
// document whose internet port differs from the one it lands on is refused.
// That is what the removed ether1 rule guaranteed; the Network screen shows
// the port read-only and its patch has no port field, so the only way to
// meet this is an import. before nil — a write with nothing to start from —
// moves nothing.
func WANMoved(before, after *Document) []Problem {
	if before == nil || before.WAN.Interface == after.WAN.Interface {
		return nil
	}
	return []Problem{{
		Path: "wan.interface", Rule: "wan-interface-moved", value: after.WAN.Interface,
		Message: "The internet port is fixed once the router is set up. To use another, set the router up again.",
	}}
}

// strict holds the rules of spec §2.3 that Validate does not. A new value rule
// is one more call here, never a line in Validate, because Validate never
// tightens. The every-string rule goes first, so a value with a hidden
// character in it is named for that first.
func (v *validator) strict(d *Document) {
	v.text(d)
	v.timeZone(d)
	v.country(d)
	v.radios(d)
	v.addresses(d)
	v.ruleDomains(d)
	v.rulePorts(d)
	v.websiteAllows(d)
	v.localNames(d)
	v.routerName(d)
	v.passphrases(d)
	v.urls(d)
	v.endpointHost(d)
	v.leaseTimes(d)
	v.hardware(d)
}
