package intent

import "strings"

// websiteAllows holds O5 of the launch-safety spec: a website allow applies
// to every device, at all times. The renderer gives one a lookup row alone,
// which has no time and no scope (render/firewall.go's rule,
// RuleHasFilterRow), so the name goes through for every device at every hour
// whatever the rule says, and times or a scope on it only mislead. A rule
// saved with either before this rule is grandfathered, and a write that
// brings either, or changes the one a rule has, is refused (CheckChange). The
// value of the times is the days and the hours, and of the scope its kind
// and what it names.
func (v *validator) websiteAllows(d *Document) {
	for i, r := range d.Rules {
		if r.Action != "allow" || r.Target.Type != "domain" {
			continue
		}
		p := item("rules", r.Key, i)
		if s := r.Schedule; s != nil {
			v.addf(p+".schedule", "rule-website-allow-times", strings.Join(s.Days, ",")+" "+s.From+"-"+s.To, "A website allow applies at all times, so it can't have times.")
		}
		if r.Scope.Type != "all" {
			v.addf(p+".scope", "rule-website-allow-scope", r.Scope.Type+":"+r.Scope.Ref, "A website allow applies to every device, so it can't be limited to some.")
		}
	}
}
