package feeds

// ListFile is one enabled list's names, as ParseList left them on disk.
type ListFile struct {
	Key   string
	Names []string
}

// Matcher answers "which list has this name" with the router's own rule: an
// adlist matches the queried name exactly, byte for byte, and nothing else
// (spec §4, D9). There is deliberately no subdomain clause and no case
// folding: RouterOS 7.24.1 sent www.blocked.example and BLOCKED.EXAMPLE
// upstream unmatched, and a matcher that claimed otherwise would put a
// "Blocked by HaGeZi Light" row in the log next to a page that loaded fine.
type Matcher struct {
	index map[string]string
}

// NewMatcher indexes the lists in order, so the first list carrying a name is
// the one credited for it — the same list the router's own match-count
// credits, because the renderer emits the curated rows before the custom ones
// and the router loads them in that order.
func NewMatcher(lists []ListFile) *Matcher {
	// Sized from the inputs: the three shipped lists are about 220 000 names
	// between them, and a map that grows into that rehashes a dozen times on
	// every apply and every cycle.
	names := 0
	for _, l := range lists {
		names += len(l.Names)
	}
	m := &Matcher{index: make(map[string]string, names)}
	for _, l := range lists {
		for _, n := range l.Names {
			if _, taken := m.index[n]; !taken {
				m.index[n] = l.Key
			}
		}
	}
	return m
}

// Match reports the list that carries name, comparing it exactly as the
// router logged it. A nil Matcher — which is what the engine holds between
// start-up and the first successful fetch — matches nothing rather than
// panicking on the syslog goroutine.
func (m *Matcher) Match(name string) (listKey string, ok bool) {
	if m == nil || name == "" {
		return "", false
	}
	key, ok := m.index[name]
	return key, ok
}

// Len is the number of distinct names the matcher holds.
func (m *Matcher) Len() int {
	if m == nil {
		return 0
	}
	return len(m.index)
}
