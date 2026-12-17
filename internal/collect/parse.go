package collect

import (
	"fmt"
	"strconv"
)

// ParseUptime parses RouterOS uptime strings ("1w3d13h50m59s"; a trailing
// "…ms" part is ignored) into seconds. Spike binding: typed getters, never
// pretty strings — junk is an error, not zero.
func ParseUptime(s string) (int64, error) {
	if s == "" {
		return 0, fmt.Errorf("collect: empty uptime")
	}
	var total int64
	i := 0
	for i < len(s) {
		j := i
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			j++
		}
		if j == i || j == len(s) {
			return 0, fmt.Errorf("collect: bad uptime %q", s)
		}
		n, err := strconv.ParseInt(s[i:j], 10, 64)
		if err != nil {
			return 0, err
		}
		unit := s[j]
		next := j + 1
		switch {
		case unit == 'm' && next < len(s) && s[next] == 's': // milliseconds — ignore
			next++
		case unit == 'w':
			total += n * 7 * 86400
		case unit == 'd':
			total += n * 86400
		case unit == 'h':
			total += n * 3600
		case unit == 'm':
			total += n * 60
		case unit == 's':
			total += n
		default:
			return 0, fmt.Errorf("collect: bad uptime unit %q in %q", unit, s)
		}
		i = next
	}
	return total, nil
}

// parseUint decodes an exact decimal counter; "" (property absent on this
// interface type) reads as 0, anything else must parse exactly.
func parseUint(s string) (uint64, error) {
	if s == "" {
		return 0, nil
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("collect: bad counter %q: %w", s, err)
	}
	return v, nil
}

// parseInt decodes an exact decimal integer ("" reads as 0).
func parseInt(s string) (int, error) {
	if s == "" {
		return 0, nil
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("collect: bad integer %q: %w", s, err)
	}
	return v, nil
}
