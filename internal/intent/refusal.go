package intent

import "strings"

// Refusal is a write refused because the document breaks the rules: every
// problem, in the order they were found (spec §2.4). A writer wraps it behind
// its own sentinel, fmt.Errorf("%w: %w", sentinel, &Refusal{…}), so errors.Is
// still finds the sentinel and errors.As finds the problems. The API answers
// it with the first problem's sentence as the error and every problem's path
// and sentence beside it, so a form can place each one.
type Refusal struct {
	Problems []Problem
}

// Error is every problem's path and sentence, for logs and test output. Like
// Problem.String, it never includes a value.
func (r *Refusal) Error() string {
	msgs := make([]string, len(r.Problems))
	for i, p := range r.Problems {
		msgs[i] = p.String()
	}
	return strings.Join(msgs, "; ")
}
