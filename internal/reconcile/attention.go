package reconcile

import (
	"context"
	"errors"
	"log/slog"
	"strings"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

// Attention is spec §2.5's list of the settings that need attention: the
// strict tier's problems in the current version's document. They stay where
// they are (a grandfathered value is kept, and a change beside it is still
// saved, ⚑7), so this is where the household learns of them.
//
// intent.Check is Validate and the strict tier together. A stored version
// passed Validate when it was written, and Validate never tightens, so Check
// gives the strict tier's problems alone (ruling PW-29). The pending change
// is not asked: its problems are its writer's to refuse.
//
// With nothing applied yet there is nothing to attend to, which is an empty
// list rather than ErrNotManaged: the Maintain screen asks on mount, before it
// knows whether the router is managed.
func (m *Manager) Attention(ctx context.Context) ([]intent.Problem, error) {
	doc, _, err := m.currentDoc(ctx)
	if errors.Is(err, ErrNotManaged) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return intent.Check(doc), nil
}

// LogAttention writes spec §2.5's log line: one warning listing the settings
// that need attention, or nothing when none do. cmd/amberwalld calls it once
// at startup, and every version that becomes current calls it again
// (recordVersion and RecordTakeover), reading the version back from the
// store, so the line says exactly what GET /intent/attention answers.
func (m *Manager) LogAttention(ctx context.Context) {
	problems, err := m.Attention(ctx)
	if err != nil {
		// A store that cannot be read is not a version that needs nothing.
		slog.Warn("the settings that need attention could not be read", "err", err)
		return
	}
	logAttention(problems)
}

// logAttention is the line itself. Each setting is its path and its sentence
// (Problem.String), never its value: a value can be a secret, which is why a
// Problem keeps it unexported.
func logAttention(problems []intent.Problem) {
	if len(problems) == 0 {
		return
	}
	settings := make([]string, len(problems))
	for i, p := range problems {
		settings[i] = p.String()
	}
	slog.Warn("some settings need attention", "settings", strings.Join(settings, " | "))
}
