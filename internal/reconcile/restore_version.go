package reconcile

import (
	"context"

	"github.com/ATGPlatforms/amberwall/internal/store"
)

// KeepRestoreVersion is ⚑2 (M5c spec §3.9), Disconnect's first write: it
// copies router.current_version, which Disconnect then deletes with the rest
// of router.*, into render.restore_version, which Disconnect keeps. After the
// router has been reset, the take-over offers to restore that version's
// settings (internal/takeover's RestoreSaved), and RecordTakeover withdraws
// the offer once a take-over completes.
//
// A router with no current version, one Amberwall connected to but never set
// up, keeps nothing: the settings an earlier Disconnect kept stay on offer.
func KeepRestoreVersion(ctx context.Context, st *store.Store) error {
	current, ok, err := st.Settings.Get(ctx, SettingCurrentVersion)
	if err != nil || !ok {
		return err
	}
	return st.Settings.Set(ctx, SettingRestoreVersion, current)
}
