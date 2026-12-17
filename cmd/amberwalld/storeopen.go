package main

import (
	"errors"
	"fmt"
	"syscall"

	"github.com/ATGPlatforms/amberwall/internal/store"
	"github.com/ATGPlatforms/amberwall/internal/version"
)

// openFailure is what serve and the commands print when store.Open refuses,
// in the words of the launch-safety spec (O7, O8). Any other error is printed
// as it is.
func openFailure(err error, dataDir string) string {
	var newer *store.NewerDatabaseError
	var failed *store.PreMigrationCopyError
	switch {
	case errors.As(err, &newer):
		return newerDatabaseWords(newer)
	case errors.As(err, &failed):
		return "Amberwall needs to upgrade its database, and saves a copy first. The copy failed (" +
			failureReason(failed.Err) + "), so nothing was changed. Free some space in " + dataDir +
			", then start Amberwall again."
	case errors.Is(err, store.ErrMigrationsPending):
		return "Start the server once to upgrade the database."
	case errors.Is(err, store.ErrKeyMismatch):
		return "This master key doesn't match the database. Nothing was changed."
	}
	return err.Error()
}

// newerDatabaseWords refuses a database that a newer Amberwall has migrated.
// It points at the backup the household made before upgrading (docs spec
// §6.8): the copies Amberwall saves before a migration have no command that
// puts one back, a backup leaves the backups folder out, and the image has
// no shell to copy with — so naming a copy's path tells them to do the one
// thing nothing can do. The copies are still made and kept, as O7 says.
func newerDatabaseWords(e *store.NewerDatabaseError) string {
	last := fmt.Sprintf("database version %d", e.Have)
	if e.Binary != "" {
		last = e.Binary + ", " + last
	}
	return fmt.Sprintf("This database was last used by a newer Amberwall (%s). This Amberwall (%s) understands up to version %d, so it has stopped without changing anything. Run the newer Amberwall, or restore the backup you made before the upgrade. The guide's \"Going back to an older version\" shows how.",
		last, version.Version, e.Know)
}

// failureReason is the reason the failed copy's sentence gives: the system's
// own words for a system error, such as "no space left on device" or
// "permission denied", and the error's text otherwise.
func failureReason(err error) string {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno.Error()
	}
	return err.Error()
}
