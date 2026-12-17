// Package version holds build-time version information.
package version

// Set via -ldflags "-X github.com/ATGPlatforms/amberwall/internal/version.Version=… -X …Commit=…".
var (
	Version = "dev"
	Commit  = "unknown"
)

// String returns "<version> (<commit>)".
func String() string { return Version + " (" + Commit + ")" }
