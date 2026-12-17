//go:build !withui

// Package web embeds the built PWA when compiled with -tags withui; this stub
// keeps plain `go build` free of Node artefacts — the API serves its
// functional skeleton page instead.
package web

import "io/fs"

// Dist returns nil: no embedded UI in this build.
func Dist() fs.FS { return nil }
