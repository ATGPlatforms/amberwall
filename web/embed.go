//go:build withui

// Package web embeds the built PWA (web/dist) into the binary when compiled
// with -tags withui (release and Docker builds).
package web

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// Dist returns the built UI rooted at dist/.
func Dist() fs.FS {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		panic(err) // impossible: dist is embedded above
	}
	return sub
}
