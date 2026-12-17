//go:build unix

package main

import "syscall"

// setUmask makes every file the daemon creates from here on 0600, and every
// directory 0700, whatever mode the code that creates it asks for
// (launch-safety spec S6a). runServe calls it first thing.
func setUmask() { syscall.Umask(0o077) }
