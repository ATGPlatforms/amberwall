// Command amberwalld is the Amberwall daemon and CLI.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/ATGPlatforms/amberwall/internal/version"
)

// command is a CLI subcommand: args exclude the command name itself.
type command func(args []string, stdout, stderr io.Writer) int

var commands = map[string]command{
	"version": func(_ []string, stdout, _ io.Writer) int {
		fmt.Fprintf(stdout, "amberwalld %s\n", version.String())
		return 0
	},
	"backup":      backupCmd,
	"healthcheck": healthcheckCmd,
	"render":      renderCmd,
	"restore":     restoreCmd,
	"router":      routerCmd,
	"serve":       serveCmd,
	"spike":       spikeCmd,
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage: amberwalld <command> [flags]")
	fmt.Fprintln(w, "commands:")
	for name := range commands {
		fmt.Fprintf(w, "  %s\n", name)
	}
}

// run dispatches to a subcommand and returns the process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	cmd, ok := commands[args[0]]
	if !ok {
		fmt.Fprintf(stderr, "unknown command %q\n", args[0])
		usage(stderr)
		return 2
	}
	return cmd(args[1:], stdout, stderr)
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
