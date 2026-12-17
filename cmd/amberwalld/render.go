package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

func renderCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("render", flag.ContinueOnError)
	fs.SetOutput(stderr)
	intentPath := fs.String("intent", "", "intent YAML/JSON file (required)")
	out := fs.String("out", "", "write the script here instead of stdout")
	var p render.Params
	fs.StringVar(&p.HostIP, "host-ip", "", "Amberwall host IP (required)")
	fs.IntVar(&p.SyslogPort, "syslog-port", 514, "syslog port on the host")
	fs.StringVar(&p.AmberwallPassword, "amberwall-password", "", "password for the router user amberwall (required)")
	fs.StringVar(&p.AdminPassword, "admin-password", "", "password to set on admin before disabling it (required)")
	fs.StringVar(&p.SSHPublicKeyFile, "ssh-key-file", "amberwall.pub", "public key file name already on the router")
	fs.StringVar(&p.CertName, "cert-name", routeros.DefaultCertName, "certificate name for www-ssl")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *intentPath == "" || p.HostIP == "" || p.AmberwallPassword == "" || p.AdminPassword == "" {
		fmt.Fprintln(stderr, "render: --intent, --host-ip, --amberwall-password and --admin-password are required")
		return 2
	}
	data, err := os.ReadFile(*intentPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	doc, err := intent.Load(data)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	script, err := render.TakeoverScript(doc, p)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if *out != "" {
		if err := os.WriteFile(*out, []byte(script), 0o600); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "wrote %s\n", *out)
		return 0
	}
	io.WriteString(stdout, script)
	return 0
}
