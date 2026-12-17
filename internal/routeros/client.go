// Package routeros talks to MikroTik RouterOS devices over REST and SSH.
package routeros

import (
	"context"
	"fmt"
)

// Object is one RouterOS row; every value is a string exactly as RouterOS returns it.
type Object map[string]string

// PrintOptions narrows a print: PropList maps to ".proplist", Query to ".query" words.
type PrintOptions struct {
	PropList []string
	Query    []string
}

// Error is a RouterOS REST error response.
type Error struct {
	Status  int
	Message string
	Detail  string
}

func (e *Error) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("routeros: %d %s: %s", e.Status, e.Message, e.Detail)
	}
	return fmt.Sprintf("routeros: %d %s", e.Status, e.Message)
}

// Client is the subset of RouterOS operations Amberwall needs. Paths use slashes
// without a leading slash, e.g. "ip/firewall/filter".
type Client interface {
	Print(ctx context.Context, path string, opts *PrintOptions) ([]Object, error)
	Add(ctx context.Context, path string, props map[string]string) (id string, err error)
	Set(ctx context.Context, path, id string, props map[string]string) error
	Remove(ctx context.Context, path, id string) error
	Move(ctx context.Context, path, id, before string) error
	Command(ctx context.Context, path string, args map[string]string) ([]Object, error)
}
