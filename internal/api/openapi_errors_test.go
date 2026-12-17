package api

// F8 (final review): every 4xx and 5xx documents an application/json body —
// its own, or through the components.responses ref it names — and every $ref
// inside those bodies resolves. The Error schema exists, requires error, and
// declares code and detail, so a generated client has a type for every
// refusal that is not a rules refusal (docs spec DL6).

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestOpenAPIErrorsHaveJSONBodies(t *testing.T) {
	var doc struct {
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
		Components struct {
			Schemas   map[string]json.RawMessage `json:"schemas"`
			Responses map[string]json.RawMessage `json:"responses"`
		} `json:"components"`
	}
	if err := json.Unmarshal(openapiJSON, &doc); err != nil {
		t.Fatal(err)
	}

	// deref follows one "#/components/…" pointer, for the walk below.
	deref := func(where, ref string) json.RawMessage {
		const respPrefix = "#/components/responses/"
		const schemaPrefix = "#/components/schemas/"
		switch {
		case strings.HasPrefix(ref, respPrefix):
			raw, ok := doc.Components.Responses[ref[len(respPrefix):]]
			if !ok {
				t.Errorf("%s: $ref %s does not resolve", where, ref)
				return nil
			}
			return raw
		case strings.HasPrefix(ref, schemaPrefix):
			raw, ok := doc.Components.Schemas[ref[len(schemaPrefix):]]
			if !ok {
				t.Errorf("%s: $ref %s does not resolve", where, ref)
				return nil
			}
			return raw
		default:
			t.Errorf("%s: $ref %s points outside components", where, ref)
			return nil
		}
	}

	// walkSchema recurses every way a schema nests, failing any $ref that
	// does not resolve.
	var walkSchema func(where string, raw json.RawMessage)
	walkSchema = func(where string, raw json.RawMessage) {
		if len(raw) == 0 {
			return
		}
		var s struct {
			Ref        string            `json:"$ref"`
			AnyOf      []json.RawMessage `json:"anyOf"`
			OneOf      []json.RawMessage `json:"oneOf"`
			AllOf      []json.RawMessage `json:"allOf"`
			Items      json.RawMessage   `json:"items"`
			Properties map[string]json.RawMessage
		}
		if err := json.Unmarshal(raw, &s); err != nil {
			t.Errorf("%s: schema does not parse: %v", where, err)
			return
		}
		if s.Ref != "" {
			deref(where, s.Ref)
			return
		}
		for _, sub := range s.AnyOf {
			walkSchema(where, sub)
		}
		for _, sub := range s.OneOf {
			walkSchema(where, sub)
		}
		for _, sub := range s.AllOf {
			walkSchema(where, sub)
		}
		walkSchema(where, s.Items)
		for _, sub := range s.Properties {
			walkSchema(where, sub)
		}
	}

	// bodyOf walks one response object (or component response): it must
	// carry an application/json body whose schema walks clean.
	var bodyOf func(where string, raw json.RawMessage)
	bodyOf = func(where string, raw json.RawMessage) {
		var r struct {
			Ref     string `json:"$ref"`
			Content map[string]struct {
				Schema json.RawMessage `json:"schema"`
			} `json:"content"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Errorf("%s: response does not parse: %v", where, err)
			return
		}
		if r.Ref != "" {
			if sub := deref(where, r.Ref); sub != nil {
				bodyOf(where, sub)
			}
			return
		}
		c, ok := r.Content["application/json"]
		if !ok {
			t.Errorf("%s documents no application/json body", where)
			return
		}
		// V-a5 (the first half's follow-up): a content entry with no schema
		// says nothing about the body, and passed here while it was worth
		// less than nothing — a generated client would drop the body whole.
		// No schema at all, {}, { } and null are all empty.
		var schema map[string]json.RawMessage
		if err := json.Unmarshal(c.Schema, &schema); err != nil || len(schema) == 0 {
			t.Errorf("%s documents application/json with an empty schema", where)
			return
		}
		walkSchema(where, c.Schema)
	}

	checked := 0
	for path, ops := range doc.Paths {
		for method, op := range ops {
			if method == "parameters" {
				continue
			}
			var o struct {
				Responses map[string]json.RawMessage `json:"responses"`
			}
			if err := json.Unmarshal(op, &o); err != nil {
				t.Fatalf("%s %s: %v", method, path, err)
			}
			for status, raw := range o.Responses {
				if len(status) == 0 || (status[0] != '4' && status[0] != '5') {
					continue
				}
				where := fmt.Sprintf("%s %s's %s", method, path, status)
				bodyOf(where, raw)
				checked++
			}
		}
	}
	if checked < 200 {
		t.Fatalf("walked only %d error statuses; too few to be this API", checked)
	}

	// The Error schema: error required, code and detail declared.
	raw, ok := doc.Components.Schemas["Error"]
	if !ok {
		t.Fatal("components.schemas has no Error")
	}
	var e struct {
		Required   []string `json:"required"`
		Properties map[string]struct {
			Type string `json:"type"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &e); err != nil {
		t.Fatal(err)
	}
	if len(e.Required) != 1 || e.Required[0] != "error" {
		t.Errorf("Error requires %v, want exactly [error]", e.Required)
	}
	for _, p := range []string{"error", "code", "detail"} {
		prop, ok := e.Properties[p]
		if !ok {
			t.Errorf("Error declares no %q", p)
			continue
		}
		if prop.Type != "string" {
			t.Errorf("Error's %q is a %q, not a string", p, prop.Type)
		}
	}
}
