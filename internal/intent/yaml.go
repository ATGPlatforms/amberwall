package intent

import (
	"bytes"
	"encoding/json"
	"fmt"

	"go.yaml.in/yaml/v3"
)

// Load parses a YAML (or JSON, which is valid YAML) intent document. Unknown
// fields are errors so typos never silently disappear. A document written
// against an older schema is migrated forward; a newer one is refused, because
// this build cannot know what its extra fields mean.
func Load(data []byte) (*Document, error) {
	return load(data)
}

// load is Load's body: decode, migrate, stamp, normalise.
func load(data []byte) (*Document, error) {
	var probe struct {
		SchemaVersion int `yaml:"schemaVersion"`
	}
	if err := yaml.Unmarshal(data, &probe); err != nil {
		return nil, fmt.Errorf("intent: parse: %w", err)
	}
	if probe.SchemaVersion < 1 || probe.SchemaVersion > SchemaVersion {
		return nil, fmt.Errorf("intent: unsupported schemaVersion %d (this build understands 1 to %d)", probe.SchemaVersion, SchemaVersion)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var doc Document
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("intent: parse: %w", err)
	}
	if probe.SchemaVersion >= 3 && doc.Router.Profile != "" {
		return nil, fmt.Errorf("intent: router.profile was replaced by router.hardware in schema 3.") //nolint:revive,staticcheck // the sentence is the household's, period and all
	}
	migrate(&doc, probe.SchemaVersion)
	doc.SchemaVersion = SchemaVersion
	Normalise(&doc)
	return &doc, nil
}

// LoadFor reads a document from outside Amberwall for the router whose
// hardware is hw (Any MikroTik spec D1). A document that leaves the part out,
// or was written before schema 3, gets hw. One whose ports and radios are
// hw's gets hw too, board and all: the board always comes from the router.
// Any other gets hw and the problem hardware-not-this-router, which the
// caller refuses with the rest.
func LoadFor(data []byte, hw Hardware) (*Document, []Problem, error) {
	var probe struct {
		SchemaVersion int `yaml:"schemaVersion"`
		Router        struct {
			Hardware *struct{} `yaml:"hardware"`
		} `yaml:"router"`
	}
	if err := yaml.Unmarshal(data, &probe); err != nil {
		return nil, nil, fmt.Errorf("intent: parse: %w", err)
	}
	doc, err := load(data)
	if err != nil {
		return nil, nil, err
	}
	if probe.SchemaVersion >= 3 && probe.Router.Hardware != nil && !doc.Router.Hardware.SameShape(hw) {
		doc.Router.Hardware = hw
		return doc, []Problem{{
			Path: "router.hardware", Rule: "hardware-not-this-router",
			Message: "The hardware lines in these settings are for another router. Amberwall fills them in from the router, so leave them out.",
		}}, nil
	}
	doc.Router.Hardware = hw
	return doc, nil, nil
}

// migrate upgrades a document in place from the schema version it was written
// against. Each step is additive: a version-1 document simply has no "enabled"
// field, and every SSID in it was on the air.
func migrate(doc *Document, from int) {
	if from < 2 {
		on := true
		for i := range doc.Wifi.SSIDs {
			if doc.Wifi.SSIDs[i].Enabled == nil {
				enabled := on
				doc.Wifi.SSIDs[i].Enabled = &enabled
			}
		}
	}
	if from < 3 {
		// The hardware part, from the table that is all schema 2 kept of it,
		// and the profile it replaces: no document read through Load carries
		// one from here on, and nothing writes one (Defaults stopped in Any
		// MikroTik Task 7). Load refuses a schema-3 document that names one.
		doc.Router.Hardware = hardwareFromProfile(doc.Router.Profile)
		doc.Router.Profile = ""
	}
}

// YAML renders the document for export.
func (d *Document) YAML() ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(d); err != nil {
		return nil, err
	}
	return buf.Bytes(), enc.Close()
}

// CanonicalJSON renders the document with sorted keys (encoding/json sorts map
// keys; struct fields are re-sorted by marshalling through a generic map).
func (d *Document) CanonicalJSON() ([]byte, error) {
	raw, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	var generic any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return nil, err
	}
	return json.Marshal(generic)
}
