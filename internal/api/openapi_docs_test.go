package api

import (
	"encoding/json"
	"strings"
	"testing"
)

// docsSpec is the OpenAPI document parsed just enough for the doc-truth
// tests: a route's words (summary, description, every response's
// description) and the JSON of its response bodies.
type docsSpec struct {
	Paths map[string]map[string]struct {
		Summary     string `json:"summary"`
		Description string `json:"description"`
		Responses   map[string]struct {
			Description string `json:"description"`
			Content     map[string]struct {
				Schema json.RawMessage `json:"schema"`
			} `json:"content"`
		} `json:"responses"`
	} `json:"paths"`
}

func loadDocsSpec(t *testing.T) docsSpec {
	t.Helper()
	var s docsSpec
	if err := json.Unmarshal(openapiJSON, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// TestOpenAPIDocumentsTheTakeoverChanges (docs spec §5) walks the rows the
// Any MikroTik spec's §3.3 table and ruling 410 left here, plus a6's dropped
// clause and V-a6's under-documented answers: each row names a route, a
// status, and the text that route's summary plus that status's description
// must carry, and every row was red against the base document. The words are
// the plan's drafts, listed for Ajay in PLAN_READY; a gone field
// (router.profile) is not mentioned at all — its history belongs in the
// CHANGELOG. A document refusal is described by the field it lands on and
// what it means: the rule's id never reaches the wire (refusal.go), so no
// description puts one in parentheses as though it were a code.
func TestOpenAPIDocumentsTheTakeoverChanges(t *testing.T) {
	spec := loadDocsSpec(t)
	// wordsOf is one route's summary plus one status's description — the
	// spec's own shape, "a table of route, status and codes".
	wordsOf := func(path, method, status string) string {
		op, ok := spec.Paths[path][method]
		if !ok {
			t.Errorf("%s %s is not documented", strings.ToUpper(method), path)
			return ""
		}
		resp, ok := op.Responses[status]
		if !ok {
			t.Errorf("%s %s documents no %s", strings.ToUpper(method), path, status)
			return op.Summary + " "
		}
		return op.Summary + " " + resp.Description
	}
	for _, tc := range []struct {
		name, path, method, status string
		wants, notWants            []string
	}{
		{"the take-over's status answers", "/api/v1/takeover", "get", "200", []string{
			"facts.hardware", "facts.internet", "facts.links", "facts.host.port", "facts.untestedAccepted",
			"has not been tested on", "untested", "factsOutOfDate", "updated since it looked at the router",
			"For such a model, untested is true", "restore.left lists what restoring the saved settings would leave out",
			"not-enough-memory", "old-wifi", "nothing-for-home", "internet-not-ethernet", "internet-vlan",
			"routerCleared says the set-up has already cleared the router", "earlier set-ups are closed",
			"cutOff says the reset cuts the computer running Amberwall off",
		}, []string{"facts.profile", "facts.wanInterface", "facts.lanPorts", "facts.radios", "facts.bands", "facts.ports", "restore.otherModel", "board-not-supported", "Such a router answers untested"}},
		{"intent's refusals land on their fields", "/api/v1/takeover/intent", "put", "400", []string{
			"on the router's own network", "only warns", "From any other side it is refused (400)",
			"refused (error plus problems)", "refused at router.hardware", "refused at wan.interface",
			"another internet port than the one the router uses now", "the port the computer running Amberwall is plugged into",
		}, []string{"sign-in-refused", "hardware-not-this-router", "internet-port-stays", "internet-port-is-amberwalls", "other than the cable's"}},
		{"intent's stale and wrong states", "/api/v1/takeover/intent", "put", "409", []string{
			"already running", "blocker", "facts-out-of-date", "updated since it looked at the router",
		}, []string{"routeros-too-old", "past the settings step"}},
		{"starting a set-up needs the address and the admin password", "/api/v1/takeover", "post", "400", []string{
			"sign-in-refused", "no-admin-password", "no-router-address",
		}, nil},
		{"restore-saved's empty", "/api/v1/takeover/restore-saved", "post", "404", []string{
			"There is no set-up.",
		}, nil},
		{"restore-saved restores another model's settings", "/api/v1/takeover/restore-saved", "post", "409", []string{
			"settings saved from another model of router are restored",
			"no saved settings to restore", "already chosen", "blocker", "facts-out-of-date",
		}, []string{"they are for another model of router", "routeros-too-old"}},
		{"accept-untested's empty", "/api/v1/takeover/accept-untested", "post", "404", []string{
			"There is no set-up to tick.",
		}, nil},
		{"accept-untested's refusal in plain words", "/api/v1/takeover/accept-untested", "post", "409", []string{
			"gone past the settings step", "blocker", "facts-out-of-date", "updated since it looked at the router",
		}, []string{"past the point a tick can serve"}},
		{"review's refusals land on their fields", "/api/v1/takeover/review", "post", "400", []string{
			"refused (error plus problems)", "or the router refused the sign-in (sign-in-refused, with detail)",
			"refused at wan.interface",
			"another internet port than the one the router uses now", "the port the computer running Amberwall is plugged into",
			"sign-in-refused", "stays in the status's facts.warnings",
		}, []string{"router.hardware", "repeat the has-not-been-tested line"}},
		{"review's wrong states", "/api/v1/takeover/review", "post", "409", []string{
			"The settings cannot be rendered", "untested-not-accepted",
			"has not been tested on", "facts-out-of-date", "looked at before it was updated",
			"or the request cannot be served in the state things are in",
		}, []string{"routeros-too-old"}},
		{"review's empty", "/api/v1/takeover/review", "post", "404", []string{
			"There is no set-up, or its settings have not been chosen yet.",
		}, nil},
		{"confirm's typed phrase", "/api/v1/takeover/confirm", "post", "400", []string{
			"The confirmation phrase was not typed exactly as it is shown.",
		}, nil},
		{"confirm gates the same way", "/api/v1/takeover/confirm", "post", "409", []string{
			"review-expired", "wifi-not-acknowledged", "untested-not-accepted",
			"including when Confirm looks at the router again",
			"has not been tested on", "looked at before it was updated", "facts-out-of-date",
			"or the request cannot be served in the state things are in",
		}, []string{"routeros-too-old"}},
		{"confirm's empty", "/api/v1/takeover/confirm", "post", "404", []string{
			"There is no set-up.",
		}, nil},
		{"recover names all four actions", "/api/v1/takeover/recover", "post", "200", []string{
			"restore | retry | check | finish", "Finish completes a set-up the router already ran.",
		}, []string{"The action is one of restore, retry or finish"}},
		{"recover's two bodies", "/api/v1/takeover/recover", "post", "400", []string{
			"The action is not one of restore, retry, check or finish",
			"sign-in-refused", "error plus problems",
		}, nil},
		{"recover's empty", "/api/v1/takeover/recover", "post", "404", []string{
			"There is no set-up.",
		}, nil},
		{"recover's wrong states", "/api/v1/takeover/recover", "post", "409", []string{
			"The action cannot be served in the state the set-up is in.", "A retry runs the review again",
			"router-not-answering", "jobId", "job-changed",
		}, []string{"routeros-too-old"}},
		{"close names its set-up", "/api/v1/takeover/close", "post", "409", []string{
			"jobId", "job-changed", "has not ended",
		}, nil},
		{"close's body", "/api/v1/takeover/close", "post", "400", []string{"not valid JSON"}, nil},
		{"start refuses a second set-up", "/api/v1/takeover", "post", "409", []string{
			"A set-up is already in progress, so another cannot start",
		}, []string{"routeros-too-old"}},
		{"the snapshot's missing copy", "/api/v1/takeover/snapshot/{which}", "get", "404", []string{
			"There is no set-up, no copy was kept, or which is neither export nor backup.",
			"job is not a whole number above 0",
			"the query can't be read",
		}, nil},
		{"the snapshot names its set-up", "/api/v1/takeover/snapshot/{which}", "get", "409", []string{
			"?job=", "job-changed",
		}, []string{"routeros-too-old"}},
		{"the snapshot's backup needs reveal", "/api/v1/takeover/snapshot/{which}", "get", "403", []string{
			"served only with ?reveal=1",
		}, nil},
		{"abandon's empty", "/api/v1/takeover", "delete", "404", []string{
			"There is no set-up.",
		}, nil},
		{"intent's empty", "/api/v1/takeover/intent", "put", "404", []string{
			"There is no set-up.",
		}, nil},
		{"abandon refuses a running or cleared set-up", "/api/v1/takeover", "delete", "409", []string{
			"The set-up is already running (its reset has gone out)",
			"or an earlier attempt already cleared the router (routerCleared)",
			"so it cannot be abandoned",
		}, []string{"routeros-too-old", "The set-up is already running (its reset has gone out), so it cannot be abandoned."}},
		{"the router's answer names the board and the mode", "/api/v1/router", "get", "200", []string{
			"board (the board the router last named itself by)", "experimental (Amberwall has not been tested on this model)",
			"versionWarning", "differentRouter", "has not been tested on this model",
		}, []string{"The router names its own board"}},
		{"adopt's adoption refusals", "/api/v1/router/adopt", "post", "400", []string{
			"every problem listed with the field it is about. Among them:", "router.hardware", "every port and radio",
		}, nil},
		{"adopt's wrong states", "/api/v1/router/adopt", "post", "409", []string{
			"The settings cannot be rendered", "or the request cannot be served in the state things are in",
		}, []string{"different-router", "not-managed"}},
		{"the draft's document is schema 3", "/api/v1/draft", "get", "200", []string{
			"router.hardware", "schema 3",
		}, nil},
		{"a new draft carries the hardware", "/api/v1/draft", "put", "400", []string{
			"every problem listed with the field it is about. Among them:", "router.hardware", "wan.interface",
		}, []string{"hardware-not-this-router", "wan-interface-moved"}},
		{"the stored version's document is schema 3", "/api/v1/versions/{id}/intent", "get", "200", []string{
			"router.hardware", "schema 3",
		}, nil},
		{"rollback's version does not fit", "/api/v1/versions/{id}/rollback", "post", "400", []string{
			"every problem listed with the field it is about", "wan.interface", "every port and radio",
		}, nil},
		{"rollback's missing version", "/api/v1/versions/{id}/rollback", "post", "404", []string{
			"There is no such version.",
		}, nil},
		{"rollback's busy or empty", "/api/v1/versions/{id}/rollback", "post", "409", []string{
			"A change is being applied", "nothing to go back to",
		}, []string{"different-router", "not-managed"}},
		{"the networks' ports come from the router", "/api/v1/network", "get", "200", []string{
			"ports lists the router's own ports", "takenBy",
		}, nil},
		{"a network's ports are the router's own", "/api/v1/network", "patch", "200", []string{
			"a network's ports are chosen from the router's own ports",
		}, []string{"the internet port is chosen from the hardware"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			words := wordsOf(tc.path, tc.method, tc.status)
			for _, w := range tc.wants {
				if !strings.Contains(words, w) {
					t.Errorf("%s %s %s does not say %q", tc.method, tc.path, tc.status, w)
				}
			}
			for _, w := range tc.notWants {
				if strings.Contains(words, w) {
					t.Errorf("%s %s %s still says %q", tc.method, tc.path, tc.status, w)
				}
			}
		})
	}
	// The routes that cannot answer an entry carry no entry for it: Status
	// reads the store alone (its 400 and 409 are gone), Abandon never signs
	// in (its 400 is gone; its 409 is real, the wrong state, and the row
	// above pins its words), and restore-saved answers no 400 at all. This
	// pins the entries out outright — a row's wordsOf cannot, for a $ref
	// entry shows no description to fail a notWant.
	for _, tc := range []struct{ name, path, method, status string }{
		{"status documents no sign-in 400", "/api/v1/takeover", "get", "400"},
		{"status documents no routeros-too-old 409", "/api/v1/takeover", "get", "409"},
		{"abandon documents no sign-in 400", "/api/v1/takeover", "delete", "400"},
		{"restore-saved documents no sign-in 400", "/api/v1/takeover/restore-saved", "post", "400"},
		{"the snapshot documents no sign-in 400", "/api/v1/takeover/snapshot/{which}", "get", "400"},
	} {
		if _, ok := spec.Paths[tc.path][tc.method].Responses[tc.status]; ok {
			t.Errorf("%s %s still documents a %s it cannot answer", tc.method, tc.path, tc.status)
		}
	}
}

// TestOpenAPIKeepsTheUnrenderableClause (a6): the first half's rewrite merged
// the twelve Unrenderable refs into inline descriptions and dropped the clause
// "or the request cannot be served in the state things are in" — the arm
// that says a route may refuse for the state things are in, not only for the
// settings. Every route whose 409 was an Unrenderable ref at 71c7946 carries
// it again, as the list's last arm (O3). The floor is the twelve.
func TestOpenAPIKeepsTheUnrenderableClause(t *testing.T) {
	const clause = "or the request cannot be served in the state things are in"
	routes := [][2]string{
		{"/api/v1/devices/{id}/pause", "post"}, {"/api/v1/devices/{id}/pause", "delete"},
		{"/api/v1/router/adopt", "post"}, {"/api/v1/router/rendered", "get"},
		{"/api/v1/takeover/review", "post"}, {"/api/v1/draft/preview", "post"},
		{"/api/v1/draft/apply", "post"}, {"/api/v1/rules/{key}/pause", "post"},
		{"/api/v1/rules/{key}/pause", "delete"}, {"/api/v1/audit/fix/{id}", "post"},
		{"/api/v1/vpn/peers", "post"}, {"/api/v1/vpn/peers/{key}", "delete"},
	}
	spec := loadDocsSpec(t)
	kept := 0
	for _, r := range routes {
		resp, ok := spec.Paths[r[0]][r[1]].Responses["409"]
		if !ok {
			t.Errorf("%s %s documents no 409", r[1], r[0])
			continue
		}
		if !strings.HasSuffix(resp.Description, clause+".") {
			t.Errorf("%s %s's 409 lost the state clause", r[1], r[0])
			continue
		}
		kept++
	}
	if kept < 12 {
		t.Fatalf("the clause survives on only %d of the twelve routes", kept)
	}
}

// TestOpenAPIRecoversAnswersCarryBothShapes (V-a6): action=retry runs the
// review, so both recover's 400 and its 409 can answer either a refusal
// (error plus problems) or a plain error (error, code, detail) — a generated
// client keeps both shapes instead of dropping one.
func TestOpenAPIRecoversAnswersCarryBothShapes(t *testing.T) {
	spec := loadDocsSpec(t)
	for _, status := range []string{"400", "409"} {
		resp, ok := spec.Paths["/api/v1/takeover/recover"]["post"].Responses[status]
		if !ok {
			t.Fatalf("POST /api/v1/takeover/recover documents no %s", status)
		}
		schema := string(resp.Content["application/json"].Schema)
		for _, want := range []string{`"anyOf"`, `#/components/schemas/Refusal`, `#/components/schemas/Error`} {
			if !strings.Contains(schema, want) {
				t.Errorf("the %s's schema lacks %s (have %s)", status, want, schema)
			}
		}
	}
}
