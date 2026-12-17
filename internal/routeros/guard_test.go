package routeros

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/rosprop"
)

// countingServer returns a client whose server only counts the requests that
// reach it: a refusal is only a refusal if nothing was sent.
func countingServer(t *testing.T) (*REST, *atomic.Int32) {
	t.Helper()
	var sent atomic.Int32
	_, c := newTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
		sent.Add(1)
		io.WriteString(w, `[]`)
	})
	return c, &sent
}

// checkRefused fails t unless err wraps want and nothing reached the server.
func checkRefused(t *testing.T, err, want error, sent *atomic.Int32) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("err = %v, want %v", err, want)
	}
	if n := sent.Load(); n != 0 {
		t.Errorf("%d request(s) reached the router; a refused write sends nothing", n)
	}
}

func TestRESTAddRefusesTheMarker(t *testing.T) {
	c, sent := countingServer(t)
	_, err := c.Add(context.Background(), "ip/firewall/filter", map[string]string{"time": rosprop.NotSet})
	checkRefused(t, err, ErrMarkerValue, sent)
}

func TestRESTSetRefusesTheMarker(t *testing.T) {
	c, sent := countingServer(t)
	err := c.Set(context.Background(), "ip/firewall/filter", "*7", map[string]string{"time": rosprop.NotSet})
	checkRefused(t, err, ErrMarkerValue, sent)
}

func TestRESTCommandRefusesTheMarker(t *testing.T) {
	c, sent := countingServer(t)
	_, err := c.Command(context.Background(), "ip/dns/set", map[string]string{"use-doh-server": rosprop.NotSet})
	checkRefused(t, err, ErrMarkerValue, sent)
}

func TestRESTRefusesTheMarkerInsideAValue(t *testing.T) {
	c, sent := countingServer(t)
	err := c.Set(context.Background(), "interface/wifi", "*1", map[string]string{"name": "home" + rosprop.NotSet})
	checkRefused(t, err, ErrMarkerValue, sent)
}

func TestRESTRefusesTheMarkerAsAKey(t *testing.T) {
	c, sent := countingServer(t)
	err := c.Set(context.Background(), "ip/firewall/filter", "*7", map[string]string{rosprop.NotSet: ""})
	checkRefused(t, err, ErrMarkerValue, sent)
}

// TestRESTSetSendsSetsAndUnsetsInOnePatch is spec §2's "One PATCH can set and
// unset": the sets and the unsets travel together, as one request.
func TestRESTSetSendsSetsAndUnsetsInOnePatch(t *testing.T) {
	type call struct{ method, path, body string }
	var calls []call
	_, c := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		calls = append(calls, call{r.Method, r.URL.Path, string(b)})
		io.WriteString(w, `[]`)
	})
	props := map[string]string{"dst-address": "203.0.113.9", "!dst-port": "", "!protocol": ""}
	if err := c.Set(context.Background(), "ip/firewall/filter", "*7", props); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || calls[0].method != http.MethodPatch || calls[0].path != "/rest/ip/firewall/filter/*7" {
		t.Fatalf("requests = %+v, want exactly one PATCH /rest/ip/firewall/filter/*7", calls)
	}
	var body map[string]string
	if err := json.Unmarshal([]byte(calls[0].body), &body); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(body, props) {
		t.Errorf("PATCH body = %v, want %v", body, props)
	}
}

func TestRESTAddRefusesAnUnset(t *testing.T) {
	c, sent := countingServer(t)
	_, err := c.Add(context.Background(), "ip/firewall/filter", map[string]string{"chain": "forward", "!time": ""})
	checkRefused(t, err, ErrUnsetKey, sent)
}

// TestRESTCommandRefusesAnUnset: a singleton has no row to unset on (spec
// §3.2), so its menu command takes no "!prop".
func TestRESTCommandRefusesAnUnset(t *testing.T) {
	c, sent := countingServer(t)
	_, err := c.Command(context.Background(), "ip/dns/set", map[string]string{"!use-doh-server": ""})
	checkRefused(t, err, ErrUnsetKey, sent)
}

func TestRESTSetRefusesAnUnsetWithAValue(t *testing.T) {
	c, sent := countingServer(t)
	err := c.Set(context.Background(), "ip/firewall/filter", "*7", map[string]string{"!time": "x"})
	checkRefused(t, err, ErrUnsetKey, sent)
}

func TestRESTRefusalNamesTheKeyNeverTheValue(t *testing.T) {
	c, sent := countingServer(t)
	err := c.Set(context.Background(), "interface/wifi/security", "*1",
		map[string]string{"passphrase": "hunter22" + rosprop.NotSet})
	checkRefused(t, err, ErrMarkerValue, sent)
	if err == nil {
		return
	}
	if !strings.Contains(err.Error(), "passphrase") {
		t.Errorf("the refusal %q does not name the key", err)
	}
	if strings.Contains(err.Error(), "hunter22") {
		t.Errorf("the refusal %q carries the value, which can be a secret", err)
	}
}

func TestFakeSetLearnsAnUnset(t *testing.T) {
	f := NewFake()
	f.Tables["ip/firewall/filter"] = []Object{{".id": "*1", "a": "1", "b": "2"}}
	if err := f.Set(context.Background(), "ip/firewall/filter", "*1", map[string]string{"!a": "", "b": "3"}); err != nil {
		t.Fatal(err)
	}
	want := Object{".id": "*1", "b": "3"}
	if got := f.Tables["ip/firewall/filter"][0]; !reflect.DeepEqual(got, want) {
		t.Errorf("row = %v, want %v", got, want)
	}
}

// TestFakeRefusesWhatRESTRefuses: tests that run against the Fake meet the
// same refusals a router's client gives, and a refused write leaves no trace.
func TestFakeRefusesWhatRESTRefuses(t *testing.T) {
	ctx := context.Background()
	f := NewFake()
	f.Tables["x"] = []Object{{".id": "*1", "a": "1"}}
	before, err := json.Marshal(f.Tables)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		write func() error
		want  error
	}{
		{"add with the marker", func() error {
			_, err := f.Add(ctx, "x", map[string]string{"a": rosprop.NotSet})
			return err
		}, ErrMarkerValue},
		{"set with the marker", func() error {
			return f.Set(ctx, "x", "*1", map[string]string{"a": rosprop.NotSet})
		}, ErrMarkerValue},
		{"a menu command with an unset", func() error {
			_, err := f.Command(ctx, "x/set", map[string]string{"!a": ""})
			return err
		}, ErrUnsetKey},
		{"add with an unset", func() error {
			_, err := f.Add(ctx, "x", map[string]string{"!a": ""})
			return err
		}, ErrUnsetKey},
	} {
		if err := c.write(); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}
	after, err := json.Marshal(f.Tables)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Errorf("the tables changed:\nbefore %s\nafter  %s", before, after)
	}
	if len(f.Calls) != 0 {
		t.Errorf("the refused writes were recorded: %q", f.Calls)
	}
}
