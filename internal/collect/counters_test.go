package collect

import (
	"context"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

func TestCountersPoller(t *testing.T) {
	c := routeros.NewFake()
	c.Tables["ip/firewall/raw"] = []routeros.Object{
		{".id": "*1", "comment": "aw:fw:raw:threat-src:feodo", "packets": "12", "bytes": "1200"},
		{".id": "*2", "comment": "aw:fw:raw:threat-dst:feodo", "packets": "3", "bytes": "300"},
		// Somebody else's rule: not Amberwall's, not counted.
		{".id": "*3", "comment": "my own rule", "packets": "99", "bytes": "9900"},
		// No comment at all.
		{".id": "*4", "packets": "5", "bytes": "500"},
		// A counter RouterOS reports as something other than a number.
		{".id": "*5", "comment": "aw:fw:raw:threat-src:dshield", "packets": "", "bytes": ""},
	}
	c.Tables["ip/firewall/filter"] = []routeros.Object{
		{".id": "*6", "comment": "aw:fw:fwd:block-doh", "packets": "7", "bytes": "700"},
	}
	p := NewCountersPoller()
	if p.Name() != "counters" || p.Interval() != time.Minute {
		t.Fatalf("poller = %q every %s, want counters every minute", p.Name(), p.Interval())
	}
	obs, err := p.Poll(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if obs.Kind != KindCounters {
		t.Fatalf("kind = %q", obs.Kind)
	}
	got := map[string]RuleCounter{}
	for _, rc := range obs.Counters {
		got[rc.Key] = rc
	}
	if len(got) != 4 {
		t.Fatalf("counters = %+v, want the four aw: rows (an unreadable one still counts, at zero)", obs.Counters)
	}
	// The key is the comment WITHOUT the aw: prefix, which is what
	// reconcile's ProtectView looks a feed's two rules up by.
	if got["fw:raw:threat-src:feodo"].Packets != 12 || got["fw:raw:threat-src:feodo"].Bytes != 1200 {
		t.Fatalf("feodo src = %+v", got["fw:raw:threat-src:feodo"])
	}
	if got["fw:fwd:block-doh"].Packets != 7 {
		t.Fatalf("block-doh = %+v", got["fw:fwd:block-doh"])
	}
	if _, ok := got["fw:raw:threat-src:dshield"]; !ok {
		t.Fatal("a row whose counters do not parse must still be reported, at zero: the rule IS loaded")
	}
	// A device with no such menu is not an error: the poller answers with
	// whatever it could read.
	empty := routeros.NewFake()
	if _, err := p.Poll(context.Background(), empty); err != nil {
		t.Fatalf("a router with no firewall menus = %v, want no error", err)
	}
}
