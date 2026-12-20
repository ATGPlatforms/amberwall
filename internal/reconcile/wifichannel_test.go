package reconcile

import (
	"maps"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/render"
)

const (
	bench5GHzBand      = "5ghz-ax"
	bench5GHzFrequency = "5180,5200,5220,5240,5260,5280,5300,5320,5500,5520,5540,5560,5580,5600,5620,5640,5660,5680,5700"
	bench5GHzWidth     = "20/40/80mhz"
	bench2GHzBand      = "2ghz-ax"
	bench2GHzWidth     = "20/40mhz"
)

func withInherited(t *testing.T, live *Live, key string, vals map[string]string) {
	t.Helper()
	st := mustMenu(t, live, "/interface/wifi")
	i := indexOfRow(st.Rows, Ref{Kind: RefAW, Value: key})
	if i < 0 {
		t.Fatalf("/interface/wifi row aw:%s is missing", key)
	}
	st.Rows[i].Inherited = vals
	setLiveMenu(live, st)
}

func TestACleanRadioIsNotDrift(t *testing.T) {
	prev := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, prev)

	channel := mustMenu(t, &live, "/interface/wifi/channel")
	i := indexOfRow(channel.Rows, Ref{Kind: RefAW, Value: "wifi:ch:5g"})
	if i < 0 {
		t.Fatal("the 5 GHz channel profile is missing")
	}
	profile := channel.Rows[i].Props
	if profile["name"] != "aw-ch-5g" || profile["band"] != bench5GHzBand ||
		profile["frequency"] != bench5GHzFrequency || profile["width"] != bench5GHzWidth {
		t.Fatalf("the 5 GHz channel profile = name %q band %q frequency %q width %q, want bench 2's clean values",
			profile["name"], profile["band"], profile["frequency"], profile["width"])
	}

	withInherited(t, &live, "wifi:radio:5g", map[string]string{
		"channel.band":      bench5GHzBand,
		"channel.frequency": bench5GHzFrequency,
		"channel.width":     bench5GHzWidth,
	})
	withInherited(t, &live, "wifi:radio:2g", map[string]string{
		"channel.band":  bench2GHzBand,
		"channel.width": bench2GHzWidth,
	})
	withInherited(t, &live, "wifi:if:guest:5g", map[string]string{
		"channel.band":      bench5GHzBand,
		"channel.frequency": bench5GHzFrequency,
		"channel.width":     bench5GHzWidth,
	})
	withInherited(t, &live, "wifi:if:guest:2g", map[string]string{
		"channel.band":  bench2GHzBand,
		"channel.width": bench2GHzWidth,
	})

	p := Diff(live, prev, Options{Previous: prev})
	for _, d := range p.Drift {
		if d.Menu == "/interface/wifi" {
			t.Errorf("clean radio reported drift: %+v", d)
		}
	}
	for _, op := range p.Ops {
		if op.Menu == "/interface/wifi" {
			t.Errorf("clean radio produced an operation: %v", op.Line())
		}
	}
}

func TestARadiosOwnChannelIsDriftAndIsCleared(t *testing.T) {
	for _, tc := range []struct {
		name      string
		inherited map[string]string
		previous  bool
		wantLive  map[string]string
		wantWant  map[string]string
		wantProps map[string]string
		wantPrev  map[string]string
		wantDrift bool
	}{
		{
			name: "frequency of its own",
			inherited: map[string]string{
				"channel.band":      bench5GHzBand,
				"channel.frequency": "5865",
				"channel.width":     bench5GHzWidth,
			},
			previous:  true,
			wantLive:  map[string]string{"channel.frequency": "5865"},
			wantWant:  map[string]string{"channel.frequency": ""},
			wantProps: map[string]string{"channel.frequency": render.NotSet},
			wantPrev:  map[string]string{"channel.frequency": "5865"},
			wantDrift: true,
		},
		{
			name: "frequency and width of its own",
			inherited: map[string]string{
				"channel.band":      bench5GHzBand,
				"channel.frequency": "5845",
				"channel.width":     "20mhz",
			},
			previous: true,
			wantLive: map[string]string{
				"channel.frequency": "5845",
				"channel.width":     "20mhz",
			},
			wantWant: map[string]string{
				"channel.frequency": "",
				"channel.width":     "",
			},
			wantProps: map[string]string{
				"channel.frequency": render.NotSet,
				"channel.width":     render.NotSet,
			},
			wantPrev: map[string]string{
				"channel.frequency": "5845",
				"channel.width":     "20mhz",
			},
			wantDrift: true,
		},
		{
			name: "without a previous set",
			inherited: map[string]string{
				"channel.band":      bench5GHzBand,
				"channel.frequency": "5865",
				"channel.width":     bench5GHzWidth,
			},
			wantProps: map[string]string{"channel.frequency": render.NotSet},
			wantPrev:  map[string]string{"channel.frequency": "5865"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev := renderFixture(t, "hap-ax3-home.yaml")
			live := liveOf(t, prev)
			withInherited(t, &live, "wifi:radio:5g", tc.inherited)
			opts := Options{Previous: prev}
			if !tc.previous {
				opts = Options{}
			}
			p := Diff(live, prev, opts)

			var drifts []DriftItem
			for _, d := range p.Drift {
				if d.Menu == "/interface/wifi" {
					drifts = append(drifts, d)
				}
			}
			if tc.wantDrift {
				if len(drifts) != 1 {
					t.Fatalf("wifi drift items = %+v, want one", drifts)
				}
				d := drifts[0]
				if d.Kind != DriftChanged || d.Key != "wifi:radio:5g" {
					t.Errorf("drift kind/key = %q/%q, want changed/wifi:radio:5g", d.Kind, d.Key)
				}
				if !maps.Equal(d.Live, tc.wantLive) {
					t.Errorf("drift Live = %v, want %v", d.Live, tc.wantLive)
				}
				if !maps.Equal(d.Want, tc.wantWant) {
					t.Errorf("drift Want = %v, want %v", d.Want, tc.wantWant)
				}
			} else if len(p.Drift) != 0 {
				t.Errorf("drift items = %+v, want none", p.Drift)
			}

			var ops []Op
			for _, op := range p.Ops {
				if op.Menu == "/interface/wifi" {
					ops = append(ops, op)
				}
			}
			if len(ops) != 1 {
				t.Fatalf("wifi operations = %+v, want one", ops)
			}
			op := ops[0]
			if op.Kind != OpSet || op.Ref != "aw:wifi:radio:5g" {
				t.Errorf("operation kind/ref = %q/%q, want set/aw:wifi:radio:5g", op.Kind, op.Ref)
			}
			if !maps.Equal(op.Props, tc.wantProps) {
				t.Errorf("operation Props = %v, want %v", op.Props, tc.wantProps)
			}
			if !maps.Equal(op.Prev, tc.wantPrev) {
				t.Errorf("operation Prev = %v, want %v", op.Prev, tc.wantPrev)
			}
		})
	}
}

func TestARadiosOwnChannelMovesItsFingerprint(t *testing.T) {
	prev := renderFixture(t, "hap-ax3-home.yaml")
	live := liveOf(t, prev)
	wifi := mustMenu(t, &live, "/interface/wifi")
	i := indexOfRow(wifi.Rows, Ref{Kind: RefAW, Value: "wifi:radio:5g"})
	if i < 0 {
		t.Fatal("the 5 GHz radio row is missing")
	}
	m, props := wifi.Menu, wifi.Rows[i].Props
	base := radioFingerprint(m, props, nil)
	if base != Fingerprint(m, props) {
		t.Errorf("radioFingerprint without inline values = %s, want Fingerprint %s", base, Fingerprint(m, props))
	}
	one := radioFingerprint(m, props, map[string]string{"channel.frequency": "5865"})
	if one == base {
		t.Error("a radio's own frequency did not move its fingerprint")
	}
	two := radioFingerprint(m, props, map[string]string{"channel.frequency": "5845"})
	if two == base {
		t.Error("another radio frequency did not move its fingerprint")
	}
	if two == one {
		t.Error("two different radio frequencies share a fingerprint")
	}
}

func TestARadiosChannelIsComparedOnlyAgainstItsOwnProfile(t *testing.T) {
	own := func() map[string]string {
		return map[string]string{
			"channel.band":      bench5GHzBand,
			"channel.frequency": "5865",
			"channel.width":     bench5GHzWidth,
		}
	}
	removeRow := func(t *testing.T, live *Live, menu, key string) {
		t.Helper()
		st := mustMenu(t, live, menu)
		i := indexOfRow(st.Rows, Ref{Kind: RefAW, Value: key})
		if i < 0 {
			t.Fatalf("%s row aw:%s is missing", menu, key)
		}
		st.Rows = append(st.Rows[:i], st.Rows[i+1:]...)
		setLiveMenu(live, st)
	}
	cases := []struct {
		name  string
		setup func(t *testing.T, live *Live)
	}{
		{
			name: "the radio names a channel profile itself",
			setup: func(t *testing.T, live *Live) {
				withInherited(t, live, "wifi:radio:5g", own())
				wifi := mustMenu(t, live, "/interface/wifi")
				i := indexOfRow(wifi.Rows, Ref{Kind: RefAW, Value: "wifi:radio:5g"})
				if i < 0 {
					t.Fatal("the 5 GHz radio row is missing")
				}
				wifi.Rows[i].Profiles = map[string]string{"channel": "aw-ch-5g"}
				setLiveMenu(live, wifi)
			},
		},
		{
			name: "its configuration row has no channel value",
			setup: func(t *testing.T, live *Live) {
				withInherited(t, live, "wifi:radio:5g", own())
				config := mustMenu(t, live, "/interface/wifi/configuration")
				i := indexOfRow(config.Rows, Ref{Kind: RefAW, Value: "wifi:cfg:home:5g"})
				if i < 0 {
					t.Fatal("the 5 GHz configuration row is missing")
				}
				delete(config.Rows[i].Props, "channel")
				setLiveMenu(live, config)
			},
		},
		{
			name: "its configuration row is missing from the live set",
			setup: func(t *testing.T, live *Live) {
				withInherited(t, live, "wifi:radio:5g", own())
				removeRow(t, live, "/interface/wifi/configuration", "wifi:cfg:home:5g")
			},
		},
		{
			name: "the aw-ch-5g row is missing from the live set",
			setup: func(t *testing.T, live *Live) {
				withInherited(t, live, "wifi:radio:5g", own())
				removeRow(t, live, "/interface/wifi/channel", "wifi:ch:5g")
			},
		},
		{
			name: "the value is on a wifi:if: row instead",
			setup: func(t *testing.T, live *Live) {
				withInherited(t, live, "wifi:if:guest:5g", map[string]string{
					"channel.band":      bench5GHzBand,
					"channel.frequency": "5865",
					"channel.width":     bench5GHzWidth,
				})
			},
		},
		{
			name:  "the radio prints none of the three",
			setup: func(_ *testing.T, _ *Live) {},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prev := renderFixture(t, "hap-ax3-home.yaml")
			live := liveOf(t, prev)
			tc.setup(t, &live)
			p := Diff(live, prev, Options{Previous: prev})
			for _, d := range p.Drift {
				if d.Menu == "/interface/wifi" {
					t.Errorf("unexpected drift item: %+v", d)
				}
			}
			for _, op := range p.Ops {
				if op.Menu != "/interface/wifi" {
					continue
				}
				for k := range op.Props {
					if strings.HasPrefix(k, "channel.") {
						t.Errorf("unexpected operation on /interface/wifi: %v", op.Line())
					}
				}
			}
		})
	}
}

func TestLiveHashSeesARadiosOwnChannel(t *testing.T) {
	prev := renderFixture(t, "hap-ax3-home.yaml")
	plain := liveOf(t, prev).Hash()
	hashWith := func(key string, vals map[string]string) string {
		live := liveOf(t, prev)
		withInherited(t, &live, key, vals)
		return live.Hash()
	}
	t.Run("the profile's own values", func(t *testing.T) {
		got := hashWith("wifi:radio:5g", map[string]string{
			"channel.band":      bench5GHzBand,
			"channel.frequency": bench5GHzFrequency,
			"channel.width":     bench5GHzWidth,
		})
		if got != plain {
			t.Errorf("a radio printing its profile's own values moved the hash: %s, want %s", got, plain)
		}
	})
	t.Run("a width of its own", func(t *testing.T) {
		got := hashWith("wifi:radio:5g", map[string]string{
			"channel.band":      bench5GHzBand,
			"channel.frequency": bench5GHzFrequency,
			"channel.width":     "20mhz",
		})
		if got == plain {
			t.Error("a radio's own width did not move the hash")
		}
	})
	t.Run("another width of its own", func(t *testing.T) {
		got := hashWith("wifi:radio:5g", map[string]string{
			"channel.band":      bench5GHzBand,
			"channel.frequency": bench5GHzFrequency,
			"channel.width":     "40mhz",
		})
		if got == plain {
			t.Error("another radio width did not move the hash")
		}
		if other := hashWith("wifi:radio:5g", map[string]string{
			"channel.band":      bench5GHzBand,
			"channel.frequency": bench5GHzFrequency,
			"channel.width":     "20mhz",
		}); got == other {
			t.Error("two different radio widths share a hash")
		}
	})
	t.Run("the guest interface's values", func(t *testing.T) {
		got := hashWith("wifi:if:guest:5g", map[string]string{
			"channel.width": "20mhz",
		})
		if got != plain {
			t.Errorf("a guest interface's own width moved the hash: %s, want %s", got, plain)
		}
	})
	// hashRekeyed hashes the 5 GHz radio re-keyed by rekey, with inherited as
	// the channel values it prints: the same re-keyed live without the width
	// is the comparison, because re-keying alone moves the hash.
	hashRekeyed := func(rekey func(*Row), inherited map[string]string) string {
		live := liveOf(t, prev)
		st := mustMenu(t, &live, "/interface/wifi")
		i := indexOfRow(st.Rows, Ref{Kind: RefAW, Value: "wifi:radio:5g"})
		if i < 0 {
			t.Fatal("the 5 GHz radio row is missing")
		}
		rekey(&st.Rows[i])
		st.Rows[i].Inherited = inherited
		setLiveMenu(&live, st)
		return live.Hash()
	}
	width := map[string]string{
		"channel.band":      bench5GHzBand,
		"channel.frequency": bench5GHzFrequency,
		"channel.width":     "20mhz",
	}
	t.Run("a radio keyed before M5b", func(t *testing.T) {
		rekey := func(r *Row) { r.Ref = Ref{Kind: RefAW, Value: "wifi:if:home:5g"} }
		if hashRekeyed(rekey, width) == hashRekeyed(rekey, nil) {
			t.Error("a width of its own on a radio keyed before M5b did not move the hash")
		}
	})
	t.Run("a radio not tagged yet", func(t *testing.T) {
		rekey := func(r *Row) {
			if r.Props["name"] == "" {
				t.Fatal("the 5 GHz radio has no name")
			}
			r.Ref = Ref{Kind: RefName, Value: r.Props["name"]}
		}
		if hashRekeyed(rekey, width) == hashRekeyed(rekey, nil) {
			t.Error("a width of its own on a radio not tagged yet did not move the hash")
		}
	})
	t.Run("two values of its own, hashed again and again", func(t *testing.T) {
		live := liveOf(t, prev)
		withInherited(t, &live, "wifi:radio:5g", map[string]string{
			"channel.frequency": "5865",
			"channel.width":     "20mhz",
		})
		first := live.Hash()
		for i := range 20 {
			if got := live.Hash(); got != first {
				t.Fatalf("hash call %d = %s, want %s: map order must not reach the hash", i+1, got, first)
			}
		}
	})
}
