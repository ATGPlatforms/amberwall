package routeros

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestTerminalAnswererMatchesTheRouterOS725Probe gives the answerer what the
// lab probe's RouterOS 7.25 console printed up to its prompt (ros725Opening,
// ros725Login, ros725Prompt) and expects exactly the answers RouterOS
// accepted, in order. Fed one, two or three bytes at a time through one
// reused buffer, as the pump reuses its own, it must answer the same: an
// escape cut off at the end of a read is kept, as a copy, and finished on the
// next. The "\x1b[c" after the <SAFE> prompt asks for the terminal's
// attributes, and neither 7.24.1 nor 7.25 needed an answer to it, so it gets
// none.
func TestTerminalAnswererMatchesTheRouterOS725Probe(t *testing.T) {
	want := []string{"\x1b[?6c", "\x1b[40;3R", "\x1b[40;1R", "\x1b[1;1R", "\x1b[1;200R", "\x1b[1;3R",
		"\x1b[1;200R", "\x1b[1;200R", "\x1b[1;200R", "\x1b[1;200R", "\x1b[1;1R", "\x1b[3;1R", "\x1b[40;1R"}
	chunks := slices.Concat(ros725Opening, ros725Login, []string{ros725Prompt})
	t.Run("chunk by chunk", func(t *testing.T) {
		a := newTerminalAnswerer(40, 200)
		var got []string
		for _, c := range chunks {
			for _, ans := range a.feed([]byte(c)) {
				got = append(got, string(ans))
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("answers = %q,\nwant      %q", got, want)
		}
	})
	for _, r := range []struct {
		name string
		size int
	}{{"one byte at a time", 1}, {"two bytes at a time", 2}, {"three bytes at a time", 3}} {
		t.Run(r.name, func(t *testing.T) {
			a := newTerminalAnswerer(40, 200)
			var got []string
			read := make([]byte, r.size)
			for rest := []byte(strings.Join(chunks, "")); len(rest) > 0; {
				n := copy(read, rest)
				rest = rest[n:]
				for _, ans := range a.feed(read[:n]) {
					got = append(got, string(ans))
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("answers = %q,\nwant      %q", got, want)
			}
		})
	}
	for _, tc := range []struct{ name, in, want string }{
		{"a move with no count, or a zero one, moves by one", "\x1b[H\x1b[B\x1b[0C\x1b[6n", "\x1b[2;2R"},
		{"a mode set, a scroll region and a vertical tab move nothing", "\x1b[H\x1b[?25h\x1b[1;2r\v\x1b[6n", "\x1b[1;1R"},
		{"a count too big to hold stops at the edge", "\x1b[H\x1b[" + strings.Repeat("9", 30) + "B\x1b[6n", "\x1b[40;1R"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := newTerminalAnswerer(40, 200).feed([]byte(tc.in))
			if len(got) != 1 || string(got[0]) != tc.want {
				t.Errorf("answers = %q, want [%q]", got, tc.want)
			}
		})
	}
	t.Run("the attributes query after the safe-mode prompt", func(t *testing.T) {
		a := newTerminalAnswerer(40, 200)
		if got := a.feed([]byte("Taking Safe Mode session... Success!\r\n" + ros725SafePrompt)); len(got) != 0 {
			t.Errorf("answers = %q, want none", got)
		}
	})
}

// TestSafeModePromptTimeoutOutlastsRouterOSsFallback: a lab probe that
// answered nothing saw RouterOS 7.25's plain prompt 10.023 s after the shell
// opened, 23 ms after a ten-second wait would have given up. The wait for the
// first prompt is at least twice that, so a question the session can't answer
// costs time, not the change.
func TestSafeModePromptTimeoutOutlastsRouterOSsFallback(t *testing.T) {
	if safeModePromptTimeout < 20*time.Second {
		t.Errorf("safeModePromptTimeout = %s, want at least 20s, twice RouterOS 7.25's own fallback", safeModePromptTimeout)
	}
}

// TestConsoleTextDropsEscapes: the marker waits read the console through
// consoleText, so the colour and cursor escapes 7.25 draws once its queries
// are answered can't hide a marker.
func TestConsoleTextDropsEscapes(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"the coloured prompt", ros725Prompt, "\r\r\r[admin@CHR] > "},
		{"the <SAFE> prompt", ros725SafePrompt, "\r\r\r\r\r[admin@CHR] <SAFE> "},
		{"the taken marker in two writes", "\r\nTaking Safe Mode session... " + "Success!\r\n" + ros725SafePrompt,
			"\r\nTaking Safe Mode session... Success!\r\n\r\r\r\r\r[admin@CHR] <SAFE> "},
		{"a marker drawn in colour", "\x1b[32mTaking Safe Mode session...\x1b[m \x1b[1;32mSuccess!\x1b[m", "Taking Safe Mode session... Success!"},
		{"two-byte escapes", "\x1bZ  \x1bD", "  "},
		{"an escape cut off at the end", "[admin@CHR] > \x1b[3", "[admin@CHR] > "},
		{"a lone escape at the end", "[admin@CHR] > \x1b", "[admin@CHR] > "},
		{"plain text", "Do you want to see the software license? [Y/n]: ", "Do you want to see the software license? [Y/n]: "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(consoleText([]byte(tc.in))); got != tc.want {
				t.Errorf("consoleText(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// TestSafeModeReadsMarkersDrawnInColour: nobody has yet seen how 7.25
// colours its licence question, or its taken, released and held lines. Each
// wait reads them through consoleText, and an error still quotes the raw
// output.
func TestSafeModeReadsMarkersDrawnInColour(t *testing.T) {
	session := func(out string) *SafeModeSession {
		m := &SafeModeSession{}
		m.cond = sync.NewCond(&m.mu)
		m.buf.WriteString(out)
		return m
	}
	ctx := func(t *testing.T) context.Context {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		t.Cleanup(cancel)
		return ctx
	}
	t.Run("the held question", func(t *testing.T) {
		m := session("\r\n\x1b[33mSafe Mode is \x1b[1mtaken by\x1b[m current user in another session. Unroll, release or abort [u/r]? ")
		got, err := m.waitForAny(ctx(t), append(append([]string{}, safeModeTakenMarkers...), safeModeHeldMarker))
		if err != nil || got != safeModeHeldMarker {
			t.Errorf("waitForAny = %q, %v; want the held marker", got, err)
		}
	})
	t.Run("the taken line", func(t *testing.T) {
		m := session("\r\n\x1b[32mTaking Safe Mode session...\x1b[m \x1b[32mSuccess!\x1b[m\r\n")
		if err := m.waitForConfirmedSafeModeTaken(ctx(t)); err != nil {
			t.Errorf("waitForConfirmedSafeModeTaken = %v, want nil", err)
		}
	})
	t.Run("a release beside the taken line", func(t *testing.T) {
		m := session("\x1b[32mTaking Safe Mode session... Success!\x1b[m\r\n\x1b[33mReleasing Safe Mode...\x1b[m Success!\r\n")
		err := m.waitForConfirmedSafeModeTaken(ctx(t))
		if err == nil || !strings.Contains(err.Error(), "release") {
			t.Fatalf("waitForConfirmedSafeModeTaken = %v, want the release refused", err)
		}
		if !strings.Contains(err.Error(), `\x1b[33mReleasing`) {
			t.Errorf("err = %q, want it to quote the raw output, escapes and all", err)
		}
	})
	t.Run("the licence question", func(t *testing.T) {
		m := session("\x1b[1mDo you want to see the \x1b[4msoftware license\x1b[m? [Y/n]: ")
		if licence, err := m.waitForConsole(ctx(t)); err != nil || !licence {
			t.Errorf("waitForConsole = %v, %v; want the licence question seen", licence, err)
		}
	})
}
