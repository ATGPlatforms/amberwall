package collect

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

// chunkReader replays a fixed byte slice in fixed-size pieces then io.EOF.
// A real TCP connection hands bufio.Scanner whatever the kernel happens to
// have buffered at the moment Read is called — nondeterministic — which is
// why a chunk-size boundary that TestOversizeTCPLineIsDroppedAndThe-
// ConnectionSurvives only hits intermittently (roughly one run in ten to
// forty) can be replayed deterministically here at a chosen, fixed size
// instead. This covers splitDroppingOversizeLines' ordinary behaviour —
// drop counting, buffer growth and compaction, line recovery — across every
// such boundary. It does NOT cover the early-return regression below (review
// round 1, item 1): chunkReader.Read returns io.EOF once its data is
// exhausted, so a buggy version just gets one extra Read and recovers the
// final line on that atEOF call, rather than blocking the way a real
// connection with nothing left to send does — see
// TestSplitDroppingOversizeLinesExaminesWhatIsAlreadyBuffered for that.
type chunkReader struct {
	data []byte
	pos  int
	size int
}

func (c *chunkReader) Read(p []byte) (int, error) {
	if c.pos >= len(c.data) {
		return 0, io.EOF
	}
	n := min(c.size, len(p), len(c.data)-c.pos)
	copy(p, c.data[c.pos:c.pos+n])
	c.pos += n
	return n, nil
}

// TestSplitDroppingOversizeLinesExaminesWhatIsAlreadyBuffered is Task 29,
// item 1's real regression cover (review round 1, item 1): it drives
// splitDroppingOversizeLines directly, with no reader and no bufio.Scanner
// at all, so there is no way for a buggy version to slip through by getting
// away with one extra Read. The chunked test below cannot catch the
// early-return bug it was written for, because chunkReader.Read returns
// io.EOF once its data is exhausted — Scan just does one extra Read and
// recovers the line on that atEOF call, rather than blocking the way a real
// TCP connection with nothing left to send does. This test needs no reader
// to block: the second call's return value is either the next line (fixed)
// or a nil token (buggy), full stop.
func TestSplitDroppingOversizeLinesExaminesWhatIsAlreadyBuffered(t *testing.T) {
	f := splitDroppingOversizeLines(func() {})
	_, _, _ = f(bytes.Repeat([]byte("x"), maxLine+1), false) // start a drop
	adv, tok, _ := f([]byte("tail\n<30>good\n"), false)
	if tok == nil {
		t.Fatalf("advance=%d, nil token: a line buffered right behind a drop went unexamined", adv)
	}
	if got := string(tok); got != "<30>good" {
		t.Errorf("token = %q, want %q", got, "<30>good")
	}
}

// TestSplitDroppingOversizeLinesRecoversTheLineRightBehindADrop is a general
// correctness check of splitDroppingOversizeLines across every buffer-growth
// boundary bufio.Scanner can produce (from 1 byte at a time up to far more
// than sc.Buffer's max in a single Read): two oversized lines and two good
// lines, interleaved, must still come out as exactly the two good lines, at
// every chunk size, with the drop count right. It is not the regression
// cover for the early-return bug splitDroppingOversizeLines' own doc
// comment describes: see chunkReader's doc comment above for why, and
// TestSplitDroppingOversizeLinesExaminesWhatIsAlreadyBuffered above, which
// is that cover (review round 1, item 1).
func TestSplitDroppingOversizeLinesRecoversTheLineRightBehindADrop(t *testing.T) {
	oversize := "<30>" + strings.Repeat("x", 3*maxLine) + "\n"
	second := "<30>Aug 28 22:35:01 home-router system started\n"
	third := "<30>Aug 28 22:35:02 home-router system started again\n"
	full := oversize + second + oversize + third
	want := []string{
		"<30>Aug 28 22:35:01 home-router system started",
		"<30>Aug 28 22:35:02 home-router system started again",
	}
	for _, size := range []int{1, 7, 100, 4096, 8191, 8192, 8193, 16384, 32768, 65535, 65536, 65537, 100000, 300000, 500000} {
		t.Run("", func(t *testing.T) {
			drops := 0
			sc := lineScanner(&chunkReader{data: []byte(full), size: size}, func() { drops++ })
			var lines []string
			for sc.Scan() {
				lines = append(lines, sc.Text())
			}
			if err := sc.Err(); err != nil {
				t.Fatalf("chunk size %d: scanner error: %v", size, err)
			}
			if drops != 2 {
				t.Errorf("chunk size %d: drops = %d, want 2", size, drops)
			}
			if len(lines) != len(want) {
				t.Fatalf("chunk size %d: lines = %#v, want %#v", size, lines, want)
			}
			for i := range want {
				if lines[i] != want[i] {
					t.Errorf("chunk size %d: line %d = %q, want %q", size, i, lines[i], want[i])
				}
			}
		})
	}
}

// TestLineScannerKeepsA4096ByteLineAndDropsA4097ByteOne pins the TCP limit in
// bytes, through the scanner Run's reader uses (launch-safety spec S2), at
// every read size: a line of 4 096 bytes arrives whole, even when a read
// stops right at its end, and a line of 4 097 bytes is dropped once.
func TestLineScannerKeepsA4096ByteLineAndDropsA4097ByteOne(t *testing.T) {
	fits := strings.Repeat("a", 4096)
	over := strings.Repeat("b", 4097)
	full := fits + "\n" + over + "\n" + "<30>after\n"
	for _, size := range []int{1, 100, 4095, 4096, 4097, 4098, 8192, 100000} {
		drops := 0
		sc := lineScanner(&chunkReader{data: []byte(full), size: size}, func() { drops++ })
		var lines []string
		for sc.Scan() {
			lines = append(lines, sc.Text())
		}
		if err := sc.Err(); err != nil {
			t.Fatalf("read size %d: scanner error: %v", size, err)
		}
		if drops != 1 || len(lines) != 2 || lines[0] != fits || lines[1] != "<30>after" {
			lengths := make([]int, len(lines))
			for i, l := range lines {
				lengths[i] = len(l)
			}
			t.Errorf("read size %d: %d drops, lines of %v bytes; want 1 drop, then lines of [4096 9] bytes", size, drops, lengths)
		}
	}
}
