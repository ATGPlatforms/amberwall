package routeros

import "strconv"

// terminalAnswerer is just enough of a VT100 to answer what RouterOS 7.25 asks
// a console about itself: its cursor's position and its terminal ID. 7.25
// ignores the "+ct" login suffix and runs terminal detection, writing each
// question only once every earlier one has an answer, so an unanswered console
// never reaches a prompt.
type terminalAnswerer struct {
	rows, cols int
	row, col   int
	carry      []byte // an escape cut off at the end of the last read
}

// newTerminalAnswerer returns an answerer for a screen of rows by cols, with
// its cursor at the top-left corner, where RouterOS leaves it.
func newTerminalAnswerer(rows, cols int) *terminalAnswerer {
	return &terminalAnswerer{rows: rows, cols: cols, row: 1, col: 1}
}

// feed applies the console output in b and returns the answers to write back,
// in order. b is never kept: the pump reuses its read buffer, so an escape cut
// off at the end of b is copied into carry and finished on the next call.
func (t *terminalAnswerer) feed(b []byte) [][]byte {
	if len(t.carry) > 0 {
		b = append(t.carry, b...)
		t.carry = nil
	}
	var answers [][]byte
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c != 0x1b {
			switch {
			case c == '\r':
				t.col = 1
			case c == '\n':
				t.row++
			case c >= 0x20 && c < 0x7f, c >= 0xc0:
				t.col++
			}
		} else {
			if i+1 == len(b) {
				t.carry = append([]byte(nil), b[i:]...)
				break
			}
			if b[i+1] != '[' {
				// Any other escape is two bytes and moves nothing. ESC Z is
				// RouterOS asking for the terminal's ID; ESC D moves down a row.
				switch b[i+1] {
				case 'Z':
					answers = append(answers, []byte("\x1b[?6c"))
				case 'D':
					t.row++
				}
				i++
			} else {
				j := i + 2
				for j < len(b) && isCSIParameters(b[j:j+1]) {
					j++
				}
				if j == len(b) {
					t.carry = append([]byte(nil), b[i:]...)
					break
				}
				if ans := t.csi(string(b[i+2:j]), b[j]); ans != nil {
					answers = append(answers, ans)
				}
				i = j
			}
		}
		// The cursor is kept on the screen after every byte or whole escape,
		// so the answer to a position query is always one the terminal could
		// have drawn.
		t.row = max(1, min(t.rows, t.row))
		t.col = max(1, min(t.cols, t.col))
	}
	return answers
}

// csi applies one complete "ESC [ params final" and returns its answer, or nil
// for everything the session does not answer. A count of none or zero means
// one, as on a real terminal; a count too big to hold is capped, so the move
// can neither overflow nor leave the screen.
func (t *terminalAnswerer) csi(params string, final byte) []byte {
	switch final {
	case 'A', 'B', 'C', 'D':
		n, _ := strconv.Atoi(params)
		n = max(1, min(n, t.rows+t.cols))
		switch final {
		case 'A':
			t.row -= n
		case 'B':
			t.row += n
		case 'C':
			t.col += n
		case 'D':
			t.col -= n
		}
	case 'H':
		t.row, t.col = 1, 1
	case 'n':
		if params == "6" {
			return []byte("\x1b[" + strconv.Itoa(t.row) + ";" + strconv.Itoa(t.col) + "R")
		}
	}
	return nil
}
