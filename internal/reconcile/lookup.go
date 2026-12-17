package reconcile

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"net"
	"time"
)

// LookupResult is what a real name lookup through the router said. The zero
// value means no lookup was asked for, and the rest are the words the
// Protect card reads as JSON.
type LookupResult string

const (
	// LookupNotRun is no lookup at all: the upstream isn't encrypted, or the
	// log never said the router's encrypted lookups were failing.
	LookupNotRun LookupResult = ""
	// LookupAnswered is any answer to the question, "no such name"
	// included: the router can look names up, and is falling back to the
	// plain servers rather than unable to resolve anything.
	LookupAnswered LookupResult = "answered"
	// LookupFailed is a SERVFAIL, and no answer to either query: the router
	// could not look the name up, so websites won't open.
	LookupFailed LookupResult = "failed"
	// LookupUnknown is no verdict: no usable reply in time, a reply this
	// check could not read, or an answer code that says nothing either way.
	LookupUnknown LookupResult = "unknown"
)

// lookupBound is the whole check's bound. It is a variable so the tests can
// shrink it.
var lookupBound = 3 * time.Second

// CheckLookup asks the resolver at addr for a name nobody has asked for, so
// the router's cache can't answer and the question goes on to its provider,
// and says what came back. A second query goes out when the first got no
// answer: an answer, "no such name" included, means the router can look
// names up; a SERVFAIL, and no answer to either query, means it can't;
// anything else says nothing either way.
func CheckLookup(ctx context.Context, addr string) LookupResult {
	servfail := false
	for range 2 {
		switch code := lookupOnce(ctx, addr); code {
		case 0, 3: // NOERROR, NXDOMAIN
			return LookupAnswered
		case 2: // SERVFAIL
			servfail = true
		}
	}
	if servfail {
		return LookupFailed
	}
	return LookupUnknown
}

// lookupOnce sends one query to addr and returns the answer code of the
// reply to it, or -1 when there is none to read. A packet with another ID,
// or without the QR bit that marks a reply, is not that reply, and is
// skipped. Each query waits lookupBound/2, so both fit inside lookupBound,
// and ends at once when ctx does.
func lookupOnce(ctx context.Context, addr string) int {
	q, id := lookupQuery()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return -1
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(lookupBound / 2))
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if _, err := conn.Write(q); err != nil {
		return -1
	}
	b := make([]byte, 512)
	for {
		n, err := conn.Read(b)
		if err != nil {
			return -1
		}
		if n >= 12 && binary.BigEndian.Uint16(b) == id && b[2]&0x80 != 0 {
			return int(b[3] & 0x0F)
		}
	}
}

// lookupQuery builds one query for a fresh name, aw-<16 hex>.example.com,
// with recursion asked for, type A, class IN, and returns it with its ID.
func lookupQuery() ([]byte, uint16) {
	var r [10]byte
	_, _ = rand.Read(r[:])
	label := "aw-" + hex.EncodeToString(r[2:])
	q := []byte{r[0], r[1], 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	q = append(q, byte(len(label)))
	q = append(q, label...)
	q = append(q, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0)
	q = append(q, 0, 1, 0, 1)
	return q, binary.BigEndian.Uint16(r[:2])
}
