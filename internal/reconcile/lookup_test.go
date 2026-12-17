package reconcile

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// dnsReply is one scripted answer of fakeResolver: a reply carrying rcode,
// one whose ID is not the query's, one cut short of a DNS header, a packet
// without the QR bit, which is not a reply at all, or no reply at all.
type dnsReply struct {
	rcode   byte
	wrongID bool
	short   bool
	noQR    bool
	silent  bool
}

// fakeResolver answers the n-th query it receives with script[n], echoing the
// query's ID and question, and keeps every query it was sent. A query past
// the end of the script, or one that is not one well-formed question, gets no
// reply: RouterOS gave none to a question it could not read as one.
func fakeResolver(t *testing.T, script ...dnsReply) (addr string, queries func() [][]byte) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	var mu sync.Mutex
	var seen [][]byte
	go func() {
		b := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			q := append([]byte(nil), b[:n]...)
			mu.Lock()
			i := len(seen)
			seen = append(seen, q)
			mu.Unlock()
			if i >= len(script) || script[i].silent {
				continue
			}
			if _, _, err := parseQuery(q); err != nil {
				continue
			}
			reply := append([]byte(nil), q...)
			if script[i].wrongID {
				reply[0] ^= 0xFF
			}
			if !script[i].noQR {
				reply[2] |= 0x80 // QR: a reply
			}
			reply[3] = 0x80 | script[i].rcode // RA, and the answer code
			if script[i].short {
				reply = reply[:4] // the ID, the flags and the answer code, and no more
			}
			_, _ = pc.WriteTo(reply, from)
		}
	}()
	return pc.LocalAddr().String(), func() [][]byte {
		mu.Lock()
		defer mu.Unlock()
		return append([][]byte(nil), seen...)
	}
}

// buildQuery writes one query from its fields: an ID, the flags 0x0100, one
// question for name and nothing else, and type A, class IN.
func buildQuery(id uint16, name string) []byte {
	q := binary.BigEndian.AppendUint16(nil, id)
	q = binary.BigEndian.AppendUint16(q, 0x0100) // a query, recursion asked for
	q = binary.BigEndian.AppendUint16(q, 1)      // QDCOUNT
	q = binary.BigEndian.AppendUint16(q, 0)      // ANCOUNT
	q = binary.BigEndian.AppendUint16(q, 0)      // NSCOUNT
	q = binary.BigEndian.AppendUint16(q, 0)      // ARCOUNT
	for _, label := range strings.Split(name, ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0)                        // the root label
	q = binary.BigEndian.AppendUint16(q, 1) // QTYPE A
	q = binary.BigEndian.AppendUint16(q, 1) // QCLASS IN
	return q
}

// parseQuery reads q as one DNS query and returns its ID and the name it asks
// for, its labels joined by dots without the root label's, or an error naming
// the first fault it finds.
func parseQuery(q []byte) (id uint16, name string, err error) {
	if len(q) < 12 {
		return 0, "", fmt.Errorf("query is %d bytes, shorter than the 12-byte header", len(q))
	}
	if flags := binary.BigEndian.Uint16(q[2:4]); flags != 0x0100 {
		return 0, "", fmt.Errorf("flags are %#04x, want 0x0100: a query that asks for recursion", flags)
	}
	if n := binary.BigEndian.Uint16(q[4:6]); n != 1 {
		return 0, "", fmt.Errorf("QDCOUNT is %d, want 1", n)
	}
	for i, what := range []string{"ANCOUNT", "NSCOUNT", "ARCOUNT"} {
		if n := binary.BigEndian.Uint16(q[6+2*i:]); n != 0 {
			return 0, "", fmt.Errorf("%s is %d, want 0", what, n)
		}
	}
	var labels []string
	i := 12
	for {
		if i >= len(q) {
			return 0, "", fmt.Errorf("the query ends at byte %d, before a root label", i)
		}
		n := int(q[i])
		if n == 0 {
			i++
			break
		}
		if n > 63 {
			return 0, "", fmt.Errorf("label length %#02x at byte %d is over 63, the most a label holds; 0xc0 and above is a compression pointer", n, i)
		}
		if i+1+n > len(q) {
			return 0, "", fmt.Errorf("the %d-byte label at byte %d runs past the query's %d bytes", n, i, len(q))
		}
		labels = append(labels, string(q[i+1:i+1+n]))
		i += 1 + n
	}
	if left := len(q) - i; left != 4 {
		return 0, "", fmt.Errorf("%d bytes follow the root label, want 4: QTYPE and QCLASS", left)
	}
	if t := binary.BigEndian.Uint16(q[i:]); t != 1 {
		return 0, "", fmt.Errorf("QTYPE is %d, want 1: type A", t)
	}
	if c := binary.BigEndian.Uint16(q[i+2:]); c != 1 {
		return 0, "", fmt.Errorf("QCLASS is %d, want 1: class IN", c)
	}
	return binary.BigEndian.Uint16(q), strings.Join(labels, "."), nil
}

// TestParseQueryRefusesEachFault: a query that gets any part of the layout
// wrong is refused, so the checks below pin every part of it: the header, the
// flags, each of the four counts, the labels up to the root, and the type and
// class with nothing after them.
func TestParseQueryRefusesEachFault(t *testing.T) {
	const name = "aw-0123456789abcdef.example.com"
	good := buildQuery(0x1234, name)
	edited := func(change func(q []byte)) []byte {
		q := append([]byte(nil), good...)
		change(q)
		return q
	}
	for _, tc := range []struct {
		what    string
		query   []byte
		wantErr bool
	}{
		{"one well-formed question", good, false},
		{"a header cut short", good[:11], true},
		{"recursion not asked for", edited(func(q []byte) { q[2] = 0x00 }), true},
		{"a reply, not a query", edited(func(q []byte) { q[2] = 0x81 }), true},
		{"two questions", edited(func(q []byte) { binary.BigEndian.PutUint16(q[4:], 2) }), true},
		{"an answer record", edited(func(q []byte) { binary.BigEndian.PutUint16(q[6:], 1) }), true},
		{"an authority record", edited(func(q []byte) { binary.BigEndian.PutUint16(q[8:], 1) }), true},
		{"an additional record", edited(func(q []byte) { binary.BigEndian.PutUint16(q[10:], 1) }), true},
		{"a compression pointer where a label length belongs", edited(func(q []byte) { q[12], q[13] = 0xC0, 0x0C }), true},
		{"a 64-byte label", buildQuery(0x1234, strings.Repeat("a", 64)+".example.com"), true},
		{"the query cut inside the first label", good[:14], true},
		{"the query cut before the root label", good[:len(good)-5], true},
		{"type AAAA", edited(func(q []byte) { binary.BigEndian.PutUint16(q[len(q)-4:], 28) }), true},
		{"class CH", edited(func(q []byte) { binary.BigEndian.PutUint16(q[len(q)-2:], 3) }), true},
		{"a byte left over after the class", append(append([]byte(nil), good...), 0x00), true},
		{"the class cut short", good[:len(good)-1], true},
	} {
		t.Run(tc.what, func(t *testing.T) {
			id, gotName, err := parseQuery(tc.query)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("parseQuery accepted % x, want an error", tc.query)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseQuery(% x) = %v, want no error", tc.query, err)
			}
			if id != 0x1234 || gotName != name {
				t.Errorf("parseQuery = %#04x, %q, want %#04x, %q", id, gotName, 0x1234, name)
			}
		})
	}
}

// shrinkLookupBound makes each query's wait short, so a case that gets no
// usable reply does not sit out the full wait twice.
func shrinkLookupBound(t *testing.T) {
	old := lookupBound
	lookupBound = 400 * time.Millisecond
	t.Cleanup(func() { lookupBound = old })
}

// TestCheckLookupReadsTheAnswerCode: an answer, even "no such name", means the
// router can look names up; a SERVFAIL to either query, and no answer to
// either, means it can't; anything else, a reply to another query, one too
// short to read or a packet that is not a reply included, says nothing
// either way. A second query goes out only when the first got no answer, and
// in time to be answered inside lookupBound, which is what dohStatus allows
// the whole check.
func TestCheckLookupReadsTheAnswerCode(t *testing.T) {
	const noError, servFail, nxDomain, refused = 0, 2, 3, 5
	for _, tc := range []struct {
		name   string
		script []dnsReply
		want   LookupResult
	}{
		{"NOERROR is an answer", []dnsReply{{rcode: noError}}, LookupAnswered},
		{"NXDOMAIN is an answer too", []dnsReply{{rcode: nxDomain}}, LookupAnswered},
		{"SERVFAIL twice is a failure", []dnsReply{{rcode: servFail}, {rcode: servFail}}, LookupFailed},
		{"SERVFAIL then NOERROR is an answer", []dnsReply{{rcode: servFail}, {rcode: noError}}, LookupAnswered},
		{"SERVFAIL then silence is a failure", []dnsReply{{rcode: servFail}, {silent: true}}, LookupFailed},
		{"silence then SERVFAIL is a failure", []dnsReply{{silent: true}, {rcode: servFail}}, LookupFailed},
		{"REFUSED twice says nothing", []dnsReply{{rcode: refused}, {rcode: refused}}, LookupUnknown},
		{"replies to another query are ignored", []dnsReply{{rcode: noError, wrongID: true}, {rcode: noError, wrongID: true}}, LookupUnknown},
		{"a reply shorter than a DNS header is ignored", []dnsReply{{rcode: noError, short: true}, {rcode: noError, short: true}}, LookupUnknown},
		{"a packet that is not a reply is ignored", []dnsReply{{rcode: noError, noQR: true}, {rcode: noError, noQR: true}}, LookupUnknown},
		{"silence says nothing", []dnsReply{{silent: true}, {silent: true}}, LookupUnknown},
		{"silence then NOERROR is an answer", []dnsReply{{silent: true}, {rcode: noError}}, LookupAnswered},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shrinkLookupBound(t)
			addr, queries := fakeResolver(t, tc.script...)
			ctx, cancel := context.WithTimeout(context.Background(), lookupBound)
			defer cancel()
			if got := CheckLookup(ctx, addr); got != tc.want {
				t.Errorf("CheckLookup = %q, want %q", got, tc.want)
			}
			if n := len(queries()); n != len(tc.script) {
				t.Errorf("%d queries reached the resolver, want %d", n, len(tc.script))
			}
		})
	}
}

// TestCheckLookupKeepsToItsContext: a caller whose deadline comes before a
// query's own wait is up gets its answer at that deadline, not the wait's.
func TestCheckLookupKeepsToItsContext(t *testing.T) {
	addr, queries := fakeResolver(t, dnsReply{silent: true}, dnsReply{silent: true})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if got := CheckLookup(ctx, addr); got != LookupUnknown {
		t.Errorf("CheckLookup = %q, want %q", got, LookupUnknown)
	}
	if took := time.Since(start); took > lookupBound/4 {
		t.Errorf("CheckLookup took %s under a 200ms deadline; a query alone waits %s", took, lookupBound/2)
	}
	if n := len(queries()); n != 1 {
		t.Errorf("%d queries reached the resolver, want 1: the deadline had passed before a second", n)
	}
}

// TestCheckLookupAsksAFreshNameEachTime: a name nobody has asked for, so the
// router's cache can't answer and the question goes on to its provider, with
// recursion asked for, type A, class IN.
func TestCheckLookupAsksAFreshNameEachTime(t *testing.T) {
	shrinkLookupBound(t)
	addr, queries := fakeResolver(t, dnsReply{rcode: 2}, dnsReply{rcode: 2})
	CheckLookup(context.Background(), addr)
	got := queries()
	if len(got) != 2 {
		t.Fatalf("%d queries reached the resolver, want 2", len(got))
	}
	fresh := regexp.MustCompile(`^aw-[0-9a-f]{16}\.example\.com$`)
	var names []string
	for _, q := range got {
		_, name, err := parseQuery(q)
		if err != nil {
			t.Fatalf("a query the check sent is not one well-formed question: %v", err)
		}
		if !fresh.MatchString(name) {
			t.Errorf("the query asked for %q, want aw-<16 hex>.example.com", name)
		}
		names = append(names, name)
	}
	if names[0] == names[1] {
		t.Errorf("both queries asked for %s: the router's cache could answer the second", names[0])
	}
}

// TestLookupQueryAsksOneWellFormedQuestion: every query the check builds is
// one well-formed question about a fresh name, carrying the ID its reply is
// matched on, so a router reads it and answers.
func TestLookupQueryAsksOneWellFormedQuestion(t *testing.T) {
	fresh := regexp.MustCompile(`^aw-[0-9a-f]{16}\.example\.com$`)
	for range 16 {
		q, want := lookupQuery()
		id, name, err := parseQuery(q)
		if err != nil {
			t.Fatalf("lookupQuery built % x, which is not one well-formed question: %v", q, err)
		}
		if id != want {
			t.Errorf("lookupQuery returned ID %#04x for a query carrying %#04x: % x", want, id, q)
		}
		if !fresh.MatchString(name) {
			t.Errorf("the query asked for %q, want aw-<16 hex>.example.com", name)
		}
	}
}
