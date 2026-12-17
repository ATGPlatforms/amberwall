package engine

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func TestAnswersNameAndExpiry(t *testing.T) {
	at := time.Date(2026, 9, 10, 10, 0, 0, 0, time.UTC)
	a := NewAnswers()
	addr := netip.MustParseAddr("203.0.113.10")
	a.Note(1, addr, "video.example", at)
	if got := a.Name(1, addr, at.Add(30*time.Minute)); got != "video.example" {
		t.Fatalf("name inside the hour = %q", got)
	}
	if got := a.Name(1, addr, at.Add(AnswerTTL)); got != "" {
		t.Fatalf("name at the TTL = %q, want none", got)
	}
	// Another device's lookups label nothing of this device's.
	if got := a.Name(2, addr, at); got != "" {
		t.Fatalf("another device = %q, want none", got)
	}
	// A re-note refreshes the entry and takes the new name.
	a.Note(1, addr, "cdn.example", at.Add(50*time.Minute))
	if got := a.Name(1, addr, at.Add(100*time.Minute)); got != "cdn.example" {
		t.Fatalf("after a re-note = %q", got)
	}
	// Device zero, an empty name and an invalid address are never noted.
	a.Note(0, addr, "nobody.example", at)
	a.Note(1, addr, "", at)
	a.Note(1, netip.Addr{}, "x.example", at)
	if n := a.entryCount(); n != 1 {
		t.Fatalf("entries = %d, want 1", n)
	}
	// A 4-in-6 address is its IPv4 self on both sides.
	a.Note(3, netip.MustParseAddr("::ffff:203.0.113.20"), "six.example", at)
	if got := a.Name(3, netip.MustParseAddr("203.0.113.20"), at); got != "six.example" {
		t.Fatalf("4-in-6 = %q", got)
	}
}

func TestAnswersAreBoundedPerDeviceNewestKept(t *testing.T) {
	at := time.Date(2026, 9, 10, 10, 0, 0, 0, time.UTC)
	a := NewAnswers()
	// The notes' addresses span the three documentation ranges (RFC 5737) —
	// 762 of them, room for the bound plus one — because no fixture in this
	// repo may carry an address from anywhere else. One closure builds both
	// the addresses the loop notes and the two the assertions look up, so
	// the two cannot drift apart.
	docRanges := []string{"192.0.2", "198.51.100", "203.0.113"}
	docAddr := func(i int) netip.Addr {
		return netip.MustParseAddr(fmt.Sprintf("%s.%d", docRanges[i/254], i%254+1))
	}
	for i := range AnswersPerDevice + 1 {
		a.Note(1, docAddr(i), fmt.Sprintf("n%d.example", i), at.Add(time.Duration(i)*time.Second))
	}
	if n := a.entryCount(); n != AnswersPerDevice {
		t.Fatalf("entries = %d, want the bound %d", n, AnswersPerDevice)
	}
	// The first noted — 192.0.2.1 — is the one evicted; the last, i equal to
	// the bound, is there.
	if got := a.Name(1, docAddr(0), at.Add(time.Minute)); got != "" {
		t.Fatalf("the oldest entry survived: %q", got)
	}
	last := AnswersPerDevice
	if got := a.Name(1, docAddr(last), at.Add(time.Hour/2)); got != fmt.Sprintf("n%d.example", last) {
		t.Fatalf("the newest entry = %q", got)
	}
}

func TestAnswersSweepForgetsExpiredEntries(t *testing.T) {
	at := time.Date(2026, 9, 10, 10, 0, 0, 0, time.UTC)
	a := NewAnswers()
	a.Note(1, netip.MustParseAddr("203.0.113.10"), "old.example", at)
	a.Note(1, netip.MustParseAddr("203.0.113.11"), "fresh.example", at.Add(59*time.Minute))
	a.Note(2, netip.MustParseAddr("203.0.113.12"), "gone.example", at)
	a.Sweep(at.Add(AnswerTTL))
	if n := a.entryCount(); n != 1 {
		t.Fatalf("entries after the sweep = %d, want the fresh one", n)
	}
	if got := a.Name(1, netip.MustParseAddr("203.0.113.11"), at.Add(AnswerTTL)); got != "fresh.example" {
		t.Fatalf("the fresh entry = %q", got)
	}
}
