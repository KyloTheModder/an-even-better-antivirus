package netshield

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// No panics, and replies keep the ID, question and rcode.
func FuzzParseQuestion(f *testing.F) {
	f.Add(query(1, "ads.example.com", typeA))
	f.Add(query(0xABA0, "Upper.Example.COM", typeAAAA))
	f.Add(query(7, "a", typeANY))
	f.Add([]byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 63})
	f.Add([]byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 1, 0, 1}) // a compression pointer
	f.Fuzz(func(t *testing.T, m []byte) {
		parseReplyQuestion(m)
		if r := refuseWith(m, rcodeServFail); r != nil && (len(r) < 12 || r[2]&0x80 == 0 || !bytes.Equal(r[:2], m[:2])) {
			t.Fatalf("refusal %x to %x", r, m)
		}
		q, ok := ParseQuestion(m)
		if !ok {
			return
		}
		if q.End < 17 || q.End > len(m) || len(q.Name) > 253 || strings.ContainsAny(q.Name, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") {
			t.Fatalf("question %+v of %x", q, m)
		}
		for _, addr := range [][]byte{nil, {10, 0, 0, 1}, make([]byte, 16)} {
			for _, rcode := range []uint16{0, rcodeNXDomain, rcodeServFail} {
				r := reply(m, q, rcode, addr, blockedTTL)
				rq, ok := parseReplyQuestion(r)
				if !ok || rq.ID != q.ID || rq.Name != q.Name || rq.Type != q.Type || rq.Class != q.Class || uint16(r[3]&0x0F) != rcode {
					t.Fatalf("reply %x (rcode %d, addr %v) to %x: read back as %+v, %v", r, rcode, addr, m, rq, ok)
				}
			}
		}
	})
}

// No panics, replies are never answered, answers keep the ID and question,
// and recent blocks only hold safe names. No upstreams, so no network.
func FuzzHandle(f *testing.F) {
	f.Add(query(1, "ads.example.com", typeA))
	f.Add(query(2, "x.ADS.example.com", typeAAAA))
	f.Add(query(3, CheckName, typeA))
	f.Add(query(4, DoHCanary, typeA))
	f.Add(query(5, "\x1b[2J.ads.example.com", typeA))
	f.Add(query(6, "github.com", typeA))
	f.Fuzz(func(t *testing.T, m []byte) {
		r := NewResolver(netip.MustParseAddr("127.97.98.97"))
		r.SetSet(set(t, map[string][]string{"ads": {"ads.example.com"}}))
		r.SetOn(true)
		resp := r.Handle(context.Background(), m, false)
		if len(m) >= 3 && m[2]&0x80 != 0 {
			if resp != nil {
				t.Fatalf("answered a reply %x with %x", m, resp)
			}
			return
		}
		if len(m) < 12 {
			return
		}
		if len(resp) < 12 || resp[2]&0x80 == 0 || binary.BigEndian.Uint16(resp) != binary.BigEndian.Uint16(m) {
			t.Fatalf("answer %x to %x", resp, m)
		}
		if q, ok := ParseQuestion(m); ok && !sameQuestion(resp, q) {
			t.Fatalf("answer %x to %x doesn't carry its question", resp, m)
		}
		for _, b := range r.Stats.Snapshot().Recent {
			for _, s := range []string{b.Name, b.Listed, b.Category} {
				if strings.Trim(s, "abcdefghijklmnopqrstuvwxyz0123456789-_.?") != "" {
					t.Fatalf("unsafe recent name %q", s)
				}
			}
		}
	})
}

// No panics; a parsed list is sorted, unique and within max.
func FuzzParseList(f *testing.F) {
	f.Add([]byte("# Version: 1\nads.example.com\n0.0.0.0 tracker.example.net\n||adblock.example.io^\n*.wild.example.com\n"))
	f.Add([]byte("<html><body>Captive portal</body></html>\n"))
	f.Add([]byte("com\nnet\norg\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		l, err := ParseList(bytes.NewReader(b), 100)
		if err != nil {
			return
		}
		if len(l.Hashes) > 100 || !slices.IsSorted(l.Hashes) || len(slices.Compact(slices.Clone(l.Hashes))) != len(l.Hashes) {
			t.Fatalf("%d hashes, sorted %v, from %q", len(l.Hashes), slices.IsSorted(l.Hashes), b)
		}
	})
}

// Output is safe characters only, at most 253 bytes, and stable.
func FuzzSafeName(f *testing.F) {
	f.Add("ads.example.com")
	f.Add("\x1b]0;pwned\x07evil.example")
	f.Add("<img src=x>.EXAMPLE")
	f.Add(strings.Repeat("ä", 200))
	f.Fuzz(func(t *testing.T, s string) {
		n := SafeName(s)
		if len(n) > 253 || strings.Trim(n, "abcdefghijklmnopqrstuvwxyz0123456789-_.?") != "" || SafeName(n) != n {
			t.Fatalf("SafeName(%q) = %q", s, n)
		}
	})
}
