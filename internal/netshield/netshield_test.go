package netshield

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func parse(t *testing.T, s string) *List {
	t.Helper()
	l, err := ParseList(strings.NewReader(s), 1000)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestParseFormats(t *testing.T) {
	l := parse(t, `# Title: test
# Version: 2026.1129.1524.05
ads.example.com
0.0.0.0 tracker.example.net
127.0.0.1	hosts-tab.example.org
0.0.0.0 localhost
||adblock.example.io^
*.wild.example.com
Upper.Example.COM.
dup.example.com
dup.example.com
inline.example.com # a comment
`)
	if l.Version != "2026.1129.1524.05" {
		t.Errorf("version %q", l.Version)
	}
	want := []string{"ads.example.com", "tracker.example.net", "hosts-tab.example.org", "adblock.example.io", "wild.example.com", "upper.example.com", "dup.example.com", "inline.example.com"}
	if len(l.Hashes) != len(want) {
		t.Fatalf("%d names, want %d", len(l.Hashes), len(want))
	}
	for _, n := range want {
		if _, ok := slices.BinarySearch(l.Hashes, Hash(n)); !ok {
			t.Errorf("%s missing", n)
		}
	}
	if !slices.IsSorted(l.Hashes) {
		t.Error("not sorted")
	}
}

func TestParseRefuses(t *testing.T) {
	for name, body := range map[string]string{
		"an error page":      "<html>\n<body>\n<h1>Captive portal</h1>\n</body>\n</html>\n",
		"Windows Update":     "ads.example.com\nwindowsupdate.com\n",
		"GitHub":             "a.example.com\ngithub.com\n",
		"ABA's phone alerts": "a.example.com\nntfy.sh\n",
		"too many": strings.Repeat("x.example.com\n", 1) + func() string {
			var b strings.Builder
			for i := 0; i < 1001; i++ {
				fmt.Fprintf(&b, "n%d.example.com\n", i)
			}
			return b.String()
		}(),
		"a whole TLD (mostly)": "com\nnet\norg\na.example.com\n",
	} {
		if _, err := ParseList(strings.NewReader(body), 1000); !errors.Is(err, ErrBadList) {
			t.Errorf("%s: got %v, want ErrBadList", name, err)
		}
	}
	// A few odd lines among many are skipped, not fatal.
	var b strings.Builder
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&b, "n%d.example.com\n", i)
	}
	b.WriteString("not a name!\n")
	l, err := ParseList(strings.NewReader(b.String()), 1000)
	if err != nil || l.Invalid != 1 || len(l.Hashes) != 200 {
		t.Fatalf("got %v, %+v", err, l)
	}
	// Subdomains of critical names are fine (telemetry hosts, say).
	if _, err := ParseList(strings.NewReader("vortex.data.microsoft.com\nadvertising.apple.com\n"), 10); err != nil {
		t.Fatal(err)
	}
}

func TestValidName(t *testing.T) {
	for _, s := range []string{"a.com", "x-y.example.co.uk", "_dmarc.example.com", "1.2.3.example"} {
		if !ValidName(s) {
			t.Errorf("%s should be valid", s)
		}
	}
	for _, s := range []string{"com", "", ".", "a..com", "-a.com", "a-.com", "A.com", "1.2.3.4", "a.com/", "a b.com", strings.Repeat("a", 64) + ".com"} {
		if ValidName(s) {
			t.Errorf("%q should be invalid", s)
		}
	}
}

func set(t *testing.T, byCat map[string][]string) *Set {
	t.Helper()
	var lists []TaggedList
	for cat, names := range byCat {
		var hs []uint64
		for _, n := range names {
			hs = append(hs, Hash(n))
		}
		slices.Sort(hs)
		lists = append(lists, TaggedList{Hashes: hs, Bit: 1 << catIndex(cat)})
	}
	return Build(lists)
}

func TestLookupSubdomains(t *testing.T) {
	s := set(t, map[string][]string{
		"ads":     {"doubleclick.net", "ads.example.com", "shared.example.org"},
		"malware": {"evil.example", "shared.example.org"},
	})
	if s.Len() != 4 {
		t.Fatalf("len %d", s.Len())
	}
	cases := []struct {
		name, listed string
		cats         uint8
	}{
		{"doubleclick.net", "doubleclick.net", Mask([]string{"ads"})},
		{"stats.g.doubleclick.net", "doubleclick.net", Mask([]string{"ads"})},
		{"ads.example.com", "ads.example.com", Mask([]string{"ads"})},
		{"x.ads.example.com", "ads.example.com", Mask([]string{"ads"})},
		{"example.com", "", 0},
		{"notads.example.com", "", 0},
		{"shared.example.org", "shared.example.org", Mask([]string{"ads", "malware"})},
		{"evil.example", "evil.example", Mask([]string{"malware"})},
		{"net", "", 0},
		{"notdoubleclick.net", "", 0},
	}
	for _, c := range cases {
		cats, listed := s.Lookup(c.name)
		if cats != c.cats || listed != c.listed {
			t.Errorf("%s: got %08b %q, want %08b %q", c.name, cats, listed, c.cats, c.listed)
		}
	}
	var nilSet *Set
	if c, _ := nilSet.Lookup("a.com"); c != 0 {
		t.Error("a nil set blocks")
	}
}

func TestDecide(t *testing.T) {
	r := NewResolver(netip.MustParseAddr("127.97.98.97"))
	r.SetSet(set(t, map[string][]string{"ads": {"ads.example.com", "discord.com"}, "malware": {"github.com.evil.example", "windowsupdate.com"}}))
	if v := r.Decide("ads.example.com"); v.Blocked || v.Why != "off" {
		t.Fatalf("off: %+v", v)
	}
	r.SetOn(true)
	if v := r.Decide("x.ads.example.com"); !v.Blocked || v.Category != "ads" || v.Listed != "ads.example.com" {
		t.Fatalf("on: %+v", v)
	}
	// ABA's phone server is protected once it's told about it.
	if v := r.Decide("discord.com"); !v.Blocked {
		t.Fatalf("discord.com: %+v", v)
	}
	Protect([]string{"https://discord.com/api/webhooks/1/x"})
	defer Protect(nil)
	if v := r.Decide("discord.com"); v.Blocked || v.Why != "protected" {
		t.Fatalf("discord.com protected: %+v", v)
	}
	// Windows Update never, whatever a list says.
	if v := r.Decide("download.windowsupdate.com"); v.Blocked {
		t.Fatalf("windows update: %+v", v)
	}
	// Not fooled by a name that only starts like a protected one.
	if v := r.Decide("github.com.evil.example"); !v.Blocked {
		t.Fatalf("lookalike: %+v", v)
	}
	r.SetAllow([]string{"example.com"})
	if v := r.Decide("ads.example.com"); v.Blocked || v.Why != "allowed" {
		t.Fatalf("allowed: %+v", v)
	}
	r.SetAllow(nil)
	r.SetPausedUntil(time.Now().Add(time.Hour))
	if v := r.Decide("ads.example.com"); v.Blocked || v.Why != "paused" {
		t.Fatalf("paused: %+v", v)
	}
	r.SetPausedUntil(time.Now().Add(-time.Second))
	if v := r.Decide("ads.example.com"); !v.Blocked {
		t.Fatalf("pause over: %+v", v)
	}
}

// query builds a DNS question.
func query(id uint16, name string, typ uint16) []byte {
	b := []byte{byte(id >> 8), byte(id), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(name, ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, typ)
	return binary.BigEndian.AppendUint16(b, classIN)
}

// answerAddr reads the first answer's address (nil for none) and the rcode.
func answerAddr(t *testing.T, b []byte) (netip.Addr, int) {
	t.Helper()
	q, ok := parseReplyQuestion(b)
	if !ok {
		t.Fatalf("not a reply: %x", b)
	}
	rcode := int(b[3] & 0x0F)
	if binary.BigEndian.Uint16(b[6:]) == 0 {
		return netip.Addr{}, rcode
	}
	off := q.End
	if b[off]&0xC0 == 0xC0 {
		off += 2
	} else {
		for b[off] != 0 {
			off += int(b[off]) + 1
		}
		off++
	}
	rdlen := int(binary.BigEndian.Uint16(b[off+8:]))
	a, _ := netip.AddrFromSlice(b[off+10 : off+10+rdlen])
	return a, rcode
}

// fakeUpstream is a DNS server on 127.0.0.1 that answers every A question
// with ip (after delay), or never answers when ip is invalid.
func fakeUpstream(t *testing.T, ip netip.Addr, delay time.Duration) (netip.AddrPort, *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	n := new(atomic.Int32)
	go func() {
		buf := make([]byte, 1500)
		for {
			k, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			n.Add(1)
			if !ip.IsValid() {
				continue
			}
			m := append([]byte{}, buf[:k]...)
			q, ok := ParseQuestion(m)
			if !ok {
				continue
			}
			go func() {
				time.Sleep(delay)
				pc.WriteTo(reply(m, q, 0, ip.AsSlice(), 300), from)
			}()
		}
	}()
	return netip.MustParseAddrPort(pc.LocalAddr().String()), n
}

func TestHandle(t *testing.T) {
	up, _ := fakeUpstream(t, netip.MustParseAddr("93.184.215.14"), 0)
	r := NewResolver(netip.MustParseAddr("127.97.98.97"))
	r.SetSet(set(t, map[string][]string{"ads": {"ads.example.com"}}))
	r.SetUpstreams(Upstreams{Default: []netip.AddrPort{up}})
	r.SetOn(true)
	ctx := context.Background()

	a, rc := answerAddr(t, r.Handle(ctx, query(7, "x.ads.example.com", typeA), false))
	if rc != 0 || a != netip.MustParseAddr("0.0.0.0") {
		t.Fatalf("blocked A: %v %d", a, rc)
	}
	a, rc = answerAddr(t, r.Handle(ctx, query(8, "ads.example.com", typeAAAA), false))
	if rc != 0 || a != netip.MustParseAddr("::") {
		t.Fatalf("blocked AAAA: %v %d", a, rc)
	}
	a, rc = answerAddr(t, r.Handle(ctx, query(9, "ads.example.com", 65 /* HTTPS */), false))
	if rc != 0 || a.IsValid() {
		t.Fatalf("blocked HTTPS: %v %d", a, rc)
	}
	b := r.Handle(ctx, query(0xBEEF, "Example.COM", typeA), false)
	if binary.BigEndian.Uint16(b) != 0xBEEF {
		t.Fatalf("the ID wasn't put back: %x", b[:2])
	}
	if a, rc = answerAddr(t, b); rc != 0 || a != netip.MustParseAddr("93.184.215.14") {
		t.Fatalf("forwarded: %v %d", a, rc)
	}
	if _, rc = answerAddr(t, r.Handle(ctx, query(10, DoHCanary, typeA), false)); rc != rcodeNXDomain {
		t.Fatalf("canary: rcode %d", rc)
	}
	if a, _ = answerAddr(t, r.Handle(ctx, query(11, CheckName, typeA), false)); a != r.Self {
		t.Fatalf("check name: %v", a)
	}
	if r.Handle(ctx, append([]byte{0, 1, 0x81, 0x80}, make([]byte, 8)...), false) != nil {
		t.Fatal("answered a reply")
	}
	st := r.Stats.Snapshot()
	if st.Blocked["ads"] != 3 || st.BlockedTotal != 3 || st.Answered != 1 {
		t.Fatalf("stats %+v", st)
	}
	if len(st.Recent) != 2 || st.Recent[0].Name != "x.ads.example.com" || st.Recent[0].Listed != "ads.example.com" || st.Recent[1].Count != 2 {
		t.Fatalf("recent %+v", st.Recent)
	}
}

// When the first server never answers, the next one does, quickly: and when
// none is there, the asker gets SERVFAIL (and moves on), not silence.
func TestForwardFallsBack(t *testing.T) {
	dead, deadN := fakeUpstream(t, netip.Addr{}, 0)
	live, _ := fakeUpstream(t, netip.MustParseAddr("10.1.2.3"), 0)
	r := NewResolver(netip.MustParseAddr("127.97.98.97"))
	r.NextAfter, r.GiveUpAfter = 100*time.Millisecond, time.Second
	r.SetUpstreams(Upstreams{Default: []netip.AddrPort{dead, live}})
	t0 := time.Now()
	a, rc := answerAddr(t, r.Handle(context.Background(), query(1, "a.example.com", typeA), false))
	if rc != 0 || a != netip.MustParseAddr("10.1.2.3") || time.Since(t0) > 600*time.Millisecond || deadN.Load() != 1 {
		t.Fatalf("got %v %d after %v (dead asked %d times)", a, rc, time.Since(t0), deadN.Load())
	}
	// The silent one is asked last from now on: the next question is quick.
	t0 = time.Now()
	if a, _ = answerAddr(t, r.Handle(context.Background(), query(4, "b.example.com", typeA), false)); a != netip.MustParseAddr("10.1.2.3") || time.Since(t0) > 60*time.Millisecond {
		t.Fatalf("second question: %v after %v", a, time.Since(t0))
	}
	r.SetUpstreams(Upstreams{Default: []netip.AddrPort{dead}})
	if _, rc = answerAddr(t, r.Handle(context.Background(), query(2, "a.example.com", typeA), false)); rc != rcodeServFail {
		t.Fatalf("rcode %d", rc)
	}
	r.SetUpstreams(Upstreams{})
	if _, rc = answerAddr(t, r.Handle(context.Background(), query(3, "a.example.com", typeA), false)); rc != rcodeServFail {
		t.Fatalf("no upstream: rcode %d", rc)
	}
	// Its own address is never an upstream.
	r.SetUpstreams(Upstreams{Default: []netip.AddrPort{netip.MustParseAddrPort("127.97.98.97:53"), live}})
	if u := r.CurrentUpstreams(); len(u.Default) != 1 || u.Default[0] != live {
		t.Fatalf("upstreams %v", u)
	}
}

func TestUpstreamsFor(t *testing.T) {
	wifi := netip.MustParseAddrPort("192.168.1.1:53")
	vpn := netip.MustParseAddrPort("10.8.0.1:53")
	u := Upstreams{Default: []netip.AddrPort{wifi}, ByDomain: []DomainServers{{"corp.example.com", []netip.AddrPort{vpn}}, {"lan", []netip.AddrPort{wifi}}}}
	if got := u.For("intranet.corp.example.com"); !slices.Equal(got, []netip.AddrPort{vpn, wifi}) {
		t.Errorf("vpn name: %v", got)
	}
	if got := u.For("nas.lan"); !slices.Equal(got, []netip.AddrPort{wifi}) {
		t.Errorf("lan name: %v", got)
	}
	if got := u.For("example.com"); !slices.Equal(got, []netip.AddrPort{wifi}) {
		t.Errorf("other: %v", got)
	}
}

// The listener end to end, over UDP and TCP, the forwarded answers included.
func TestServer(t *testing.T) {
	up, _ := fakeUpstream(t, netip.MustParseAddr("10.9.9.9"), 0)
	r := NewResolver(netip.MustParseAddr("127.0.0.1"))
	r.SetSet(set(t, map[string][]string{"malware": {"evil.example"}}))
	r.SetUpstreams(Upstreams{Default: []netip.AddrPort{up}})
	r.SetOn(true)
	srv := &Server{Addr: netip.MustParseAddr("127.0.0.1"), Handle: r.Handle}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	at := srv.AddrPort().String()
	c, err := net.Dial("udp", at)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	c.Write(query(5, "www.evil.example", typeA))
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if a, _ := answerAddr(t, buf[:n]); a != netip.MustParseAddr("0.0.0.0") {
		t.Fatalf("udp: %v", a)
	}
	tc, err := net.Dial("tcp", at)
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	tc.SetDeadline(time.Now().Add(3 * time.Second))
	m := query(6, "evil.example", typeA)
	tc.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(m))), m...))
	var ln [2]byte
	if _, err := tc.Read(ln[:]); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, binary.BigEndian.Uint16(ln[:]))
	if _, err := tc.Read(b); err != nil {
		t.Fatal(err)
	}
	if a, _ := answerAddr(t, b); a != netip.MustParseAddr("0.0.0.0") {
		t.Fatalf("tcp: %v", a)
	}
}

func TestSane(t *testing.T) {
	src := Source{MinEntries: 100, MaxEntries: 10000}
	now := time.Now()
	recent := SourceState{Count: 1000, Fetched: now.Add(-24 * time.Hour)}
	for _, c := range []struct {
		n    int
		prev SourceState
		ok   bool
	}{
		{1000, SourceState{}, true},
		{50, SourceState{}, false},    // below the floor
		{20000, SourceState{}, false}, // above the cap
		{900, recent, true},           // a normal day
		{400, recent, false},          // halved overnight
		{3500, recent, false},         // tripled overnight
		{400, SourceState{Count: 1000, Fetched: now.Add(-8 * 24 * time.Hour)}, true}, // old copy: only the bounds
	} {
		if err := Sane(c.n, src, c.prev, now); (err == nil) != c.ok {
			t.Errorf("%d after %+v: %v", c.n, c.prev, err)
		}
	}
}

func TestStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	old := Dir
	Dir = func() string { return dir }
	defer func() { Dir = old }()
	hs := []uint64{1, 5, 9, 1 << 60}
	if err := SaveList("x", hs); err != nil {
		t.Fatal(err)
	}
	got, err := LoadList("x")
	if err != nil || !slices.Equal(got, hs) {
		t.Fatalf("%v %v", got, err)
	}
	// One flipped bit is caught.
	p := filepath.Join(dir, "lists", "x.bin")
	b, _ := os.ReadFile(p)
	b[20] ^= 1
	os.WriteFile(p, b, 0o644)
	if _, err := LoadList("x"); err == nil {
		t.Fatal("a damaged list loaded")
	}
	ix := LoadIndex()
	ix.Sources["x"] = SourceState{Count: 4}
	if err := SaveIndex(ix); err != nil || LoadIndex().Sources["x"].Count != 4 {
		t.Fatal("index")
	}
}

func TestDue(t *testing.T) {
	now := time.Now()
	if !Due(SourceState{}, now) {
		t.Error("never fetched")
	}
	tl := map[string]int{"com": 5}
	if Due(SourceState{Count: 5, Fetched: now.Add(-time.Hour), LastTry: now.Add(-time.Hour), TLDs: tl}, now) {
		t.Error("fresh")
	}
	if !Due(SourceState{Count: 5, Fetched: now.Add(-25 * time.Hour), LastTry: now.Add(-25 * time.Hour)}, now) {
		t.Error("a day old")
	}
	if Due(SourceState{Count: 5, Fetched: now.Add(-26 * time.Hour), LastTry: now.Add(-10 * time.Minute), TLDs: tl}, now) {
		t.Error("just failed")
	}
}

func TestCategories(t *testing.T) {
	if len(Categories) > 8 {
		t.Fatal("a Set has 8 bits for categories")
	}
	seen := map[string]bool{}
	for _, c := range Categories {
		for _, s := range c.Sources {
			if seen[s.ID] {
				t.Errorf("source %s twice", s.ID)
			}
			seen[s.ID] = true
			for _, u := range s.URLs {
				if !strings.HasPrefix(u, "https://") {
					t.Errorf("%s: %s isn't HTTPS", s.ID, u)
				}
			}
			if s.License == "" || s.MinEntries <= 0 || s.MaxEntries <= s.MinEntries {
				t.Errorf("%s: %+v", s.ID, s)
			}
		}
	}
	got, err := ParseCategories("ads, malware,ads")
	if err != nil || !slices.Equal(got, []string{"malware", "ads"}) {
		t.Fatalf("%v %v", got, err)
	}
	if got, _ := ParseCategories("default"); !slices.Equal(got, []string{"malware", "ads"}) {
		t.Fatalf("default %v", got)
	}
	if got, _ := ParseCategories("off"); len(got) != 0 {
		t.Fatalf("off %v", got)
	}
	if _, err := ParseCategories("malware,nope"); err == nil {
		t.Fatal("an unknown list")
	}
}

func TestStatsDayRolls(t *testing.T) {
	s := NewStats()
	s.Block("a.example.com", "example.com", "ads")
	s.Day = "2000-01-01" // as if it were yesterday's
	s.Block("b.example.com", "b.example.com", "ads")
	v := s.Snapshot()
	if v.Blocked["ads"] != 1 || len(v.Recent) != 2 {
		t.Fatalf("%+v", v)
	}
	for i := 0; i < MaxRecent+10; i++ {
		s.Block(fmt.Sprintf("n%d.example.com", i), "", "ads")
	}
	if n := len(s.Snapshot().Recent); n != MaxRecent {
		t.Fatalf("recent %d", n)
	}
}

func TestParseSite(t *testing.T) {
	for in, want := range map[string]string{
		"example.com": "example.com", " Example.COM ": "example.com", "https://www.example.com/page?x=1": "www.example.com",
		"http://example.com:8080/": "example.com", "*.ads.example.com": "ads.example.com", "example.com.": "example.com",
	} {
		if got, err := ParseSite(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"", "com", "a b.com", "1.2.3.4", "javascript:alert(1)", "<x>.com", "../../etc"} {
		if got, err := ParseSite(in); err == nil {
			t.Errorf("%q: took it as %q", in, got)
		}
	}
}

// Setup's /NETSHIELD= option (installer/aba.iss; its words are in
// installer/messages.iss) names the same lists, in the same order, when it
// tells IT what it takes.
func TestInstallerLists(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "installer", "messages.iss"))
	if err != nil {
		t.Skip(err)
	}
	const lead = "/NETSHIELD must be lists separated by commas ("
	i := strings.Index(string(b), lead)
	if i < 0 {
		t.Fatal("messages.iss has no /NETSHIELD message")
	}
	rest := string(b)[i+len(lead):]
	ids := strings.Split(rest[:strings.Index(rest, ")")], ",")
	var want []string
	for _, c := range Categories {
		want = append(want, c.ID)
	}
	if !slices.Equal(ids, want) {
		t.Fatalf("messages.iss lists %v, the catalog %v", ids, want)
	}
}

// A lookup's name is chosen by whatever program made it: nothing from it
// may reach the recent list but plain name characters.
func TestRecentNamesAreSafe(t *testing.T) {
	s := NewStats()
	s.Block("\x1b]0;pwned\x07evil.example", "", "ads")
	s.Block("<img src=x>.example", "x.example\r\n", "ads\x1b[2J")
	for _, b := range s.Snapshot().Recent {
		for _, f := range []string{b.Name, b.Listed, b.Category} {
			if strings.Trim(f, "abcdefghijklmnopqrstuvwxyz0123456789-_.?") != "" {
				t.Fatalf("unsafe: %q", f)
			}
		}
	}
	s2 := NewStats()
	s2.Restore(StatsView{Day: today(), Recent: []Block{{Name: "\x1b[31mred", Category: "ads"}}})
	if n := s2.Snapshot().Recent[0].Name; n != "??31mred" {
		t.Fatalf("restored %q", n)
	}
}

// A question NetShield can't read is never passed on unfiltered.
func TestUnreadableQuestionsAreRefused(t *testing.T) {
	up, n := fakeUpstream(t, netip.MustParseAddr("10.0.0.9"), 0)
	r := NewResolver(netip.MustParseAddr("127.0.0.1"))
	r.SetUpstreams(Upstreams{Default: []netip.AddrPort{up}})
	r.SetOn(true)
	two := query(1, "a.example.com", typeA)
	two[5] = 2 // two questions
	if b := r.Handle(context.Background(), two, false); len(b) < 12 || b[3]&0x0F != rcodeFormErr || b[2]&0x80 == 0 {
		t.Fatalf("two questions: %x", b)
	}
	notify := query(2, "a.example.com", typeA)
	notify[2] = 0x20 // opcode NOTIFY
	if b := r.Handle(context.Background(), notify, false); len(b) < 12 || b[3]&0x0F != rcodeNotImp {
		t.Fatalf("notify: %x", b)
	}
	if n.Load() != 0 {
		t.Fatal("an unreadable question reached the upstream")
	}
}

// A handler that panics on TCP gives its slot back: the listener keeps
// answering (no slot leak that would stall the UDP reader).
func TestTCPPanicsDontLeakSlots(t *testing.T) {
	srv := &Server{Addr: netip.MustParseAddr("127.0.0.1"), Handle: func(ctx context.Context, m []byte, tcp bool) []byte {
		if tcp {
			panic("boom")
		}
		q, _ := ParseQuestion(m)
		return reply(m, q, 0, []byte{1, 2, 3, 4}, 5)
	}}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	at := srv.AddrPort().String()
	for i := 0; i < maxInFlight+20; i++ {
		c, err := net.Dial("tcp", at)
		if err != nil {
			t.Fatal(err)
		}
		m := query(uint16(i), "x.example.com", typeA)
		c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(m))), m...))
		c.SetDeadline(time.Now().Add(2 * time.Second))
		c.Read(make([]byte, 2))
		c.Close()
	}
	c, _ := net.Dial("udp", at)
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	c.Write(query(9, "y.example.com", typeA))
	if _, err := c.Read(make([]byte, 512)); err != nil {
		t.Fatalf("UDP stopped answering after TCP panics: %v", err)
	}
}

func TestProbe(t *testing.T) {
	r := NewResolver(netip.MustParseAddr("127.0.0.1"))
	srv := &Server{Addr: netip.MustParseAddr("127.0.0.1"), Handle: r.Handle}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	at := srv.AddrPort().String()
	if err := Probe(at, 2*time.Second); err != nil {
		t.Fatalf("probe: %v", err)
	}
	srv.Stop()
	if err := Probe(at, 500*time.Millisecond); err == nil {
		t.Fatal("a stopped listener passed the probe")
	}
}

func TestPublicSuffixesSkipped(t *testing.T) {
	l, err := ParseList(strings.NewReader("ads.example.com\nco.uk\ngithub.io\nevil.github.io\n"), 100)
	if err != nil {
		t.Fatal(err)
	}
	if l.Suffixes != 2 || len(l.Hashes) != 2 {
		t.Fatalf("%+v", l)
	}
}

// A download that breaks off isn't a bad list: the mirror is tried.
func TestBrokenDownloadIsNotABadList(t *testing.T) {
	_, err := ParseList(io.MultiReader(strings.NewReader("a.example.com\n"), errReader{}), 100)
	if err == nil || errors.Is(err, ErrBadList) {
		t.Fatalf("got %v", err)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("connection reset") }

// Once all TCP slots are taken, new connections are closed right away, UDP
// still works, and a slot frees up when a connection ends.
func TestTCPConnectionsAreCapped(t *testing.T) {
	srv := &Server{Addr: netip.MustParseAddr("127.0.0.1"), Handle: func(ctx context.Context, m []byte, tcp bool) []byte {
		q, _ := ParseQuestion(m)
		return reply(m, q, 0, []byte{1, 2, 3, 4}, 5)
	}}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	at := srv.AddrPort().String()
	ask := func(c net.Conn) error {
		c.SetDeadline(time.Now().Add(3 * time.Second))
		m := query(9, "x.example.com", typeA)
		if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(m))), m...)); err != nil {
			return err
		}
		var ln [2]byte
		_, err := io.ReadFull(c, ln[:])
		return err
	}
	var idle []net.Conn
	defer func() {
		for _, c := range idle {
			c.Close()
		}
	}()
	for i := 0; i < maxTCPConns; i++ {
		c, err := net.Dial("tcp", at)
		if err != nil {
			t.Fatal(err)
		}
		idle = append(idle, c)
	}
	// Wait until every connection holds a slot.
	for i, c := range idle {
		if err := ask(c); err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
	}
	over, err := net.Dial("tcp", at)
	if err != nil {
		t.Fatal(err)
	}
	defer over.Close()
	if err := ask(over); err == nil {
		t.Fatal("a connection over the cap was answered")
	} else if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("a connection over the cap was left open, not closed")
	}
	u, err := net.Dial("udp", at)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	u.SetDeadline(time.Now().Add(3 * time.Second))
	u.Write(query(10, "x.example.com", typeA))
	if _, err := u.Read(make([]byte, 512)); err != nil {
		t.Fatalf("udp while TCP is full: %v", err)
	}
	idle[0].Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		c, err := net.Dial("tcp", at)
		if err != nil {
			t.Fatal(err)
		}
		err = ask(c)
		c.Close()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no slot after a connection ended: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
