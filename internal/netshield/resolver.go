package netshield

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// CheckName is a name the resolver answers itself, with its own address: a
// lookup of it through the system tells whether the system's lookups reach
// NetShield (the service's check, the tests). Under .example, which no real
// name is, and which no system resolver answers by itself (as some do .invalid).
const CheckName = "netshield-check.aba.example"

// DoHCanary is Firefox's signal: a network whose DNS says this name doesn't
// exist asks Firefox not to switch on its own encrypted DNS by itself
// (which would skip NetShield). Answered NXDOMAIN while NetShield is on.
const DoHCanary = "use-application-dns.net"

// Upstreams is where questions that aren't blocked go: the DNS servers the
// PC uses without NetShield.
type Upstreams struct {
	// Default is tried for every name, in order (the servers of the network
	// with the default route first).
	Default []netip.AddrPort
	// ByDomain sends names under a network's own DNS suffix to that
	// network's servers first (a VPN's company names, a router's .lan).
	ByDomain []DomainServers
}

// DomainServers is a DNS suffix and the servers that know its names.
type DomainServers struct {
	Suffix  string
	Servers []netip.AddrPort
}

// For is the servers to ask about name, in order.
func (u Upstreams) For(name string) []netip.AddrPort {
	dom, rest := u.forParts(name)
	return append(dom, rest...)
}

// forParts is For in two parts: the servers of the network whose domain name
// is under (none when it's under no network's), then the others.
func (u Upstreams) forParts(name string) (dom, rest []netip.AddrPort) {
	best := -1
	for i, d := range u.ByDomain {
		if Under(name, d.Suffix) && (best < 0 || len(d.Suffix) > len(u.ByDomain[best].Suffix)) {
			best = i
		}
	}
	if best >= 0 {
		dom = append(dom, u.ByDomain[best].Servers...)
	}
	for _, s := range u.Default {
		if !slices.Contains(dom, s) && !slices.Contains(rest, s) {
			rest = append(rest, s)
		}
	}
	return dom, rest
}

// Equal reports whether u and o are the same.
func (u Upstreams) Equal(o Upstreams) bool {
	if !slices.Equal(u.Default, o.Default) || len(u.ByDomain) != len(o.ByDomain) {
		return false
	}
	for i := range u.ByDomain {
		if u.ByDomain[i].Suffix != o.ByDomain[i].Suffix || !slices.Equal(u.ByDomain[i].Servers, o.ByDomain[i].Servers) {
			return false
		}
	}
	return true
}

// Resolver answers DNS questions: blocked names itself, the rest by asking
// the upstream servers. Safe for concurrent use; every setting can change
// while it runs.
type Resolver struct {
	set       atomic.Pointer[Set]
	allow     atomic.Pointer[[]string]
	upstreams atomic.Pointer[Upstreams]
	paused    atomic.Int64 // unix seconds; 0: not paused
	on        atomic.Bool

	Stats *Stats
	// Self is the resolver's own address: never an upstream (no loops).
	Self netip.Addr

	// slow: servers that didn't answer while a later one did, and until
	// when they're asked last (a network's DNS server that never answers,
	// an IPv6 one, say, mustn't cost every question NextAfter).
	slowMu sync.Mutex
	slow   map[netip.AddrPort]time.Time

	// Timeouts: when the next server is tried, and when to give up.
	NextAfter, GiveUpAfter time.Duration
}

// NewResolver makes a resolver that blocks nothing and forwards nowhere
// until it's told what to do.
func NewResolver(self netip.Addr) *Resolver {
	r := &Resolver{Stats: NewStats(), Self: self, NextAfter: 400 * time.Millisecond, GiveUpAfter: 4 * time.Second}
	r.SetUpstreams(Upstreams{})
	r.SetAllow(nil)
	return r
}

// SetSet puts a set of blocked names in use (nil: none).
func (r *Resolver) SetSet(s *Set) { r.set.Store(s) }

// CurrentSet is the set in use.
func (r *Resolver) CurrentSet() *Set { return r.set.Load() }

// SetOn switches blocking on or off (off: everything is forwarded).
func (r *Resolver) SetOn(on bool) { r.on.Store(on) }

// SetPausedUntil pauses blocking until t (the zero time: not paused).
func (r *Resolver) SetPausedUntil(t time.Time) {
	if t.IsZero() {
		r.paused.Store(0)
	} else {
		r.paused.Store(t.Unix())
	}
}

// SetAllow sets the names never blocked, with everything under them.
func (r *Resolver) SetAllow(names []string) {
	c := slices.Clone(names)
	r.allow.Store(&c)
}

// SetUpstreams sets where questions go (the resolver's own address is
// left out).
func (r *Resolver) SetUpstreams(u Upstreams) {
	clean := func(l []netip.AddrPort) []netip.AddrPort {
		var out []netip.AddrPort
		for _, s := range l {
			if s.Addr().Unmap() == r.Self || !s.Addr().IsValid() || s.Addr().IsUnspecified() || slices.Contains(out, s) {
				continue
			}
			out = append(out, s)
		}
		return out
	}
	c := Upstreams{Default: clean(u.Default)}
	for _, d := range u.ByDomain {
		if s := clean(d.Servers); len(s) > 0 {
			c.ByDomain = append(c.ByDomain, DomainServers{Suffix: d.Suffix, Servers: s})
		}
	}
	if old := r.upstreams.Load(); old != nil && !old.Equal(c) {
		// Another network, or a VPN came or went: what was slow on the last
		// one says nothing now. Found in the lab: a VPN's server marked slow
		// while its tunnel was down was asked last for 10 minutes after it
		// reconnected, so its company names went to the Wi-Fi's server and
		// failed.
		r.slowMu.Lock()
		r.slow = nil
		r.slowMu.Unlock()
	}
	r.upstreams.Store(&c)
}

// CurrentUpstreams is where questions go now.
func (r *Resolver) CurrentUpstreams() Upstreams { return *r.upstreams.Load() }

// Verdict is what the resolver decides for a name.
type Verdict struct {
	Blocked  bool
	Category string // the first category that lists it
	Listed   string // the listed name it's under
	Why      string // "allowed", "protected", "paused", "off", or ""
}

// Decide says whether name is blocked now.
func (r *Resolver) Decide(name string) Verdict {
	if !r.on.Load() {
		return Verdict{Why: "off"}
	}
	if p := r.paused.Load(); p != 0 && time.Now().Unix() < p {
		return Verdict{Why: "paused"}
	}
	for _, a := range *r.allow.Load() {
		if Under(name, a) {
			return Verdict{Why: "allowed", Listed: a}
		}
	}
	if ok, p := Protected(name); ok {
		return Verdict{Why: "protected", Listed: p}
	}
	cats, listed := r.set.Load().Lookup(name)
	if cats == 0 {
		return Verdict{}
	}
	return Verdict{Blocked: true, Category: CategoryOfBit(cats), Listed: listed}
}

// Handle answers one DNS message m (over TCP when tcp). nil: no answer at
// all (m wasn't a question).
func (r *Resolver) Handle(ctx context.Context, m []byte, tcp bool) []byte {
	q, ok := ParseQuestion(m)
	if !ok {
		// Not one question NetShield can read: never passed on unfiltered
		// (a name it can't read is a name it can't check). FORMERR, or
		// NOTIMP for another opcode; nothing at all for a reply (no loops).
		return refuseWith(m, rcodeFormErr)
	}
	if q.Class == classIN {
		switch {
		case q.Name == CheckName:
			var a []byte
			if q.Type == typeA || q.Type == typeANY {
				a = r.Self.AsSlice()
			}
			return reply(m, q, 0, a, 5)
		case q.Name == DoHCanary && r.on.Load():
			return reply(m, q, rcodeNXDomain, nil, blockedTTL)
		}
		if v := r.Decide(q.Name); v.Blocked {
			r.Stats.Block(q.Name, v.Listed, v.Category)
			var a []byte
			switch q.Type {
			case typeA:
				a = make([]byte, 4) // 0.0.0.0
			case typeAAAA:
				a = make([]byte, 16) // ::
			}
			return reply(m, q, 0, a, blockedTTL)
		}
	}
	return r.forward(ctx, m, q, tcp, true)
}

var errNoUpstream = errors.New("no DNS server to ask")

// SlowFor is how long a server that didn't answer is asked last.
const SlowFor = 10 * time.Minute

// order is servers as they're asked now: the slow ones last.
func (r *Resolver) order(servers []netip.AddrPort) []netip.AddrPort {
	r.slowMu.Lock()
	defer r.slowMu.Unlock()
	if len(r.slow) == 0 {
		return servers
	}
	now := time.Now()
	var fast, slow []netip.AddrPort
	for _, s := range servers {
		if until, ok := r.slow[s]; ok && now.Before(until) {
			slow = append(slow, s)
		} else {
			delete(r.slow, s)
			fast = append(fast, s)
		}
	}
	return append(fast, slow...)
}

func (r *Resolver) markSlow(servers []netip.AddrPort) {
	r.slowMu.Lock()
	defer r.slowMu.Unlock()
	if r.slow == nil {
		r.slow = map[netip.AddrPort]time.Time{}
	}
	for _, s := range servers {
		r.slow[s] = time.Now().Add(SlowFor)
	}
}

// forward asks the upstream servers, one after the other (the next one when
// the last hasn't answered in NextAfter, all of them still listening), and
// returns the first good answer; SERVFAIL when none answered.
func (r *Resolver) forward(ctx context.Context, m []byte, q Question, tcp, parsed bool) []byte {
	// A network's own servers stay first for its own names, slow or not:
	// another network's server only knows them as "no such name".
	dom, rest := r.upstreams.Load().forParts(q.Name)
	servers := append(r.order(dom), r.order(rest)...)
	t0 := time.Now()
	var resp []byte
	var err error
	if len(servers) == 0 {
		err = errNoUpstream
	} else if tcp {
		resp, err = r.askTCP(ctx, m, q, servers, parsed)
	} else {
		resp, err = r.askUDP(ctx, m, q, servers, parsed)
	}
	r.Stats.Forwarded(time.Since(t0), err == nil)
	if err != nil {
		if !parsed {
			return nil
		}
		return reply(m, q, rcodeServFail, nil, 0)
	}
	return resp
}

func (r *Resolver) askUDP(ctx context.Context, m []byte, q Question, servers []netip.AddrPort, parsed bool) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, r.GiveUpAfter)
	defer cancel()
	type result struct {
		b   []byte
		err error
		i   int
	}
	results := make(chan result, len(servers))
	var wg sync.WaitGroup
	defer wg.Wait()
	next := time.NewTimer(0)
	defer next.Stop()
	sent, done := 0, 0
	failed := make([]bool, len(servers)) // said no (as opposed to silent)
	var lastErr error
	for {
		select {
		case <-next.C:
			if sent < len(servers) {
				srv, i := servers[sent], sent
				sent++
				wg.Add(1)
				go func() {
					defer wg.Done()
					b, err := exchangeUDP(ctx, srv, m, q, parsed)
					results <- result{b, err, i}
				}()
				if sent < len(servers) {
					next.Reset(r.NextAfter)
				}
			}
		case res := <-results:
			done++
			if res.err == nil {
				cancel()
				// The ones asked before it and still silent: asked last for a while.
				var silent []netip.AddrPort
				for j := 0; j < res.i; j++ {
					if !failed[j] {
						silent = append(silent, servers[j])
					}
				}
				if len(silent) > 0 {
					r.markSlow(silent)
				}
				return res.b, nil
			}
			failed[res.i] = true
			lastErr = res.err
			if done == len(servers) {
				return nil, lastErr
			}
			if done == sent && sent < len(servers) {
				// Every server asked so far said no: ask the next at once.
				next.Reset(0)
			}
		case <-ctx.Done():
			if lastErr == nil {
				lastErr = ctx.Err()
			}
			return nil, lastErr
		}
	}
}

// exchangeUDP sends m to srv with a new random ID and reads the answer that
// matches it (the original ID put back).
func exchangeUDP(ctx context.Context, srv netip.AddrPort, m []byte, q Question, parsed bool) ([]byte, error) {
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(srv))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Now()) })
	defer stop()
	out := slices.Clone(m)
	id := uint16(rand.Uint32())
	binary.BigEndian.PutUint16(out, id)
	if _, err := c.Write(out); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		b := buf[:n]
		if n < 12 || binary.BigEndian.Uint16(b) != id || b[2]&0x80 == 0 {
			continue // not the answer (a late or forged one)
		}
		if parsed && !sameQuestion(b, q) {
			continue
		}
		if rc := b[3] & 0x0F; rc == rcodeServFail || rc == 5 /* REFUSED */ {
			return nil, errors.New(srv.String() + " couldn't answer")
		}
		res := slices.Clone(b)
		binary.BigEndian.PutUint16(res, q.ID)
		return res, nil
	}
}

func (r *Resolver) askTCP(ctx context.Context, m []byte, q Question, servers []netip.AddrPort, parsed bool) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, r.GiveUpAfter)
	defer cancel()
	var lastErr error
	for _, srv := range servers {
		b, err := exchangeTCP(ctx, srv, m, q, parsed)
		if err == nil {
			return b, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

func exchangeTCP(ctx context.Context, srv netip.AddrPort, m []byte, q Question, parsed bool) ([]byte, error) {
	d := net.Dialer{Timeout: 2 * time.Second}
	c, err := d.DialContext(ctx, "tcp", srv.String())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	out := slices.Clone(m)
	id := uint16(rand.Uint32())
	binary.BigEndian.PutUint16(out, id)
	if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...)); err != nil {
		return nil, err
	}
	var n [2]byte
	if _, err := io.ReadFull(c, n[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(n[:]))
	if _, err := io.ReadFull(c, b); err != nil {
		return nil, err
	}
	if len(b) < 12 || binary.BigEndian.Uint16(b) != id || (parsed && !sameQuestion(b, q)) {
		return nil, errors.New(srv.String() + " sent an answer to something else")
	}
	binary.BigEndian.PutUint16(b, q.ID)
	return b, nil
}

// ---- counters ----

// Block is one blocked lookup, for the recent list.
type Block struct {
	Time     time.Time `json:"time"`
	Name     string    `json:"name"`
	Listed   string    `json:"listed,omitempty"` // the listed name it's under, when not the name itself
	Category string    `json:"category"`
	Count    int       `json:"count"` // repeats within a minute
}

// MaxRecent is how many recent blocks are kept.
const MaxRecent = 50

// Stats counts what the resolver did today (local time) and keeps the
// last few blocks. Nothing leaves the PC.
type Stats struct {
	mu        sync.Mutex
	Day       string         `json:"day"` // 2006-01-02, local
	Blocked   map[string]int `json:"blocked"`
	Answered  int            `json:"answered"` // forwarded and answered
	Failed    int            `json:"failed"`   // forwarded, nobody answered
	UpstreamN int            `json:"upstreamN"`
	// UpstreamMs is the total time the upstream servers took for today's
	// answers (UpstreamMs/UpstreamN is the average).
	UpstreamMs float64 `json:"upstreamMs"`
	Recent     []Block `json:"recent"`
	dirty      bool
}

// NewStats makes empty counters for today.
func NewStats() *Stats { return &Stats{Day: today(), Blocked: map[string]int{}, Recent: []Block{}} }

func today() string { return time.Now().Format("2006-01-02") }

func (s *Stats) roll() {
	if d := today(); d != s.Day {
		s.Day, s.Blocked, s.Answered, s.Failed, s.UpstreamN, s.UpstreamMs = d, map[string]int{}, 0, 0, 0, 0
	}
	s.dirty = true
}

// Block counts a blocked lookup.
func (s *Stats) Block(name, listed, cat string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.roll()
	s.Blocked[cat]++
	if listed == name {
		listed = ""
	}
	now := time.Now()
	for i := len(s.Recent) - 1; i >= 0 && i >= len(s.Recent)-5; i-- {
		if b := &s.Recent[i]; b.Name == SafeName(name) && now.Sub(b.Time) < time.Minute {
			b.Count++
			return
		}
	}
	s.Recent = append(s.Recent, Block{Time: now, Name: SafeName(name), Listed: SafeName(listed), Category: SafeName(cat), Count: 1})
	if len(s.Recent) > MaxRecent {
		s.Recent = slices.Delete(s.Recent, 0, len(s.Recent)-MaxRecent)
	}
}

// Forwarded counts a forwarded question.
func (s *Stats) Forwarded(took time.Duration, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.roll()
	if !ok {
		s.Failed++
		return
	}
	s.Answered++
	s.UpstreamN++
	s.UpstreamMs += float64(took.Microseconds()) / 1000
}

// Snapshot is a copy of the counters.
func (s *Stats) Snapshot() StatsView {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := today(); d != s.Day {
		s.Day, s.Blocked, s.Answered, s.Failed, s.UpstreamN, s.UpstreamMs = d, map[string]int{}, 0, 0, 0, 0
	}
	v := StatsView{Day: s.Day, Blocked: map[string]int{}, Answered: s.Answered, Failed: s.Failed, Recent: slices.Clone(s.Recent)}
	for k, n := range s.Blocked {
		v.Blocked[k] = n
		v.BlockedTotal += n
	}
	if s.UpstreamN > 0 {
		v.UpstreamAvgMs = s.UpstreamMs / float64(s.UpstreamN)
	}
	return v
}

// Restore takes counters saved earlier today (after a restart).
func (s *Stats) Restore(v StatsView) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(v.Recent) > MaxRecent {
		v.Recent = v.Recent[len(v.Recent)-MaxRecent:]
	}
	s.Recent = []Block{}
	for _, b := range v.Recent {
		b.Name, b.Listed, b.Category = SafeName(b.Name), SafeName(b.Listed), SafeName(b.Category)
		s.Recent = append(s.Recent, b)
	}
	if v.Day != today() {
		return
	}
	s.Day, s.Answered, s.Failed = v.Day, v.Answered, v.Failed
	s.Blocked = map[string]int{}
	for k, n := range v.Blocked {
		s.Blocked[k] = n
	}
	s.UpstreamN, s.UpstreamMs = v.Answered, v.UpstreamAvgMs*float64(v.Answered)
}

// Clear forgets the recent blocks (the counts stay).
func (s *Stats) Clear() {
	s.mu.Lock()
	s.Recent, s.dirty = []Block{}, true
	s.mu.Unlock()
}

// TakeDirty says whether anything changed since the last call.
func (s *Stats) TakeDirty() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.dirty
	s.dirty = false
	return d
}

// StatsView is the counters as saved (StatsFile) and shown.
type StatsView struct {
	Day           string         `json:"day"`
	Blocked       map[string]int `json:"blocked"` // per category, today
	BlockedTotal  int            `json:"blockedTotal"`
	Answered      int            `json:"answered"`
	Failed        int            `json:"failed"`
	UpstreamAvgMs float64        `json:"upstreamAvgMs"`
	Recent        []Block        `json:"recent"`
}

// BlockedToday is the counters' total, or 0 when they're from another day.
func (v StatsView) BlockedToday() int {
	if v.Day != today() {
		return 0
	}
	return v.BlockedTotal
}

// SafeName is a name as it may be kept and shown: lower-case letters,
// digits, "-", "_" and ".", anything else as "?", at most 253 bytes. A
// lookup's name is chosen by whatever program made it: it must never carry
// a terminal's escape codes, or markup, into the recent list.
func SafeName(s string) string {
	if len(s) > 253 {
		s = s[:253]
	}
	b := []byte(s)
	for i, c := range b {
		switch {
		case c >= 'A' && c <= 'Z':
			b[i] = c + 'a' - 'A'
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
		default:
			b[i] = '?'
		}
	}
	return string(b)
}
