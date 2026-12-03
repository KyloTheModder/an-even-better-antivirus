package netshield

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Server is the DNS listener on Addr port 53 (UDP and TCP), shared by
// NetShield and the miner trap: Handle decides every answer.
type Server struct {
	Addr   netip.Addr
	Port   int // 53; 0 picks a free one (tests)
	Handle func(ctx context.Context, m []byte, tcp bool) []byte
	Logf   func(format string, a ...any)

	mu      sync.Mutex
	udp     net.PacketConn
	tcp     net.Listener
	at      netip.AddrPort
	ctx     context.Context
	cancel  context.CancelFunc
	conns   sync.WaitGroup
	running bool
}

// maxInFlight is how many questions are worked on at once; more wait.
const maxInFlight = 256

// maxTCPConns caps open TCP connections (maxInFlight only counts questions
// in progress, so idle connections weren't limited).
const maxTCPConns = 64

// Start opens the listeners. UDP is a must; TCP (which a resolver falls
// back to for long answers) is opened if it can be.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running {
		return nil
	}
	// macOS: ABA's address isn't on the loopback interface by itself.
	if err := PrepareAddr(s.Addr); err != nil {
		return err
	}
	host := s.Addr.String()
	pc, err := net.ListenPacket("udp", net.JoinHostPort(host, strconv.Itoa(s.Port)))
	if err != nil {
		return err
	}
	at := netip.MustParseAddrPort(pc.LocalAddr().String())
	l, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(int(at.Port()))))
	if err != nil && s.Logf != nil {
		s.Logf("netshield: no DNS over TCP (%v); UDP only", err)
	}
	s.udp, s.tcp, s.at, s.running = pc, l, at, true
	s.ctx, s.cancel = context.WithCancel(context.Background())
	sem := make(chan struct{}, maxInFlight)
	go s.serveUDP(s.ctx, pc, sem)
	if l != nil {
		go s.serveTCP(s.ctx, l, sem)
	}
	return nil
}

// AddrPort is where it listens (invalid when it doesn't).
func (s *Server) AddrPort() netip.AddrPort {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running {
		return netip.AddrPort{}
	}
	return s.at
}

// Running reports whether it listens.
func (s *Server) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running
}

// Stop closes the listeners, and waits (a little) for the answers under way.
func (s *Server) Stop() {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return
	}
	s.running = false
	s.cancel()
	s.udp.Close()
	if s.tcp != nil {
		s.tcp.Close()
	}
	s.mu.Unlock()
	done := make(chan struct{})
	go func() { s.conns.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
}

func (s *Server) serveUDP(ctx context.Context, pc net.PacketConn, sem chan struct{}) {
	for {
		buf := make([]byte, 4096)
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			// Windows reports an earlier reply's "port unreachable" as a read
			// error (WSAECONNRESET): nothing's wrong with the listener.
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			// That many questions under way at once (a flood): this one is
			// answered SERVFAIL at once, and the reader never stops reading.
			if resp := refuseWith(buf[:n], rcodeServFail); resp != nil {
				pc.WriteTo(resp, from)
			}
			continue
		}
		s.conns.Add(1)
		go func(m []byte) {
			defer func() { <-sem; s.conns.Done(); recover() }()
			if resp := s.Handle(ctx, m, false); resp != nil {
				if len(resp) > 512 && !hasEDNS(m) {
					resp = truncate(resp)
				}
				pc.WriteTo(resp, from)
			}
		}(buf[:n])
	}
}

func (s *Server) serveTCP(ctx context.Context, l net.Listener, sem chan struct{}) {
	open := make(chan struct{}, maxTCPConns)
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(20 * time.Millisecond)
			continue
		}
		select {
		case open <- struct{}{}:
		default:
			c.Close() // too many open
			continue
		}
		s.conns.Add(1)
		go func() {
			defer func() { c.Close(); <-open; s.conns.Done(); recover() }()
			for i := 0; i < 32; i++ {
				c.SetDeadline(time.Now().Add(10 * time.Second))
				var n [2]byte
				if _, err := io.ReadFull(c, n[:]); err != nil {
					return
				}
				m := make([]byte, binary.BigEndian.Uint16(n[:]))
				if _, err := io.ReadFull(c, m); err != nil {
					return
				}
				resp := s.handleTCP(ctx, m, sem)
				if resp == nil {
					return
				}
				if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(resp))), resp...)); err != nil {
					return
				}
			}
		}()
	}
}

// handleTCP answers one question that came over TCP, holding a slot while
// it does (given back however Handle ends, a panic included).
func (s *Server) handleTCP(ctx context.Context, m []byte, sem chan struct{}) (resp []byte) {
	select {
	case sem <- struct{}{}:
	case <-ctx.Done():
		return nil
	}
	defer func() {
		<-sem
		if recover() != nil {
			resp = nil
		}
	}()
	return s.Handle(ctx, m, true)
}

// Probe asks the listener at, over UDP, about CheckName, and says whether
// it answered as NetShield does (the Linux service's watchdog: a resolver
// that hangs is restarted, and its setting taken out meanwhile).
func Probe(at string, timeout time.Duration) error {
	buf, err := askSelf(at, timeout)
	if err != nil {
		return err
	}
	if buf[3]&0x0F != 0 || binary.BigEndian.Uint16(buf[6:]) == 0 {
		return errors.New("an answer that isn't NetShield's")
	}
	return nil
}

// Reach says whether a question gets to the listener at and an answer comes
// back, whatever the answer says: a SERVFAIL (every slot busy while the
// network's servers are slow) still means nothing is in the way. Only a
// send that fails, or no answer at all, is an error (a VPN's kill switch).
func Reach(at string, timeout time.Duration) error {
	_, err := askSelf(at, timeout)
	return err
}

// askSelf sends the check question to at and returns the answer with its ID.
func askSelf(at string, timeout time.Duration) ([]byte, error) {
	c, err := net.DialTimeout("udp", at, timeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	q := []byte{0xAB, 0xA0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(CheckName, ".") {
		q = append(append(q, byte(len(l))), l...)
	}
	q = append(q, 0, 0, typeA, 0, classIN)
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 512)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		if n >= 12 && buf[0] == 0xAB && buf[1] == 0xA0 && buf[2]&0x80 != 0 {
			return buf[:n], nil
		}
		// (Not an answer to this question: keep reading until the deadline.)
	}
}

// hasEDNS: the query has an additional record (its OPT says how big an
// answer over UDP may be; the upstream server kept to it).
func hasEDNS(m []byte) bool { return len(m) >= 12 && binary.BigEndian.Uint16(m[10:]) > 0 }

// truncate cuts an answer too long for plain UDP down to its question, with
// TC set: the asker comes back over TCP.
func truncate(resp []byte) []byte {
	q, ok := parseReplyQuestion(resp)
	if !ok {
		out := append([]byte{}, resp[:12]...)
		out[2] |= 0x02 // TC
		for i := 4; i < 12; i++ {
			out[i] = 0
		}
		return out
	}
	out := append([]byte{}, resp[:q.End]...)
	out[2] |= 0x02 // TC
	binary.BigEndian.PutUint16(out[6:], 0)
	binary.BigEndian.PutUint16(out[8:], 0)
	binary.BigEndian.PutUint16(out[10:], 0)
	return out
}
