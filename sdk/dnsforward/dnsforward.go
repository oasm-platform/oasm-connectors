// Package dnsforward runs a local DNS server that forwards every query as
// DNS-over-TCP to public resolvers, through the worker's SOCKS5 egress proxy.
//
// Connectors run on an internal Docker network where UDP/53 is unreachable and
// the embedded resolver SERVFAILs external names; the egress proxy only offers
// SOCKS5 CONNECT, so DNS has to travel over TCP. Queries are pipelined over a
// few persistent conns per resolver (pool.go) rather than one tunnel each.
package dnsforward

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/proxy"
)

// maxInflight bounds concurrent queries (UDP and TCP together); a var so
// tests can shrink it.
var maxInflight = 256

const (
	// poolSize is the number of pipelined conns kept per resolver.
	poolSize      = 4
	defaultListen = "127.0.0.1:5353"
	// attemptTimeout bounds dial plus exchange for one resolver.
	attemptTimeout = 3 * time.Second
	// hedgeDelay is how long a resolver may stay silent before the next one is
	// asked too. nuclei gives up on a query after 1 s, dnsx after 3 s.
	hedgeDelay = 300 * time.Millisecond
	// negativeWait is a multiple of hedgeDelay, and below nuclei's 1 s.
	negativeWait = 3 * hedgeDelay
	// deadAfter failures in a row, a resolver is still asked but no longer
	// waited for.
	deadAfter = 10
	headerLen = 12
	maxMsg    = 65535
	tcBit     = 0x02 // TC flag, in the first flags byte
	typeOPT   = 41
)

// Config configures Start. Zero values fall back to the documented defaults.
type Config struct {
	// Listen is the UDP+TCP listen address (default 127.0.0.1:5353; a
	// non-root container user cannot bind port 53).
	Listen string
	// Resolvers are host:port upstreams, in order of preference (default from env
	// OASM_DNS_RESOLVERS, comma separated, else 1.1.1.1:53 and 8.8.8.8:53).
	Resolvers []string
	// ProxyURL is a socks5/socks5h URL (default from env ALL_PROXY). Empty
	// means dial the resolvers directly.
	ProxyURL string
	// Stats, when set, is updated as queries are served.
	Stats *Stats
}

// Stats records whether a query got no answer, for callers whose tool does not
// report a DNS outage. One Stats belongs to one Start.
type Stats struct {
	lost atomic.Pointer[atomic.Bool] // replaced by Reset
	ask  func(ctx context.Context, query []byte) []byte
}

// Reset starts over, for a forwarder that outlives a job. Queries still open
// from before do not count any more.
func (s *Stats) Reset() {
	s.lost.Store(new(atomic.Bool))
}

// Outage reports whether lookups were lost and no resolver can be reached now.
// Any DNS response is an answer, SERVFAIL included. Lost lookups alone are no
// outage: a zone whose own servers time out loses them too.
func (s *Stats) Outage(ctx context.Context) bool {
	return s.lost.Load().Load() && s.ask(ctx, rootQuery) == nil
}

// rootQuery asks for the root's NS records, which every resolver knows.
var rootQuery = []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1}

// Start begins serving and returns the bound address. It stops when ctx ends.
func Start(ctx context.Context, cfg Config) (string, error) {
	if cfg.Listen == "" {
		cfg.Listen = defaultListen
	}
	if len(cfg.Resolvers) == 0 {
		cfg.Resolvers = splitList(os.Getenv("OASM_DNS_RESOLVERS"))
	}
	if len(cfg.Resolvers) == 0 {
		cfg.Resolvers = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	if cfg.ProxyURL == "" {
		cfg.ProxyURL = os.Getenv("ALL_PROXY")
	}
	dialer, err := newDialer(cfg.ProxyURL)
	if err != nil {
		return "", err
	}

	pc, ln, err := listen(cfg.Listen)
	if err != nil {
		return "", err
	}

	if cfg.Stats == nil {
		cfg.Stats = &Stats{}
	}
	f := &forwarder{sem: make(chan struct{}, maxInflight), stats: cfg.Stats}
	for _, r := range cfg.Resolvers {
		f.upstreams = append(f.upstreams, &upstream{addr: r, dialer: dialer})
	}
	cfg.Stats.ask = f.ask
	cfg.Stats.Reset()
	go func() {
		<-ctx.Done()
		_ = pc.Close()
		_ = ln.Close()
		for _, u := range f.upstreams {
			u.close()
		}
	}()
	go f.serveUDP(ctx, pc)
	go f.serveTCP(ctx, ln)
	return pc.LocalAddr().String(), nil
}

// listen binds UDP and TCP on the same port. For port 0 the kernel picks the
// UDP port, which may already be taken for TCP: pick again a few times.
func listen(addr string) (net.PacketConn, net.Listener, error) {
	_, port, _ := net.SplitHostPort(addr)
	for try := 0; ; try++ {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return nil, nil, fmt.Errorf("dnsforward: listen udp: %w", err)
		}
		ln, err := net.Listen("tcp", pc.LocalAddr().String())
		if err == nil {
			return pc, ln, nil
		}
		_ = pc.Close()
		if port != "0" || try == 9 {
			return nil, nil, fmt.Errorf("dnsforward: listen tcp: %w", err)
		}
	}
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func newDialer(proxyURL string) (proxy.ContextDialer, error) {
	if proxyURL == "" {
		return &net.Dialer{}, nil
	}
	u, err := url.Parse(proxyURL)
	if err != nil {
		return nil, fmt.Errorf("dnsforward: parse proxy url: %w", err)
	}
	d, err := proxy.FromURL(u, &net.Dialer{})
	if err != nil {
		return nil, fmt.Errorf("dnsforward: proxy: %w", err)
	}
	cd, ok := d.(proxy.ContextDialer)
	if !ok {
		return nil, errors.New("dnsforward: proxy dialer lacks DialContext")
	}
	return cd, nil
}

type forwarder struct {
	upstreams []*upstream
	sem       chan struct{}
	stats     *Stats
}

func (f *forwarder) serveUDP(ctx context.Context, pc net.PacketConn) {
	buf := make([]byte, maxMsg)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		// Take the slot before spawning so a flood cannot grow goroutines
		// without bound. When full, drop: dns clients (dnsx/retryabledns)
		// retry a lost datagram, while a SERVFAIL would be taken as the
		// final answer for that name.
		select {
		case f.sem <- struct{}{}:
		default:
			continue
		}
		q := append([]byte(nil), buf[:n]...)
		go func() {
			defer func() { <-f.sem }()
			resp := f.resolve(ctx, q)
			if resp == nil {
				return
			}
			if len(resp) > udpLimit(q) {
				resp = truncate(resp)
			}
			_, _ = pc.WriteTo(resp, addr)
		}()
	}
}

func (f *forwarder) serveTCP(ctx context.Context, ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			// Accepted conns are not closed with the listener.
			defer context.AfterFunc(ctx, func() { _ = c.Close() })()
			for {
				_ = c.SetDeadline(time.Now().Add(30 * time.Second))
				q, err := readFrame(c)
				if err != nil {
					return
				}
				select {
				case f.sem <- struct{}{}:
				case <-ctx.Done():
					return
				}
				resp := f.resolve(ctx, q)
				<-f.sem
				if resp == nil {
					return
				}
				if err := writeFrame(c, resp); err != nil {
					return
				}
			}
		}()
	}
}

// resolve returns the first upstream answer, or SERVFAIL so the client fails
// fast instead of waiting out its own timeout. A query shorter than a DNS
// header is garbage: nil, the caller drops it. The caller holds a sem slot.
func (f *forwarder) resolve(ctx context.Context, query []byte) []byte {
	if len(query) < headerLen {
		return nil
	}
	lost := f.stats.lost.Load()
	if resp := f.ask(ctx, query); resp != nil {
		return resp
	}
	lost.Store(true)
	return servfail(query)
}

// ask returns the upstreams' answer, nil if there is none. The next resolver is
// asked once the ones before failed or stayed silent for hedgeDelay. An answer
// without records counts only when no earlier resolver is still due, or at
// negativeWait: the first one may know internal names the others do not. A slow
// resolver is not cancelled: that would drop its pooled conn.
func (f *forwarder) ask(ctx context.Context, query []byte) []byte {
	type answer struct {
		from int
		resp []byte // nil on error
	}
	answers := make(chan answer, len(f.upstreams))
	hedge := time.NewTicker(hedgeDelay)
	defer hedge.Stop()
	begin := time.Now()
	got := make([]*answer, len(f.upstreams))
	for next := 0; ; {
		if next < len(f.upstreams) {
			i := next
			next++
			go func() {
				resp, err := f.upstreams[i].exchange(ctx, query)
				if err != nil {
					f.upstreams[i].failed.Add(1)
				} else {
					f.upstreams[i].failed.Store(0)
				}
				answers <- answer{i, resp}
			}()
		}
		select {
		case a := <-answers:
			if hasRecords(a.resp) {
				return a.resp
			}
			got[a.from] = &a
		case <-hedge.C:
		}
		late := time.Since(begin) >= negativeWait
		for i, a := range got {
			if a == nil && !late && f.upstreams[i].failed.Load() < deadAfter {
				break // still due
			}
			if a != nil && a.resp != nil {
				return a.resp
			}
		}
		if !slices.Contains(got, nil) {
			return nil // all failed
		}
	}
}

func hasRecords(resp []byte) bool {
	return len(resp) >= headerLen && binary.BigEndian.Uint16(resp[6:8]) > 0
}

func writeFrame(w io.Writer, msg []byte) error {
	if len(msg) > maxMsg {
		return errors.New("dnsforward: message too large")
	}
	out := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(out, uint16(len(msg)))
	copy(out[2:], msg)
	_, err := w.Write(out)
	return err
}

func readFrame(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(hdr[:]))
	if _, err := io.ReadFull(r, msg); err != nil {
		return nil, err
	}
	if len(msg) < headerLen {
		return nil, errors.New("dnsforward: short dns message")
	}
	return msg, nil
}

// servfail builds a SERVFAIL reply echoing the query's id and question.
func servfail(query []byte) []byte {
	end := questionEnd(query)
	resp := append([]byte(nil), query[:end]...)
	resp[2] = 0x80 | (query[2] & 0x01) // QR, keep RD
	resp[3] = 0x80 | 0x02              // RA, RCODE=SERVFAIL
	clear(resp[6:headerLen])           // zero AN/NS/AR counts
	return resp
}

// truncate cuts resp to header+question and sets TC so the client retries
// over TCP (RFC 1035 4.2.1).
func truncate(resp []byte) []byte {
	end := questionEnd(resp)
	out := append([]byte(nil), resp[:end]...)
	out[2] |= tcBit
	clear(out[6:headerLen])
	return out
}

// questionEnd returns the offset just past the question section, or the
// message length if it is malformed.
func questionEnd(msg []byte) int {
	off := headerLen
	for i := 0; i < int(binary.BigEndian.Uint16(msg[4:6])); i++ {
		o, ok := skipName(msg, off)
		if !ok || o+4 > len(msg) {
			return len(msg)
		}
		off = o + 4
	}
	return off
}

func skipName(msg []byte, off int) (int, bool) {
	for off < len(msg) {
		l := int(msg[off])
		switch {
		case l == 0:
			return off + 1, true
		case l&0xC0 == 0xC0:
			return off + 2, off+2 <= len(msg)
		default:
			off += 1 + l
		}
	}
	return 0, false
}

// udpLimit is the largest UDP reply the client accepts: 512 unless its query
// carries an EDNS0 OPT record advertising more.
func udpLimit(query []byte) int {
	const classic = 512
	if len(query) < headerLen {
		return classic
	}
	off := questionEnd(query)
	skip := int(binary.BigEndian.Uint16(query[6:8])) + int(binary.BigEndian.Uint16(query[8:10]))
	ar := int(binary.BigEndian.Uint16(query[10:12]))
	for i := 0; i < skip+ar; i++ {
		o, ok := skipName(query, off)
		if !ok || o+10 > len(query) {
			return classic
		}
		rdlen := int(binary.BigEndian.Uint16(query[o+8 : o+10]))
		if i >= skip && binary.BigEndian.Uint16(query[o:o+2]) == typeOPT {
			if size := int(binary.BigEndian.Uint16(query[o+2 : o+4])); size > classic {
				return size
			}
			return classic
		}
		off = o + 10 + rdlen
	}
	return classic
}
