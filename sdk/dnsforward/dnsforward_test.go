package dnsforward

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// query builds a minimal A query for example.com, optionally with an EDNS0 OPT.
func query(id uint16, edns int) []byte {
	q := []byte{byte(id >> 8), byte(id), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	q = append(q, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1)
	if edns > 0 {
		q[11] = 1
		q = append(q, 0, 0, typeOPT, byte(edns>>8), byte(edns), 0, 0, 0, 0, 0, 0)
	}
	return q
}

// answer copies the query as a response carrying one TXT-ish record of
// payload bytes, so tests can control the response size.
func answer(q []byte, payload int) []byte {
	end := questionEnd(q)
	a := append([]byte(nil), q[:end]...)
	a[2] |= 0x80
	binary.BigEndian.PutUint16(a[6:8], 1)
	a = append(a, 0xC0, 12, 0, 16, 0, 1, 0, 0, 0, 60, byte(payload>>8), byte(payload))
	return append(a, make([]byte, payload)...)
}

func serveConns(t *testing.T, ln net.Listener, handle func(net.Conn)) {
	t.Helper()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); handle(c) }()
		}
	}()
}

func fakeDNS(t *testing.T, payload int) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	serveConns(t, ln, func(c net.Conn) {
		q, err := readFrame(c)
		if err == nil {
			_ = writeFrame(c, answer(q, payload))
		}
	})
	return ln.Addr().String()
}

type fakeSocks struct {
	addr    string
	mu      sync.Mutex
	targets []string
	user    string
	pass    string
}

// fakeSOCKS5 speaks user/pass auth and CONNECT, records the requested target
// and tunnels to realDNS instead of the (unroutable) requested address.
func fakeSOCKS5(t *testing.T, realDNS string) *fakeSocks {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &fakeSocks{addr: ln.Addr().String()}
	serveConns(t, ln, func(c net.Conn) {
		b := make([]byte, 262)
		if _, err := io.ReadFull(c, b[:2]); err != nil || b[0] != 5 {
			return
		}
		io.ReadFull(c, b[:b[1]])
		c.Write([]byte{5, 2}) // user/pass
		io.ReadFull(c, b[:2])
		ul := int(b[1])
		io.ReadFull(c, b[:ul+1])
		user := string(b[:ul])
		pl := int(b[ul])
		io.ReadFull(c, b[:pl])
		s.mu.Lock()
		s.user, s.pass = user, string(b[:pl])
		s.mu.Unlock()
		c.Write([]byte{1, 0})
		io.ReadFull(c, b[:4]) // ver cmd rsv atyp
		if b[1] != 1 || b[3] != 1 {
			return
		}
		io.ReadFull(c, b[:6])
		target := net.JoinHostPort(net.IP(b[:4]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(b[4:6]))))
		s.mu.Lock()
		s.targets = append(s.targets, target)
		s.mu.Unlock()
		up, err := net.Dial("tcp", realDNS)
		if err != nil {
			c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		defer up.Close()
		c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		go io.Copy(up, c)
		io.Copy(c, up)
	})
	return s
}

func udpExchange(t *testing.T, addr string, q []byte) []byte {
	t.Helper()
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(q); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 65535)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

func start(t *testing.T, cfg Config) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	t.Setenv("ALL_PROXY", "") // hermetic: a connector env sets it
	cfg.Listen = "127.0.0.1:0"
	addr, err := Start(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

func TestUDPQueryThroughSOCKS5(t *testing.T) {
	s := fakeSOCKS5(t, fakeDNS(t, 4))
	addr := start(t, Config{Resolvers: []string{"10.9.9.9:53"}, ProxyURL: "socks5h://oasm:tok@" + s.addr})

	q := query(0xBEEF, 0)
	resp := udpExchange(t, addr, q)
	if string(resp[:2]) != string(q[:2]) || resp[2]&0x80 == 0 || binary.BigEndian.Uint16(resp[6:8]) != 1 {
		t.Fatalf("unexpected answer % x", resp)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.targets) != 1 || s.targets[0] != "10.9.9.9:53" {
		t.Fatalf("socks targets = %v, want [10.9.9.9:53]", s.targets)
	}
	if s.user != "oasm" || s.pass != "tok" {
		t.Fatalf("socks auth = %q/%q", s.user, s.pass)
	}
}

func TestTCPQuery(t *testing.T) {
	addr := start(t, Config{Resolvers: []string{fakeDNS(t, 4)}})
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := writeFrame(c, query(7, 0)); err != nil {
		t.Fatal(err)
	}
	resp, err := readFrame(c)
	if err != nil || binary.BigEndian.Uint16(resp[6:8]) != 1 {
		t.Fatalf("resp=% x err=%v", resp, err)
	}
}

func TestNoProxyDialsDirect(t *testing.T) {
	addr := start(t, Config{Resolvers: []string{fakeDNS(t, 4)}})
	resp := udpExchange(t, addr, query(1, 0))
	if binary.BigEndian.Uint16(resp[6:8]) != 1 {
		t.Fatalf("no answer: % x", resp)
	}
}

func TestFirstResolverDown(t *testing.T) {
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := dead.Addr().String()
	dead.Close() // port now refuses connections
	addr := start(t, Config{Resolvers: []string{deadAddr, fakeDNS(t, 4)}})
	resp := udpExchange(t, addr, query(2, 0))
	if binary.BigEndian.Uint16(resp[6:8]) != 1 {
		t.Fatalf("second resolver not used: % x", resp)
	}
}

func TestAllResolversDownServfail(t *testing.T) {
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := dead.Addr().String()
	dead.Close()
	addr := start(t, Config{Resolvers: []string{deadAddr}})
	resp := udpExchange(t, addr, query(3, 0))
	if resp[3]&0x0F != 2 || resp[0] != 0 || resp[1] != 3 {
		t.Fatalf("want SERVFAIL for id 3, got % x", resp)
	}
}

func TestLargeUDPAnswerTruncated(t *testing.T) {
	addr := start(t, Config{Resolvers: []string{fakeDNS(t, 900)}})

	resp := udpExchange(t, addr, query(4, 0))
	if resp[2]&tcBit == 0 || len(resp) > 512 {
		t.Fatalf("classic client: want TC and <=512 bytes, got len=%d flags=%x", len(resp), resp[2])
	}
	resp = udpExchange(t, addr, query(5, 4096))
	if resp[2]&tcBit != 0 || len(resp) < 900 {
		t.Fatalf("EDNS 4096 client: want full answer, got len=%d flags=%x", len(resp), resp[2])
	}
}

func TestEnvDefaults(t *testing.T) {
	dns := fakeDNS(t, 4)
	t.Setenv("OASM_DNS_RESOLVERS", "127.0.0.1:1, "+dns)
	addr := start(t, Config{})
	if binary.BigEndian.Uint16(udpExchange(t, addr, query(6, 0))[6:8]) != 1 {
		t.Fatal("env resolvers not used")
	}
}

func TestStopsWhenContextEnds(t *testing.T) {
	t.Setenv("ALL_PROXY", "")
	ctx, cancel := context.WithCancel(context.Background())
	addr, err := Start(ctx, Config{Listen: "127.0.0.1:0", Resolvers: []string{"127.0.0.1:1"}})
	if err != nil {
		t.Fatal(err)
	}
	// An open client conn must be closed too.
	open, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	cancel()

	_ = open.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := open.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("open tcp conn not closed on cancel: %v", err)
	}
	waitUntil(t, "tcp listener closed", func() bool {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			c.Close()
		}
		return err != nil
	})
	waitUntil(t, "udp socket closed", func() bool {
		c, err := net.Dial("udp", addr)
		if err != nil {
			return true
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(200 * time.Millisecond))
		_, _ = c.Write(query(9, 0))
		_, err = c.Read(make([]byte, 512)) // closed port -> ICMP refused
		return err != nil && !errors.Is(err, os.ErrDeadlineExceeded)
	})
}

func waitUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal(what, "timed out")
}

func TestMismatchedIDTriesNextResolver(t *testing.T) {
	bad, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bad.Close() })
	serveConns(t, bad, func(c net.Conn) {
		if q, err := readFrame(c); err == nil {
			a := answer(q, 4)
			a[0] ^= 0xFF
			_ = writeFrame(c, a)
		}
	})
	addr := start(t, Config{Resolvers: []string{bad.Addr().String(), fakeDNS(t, 4)}})
	q := query(0x1234, 0)
	if resp := udpExchange(t, addr, q); resp[0] != q[0] || binary.BigEndian.Uint16(resp[6:8]) != 1 {
		t.Fatalf("mismatched-id answer accepted: % x", resp)
	}
}

// A datagram shorter than a DNS header is dropped, not echoed back.
func TestShortQueryIsDropped(t *testing.T) {
	addr := start(t, Config{Resolvers: []string{fakeDNS(t, 4)}})
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, err := c.Read(make([]byte, 64)); err == nil {
		t.Fatalf("short query got a %d byte reply", n)
	}
}

// queryName builds an A query for name, so concurrent answers are tellable
// apart even when clients reuse the same DNS id.
func queryName(id uint16, name string) []byte {
	q := []byte{byte(id >> 8), byte(id), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	q = append(q, byte(len(name)))
	q = append(q, name...)
	return append(q, 0, 0, 1, 0, 1)
}

// pipelinedDNS serves many queries per conn. It holds replies until batch
// queries arrived on a conn, then answers them in reverse order, so a client
// that does not demultiplex by id mixes them up. It records the upstream ids
// and flags an id reused while in flight on one conn.
type pipelinedDNS struct {
	addr  string
	batch int
	mu    sync.Mutex
	ids   []uint16
	dup   bool
}

func newPipelinedDNS(t *testing.T, batch int) *pipelinedDNS {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	d := &pipelinedDNS{addr: ln.Addr().String(), batch: batch}
	serveConns(t, ln, func(c net.Conn) {
		var held [][]byte
		inflight := map[uint16]bool{}
		for {
			q, err := readFrame(c)
			if err != nil {
				return
			}
			id := binary.BigEndian.Uint16(q)
			d.mu.Lock()
			d.ids = append(d.ids, id)
			d.dup = d.dup || inflight[id]
			d.mu.Unlock()
			inflight[id] = true
			held = append(held, q)
			if len(held) < d.batch {
				continue
			}
			for i := len(held) - 1; i >= 0; i-- {
				if writeFrame(c, answer(held[i], 4)) != nil {
					return
				}
			}
			held = nil
			clear(inflight)
		}
	})
	return d
}

func (s *fakeSocks) dials() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.targets)
}

// Concurrent queries share the pooled SOCKS tunnels instead of dialing one
// each; answers are routed back by id even when every client used the same
// id and the resolver replied out of order.
func TestConcurrentQueriesArePipelined(t *testing.T) {
	const n = 3 * poolSize
	dns := newPipelinedDNS(t, n/poolSize)
	s := fakeSOCKS5(t, dns.addr)
	addr := start(t, Config{Resolvers: []string{"10.9.9.9:53"}, ProxyURL: "socks5h://oasm:tok@" + s.addr})

	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := "host" + strconv.Itoa(i)
			q := queryName(0x0101, name)
			resp := udpExchange(t, addr, q)
			if binary.BigEndian.Uint16(resp) != 0x0101 || binary.BigEndian.Uint16(resp[6:8]) != 1 {
				t.Errorf("%s: bad answer % x", name, resp)
				return
			}
			if got := string(resp[13 : 13+len(name)]); got != name {
				t.Errorf("answer for %s carries question %q", name, got)
			}
		}()
	}
	wg.Wait()

	if d := s.dials(); d > poolSize {
		t.Fatalf("%d queries dialed %d tunnels, want <= %d", n, d, poolSize)
	}
	dns.mu.Lock()
	defer dns.mu.Unlock()
	if dns.dup {
		t.Fatalf("an upstream id was reused while in flight on one conn: %v", dns.ids)
	}
}

// Sequential queries reuse one tunnel.
func TestSequentialQueriesReuseConn(t *testing.T) {
	dns := newPipelinedDNS(t, 1)
	s := fakeSOCKS5(t, dns.addr)
	addr := start(t, Config{Resolvers: []string{"10.9.9.9:53"}, ProxyURL: "socks5h://oasm:tok@" + s.addr})
	for i := range 5 {
		if resp := udpExchange(t, addr, query(uint16(i), 0)); binary.BigEndian.Uint16(resp[6:8]) != 1 {
			t.Fatalf("query %d: no answer % x", i, resp)
		}
	}
	// Round robin may touch every slot, but never more.
	if d := s.dials(); d > poolSize {
		t.Fatalf("5 sequential queries dialed %d tunnels, want <= %d", d, poolSize)
	}
}

// The resolver closes the conn after each answer (fakeDNS): the next query
// must redial instead of failing on the dead conn.
func TestReconnectAfterServerCloses(t *testing.T) {
	s := fakeSOCKS5(t, fakeDNS(t, 4))
	addr := start(t, Config{Resolvers: []string{"10.9.9.9:53"}, ProxyURL: "socks5h://oasm:tok@" + s.addr})
	for i := range 2 * poolSize {
		if resp := udpExchange(t, addr, query(uint16(i), 0)); binary.BigEndian.Uint16(resp[6:8]) != 1 {
			t.Fatalf("query %d: no answer % x", i, resp)
		}
	}
}

// A pooled conn the resolver drops mid-query (its idle close racing our
// send) is retried once on a fresh conn, not reported as SERVFAIL.
func TestRetryOnFreshConnAfterReusedConnFails(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	conns := 0
	serveConns(t, ln, func(c net.Conn) {
		mu.Lock()
		conns++
		first := conns == 1
		mu.Unlock()
		for answered := 0; ; answered++ {
			q, err := readFrame(c)
			if err != nil || (first && answered == 1) {
				return // first conn: answer once, then drop the next query
			}
			_ = writeFrame(c, answer(q, 4))
		}
	})
	addr := start(t, Config{Resolvers: []string{ln.Addr().String()}})

	// Round robin comes back to the first conn on query poolSize.
	for i := range poolSize + 1 {
		resp := udpExchange(t, addr, query(uint16(i), 0))
		if resp[3]&0x0F != 0 || binary.BigEndian.Uint16(resp[6:8]) != 1 {
			t.Fatalf("query %d: want an answer, got % x", i, resp)
		}
	}
}

// UDP queries beyond maxInflight are dropped before a goroutine is spawned,
// so a flood cannot grow memory without bound.
func TestUDPInflightIsBounded(t *testing.T) {
	old := maxInflight
	maxInflight = 2
	t.Cleanup(func() { maxInflight = old })

	dns := newPipelinedDNS(t, 1<<30) // never answers
	addr := start(t, Config{Resolvers: []string{dns.addr}})
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	send := func(n int) {
		for i := range n {
			if _, err := c.Write(query(uint16(i), 0)); err != nil {
				t.Fatal(err)
			}
		}
	}
	send(2)
	waitUntil(t, "two queries upstream", func() bool {
		dns.mu.Lock()
		defer dns.mu.Unlock()
		return len(dns.ids) == 2
	})
	base := runtime.NumGoroutine()
	send(100)
	time.Sleep(200 * time.Millisecond)
	if g := runtime.NumGoroutine() - base; g > 10 {
		t.Errorf("100 queries over the limit grew %d goroutines", g)
	}
	dns.mu.Lock()
	defer dns.mu.Unlock()
	if len(dns.ids) != 2 {
		t.Fatalf("upstream saw %d queries, want maxInflight=2", len(dns.ids))
	}
}

// silentDNS accepts conns and never answers, like a filtered resolver.
func silentDNS(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	serveConns(t, ln, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	return ln.Addr().String()
}

// The clients behind the forwarder give up after 1 s (nuclei) or 3 s (dnsx).
func TestSilentFirstResolverDoesNotDelayTheAnswer(t *testing.T) {
	addr := start(t, Config{Resolvers: []string{silentDNS(t), fakeDNS(t, 4)}})
	begin := time.Now()
	resp := udpExchange(t, addr, query(2, 0))
	if binary.BigEndian.Uint16(resp[6:8]) != 1 {
		t.Fatalf("second resolver not used: % x", resp)
	}
	if took := time.Since(begin); took > 900*time.Millisecond {
		t.Fatalf("answer took %s", took)
	}
}

// rcodeDNS answers every query with rcode and no records after delay.
func rcodeDNS(t *testing.T, rcode byte, delay time.Duration) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	serveConns(t, ln, func(c net.Conn) {
		for {
			q, err := readFrame(c)
			if err != nil {
				return
			}
			time.Sleep(delay)
			a := q[:questionEnd(q)]
			a[2], a[3] = a[2]|0x80, rcode
			_ = writeFrame(c, a)
		}
	})
	return ln.Addr().String()
}

// A resolver that knows internal names comes first: a later one that does not
// know them must not win by being faster.
func TestNegativeAnswerWaitsForThePreferredResolver(t *testing.T) {
	slow := func(t *testing.T) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		serveConns(t, ln, func(c net.Conn) {
			if q, err := readFrame(c); err == nil {
				time.Sleep(450 * time.Millisecond)
				_ = writeFrame(c, answer(q, 4))
			}
		})
		return ln.Addr().String()
	}
	for name, tc := range map[string]struct {
		first string
		rcode byte
	}{
		"slow":   {slow(t), 0},
		"silent": {silentDNS(t), 3},
		"failed": {rcodeDNS(t, 2, 0), 2},
	} {
		t.Run(name, func(t *testing.T) {
			addr := start(t, Config{Resolvers: []string{tc.first, rcodeDNS(t, 3, 0)}})
			begin := time.Now()
			resp := udpExchange(t, addr, query(1, 0))
			if got := resp[3] & 0x0F; got != tc.rcode {
				t.Errorf("rcode = %d, want %d", got, tc.rcode)
			}
			if took := time.Since(begin); took > 950*time.Millisecond {
				t.Errorf("answer took %s, nuclei gives up after 1 s", took)
			}
		})
	}
}

func TestStatsOutage(t *testing.T) {
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := dead.Addr().String()
	dead.Close()
	// Closes the conn on a query for "lost."; after "end." it answers nothing.
	flaky := func(t *testing.T) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		var down atomic.Bool
		serveConns(t, ln, func(c net.Conn) {
			for {
				q, err := readFrame(c)
				if err != nil || down.Load() || strings.Contains(string(q), "lost") {
					return
				}
				down.Store(strings.Contains(string(q), "end"))
				_ = writeFrame(c, answer(q, 4))
			}
		})
		return ln.Addr().String()
	}
	for name, tc := range map[string]struct {
		resolvers []string
		names     []string
		want      bool
	}{
		"no query":                      {[]string{deadAddr}, nil, false},
		"no resolver reachable":         {[]string{deadAddr}, []string{"a"}, true},
		"second one answers":            {[]string{deadAddr, fakeDNS(t, 4)}, []string{"a"}, false},
		"one name lost, resolver fine":  {[]string{flaky(t)}, []string{"a", "lost"}, false},
		"only name lost, resolver fine": {[]string{flaky(t)}, []string{"lost"}, false},
		"resolver lost part way":        {[]string{flaky(t)}, []string{"end", "b"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			var stats Stats
			addr := start(t, Config{Resolvers: tc.resolvers, Stats: &stats})
			for i, n := range tc.names {
				udpExchange(t, addr, queryName(uint16(i), n))
			}
			if got := stats.Outage(context.Background()); got != tc.want {
				t.Errorf("Outage = %v, want %v", got, tc.want)
			}
		})
	}
}

// A lookup left over from a cancelled job must not count against the next one.
func TestStatsResetForgetsOpenLookups(t *testing.T) {
	var stats Stats
	asked := make(chan struct{}, 1)
	addr := start(t, Config{Stats: &stats, Resolvers: []string{serveDNS(t, func(c net.Conn) {
		if _, err := readFrame(c); err == nil {
			asked <- struct{}{}
			time.Sleep(200 * time.Millisecond) // then drops the conn
		}
	})}})
	done := make(chan struct{})
	go func() { defer close(done); udpExchange(t, addr, query(1, 0)) }()
	<-asked
	stats.Reset()
	<-done
	if stats.Outage(context.Background()) {
		t.Error("a lookup from before Reset was counted")
	}
}

func serveDNS(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	serveConns(t, ln, handle)
	return ln.Addr().String()
}

// A resolver that is gone must not slow down every name that does not exist:
// subfinder looks up thousands of them.
func TestDeadFirstResolverIsNotWaitedFor(t *testing.T) {
	addr := start(t, Config{Resolvers: []string{silentDNS(t), rcodeDNS(t, 3, 0)}})
	var wg sync.WaitGroup
	for range deadAfter {
		wg.Go(func() { udpExchange(t, addr, query(1, 0)) })
	}
	wg.Wait()
	time.Sleep(attemptTimeout) // until the first resolver's exchanges failed
	begin := time.Now()
	udpExchange(t, addr, query(1, 0))
	if took := time.Since(begin); took > 2*hedgeDelay {
		t.Errorf("answer took %s", took)
	}
}
