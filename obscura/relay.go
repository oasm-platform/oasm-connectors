package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

// handshakeTimeout bounds a client's SOCKS5 greeting and request; obscura
// sends both at once.
const handshakeTimeout = 10 * time.Second

// relay is a credential-free SOCKS5 listener on loopback that forwards each
// CONNECT to the worker egress proxy with the credentials from ALL_PROXY.
//
// `obscura serve` could read the proxy from OBSCURA_PROXY, but the proxy
// credential is the per-execution token: obscura never sees it (not in argv,
// where `ps` and `docker top` show it, nor in its environment), only this
// loopback relay does. The relay also tells the adapter whether the proxy
// refused the main document, without parsing obscura's wording.
type relay struct {
	ln       net.Listener
	upstream proxy.ContextDialer
	ctx      context.Context // cancelled by close: aborts in-flight upstream dials
	cancel   context.CancelFunc

	mu       sync.Mutex
	conns    map[net.Conn]struct{}
	dialed   map[string]bool  // CONNECT destinations seen so far
	failures map[string]error // destination -> error of its first CONNECT
	closed   bool
	wg       sync.WaitGroup
}

func startRelay(upstream *url.URL) (*relay, error) {
	d, err := proxy.FromURL(upstream, proxy.Direct)
	if err != nil {
		return nil, err
	}
	cd, ok := d.(proxy.ContextDialer)
	if !ok {
		return nil, errors.New("socks dialer has no DialContext")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &relay{ln: ln, upstream: cd, ctx: ctx, cancel: cancel, conns: map[net.Conn]struct{}{}, dialed: map[string]bool{}, failures: map[string]error{}}
	r.wg.Add(1)
	go r.serve()
	return r, nil
}

func (r *relay) addr() string { return r.ln.Addr().String() }

// failure returns the upstream error of the first CONNECT to addr (host:port,
// any case), or nil. Only the first counts: for the target that is
// the main document, and a later same-origin connection the proxy refuses
// after the document loaded does not make a page timeout a proxy failure.
func (r *relay) failure(addr string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.failures[strings.ToLower(addr)]
}

// close stops the listener and every relayed connection, and waits for the
// handlers to return.
func (r *relay) close() {
	r.mu.Lock()
	r.closed = true
	r.cancel()
	for c := range r.conns {
		_ = c.Close()
	}
	r.mu.Unlock()
	_ = r.ln.Close()
	r.wg.Wait()
}

func (r *relay) track(c net.Conn) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false
	}
	r.conns[c] = struct{}{}
	return true
}

func (r *relay) untrack(c net.Conn) {
	r.mu.Lock()
	delete(r.conns, c)
	r.mu.Unlock()
	_ = c.Close()
}

func (r *relay) serve() {
	defer r.wg.Done()
	for {
		c, err := r.ln.Accept()
		if err != nil {
			return
		}
		if !r.track(c) {
			_ = c.Close()
			return
		}
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			defer r.untrack(c)
			r.handle(c)
		}()
	}
}

// SOCKS5 reply codes (RFC 1928).
const (
	repSucceeded       = 0x00
	repGeneralFailure  = 0x01
	repCmdUnsupported  = 0x07
	repAddrUnsupported = 0x08
)

func (r *relay) handle(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(handshakeTimeout))
	dest, err := readConnect(c)
	if err != nil {
		var re replyError
		if errors.As(err, &re) {
			reply(c, byte(re))
		}
		return
	}
	// Host names are case-insensitive; the record is keyed lowercase.
	key := strings.ToLower(dest)
	r.mu.Lock()
	first := !r.dialed[key]
	r.dialed[key] = true
	r.mu.Unlock()
	ctx, cancel := context.WithTimeout(r.ctx, handshakeTimeout)
	up, err := r.upstream.DialContext(ctx, "tcp", dest)
	cancel()
	if err != nil {
		if first {
			r.mu.Lock()
			r.failures[key] = err
			r.mu.Unlock()
		}
		reply(c, repGeneralFailure)
		return
	}
	defer up.Close()
	if !r.track(up) {
		return
	}
	defer r.untrack(up)
	_ = c.SetDeadline(time.Time{})
	reply(c, repSucceeded)

	// No half-close: the socks dialer's conn does not expose CloseWrite, and
	// a browser never half-closes a request. The page ends the exchange by
	// closing, which ends both copies.
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(up, c)
		close(done)
	}()
	_, _ = io.Copy(c, up)
	_ = c.Close()
	<-done
}

type replyError byte

func (e replyError) Error() string { return fmt.Sprintf("socks reply %#x", byte(e)) }

// readConnect reads a no-auth greeting and a CONNECT request and returns the
// destination as host:port, the name left unresolved.
func readConnect(c net.Conn) (string, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return "", err
	}
	if hdr[0] != 5 {
		return "", errors.New("not socks5")
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return "", err
	}
	noAuth := false
	for _, m := range methods {
		noAuth = noAuth || m == 0
	}
	if !noAuth {
		_, _ = c.Write([]byte{5, 0xff})
		return "", errors.New("client offers no no-auth method")
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return "", err
	}

	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil {
		return "", err
	}
	if req[0] != 5 {
		return "", errors.New("not socks5")
	}
	if req[1] != 1 {
		return "", replyError(repCmdUnsupported)
	}
	var host string
	switch req[3] {
	case 1, 4:
		ip := make(net.IP, 4)
		if req[3] == 4 {
			ip = make(net.IP, 16)
		}
		if _, err := io.ReadFull(c, ip); err != nil {
			return "", err
		}
		host = ip.String()
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(c, n[:]); err != nil {
			return "", err
		}
		name := make([]byte, n[0])
		if _, err := io.ReadFull(c, name); err != nil {
			return "", err
		}
		host = string(name)
	default:
		return "", replyError(repAddrUnsupported)
	}
	var port [2]byte
	if _, err := io.ReadFull(c, port[:]); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port[:])))), nil
}

func reply(c net.Conn, code byte) {
	_, _ = c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
}
