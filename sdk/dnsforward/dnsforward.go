// Package dnsforward runs a local DNS server that forwards every query as
// DNS-over-TCP to public resolvers, through the worker's SOCKS5 egress proxy.
//
// Connectors run on an internal Docker network where UDP/53 is unreachable and
// the embedded resolver SERVFAILs external names; the egress proxy only offers
// SOCKS5 CONNECT, so DNS has to travel over TCP.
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
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

const (
	defaultListen = "127.0.0.1:5353"
	// attemptTimeout bounds dial plus exchange for one resolver.
	attemptTimeout = 3 * time.Second
	// maxInflight bounds concurrent queries (UDP and TCP together); each one
	// opens its own SOCKS tunnel.
	maxInflight = 256
	headerLen   = 12
	maxMsg      = 65535
	tcBit       = 0x02 // TC flag, in the first flags byte
	typeOPT     = 41
)

// Config configures Start. Zero values fall back to the documented defaults.
type Config struct {
	// Listen is the UDP+TCP listen address (default 127.0.0.1:5353; a
	// non-root container user cannot bind port 53).
	Listen string
	// Resolvers are host:port upstreams tried in order (default from env
	// OASM_DNS_RESOLVERS, comma separated, else 1.1.1.1:53 and 8.8.8.8:53).
	Resolvers []string
	// ProxyURL is a socks5/socks5h URL (default from env ALL_PROXY). Empty
	// means dial the resolvers directly.
	ProxyURL string
}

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

	pc, err := net.ListenPacket("udp", cfg.Listen)
	if err != nil {
		return "", fmt.Errorf("dnsforward: listen udp: %w", err)
	}
	// Reuse the UDP port for TCP so a ":0" listen address stays consistent.
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		_ = pc.Close()
		return "", fmt.Errorf("dnsforward: listen tcp: %w", err)
	}

	f := &forwarder{resolvers: cfg.Resolvers, dialer: dialer, sem: make(chan struct{}, maxInflight)}
	go func() {
		<-ctx.Done()
		_ = pc.Close()
		_ = ln.Close()
	}()
	go f.serveUDP(ctx, pc)
	go f.serveTCP(ctx, ln)
	return pc.LocalAddr().String(), nil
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
	resolvers []string
	dialer    proxy.ContextDialer
	sem       chan struct{}
}

func (f *forwarder) serveUDP(ctx context.Context, pc net.PacketConn) {
	buf := make([]byte, maxMsg)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		q := append([]byte(nil), buf[:n]...)
		go func() {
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
				resp := f.resolve(ctx, q)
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
// header is garbage: nil, the caller drops it.
func (f *forwarder) resolve(ctx context.Context, query []byte) []byte {
	if len(query) < headerLen {
		return nil
	}
	select {
	case f.sem <- struct{}{}:
		defer func() { <-f.sem }()
	case <-ctx.Done():
		return servfail(query)
	}
	for _, r := range f.resolvers {
		resp, err := f.exchange(ctx, r, query)
		if err == nil && resp[0] == query[0] && resp[1] == query[1] {
			return resp
		}
	}
	return servfail(query)
}

func (f *forwarder) exchange(ctx context.Context, resolver string, query []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	conn, err := f.dialer.DialContext(ctx, "tcp", resolver)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	dl, _ := ctx.Deadline()
	_ = conn.SetDeadline(dl)
	if err := writeFrame(conn, query); err != nil {
		return nil, err
	}
	return readFrame(conn)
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
