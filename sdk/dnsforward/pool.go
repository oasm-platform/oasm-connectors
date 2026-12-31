package dnsforward

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/proxy"
)

// idleTimeout closes a pooled conn after this long without traffic, before
// resolvers drop it on their side (RFC 7766 6.2.3 suggests seconds).
const idleTimeout = 10 * time.Second

var errConnClosed = errors.New("dnsforward: upstream conn closed")

// upstream is one resolver with a small pool of persistent DNS-over-TCP conns
// (through the SOCKS proxy) that pipeline queries, per RFC 7766: dialing a
// tunnel per query costs a SOCKS handshake and a TCP setup every time.
type upstream struct {
	addr   string
	dialer proxy.ContextDialer
	next   atomic.Uint32
	failed atomic.Uint32 // exchanges in a row
	slots  [poolSize]struct {
		mu sync.Mutex
		c  *pconn
	}
}

// exchange sends query on a pooled conn. A failure on a reused conn is
// retried once in the same slot, which redials: the resolver may have closed
// the conn while idle.
func (u *upstream) exchange(ctx context.Context, query []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	slot := int(u.next.Add(1) % poolSize)
	for retried := false; ; retried = true {
		c, fresh, err := u.conn(ctx, slot)
		if err != nil {
			return nil, err
		}
		resp, err := c.exchange(ctx, query)
		if err == nil || fresh || retried || ctx.Err() != nil {
			return resp, err
		}
	}
}

// conn returns the slot's live conn, dialing one if it has none.
func (u *upstream) conn(ctx context.Context, slot int) (c *pconn, fresh bool, err error) {
	s := &u.slots[slot]
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.c != nil && !s.c.closed() {
		return s.c, false, nil
	}
	nc, err := u.dialer.DialContext(ctx, "tcp", u.addr)
	if err != nil {
		return nil, false, err
	}
	s.c = newPconn(nc)
	return s.c, true, nil
}

func (u *upstream) close() {
	for i := range u.slots {
		s := &u.slots[i]
		s.mu.Lock()
		if s.c != nil {
			s.c.fail(errConnClosed)
		}
		s.mu.Unlock()
	}
}

// pconn is one pipelined conn. Queries get a conn-unique id so clients that
// reuse ids do not collide; a reader goroutine routes answers back by id.
type pconn struct {
	c   net.Conn
	wmu sync.Mutex // serializes frame writes

	mu       sync.Mutex
	err      error // set once the conn is dead
	pending  map[uint16]chan []byte
	nextID   uint16
	lastRead time.Time
}

func newPconn(c net.Conn) *pconn {
	p := &pconn{c: c, pending: map[uint16]chan []byte{}}
	_ = c.SetReadDeadline(time.Now().Add(idleTimeout))
	go p.readLoop()
	return p
}

func (p *pconn) closed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.err != nil
}

func (p *pconn) exchange(ctx context.Context, query []byte) ([]byte, error) {
	ch := make(chan []byte, 1)
	p.mu.Lock()
	if p.err != nil {
		p.mu.Unlock()
		return nil, p.err
	}
	// The sem caps in-flight queries far below 65536, so a free id exists.
	for _, busy := p.pending[p.nextID]; busy; _, busy = p.pending[p.nextID] {
		p.nextID++
	}
	id := p.nextID
	p.nextID++
	p.pending[id] = ch
	p.mu.Unlock()
	sent := time.Now()

	msg := append([]byte(nil), query...)
	binary.BigEndian.PutUint16(msg, id)
	p.wmu.Lock()
	dl, _ := ctx.Deadline()
	_ = p.c.SetWriteDeadline(dl)
	// Traffic keeps the conn open; the reader closes it once idle.
	_ = p.c.SetReadDeadline(time.Now().Add(idleTimeout))
	err := writeFrame(p.c, msg)
	p.wmu.Unlock()
	if err != nil {
		p.fail(err)
		return nil, err
	}

	select {
	case resp, ok := <-ch:
		if !ok {
			return nil, p.failure()
		}
		copy(resp, query[:2]) // restore the client's id
		return resp, nil
	case <-ctx.Done():
		p.mu.Lock()
		delete(p.pending, id)
		// Nothing read since we sent: the conn is likely wedged, not just
		// this one query slow. Drop it so the next query redials.
		wedged := p.lastRead.Before(sent)
		p.mu.Unlock()
		if wedged {
			p.fail(ctx.Err())
		}
		return nil, ctx.Err()
	}
}

func (p *pconn) readLoop() {
	for {
		resp, err := readFrame(p.c)
		if err != nil {
			p.fail(err)
			return
		}
		id := binary.BigEndian.Uint16(resp)
		p.mu.Lock()
		p.lastRead = time.Now()
		ch := p.pending[id]
		delete(p.pending, id)
		p.mu.Unlock()
		if ch != nil { // unknown ids are late or bogus answers: dropped
			ch <- resp
		}
	}
}

// fail marks the conn dead, closes it and fails every waiting query.
func (p *pconn) fail(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil {
		return
	}
	p.err = err
	_ = p.c.Close()
	for id, ch := range p.pending {
		close(ch)
		delete(p.pending, id)
	}
}

func (p *pconn) failure() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.err
}
