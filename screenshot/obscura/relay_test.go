package main

import (
	"net"
	"net/url"
	"testing"
	"time"
)

// An upstream proxy that accepts and never answers must not hold close()
// for the whole handshake timeout: close cancels the in-flight dial.
func TestRelay_CloseCancelsInFlightDial(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	rl, err := startRelay(&url.URL{Scheme: "socks5h", User: url.UserPassword("oasm", "tok"), Host: ln.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", rl.addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// no-auth greeting + CONNECT a.com:80
	_, _ = c.Write([]byte{5, 1, 0})
	_, _ = c.Write(append(append([]byte{5, 1, 0, 3, 5}, "a.com"...), 0, 80))
	buf := make([]byte, 2)
	_, _ = c.Read(buf)
	time.Sleep(200 * time.Millisecond) // the relay is now dialing upstream

	start := time.Now()
	rl.close()
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("close took %s, the upstream dial was not cancelled", el)
	}
}
