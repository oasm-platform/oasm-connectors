package socks5

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// proxy answers each expected message with its reply, then hangs up.
func proxy(t *testing.T, steps ...[2][]byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		for _, s := range steps {
			got := make([]byte, len(s[0]))
			if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, s[0]) {
				t.Errorf("proxy got % x (%v), want % x", got, err, s[0])
				return
			}
			_, _ = c.Write(s[1])
		}
	}()
	return ln.Addr().String()
}

func TestCheck(t *testing.T) {
	plain, both := []byte{5, 1, 0}, []byte{5, 2, 0, 2}
	auth := []byte("\x01\x04oasm\x03tok")
	for name, tc := range map[string]struct {
		user  string
		steps [][2][]byte
		want  string // in the error; "" = accepted
	}{
		"no authentication":      {"", [][2][]byte{{plain, {5, 0}}}, ""},
		"credentials not needed": {"oasm:tok@", [][2][]byte{{both, {5, 0}}}, ""},
		"credentials accepted":   {"oasm:tok@", [][2][]byte{{both, {5, 2}}, {auth, {1, 0}}}, ""},
		"credentials refused":    {"oasm:tok@", [][2][]byte{{both, {5, 2}}, {auth, {1, 1}}}, "refused the credentials"},
		"no acceptable method":   {"oasm:tok@", [][2][]byte{{both, {5, 0xff}}}, "rejected username/password"},
		"wants credentials":      {"", [][2][]byte{{plain, {5, 0xff}}}, "requires authentication"},
		"not SOCKS":              {"", [][2][]byte{{plain, []byte("HT")}}, "did not answer as SOCKS5"},
		"hangs up":               {"", nil, "greeting"},
	} {
		t.Run(name, func(t *testing.T) {
			addr := proxy(t, tc.steps...)
			remote, err := Check(context.Background(), "socks5h://"+tc.user+addr)
			if tc.want == "" {
				if err != nil || remote != addr {
					t.Fatalf("Check() = %q, %v; want %q", remote, err, addr)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "tok") {
				t.Fatalf("err = %v, want %q and no password", err, tc.want)
			}
		})
	}
}

func TestCheckEndsWithItsContext(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0") // accepts, never answers
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	begin := time.Now()
	if _, err := Check(ctx, "socks5://"+ln.Addr().String()); err == nil || time.Since(begin) > 5*time.Second {
		t.Fatalf("err = %v after %s", err, time.Since(begin))
	}
}

func TestCheckHidesTheURLItCannotParse(t *testing.T) {
	if _, err := Check(context.Background(), "socks5://oasm:tok@bad host"); err == nil || strings.Contains(err.Error(), "tok") {
		t.Fatalf("err = %v", err)
	}
}
