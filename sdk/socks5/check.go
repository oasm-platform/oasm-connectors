// Package socks5 checks the worker's SOCKS5 egress proxy, for connectors whose
// tool takes a proxy that carries nothing for a target that does not answer.
package socks5

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"time"
)

// checkTimeout bounds the connection and the handshake.
const checkTimeout = 10 * time.Second

// Check opens a session with the proxy: the greeting and, if the proxy asks for
// it, the username/password exchange (RFC 1928, RFC 1929). It offers the methods
// the usual clients do: none, and username/password when the URL has credentials.
// It returns the proxy's ip:port. Errors never include the credentials.
func Check(ctx context.Context, proxyURL string) (remote string, err error) {
	u, err := url.Parse(proxyURL)
	if err != nil || u.Host == "" {
		return "", errors.New("not a valid proxy URL") // err quotes the URL
	}
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return "", fmt.Errorf("proxy %s unreachable: %w", u.Host, err)
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()

	if err := handshake(conn, u.User); err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return "", fmt.Errorf("proxy %s: %w", u.Host, err)
	}
	return conn.RemoteAddr().String(), nil
}

func handshake(conn io.ReadWriter, user *url.Userinfo) error {
	greeting := []byte{5, 1, 0} // no authentication
	if user != nil {
		greeting = []byte{5, 2, 0, 2} // or username/password
	}
	reply, err := exchange(conn, greeting)
	switch {
	case err != nil:
		return fmt.Errorf("SOCKS5 greeting: %w", err)
	case reply[0] != 5:
		return errors.New("did not answer as SOCKS5")
	case reply[1] == 0:
		return nil
	case user == nil:
		return errors.New("requires authentication")
	case reply[1] != 2:
		return errors.New("rejected username/password authentication")
	}

	name := user.Username()
	pass, _ := user.Password()
	if len(name) > 255 || len(pass) > 255 {
		return errors.New("the credentials exceed the SOCKS5 length limits")
	}
	auth := append([]byte{1, byte(len(name))}, name...)
	auth = append(append(auth, byte(len(pass))), pass...)
	if reply, err = exchange(conn, auth); err != nil {
		return fmt.Errorf("SOCKS5 authentication: %w", err)
	}
	if reply[1] != 0 {
		return errors.New("refused the credentials")
	}
	return nil
}

// exchange sends msg and reads the two bytes that answer it.
func exchange(conn io.ReadWriter, msg []byte) (reply [2]byte, err error) {
	if _, err = conn.Write(msg); err == nil {
		_, err = io.ReadFull(conn, reply[:])
	}
	return reply, err
}
