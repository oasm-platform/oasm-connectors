package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
)

// postgresStandIn speaks enough of the protocol for one simple query, and
// refuses unknown startup parameters as a real server does.
func postgresStandIn(c net.Conn) {
	send := func(kind byte, body string) {
		msg := append([]byte{kind}, binary.BigEndian.AppendUint32(nil, uint32(4+len(body)))...)
		_, _ = c.Write(append(msg, body...))
	}
	read := func() []byte {
		var size [4]byte
		if _, err := io.ReadFull(c, size[:]); err != nil {
			return nil
		}
		body := make([]byte, binary.BigEndian.Uint32(size[:])-4)
		_, _ = io.ReadFull(c, body)
		return body
	}

	if startup := read(); bytes.Contains(startup, []byte("executionId")) {
		send('E', "SFATAL\x00VFATAL\x00C42704\x00Munrecognized configuration parameter \"executionId\"\x00\x00")
		return
	}
	send('R', "\x00\x00\x00\x00")
	send('Z', "I")
	kind := make([]byte, 1)
	for {
		if _, err := io.ReadFull(c, kind); err != nil {
			return
		}
		if query := read(); kind[0] == 'Q' && bytes.Contains(query, []byte("version()")) {
			// One text column "version" (type oid 25) and one row.
			send('T', "\x00\x01version\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x19\xff\xff\xff\xff\xff\xff\x00\x00")
			send('D', "\x00\x01\x00\x00\x00\x0ePostgreSQL oas")
			send('C', "SELECT 1\x00")
			send('Z', "I")
		} else if kind[0] == 'Q' {
			send('I', "")
			send('Z', "I")
		}
	}
}

func TestExecute_PostgresExecuteQuery(t *testing.T) {
	addr := serveTCP(t, postgresStandIn)
	dir := t.TempDir()
	setupLoopbackEnv(t, dir)
	stageSigned(t, dir, "pgsql-version-detect.yaml")
	if _, ok := scan(t, dir, addr)["Postgresql Version - Detect"]; !ok {
		t.Error("no finding from ExecuteQuery")
	}
}
