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

// oracleRefuse is the listener's refusal, with VSNNUM=0 as Oracle 23c sends it.
func oracleRefuse(info string) func(net.Conn) {
	return func(c net.Conn) {
		if _, err := c.Read(make([]byte, 1024)); err == nil {
			body := binary.BigEndian.AppendUint16([]byte{0x22, 0}, uint16(len(info)))
			packet := binary.BigEndian.AppendUint16(nil, uint16(8+len(body)+len(info)))
			packet = append(append(packet, 0, 0, 4, 0, 0, 0), body...)
			_, _ = io.WriteString(c, string(packet)+info)
		}
	}
}

func TestExecute_OracleDetect(t *testing.T) {
	notOracle := serveTCP(t, func(c net.Conn) { _, _ = io.WriteString(c, "SSH-2.0-OpenSSH_9.9\r\n") })
	dir := t.TempDir()
	setupLoopbackEnv(t, dir)
	stageSigned(t, dir, "oracle-detect.yaml")
	if found := scan(t, dir, notOracle); len(found) != 0 {
		t.Errorf("findings for another service: %v", found)
	}
	for name, info := range map[string]string{
		"12.1.0.2":      "(DESCRIPTION=(TMP=)(VSNNUM=202375680)(ERR=1189)(ERROR_STACK=(ERROR=(CODE=1189)(EMFI=4))))",
		"19.0.0.0":      "(DESCRIPTION=(TMP=)(VSNNUM=318767104)(ERR=12514)(ERROR_STACK=(ERROR=(CODE=12514)(EMFI=4))))",
		"version 0":     "(DESCRIPTION=(TMP=)(VSNNUM=0)(ERR=12514)(ERROR_STACK=(ERROR=(CODE=12514)(EMFI=4))))",
		"no error code": "(DESCRIPTION=(TMP=)(VSNNUM=202375680))",
	} {
		t.Run(name, func(t *testing.T) {
			if _, ok := scan(t, dir, serveTCP(t, oracleRefuse(info)))["Oracle - Detection"]; !ok {
				t.Error("no finding from IsOracle")
			}
		})
	}
}
