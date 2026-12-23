// it-helper is the session integration test's stand-in for everything around
// the connector. Built static, it is bind-mounted into containers of the
// connector image itself, so the test needs no other image:
//
//	it-helper socks <listen> <user> <pass>   SOCKS5 egress (user/pass), logs CONNECTs
//	it-helper http <listen>                  the target page
//	it-helper mcp <endpoint> <token> <url>   MCP client: 401 check, initialize,
//	                                         browser_navigate, browser_snapshot
//	it-helper environ                        obscura's argv and environment, and
//	                                         whether PID 1's environment is readable
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fail("usage: it-helper socks|http|mcp|environ ...")
	}
	switch os.Args[1] {
	case "socks":
		socks(os.Args[2], os.Args[3], os.Args[4])
	case "http":
		page(os.Args[2])
	case "mcp":
		mcp(os.Args[2], os.Args[3], os.Args[4])
	case "environ":
		environ()
	default:
		fail("unknown mode " + os.Args[1])
	}
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "it-helper:", msg)
	os.Exit(1)
}

func page(listen string) {
	fail(http.ListenAndServe(listen, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><html><head><title>OASM IT target</title></head><body><h1>hello from the target</h1><a href="/next">next page</a></body></html>`)
	})).Error())
}

func socks(listen, user, pass string) {
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		fail(err.Error())
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			fail(err.Error())
		}
		go serveSocks(c, user, pass)
	}
}

// serveSocks is RFC 1928/1929 CONNECT with username/password only.
func serveSocks(c net.Conn, user, pass string) {
	defer c.Close()
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil || !bytes.Contains(methods, []byte{2}) {
		_, _ = c.Write([]byte{5, 0xff})
		return
	}
	_, _ = c.Write([]byte{5, 2})
	var ver [2]byte
	if _, err := io.ReadFull(c, ver[:]); err != nil {
		return
	}
	u := make([]byte, ver[1])
	_, _ = io.ReadFull(c, u)
	var pl [1]byte
	_, _ = io.ReadFull(c, pl[:])
	p := make([]byte, pl[0])
	_, _ = io.ReadFull(c, p)
	if string(u) != user || string(p) != pass {
		fmt.Println("AUTH-FAIL")
		_, _ = c.Write([]byte{1, 1})
		return
	}
	_, _ = c.Write([]byte{1, 0})
	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[1] != 1 {
		return
	}
	var host string
	switch req[3] {
	case 1:
		ip := make(net.IP, 4)
		_, _ = io.ReadFull(c, ip)
		host = ip.String()
	case 4:
		ip := make(net.IP, 16)
		_, _ = io.ReadFull(c, ip)
		host = ip.String()
	case 3:
		var n [1]byte
		_, _ = io.ReadFull(c, n[:])
		name := make([]byte, n[0])
		_, _ = io.ReadFull(c, name)
		host = string(name)
	default:
		return
	}
	var port [2]byte
	_, _ = io.ReadFull(c, port[:])
	dest := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port[:]))))
	fmt.Println("CONNECT", dest)
	up, err := net.DialTimeout("tcp", dest, 5*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
	_, _ = io.Copy(c, up)
}

type mcpResult struct {
	Unauthorized int             `json:"unauthorized"`
	Initialize   json.RawMessage `json:"initialize"`
	Navigate     json.RawMessage `json:"navigate"`
	Snapshot     json.RawMessage `json:"snapshot"`
}

func mcp(endpoint, token, target string) {
	var res mcpResult
	initReq := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"oasm-it","version":"0"}}}`
	// obscura needs a moment to listen; the worker polls the same way.
	deadline := time.Now().Add(20 * time.Second)
	for {
		status, body, err := post(endpoint, "", initReq)
		if err == nil {
			res.Unauthorized = status
			_, body, err = post(endpoint, token, initReq)
			if err == nil {
				res.Initialize = body
				break
			}
		}
		if time.Now().After(deadline) {
			fail(fmt.Sprintf("initialize: %v (%s)", err, body))
		}
		time.Sleep(200 * time.Millisecond)
	}
	_, _, _ = post(endpoint, token, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	call := func(id int, name string, args map[string]any) json.RawMessage {
		raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": map[string]any{"name": name, "arguments": args}})
		_, body, err := post(endpoint, token, string(raw))
		if err != nil {
			fail(name + ": " + err.Error())
		}
		return body
	}
	res.Navigate = call(2, "browser_navigate", map[string]any{"url": target})
	res.Snapshot = call(3, "browser_snapshot", map[string]any{})
	out, _ := json.Marshal(res)
	fmt.Println(string(out))
}

func post(endpoint, token, body string) (int, json.RawMessage, error) {
	req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := (&http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil}}).Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if token != "" && resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		return resp.StatusCode, raw, fmt.Errorf("status %d", resp.StatusCode)
	}
	if len(bytes.TrimSpace(raw)) == 0 || !json.Valid(raw) {
		raw, _ = json.Marshal(string(raw))
	}
	return resp.StatusCode, raw, nil
}

type environResult struct {
	PID     int      `json:"pid"`
	Argv    []string `json:"argv"`
	Environ []string `json:"environ"`
	PID1Err string   `json:"pid1Err"`
	Procs   []string `json:"procs"`
}

// environ reads obscura's /proc entries as obscura's own uid could.
func environ() {
	var res environResult
	paths, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil || len(raw) == 0 {
			continue
		}
		argv := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
		res.Procs = append(res.Procs, strings.Join(argv, " "))
		if argv[0] == "/obscura" && len(argv) > 1 && argv[1] == "mcp" {
			res.PID, _ = strconv.Atoi(filepath.Base(filepath.Dir(p)))
			res.Argv = argv
			env, err := os.ReadFile(filepath.Join(filepath.Dir(p), "environ"))
			if err != nil {
				fail("read obscura environ: " + err.Error())
			}
			res.Environ = strings.Split(strings.TrimRight(string(env), "\x00"), "\x00")
		}
	}
	if _, err := os.ReadFile("/proc/1/environ"); err != nil {
		res.PID1Err = err.Error()
	}
	out, _ := json.Marshal(res)
	fmt.Println(string(out))
}
