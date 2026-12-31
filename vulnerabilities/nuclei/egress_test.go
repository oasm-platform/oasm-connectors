package main

import (
	"bufio"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
	"github.com/miekg/dns"
	"github.com/oasm-platform/oasm-connectors/sdk/connector"
	"github.com/projectdiscovery/fastdialer/fastdialer"
)

// The scan target resolves to scanIP, where nothing listens: the stand-in
// servers are on 127.0.0.1 and only the proxy maps one onto the other. A
// connection that bypasses the proxy is refused.
const (
	scanHost = "scan.oasm.test"
	scanIP   = "127.0.0.2"
	// redirectHost is where the target redirects to.
	redirectHost = "www.oasm.test"
)

// socksStandIn is a SOCKS5 proxy with username/password that counts CONNECTs.
type socksStandIn struct {
	addr  string
	stop  func() // refuses new connections from here on
	mu    sync.Mutex
	dials map[string]int
}

func newSOCKSStandIn(t *testing.T, user, pass string) *socksStandIn {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &socksStandIn{addr: ln.Addr().String(), stop: func() { _ = ln.Close() }, dials: map[string]int{}}
	serveOn(t, ln, func(c net.Conn) { s.serve(c, user, pass) })
	return s
}

func (s *socksStandIn) serve(c net.Conn, user, pass string) {
	b := make([]byte, 512)
	read := func(n int) []byte {
		if _, err := io.ReadFull(c, b[:n]); err != nil {
			return make([]byte, n)
		}
		return b[:n]
	}
	if h := read(2); h[0] != 5 {
		return
	} else if !slices.Contains(read(int(h[1])), 2) {
		_, _ = c.Write([]byte{5, 0xFF})
		return
	}
	_, _ = c.Write([]byte{5, 2})
	u := string(read(int(read(2)[1])))
	p := string(read(int(read(1)[0])))
	if u != user || p != pass {
		_, _ = c.Write([]byte{1, 1})
		return
	}
	_, _ = c.Write([]byte{1, 0})

	var host string
	switch h := read(4); h[3] {
	case 1:
		host = net.IP(read(4)).String()
	case 3:
		host = string(read(int(read(1)[0])))
	default:
		return
	}
	port := strconv.Itoa(int(binary.BigEndian.Uint16(read(2))))
	s.mu.Lock()
	s.dials[port]++
	s.mu.Unlock()

	// Like the worker it refuses internal addresses, its own included.
	if host != scanHost && host != redirectHost && host != scanIP {
		_, _ = c.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	up, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	go func() { _, _ = io.Copy(up, c); _ = up.(*net.TCPConn).CloseWrite() }()
	_, _ = io.Copy(c, up)
}

func (s *socksStandIn) dialed(port string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dials[port]
}

// serveTCP serves handle on a free 127.0.0.1 port and returns its address.
func serveTCP(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveOn(t, ln, handle)
	return ln.Addr().String()
}

func serveOn(t *testing.T, ln net.Listener, handle func(net.Conn)) {
	t.Cleanup(func() { ln.Close() })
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

func portOf(t *testing.T, addr string) string {
	t.Helper()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return port
}

// dnsStandIn answers over TCP only, as the resolvers behind a SOCKS proxy do.
func dnsStandIn(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{Listener: ln, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetReply(q)
		if q.Question[0].Name == scanHost+"." {
			switch q.Question[0].Qtype {
			case dns.TypeA:
				rr, _ := dns.NewRR(scanHost + ". 60 IN A " + scanIP)
				m.Answer = append(m.Answer, rr)
			case dns.TypeTXT:
				rr, _ := dns.NewRR(scanHost + `. 60 IN TXT "oasm-dns-marker"`)
				m.Answer = append(m.Answer, rr)
			}
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return ln.Addr().String()
}

// useSOCKS points the adapter at a fresh SOCKS stand-in and DNS stand-in, as
// the worker does for a container on the internal network.
func useSOCKS(t *testing.T) (proxy *socksStandIn, dnsPort string) {
	t.Helper()
	// Keep the machine's own resolvers out of the test.
	fastdialer.DefaultOptions.ResolversFile = false
	resetDNSForwarder := func() {
		dnsForwarder.Lock()
		dnsForwarder.addr = ""
		dnsForwarder.Unlock()
	}
	resetDNSForwarder()
	t.Cleanup(func() {
		fastdialer.DefaultOptions.ResolversFile = true
		resetDNSForwarder()
	})

	proxy = newSOCKSStandIn(t, "oasm", "s3cret+tok")
	dnsPort = portOf(t, dnsStandIn(t))
	t.Setenv("ALL_PROXY", "socks5h://oasm:s3cret%2Btok@"+proxy.addr)
	t.Setenv("OASM_DNS_RESOLVERS", scanIP+":"+dnsPort)
	return proxy, dnsPort
}

// stageSigned copies a template of the baked collection into dir: nuclei runs
// javascript templates only when they are signed.
func stageSigned(t *testing.T, dir, name string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	writeTemplate(t, dir, name, string(data))
}

// scan runs the templates in dir against target and returns findings by name.
func scan(t *testing.T, dir, target string) map[string]connector.Finding {
	t.Helper()
	t.Setenv("NUCLEI_TEMPLATE_DIR", dir)
	ch := make(chan connector.Finding, 64)
	err := (&NucleiAdapter{}).Execute(context.Background(), map[string]any{"target": target}, ch)
	close(ch)
	if err != nil {
		t.Errorf("Execute: %v", err)
	}
	found := map[string]connector.Finding{}
	for f := range ch {
		found[f.Name] = f
	}
	return found
}

// Every protocol must reach its target through the worker's SOCKS proxy, on
// the first execution and on a warm-pool reuse of the same process.
func TestExecute_AllProtocolsThroughSOCKS(t *testing.T) {
	echo := func(reply string) func(net.Conn) {
		return func(c net.Conn) {
			if _, err := c.Read(make([]byte, 64)); err == nil {
				_, _ = io.WriteString(c, reply)
			}
		}
	}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "oasm-http-marker") }))
	defer plain.Close()
	// Not httptest's TLS server: that one answers plain http with a 400, which
	// makes the probe settle for http.
	unused := httptest.NewTLSServer(nil)
	defer unused.Close()
	https := serveTCP(t, func(c net.Conn) {
		tc := tls.Server(c, &tls.Config{Certificates: unused.TLS.Certificates})
		if _, err := http.ReadRequest(bufio.NewReader(tc)); err == nil {
			_, _ = io.WriteString(tc, "HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\noasm-http-marker")
		}
	})
	socket := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, _, err := ws.UpgradeHTTP(r, w)
		if err != nil {
			return
		}
		defer conn.Close()
		if _, _, err := wsutil.ReadClientData(conn); err == nil {
			_ = wsutil.WriteServerText(conn, []byte("oasm-ws-marker"))
		}
	}))
	defer socket.Close()

	ports := map[string]string{
		"https":      portOf(t, https),
		"http":       portOf(t, plain.Listener.Addr().String()),
		"rawhttp":    portOf(t, plain.Listener.Addr().String()),
		"tcp":        portOf(t, serveTCP(t, echo("oasm-tcp-marker"))),
		"javascript": portOf(t, serveTCP(t, echo("Active Internet connections"))),
		"websocket":  portOf(t, socket.Listener.Addr().String()),
	}
	ports["ssl"] = ports["https"]

	bodies := map[string]string{
		"https": `http:
  - method: GET
    path: ["{{BaseURL}}"]
    matchers: [{type: word, words: ["oasm-http-marker"]}]`,
		"http": `http:
  - method: GET
    path: ["http://{{Host}}:PORT/"]
    matchers: [{type: word, words: ["oasm-http-marker"]}]`,
		"rawhttp": `http:
  - raw:
      - |+
        GET / HTTP/1.1
        Host: {{Host}}:PORT
        Connection: close

    unsafe: true
    host-redirects: false
    matchers: [{type: word, words: ["oasm-http-marker"]}]`,
		"tcp": `tcp:
  - host: ["{{Host}}:PORT"]
    inputs: [{data: "hello"}]
    matchers: [{type: word, words: ["oasm-tcp-marker"]}]`,
		"ssl": `ssl:
  - address: "{{Host}}:PORT"
    matchers: [{type: dsl, dsl: ["contains(tls_version, 'tls')"]}]`,
		"dns": `dns:
  - name: "{{FQDN}}"
    type: TXT
    matchers: [{type: word, words: ["oasm-dns-marker"]}]`,
		"websocket": `websocket:
  - address: "{{Scheme}}://{{Hostname}}"
    inputs: [{data: "hello"}]
    matchers: [{type: word, part: response, words: ["oasm-ws-marker"]}]`,
	}
	dir := t.TempDir()
	setupLoopbackEnv(t, dir)
	proxy, dnsPort := useSOCKS(t)
	ports["dns"] = dnsPort
	// Templates that need a target of their own get their own directory.
	jsDir, wsDir, rawDir := t.TempDir(), t.TempDir(), t.TempDir()
	stageSigned(t, jsDir, "netstat-service-expose.yaml")
	own := map[string]string{"websocket": wsDir, "rawhttp": rawDir}
	for name, body := range bodies {
		writeTemplate(t, cmp.Or(own[name], dir), name+".yaml", fmt.Sprintf("id: egress-%s\ninfo: {name: %s, author: oasm-test, severity: info}\n%s\n",
			name, name, strings.ReplaceAll(body, "PORT", ports[name])))
	}

	for _, run := range []string{"first execution", "reused process"} {
		t.Run(run, func(t *testing.T) {
			before := map[string]int{}
			for name, port := range ports {
				before[name] = proxy.dialed(port)
			}
			found := scan(t, dir, scanHost+":"+ports["https"])
			// javascript templates take the target's port, and nuclei runs
			// websocket ones only for a ws:// target.
			found["javascript"] = scan(t, jsDir, scanHost+":"+ports["javascript"])["Netstat Service - Expose"]
			found["websocket"] = scan(t, wsDir, "ws://"+scanHost+":"+ports["websocket"])["websocket"]
			found["rawhttp"] = scan(t, rawDir, scanHost+":"+ports["rawhttp"])["rawhttp"]
			for name := range ports {
				f := found[name]
				if f.Name == "" {
					t.Errorf("%s: no finding", name)
					continue
				}
				if proxy.dialed(ports[name]) == before[name] {
					t.Errorf("%s: target not reached through the proxy", name)
				}
				if f.IP != "" && f.IP != scanIP {
					t.Errorf("%s: IP = %q, want the target's %s or none", name, f.IP, scanIP)
				}
			}
			if f := found["tcp"]; f.IP != scanIP {
				t.Errorf("tcp: IP = %q, want %s", f.IP, scanIP)
			}
			if f := found["https"]; !strings.HasPrefix(f.MatchedAt, "https://") {
				t.Errorf("https: MatchedAt = %q, want the probed https scheme", f.MatchedAt)
			}
		})
	}
}

func TestEgressProxy(t *testing.T) {
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		t.Setenv(k, "")
	}
	t.Setenv("HTTP_PROXY", "http://tok@worker:26277")
	for _, tc := range []struct {
		name, all, want string
		socks, wantErr  bool
	}{
		{name: "socks5h is rewritten", all: "socks5h://oasm:a%2Bb@worker:26277", want: "socks5://oasm:a+b@worker:26277", socks: true},
		{name: "socks5 is kept", all: "socks5://worker:26277", want: "socks5://worker:26277", socks: true},
		{name: "falls back to the http proxy", want: "http://tok@worker:26277"},
		{name: "other schemes are refused", all: "ftp://oasm:s3cret@worker:1", wantErr: true},
		{name: "malformed is refused", all: "socks5h://oasm:s3cret@worker:bad port", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ALL_PROXY", tc.all)
			got, socks, err := egressProxy()
			if (err != nil) != tc.wantErr || got != tc.want || socks != tc.socks {
				t.Fatalf("got %q, %v, %v", got, socks, err)
			}
			if err != nil && strings.Contains(err.Error(), "s3cret") {
				t.Fatalf("unexpected detail in %v", err)
			}
		})
	}
}

// nuclei says nothing when it cannot resolve the target: the templates that
// need the address are skipped, which must not look like a clean scan.
func TestExecute_DNSOutageBehindSOCKS(t *testing.T) {
	silent := func(t *testing.T) string {
		return scanIP + ":" + portOf(t, serveTCP(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) }))
	}
	for name, tc := range map[string]struct {
		resolvers func(t *testing.T, good string) string
		wantErr   bool
	}{
		"first resolver silent": {func(t *testing.T, good string) string { return silent(t) + "," + good }, false},
		"no resolver answers":   {func(t *testing.T, _ string) string { return silent(t) }, true},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.NotFoundHandler())
			defer srv.Close()
			dir := t.TempDir()
			setupLoopbackEnv(t, dir)
			useSOCKS(t)
			t.Setenv("OASM_DNS_RESOLVERS", tc.resolvers(t, os.Getenv("OASM_DNS_RESOLVERS")))
			port := portOf(t, srv.Listener.Addr().String())
			writeTemplate(t, dir, "ssl.yaml", fmt.Sprintf(`id: outage-ssl
info: {name: ssl, author: t, severity: info}
ssl:
  - address: "{{Host}}:%s"
    matchers: [{type: dsl, dsl: ["contains(tls_version, 'tls')"]}]
`, port))
			out := make(chan connector.Finding, 64)
			err := (&NucleiAdapter{}).Execute(context.Background(), map[string]any{"target": scanHost + ":" + port}, out)
			if tc.wantErr {
				if err == nil || !strings.HasPrefix(err.Error(), "retryable: nuclei: no DNS resolver answered") {
					t.Fatalf("want the no-resolver error, got %v", err)
				}
			} else if err != nil || len(out) != 1 {
				t.Fatalf("want 1 finding, got %d, %v", len(out), err)
			}
		})
	}
}

// The TLS server name must follow a redirect to another host.
func TestExecute_RedirectToAnotherHTTPSHost(t *testing.T) {
	cert := httptest.NewTLSServer(nil)
	defer cert.Close()
	var sniB atomic.Value
	sniB.Store("")
	serveTLS := func(want, reply string, rec *atomic.Value) string {
		return serveTCP(t, func(c net.Conn) {
			tc := tls.Server(c, &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
				if rec != nil {
					rec.Store(h.ServerName)
				}
				if h.ServerName != want {
					return nil, fmt.Errorf("unrecognized name %q", h.ServerName)
				}
				return &cert.TLS.Certificates[0], nil
			}})
			if _, err := http.ReadRequest(bufio.NewReader(tc)); err == nil {
				_, _ = io.WriteString(tc, reply)
			}
		})
	}
	b := portOf(t, serveTLS(redirectHost, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\noasm-final", &sniB))
	a := portOf(t, serveTLS("scan.oasm.test", "HTTP/1.1 302 Found\r\nLocation: https://www.oasm.test:"+b+"/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", nil))
	dir := t.TempDir()
	setupLoopbackEnv(t, dir)
	useSOCKS(t)
	writeTemplate(t, dir, "r.yaml", `id: redir
info: {name: redir, author: x, severity: info}
http:
  - method: GET
    path: ["{{BaseURL}}"]
    redirects: true
    max-redirects: 3
    matchers: [{type: word, words: ["oasm-final"]}]
`)
	if f := scan(t, dir, "https://scan.oasm.test:"+a); len(f) != 1 {
		t.Errorf("redirect target not reached, it saw the server name %q", sniB.Load())
	}
}

// The proxy refuses the target; a listener on the target's real address counts
// connections that arrive without the proxy.
func TestExecute_RefusedTargetIsNotDialedDirectly(t *testing.T) {
	const env = "DISABLE_ZTLS_FALLBACK" // read once, when the process starts
	if os.Getenv(env) == "" {
		if image, err := os.ReadFile("Dockerfile"); err != nil || !strings.Contains(string(image), "ENV "+env+"=true") {
			t.Fatalf("the image does not set %s (%v)", env, err)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
		cmd.Env = append(os.Environ(), env+"=true")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	ln, err := net.Listen("tcp", scanIP+":0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var direct atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			direct.Add(1)
			c.Close()
		}
	}()
	port := portOf(t, ln.Addr().String())
	dir := t.TempDir()
	setupLoopbackEnv(t, dir)
	proxy, _ := useSOCKS(t) // dials 127.0.0.1:port, nothing there: replies "refused"
	writeTemplate(t, dir, "n.yaml", `id: n
info: {name: n, author: x, severity: info}
tcp:
  - host: ["{{Host}}:`+port+`"]
    inputs: [{data: "hello"}]
    matchers: [{type: word, words: ["x"]}]
`)
	scan(t, dir, scanHost)
	if proxy.dialed(port) == 0 {
		t.Error("the proxy was not asked")
	}
	if direct.Load() > 0 {
		t.Errorf("%d connection(s) reached the target around the proxy that refused it", direct.Load())
	}
}

// An IP target needs no DNS, so only the proxy itself tells that it was lost.
func TestExecute_ProxyLostPartWayIsRetryable(t *testing.T) {
	var proxy *socksStandIn
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { proxy.stop() }))
	defer srv.Close()
	dir := t.TempDir()
	setupLoopbackEnv(t, dir)
	proxy, _ = useSOCKS(t)
	writeTemplate(t, dir, "h.yaml", `id: h
info: {name: h, author: t, severity: info}
http:
  - method: GET
    path: ["{{BaseURL}}"]
    matchers: [{type: status, status: [200]}]
`)
	target := "http://" + scanIP + ":" + portOf(t, srv.Listener.Addr().String())
	err := (&NucleiAdapter{}).Execute(context.Background(), map[string]any{"target": target}, make(chan connector.Finding, 64))
	if err == nil || !strings.HasPrefix(err.Error(), "retryable: nuclei: worker proxy") {
		t.Fatalf("want the lost proxy, got %v", err)
	}
}

func TestTargetIPOfAnAddress(t *testing.T) {
	d, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for _, ip := range []string{"192.0.2.1", "2001:db8::1"} {
		if got := targetIP(d, ip); got != ip {
			t.Errorf("targetIP(%s) = %q", ip, got)
		}
	}
}

// A proxy that accepts connections but refuses the session carries nothing:
// nuclei would skip every template without a word.
func TestExecute_ProxyThatRefusesTheSessionIsRetryable(t *testing.T) {
	proxy := newSOCKSStandIn(t, "oasm", "tok")
	notSOCKS := httptest.NewServer(http.NotFoundHandler())
	defer notSOCKS.Close()
	for name, raw := range map[string]string{
		"wrong password": "socks5h://oasm:s3cret@" + proxy.addr,
		"no credentials": "socks5h://" + proxy.addr,
		"not SOCKS":      "socks5h://oasm:s3cret@" + notSOCKS.Listener.Addr().String(),
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			setupLoopbackEnv(t, dir)
			t.Setenv("ALL_PROXY", raw)
			writeTemplate(t, dir, "h.yaml", `id: h
info: {name: h, author: t, severity: info}
http:
  - method: GET
    path: ["{{BaseURL}}"]
    matchers: [{type: status, status: [200]}]
`)
			err := (&NucleiAdapter{}).Execute(context.Background(), map[string]any{"target": "http://" + scanIP + ":1"}, make(chan connector.Finding, 64))
			if err == nil || !strings.HasPrefix(err.Error(), "retryable: nuclei: worker proxy") {
				t.Fatalf("want the refused session, got %v", err)
			}
			if strings.Contains(err.Error(), "s3cret") {
				t.Errorf("the error holds the password: %v", err)
			}
		})
	}
}

// fastdialer stops waiting for a dial through the proxy but does not end it, so
// a proxy that never answers would hold a goroutine and a socket for each.
func TestSOCKSDialEndsWhenTheProxyDoesNotAnswer(t *testing.T) {
	defer func(d time.Duration) { fastdialer.DefaultOptions.DialerTimeout = d }(fastdialer.DefaultOptions.DialerTimeout)
	fastdialer.DefaultOptions.DialerTimeout = 200 * time.Millisecond

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	closed := make(chan struct{})
	go func() {
		for first := true; ; first = false {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if first { // socksDialer's own check
					_, _ = io.ReadFull(c, make([]byte, 3))
					_, _ = c.Write([]byte{5, 0})
					return
				}
				_, _ = io.Copy(io.Discard, c) // silent until the client hangs up
				close(closed)
			}()
		}
	}()

	dialer, _, err := socksDialer(context.Background(), "socks5://"+ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		if c, err := dialer.Dial("tcp", "192.0.2.1:80"); err == nil {
			_ = c.Close()
		}
	}()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the dial still holds its connection")
	}
}
