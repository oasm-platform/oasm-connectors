package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"image/jpeg"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
)

var (
	fakeBin     string
	fakeDir     string
	fakeBinOnce sync.Once
)

func TestMain(m *testing.M) {
	code := m.Run()
	if fakeDir != "" {
		_ = os.RemoveAll(fakeDir)
	}
	os.Exit(code)
}

// buildFake compiles the fake obscura once per test run and points the
// adapter at it.
func buildFake(t *testing.T) {
	t.Helper()
	fakeBinOnce.Do(func() {
		var err error
		fakeDir, err = os.MkdirTemp("", "fake-obscura-*")
		if err != nil {
			t.Fatalf("create temp dir: %v", err)
		}
		fakeBin = filepath.Join(fakeDir, "fake-obscura")
		if out, err := exec.Command("go", "build", "-o", fakeBin, "./testdata/fake-obscura").CombinedOutput(); err != nil {
			t.Fatalf("build fake-obscura: %v\n%s", err, out)
		}
	})
	t.Setenv("OBSCURA_BIN", fakeBin)
	passFakeEnv(t)
}

// passFakeEnv lets the fake's own switches through buildEnv's allowlist.
func passFakeEnv(t *testing.T) {
	t.Helper()
	prev := passEnv
	passEnv = append(append([]string{}, prev...), "FAKE_MODE", "FAKE_ARGS_FILE", "FAKE_ENV_FILE", "FAKE_SPAWN_CHILD")
	t.Cleanup(func() { passEnv = prev })
}

func execute(t *testing.T, target, mode string) ([]connector.Finding, error) {
	t.Helper()
	buildFake(t)
	t.Setenv("FAKE_MODE", mode)
	out := make(chan connector.Finding, 4)
	err := Adapter{}.Execute(context.Background(), map[string]any{"target": target}, out)
	close(out)
	var fs []connector.Finding
	for f := range out {
		fs = append(fs, f)
	}
	return fs, err
}

// payloadOf returns the single finding's data as core's ScreenshotPayload.
func payloadOf(t *testing.T, fs []connector.Finding) map[string]string {
	t.Helper()
	if len(fs) != 1 {
		t.Fatalf("want 1 finding, got %d", len(fs))
	}
	if err := fs[0].Validate(); err != nil {
		t.Fatalf("invalid finding: %v", err)
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(fs[0].Data), &m); err != nil {
		t.Fatalf("data %q: %v", fs[0].Data, err)
	}
	if len(m) != 2 {
		t.Fatalf("payload keys = %v, want exactly screenshot and url", m)
	}
	if _, ok := m["screenshot"]; !ok {
		t.Fatalf("payload has no screenshot key: %v", m)
	}
	return m
}

// The manifest declares a `browser` capability for the catalogue only; the
// platform has no job path for it, so a job of that category must fail loudly
// instead of silently taking a screenshot.
func TestRejectsNonScreenshotCategory(t *testing.T) {
	inputs := map[string]any{"target": "https://example.com"}
	for _, category := range []string{"", "screenshot"} {
		ctx := connector.WithCategory(context.Background(), category)
		if err := (Adapter{}).Validate(ctx, inputs); err != nil {
			t.Errorf("Validate(category %q) = %v, want ok", category, err)
		}
	}
	ctx := connector.WithCategory(context.Background(), "browser")
	err := (Adapter{}).Validate(ctx, inputs)
	if err == nil || !strings.Contains(err.Error(), `category "browser"`) {
		t.Fatalf("Validate(browser) err = %v, want a category error", err)
	}
	if strings.HasPrefix(err.Error(), "retryable") {
		t.Errorf("category error must not be retryable: %v", err)
	}
	if err := (Adapter{}).Execute(ctx, inputs, make(chan connector.Finding, 1)); err == nil {
		t.Fatal("Execute(browser) = nil, want a category error")
	}
}

func TestValidateTarget(t *testing.T) {
	for _, tc := range []struct {
		in string
		ok bool
	}{
		{"http://a.com", true},
		{"https://a.com:8443", true},
		{"https://203.0.113.10/login?x=1", true},
		{"  https://a.com  ", true},
		{"ftp://a.com", false},
		{"a.com", false},
		{"//a.com", false},
		{"http://", false},
		{"http://a b", false},
		{"http://a.com,b.com", false},
		{"http://a.com\nhttp://b.com", false},
		{"http://a.com/\x00", false},
		{"", false},
	} {
		err := Adapter{}.Validate(context.Background(), map[string]any{"target": tc.in})
		if (err == nil) != tc.ok {
			t.Errorf("Validate(%q) err = %v, want ok=%v", tc.in, err, tc.ok)
		}
		if err != nil && strings.HasPrefix(err.Error(), "retryable:") {
			t.Errorf("Validate(%q) must not be retryable: %v", tc.in, err)
		}
	}
	if err := (Adapter{}).Validate(context.Background(), map[string]any{"target": []string{"http://a.com"}}); err == nil {
		t.Error("a list target must be rejected")
	}
}

func TestUpstreamProxy(t *testing.T) {
	up, err := upstreamProxy("socks5://oasm:s3cret-token@egress:26277")
	if err != nil {
		t.Fatal(err)
	}
	if up.Scheme != "socks5h" || up.Host != "egress:26277" || up.User.Username() != "oasm" {
		t.Errorf("upstream = %v", up)
	}
	if pw, _ := up.User.Password(); pw != "s3cret-token" {
		t.Errorf("password not kept: %q", pw)
	}
	if up, err := upstreamProxy(""); err != nil || up != nil {
		t.Errorf("no ALL_PROXY: got %v, %v; want direct", up, err)
	}
	for _, bad := range []string{"http://oasm:tok@egress:3128", "egress:26277", "socks5://"} {
		if _, err := upstreamProxy(bad); err == nil || strings.HasPrefix(err.Error(), "retryable:") {
			t.Errorf("upstreamProxy(%q) err = %v, want a config error", bad, err)
		}
	}

}

func TestBuildArgs(t *testing.T) {
	args := buildArgs("/tmp/x/ready.json", "127.0.0.1:4000")
	want := []string{"serve", "--host", "127.0.0.1", "--port", "0", "--ready-file", "/tmp/x/ready.json", "--font-dir", "/fonts", "--quiet", "--allow-private-network", "--proxy", "socks5h://127.0.0.1:4000"}
	if strings.Join(args, " ") != strings.Join(want, " ") {
		t.Errorf("args = %q\nwant   %q", args, want)
	}
	// Without the egress proxy obscura connects directly, so its own SSRF
	// guard must stay on.
	got := strings.Join(buildArgs("/r.json", ""), " ")
	for _, f := range []string{"--proxy", "--allow-private-network"} {
		if strings.Contains(got, f) {
			t.Errorf("no relay must mean no %s: %q", f, got)
		}
	}
}

func TestBuildEnv_Allowlist(t *testing.T) {
	base := []string{
		"PATH=/bin", "HOME=/home/nonroot", "XDG_CACHE_HOME=/tmp/c", "TZ=UTC", "LANG=C.UTF-8", "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt",
		"ALL_PROXY=socks5h://oasm:s3cret-tok@e:1", "all_proxy=x", "HTTP_PROXY=y", "https_proxy=z", "NO_PROXY=n", "OBSCURA_PROXY=socks5h://oasm:s3cret-tok@e:1",
		"WORKER_TOKEN=s3cret-tok", "WORKER_GRPC_ADDR=w:1", "WORKER_GRPC_HOST=w", "WORKER_GRPC_PORT=1", "EXECUTION_ID=e1",
		"OASM_CONFIG={}", "OASM_DNS_RESOLVERS=1.1.1.1:53",
		"OBSCURA_CDP_TOKEN=stale", "OBSCURA_NAV_TIMEOUT_MS=1",
	}
	env := buildEnv(base, "cdp-token-0123456789abcdef0123456789")
	got := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		if _, dup := got[k]; dup {
			t.Errorf("duplicate %s in %q", k, env)
		}
		got[k] = v
	}
	want := map[string]string{
		"PATH": "/bin", "HOME": "/home/nonroot", "XDG_CACHE_HOME": "/tmp/c", "TZ": "UTC", "LANG": "C.UTF-8", "SSL_CERT_FILE": "/etc/ssl/certs/ca-certificates.crt",
		"OBSCURA_CDP_TOKEN": "cdp-token-0123456789abcdef0123456789", "OBSCURA_NAV_TIMEOUT_MS": "30000",
	}
	if len(got) != len(want) {
		t.Errorf("env = %q, want exactly %v", env, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	for k := range got {
		if strings.HasPrefix(k, "WORKER_") || k == "EXECUTION_ID" || strings.HasSuffix(strings.ToUpper(k), "_PROXY") || strings.HasPrefix(k, "OASM_") {
			t.Errorf("%s reaches obscura", k)
		}
	}
	if strings.Contains(strings.Join(env, "\n"), "s3cret-tok") {
		t.Errorf("the worker token reaches obscura: %q", env)
	}
	// Absent optional variables stay absent.
	if env := buildEnv([]string{"PATH=/bin"}, "t"); len(env) != 3 {
		t.Errorf("env = %q, want PATH and the two OBSCURA_ variables", env)
	}
}

func TestAdapter_JPEGPayload(t *testing.T) {
	t.Setenv("ALL_PROXY", "")
	args := filepath.Join(t.TempDir(), "args.json")
	t.Setenv("FAKE_ARGS_FILE", args)
	fs, err := execute(t, " https://a.com:8443/ ", "ok")
	if err != nil {
		t.Fatal(err)
	}
	f := fs[0]
	m := payloadOf(t, fs)
	if m["url"] != "https://a.com:8443/" || f.Name != m["url"] || f.MatchedAt != m["url"] || f.Host != "a.com" || f.Severity != "info" {
		t.Errorf("finding = %+v", f)
	}
	raw, err := base64.StdEncoding.DecodeString(m["screenshot"])
	if err != nil {
		t.Fatal(err)
	}
	img, err := jpeg.Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("screenshot is not a JPEG: %v", err)
	}
	if b := img.Bounds(); b.Dx() != 1920 || b.Dy() != 1080 {
		t.Errorf("size = %v, want 1920x1080", b)
	}
	var argv []string
	data, _ := os.ReadFile(args)
	_ = json.Unmarshal(data, &argv)
	if len(argv) == 0 || argv[0] != "serve" || strings.Contains(strings.Join(argv, " "), "a.com") {
		t.Errorf("argv = %q, want serve without the target (it goes over CDP)", argv)
	}
}

// Settling is best effort: a page whose settle script fails or times out is
// still captured as it is.
func TestAdapter_SettleFailureStillCaptures(t *testing.T) {
	t.Setenv("ALL_PROXY", "")
	fs, err := execute(t, "http://a.com", "settle-error")
	if err != nil {
		t.Fatal(err)
	}
	if m := payloadOf(t, fs); m["screenshot"] == "" {
		t.Error("want a screenshot after a failed settle")
	}
}

func TestAdapter_RenderTimeoutGivesEmptyPayload(t *testing.T) {
	t.Setenv("ALL_PROXY", "")
	for _, mode := range []string{"navtimeout", "navtimeout-after-commit", "noshot", "badshot", "notjpeg", "dns", "socks-warn-navtimeout"} {
		t.Run(mode, func(t *testing.T) {
			fs, err := execute(t, "http://a.com", mode)
			if err != nil {
				t.Fatalf("render failure must not be an error: %v", err)
			}
			if m := payloadOf(t, fs); m["screenshot"] != "" || m["url"] != "http://a.com" {
				t.Errorf("payload = %v, want empty screenshot", m)
			}
		})
	}

	// No reply at all, and a reply at commit that no load event follows.
	for _, mode := range []string{"hang", "never-loads"} {
		t.Run(mode, func(t *testing.T) {
			prev := navTimeout
			navTimeout = 300 * time.Millisecond
			t.Cleanup(func() { navTimeout = prev })
			start := time.Now()
			fs, err := execute(t, "http://a.com", mode)
			if err != nil {
				t.Fatalf("a page that never loads must not be an error: %v", err)
			}
			if el := time.Since(start); el > 5*time.Second {
				t.Errorf("took %s, the exec deadline was not enforced", el)
			}
			if m := payloadOf(t, fs); m["screenshot"] != "" {
				t.Errorf("payload = %v, want empty screenshot", m)
			}
		})
	}
}

// A browser that dies before the screenshot is taken (OOM-killed at the
// memory limit, typically) is neither the page's fault nor transient: a plain
// error that tells the operator what to change, and nothing emitted.
func TestAdapter_BrowserGoneIsAPlainError(t *testing.T) {
	t.Setenv("ALL_PROXY", "")
	for _, mode := range []string{"crash", "crash-load", "crash-settle", "crash-capture", "drop-capture"} {
		t.Run(mode, func(t *testing.T) {
			fs, err := execute(t, "http://a.com", mode)
			if err == nil {
				t.Fatal("want an error")
			}
			if strings.HasPrefix(err.Error(), "retryable:") {
				t.Errorf("err = %v, want a plain error", err)
			}
			want := "browser exited before the screenshot was taken (it may have run out of memory; raise the connector's memory limit)"
			if !strings.Contains(err.Error(), want) {
				t.Errorf("err = %v, want it to contain %q", err, want)
			}
			if len(fs) != 0 {
				t.Errorf("must emit nothing, got %+v", fs)
			}
		})
	}
}

// Without the egress proxy obscura's SSRF guard stays on and refuses private
// targets. That is an operator setup problem, not the page's: a plain error
// saying what to change, instead of a silent empty screenshot. Messages are
// obscura 0.3.0's, captured on the real binary.
func TestAdapter_PrivateTargetWithoutProxyIsAPlainError(t *testing.T) {
	t.Setenv("ALL_PROXY", "")
	for _, mode := range []string{"ssrf-ip", "ssrf-name", "ssrf-metadata", "ssrf-localhost"} {
		t.Run(mode, func(t *testing.T) {
			fs, err := execute(t, "http://a.com", mode)
			want := "private target refused without the egress proxy: run the worker with the egress proxy and list the range in WORKER_EGRESS_ALLOW"
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("err = %v, want %q", err, want)
			}
			if strings.HasPrefix(err.Error(), "retryable:") {
				t.Errorf("err = %v, want a plain error", err)
			}
			if len(fs) != 0 {
				t.Errorf("must emit nothing, got %+v", fs)
			}
		})
	}
}

func TestAdapter_ProxyFailureIsRetryable(t *testing.T) {
	t.Run("navigate error names the proxy", func(t *testing.T) {
		t.Setenv("ALL_PROXY", "")
		fs, err := execute(t, "http://a.com", "socks")
		if err == nil || !strings.HasPrefix(err.Error(), "retryable:") {
			t.Fatalf("err = %v, want retryable", err)
		}
		if len(fs) != 0 {
			t.Errorf("a proxy failure must emit nothing, got %+v", fs)
		}
	})

	t.Run("closed upstream port", func(t *testing.T) {
		closed := closedPort(t)
		t.Setenv("ALL_PROXY", "socks5h://oasm:s3cret-token@"+closed)
		t.Setenv("WORKER_TOKEN", "s3cret-token")
		t.Setenv("WORKER_GRPC_ADDR", "worker:26276")
		t.Setenv("EXECUTION_ID", "exec-1")
		args := filepath.Join(t.TempDir(), "args.json")
		t.Setenv("FAKE_ARGS_FILE", args)
		envFile := filepath.Join(t.TempDir(), "env.json")
		t.Setenv("FAKE_ENV_FILE", envFile)
		fs, err := execute(t, "http://a.com", "via-proxy")
		if err == nil || !strings.HasPrefix(err.Error(), "retryable:") {
			t.Fatalf("err = %v, want retryable", err)
		}
		if strings.Contains(err.Error(), "s3cret-token") {
			t.Errorf("error leaks the proxy credential: %v", err)
		}
		if len(fs) != 0 {
			t.Errorf("a proxy failure must emit nothing, got %+v", fs)
		}
		for _, f := range []string{args, envFile} {
			data, _ := os.ReadFile(f)
			if len(data) == 0 {
				t.Fatalf("%s not written", f)
			}
			if strings.Contains(string(data), "s3cret-token") {
				t.Errorf("obscura sees the proxy credential in %s: %s", filepath.Base(f), data)
			}
			for _, k := range []string{"WORKER_GRPC_ADDR", "EXECUTION_ID"} {
				if strings.Contains(string(data), k) {
					t.Errorf("obscura sees %s in %s", k, filepath.Base(f))
				}
			}
			if filepath.Base(f) == "args.json" && strings.Contains(string(data), "OBSCURA_CDP_TOKEN") {
				t.Errorf("the CDP token must not be in argv: %s", data)
			}
		}
	})

	t.Run("upstream refuses the target", func(t *testing.T) {
		up := startUpstream(t, "oasm", "s3cret-token", func(string) bool { return false })
		t.Setenv("ALL_PROXY", "socks5h://oasm:s3cret-token@"+up)
		for _, mode := range []string{"via-proxy", "via-proxy-quiet"} {
			_, err := execute(t, "http://denied.example", mode)
			if err == nil || !strings.HasPrefix(err.Error(), "retryable:") {
				t.Fatalf("%s: err = %v, want retryable", mode, err)
			}
		}
	})

	// The proxy sees the lowercase name obscura asks for; the record must
	// still match a target written in mixed case.
	t.Run("mixed-case target host", func(t *testing.T) {
		up := startUpstream(t, "oasm", "s3cret-token", func(string) bool { return false })
		t.Setenv("ALL_PROXY", "socks5h://oasm:s3cret-token@"+up)
		_, err := execute(t, "https://Example.COM/", "via-proxy-quiet")
		if err == nil || !strings.HasPrefix(err.Error(), "retryable:") {
			t.Fatalf("err = %v, want retryable", err)
		}
	})
}

// Once the main document came through the proxy, a later proxy refusal
// (another host's subresource, or a second connection to the same origin)
// followed by a navigation timeout is the page's failure, not the proxy's.
func TestAdapter_LaterProxyRefusalThenTimeoutGivesEmptyPayload(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer site.Close()
	target := strings.Replace(site.URL, "127.0.0.1", "localhost", 1)
	siteAddr := strings.TrimPrefix(target, "http://")

	cases := []struct {
		mode  string
		allow func(seen int, addr string) bool
	}{
		{"subresource-refused-navtimeout", func(_ int, addr string) bool { return addr == siteAddr }},
		{"same-origin-refused-navtimeout", func(seen int, addr string) bool { return addr == siteAddr && seen == 1 }},
	}
	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			var mu sync.Mutex
			seen := map[string]int{}
			up := startUpstream(t, "oasm", "s3cret-token", func(addr string) bool {
				mu.Lock()
				defer mu.Unlock()
				seen[addr]++
				return tc.allow(seen[addr], addr)
			})
			t.Setenv("ALL_PROXY", "socks5h://oasm:s3cret-token@"+up)
			fs, err := execute(t, target, tc.mode)
			if err != nil {
				t.Fatalf("render failure must not be an error: %v", err)
			}
			if m := payloadOf(t, fs); m["screenshot"] != "" || m["url"] != target {
				t.Errorf("payload = %v, want empty screenshot", m)
			}
			mu.Lock()
			defer mu.Unlock()
			if seen[siteAddr] == 0 {
				t.Fatalf("upstream never saw the main document: %v", seen)
			}
		})
	}
}

func TestAdapter_BrowserStartFailureIsRetryable(t *testing.T) {
	t.Setenv("ALL_PROXY", "")
	fs, err := execute(t, "http://a.com", "nostart")
	if err == nil || !strings.HasPrefix(err.Error(), "retryable:") {
		t.Fatalf("err = %v, want retryable", err)
	}
	if len(fs) != 0 {
		t.Errorf("a browser that never started must emit nothing, got %+v", fs)
	}
}

func TestAdapter_ThroughUpstreamProxy(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer site.Close()
	var mu sync.Mutex
	var seen []string
	up := startUpstream(t, "oasm", "s3cret-token", func(addr string) bool {
		mu.Lock()
		seen = append(seen, addr)
		mu.Unlock()
		return true
	})
	t.Setenv("ALL_PROXY", "socks5://oasm:s3cret-token@"+up)
	target := strings.Replace(site.URL, "127.0.0.1", "localhost", 1)
	fs, err := execute(t, target, "via-proxy")
	if err != nil {
		t.Fatal(err)
	}
	if m := payloadOf(t, fs); m["screenshot"] == "" {
		t.Error("want a screenshot through the proxy")
	}
	mu.Lock()
	defer mu.Unlock()
	// socks5h: the name reaches the upstream proxy unresolved.
	if len(seen) != 1 || !strings.HasPrefix(seen[0], "localhost:") {
		t.Errorf("upstream saw %q, want the unresolved name", seen)
	}
}

func TestAdapter_CancelledContext(t *testing.T) {
	buildFake(t)
	t.Setenv("ALL_PROXY", "")
	t.Setenv("FAKE_MODE", "hang")
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	out := make(chan connector.Finding, 1)
	err := Adapter{}.Execute(ctx, map[string]any{"target": "http://a.com"}, out)
	if err != context.Canceled {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if len(out) != 0 {
		t.Error("a cancelled run must emit nothing")
	}
}

func closedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// startUpstream runs a minimal username/password SOCKS5 server standing in
// for the worker egress proxy. allow decides each CONNECT; a refusal answers
// "host unreachable" like the worker does for a policy denial.
func startUpstream(t *testing.T, user, pass string, allow func(addr string) bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveUpstream(c, user, pass, allow)
		}
	}()
	return ln.Addr().String()
}

func serveUpstream(c net.Conn, user, pass string, allow func(string) bool) {
	defer c.Close()
	buf := make([]byte, 512)
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		return
	}
	if _, err := io.ReadFull(c, buf[:buf[1]]); err != nil {
		return
	}
	_, _ = c.Write([]byte{5, 2})
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		return
	}
	u := make([]byte, buf[1])
	_, _ = io.ReadFull(c, u)
	_, _ = io.ReadFull(c, buf[:1])
	p := make([]byte, buf[0])
	_, _ = io.ReadFull(c, p)
	if string(u) != user || string(p) != pass {
		_, _ = c.Write([]byte{1, 1})
		return
	}
	_, _ = c.Write([]byte{1, 0})
	if _, err := io.ReadFull(c, buf[:4]); err != nil {
		return
	}
	var host string
	switch buf[3] {
	case 1:
		_, _ = io.ReadFull(c, buf[:4])
		host = net.IP(buf[:4]).String()
	case 3:
		_, _ = io.ReadFull(c, buf[:1])
		h := make([]byte, buf[0])
		_, _ = io.ReadFull(c, h)
		host = string(h)
	default:
		return
	}
	_, _ = io.ReadFull(c, buf[:2])
	addr := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(buf[:2]))))
	if !allow(addr) {
		_, _ = c.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	dialHost := host
	if host == "localhost" {
		dialHost = "127.0.0.1"
	}
	_, port, _ := net.SplitHostPort(addr)
	t, err := net.Dial("tcp", net.JoinHostPort(dialHost, port))
	if err != nil {
		_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer t.Close()
	_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	go func() { _, _ = io.Copy(t, c) }()
	_, _ = io.Copy(c, t)
}
