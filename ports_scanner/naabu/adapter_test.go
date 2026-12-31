package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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

// TestMain removes the compiled fake once every test has run.
func TestMain(m *testing.M) {
	_ = os.Unsetenv("ALL_PROXY") // hermetic: Execute contacts the proxy it names
	code := m.Run()
	if fakeDir != "" {
		_ = os.RemoveAll(fakeDir)
	}
	os.Exit(code)
}

// buildFake compiles the fake naabu once per test run (os.MkdirTemp, not
// t.TempDir, so the binary outlives the first test) and points the adapter at it.
func buildFake(t *testing.T) {
	t.Helper()
	fakeBinOnce.Do(func() {
		var err error
		fakeDir, err = os.MkdirTemp("", "fake-naabu-*")
		if err != nil {
			t.Fatalf("create temp dir: %v", err)
		}
		fakeBin = filepath.Join(fakeDir, "fake-naabu")
		if out, err := exec.Command("go", "build", "-o", fakeBin, "./testdata/fake-naabu").CombinedOutput(); err != nil {
			t.Fatalf("build fake-naabu: %v\n%s", err, out)
		}
	})
	t.Setenv("NAABU_BIN", fakeBin)
}

func runCtx(t *testing.T, ctx context.Context, mode string) ([]connector.Finding, error) {
	t.Helper()
	return runTargetCtx(t, ctx, "example.com", mode)
}

func runTargetCtx(t *testing.T, ctx context.Context, target, mode string) ([]connector.Finding, error) {
	t.Helper()
	buildFake(t)
	forwarderListen = "127.0.0.1:0"
	t.Cleanup(func() { forwarderListen = "127.0.0.1:5353" })
	t.Setenv("FAKE_MODE", mode)
	out := make(chan connector.Finding, 64)
	err := Adapter{}.Execute(ctx, map[string]any{"target": target}, out)
	close(out)
	var fs []connector.Finding
	for f := range out {
		fs = append(fs, f)
	}
	return fs, err
}

func run(t *testing.T, mode string) ([]connector.Finding, error) {
	t.Helper()
	return runCtx(t, context.Background(), mode)
}

func readArgs(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var a []string
	if err := json.Unmarshal(raw, &a); err != nil {
		t.Fatal(err)
	}
	return a
}

// argsOf runs the adapter against the fake and returns the argv it was given.
func argsOf(t *testing.T) []string {
	t.Helper()
	argsFile := filepath.Join(t.TempDir(), "args.json")
	t.Setenv("FAKE_NAABU_ARGS_FILE", argsFile)
	if _, err := run(t, "default"); err != nil {
		t.Fatal(err)
	}
	return readArgs(t, argsFile)
}

func flagValue(args []string, flag string) (string, bool) {
	i := slices.Index(args, flag)
	if i < 0 || i+1 >= len(args) {
		return "", false
	}
	return args[i+1], true
}

func TestExecute_FindingPerOpenPort(t *testing.T) {
	fs, err := run(t, "default")
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 2 {
		t.Fatalf("want 2 findings, got %d", len(fs))
	}
	f := fs[0]
	if err := f.Validate(); err != nil {
		t.Fatalf("invalid finding: %v", err)
	}
	if f.Name != "open tcp/443" || f.Severity != "info" || f.Host != "example.com" || f.IP != "93.184.216.34" || f.MatchedAt != "example.com:443" {
		t.Errorf("finding = %+v", f)
	}
	// The worker splits Ports entries on "/" into proto, number (findingTCPPorts).
	if !slices.Equal(f.Ports, []string{"tcp/443"}) || !slices.Equal(fs[1].Ports, []string{"tcp/80"}) {
		t.Errorf("ports = %v, %v", f.Ports, fs[1].Ports)
	}
	proto, num, ok := strings.Cut(f.Ports[0], "/")
	if _, err := strconv.Atoi(num); !ok || proto != "tcp" || err != nil {
		t.Errorf("port %q not parseable as proto/number", f.Ports[0])
	}
}

func TestExecute_NoOpenPortIsSuccess(t *testing.T) {
	t.Setenv("ALL_PROXY", "")
	fs, err := run(t, "empty")
	if err != nil || len(fs) != 0 {
		t.Fatalf("want 0 findings and nil error, got %d, %v", len(fs), err)
	}
}

// fakeDNS is a DNS-over-TCP upstream (what the forwarder speaks) answering
// every query with rcode.
func fakeDNS(t *testing.T, rcode byte) string {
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
			go func() {
				defer c.Close()
				var l [2]byte
				if _, err := io.ReadFull(c, l[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := io.ReadFull(c, q); err != nil || len(q) < 12 {
					return
				}
				q[2], q[3] = 0x81, 0x80|rcode // QR, RD, RA + rcode
				binary.BigEndian.PutUint16(l[:], uint16(len(q)))
				_, _ = c.Write(append(l[:], q...))
			}()
		}
	}()
	return ln.Addr().String()
}

// naabu exits non-zero when the host has no address; the core treated that as
// "nothing to scan" -- but only when the name really does not exist.
func TestExecute_UnresolvableHostIsEmptyResult(t *testing.T) {
	t.Setenv("ALL_PROXY", "")
	t.Setenv("OASM_DNS_RESOLVERS", fakeDNS(t, 3)) // NXDOMAIN
	fs, err := run(t, "unresolvable")
	if err != nil || len(fs) != 0 {
		t.Fatalf("want 0 findings and nil error, got %d, %v", len(fs), err)
	}
}

// The same naabu message is printed when DNS is down; that must not look like
// a host without open ports.
func TestExecute_DNSOutageIsError(t *testing.T) {
	t.Setenv("ALL_PROXY", "")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	_ = ln.Close() // nothing listens: the forwarder answers SERVFAIL
	t.Setenv("OASM_DNS_RESOLVERS", dead)
	fs, err := run(t, "unresolvable")
	if err == nil || !strings.Contains(err.Error(), "retryable:") || !strings.Contains(err.Error(), "DNS resolution unavailable") || len(fs) != 0 {
		t.Fatalf("want retryable DNS error, got %d, %v", len(fs), err)
	}
}

func TestExecute_ArgvConnectScanJSONAndForwarder(t *testing.T) {
	t.Setenv("ALL_PROXY", "")
	got := argsOf(t)
	for _, want := range [][2]string{{"-host", "example.com"}, {"-s", "c"}, {"-top-ports", "100"}} {
		if v, ok := flagValue(got, want[0]); !ok || v != want[1] {
			t.Errorf("%s = %q, argv %v", want[0], v, got)
		}
	}
	if !slices.Contains(got, "-json") || !slices.Contains(got, "-nc") || !slices.Contains(got, "-duc") {
		t.Errorf("-json, -nc and -duc required: %v", got)
	}
	if slices.Contains(got, "-silent") {
		t.Errorf("-silent hides the warning about lost probes: %v", got)
	}
	// The resolver is the bound forwarder (port 0 here, 5353 in production).
	if v, ok := flagValue(got, "-r"); !ok || !strings.HasPrefix(v, "127.0.0.1:") {
		t.Errorf("-r = %q", v)
	}
	if slices.Contains(got, "-p") || slices.Contains(got, "-proxy") || slices.Contains(got, "-proxy-auth") {
		t.Errorf("unexpected flags: %v", got)
	}
}

func TestExecute_ProxySplitFromAllProxy(t *testing.T) {
	proxy := fakeSOCKS(t, "oasm", "tok+secret")
	t.Setenv("ALL_PROXY", "socks5h://oasm:tok%2Bsecret@"+proxy)
	got := argsOf(t)
	if v, _ := flagValue(got, "-proxy"); v != proxy {
		t.Errorf("-proxy = %q, argv %v", v, got)
	}
	if v, _ := flagValue(got, "-proxy-auth"); v != "oasm:tok+secret" {
		t.Errorf("-proxy-auth = %q, argv %v", v, got)
	}
}

func TestExecute_PortsReplaceTopPorts(t *testing.T) {
	t.Setenv("OASM_CONFIG", `{"ports":"22,80,8000-8100","topPorts":"1000"}`)
	got := argsOf(t)
	if v, _ := flagValue(got, "-p"); v != "22,80,8000-8100" {
		t.Errorf("-p = %q, argv %v", v, got)
	}
	if slices.Contains(got, "-top-ports") {
		t.Errorf("-top-ports must be omitted when ports is set: %v", got)
	}
}

func TestExecute_TopPortsFromConfig(t *testing.T) {
	t.Setenv("OASM_CONFIG", `{"topPorts":"full"}`)
	if v, _ := flagValue(argsOf(t), "-top-ports"); v != "full" {
		t.Errorf("-top-ports = %q", v)
	}
}

func TestExecute_ToolFailureIsRetryable(t *testing.T) {
	_, err := run(t, "fail")
	if err == nil || !strings.Contains(err.Error(), "retryable:") || !strings.Contains(err.Error(), "naabu: boom") || !strings.Contains(err.Error(), "exited 2") {
		t.Fatalf("err = %v", err)
	}
}

// naabu's banner is not part of the error.
func TestExecute_FailureStartsAtFirstLogLine(t *testing.T) {
	_, err := run(t, "fail")
	if err == nil || strings.Contains(err.Error(), "projectdiscovery.io") || !strings.Contains(err.Error(), "[INF] Running") {
		t.Fatalf("err = %v", err)
	}
}

// naabu exits 0 although probes failed for lack of local ports; it only warns.
func TestExecute_LostProbesAreRetryable(t *testing.T) {
	fs, err := run(t, "loss")
	if err == nil || !strings.HasPrefix(err.Error(), "retryable: naabu: ") || !strings.Contains(err.Error(), "ran out of") || len(fs) != 1 {
		t.Fatalf("want 1 finding and a retryable error, got %d, %v", len(fs), err)
	}
}

func TestExecute_GarbageOutputIsError(t *testing.T) {
	fs, err := run(t, "garbage")
	if err == nil || !strings.Contains(err.Error(), "unreadable output line") || len(fs) != 0 {
		t.Fatalf("want unreadable-line error and no findings, got %d, %v", len(fs), err)
	}
}

func TestExecute_CancelKillsHungNaabu(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := runCtx(t, ctx, "hang")
		done <- err
	}()
	time.Sleep(500 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err == nil || ctx.Err() == nil {
			t.Fatalf("want cancellation error, got %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("Execute did not return after cancel")
	}
}

func TestValidate(t *testing.T) {
	for _, v := range []string{"example.com", "203.0.113.10", "https://example.com"} {
		if err := (Adapter{}).Validate(context.Background(), map[string]any{"target": v}); err != nil {
			t.Errorf("%q rejected: %v", v, err)
		}
	}
	for _, v := range []string{"", "10.0.0.0/24", "*.example.com", "a.com,b.com"} {
		if err := (Adapter{}).Validate(context.Background(), map[string]any{"target": v}); err == nil {
			t.Errorf("%q must be rejected", v)
		}
	}
}

func TestValidate_Config(t *testing.T) {
	in := map[string]any{"target": "example.com"}
	for cfg, ok := range map[string]bool{
		`{}`:                          true,
		`{"topPorts":"1000"}`:         true,
		`{"ports":"22,80,1-1024"}`:    true,
		`{"topPorts":"50"}`:           false,
		`{"ports":"80;rm -rf"}`:       false,
		`{"ports":"-iL /etc/passwd"}`: false,
		`{"ports":"65535"}`:           true,
		`{"ports":"80-80"}`:           true,
		`{"ports":"99999"}`:           false,
		`{"ports":"0"}`:               false,
		`{"ports":"100-1"}`:           false,
		`{"ports":"22,0-80"}`:         false,
		`{"ports":"1-65536"}`:         false,
		`{"ports":"080"}`:             true,
	} {
		t.Setenv("OASM_CONFIG", cfg)
		err := (Adapter{}).Validate(context.Background(), in)
		if (err == nil) != ok {
			t.Errorf("config %s: err = %v, want ok=%v", cfg, err, ok)
		}
	}
}

// SingleHost keeps IPv6 literals bracketed; naabu -host rejects the brackets.
func TestBuildArgs_IPv6HostUnbracketed(t *testing.T) {
	args, err := buildArgs("[2001:db8::1]", "127.0.0.1:5353", &naabuConfig{}, "")
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := flagValue(args, "-host"); v != "2001:db8::1" {
		t.Errorf("-host = %q, argv %v", v, args)
	}
}

func TestNoTargetOutcome_IPLiteralIsError(t *testing.T) {
	for _, tgt := range []string{"203.0.113.10", "[2001:db8::1]"} {
		if err := noTargetOutcome(context.Background(), tgt, "127.0.0.1:1"); err == nil {
			t.Errorf("%s: want error", tgt)
		}
	}
}

// A proxy that cannot be parsed must fail the run, not silently scan direct.
func TestExecute_UnparsableAllProxyIsError(t *testing.T) {
	t.Setenv("ALL_PROXY", "socks5h://u:p@host:bad port")
	fs, err := run(t, "default")
	if err == nil || !strings.Contains(err.Error(), "ALL_PROXY") || len(fs) != 0 {
		t.Fatalf("want ALL_PROXY error, got %d, %v", len(fs), err)
	}
}

// closedAddr returns a loopback address with nothing listening on it.
func closedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// fakeSOCKS is a SOCKS5 proxy that accepts only user:pass (username/password
// method). Any other client is told no method is acceptable.
func fakeSOCKS(t *testing.T, user, pass string) string {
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
			go func() {
				defer c.Close()
				var h [2]byte
				if _, err := io.ReadFull(c, h[:]); err != nil {
					return
				}
				methods := make([]byte, h[1])
				if _, err := io.ReadFull(c, methods); err != nil {
					return
				}
				if !slices.Contains(methods, 0x02) {
					_, _ = c.Write([]byte{0x05, 0xff})
					return
				}
				if _, err := c.Write([]byte{0x05, 0x02}); err != nil {
					return
				}
				var v [2]byte
				if _, err := io.ReadFull(c, v[:]); err != nil {
					return
				}
				u := make([]byte, v[1])
				if _, err := io.ReadFull(c, u); err != nil {
					return
				}
				var pl [1]byte
				if _, err := io.ReadFull(c, pl[:]); err != nil {
					return
				}
				p := make([]byte, pl[0])
				if _, err := io.ReadFull(c, p); err != nil {
					return
				}
				status := byte(0x00)
				if string(u) != user || string(p) != pass {
					status = 0x01
				}
				_, _ = c.Write([]byte{0x01, status})
			}()
		}
	}()
	return ln.Addr().String()
}

// naabu exits 0 with no output when the SOCKS5 proxy is down, so an IP target
// (which never needs DNS through the proxy) must not look like a clean empty scan.
func TestExecute_ProxyDownAfterEmptyRunIsRetryable(t *testing.T) {
	t.Setenv("ALL_PROXY", "socks5h://oasm:tok@"+closedAddr(t))
	fs, err := runTargetCtx(t, context.Background(), "203.0.113.10", "empty")
	if err == nil || !strings.Contains(err.Error(), "retryable:") || len(fs) != 0 {
		t.Fatalf("want retryable proxy error and no findings, got %d, %v", len(fs), err)
	}
}

// A proxy that answers but refuses the credentials must not pass as a clean scan.
func TestExecute_ProxyRefusesCredentialsIsError(t *testing.T) {
	t.Setenv("ALL_PROXY", "socks5h://oasm:wrong@"+fakeSOCKS(t, "oasm", "tok"))
	fs, err := runTargetCtx(t, context.Background(), "203.0.113.10", "empty")
	if err == nil || !strings.Contains(err.Error(), "refused the credentials") || len(fs) != 0 {
		t.Fatalf("want credential error and no findings, got %d, %v", len(fs), err)
	}
	if strings.Contains(err.Error(), "wrong") {
		t.Errorf("error leaks the password: %v", err)
	}
}

// A working proxy with no open ports is a genuine empty result.
func TestExecute_WorkingProxyNoOpenPortIsSuccess(t *testing.T) {
	t.Setenv("ALL_PROXY", "socks5h://oasm:tok@"+fakeSOCKS(t, "oasm", "tok"))
	fs, err := runTargetCtx(t, context.Background(), "203.0.113.10", "empty")
	if err != nil || len(fs) != 0 {
		t.Fatalf("want 0 findings and nil error, got %d, %v", len(fs), err)
	}
}

// A proxy lost part way leaves the ports not reached yet looking closed: the
// ports found before stay valid, but the run is not complete.
func TestExecute_ProxyDownAfterFindingsIsRetryable(t *testing.T) {
	t.Setenv("ALL_PROXY", "socks5h://oasm:tok@"+closedAddr(t))
	fs, err := runTargetCtx(t, context.Background(), "203.0.113.10", "default")
	if err == nil || !strings.HasPrefix(err.Error(), "retryable:") || len(fs) != 2 {
		t.Fatalf("want 2 findings and a retryable proxy error, got %d, %v", len(fs), err)
	}
}

// naabu also offers "no authentication", so a proxy that picks it although the
// URL has credentials did carry the scan.
func TestExecute_ProxyWithoutAuthenticationIsSuccess(t *testing.T) {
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
			b := make([]byte, 257)
			n, _ := c.Read(b)
			reply := byte(0xff)
			if n > 2 && slices.Contains(b[2:n], 0x00) {
				reply = 0x00
			}
			_, _ = c.Write([]byte{0x05, reply})
			_ = c.Close()
		}
	}()
	t.Setenv("ALL_PROXY", "socks5h://oasm:tok@"+ln.Addr().String())
	if fs, err := runTargetCtx(t, context.Background(), "203.0.113.10", "empty"); err != nil || len(fs) != 0 {
		t.Fatalf("want 0 findings and nil error, got %d, %v", len(fs), err)
	}
}
