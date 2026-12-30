package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
)

var (
	fakeBin     string
	fakeDir     string
	fakeBinOnce sync.Once
)

// TestMain removes the compiled fake once every test has run.
func TestMain(m *testing.M) {
	code := m.Run()
	if fakeDir != "" {
		_ = os.RemoveAll(fakeDir)
	}
	os.Exit(code)
}

// buildFake compiles the fake httpx once per test run (os.MkdirTemp, not
// t.TempDir, so the binary outlives the first test) and points the adapter at it.
func buildFake(t *testing.T) {
	t.Helper()
	fakeBinOnce.Do(func() {
		var err error
		fakeDir, err = os.MkdirTemp("", "fake-httpx-*")
		if err != nil {
			t.Fatalf("create temp dir: %v", err)
		}
		fakeBin = filepath.Join(fakeDir, "fake-httpx")
		if out, err := exec.Command("go", "build", "-o", fakeBin, "./testdata/fake-httpx").CombinedOutput(); err != nil {
			t.Fatalf("build fake-httpx: %v\n%s", err, out)
		}
	})
	t.Setenv("HTTPX_BIN", fakeBin)
}

func runCtx(t *testing.T, ctx context.Context, mode string) ([]connector.Finding, error) {
	t.Helper()
	buildFake(t)
	forwarderListen = "127.0.0.1:0"
	t.Cleanup(func() { forwarderListen = "127.0.0.1:5353" })
	t.Setenv("FAKE_MODE", mode)
	out := make(chan connector.Finding, 64)
	err := Adapter{}.Execute(ctx, map[string]any{"target": "example.com:443"}, out)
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

func TestExecute_OneFindingWithVerbatimData(t *testing.T) {
	fs, err := run(t, "default")
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Fatalf("want 1 finding, got %d", len(fs))
	}
	f := fs[0]
	if err := f.Validate(); err != nil {
		t.Fatalf("invalid finding: %v", err)
	}
	if f.Name != "https://example.com:443" || f.MatchedAt != f.Name || f.Host != "example.com" || f.IP != "93.184.216.34" || f.Severity != "info" {
		t.Errorf("envelope = %+v", f)
	}
	// Data is the httpx line as printed: the core maps its snake_case keys to columns.
	var m map[string]any
	if err := json.Unmarshal([]byte(f.Data), &m); err != nil {
		t.Fatal(err)
	}
	if m["status_code"] != float64(200) || m["title"] != "Example Domain" || m["failed"] != false {
		t.Errorf("data not verbatim: %s", f.Data)
	}
	if strings.Contains(f.Data, "\n") {
		t.Error("Data must be the single line")
	}
}

func TestExecute_NoOutputIsSuccess(t *testing.T) {
	fs, err := run(t, "empty")
	if err != nil || len(fs) != 0 {
		t.Fatalf("want 0 findings and nil error, got %d, %v", len(fs), err)
	}
}

func TestExecute_OneFindingPerLine(t *testing.T) {
	fs, err := run(t, "multi")
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 2 || fs[0].Name != "https://example.com:443" || fs[1].Name != "https://example.com:443/login" {
		t.Fatalf("findings = %+v", fs)
	}
	if fs[1].IP != "93.184.216.34" {
		t.Errorf("IP must fall back to a[0], got %q", fs[1].IP)
	}
}

// httpx -probe prints failed probes; the core marks the service from them, so
// they must reach it.
func TestExecute_FailedProbeIsEmitted(t *testing.T) {
	fs, err := run(t, "failed")
	if err != nil || len(fs) != 1 {
		t.Fatalf("want 1 finding, got %d, %v", len(fs), err)
	}
	if !strings.Contains(fs[0].Data, `"failed":true`) || fs[0].Validate() != nil {
		t.Errorf("failed probe finding = %+v", fs[0])
	}
}

func TestExecute_FailedProbeWithoutURLFallsBackToInput(t *testing.T) {
	fs, err := run(t, "nourl")
	if err != nil || len(fs) != 1 {
		t.Fatalf("want 1 finding, got %d, %v", len(fs), err)
	}
	if fs[0].Name != "example.com:8443" || fs[0].Host != "example.com" || fs[0].Validate() != nil {
		t.Errorf("finding = %+v", fs[0])
	}
}

func TestExecute_ArgvMatchesBuiltIn(t *testing.T) {
	argsFile := filepath.Join(t.TempDir(), "args.json")
	t.Setenv("FAKE_HTTPX_ARGS_FILE", argsFile)
	t.Setenv("ALL_PROXY", "socks5h://u:p%2Bq@proxy:1080")
	if _, err := run(t, "default"); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"-duc", "-u", "example.com:443",
		"-status-code", "-favicon", "-asn", "-title", "-web-server", "-irr", "-tech-detect",
		"-ip", "-cname", "-location", "-tls-grab", "-cdn", "-probe", "-json",
		"-follow-redirects", "-timeout", "10", "-threads", "100", "-silent",
		"-rstr", "4194304", "-r",
	}
	got := readArgs(t, argsFile)
	n := len(want)
	// The resolver is the bound forwarder (port 0 here, 5353 in production).
	if len(got) != n+3 || !slices.Equal(got[:n], want) || !strings.HasPrefix(got[n], "127.0.0.1:") ||
		got[n+1] != "-http-proxy" || got[n+2] != "socks5://u:p+q@proxy:1080" {
		t.Errorf("argv = %v", got)
	}
}

func TestExecute_OmitsProxyWhenUnset(t *testing.T) {
	argsFile := filepath.Join(t.TempDir(), "args.json")
	t.Setenv("FAKE_HTTPX_ARGS_FILE", argsFile)
	t.Setenv("ALL_PROXY", "")
	if _, err := run(t, "default"); err != nil {
		t.Fatal(err)
	}
	if got := readArgs(t, argsFile); slices.Contains(got, "-http-proxy") {
		t.Errorf("-http-proxy must be omitted, got %v", got)
	}
}

func TestExecute_ToolFailureIsRetryable(t *testing.T) {
	_, err := run(t, "fail")
	if err == nil || !strings.Contains(err.Error(), "retryable:") || !strings.Contains(err.Error(), "httpx: boom") || !strings.Contains(err.Error(), "exited 2") {
		t.Fatalf("err = %v", err)
	}
}

func TestExecute_GarbageOutputIsError(t *testing.T) {
	fs, err := run(t, "garbage")
	if err == nil || !strings.Contains(err.Error(), "unreadable output line") || len(fs) != 0 {
		t.Fatalf("want unreadable-line error and no findings, got %d, %v", len(fs), err)
	}
}

func TestExecute_OversizedLineIsCappedAndStaysValidJSON(t *testing.T) {
	fs, err := run(t, "huge")
	if err != nil || len(fs) != 1 {
		t.Fatalf("want 1 finding, got %d, %v", len(fs), err)
	}
	f := fs[0]
	if len(f.Data) > maxDataBytes || f.Validate() != nil {
		t.Fatalf("data %d bytes (cap %d), validate: %v", len(f.Data), maxDataBytes, f.Validate())
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(f.Data), &m); err != nil {
		t.Fatal(err)
	}
	body, _ := m["body"].(string)
	if len(body) == 0 || len(body) > maxFieldBytes || !utf8.ValidString(body) {
		t.Errorf("body not truncated to a valid prefix: %d bytes", len(body))
	}
	// Integers above 2^53 (not exact as float64) survive the re-encode.
	if !strings.Contains(f.Data, `"content_length":12345678901234567`) || m["status_code"] != float64(200) {
		t.Errorf("other fields must survive: %.200s", f.Data)
	}
}

func TestCapData_DropsBulkFieldsWhenTruncationIsNotEnough(t *testing.T) {
	// Four 128 KiB fields fit exactly one cap each but not together.
	chunk := strings.Repeat("a", maxFieldBytes)
	line, _ := json.Marshal(map[string]any{"url": "u", "body": chunk, "raw_header": chunk, "request": chunk, "response": chunk, "title": strings.Repeat("t", 10)})
	got := capData(line)
	if len(got) > maxDataBytes || !json.Valid([]byte(got)) {
		t.Fatalf("len %d valid %v", len(got), json.Valid([]byte(got)))
	}
}

func TestCapData_OversizedHeaderFallsBackToMinimalObject(t *testing.T) {
	hdr := map[string]any{}
	for i := 0; i < 20; i++ {
		hdr[string(rune('a'+i))] = strings.Repeat("h", 100<<10) // 2 MiB of headers
	}
	line, _ := json.Marshal(map[string]any{
		"url": "https://example.com", "input": "example.com:443", "host": "example.com", "port": "443",
		"status_code": 200, "failed": false, "title": "T", "scheme": "https", "a": []string{"1.2.3.4"},
		"header": hdr, "body": "b",
	})
	got := capData(line)
	if len(got) > maxDataBytes {
		t.Fatalf("len %d over cap", len(got))
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(got), &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["header"]; ok {
		t.Error("header must be dropped")
	}
	if m["url"] != "https://example.com" || m["status_code"] != float64(200) || m["title"] != "T" {
		t.Errorf("minimal fields lost: %s", got)
	}
}

func TestCapData_SmallLineIsVerbatim(t *testing.T) {
	line := `{"b":1,  "a":"x"}`
	if got := capData([]byte(line)); got != line {
		t.Errorf("got %q", got)
	}
}

func TestExecute_CancelKillsHungHttpx(t *testing.T) {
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
	ok := []string{"example.com:443", "example.com", "203.0.113.10:8080", "https://example.com:8443"}
	for _, v := range ok {
		if err := (Adapter{}).Validate(context.Background(), map[string]any{"target": v}); err != nil {
			t.Errorf("%q rejected: %v", v, err)
		}
	}
	bad := []string{
		"", "10.0.0.0/24", "*.example.com", "a.com,b.com", "example.com:80-90",
		// SingleHost only looks at the part before / ? #, but httpx -u splits the
		// raw value on commas: these must not smuggle a second host through.
		"example.com/x,evil.com", "example.com?a,10.0.0.5:8080", "example.com evil.com",
		"example.com\tevil.com", "example.com\nevil.com", "example.com\x00", "example.com/x\u2028evil.com",
	}
	for _, v := range bad {
		if err := (Adapter{}).Validate(context.Background(), map[string]any{"target": v}); err == nil {
			t.Errorf("%q must be rejected", v)
		}
	}
}

// httpx must never be pointed at the HTTP forward proxy (synthetic 502/403
// answers would be recorded as the target's response), nor run unproxied.
func TestExecute_HTTPProxyIsNotUsed(t *testing.T) {
	argsFile := filepath.Join(t.TempDir(), "args.json")
	t.Setenv("FAKE_HTTPX_ARGS_FILE", argsFile)
	t.Setenv("HTTP_PROXY", "http://u:p@proxy:3128")
	t.Setenv("ALL_PROXY", "")
	if _, err := run(t, "default"); err != nil {
		t.Fatal(err)
	}
	if got := readArgs(t, argsFile); slices.Contains(got, "-http-proxy") {
		t.Errorf("HTTP_PROXY must not feed -http-proxy, got %v", got)
	}
}

func TestExecute_NonSocksAllProxyIsError(t *testing.T) {
	for _, v := range []string{"http://u:p@proxy:3128", "socks5h://u:p@host:bad port"} {
		t.Setenv("ALL_PROXY", v)
		fs, err := run(t, "default")
		if err == nil || !strings.Contains(err.Error(), "ALL_PROXY") || len(fs) != 0 {
			t.Errorf("%q: want ALL_PROXY error, got %d, %v", v, len(fs), err)
		}
	}
}

func TestExecute_ConnectorVariablesStayOutOfHttpx(t *testing.T) {
	envFile := filepath.Join(t.TempDir(), "env.json")
	t.Setenv("FAKE_HTTPX_ENV_FILE", envFile)
	t.Setenv("ALL_PROXY", "")
	t.Setenv("WORKER_TOKEN", "tok")
	t.Setenv("OASM_CONFIG", "{}")
	if _, err := run(t, "default"); err != nil {
		t.Fatal(err)
	}
	env := readArgs(t, envFile)
	for _, kv := range env {
		if strings.HasPrefix(kv, "WORKER_") || strings.HasPrefix(kv, "OASM_") {
			t.Errorf("httpx inherited %s", kv)
		}
	}
	if !slices.ContainsFunc(env, func(kv string) bool { return strings.HasPrefix(kv, "PATH=") }) {
		t.Error("PATH must stay")
	}
}
