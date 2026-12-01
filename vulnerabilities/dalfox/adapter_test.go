package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
)

var (
	fakeDalfoxPath string
	fakeOnce       sync.Once
)

// TestMain lets the fake dalfox's control variables through the adapter's
// environment allow-list; production dalfox never sees them.
func TestMain(m *testing.M) {
	childEnvKeys = append(childEnvKeys, "FAKE_MODE", "FAKE_ARGS_FILE", "FAKE_ENV_FILE", "FAKE_PAYLOAD_COPY")
	os.Exit(m.Run())
}

// ensureFakeDalfox builds the fake dalfox binary once per test run. Uses
// os.MkdirTemp (not t.TempDir) so the binary survives across tests.
func ensureFakeDalfox(t *testing.T) string {
	t.Helper()
	fakeOnce.Do(func() {
		dir, err := os.MkdirTemp("", "fake-dalfox-*")
		if err != nil {
			t.Fatalf("create temp dir: %v", err)
		}
		ext := ""
		if runtime.GOOS == "windows" {
			ext = ".exe"
		}
		fakeDalfoxPath = filepath.Join(dir, "fake-dalfox"+ext)
		cmd := exec.Command("go", "build", "-o", fakeDalfoxPath, "./testdata/fake-dalfox")
		cmd.Env = append(os.Environ(), "GOWORK=off")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build fake-dalfox: %v\n%s", err, out)
		}
	})
	if fakeDalfoxPath == "" {
		t.Fatal("fake-dalfox was not built")
	}
	return fakeDalfoxPath
}

type run struct {
	findings []connector.Finding
	err      error
	argv     []string
	env      map[string]string
	elapsed  time.Duration
}

// execute runs the adapter against the fake dalfox in FAKE_MODE=mode with the
// given config profile (raw JSON, "" for none).
func execute(t *testing.T, ctx context.Context, mode, target, config string) run {
	t.Helper()
	dir := t.TempDir()
	argsFile, envFile := filepath.Join(dir, "args.json"), filepath.Join(dir, "env.json")
	t.Setenv("DALFOX_BIN", ensureFakeDalfox(t))
	t.Setenv("FAKE_MODE", mode)
	t.Setenv("FAKE_ARGS_FILE", argsFile)
	t.Setenv("FAKE_ENV_FILE", envFile)
	t.Setenv("OASM_CONFIG", "")
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		t.Setenv(k, "")
	}
	if config != "" {
		ctx = connector.WithConfig(ctx, config)
	}

	out := make(chan connector.Finding, 1<<14)
	start := time.Now()
	err := DalfoxAdapter{}.Execute(ctx, map[string]any{"target": target}, out)
	r := run{err: err, elapsed: time.Since(start)}
	close(out)
	for f := range out {
		r.findings = append(r.findings, f)
	}
	if raw, rerr := os.ReadFile(argsFile); rerr == nil {
		_ = json.Unmarshal(raw, &r.argv)
	}
	if raw, rerr := os.ReadFile(envFile); rerr == nil {
		_ = json.Unmarshal(raw, &r.env)
	}
	return r
}

func requirePrefix(t *testing.T, err error, prefix string) {
	t.Helper()
	if err == nil || !strings.HasPrefix(err.Error(), prefix) {
		t.Fatalf("err = %v, want prefix %q", err, prefix)
	}
}

func TestExecuteStreamsFindingsFromVulnerableScan(t *testing.T) {
	r := execute(t, context.Background(), "vulnerable", "127.0.0.1:8081/?q=a", "")
	if r.err != nil {
		t.Fatalf("exit 1 with findings must succeed: %v", r.err)
	}
	if len(r.findings) != 4 {
		t.Fatalf("got %d findings, want 4", len(r.findings))
	}
	for _, f := range r.findings {
		if err := f.Validate(); err != nil {
			t.Fatalf("invalid finding %+v: %v", f, err)
		}
	}
	if r.argv[len(r.argv)-1] != "https://127.0.0.1:8081/?q=a" {
		t.Fatalf("target argv = %q", r.argv[len(r.argv)-1])
	}
}

func TestExecuteCleanScanReturnsNil(t *testing.T) {
	r := execute(t, context.Background(), "clean", "https://example.com/?q=a", "")
	if r.err != nil || len(r.findings) != 0 {
		t.Fatalf("clean: findings=%d err=%v", len(r.findings), r.err)
	}
}

func TestExecuteSkippedTargetIsRetryable(t *testing.T) {
	r := execute(t, context.Background(), "skipped", "https://example.com/?q=a", "")
	requirePrefix(t, r.err, "retryable: dalfox:")
	if !strings.Contains(r.err.Error(), "CONNECTION_FAILED") {
		t.Fatalf("err must name the target error code: %v", r.err)
	}
}

func TestExecuteIncompleteZeroFindingsIsRetryable(t *testing.T) {
	r := execute(t, context.Background(), "incomplete", "https://example.com/?q=a", "")
	requirePrefix(t, r.err, "retryable: dalfox: scan incomplete")
	for _, want := range []string{"SCAN_TIMEOUT", "failed_requests=41/120"} {
		if !strings.Contains(r.err.Error(), want) {
			t.Errorf("err lacks %q: %v", want, r.err)
		}
	}
}

// Exit 0 with "incomplete": true and nothing found is not a clean result.
func TestExecuteIncompleteExitZeroIsNotClean(t *testing.T) {
	r := execute(t, context.Background(), "incomplete-exit0", "https://example.com/?q=a", "")
	requirePrefix(t, r.err, "retryable: dalfox: scan incomplete")
}

func TestExecuteIncompleteWithFindingsKeepsThem(t *testing.T) {
	r := execute(t, context.Background(), "incomplete-with-findings", "https://example.com/?q=a", "")
	if r.err != nil || len(r.findings) != 1 {
		t.Fatalf("findings=%d err=%v", len(r.findings), r.err)
	}
}

func TestExecuteStartupErrorIsFatalWithRedactedStderr(t *testing.T) {
	r := execute(t, context.Background(), "startup-error", "https://example.com/?q=a", "")
	requirePrefix(t, r.err, "fatal: dalfox:")
	msg := r.err.Error()
	if !strings.Contains(msg, "invalid value") {
		t.Fatalf("err lacks stderr tail: %v", msg)
	}
	for _, secret := range []string{"SECRET1", "SECRET2", "SECRET3"} {
		if strings.Contains(msg, secret) {
			t.Errorf("err leaks %s: %v", secret, msg)
		}
	}
}

func TestExecuteNoReportOnStdoutIsRetryable(t *testing.T) {
	r := execute(t, context.Background(), "no-meta-exit0", "https://example.com/?q=a", "")
	requirePrefix(t, r.err, "retryable: dalfox:")
}

func TestExecuteSkipsMalformedLine(t *testing.T) {
	r := execute(t, context.Background(), "malformed-line", "https://example.com/?q=a", "")
	if r.err != nil || len(r.findings) != 1 {
		t.Fatalf("findings=%d err=%v", len(r.findings), r.err)
	}
}

func TestExecuteMalformedMetaWithoutFindingsIsRetryable(t *testing.T) {
	r := execute(t, context.Background(), "malformed-meta", "https://example.com/?q=a", "")
	requirePrefix(t, r.err, "retryable: dalfox:")
}

func TestExecuteCancelStopsProcessPromptly(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(300*time.Millisecond, cancel)
	r := execute(t, ctx, "hang", "https://example.com/?q=a", "")
	if !errors.Is(r.err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", r.err)
	}
	if r.elapsed > 15*time.Second {
		t.Fatalf("cancel took %v", r.elapsed)
	}
}

func TestExecuteMaxFindingsCapStopsScan(t *testing.T) {
	r := execute(t, context.Background(), "many", "https://example.com/?q=a", `{"maxFindings":25}`)
	if r.err != nil {
		t.Fatalf("capped run must succeed: %v", r.err)
	}
	if len(r.findings) != 25 {
		t.Fatalf("got %d findings, want 25", len(r.findings))
	}
	if r.elapsed > 15*time.Second {
		t.Fatalf("cap did not stop the scan promptly: %v", r.elapsed)
	}
}

// A dalfox that ignores SIGINT and keeps writing after the cap must still be
// stopped: the kill after waitDelay closes the pipe the adapter drains.
func TestExecuteCapStopsProcessThatIgnoresInterrupt(t *testing.T) {
	prev := waitDelay
	waitDelay = time.Second
	t.Cleanup(func() { waitDelay = prev })
	r := execute(t, context.Background(), "stubborn-many", "https://example.com/?q=a", `{"maxFindings":5}`)
	if r.err != nil || len(r.findings) != 5 {
		t.Fatalf("findings=%d err=%v", len(r.findings), r.err)
	}
	if r.elapsed > 10*time.Second {
		t.Fatalf("drain was not bounded by waitDelay: %v", r.elapsed)
	}
}

func TestExecuteKeepWorkDirOnRequest(t *testing.T) {
	t.Setenv("DALFOX_KEEP_WORKDIR", "1")
	r := execute(t, context.Background(), "clean", "https://example.com/?q=a", "")
	dir := r.env["XDG_CONFIG_HOME"]
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if _, err := os.Stat(filepath.Join(dir, "config.json")); err != nil {
		t.Fatalf("work dir not kept: %v", err)
	}
}

func TestExecuteHugeLineIsRetryable(t *testing.T) {
	r := execute(t, context.Background(), "huge-line", "https://example.com/?q=a", "")
	requirePrefix(t, r.err, "retryable: dalfox: reading output")
}

func TestExecuteCrashWithoutFindingsIsRetryable(t *testing.T) {
	r := execute(t, context.Background(), "crash", "https://example.com/?q=a", "")
	requirePrefix(t, r.err, "retryable: dalfox:")
	if !strings.Contains(r.err.Error(), "panicked") {
		t.Fatalf("err lacks stderr tail: %v", r.err)
	}
}

func TestExecuteCrashAfterFindingsKeepsThem(t *testing.T) {
	r := execute(t, context.Background(), "crash-after-findings", "https://example.com/?q=a", "")
	if r.err != nil || len(r.findings) != 1 {
		t.Fatalf("findings=%d err=%v", len(r.findings), r.err)
	}
}

func TestExecuteMissingBinaryIsFatal(t *testing.T) {
	t.Setenv("DALFOX_BIN", filepath.Join(t.TempDir(), "no-such-dalfox"))
	err := DalfoxAdapter{}.Execute(context.Background(), map[string]any{"target": "https://example.com"}, make(chan connector.Finding, 1))
	requirePrefix(t, err, "fatal: dalfox: start")
}

func TestExecuteBadTargetFailsBeforeExec(t *testing.T) {
	r := execute(t, context.Background(), "vulnerable", "file:///etc/passwd", "")
	requirePrefix(t, r.err, "fatal: dalfox:")
	if r.argv != nil {
		t.Fatalf("dalfox ran for a bad target: %q", r.argv)
	}
}

func TestExecuteBadConfigFailsBeforeExec(t *testing.T) {
	for _, cfg := range []string{`{"headers":["A: 1\r\nB: 2"]}`, `{"workers":9999}`, `{bad json`} {
		r := execute(t, context.Background(), "vulnerable", "https://example.com", cfg)
		requirePrefix(t, r.err, "fatal: dalfox:")
		if r.argv != nil {
			t.Fatalf("dalfox ran for config %s: %q", cfg, r.argv)
		}
	}
}

func TestExecutePassesConfigFlagsAndWorkerProxy(t *testing.T) {
	// Not via execute(): it clears the proxy environment.
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "http_proxy"} {
		t.Setenv(k, "")
	}
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args.json")
	t.Setenv("DALFOX_BIN", ensureFakeDalfox(t))
	t.Setenv("FAKE_MODE", "clean")
	t.Setenv("FAKE_ARGS_FILE", argsFile)
	t.Setenv("HTTP_PROXY", "http://tok@worker:26277")
	ctx := connector.WithConfig(context.Background(), `{"workers":7,"headers":["X-A: 1"]}`)
	if err := (DalfoxAdapter{}).Execute(ctx, map[string]any{"target": "https://example.com/?q=a"}, make(chan connector.Finding, 8)); err != nil {
		t.Fatal(err)
	}
	var argv []string
	raw, _ := os.ReadFile(argsFile)
	_ = json.Unmarshal(raw, &argv)
	assertPair(t, argv, "--workers", "7")
	assertPair(t, argv, "-H", "X-A: 1")
	assertPair(t, argv, "--proxy", "http://tok@worker:26277")
}

func TestExecuteUsesPerExecutionConfigHome(t *testing.T) {
	r := execute(t, context.Background(), "clean", "https://example.com/?q=a", "")
	if r.env["XDG_CONFIG_HOME"] == "" || r.env["HOME"] != r.env["XDG_CONFIG_HOME"] || r.env["NO_COLOR"] != "1" {
		t.Fatalf("env = %+v", r.env)
	}
	cfgIdx := slices.Index(r.argv, "--config")
	if cfgIdx < 0 || !strings.HasPrefix(r.argv[cfgIdx+1], r.env["XDG_CONFIG_HOME"]) {
		t.Fatalf("--config %q not inside work dir %q", r.argv, r.env["XDG_CONFIG_HOME"])
	}
	if !json.Valid([]byte(r.env["CONFIG_BODY"])) || !strings.Contains(r.env["CONFIG_BODY"], `"scan"`) {
		t.Fatalf("config body = %q", r.env["CONFIG_BODY"])
	}
}

func TestExecuteRemovesWorkDir(t *testing.T) {
	r := execute(t, context.Background(), "clean", "https://example.com/?q=a", "")
	if r.err != nil {
		t.Fatal(r.err)
	}
	if _, err := os.Stat(r.env["XDG_CONFIG_HOME"]); !os.IsNotExist(err) {
		t.Fatalf("work dir %q still exists: %v", r.env["XDG_CONFIG_HOME"], err)
	}
}

func TestExecuteWritesCustomPayloadFile(t *testing.T) {
	copyPath := filepath.Join(t.TempDir(), "payloads.txt")
	t.Setenv("FAKE_PAYLOAD_COPY", copyPath)
	r := execute(t, context.Background(), "clean", "https://example.com/?q=a",
		`{"customPayloads":["<svg onload=alert(1)>","\"><img src=x>"],"onlyCustomPayload":true}`)
	if r.err != nil {
		t.Fatal(r.err)
	}
	got, err := os.ReadFile(copyPath)
	if err != nil {
		t.Fatalf("payload file not passed: %v (argv %q)", err, r.argv)
	}
	if string(got) != "<svg onload=alert(1)>\n\"><img src=x>\n" {
		t.Fatalf("payload file = %q", got)
	}
	if !slices.Contains(r.argv, "--only-custom-payload") {
		t.Fatalf("argv = %q", r.argv)
	}
}

// A warm-pool container serves several jobs in one process.
func TestExecuteIsReusableAcrossRuns(t *testing.T) {
	first := execute(t, context.Background(), "vulnerable", "https://example.com/?q=a", `{"workers":3}`)
	second := execute(t, context.Background(), "clean", "https://example.org/?q=b", "")
	if first.err != nil || second.err != nil || len(first.findings) != 4 || len(second.findings) != 0 {
		t.Fatalf("first=%d/%v second=%d/%v", len(first.findings), first.err, len(second.findings), second.err)
	}
	if slices.Contains(second.argv, "--workers") {
		t.Fatalf("config leaked into the next run: %q", second.argv)
	}
	if first.env["XDG_CONFIG_HOME"] == second.env["XDG_CONFIG_HOME"] {
		t.Fatal("runs shared a work dir")
	}
}

// The adapter's stderr is the job log, which the platform persists: dalfox
// output echoed there must be redacted like returned errors are.
func TestExecuteRedactsJobLog(t *testing.T) {
	var logs strings.Builder
	prev := logOut
	logOut = &logs
	t.Cleanup(func() { logOut = prev })

	for _, mode := range []string{"crash-after-findings", "malformed-line"} {
		if r := execute(t, context.Background(), mode, "https://example.com/?q=a", ""); r.err != nil {
			t.Fatalf("%s: %v", mode, r.err)
		}
	}
	got := logs.String()
	for _, secret := range []string{"SECRET4", "SECRET5", "SECRET6"} {
		if strings.Contains(got, secret) {
			t.Errorf("job log leaks %s:\n%s", secret, got)
		}
	}
	if !strings.Contains(got, "<redacted>") || !strings.Contains(got, "exited with") {
		t.Fatalf("expected redacted log lines, got:\n%s", got)
	}
}

// dalfox gets only the environment it needs: not the worker's registration
// token, and not the proxy credentials (it receives the proxy as --proxy).
func TestExecutePassesMinimalEnvironment(t *testing.T) {
	t.Setenv("WORKER_TOKEN", "worker-secret")
	r := func() run {
		dir := t.TempDir()
		envFile := filepath.Join(dir, "env.json")
		t.Setenv("DALFOX_BIN", ensureFakeDalfox(t))
		t.Setenv("FAKE_MODE", "clean")
		t.Setenv("FAKE_ENV_FILE", envFile)
		t.Setenv("OASM_CONFIG", "")
		t.Setenv("HTTPS_PROXY", "http://tok@worker:26277")
		t.Setenv("HTTP_PROXY", "http://tok@worker:26277")
		err := DalfoxAdapter{}.Execute(context.Background(), map[string]any{"target": "https://example.com"}, make(chan connector.Finding, 8))
		res := run{err: err}
		raw, _ := os.ReadFile(envFile)
		_ = json.Unmarshal(raw, &res.env)
		return res
	}()
	if r.err != nil {
		t.Fatal(r.err)
	}
	for _, k := range []string{"WORKER_TOKEN", "HTTP_PROXY", "HTTPS_PROXY"} {
		if r.env[k] != "" {
			t.Errorf("dalfox inherited %s=%q", k, r.env[k])
		}
	}
	if r.env["PATH"] == "" || r.env["XDG_CONFIG_HOME"] == "" {
		t.Fatalf("required env missing: %+v", r.env)
	}
}

func TestRedactMasksCredentialShapes(t *testing.T) {
	for _, in := range []string{
		"Cookie: sid=AAA",
		"authorization: Bearer AAA",
		"X-Auth-Token: AAA",
		"x-api-key=AAA",
		"password=AAA",
		"client_secret: AAA",
		"proxy http://AAA@worker:26277",
		"socks5h://user:AAA@host:1080",
	} {
		if got := redact(in); strings.Contains(got, "AAA") {
			t.Errorf("redact(%q) = %q", in, got)
		}
	}
	if got := redact("GET https://example.com/?q=a 200"); got != "GET https://example.com/?q=a 200" {
		t.Errorf("redact changed a harmless line: %q", got)
	}
}

func TestValidateIsNoOp(t *testing.T) {
	if err := (DalfoxAdapter{}).Validate(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
}
