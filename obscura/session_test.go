package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testMCPToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestSessionArgs(t *testing.T) {
	got := sessionArgs("127.0.0.1:4000")
	want := []string{"mcp", "--http", "--host", "0.0.0.0", "--port", "3000", "--font-dir", "/fonts", "--allow-private-network", "--proxy", "socks5h://127.0.0.1:4000"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("args = %q\nwant   %q", got, want)
	}
	// Without the egress proxy obscura connects directly, so its own SSRF
	// guard must stay on.
	got = sessionArgs("")
	want = []string{"mcp", "--http", "--host", "0.0.0.0", "--port", "3000", "--font-dir", "/fonts"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("args without relay = %q\nwant   %q", got, want)
	}
}

func TestSessionEnvAllowlist(t *testing.T) {
	base := sessionEnv{
		"PATH=/bin", "HOME=/home/nonroot", "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt",
		"ALL_PROXY=socks5h://oasm:s3cret-tok@e:1", "all_proxy=x", "HTTP_PROXY=y", "NO_PROXY=n",
		"WORKER_TOKEN=s3cret-tok", "EXECUTION_ID=e1",
		"OASM_OBSCURA_MODE=session", "OASM_CONFIG={}",
		"OBSCURA_MCP_TOKEN=" + testMCPToken, "OBSCURA_CDP_TOKEN=stale", "OBSCURA_PROXY=socks5h://oasm:s3cret-tok@e:1",
	}
	env := sessionEnviron(base, testMCPToken)
	got := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		if _, dup := got[k]; dup {
			t.Errorf("duplicate %s in %q", k, env)
		}
		got[k] = v
	}
	want := map[string]string{
		"PATH": "/bin", "HOME": "/home/nonroot", "SSL_CERT_FILE": "/etc/ssl/certs/ca-certificates.crt",
		"OBSCURA_MCP_TOKEN": testMCPToken,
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
		if strings.HasPrefix(k, "WORKER_") || strings.HasPrefix(k, "OASM_") || strings.HasSuffix(strings.ToUpper(k), "_PROXY") {
			t.Errorf("%s reaches obscura", k)
		}
	}
	if strings.Contains(strings.Join(env, "\n"), "s3cret-tok") {
		t.Errorf("the egress credential reaches obscura: %q", env)
	}
}

// sessionTestEnv is the adapter's environment for a run against the fake.
func sessionTestEnv(t *testing.T, extra ...string) sessionEnv {
	t.Helper()
	buildFake(t)
	return append(sessionEnv(os.Environ()), extra...)
}

func TestSessionRequiresToken(t *testing.T) {
	for name, tok := range map[string]string{
		"missing": "",
		"short":   testMCPToken[:63],
		"not hex": strings.Repeat("g", 64),
	} {
		t.Run(name, func(t *testing.T) {
			argsFile := filepath.Join(t.TempDir(), "args.json")
			env := sessionTestEnv(t, "ALL_PROXY=", "FAKE_ARGS_FILE="+argsFile)
			if tok != "" {
				env = append(env, "OBSCURA_MCP_TOKEN="+tok)
			} else {
				env = append(env, "OBSCURA_MCP_TOKEN=")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			err := runSession(ctx, env)
			if err == nil || !strings.Contains(err.Error(), "OBSCURA_MCP_TOKEN") {
				t.Fatalf("err = %v, want an OBSCURA_MCP_TOKEN error", err)
			}
			if _, statErr := os.Stat(argsFile); statErr == nil {
				t.Error("obscura was started without a valid token")
			}
		})
	}
}

func TestSessionRunsUntilCancelled(t *testing.T) {
	dir := t.TempDir()
	argsFile, envFile := filepath.Join(dir, "args.json"), filepath.Join(dir, "env.json")
	env := sessionTestEnv(t, "ALL_PROXY=", "OBSCURA_MCP_TOKEN="+testMCPToken,
		"FAKE_MODE=mcp", "FAKE_ARGS_FILE="+argsFile, "FAKE_ENV_FILE="+envFile)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runSession(ctx, env) }()
	waitFile(t, envFile)
	select {
	case err := <-done:
		t.Fatalf("runSession returned before cancel: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runSession after cancel = %v, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("runSession did not return within 3s of cancel")
	}
	var args, environ []string
	readJSON(t, argsFile, &args)
	readJSON(t, envFile, &environ)
	if strings.Join(args, " ") != strings.Join(sessionArgs(""), " ") {
		t.Errorf("obscura args = %q, want %q", args, sessionArgs(""))
	}
	if !contains(environ, "OBSCURA_MCP_TOKEN="+testMCPToken) {
		t.Errorf("obscura env has no OBSCURA_MCP_TOKEN: %q", environ)
	}
}

func TestSessionObscuraExitIsAnError(t *testing.T) {
	env := sessionTestEnv(t, "ALL_PROXY=", "OBSCURA_MCP_TOKEN="+testMCPToken, "FAKE_MODE=mcp-exit")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := runSession(ctx, env)
	if err == nil || !strings.Contains(err.Error(), "obscura exited") {
		t.Fatalf("err = %v, want obscura exited", err)
	}
}

// The egress credential stays in the adapter: obscura gets the loopback relay.
func TestSessionThroughRelay(t *testing.T) {
	dir := t.TempDir()
	argsFile, envFile := filepath.Join(dir, "args.json"), filepath.Join(dir, "env.json")
	upstream := startUpstream(t, "oasm", "s3cret-tok", func(string) bool { return true })
	env := sessionTestEnv(t, "ALL_PROXY=socks5h://oasm:s3cret-tok@"+upstream, "OBSCURA_MCP_TOKEN="+testMCPToken,
		"FAKE_MODE=mcp", "FAKE_ARGS_FILE="+argsFile, "FAKE_ENV_FILE="+envFile)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runSession(ctx, env) }()
	waitFile(t, envFile)
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("runSession = %v", err)
	}
	var args, environ []string
	readJSON(t, argsFile, &args)
	readJSON(t, envFile, &environ)
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--allow-private-network --proxy socks5h://127.0.0.1:") {
		t.Errorf("args = %q, want the loopback relay", args)
	}
	if strings.Contains(joined+strings.Join(environ, " "), "s3cret-tok") {
		t.Errorf("the egress credential reaches obscura: args %q env %q", args, environ)
	}
}

func TestSessionBadProxyIsAnError(t *testing.T) {
	env := sessionTestEnv(t, "ALL_PROXY=http://e:1", "OBSCURA_MCP_TOKEN="+testMCPToken)
	if err := runSession(context.Background(), env); err == nil {
		t.Fatal("want an error for a non-socks ALL_PROXY")
	}
}

func TestMainSelectsMode(t *testing.T) {
	for v, want := range map[string]bool{"session": true, "": false, "job": false, "Session": false} {
		got := sessionMode(func(k string) string {
			if k == "OASM_OBSCURA_MODE" {
				return v
			}
			return ""
		})
		if got != want {
			t.Errorf("OASM_OBSCURA_MODE=%q: session = %v, want %v", v, got, want)
		}
	}
	if sessionExitCode(nil) != 0 || sessionExitCode(os.ErrClosed) != 1 {
		t.Error("exit code: want 0 on a clean stop, 1 on failure")
	}
}

func waitFile(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if raw, err := os.ReadFile(path); err == nil && len(raw) > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s not written", path)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
