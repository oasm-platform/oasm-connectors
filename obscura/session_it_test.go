package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestSessionIT runs session mode in the real image the way the worker does:
// on an internal network whose only way out is a credentialed SOCKS egress,
// with Init=false so the adapter is PID 1. The target page sits on a second
// internal network only the egress joins, so loading it proves the relay.
//
//	docker build -f obscura/Dockerfile -t ghcr.io/oasm-platform/connector-obscura:0.2.9 .
//	OBSCURA_IT=1 go test -run TestSessionIT -v ./obscura/
func TestSessionIT(t *testing.T) {
	if os.Getenv("OBSCURA_IT") != "1" {
		t.Skip("set OBSCURA_IT=1 (needs Docker and the locally built image)")
	}
	image := envOr("OBSCURA_IT_IMAGE", "ghcr.io/oasm-platform/connector-obscura:0.2.9")
	docker(t, "image", "inspect", "--format", "{{.Id}}", image)

	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(dir, "it-helper")
	build := exec.Command("go", "build", "-o", helper, "./testdata/it-helper")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build it-helper: %v\n%s", err, out)
	}
	mount := helper + ":/it/helper:ro"

	id := randHex(t, 4)
	name := func(s string) string { return "oasm-obscura-it-" + id + "-" + s }
	sessionNet, targetNet := name("net"), name("tnet")
	egress, target, session := name("egress"), name("target"), name("session")
	t.Cleanup(func() {
		_ = exec.Command("docker", "rm", "-f", egress, target, session).Run()
		_ = exec.Command("docker", "network", "rm", sessionNet, targetNet).Run()
	})
	docker(t, "network", "create", "--internal", sessionNet)
	docker(t, "network", "create", "--internal", targetNet)

	secret := "egress-secret-" + randHex(t, 8)
	token := randHex(t, 32)
	docker(t, "run", "-d", "--name", target, "--network", targetNet, "--network-alias", "target",
		"-v", mount, "--entrypoint", "/it/helper", image, "http", ":8080")
	docker(t, "run", "-d", "--name", egress, "--network", sessionNet, "--network-alias", "egress",
		"-v", mount, "--entrypoint", "/it/helper", image, "socks", ":1080", "oasm", secret)
	docker(t, "network", "connect", targetNet, egress)
	docker(t, "run", "-d", "--name", session, "--network", sessionNet, "--network-alias", "session",
		"--init=false", "--memory", "1g", "--cpus", "1", "-v", mount,
		"-e", "OASM_OBSCURA_MODE=session", "-e", "OBSCURA_MCP_TOKEN="+token,
		"-e", "ALL_PROXY=socks5h://oasm:"+secret+"@egress:1080", image)

	// MCP from inside the session network, as the worker connects.
	var res struct {
		Unauthorized int             `json:"unauthorized"`
		Initialize   json.RawMessage `json:"initialize"`
		Navigate     json.RawMessage `json:"navigate"`
		Snapshot     json.RawMessage `json:"snapshot"`
	}
	out := docker(t, "exec", egress, "/it/helper", "mcp", "http://session:3000/mcp", token, "http://target:8080/")
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("mcp output %q: %v\nsession logs:\n%s", out, err, logs(session))
	}
	t.Logf("initialize: %s\nnavigate: %s\nsnapshot: %s", res.Initialize, res.Navigate, res.Snapshot)
	if res.Unauthorized != 401 {
		t.Errorf("request without the bearer token: status %d, want 401", res.Unauthorized)
	}
	if !strings.Contains(string(res.Initialize), `"protocolVersion"`) {
		t.Errorf("initialize = %s", res.Initialize)
	}
	for tool, raw := range map[string]json.RawMessage{"browser_navigate": res.Navigate, "browser_snapshot": res.Snapshot} {
		if !strings.Contains(string(raw), `"result"`) || strings.Contains(string(raw), `"isError":true`) {
			t.Errorf("%s failed: %s", tool, raw)
		}
	}
	if !strings.Contains(string(res.Snapshot), "hello from the target") {
		t.Errorf("snapshot does not show the target page: %s", res.Snapshot)
	}
	l := logs(egress)
	t.Logf("egress log:\n%s", l)
	if !strings.Contains(l, "CONNECT target:8080") || strings.Contains(l, "AUTH-FAIL") {
		t.Errorf("the page did not come through the credentialed egress:\n%s", l)
	}

	// What a compromised renderer could read, as obscura's own uid.
	var env struct {
		PID     int      `json:"pid"`
		Argv    []string `json:"argv"`
		Environ []string `json:"environ"`
		PID1Err string   `json:"pid1Err"`
		Procs   []string `json:"procs"`
	}
	out = docker(t, "exec", session, "/it/helper", "environ")
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("environ output %q: %v", out, err)
	}
	t.Logf("obscura pid %d argv %q; processes %q", env.PID, env.Argv, env.Procs)
	if env.PID == 0 {
		t.Fatalf("no obscura mcp process in the container: %q", env.Procs)
	}
	seen := strings.Join(env.Argv, " ") + "\n" + strings.Join(env.Environ, "\n")
	if strings.Contains(seen, secret) || strings.Contains(seen, "ALL_PROXY") || strings.Contains(seen, "OASM_") {
		t.Errorf("obscura sees the egress credential or adapter env:\nargv %q\nenv %q", env.Argv, env.Environ)
	}
	if !contains(env.Environ, "OBSCURA_MCP_TOKEN="+token) {
		t.Errorf("obscura env has no OBSCURA_MCP_TOKEN: %q", env.Environ)
	}
	if !strings.Contains(env.PID1Err, "permission denied") {
		t.Errorf("PID 1 environ readable by obscura's uid (err %q)", env.PID1Err)
	}

	// The worker stops a session with SIGTERM.
	start := time.Now()
	docker(t, "kill", "--signal", "TERM", session)
	code := strings.TrimSpace(docker(t, "wait", session))
	elapsed := time.Since(start)
	if code != "0" {
		t.Errorf("exit code after SIGTERM = %s, want 0\n%s", code, logs(session))
	}
	if elapsed > 2*time.Second {
		t.Errorf("container took %s to exit after SIGTERM, want < 2s", elapsed)
	}
	if running := strings.TrimSpace(docker(t, "inspect", "--format", "{{.State.Running}}", session)); running != "false" {
		t.Errorf("container still running: %s", running)
	}
	t.Logf("exit %s after %s", code, elapsed)
}

func docker(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).Output()
	if err != nil {
		var stderr string
		if ee, ok := err.(*exec.ExitError); ok {
			stderr = string(ee.Stderr)
		}
		t.Fatalf("docker %s: %v\n%s%s", strings.Join(args, " "), err, out, stderr)
	}
	return string(out)
}

func logs(container string) string {
	out, _ := exec.Command("docker", "logs", container).CombinedOutput()
	return string(out)
}

func randHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}
