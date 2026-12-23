package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
)

// Session mode: the worker starts this image as one AI-agent browser
// (OASM_OBSCURA_MODE=session) and speaks MCP JSON-RPC to obscura's own server
// on mcpPort. No SDK and no gateway: the container lives until the worker
// stops it (SIGTERM) or obscura dies.
const (
	// Must match browserMCPPort in the worker (worker/internal/worker/browser_mcp.go)
	mcpPort = "3000"
	// minMCPTokenLen is 32 random bytes in hex, what the worker generates.
	minMCPTokenLen = 64
)

// sessionEnv is the adapter's environment (KEY=value, later entries win).
type sessionEnv []string

func (e sessionEnv) get(key string) string {
	for i := len(e) - 1; i >= 0; i-- {
		if k, v, ok := strings.Cut(e[i], "="); ok && k == key {
			return v
		}
	}
	return ""
}

func sessionMode(getenv func(string) string) bool {
	return getenv("OASM_OBSCURA_MODE") == "session"
}

func sessionExitCode(err error) int {
	if err != nil {
		return 1
	}
	return 0
}

// runSession runs `obscura mcp --http` until ctx is done (nil) or obscura
// exits (an error, whatever its status: the session is gone either way).
// The egress credential in ALL_PROXY stays in this process, as in job mode:
// obscura gets the credential-free loopback relay and the passEnv allowlist
// plus OBSCURA_MCP_TOKEN, which its server requires as a bearer token.
func runSession(ctx context.Context, env sessionEnv) error {
	token := env.get("OBSCURA_MCP_TOKEN")
	if err := checkMCPToken(token); err != nil {
		return err
	}
	upstream, err := upstreamProxy(env.get("ALL_PROXY"))
	if err != nil {
		return err
	}
	relayAddr := ""
	if upstream != nil {
		rl, err := startRelay(upstream)
		if err != nil {
			return fmt.Errorf("obscura session: start proxy relay: %w", err)
		}
		defer rl.close()
		relayAddr = rl.addr()
	}

	bin := env.get("OBSCURA_BIN")
	if bin == "" {
		bin = "/obscura"
	}
	cmd := exec.Command(bin, sessionArgs(relayAddr)...)
	cmd.Env = sessionEnviron(env, token)
	tail := connector.NewTailWriter(2048)
	cmd.Stdout = os.Stderr
	cmd.Stderr = io.MultiWriter(os.Stderr, tail)
	// Well under the worker's 2 s SIGTERM budget, so the PID-1 sweep still
	// runs when a process that left the group holds obscura's stderr pipe.
	cmd.WaitDelay = 500 * time.Millisecond
	setProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("obscura session: start obscura: %w", err)
	}
	gen := runGen.Add(1)
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	// As in job mode: the group, then (as PID 1) whatever left it.
	defer sweepAfterRun(gen)

	select {
	case <-ctx.Done():
		_ = killGroup(cmd)
		<-exited
		return nil
	case err := <-exited:
		_ = killGroup(cmd)
		msg := "obscura session: obscura exited"
		if err != nil {
			msg += ": " + err.Error()
		}
		if t := tail.String(); t != "" {
			msg += ": " + t
		}
		return errors.New(msg)
	}
}

func checkMCPToken(token string) error {
	if len(token) < minMCPTokenLen {
		return fmt.Errorf("obscura session: OBSCURA_MCP_TOKEN must be at least %d hex characters", minMCPTokenLen)
	}
	if strings.Trim(token, "0123456789abcdefABCDEF") != "" {
		return errors.New("obscura session: OBSCURA_MCP_TOKEN must be hex")
	}
	return nil
}

// sessionArgs is the `obscura mcp` command line. It listens on every
// interface because the worker connects from outside the container; the
// bearer token guards it. --allow-private-network only with the relay, as in
// buildArgs: the egress proxy is then the policy point.
func sessionArgs(relayAddr string) []string {
	args := []string{"mcp", "--http", "--host", "0.0.0.0", "--port", mcpPort, "--font-dir", fontDir}
	if relayAddr != "" {
		args = append(args, "--allow-private-network", "--proxy", "socks5h://"+relayAddr)
	}
	return args
}

func sessionEnviron(base sessionEnv, token string) []string {
	return append(allowedEnv(base), "OBSCURA_MCP_TOKEN="+token)
}
