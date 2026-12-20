//go:build linux

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// No process obscura started may outlive Execute: the container is reused
// for the next job (warm pool), so a leftover would see that job too.
func TestAdapter_KillsObscuraDescendants(t *testing.T) {
	t.Setenv("ALL_PROXY", "")
	for _, mode := range []string{"ok", "navtimeout", "crash-capture", "nostart-after-spawn"} {
		t.Run(mode, func(t *testing.T) {
			pidFile := filepath.Join(t.TempDir(), "child.pid")
			t.Setenv("FAKE_SPAWN_CHILD", pidFile)
			_, _ = execute(t, "http://a.com", mode)
			raw, err := os.ReadFile(pidFile)
			if err != nil {
				t.Fatalf("fake did not spawn its child: %v", err)
			}
			pid, _ := strconv.Atoi(string(raw))
			deadline := time.Now().Add(3 * time.Second)
			for alive(pid) {
				if time.Now().After(deadline) {
					_ = syscall.Kill(pid, syscall.SIGKILL)
					t.Fatalf("obscura's child %d outlived Execute", pid)
				}
				time.Sleep(20 * time.Millisecond)
			}
		})
	}
}

// alive: the process exists and is not a zombie waiting to be reaped.
func alive(pid int) bool {
	if syscall.Kill(pid, 0) != nil {
		return false
	}
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	_, rest, _ := strings.Cut(string(stat), ") ")
	return !strings.HasPrefix(rest, "Z")
}

// A session ends with every process obscura started, on SIGTERM as on a
// crash.
func TestSession_KillsObscuraDescendants(t *testing.T) {
	for _, mode := range []string{"mcp", "mcp-exit"} {
		t.Run(mode, func(t *testing.T) {
			pidFile := filepath.Join(t.TempDir(), "child.pid")
			env := sessionTestEnv(t, "ALL_PROXY=", "OBSCURA_MCP_TOKEN="+testMCPToken, "FAKE_MODE="+mode, "FAKE_SPAWN_CHILD="+pidFile)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- runSession(ctx, env) }()
			waitFile(t, pidFile)
			cancel()
			<-done
			raw, _ := os.ReadFile(pidFile)
			pid, _ := strconv.Atoi(string(raw))
			deadline := time.Now().Add(3 * time.Second)
			for alive(pid) {
				if time.Now().After(deadline) {
					_ = syscall.Kill(pid, syscall.SIGKILL)
					t.Fatalf("obscura's child %d outlived the session", pid)
				}
				time.Sleep(20 * time.Millisecond)
			}
		})
	}
}
