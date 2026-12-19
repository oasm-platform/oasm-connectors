package main

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
)

// As PID 1 the adapter kills every other process in the container after a
// run (a renderer that left obscura's process group with setsid would
// otherwise live into the next job); as any other PID it must not, since
// kill(-1) there would signal every process of the user.
func TestSweepAfterRun_OnlyAsPID1(t *testing.T) {
	for _, tc := range []struct {
		pid  int
		want bool
	}{{1, true}, {2, false}, {4242, false}} {
		prevPid, prevSweep := getpid, sweepNamespace
		called := false
		getpid = func() int { return tc.pid }
		sweepNamespace = func(func() bool) { called = true }
		sweepAfterRun(runGen.Add(1))
		getpid, sweepNamespace = prevPid, prevSweep
		if called != tc.want {
			t.Errorf("pid %d: namespace swept = %v, want %v", tc.pid, called, tc.want)
		}
	}
}

func TestSweepWarning(t *testing.T) {
	const want = "not PID 1 in the container: leftover processes are not swept between runs (is the Docker daemon's init enabled?)"
	only := func(files ...string) func(string) bool {
		return func(p string) bool {
			for _, f := range files {
				if p == f {
					return true
				}
			}
			return false
		}
	}
	for _, tc := range []struct {
		name string
		pid  int
		has  func(string) bool
		want string
	}{
		{"docker, pid 1", 1, only("/.dockerenv"), ""},
		{"docker, behind an init", 7, only("/.dockerenv"), want},
		{"podman, behind an init", 2, only("/run/.containerenv"), want},
		{"not a container", 4242, only(), ""},
	} {
		if got := sweepWarning(tc.pid, tc.has); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

// A run the SDK abandoned (Done already sent, obscura stuck) may finish after
// the next run started in the same container. Its sweep would kill the newer
// run's obscura and steal its exit status, so only the newest run sweeps.
func TestSweepAfterRun_OnlyTheNewestRunSweeps(t *testing.T) {
	t.Setenv("ALL_PROXY", "")
	prevPid, prevSweep, prevNav := getpid, sweepNamespace, navTimeout
	t.Cleanup(func() { getpid, sweepNamespace, navTimeout = prevPid, prevSweep, prevNav })
	var mu sync.Mutex
	var swept []string
	getpid = func() int { return 1 }
	navTimeout = time.Second

	buildFake(t) // once: it widens passEnv, which a running Execute reads
	run := func(mode string, done chan<- struct{}) {
		t.Setenv("FAKE_MODE", mode)
		out := make(chan connector.Finding, 1)
		go func() {
			_ = Adapter{}.Execute(context.Background(), map[string]any{"target": "http://a.com"}, out)
			close(done)
		}()
	}
	sweepNamespace = func(stillCurrent func() bool) {
		mu.Lock()
		defer mu.Unlock()
		swept = append(swept, "sweep")
	}

	older, newer := make(chan struct{}), make(chan struct{})
	run("hang", older) // held by the 1 s navigation cap
	time.Sleep(300 * time.Millisecond)
	run("ok", newer)
	<-newer
	mu.Lock()
	if len(swept) != 1 {
		t.Errorf("after the newer run: %d sweeps, want 1", len(swept))
	}
	mu.Unlock()
	<-older
	mu.Lock()
	defer mu.Unlock()
	if len(swept) != 1 {
		t.Errorf("the older run swept after a newer run started: %d sweeps, want 1", len(swept))
	}
}
