package main

import "testing"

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
		sweepNamespace = func() { called = true }
		sweepAfterRun()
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
