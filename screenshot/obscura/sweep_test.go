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
