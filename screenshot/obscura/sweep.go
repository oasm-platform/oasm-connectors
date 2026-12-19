package main

import (
	"os"
	"sync/atomic"
)

// Vars so tests can drive the selection without signalling anything.
var (
	getpid         = os.Getpid
	sweepNamespace = killNamespace
)

// runGen counts Execute calls. The SDK can abandon a run (it sends Done
// after its send timeout while the adapter goroutine is still waiting on a
// stuck obscura) and start the next one in the same container; the older
// run's sweep must then not kill the newer run's obscura or reap its exit
// status.
var runGen atomic.Uint64

// sweepAfterRun runs once obscura has been waited for, with the generation
// the run took at its start. A renderer can leave obscura's process group
// (setsid/setpgid) and survive killGroup; in the container the adapter is
// PID 1 (ENTRYPOINT, no init), so the newest run kills every other process
// in the PID namespace and reaps them. As any other PID, killGroup is all
// there is.
//
// Remaining race: a newer Execute that starts between this check and the
// kill(-1) inside sweepNamespace can still lose its obscura (a window of a
// few instructions, only after an abandoned run).
func sweepAfterRun(gen uint64) {
	stillCurrent := func() bool { return runGen.Load() == gen }
	if getpid() == 1 && stillCurrent() {
		sweepNamespace(stillCurrent)
	}
}

// sweepWarning is the start-up warning for a container where the adapter is
// not PID 1 (an init such as Docker's --init or daemon "init": true runs
// first), so sweepAfterRun cannot sweep; "" otherwise. Docker writes
// /.dockerenv and podman /run/.containerenv into every container.
func sweepWarning(pid int, exists func(string) bool) string {
	if pid == 1 || (!exists("/.dockerenv") && !exists("/run/.containerenv")) {
		return ""
	}
	return "not PID 1 in the container: leftover processes are not swept between runs (is the Docker daemon's init enabled?)"
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
