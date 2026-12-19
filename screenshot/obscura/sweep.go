package main

import "os"

// Vars so tests can drive the selection without signalling anything.
var (
	getpid         = os.Getpid
	sweepNamespace = killNamespace
)

// sweepAfterRun runs once obscura has been waited for. A renderer can leave
// obscura's process group (setsid/setpgid) and survive killGroup; in the
// container the adapter is PID 1 (ENTRYPOINT, no init), so it kills every
// other process in the PID namespace and reaps them. As any other PID,
// killGroup is all there is.
func sweepAfterRun() {
	if getpid() == 1 {
		sweepNamespace()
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
