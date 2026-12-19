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
