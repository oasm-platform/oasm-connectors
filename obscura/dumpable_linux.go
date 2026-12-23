//go:build linux

package main

import "golang.org/x/sys/unix"

// disableDumping makes the adapter (PID 1, same uid as obscura) non-dumpable:
// its /proc entries become root-owned, so a compromised renderer cannot read
// /proc/1/environ (WORKER_TOKEN, ALL_PROXY with the execution token,
// OASM_CONFIG) or ptrace the adapter. obscura is exec'd, so its own dumpable
// flag is reset and unaffected.
func disableDumping() error {
	return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}
