//go:build linux

package main

import (
	"log"
	"os"
	"syscall"
	"time"
)

// killNamespace SIGKILLs every process in the PID namespace except the
// caller (kill(-1) skips the calling process and all its threads, so the
// SDK's goroutines are untouched) and reaps them. The SDK runs one execution
// per container and the adapter starts no other helper, so nothing it needs
// is running at this point. It re-checks PID 1 itself: kill(-1) anywhere else
// would signal every process of the user.
func killNamespace(stillCurrent func() bool) {
	if os.Getpid() != 1 {
		return
	}
	if err := syscall.Kill(-1, syscall.SIGKILL); err != nil && err != syscall.ESRCH {
		log.Printf("screenshot: kill leftover processes: %v", err)
	}
	// Orphans are reparented to PID 1, so they are ours to reap. Bounded: a
	// process stuck in the kernel must not hold up the next job.
	deadline := time.Now().Add(2 * time.Second)
	for {
		// A newer run's obscura is our child too: stop reaping once one
		// has started, or its exit status would be stolen.
		if !stillCurrent() {
			return
		}
		pid, err := syscall.Wait4(-1, nil, syscall.WNOHANG, nil)
		switch {
		case err == syscall.ECHILD:
			return
		case err == syscall.EINTR, pid > 0:
			continue
		case err != nil:
			log.Printf("screenshot: reap leftover processes: %v", err)
			return
		}
		if time.Now().After(deadline) {
			log.Printf("screenshot: leftover processes still running after SIGKILL")
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}
