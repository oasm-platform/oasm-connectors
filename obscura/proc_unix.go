//go:build unix

package main

import (
	"os/exec"
	"syscall"
)

// setProcessGroup starts obscura in its own process group, so killGroup
// reaches every process it spawned.
func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// killGroup SIGKILLs obscura's process group. The container is reused for
// the next job (warm pool), so nothing obscura started may outlive the run.
func killGroup(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}
