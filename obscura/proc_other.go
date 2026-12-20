//go:build !unix

package main

import "os/exec"

// The connector runs only in a Linux container; elsewhere only the direct
// child is killed.
func setProcessGroup(cmd *exec.Cmd) {}

func killGroup(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}
