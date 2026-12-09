//go:build !windows

package main

import (
	"os/exec"
	"syscall"
)

func startExtensionProcess(cmd *exec.Cmd) (func(), error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stop := func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.Cancel = stop
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return func() { _ = stop() }, nil
}
