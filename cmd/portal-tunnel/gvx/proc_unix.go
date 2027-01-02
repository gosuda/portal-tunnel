//go:build unix

package gvx

import (
	"errors"
	"os/exec"
	"syscall"
)

type processTree struct {
	pid int
}

func sysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}

func newProcessTree(cmd *exec.Cmd) (*processTree, error) {
	if cmd == nil || cmd.Process == nil {
		return &processTree{}, nil
	}
	return &processTree{pid: cmd.Process.Pid}, nil
}

func (t *processTree) interrupt() error {
	if t == nil || t.pid <= 0 {
		return nil
	}
	if err := syscall.Kill(-t.pid, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
		if fallbackErr := syscall.Kill(t.pid, syscall.SIGTERM); fallbackErr != nil && !errors.Is(fallbackErr, syscall.ESRCH) {
			return fallbackErr
		}
	}
	return nil
}

func (t *processTree) kill() error {
	if t == nil || t.pid <= 0 {
		return nil
	}
	if err := syscall.Kill(-t.pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		if fallbackErr := syscall.Kill(t.pid, syscall.SIGKILL); fallbackErr != nil && !errors.Is(fallbackErr, syscall.ESRCH) {
			return fallbackErr
		}
	}
	return nil
}

func (t *processTree) close() error {
	return nil
}
