//go:build unix

package main

import (
	"errors"
	"os/exec"
	"syscall"
)

type gvxProcessTree struct {
	pid int
}

func gvxSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}

func newGvxProcessTree(cmd *exec.Cmd) (*gvxProcessTree, error) {
	if cmd == nil || cmd.Process == nil {
		return &gvxProcessTree{}, nil
	}
	return &gvxProcessTree{pid: cmd.Process.Pid}, nil
}

func (t *gvxProcessTree) interrupt() error {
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

func (t *gvxProcessTree) kill() error {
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

func (t *gvxProcessTree) close() error {
	return nil
}
