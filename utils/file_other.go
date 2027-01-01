//go:build !windows

package utils

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func EnsurePrivateDir(path string) error {
	return os.MkdirAll(path, 0o700)
}

func EnsurePrivateFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("private path %q has unexpected file type", path)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		if err := os.Chmod(path, perm&^0o077); err != nil && !errors.Is(err, syscall.EROFS) {
			return err
		}
	}
	return nil
}

// CopyOwner gives file the owner and group of the file that info describes.
func CopyOwner(file *os.File, info os.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.ErrUnsupported
	}
	return file.Chown(int(stat.Uid), int(stat.Gid))
}

// CreatePrivateFile never replaces an existing identity.
func CreatePrivateFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}
