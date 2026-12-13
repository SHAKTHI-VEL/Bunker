//go:build !windows && !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

package lock

import (
	"errors"
	"os"
)

var errWouldBlock = errors.New("lock is held")

func openLockFile(string) (*os.File, error) {
	return nil, errors.New("locking is not supported on this operating system")
}

func tryLock(*os.File) error { return errors.New("locking is not supported on this operating system") }

func unlock(*os.File) error { return nil }

func checkPrivate(os.FileInfo) error { return nil }
