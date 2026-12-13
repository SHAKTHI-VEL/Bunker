//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package lock

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

var errWouldBlock = errors.New("lock is held")

// openLockFile never follows a symbolic link at the final path component.
func openLockFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
}

func tryLock(f *os.File) error {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		switch {
		case err == nil:
			return nil
		case errors.Is(err, syscall.EINTR):
			continue
		case errors.Is(err, syscall.EWOULDBLOCK):
			return errWouldBlock
		default:
			return err
		}
	}
}

func unlock(f *os.File) error { return syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }

// checkPrivate requires that the directory or file belongs to the current user and
// that nobody else can write it: another user who could write to the directory or
// pre-create the file could hold the lock for ever and stop every backup. (The
// sticky bit of /tmp only stops deletion, so it does not make a directory fit.)
func checkPrivate(fi os.FileInfo) error {
	if fi.Mode().Perm()&0o022 != 0 {
		return errors.New("is writable by others")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("is owned by user %d, not by you", st.Uid)
	}
	return nil
}
