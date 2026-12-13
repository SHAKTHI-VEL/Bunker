//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package lock

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A FIFO planted as the lock file must not hang or be used.
func TestNonRegularLockFileIsRefused(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "x.lock"), 0o600); err != nil {
		t.Skipf("no mkfifo here: %v", err)
	}
	done := make(chan error, 1)
	go func() { _, err := Acquire(dir, "x", "t"); done <- err }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("err = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Acquire hung on a FIFO")
	}
}
