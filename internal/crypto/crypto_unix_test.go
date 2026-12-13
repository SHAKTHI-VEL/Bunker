//go:build unix

package crypto

import (
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A FIFO with no writer blocks open(2) forever: it must be refused without opening it.
func TestFifoIdentityFileIsRefusedWithoutBlocking(t *testing.T) {
	t.Parallel()

	p := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skip("cannot make a fifo:", err)
	}
	done := make(chan error, 1)
	go func() { _, err := LoadIdentities(p); done <- err }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("err = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("LoadIdentities blocked on a fifo")
	}
}
