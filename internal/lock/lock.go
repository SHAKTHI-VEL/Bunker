// Package lock keeps two bunker processes from working on one database at once:
// a daemon and a cron-run `bunker backup`, two daemons, or a restore into a
// database that is being backed up.
//
// It is an advisory lock on a small file (flock on Unix, LockFileEx on Windows).
// The operating system drops it when the process ends for any reason, SIGKILL and
// power loss included, so there are no stale locks to clean up and no lock is ever
// inferred from the file's contents. The file also records who holds it (pid,
// command, start time) purely to make the "lock held" message useful.
//
// Limits, deliberately: the lock covers processes that share the lock directory
// (same machine, same directory); it does not coordinate hosts. Keep the directory
// on a local disk: flock on NFS is unreliable. Run bunker as one user, or point
// every user at the same directory with lock_dir.
package lock

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// exitLockHeld is the process exit code for a held lock (CLAUDE.md: 4).
const exitLockHeld = 4

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)

// Holder says who owns a lock. It is informational: read from the lock file after
// a failed attempt, never trusted for deciding anything.
type Holder struct {
	PID     int       `json:"pid"`
	Command string    `json:"command"`
	Since   time.Time `json:"since"`
}

// HeldError is returned when another process holds the lock.
type HeldError struct {
	Name   string
	Holder *Holder // nil when the file could not be read
}

func (e *HeldError) Error() string {
	who := "another bunker process"
	if h := e.Holder; h != nil && h.PID > 0 {
		since := ""
		if !h.Since.IsZero() {
			since = ", since " + h.Since.Local().Format(time.RFC3339)
		}
		who = fmt.Sprintf("another bunker process (pid %d, %q%s)", h.PID, h.Command, since)
	}
	return fmt.Sprintf("%s holds the lock for %q: wait for it to finish; the lock is released automatically if that process ends", who, e.Name)
}

// ExitCode makes the CLI exit with 4.
func (e *HeldError) ExitCode() int { return exitLockHeld }

// Lock is a held lock. Release it when the work is done.
type Lock struct {
	f *os.File
}

// DefaultDir is where locks live when the config does not say: under the user's
// cache directory, which is the same for cron, systemd and a login shell (unlike
// $XDG_RUNTIME_DIR, which is unset under cron and would split the lock in two).
func DefaultDir() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("no default lock directory: set lock_dir in the config: %w", err)
	}
	return filepath.Join(base, "bunker", "locks"), nil
}

// Acquire takes the lock called name in dir ("" means DefaultDir), without
// waiting. command describes the holder for the error message of whoever is
// refused. A held lock returns *HeldError.
func Acquire(dir, name, command string) (*Lock, error) {
	if !nameRe.MatchString(name) {
		return nil, fmt.Errorf("invalid lock name %q", name)
	}
	if dir == "" {
		d, err := DefaultDir()
		if err != nil {
			return nil, err
		}
		dir = d
	}
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("lock directory %q must be an absolute path", dir)
	}
	if err := prepareDir(dir); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, name+".lock")
	f, err := openLockFile(path)
	if err != nil {
		return nil, fmt.Errorf("opening the lock file %s: %w", path, err)
	}
	if fi, err := f.Stat(); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("checking the lock file %s: %w", path, err)
	} else if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("lock file %s is not a regular file: remove it, or choose another lock_dir", path)
	} else if err := checkPrivate(fi); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("lock file %s: %w: remove it, or choose another lock_dir", path, err)
	}
	if err := tryLock(f); err != nil {
		held := errors.Is(err, errWouldBlock)
		var h *Holder
		if held {
			h = readHolder(f)
		}
		_ = f.Close()
		if held {
			return nil, &HeldError{Name: name, Holder: h}
		}
		return nil, fmt.Errorf("locking %s: %w", path, err)
	}
	writeHolder(f, command)
	return &Lock{f: f}, nil
}

// Release drops the lock. It is safe to call twice.
func (l *Lock) Release() error {
	if l == nil || l.f == nil {
		return nil
	}
	f := l.f
	l.f = nil
	_ = unlock(f)
	return f.Close()
}

func prepareDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("creating the lock directory: %w", err)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("lock directory %s is not a plain directory (a symbolic link is refused)", dir)
	}
	// Anyone who can write here, or who owns it, could hold our locks and stop every backup.
	if err := checkPrivate(fi); err != nil {
		return fmt.Errorf("lock directory %s: %w: choose a private directory (mode 0700, yours) with lock_dir", dir, err)
	}
	return nil
}

func writeHolder(f *os.File, command string) {
	h := Holder{PID: os.Getpid(), Command: command, Since: time.Now().UTC()}
	b, err := json.Marshal(h)
	if err != nil {
		return
	}
	// Best effort: the lock itself is the truth, this is only for messages.
	if err := f.Truncate(0); err == nil {
		_, _ = f.WriteAt(b, 0)
	}
}

func readHolder(f *os.File) *Holder {
	b, err := io.ReadAll(io.LimitReader(io.NewSectionReader(f, 0, 4096), 4096))
	if err != nil || len(b) == 0 {
		return nil
	}
	var h Holder
	if json.Unmarshal(b, &h) != nil {
		return nil
	}
	// Any process of the same user can write this file: show only printable text.
	h.Command = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, h.Command)
	if r := []rune(h.Command); len(r) > 120 {
		h.Command = string(r[:120])
	}
	if h.Since.IsZero() || h.Since.After(time.Now().Add(time.Minute)) {
		h.Since = time.Time{}
	}
	return &h
}
