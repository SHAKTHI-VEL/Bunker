package cli

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/YOUR_ORG/bunker/internal/lock"
)

func holdLock(t *testing.T, e *env, name, command string) *lock.Lock {
	t.Helper()
	l, err := lock.Acquire(e.lockDir, name, command)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Release() })
	return l
}

func TestBackupExitsFourWhileTheDatabaseIsLocked(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	held := holdLock(t, e, "db-orders", "bunker daemon (nightly)")
	code, stdout, stderr := e.run("backup", "--db", "orders")
	if code != ExitLockHeld {
		t.Fatalf("exit = %d, want %d\n%s", code, ExitLockHeld, stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, must stay empty on error", stdout)
	}
	for _, want := range []string{"db-orders", "bunker daemon (nightly)", "pid"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr lacks %q:\n%s", want, stderr)
		}
	}
	if n := countFiles(t, e.root, ""); n != 0 {
		t.Errorf("%d files written by a refused backup", n)
	}

	// Another database is not held up, and the first one runs once the lock is free.
	if code, _, errOut := e.run("backup", "--db", "users"); code != ExitOK {
		t.Errorf("backup of another database exit = %d\n%s", code, errOut)
	}
	_ = held.Release()
	if code, _, errOut := e.run("backup", "--db", "orders"); code != ExitOK {
		t.Errorf("backup after the lock was released exit = %d\n%s", code, errOut)
	}
}

func TestRestoreExitsFourWhileTheDatabaseIsLocked(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	r := e.backup(t, "--db", "orders")
	e.db.restored = false
	holdLock(t, e, "db-orders", "bunker backup")
	code, _, stderr := e.run("restore", "--db", "orders", "--key", r.Key)
	if code != ExitLockHeld || !strings.Contains(stderr, "holds the lock") {
		t.Fatalf("exit = %d, stderr = %s", code, stderr)
	}
	if e.db.restored {
		t.Error("the database was touched although the lock was held")
	}
}

// A failed run must not leave the lock behind.
func TestLockIsReleasedAfterAFailedBackup(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	e.db.dumpErr = errors.New("pg_dump: connection lost")
	if code, _, _ := e.run("backup", "--db", "orders"); code != ExitError {
		t.Fatalf("exit = %d, want %d", code, ExitError)
	}
	e.db.dumpErr = nil
	if code, _, stderr := e.run("backup", "--db", "orders"); code != ExitOK {
		t.Errorf("the lock leaked from the failed run: exit = %d\n%s", code, stderr)
	}
}

func TestSecondDaemonExitsFour(t *testing.T) {
	t.Parallel()

	e := newEnv(t, everySecond)
	holdLock(t, e, "daemon", "bunker daemon")
	code, _, stderr := e.runFor(5*time.Second, "daemon")
	if code != ExitLockHeld || !strings.Contains(stderr, `lock for "daemon"`) {
		t.Fatalf("exit = %d, stderr = %s", code, stderr)
	}
	if strings.Contains(stderr, "daemon started") {
		t.Error("a second daemon started")
	}
}

// A scheduled run that finds the database locked by another process fails that
// tick only: the daemon keeps going and writes nothing.
func TestDaemonTickFailsWhileAnotherProcessHoldsTheDatabase(t *testing.T) {
	t.Parallel()

	e := newEnv(t, everySecond)
	e.advancingClock()
	holdLock(t, e, "db-orders", "bunker backup")
	code, _, stderr := e.runFor(2500*time.Millisecond, "daemon")
	if code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, stderr)
	}
	if !strings.Contains(stderr, "scheduled run failed") || !strings.Contains(stderr, "holds the lock") {
		t.Errorf("the refused tick is not in the log:\n%s", stderr)
	}
	if n := countFiles(t, e.root, ""); n != 0 {
		t.Errorf("%d files written while the database was locked", n)
	}
}

// The daemon's own backups must not collide with the daemon lock or each other.
func TestDaemonHoldsItsLockWhileRunningAndReleasesIt(t *testing.T) {
	t.Parallel()

	e := newEnv(t, everySecond)
	e.advancingClock()
	if code, _, stderr := e.runFor(1500*time.Millisecond, "daemon"); code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, stderr)
	}
	l, err := lock.Acquire(e.lockDir, "daemon", "test")
	if err != nil {
		t.Fatalf("the daemon lock was not released at exit: %v", err)
	}
	_ = l.Release()
}

func TestRelativeLockDirIsRejected(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	e.cfgPath = writeConfig(t, goodConfig+"\nlock_dir: relative/locks\n")
	code, _, stderr := e.run("config", "validate")
	if code == ExitOK || !strings.Contains(stderr, "lock_dir") {
		t.Errorf("exit = %d, stderr = %s", code, stderr)
	}
}

// Prune deletes backups, so it waits for no one: while a backup or restore of a database
// holds its lock, a real prune exits 4. A dry run only reads and is not blocked.
func TestPruneExitsFourWhileADatabaseIsLocked(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "retention: {keep_last: 1}")
	e.backup(t, "--db", "orders")
	held := holdLock(t, e, "db-orders", "bunker restore")
	code, _, stderr := e.run("prune")
	if code != ExitLockHeld || !strings.Contains(stderr, "db-orders") {
		t.Fatalf("exit = %d, stderr = %s", code, stderr)
	}
	if code, _, errOut := e.run("prune", "--dry-run"); code != ExitOK {
		t.Errorf("a dry run was blocked by the lock: exit = %d\n%s", code, errOut)
	}
	if code, _, errOut := e.run("prune", "--db", "users"); code != ExitOK {
		t.Errorf("pruning an unlocked database was blocked: exit = %d\n%s", code, errOut)
	}
	_ = held.Release()
	if code, _, errOut := e.run("prune"); code != ExitOK {
		t.Errorf("prune after the lock was released: exit = %d\n%s", code, errOut)
	}
}

// A mistake in the arguments is a usage error whatever the lock says.
func TestUsageErrorsAreNotMaskedByTheLock(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	holdLock(t, e, "db-orders", "bunker backup")
	if code, _, _ := e.run("backup", "--db", "orders", "--compress", "bogus"); code != ExitUsage {
		t.Errorf("backup with a bad --compress exit = %d, want %d", code, ExitUsage)
	}
	if code, _, _ := e.run("backup", "--db", "orders", "--format", "bogus"); code != ExitUsage {
		t.Errorf("backup with a bad --format exit = %d, want %d", code, ExitUsage)
	}
}
