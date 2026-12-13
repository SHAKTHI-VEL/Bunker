package lock

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestAcquireAndRelease(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	l, err := Acquire(dir, "db-orders", "bunker backup")
	if err != nil {
		t.Fatal(err)
	}
	_, err = Acquire(dir, "db-orders", "bunker restore")
	var held *HeldError
	if !errors.As(err, &held) {
		t.Fatalf("second Acquire = %v, want *HeldError", err)
	}
	if held.ExitCode() != 4 {
		t.Errorf("exit code = %d, want 4", held.ExitCode())
	}
	if held.Holder == nil || held.Holder.PID != os.Getpid() || held.Holder.Command != "bunker backup" {
		t.Errorf("holder = %+v, want this process running %q", held.Holder, "bunker backup")
	}
	for _, want := range []string{"db-orders", "bunker backup", "pid"} {
		if !strings.Contains(held.Error(), want) {
			t.Errorf("message %q lacks %q", held.Error(), want)
		}
	}

	// Another name is independent.
	other, err := Acquire(dir, "db-users", "bunker backup")
	if err != nil {
		t.Fatalf("a different lock was refused: %v", err)
	}
	_ = other.Release()

	if err := l.Release(); err != nil {
		t.Fatal(err)
	}
	if err := l.Release(); err != nil {
		t.Errorf("a second Release returned %v", err)
	}
	again, err := Acquire(dir, "db-orders", "bunker backup")
	if err != nil {
		t.Fatalf("Acquire after Release: %v", err)
	}
	_ = again.Release()
}

func TestInvalidInputIsRefused(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	for _, name := range []string{"", "../x", "a/b", "A", ".hidden", "a b", "a\x00b"} {
		if _, err := Acquire(dir, name, "x"); err == nil {
			t.Errorf("name %q was accepted", name)
		}
	}
	if _, err := Acquire("relative/dir", "ok", "x"); err == nil {
		t.Error("a relative lock directory was accepted")
	}
}

func TestDirectoryIsCreatedPrivate(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "a", "locks")
	l, err := Acquire(dir, "x", "test")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Release() }()
	if runtime.GOOS == "windows" {
		return
	}
	fi, err := os.Stat(dir)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("directory mode = %v, %v; want 0700", fi.Mode().Perm(), err)
	}
	ff, err := os.Stat(filepath.Join(dir, "x.lock"))
	if err != nil || ff.Mode().Perm() != 0o600 {
		t.Errorf("lock file mode = %v, %v; want 0600", ff.Mode().Perm(), err)
	}
}

func TestUnsafeDirectoriesAreRefused(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("permission bits and symbolic links work differently on Windows")
	}

	root := t.TempDir()
	real := filepath.Join(root, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Acquire(link, "x", "t"); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("a symlinked lock directory: err = %v", err)
	}

	open := filepath.Join(root, "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := Acquire(open, "x", "t"); err == nil || !strings.Contains(err.Error(), "writable by others") {
		t.Errorf("a world-writable lock directory: err = %v", err)
	}

	// A planted symlink at the lock file's own path is not followed.
	victim := filepath.Join(root, "victim")
	if err := os.WriteFile(victim, []byte("do not touch"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(real, "planted.lock")); err != nil {
		t.Fatal(err)
	}
	if _, err := Acquire(real, "planted", "t"); err == nil {
		t.Error("a symlinked lock file was followed")
	}
	if b, _ := os.ReadFile(victim); string(b) != "do not touch" {
		t.Errorf("the symlink target was modified: %q", b)
	}
}

// The lock must work across real processes and die with its holder, however it dies.
func TestLockSurvivesNothingAcrossProcesses(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses signals")
	}
	dir := t.TempDir()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestHelperHoldLock$")
	cmd.Env = append(os.Environ(), "BUNKER_LOCK_HELPER_DIR="+dir)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	buf := make([]byte, 16)
	n, _ := stdout.Read(buf)
	if !strings.HasPrefix(string(buf[:n]), "held") {
		t.Fatalf("the helper did not take the lock: %q", buf[:n])
	}

	_, err = Acquire(dir, "db-orders", "parent")
	var held *HeldError
	if !errors.As(err, &held) {
		t.Fatalf("Acquire while another process holds it = %v, want *HeldError", err)
	}
	if held.Holder == nil || held.Holder.PID != cmd.Process.Pid || held.Holder.Command != "helper process" {
		t.Errorf("holder = %+v, want pid %d", held.Holder, cmd.Process.Pid)
	}

	// SIGKILL: no deferred cleanup runs, yet the lock must be free.
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	deadline := time.Now().Add(5 * time.Second)
	for {
		l, err := Acquire(dir, "db-orders", "parent")
		if err == nil {
			_ = l.Release()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the lock is still held after its owner was killed: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestHelperHoldLock is the child process of the test above, not a test by itself.
func TestHelperHoldLock(t *testing.T) {
	dir := os.Getenv("BUNKER_LOCK_HELPER_DIR")
	if dir == "" {
		t.Skip("helper process only")
	}
	if _, err := Acquire(dir, "db-orders", "helper process"); err != nil {
		_, _ = os.Stdout.WriteString("failed " + err.Error())
		os.Exit(2)
	}
	_, _ = os.Stdout.WriteString("held\n")
	time.Sleep(time.Minute)
}

// A refused process must leave the holder's file exactly as it was.
func TestRefusedAcquireDoesNotTouchTheHolderFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	l, err := Acquire(dir, "db-orders", "bunker backup")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Release() }()
	path := filepath.Join(dir, "db-orders.lock")
	before, err := os.ReadFile(path)
	if err != nil || len(before) == 0 {
		t.Fatalf("holder file = %q, %v", before, err)
	}
	for i := 0; i < 3; i++ {
		if _, err := Acquire(dir, "db-orders", "intruder"); err == nil {
			t.Fatal("the lock was taken twice")
		}
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(before) {
		t.Errorf("a refused Acquire changed the holder file:\nbefore %q\nafter  %q", before, after)
	}
}

// The holder text is written by another process: show only safe text, and never fail on garbage.
func TestHolderTextIsSanitised(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	l, err := Acquire(dir, "db-orders", "x")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Release() }()
	path := filepath.Join(dir, "db-orders.lock")
	for name, content := range map[string]string{
		"escape codes": `{"pid":7,"command":"evil\u001b[2J\u009b31m\u202e text","since":"2026-12-13T00:00:00Z"}`,
		"garbage":      "\x00\x01\x02 not json",
		"huge":         strings.Repeat("A", 1<<20),
		"empty":        "",
		"future date":  `{"pid":7,"command":"c","since":"2999-01-01T00:00:00Z"}`,
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Acquire(dir, "db-orders", "intruder")
		var held *HeldError
		if !errors.As(err, &held) {
			t.Fatalf("%s: err = %v, want *HeldError", name, err)
		}
		for _, r := range held.Error() {
			if r < 0x20 || (r >= 0x7f && r <= 0x9f) || r == 0x202e {
				t.Errorf("%s: the message holds the control character %U: %q", name, r, held.Error())
			}
		}
		if name == "future date" && strings.Contains(held.Error(), "2999") {
			t.Errorf("an implausible date is shown: %s", held.Error())
		}
		if len(held.Error()) > 600 {
			t.Errorf("%s: the message is %d bytes long", name, len(held.Error()))
		}
	}
}

// Anyone else who could write the directory or the file could hold our locks for ever.
func TestOthersWritableDirectoryAndFileAreRefused(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("permission bits are not meaningful on Windows")
	}

	root := t.TempDir()
	group := filepath.Join(root, "group")
	if err := os.Mkdir(group, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(group, 0o770); err != nil {
		t.Fatal(err)
	}
	if _, err := Acquire(group, "x", "t"); err == nil || !strings.Contains(err.Error(), "writable by others") {
		t.Errorf("a group-writable directory: err = %v", err)
	}

	// A sticky, world-writable directory (like /tmp) is not good enough either.
	sticky := filepath.Join(root, "sticky")
	if err := os.Mkdir(sticky, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sticky, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if _, err := Acquire(sticky, "x", "t"); err == nil {
		t.Error("a sticky world-writable directory was accepted")
	}

	// A lock file pre-created with loose permissions is not used.
	priv := filepath.Join(root, "priv")
	if err := os.Mkdir(priv, 0o700); err != nil {
		t.Fatal(err)
	}
	loose := filepath.Join(priv, "x.lock")
	if err := os.WriteFile(loose, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := Acquire(priv, "x", "t"); err == nil || !strings.Contains(err.Error(), "writable by others") {
		t.Errorf("a world-writable lock file: err = %v", err)
	}
}

// The lock must not leak into child processes: a pg_dump that outlives bunker must not keep it.
func TestLockFileDescriptorIsNotInherited(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		t.Skip("reads /proc")
	}

	dir := t.TempDir()
	l, err := Acquire(dir, "x", "t")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Release() }()
	cmd := exec.CommandContext(t.Context(), "sh", "-c", "ls -l /proc/$$/fd")
	out, err := cmd.Output()
	if err != nil {
		t.Skipf("cannot list the child's descriptors: %v", err)
	}
	if strings.Contains(string(out), "x.lock") {
		t.Errorf("the child inherited the lock file:\n%s", out)
	}
}
