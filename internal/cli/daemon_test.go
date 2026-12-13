package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// runFor runs the CLI with a context that ends after d, like a SIGTERM would.
func (e *env) runFor(d time.Duration, args ...string) (code int, stdout, stderr string) {
	var so, se bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	code = executeWith(ctx, append([]string{"--config", e.cfgPath}, args...), &so, &se, e.deps)
	return code, so.String(), se.String()
}

// advancingClock moves one hour on every call, so each run's backup gets its own key
// and a later prune sees every earlier backup as old.
func (e *env) advancingClock() {
	var n atomic.Int64
	base := e.now
	e.deps.Now = func() time.Time { return base.Add(time.Duration(n.Add(1)) * time.Hour) }
}

func countFiles(t *testing.T, root, suffix string) int {
	t.Helper()
	n := 0
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, suffix) {
			n++
		}
		return nil
	})
	return n
}

const everySecond = `
schedules:
  - {name: orders-nightly, cron: "@every 1s", database: orders}
`

func TestDaemonRunsBackupsOnSchedule(t *testing.T) {
	t.Parallel()

	e := newEnv(t, everySecond)
	e.advancingClock()
	code, stdout, stderr := e.runFor(2500*time.Millisecond, "daemon")
	if code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, stderr)
	}
	if stdout != "" {
		t.Errorf("stdout must stay empty (rule 4), got %q", stdout)
	}
	for _, want := range []string{"daemon started", "next_run=", "scheduled run starting", "backup complete", "scheduled run finished", "daemon stopped"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("log lacks %q:\n%s", want, stderr)
		}
	}
	if countFiles(t, e.root, ".manifest.json") < 1 || countFiles(t, e.root, ".dump.gz") < 1 {
		t.Errorf("no backup with a manifest was written under %s", e.root)
	}
	if strings.Contains(stderr, "retention applied") {
		t.Error("retention ran although no retention rule is configured")
	}
}

func TestDaemonAppliesRetentionAfterEachBackup(t *testing.T) {
	t.Parallel()

	e := newEnv(t, everySecond+"\nretention: {keep_last: 1}\n")
	e.advancingClock()
	code, _, stderr := e.runFor(3500*time.Millisecond, "daemon")
	if code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, stderr)
	}
	if got := strings.Count(stderr, "backup complete"); got < 2 {
		t.Fatalf("only %d backups ran; the test needs two\n%s", got, stderr)
	}
	if !strings.Contains(stderr, "retention applied") {
		t.Errorf("no retention log:\n%s", stderr)
	}
	// keep_last: 1 leaves the newest good backup; the older ones are gone, manifests included.
	if n := countFiles(t, e.root, ".dump.gz"); n != 1 {
		t.Errorf("%d data objects remain, want 1", n)
	}
	if n := countFiles(t, e.root, ".manifest.json"); n != 1 {
		t.Errorf("%d manifests remain, want 1", n)
	}
}

// A failing run is logged; the daemon keeps going, leaves nothing behind and exits 0.
func TestDaemonSurvivesFailingBackups(t *testing.T) {
	t.Parallel()

	e := newEnv(t, everySecond)
	e.advancingClock()
	e.db.dumpErr = errors.New("pg_dump: connection lost")
	code, _, stderr := e.runFor(2500*time.Millisecond, "daemon")
	if code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, stderr)
	}
	if got := strings.Count(stderr, "scheduled run failed"); got < 2 {
		t.Errorf("%d failures logged, want the job to be tried again on each tick\n%s", got, stderr)
	}
	if !strings.Contains(stderr, "pg_dump: connection lost") {
		t.Errorf("the cause is not in the log:\n%s", stderr)
	}
	if n := countFiles(t, e.root, ""); n != 0 {
		t.Errorf("%d files left behind by failed backups", n)
	}
}

func TestDaemonNeedsSchedules(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "")
	code, _, stderr := e.run("daemon")
	if code != ExitUsage || !strings.Contains(stderr, "no schedules configured") {
		t.Errorf("exit = %d, stderr = %s", code, stderr)
	}
}

// Mistakes a backup would hit at 3 a.m. stop the daemon at start instead.
func TestDaemonPreflight(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, extra, want string
		code              int
	}{
		{"unusable recipient", "encryption: {enabled: true, recipients: [not-a-key]}", "encryption", ExitUsage},
		{"signing without a key file", "signing: {enabled: true, public_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=}", "signing.private_key_file", ExitUsage},
		{"missing signing key", "signing: {enabled: true, private_key_file: /nonexistent/key}", "key", ExitError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, everySecond+"\n"+tt.extra+"\n")
			code, _, stderr := e.runFor(5*time.Second, "daemon")
			if code != tt.code || !strings.Contains(stderr, tt.want) {
				t.Errorf("exit = %d (want %d), stderr = %s", code, tt.code, stderr)
			}
			if strings.Contains(stderr, "daemon started") {
				t.Error("the daemon started despite the failed check")
			}
		})
	}
}

func TestDaemonRejectsBadSchedulesAtValidation(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "schedules:\n  - {name: bad, cron: \"61 * * * *\", database: orders}\n")
	code, _, stderr := e.run("daemon")
	if code == ExitOK || !strings.Contains(stderr, "cron") {
		t.Errorf("exit = %d, stderr = %s", code, stderr)
	}
}

func TestDaemonTakesNoArguments(t *testing.T) {
	t.Parallel()

	e := newEnv(t, everySecond)
	if code, _, _ := e.run("daemon", "extra"); code != ExitUsage {
		t.Errorf("exit = %d, want %d", code, ExitUsage)
	}
}

// Two schedules for one database must not run at once (same-millisecond keys would collide).
func TestDBLocksSerialiseOneDatabaseOnly(t *testing.T) {
	t.Parallel()

	var l dbLocks
	ctx := context.Background()
	rel, err := l.acquire(ctx, "orders")
	if err != nil {
		t.Fatal(err)
	}
	other, err := l.acquire(ctx, "users") // a different database is not held up
	if err != nil {
		t.Fatal(err)
	}
	other()

	got := make(chan struct{})
	go func() {
		r, err := l.acquire(ctx, "orders")
		if err == nil {
			close(got)
			r()
		}
	}()
	select {
	case <-got:
		t.Fatal("a second run of the same database started while the first held the lock")
	case <-time.After(150 * time.Millisecond):
	}
	rel()
	select {
	case <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("the waiting run never started after the lock was released")
	}

	// Waiting ends when the daemon is stopped.
	held, _ := l.acquire(ctx, "orders")
	defer held()
	cctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if _, err := l.acquire(cctx, "orders"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a cancelled wait returned %v", err)
	}
}

func TestDaemonWarnsAboutEvery(t *testing.T) {
	t.Parallel()

	e := newEnv(t, everySecond)
	_, _, stderr := e.runFor(1500*time.Millisecond, "daemon")
	if !strings.Contains(stderr, "@every counts from the moment the daemon starts") {
		t.Errorf("no @every warning:\n%s", stderr)
	}
}

// A shutdown right after a backup must not report retention as failed.
func TestDaemonStopSkipsRetentionQuietly(t *testing.T) {
	t.Parallel()

	e := newEnv(t, "schedules:\n  - {name: orders-often, cron: \"@every 1s\", database: orders}\nretention: {keep_last: 1}\n")
	e.advancingClock()
	_, _, stderr := e.runFor(2500*time.Millisecond, "daemon")
	if strings.Contains(stderr, "applying retention failed") {
		t.Errorf("a stop signal was reported as a retention failure:\n%s", stderr)
	}
}
