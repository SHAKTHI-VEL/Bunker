package scheduler

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestNewRejectsBadJobs(t *testing.T) {
	t.Parallel()

	ok := func(context.Context) error { return nil }
	tests := []struct {
		name string
		jobs []Job
		want string
	}{
		{"bad spec", []Job{{Name: "a", Spec: "not a cron", Run: ok}}, "schedule"},
		{"six fields", []Job{{Name: "a", Spec: "0 0 2 * * *", Run: ok}}, "schedule"},
		{"no name", []Job{{Spec: "* * * * *", Run: ok}}, "needs a name"},
		{"no function", []Job{{Name: "a", Spec: "* * * * *"}}, "needs a name"},
		{"duplicate", []Job{{Name: "a", Spec: "* * * * *", Run: ok}, {Name: "a", Spec: "* * * * *", Run: ok}}, "duplicate"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := New(quietLog(), tt.jobs); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestNextHonoursTimezone(t *testing.T) {
	t.Parallel()

	kolkata, err := time.LoadLocation("Asia/Kolkata")
	if err != nil {
		t.Skip("no tzdata on this machine")
	}
	s, err := New(quietLog(), []Job{{Name: "nightly", Spec: "30 2 * * *", Location: kolkata, Run: func(context.Context) error { return nil }}})
	if err != nil {
		t.Fatal(err)
	}
	next := s.Next()["nightly"].In(kolkata)
	if next.Hour() != 2 || next.Minute() != 30 {
		t.Errorf("next run = %v, want 02:30 in Asia/Kolkata", next)
	}
	if !next.After(time.Now()) {
		t.Errorf("next run %v is not in the future", next)
	}
}

func TestJobRunsOnSchedule(t *testing.T) {
	t.Parallel()

	var runs atomic.Int32
	s, err := New(quietLog(), []Job{{Name: "tick", Spec: "@every 1s", Run: func(context.Context) error { runs.Add(1); return nil }}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3500*time.Millisecond)
	defer cancel()
	if err := s.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := runs.Load(); n < 2 || n > 4 {
		t.Errorf("runs = %d, want about 3 in 3.5s", n)
	}
}

// A job slower than its interval is skipped, never run twice at once.
func TestOverlappingRunIsSkipped(t *testing.T) {
	t.Parallel()

	var buf lockedBuf
	log := slog.New(slog.NewTextHandler(&buf, nil))
	var current, peak, runs atomic.Int32
	s, err := New(log, []Job{{Name: "slow", Spec: "@every 1s", Run: func(ctx context.Context) error {
		runs.Add(1)
		n := current.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		defer current.Add(-1)
		<-ctx.Done() // outlasts every tick; only the shutdown ends it
		return nil
	}}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3200*time.Millisecond)
	defer cancel()
	_ = s.Run(ctx)
	if peak.Load() != 1 {
		t.Errorf("%d runs overlapped", peak.Load())
	}
	if runs.Load() != 1 {
		t.Errorf("runs = %d, want 1 (later ticks skipped)", runs.Load())
	}
	if !strings.Contains(buf.String(), "skipping a scheduled run") {
		t.Errorf("no skip warning in the log:\n%s", buf.String())
	}
}

func TestPanicAndErrorDoNotStopTheScheduler(t *testing.T) {
	t.Parallel()

	var buf lockedBuf
	log := slog.New(slog.NewTextHandler(&buf, nil))
	var panics, fails atomic.Int32
	s, err := New(log, []Job{
		{Name: "panics", Spec: "@every 1s", Run: func(context.Context) error { panics.Add(1); panic("boom") }},
		{Name: "fails", Spec: "@every 1s", Run: func(context.Context) error { fails.Add(1); return errors.New("pg_dump exited 1") }},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	_ = s.Run(ctx)
	if panics.Load() < 2 || fails.Load() < 2 {
		t.Errorf("panics = %d, fails = %d: both jobs must keep being scheduled", panics.Load(), fails.Load())
	}
	for _, want := range []string{"scheduled run panicked", "scheduled run failed", "pg_dump exited 1"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("log lacks %q:\n%s", want, buf.String())
		}
	}
}

// Cancelling cancels the running job and Run waits for it to finish its cleanup.
func TestShutdownCancelsAndWaitsForRunningJobs(t *testing.T) {
	t.Parallel()

	started := make(chan struct{})
	var cleaned atomic.Bool
	s, err := New(quietLog(), []Job{{Name: "long", Spec: "@every 1s", Run: func(ctx context.Context) error {
		close(started)
		<-ctx.Done()
		time.Sleep(300 * time.Millisecond) // cleanup after the cancel, such as removing a partial object
		cleaned.Store(true)
		return ctx.Err()
	}}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = s.Run(ctx); close(done) }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the job never started")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
	}
	if !cleaned.Load() {
		t.Error("Run returned before the cancelled job finished its cleanup")
	}
}

func TestRunTwiceIsRefused(t *testing.T) {
	t.Parallel()

	s, err := New(quietLog(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Run(ctx); err == nil {
		t.Error("a second Run was accepted")
	}
}

type lockedBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// A run that ends because the daemon is stopping is "stopped", not "failed".
func TestShutdownCancellationIsNotLoggedAsAFailure(t *testing.T) {
	t.Parallel()

	var buf lockedBuf
	log := slog.New(slog.NewTextHandler(&buf, nil))
	started := make(chan struct{})
	s, err := New(log, []Job{{Name: "long", Spec: "@every 1s", Run: func(ctx context.Context) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	}}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = s.Run(ctx); close(done) }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the job never started")
	}
	cancel()
	<-done
	out := buf.String()
	if strings.Contains(out, "scheduled run failed") || !strings.Contains(out, "scheduled run stopped by shutdown") {
		t.Errorf("log:\n%s", out)
	}
}
