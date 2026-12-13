//go:build unix

package local

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// pidCatcher passes on the first line the command prints, which is the pid of
// a background process it started.
type pidCatcher struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	seen chan struct{}
	once sync.Once
}

func newPidCatcher() *pidCatcher { return &pidCatcher{seen: make(chan struct{})} }

func (p *pidCatcher) Write(b []byte) (int, error) {
	p.mu.Lock()
	p.buf.Write(b)
	hasLine := bytes.IndexByte(p.buf.Bytes(), '\n') >= 0
	p.mu.Unlock()
	if hasLine {
		p.once.Do(func() { close(p.seen) })
	}
	return len(b), nil
}

func (p *pidCatcher) pid(t *testing.T) int {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	pid, err := strconv.Atoi(strings.TrimSpace(p.buf.String()))
	if err != nil {
		t.Fatalf("background pid %q: %v", p.buf.String(), err)
	}
	return pid
}

// runThenCancel starts script, waits until it printed a background pid, cancels,
// and returns Run's error and that pid.
func runThenCancel(t *testing.T, script string) (int, error) {
	t.Helper()
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		t.Skip("needs /proc")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pc := newPidCatcher()
	e := &Executor{waitDelay: 300 * time.Millisecond}

	done := make(chan error, 1)
	go func() { done <- e.Run(ctx, []string{"sh", "-c", script}, nil, nil, pc) }()

	select {
	case <-pc.seen:
	case <-time.After(10 * time.Second):
		t.Fatal("command never printed its background pid")
	}
	cancel()
	select {
	case err := <-done:
		return pc.pid(t), err
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after cancellation")
		return 0, nil
	}
}

func waitDead(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for alive(pid) {
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("process %d survived cancellation", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestCancelKillsGrandchildren(t *testing.T) {
	t.Parallel()

	pid, err := runThenCancel(t, "sleep 60 & echo $!; wait")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	waitDead(t, pid)
}

func TestCancelKillsGrandchildrenThatIgnoreSIGTERM(t *testing.T) {
	t.Parallel()

	// The inner shell ignores SIGTERM, and so does the sleep it starts.
	pid, err := runThenCancel(t, `sh -c 'trap "" TERM; sleep 60' & echo $!; wait`)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	waitDead(t, pid)
}

func TestExitBeforeReadingBlockedInputIsAnError(t *testing.T) {
	t.Parallel()

	// A producer that is slow or stuck: the command exits 0 without reading it.
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()
	start := time.Now()
	err := New().Run(context.Background(), []string{"sh", "-c", "exit 0"}, nil, pr, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "before reading all of its input") {
		t.Errorf("err = %v, want an early-exit error", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("Run took %v to notice", d)
	}
}

func TestCleanInputThroughPipeSucceeds(t *testing.T) {
	t.Parallel()

	pr, pw := io.Pipe()
	go func() {
		for range 50 {
			_, _ = pw.Write(bytes.Repeat([]byte("x"), 1024))
			time.Sleep(time.Millisecond)
		}
		_ = pw.Close()
	}()
	var out bytes.Buffer
	if err := New().Run(context.Background(), []string{"cat"}, nil, pr, &out); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 50*1024 {
		t.Errorf("got %d bytes, want %d", out.Len(), 50*1024)
	}
}

// A stdout writer that is mid-Write when the context is cancelled holds Run
// until the Write returns, and nothing is written after Run returns.
func TestRunWaitsForInFlightStdoutWrite(t *testing.T) {
	t.Parallel()

	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	var lateWrite atomic.Bool
	var returned atomic.Bool
	w := writerFunc(func(p []byte) (int, error) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		if returned.Load() {
			lateWrite.Store(true)
		}
		return len(p), nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		err := (&Executor{waitDelay: 200 * time.Millisecond}).Run(ctx, []string{"yes"}, nil, nil, w)
		returned.Store(true)
		done <- err
	}()

	<-entered
	cancel()
	select {
	case err := <-done:
		t.Fatalf("Run returned (%v) while a Write was still in flight", err)
	case <-time.After(500 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after the writer unblocked")
	}
	if lateWrite.Load() {
		t.Error("a Write completed after Run returned")
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// alive reports whether pid is a running (non-zombie) process.
func alive(pid int) bool {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	s := string(data)
	i := strings.LastIndexByte(s, ')')
	return i >= 0 && i+2 < len(s) && s[i+2] != 'Z'
}
