// Package executortest holds the behaviour every executor must have. Each
// executor's tests call Suite with an instance that can run `sh` commands.
package executortest

import (
	"bytes"
	"context"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/YOUR_ORG/bunker/internal/executor"
)

var errBoom = errors.New("boom")

// Suite runs the executor contract tests against e. It needs a POSIX `sh`
// with head, cat, yes, sleep and tr available where e runs commands.
func Suite(t *testing.T, e executor.Executor) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("contract suite uses POSIX shell commands")
	}
	sh := func(script string) []string { return []string{"sh", "-c", script} }
	bg := context.Background

	run := func(name string, f func(t *testing.T)) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f(t)
		})
	}

	run("describe is set", func(t *testing.T) {
		if e.Describe() == "" {
			t.Error("Describe() is empty")
		}
	})

	run("streams stdout while the command is still running", func(t *testing.T) {
		var w stampWriter
		err := e.Run(bg(), sh("printf first; sleep 1; printf second"), nil, nil, &w)
		if err != nil {
			t.Fatal(err)
		}
		end := time.Now()
		if w.firstAt.IsZero() || end.Sub(w.firstAt) < 500*time.Millisecond {
			t.Errorf("first bytes arrived %v before the command finished, want them delivered as produced", end.Sub(w.firstAt))
		}
		if w.buf.String() != "firstsecond" {
			t.Errorf("stdout = %q", w.buf.String())
		}
	})

	run("delivers large output intact", func(t *testing.T) {
		const size = 32 << 20
		var w countingWriter
		if err := e.Run(bg(), sh("head -c 33554432 /dev/zero"), nil, nil, &w); err != nil {
			t.Fatal(err)
		}
		if w.n != size {
			t.Errorf("got %d bytes, want %d", w.n, size)
		}
	})

	run("passes env to the command", func(t *testing.T) {
		var out bytes.Buffer
		env := map[string]string{"PGPASSWORD": "s3cret-value"}
		if err := e.Run(bg(), sh(`printf %s "$PGPASSWORD"`), env, nil, &out); err != nil {
			t.Fatal(err)
		}
		if out.String() != "s3cret-value" {
			t.Errorf("stdout = %q", out.String())
		}
	})

	run("delivers stdin", func(t *testing.T) {
		var out bytes.Buffer
		if err := e.Run(bg(), []string{"cat"}, nil, strings.NewReader("hello"), &out); err != nil {
			t.Fatal(err)
		}
		if out.String() != "hello" {
			t.Errorf("stdout = %q, want hello", out.String())
		}
	})

	run("non-zero exit is an error carrying stderr", func(t *testing.T) {
		err := e.Run(bg(), sh("echo something-went-wrong >&2; exit 3"), nil, nil, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "something-went-wrong") {
			t.Errorf("err = %v, want it to carry the stderr text", err)
		}
	})

	run("non-zero exit after output is still an error", func(t *testing.T) {
		var out bytes.Buffer
		if err := e.Run(bg(), sh("printf partial; exit 1"), nil, nil, &out); err == nil {
			t.Error("a command that failed after writing output must return an error")
		}
	})

	run("stderr in errors is bounded", func(t *testing.T) {
		err := e.Run(bg(), sh(`head -c 200000 /dev/zero | tr '\0' x >&2; exit 1`), nil, nil, io.Discard)
		if err == nil {
			t.Fatal("expected an error")
		}
		if len(err.Error()) > 8<<10 {
			t.Errorf("error is %d bytes, want it bounded", len(err.Error()))
		}
	})

	run("secrets are redacted from errors", func(t *testing.T) {
		const secret = "hunter2hunter2"
		script := `echo "password=` + secret + ` url=postgres://bob:` + secret + `@db/x raw=` + secret + `" >&2; exit 1`
		err := e.Run(bg(), sh(script), map[string]string{"PGPASSWORD": secret}, nil, io.Discard)
		if err == nil {
			t.Fatal("expected an error")
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error leaks the secret: %v", err)
		}
	})

	run("cancellation kills the command", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(bg(), 200*time.Millisecond)
		defer cancel()
		start := time.Now()
		err := e.Run(ctx, []string{"sleep", "60"}, nil, nil, io.Discard)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("err = %v, want it to wrap context.DeadlineExceeded", err)
		}
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("Run took %v to stop after cancellation", d)
		}
	})

	run("stdout write failure kills the command", func(t *testing.T) {
		start := time.Now()
		err := e.Run(bg(), []string{"yes"}, nil, nil, failingWriter{})
		if !errors.Is(err, errBoom) {
			t.Errorf("err = %v, want it to wrap the write error", err)
		}
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("Run took %v to stop after a write failure", d)
		}
	})

	run("stdin read failure never looks like a clean end of input", func(t *testing.T) {
		var out bytes.Buffer
		in := io.MultiReader(strings.NewReader("some input"), errReader{})
		err := e.Run(bg(), sh("cat >/dev/null; echo clean-eof"), nil, in, &out)
		if !errors.Is(err, errBoom) {
			t.Errorf("err = %v, want it to wrap the read error", err)
		}
		if strings.Contains(out.String(), "clean-eof") {
			t.Error("the command saw a normal end of input after the reader failed")
		}
	})

	run("missing command is an error", func(t *testing.T) {
		if err := e.Run(bg(), []string{"definitely-not-a-command-xyz"}, nil, nil, io.Discard); err == nil {
			t.Error("expected an error")
		}
	})

	run("empty command is an error", func(t *testing.T) {
		if err := e.Run(bg(), nil, nil, nil, io.Discard); err == nil {
			t.Error("expected an error")
		}
	})
}

// stampWriter records when the first bytes arrived.
type stampWriter struct {
	firstAt time.Time
	buf     bytes.Buffer
}

func (s *stampWriter) Write(p []byte) (int, error) {
	if s.firstAt.IsZero() {
		s.firstAt = time.Now()
	}
	return s.buf.Write(p)
}

type countingWriter struct{ n int }

func (c *countingWriter) Write(p []byte) (int, error) { c.n += len(p); return len(p), nil }

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errBoom }

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errBoom }
