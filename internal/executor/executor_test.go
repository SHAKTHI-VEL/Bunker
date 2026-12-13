package executor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/YOUR_ORG/bunker/internal/config"
)

type fakeExec struct{ desc string }

func (fakeExec) Run(context.Context, []string, map[string]string, io.Reader, io.Writer) error {
	return nil
}
func (f fakeExec) Describe() string { return f.desc }

var counter atomic.Int64

func uniq(prefix string) string { return fmt.Sprintf("%s-%d", prefix, counter.Add(1)) }

func TestNew(t *testing.T) {
	t.Parallel()

	ok, fail, nilExec := uniq("fake-ok"), uniq("fake-fail"), uniq("fake-nil")
	Register(ok, func(cfg config.Executor) (Executor, error) {
		return fakeExec{desc: "fake:" + cfg.Container}, nil
	})
	boom := errors.New("docker not reachable")
	Register(fail, func(config.Executor) (Executor, error) { return nil, boom })
	Register(nilExec, func(config.Executor) (Executor, error) { return nil, nil })

	e, err := New(config.Executor{Type: ok, Container: "pg"})
	if err != nil || e.Describe() != "fake:pg" {
		t.Fatalf("New = %v, %v", e, err)
	}
	if _, err := New(config.Executor{Type: fail}); !errors.Is(err, boom) || !strings.Contains(err.Error(), "creating "+fail+" executor") {
		t.Errorf("err = %v, want wrapped factory error", err)
	}
	if _, err := New(config.Executor{Type: nilExec}); err == nil || !strings.Contains(err.Error(), "factory returned no executor") {
		t.Errorf("err = %v, want nil-result error", err)
	}
	if _, err := New(config.Executor{Type: "ssh"}); err == nil || !strings.Contains(err.Error(), `unknown executor type "ssh"`) {
		t.Errorf("err = %v, want unknown executor type", err)
	}
	if len(Types()) < 3 {
		t.Errorf("Types() = %v", Types())
	}
}
