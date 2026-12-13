package auto

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/executor"
	"github.com/YOUR_ORG/bunker/internal/pgtools"
)

// fakeExec records the argv and env it was run with.
type fakeExec struct {
	name  string
	major int
	argv  []string
	env   map[string]string
	calls atomic.Int32
	mu    sync.Mutex // Run may be called concurrently
}

func (f *fakeExec) Run(_ context.Context, argv []string, env map[string]string, _ io.Reader, _ io.Writer) error {
	f.calls.Add(1)
	f.mu.Lock()
	f.argv, f.env = argv, env
	f.mu.Unlock()
	return nil
}
func (f *fakeExec) Describe() string { return f.name }

// fakeSidecar is ServerAware, like the real one.
type fakeSidecar struct{ *fakeExec }

func (f fakeSidecar) ForServerMajor(major int) executor.Executor {
	return fakeSidecar{&fakeExec{name: f.name + "@" + string(rune('0'+major/10)) + string(rune('0'+major%10)), major: major}}
}

var tools16 = &pgtools.Tools{Dir: "/opt/pg16/bin", Major: 16, Version: "16.4",
	PgDump: "/opt/pg16/bin/pg_dump", PgRestore: "/opt/pg16/bin/pg_restore", Psql: "/opt/pg16/bin/psql"}

type rig struct {
	local      *fakeExec
	sidecar    fakeSidecar
	finds      atomic.Int32
	findMajor  int
	findDir    string
	findErr    error
	dockerErr  error
	sidecarCfg config.Executor
}

func (r *rig) deps() Deps {
	return Deps{
		Local: r.local,
		Sidecar: func(cfg config.Executor) (executor.Executor, error) {
			r.sidecarCfg = cfg
			return r.sidecar, nil
		},
		Find: func(_ context.Context, major int, dir string) (*pgtools.Tools, error) {
			r.finds.Add(1)
			r.findMajor, r.findDir = major, dir
			if r.findErr != nil {
				return nil, r.findErr
			}
			return tools16, nil
		},
		DockerReachable: func(context.Context, string) error { return r.dockerErr },
	}
}

func newRig() *rig {
	return &rig{local: &fakeExec{name: "local"}, sidecar: fakeSidecar{&fakeExec{name: "docker-sidecar:db"}}}
}

var missing = &pgtools.ErrMissingDependency{ServerMajor: 16}

func run(t *testing.T, e executor.Executor, argv ...string) error {
	t.Helper()
	return e.Run(context.Background(), argv, map[string]string{"PGPASSWORD": "x"}, nil, io.Discard)
}

func TestPrefersLocalAndUsesFullToolPaths(t *testing.T) {
	t.Parallel()

	r := newRig()
	e, _ := New(config.Executor{Type: "auto", PgBinDir: "/opt/pg16/bin", Container: "db"}, r.deps())
	bound := e.ForServerMajor(16)
	if err := run(t, bound, "pg_dump", "-Fc"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(r.local.argv, " "); got != "/opt/pg16/bin/pg_dump -Fc" {
		t.Errorf("argv = %q, want the full path of pg_dump", got)
	}
	if r.local.env["PGPASSWORD"] != "x" {
		t.Error("env was not passed through")
	}
	if r.findMajor != 16 || r.findDir != "/opt/pg16/bin" {
		t.Errorf("Find(%d, %q): want the server major and pg_bin_dir", r.findMajor, r.findDir)
	}
	if bound.Describe() != "local" {
		t.Errorf("Describe = %q, want the chosen executor", bound.Describe())
	}
	if r.sidecar.calls.Load() != 0 {
		t.Error("sidecar must not be used when local tools are fine")
	}
}

func TestToolNameMapping(t *testing.T) {
	t.Parallel()

	for argv, want := range map[string]string{
		"pg_restore":       "/opt/pg16/bin/pg_restore",
		"psql":             "/opt/pg16/bin/psql",
		"sh":               "sh",
		"/usr/bin/pg_dump": "/usr/bin/pg_dump",
		"./relative/psql":  "./relative/psql",
	} {
		r := newRig()
		e, _ := New(config.Executor{}, r.deps())
		if err := run(t, e.ForServerMajor(16), argv, "arg"); err != nil {
			t.Fatal(err)
		}
		if r.local.argv[0] != want || r.local.argv[1] != "arg" {
			t.Errorf("%s -> %v, want %s first", argv, r.local.argv, want)
		}
	}
}

func TestFallsBackToSidecarBoundToTheServerMajor(t *testing.T) {
	t.Parallel()

	r := newRig()
	r.findErr = missing
	e, _ := New(config.Executor{Type: "auto", Container: "db", Image: "mirror/pg"}, r.deps())
	bound := e.ForServerMajor(14)
	if err := run(t, bound, "pg_dump", "-Fc"); err != nil {
		t.Fatal(err)
	}
	if r.sidecarCfg.Type != "docker-sidecar" || r.sidecarCfg.Container != "db" || r.sidecarCfg.Image != "mirror/pg" {
		t.Errorf("sidecar config = %+v", r.sidecarCfg)
	}
	if r.local.calls.Load() != 0 {
		t.Error("local must not run when its tools are unusable")
	}
	if got := bound.Describe(); got != "docker-sidecar:db@14" {
		t.Errorf("Describe = %q, want the sidecar bound to major 14", got)
	}
}

func TestSidecarGetsBareToolNames(t *testing.T) {
	t.Parallel()

	r := newRig()
	r.findErr = missing
	e, _ := New(config.Executor{Container: "db"}, r.deps())
	bound := e.ForServerMajor(16)
	if err := run(t, bound, "pg_dump", "-Fc"); err != nil {
		t.Fatal(err)
	}
	// The bound copy is a different fakeExec; find it via Describe's source.
	chosen := bound.(*Executor).chosen.(fakeSidecar)
	if chosen.argv[0] != "pg_dump" {
		t.Errorf("argv[0] = %q, want the bare name inside the container image", chosen.argv[0])
	}
}

func TestNeitherWorksExitsWithMissingDependency(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		cfg       config.Executor
		dockerErr error
		want      string
	}{
		{name: "docker unreachable", cfg: config.Executor{Container: "db"}, dockerErr: errors.New("cannot reach the Docker daemon"), want: "cannot reach the Docker daemon"},
		{name: "no target container", cfg: config.Executor{}, want: "executor.container or executor.label"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := newRig()
			r.findErr = missing
			r.dockerErr = tt.dockerErr
			e, _ := New(tt.cfg, r.deps())
			err := run(t, e.ForServerMajor(16), "pg_dump")
			dep, ok := pgtools.AsMissingDependency(err)
			if !ok || dep.ExitCode() != 5 {
				t.Fatalf("err = %v, want a missing-dependency error (exit 5)", err)
			}
			msg := err.Error()
			if !strings.Contains(msg, tt.want) || !strings.Contains(msg, "install-pg-client.sh 16") {
				t.Errorf("message lacks the reason or the fixes:\n%s", msg)
			}
			if r.local.calls.Load()+r.sidecar.calls.Load() != 0 {
				t.Error("nothing should run when neither executor is usable")
			}
		})
	}
}

func TestOtherFindErrorsAreNotHiddenByTheFallback(t *testing.T) {
	t.Parallel()

	r := newRig()
	r.findErr = errors.New("permission denied")
	e, _ := New(config.Executor{Container: "db"}, r.deps())
	err := run(t, e.ForServerMajor(16), "pg_dump")
	if err == nil || !strings.Contains(err.Error(), "permission denied") || r.sidecar.calls.Load() != 0 {
		t.Errorf("err = %v", err)
	}
}

func TestDecisionIsCachedOnlyOnSuccess(t *testing.T) {
	t.Parallel()

	r := newRig()
	r.findErr = missing
	r.dockerErr = errors.New("daemon down")
	e, _ := New(config.Executor{Container: "db"}, r.deps())
	bound := e.ForServerMajor(16)

	if err := run(t, bound, "pg_dump"); err == nil {
		t.Fatal("want an error while nothing works")
	}
	if err := run(t, bound, "pg_dump"); err == nil || r.finds.Load() != 2 {
		t.Errorf("failures must be re-evaluated: finds = %d", r.finds.Load())
	}
	r.findErr, r.dockerErr = nil, nil // the user installed the tools
	for i := 0; i < 3; i++ {
		if err := run(t, bound, "pg_dump"); err != nil {
			t.Fatal(err)
		}
	}
	if r.finds.Load() != 3 {
		t.Errorf("finds = %d, want the successful decision to be cached", r.finds.Load())
	}
}

func TestForServerMajorLeavesTheReceiverUnbound(t *testing.T) {
	t.Parallel()

	r := newRig()
	e, _ := New(config.Executor{}, r.deps())
	_ = run(t, e.ForServerMajor(15), "psql")
	if r.findMajor != 15 {
		t.Errorf("bound executor searched for major %d", r.findMajor)
	}
	if e.Describe() != "auto" {
		t.Errorf("receiver Describe = %q, want it untouched", e.Describe())
	}
	_ = run(t, e, "psql") // unbound: used to ask the server its version
	if r.findMajor != 0 {
		t.Errorf("unbound executor searched for major %d, want 0", r.findMajor)
	}
}

func TestLocalOnlyMode(t *testing.T) {
	t.Parallel()

	r := newRig()
	deps := r.deps()
	deps.Sidecar, deps.Name = nil, "local"
	e, err := New(config.Executor{PgBinDir: "/opt/pg16/bin"}, deps)
	if err != nil {
		t.Fatal(err)
	}
	if e.Describe() != "local" {
		t.Errorf("Describe = %q", e.Describe())
	}
	if err := run(t, e.ForServerMajor(16), "pg_dump"); err != nil || r.local.argv[0] != "/opt/pg16/bin/pg_dump" {
		t.Fatalf("err = %v, argv = %v", err, r.local.argv)
	}

	r = newRig()
	r.findErr = missing
	deps = r.deps()
	deps.Sidecar = nil
	e, _ = New(config.Executor{}, deps)
	err = run(t, e.ForServerMajor(16), "pg_dump")
	if dep, ok := pgtools.AsMissingDependency(err); !ok || dep.ExitCode() != 5 || strings.Contains(err.Error(), "docker-sidecar fallback") {
		t.Errorf("err = %v, want the plain missing-dependency error (exit 5)", err)
	}
	r.local.calls.Store(0)
	if err := run(t, e, "sh", "-c", "true"); err != nil || r.local.calls.Load() != 1 || r.finds.Load() != 1 {
		t.Errorf("a non-pg command in local-only mode must run directly without a tool search: err=%v calls=%d finds=%d", err, r.local.calls.Load(), r.finds.Load())
	}
	err = run(t, e, "psql") // unbound
	if _, ok := pgtools.AsMissingDependency(err); !ok || strings.Contains(err.Error(), "PostgreSQL 0") || strings.Contains(err.Error(), "sh 0") {
		t.Errorf("unbound err = %v", err)
	}
}

func TestNewRequiresALocalImplementation(t *testing.T) {
	t.Parallel()

	if _, err := New(config.Executor{}, Deps{}); err == nil {
		t.Error("New should fail without a local implementation")
	}
}

func TestCancellationIsNotAMissingDependency(t *testing.T) {
	t.Parallel()

	r := newRig()
	ctx, cancel := context.WithCancel(context.Background())
	deps := r.deps()
	deps.Find = func(context.Context, int, string) (*pgtools.Tools, error) {
		cancel() // Ctrl-C while probing: pgtools reports the aborted probe as "not found"
		return nil, missing
	}
	e, _ := New(config.Executor{Container: "db"}, deps)
	err := e.ForServerMajor(16).Run(ctx, []string{"pg_dump"}, nil, nil, io.Discard)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if _, ok := pgtools.AsMissingDependency(err); ok {
		t.Error("a cancelled run must not exit 5 or report missing tools")
	}
}

func TestUnboundErrorDoesNotSuggestMajorZero(t *testing.T) {
	t.Parallel()

	r := newRig()
	r.findErr = &pgtools.ErrMissingDependency{}
	r.dockerErr = errors.New("daemon down")
	e, _ := New(config.Executor{Container: "db"}, r.deps())
	err := run(t, e, "psql")
	if _, ok := pgtools.AsMissingDependency(err); !ok {
		t.Fatalf("err = %v, want exit 5 error", err)
	}
	if strings.Contains(err.Error(), " 0") || strings.Contains(err.Error(), "sh 0") || !strings.Contains(err.Error(), "daemon down") {
		t.Errorf("misleading message: %v", err)
	}
}

func TestNewRejectsContainerAndLabel(t *testing.T) {
	t.Parallel()

	if _, err := New(config.Executor{Container: "a", Label: "b=c"}, newRig().deps()); err == nil {
		t.Error("both container and label should fail at construction, not on the first host without tools")
	}
}

func TestLabelOnlyTargetFallsBack(t *testing.T) {
	t.Parallel()

	r := newRig()
	r.findErr = missing
	e, _ := New(config.Executor{Label: "app=orders"}, r.deps())
	if err := run(t, e.ForServerMajor(16), "pg_dump"); err != nil || r.sidecarCfg.Label != "app=orders" {
		t.Errorf("err = %v, cfg = %+v", err, r.sidecarCfg)
	}
}

func TestSidecarFactoryErrorIsExit5WithReason(t *testing.T) {
	t.Parallel()

	r := newRig()
	r.findErr = missing
	deps := r.deps()
	deps.Sidecar = func(config.Executor) (executor.Executor, error) { return nil, errors.New("bad sidecar config") }
	e, _ := New(config.Executor{Container: "db"}, deps)
	err := run(t, e.ForServerMajor(16), "pg_dump")
	if _, ok := pgtools.AsMissingDependency(err); !ok || !strings.Contains(err.Error(), "bad sidecar config") {
		t.Errorf("err = %v", err)
	}
}

func TestSidecarThatIsNotServerAwareIsUsedAsIs(t *testing.T) {
	t.Parallel()

	r := newRig()
	r.findErr = missing
	plain := &fakeExec{name: "plain-sidecar"}
	deps := r.deps()
	deps.Sidecar = func(config.Executor) (executor.Executor, error) { return plain, nil }
	e, _ := New(config.Executor{Container: "db"}, deps)
	if err := run(t, e.ForServerMajor(16), "pg_dump"); err != nil || plain.calls.Load() != 1 {
		t.Errorf("err = %v, calls = %d", err, plain.calls.Load())
	}
}

func TestConcurrentRunsAndDescribe(t *testing.T) {
	t.Parallel()

	r := newRig()
	e, _ := New(config.Executor{}, r.deps())
	bound := e.ForServerMajor(16)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() { defer wg.Done(); _ = run(t, bound, "pg_dump") }()
		go func() { defer wg.Done(); _ = bound.Describe() }()
	}
	wg.Wait()
	if r.finds.Load() != 1 {
		t.Errorf("finds = %d, want one decision shared by concurrent runs", r.finds.Load())
	}
}
