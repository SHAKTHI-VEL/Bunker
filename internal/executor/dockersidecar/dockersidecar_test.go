package dockersidecar

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/docker/docker/api/types"
	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/pkg/stdcopy"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/executor"
)

// ---- fake daemon ------------------------------------------------------------

// box is one sidecar container in the fake daemon.
type box struct {
	id, name string
	cfg      container.Config
	host     container.HostConfig

	stdinR *io.PipeReader
	stdinW *io.PipeWriter
	outR   *io.PipeReader
	outW   *io.PipeWriter
	stdout io.Writer // stdcopy-framed
	stderr io.Writer

	killed   chan struct{}
	killOnce sync.Once
	done     chan struct{}
	doneOnce sync.Once

	mu         sync.Mutex
	exitCode   int64
	started    bool
	stopped    bool
	removed    bool
	closeWrite atomic.Bool
}

func (b *box) finish(code int64) {
	b.mu.Lock()
	b.exitCode = code
	b.mu.Unlock()
	_ = b.outW.Close()
	b.doneOnce.Do(func() { close(b.done) })
}

func (b *box) kill() { b.killOnce.Do(func() { close(b.killed) }) }

type fakeConn struct {
	net.Conn
	b *box
}

func (c *fakeConn) Write(p []byte) (int, error) { return c.b.stdinW.Write(p) }
func (c *fakeConn) Close() error {
	c.b.outR.CloseWithError(errors.New("use of closed network connection"))
	return nil
}
func (c *fakeConn) CloseWrite() error {
	c.b.closeWrite.Store(true)
	return c.b.stdinW.Close()
}

type fakeDaemon struct {
	mu          sync.Mutex
	boxes       []*box
	images      map[string]bool
	pulled      []string
	pullBody    string // JSON stream returned by ImagePull
	pullErr     error
	target      container.InspectResponse
	program     func(b *box)
	createErr   error
	createAfter bool // the daemon creates the container, then reports createErr
	attachErr   error
	startErr    error
	removeErr   error
	stopCalls   atomic.Int32
	closeCalls  atomic.Int32
}

func newDaemon(program func(b *box)) *fakeDaemon {
	return &fakeDaemon{
		images:  map[string]bool{"postgres:16": true, "postgres:latest": true, "registry.internal/pg:16": true},
		target:  container.InspectResponse{ContainerJSONBase: &container.ContainerJSONBase{ID: "target-id", State: &container.State{Running: true}}},
		program: program,
	}
}

func (d *fakeDaemon) executor(cfg config.Executor) *Executor {
	if cfg.Container == "" && cfg.Label == "" {
		cfg.Container = "db"
	}
	return &Executor{
		cfg:            cfg,
		major:          16,
		newAPI:         func(string) (API, error) { return d, nil },
		cleanupTimeout: 5 * time.Second,
		exitGrace:      5 * time.Second,
	}
}

func (d *fakeDaemon) Close() error { d.closeCalls.Add(1); return nil }

func (d *fakeDaemon) ContainerInspect(_ context.Context, id string) (container.InspectResponse, error) {
	if id == "db" {
		return d.target, nil
	}
	return container.InspectResponse{}, fmt.Errorf("Error response from daemon: No such container: %s", id)
}

func (d *fakeDaemon) ContainerList(context.Context, container.ListOptions) ([]container.Summary, error) {
	return nil, nil
}

func (d *fakeDaemon) ImageExists(_ context.Context, ref string) (bool, error) {
	return d.images[ref], nil
}

func (d *fakeDaemon) ImagePull(_ context.Context, ref string) (io.ReadCloser, error) {
	if d.pullErr != nil {
		return nil, d.pullErr
	}
	d.mu.Lock()
	d.pulled = append(d.pulled, ref)
	d.mu.Unlock()
	return io.NopCloser(strings.NewReader(d.pullBody)), nil
}

func (d *fakeDaemon) ContainerCreate(_ context.Context, cfg *container.Config, host *container.HostConfig, name string) (string, error) {
	if d.createErr != nil && !d.createAfter {
		return "", d.createErr
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	outR, outW := io.Pipe()
	stdinR, stdinW := io.Pipe()
	b := &box{
		id: fmt.Sprintf("box-%d", len(d.boxes)), name: name, cfg: *cfg, host: *host,
		stdinR: stdinR, stdinW: stdinW, outR: outR, outW: outW,
		stdout: stdcopy.NewStdWriter(outW, stdcopy.Stdout),
		stderr: stdcopy.NewStdWriter(outW, stdcopy.Stderr),
		killed: make(chan struct{}), done: make(chan struct{}),
	}
	d.boxes = append(d.boxes, b)
	if d.createErr != nil {
		return "", d.createErr
	}
	return b.id, nil
}

func (d *fakeDaemon) box(id string) *box {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, b := range d.boxes {
		if b.id == id {
			return b
		}
	}
	return nil
}

func (d *fakeDaemon) ContainerAttach(_ context.Context, id string, _ container.AttachOptions) (types.HijackedResponse, error) {
	if d.attachErr != nil {
		return types.HijackedResponse{}, d.attachErr
	}
	b := d.box(id)
	return types.HijackedResponse{Conn: &fakeConn{b: b}, Reader: bufio.NewReader(b.outR)}, nil
}

func (d *fakeDaemon) ContainerStart(_ context.Context, id string) error {
	if d.startErr != nil {
		return d.startErr
	}
	b := d.box(id)
	b.mu.Lock()
	b.started = true
	b.mu.Unlock()
	go d.program(b)
	return nil
}

func (d *fakeDaemon) ContainerWait(ctx context.Context, id string) (int64, error) {
	b := d.box(id)
	select {
	case <-b.done:
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.exitCode, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (d *fakeDaemon) ContainerStop(ctx context.Context, id string, _ time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d.stopCalls.Add(1)
	b := d.box(id)
	b.mu.Lock()
	b.stopped = true
	b.mu.Unlock()
	b.kill()
	return nil
}

func (d *fakeDaemon) ContainerRemove(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err // cleanup must not run on the cancelled run context
	}
	if d.removeErr != nil {
		return d.removeErr
	}
	b := d.box(id)
	if b == nil { // removal by name after a failed create
		for _, x := range d.boxesCreated() {
			if x.name == id {
				b = x
			}
		}
	}
	if b == nil {
		return nil
	}
	b.mu.Lock()
	b.removed = true
	b.mu.Unlock()
	b.kill() // force removal kills it
	return nil
}

func (d *fakeDaemon) boxesCreated() []*box {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]*box(nil), d.boxes...)
}

// requireAllRemoved fails the test if any sidecar the executor created still exists.
func (d *fakeDaemon) requireAllRemoved(t *testing.T) {
	t.Helper()
	for _, b := range d.boxesCreated() {
		b.mu.Lock()
		removed := b.removed
		b.mu.Unlock()
		if !removed {
			t.Errorf("sidecar %s was left behind", b.name)
		}
	}
}

var errBoom = errors.New("boom")

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errBoom }

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errBoom }

func run(d *fakeDaemon, argv []string, env map[string]string, stdin io.Reader, stdout io.Writer) error {
	return d.executor(config.Executor{}).Run(context.Background(), argv, env, stdin, stdout)
}

// ---- configuration of the sidecar --------------------------------------------

func TestSidecarContainerConfig(t *testing.T) {
	t.Parallel()

	d := newDaemon(func(b *box) {
		_, _ = io.Copy(io.Discard, b.stdinR)
		b.finish(0)
	})
	argv := []string{"pg_dump", "-Fc", "-h", "localhost"}
	if err := run(d, argv, map[string]string{"PGPASSWORD": "s3cret-value"}, strings.NewReader("in"), io.Discard); err != nil {
		t.Fatal(err)
	}
	boxes := d.boxesCreated()
	if len(boxes) != 1 {
		t.Fatalf("created %d containers, want 1", len(boxes))
	}
	b := boxes[0]

	if got := string(b.host.NetworkMode); got != "container:target-id" {
		t.Errorf("NetworkMode = %q, want it to join the target's network", got)
	}
	if b.cfg.Image != "postgres:16" {
		t.Errorf("Image = %q, want postgres:16", b.cfg.Image)
	}
	if strings.Join(b.cfg.Entrypoint, " ") != strings.Join(argv, " ") || len(b.cfg.Cmd) != 0 {
		t.Errorf("Entrypoint = %v, Cmd = %v: the command must be the entrypoint, with no image CMD", b.cfg.Entrypoint, b.cfg.Cmd)
	}
	if b.cfg.Tty {
		t.Error("Tty must be false: a TTY corrupts binary dumps")
	}
	if !b.cfg.AttachStdin || !b.cfg.OpenStdin || !b.cfg.StdinOnce || !b.cfg.AttachStdout || !b.cfg.AttachStderr {
		t.Errorf("attach flags wrong: %+v", b.cfg)
	}
	if strings.Join(b.cfg.Env, " ") != "PGPASSWORD=s3cret-value" {
		t.Errorf("Env = %v", b.cfg.Env)
	}
	if strings.Contains(strings.Join(b.cfg.Entrypoint, " "), "s3cret-value") {
		t.Error("the password must not be in argv")
	}
	if b.cfg.Labels[LabelKey] == "" {
		t.Errorf("Labels = %v, want the %s marker so strays can be found", b.cfg.Labels, LabelKey)
	}
	if !b.host.ReadonlyRootfs || len(b.host.CapDrop) != 1 || b.host.CapDrop[0] != "ALL" ||
		len(b.host.SecurityOpt) != 1 || b.host.SecurityOpt[0] != "no-new-privileges" {
		t.Errorf("sidecar is not locked down: %+v", b.host)
	}
	if b.host.Init == nil || !*b.host.Init || b.host.PidsLimit == nil || *b.host.PidsLimit <= 0 {
		t.Errorf("want Init and a pids limit, got %+v", b.host)
	}
	if b.host.LogConfig.Type != "none" {
		t.Errorf("LogConfig = %q: the daemon would write the whole dump to a log file on disk", b.host.LogConfig.Type)
	}
	if !strings.HasPrefix(b.name, "bunker-sidecar-") {
		t.Errorf("name = %q", b.name)
	}

	// Without stdin, stdin is not attached.
	d2 := newDaemon(func(b *box) { b.finish(0) })
	if err := run(d2, []string{"true"}, nil, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	if c := d2.boxesCreated()[0].cfg; c.AttachStdin || c.OpenStdin {
		t.Errorf("stdin must not be attached when there is none: %+v", c)
	}
}

func TestImageSelection(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		cfg   config.Executor
		major int
		want  string
	}{
		{name: "bound to the server major", cfg: config.Executor{Container: "db"}, major: 14, want: "postgres:14"},
		{name: "unbound probes with latest", cfg: config.Executor{Container: "db"}, major: 0, want: "postgres:latest"},
		{name: "custom repository", cfg: config.Executor{Container: "db", Image: "registry.internal/pg"}, major: 17, want: "registry.internal/pg:17"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e, err := New(tt.cfg)
			if err != nil {
				t.Fatal(err)
			}
			e.major = tt.major
			if got := e.image(); got != tt.want {
				t.Errorf("image() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestForServerMajorReturnsABoundCopy(t *testing.T) {
	t.Parallel()

	var base executor.Executor
	base, err := Factory(config.Executor{Container: "orders-postgres"})
	if err != nil {
		t.Fatal(err)
	}
	aware, ok := base.(executor.ServerAware)
	if !ok {
		t.Fatal("docker-sidecar must implement executor.ServerAware")
	}
	bound := aware.ForServerMajor(15)

	if !strings.Contains(bound.Describe(), "postgres:15") || !strings.Contains(bound.Describe(), "docker-sidecar:orders-postgres") {
		t.Errorf("bound Describe = %q", bound.Describe())
	}
	if base.Describe() != "docker-sidecar:orders-postgres" {
		t.Errorf("the receiver must stay unbound, got %q", base.Describe())
	}
}

func TestNewValidates(t *testing.T) {
	t.Parallel()

	for _, cfg := range []config.Executor{{}, {Container: "a", Label: "b=c"}} {
		if _, err := New(cfg); err == nil {
			t.Errorf("New(%+v) should fail", cfg)
		}
	}
	e, _ := New(config.Executor{Label: "app=orders"})
	if !strings.Contains(e.Describe(), "docker-sidecar:label=app=orders") {
		t.Errorf("Describe = %q", e.Describe())
	}
}

// ---- image pulling ------------------------------------------------------------

func TestImagePulling(t *testing.T) {
	t.Parallel()

	t.Run("present image is not pulled", func(t *testing.T) {
		t.Parallel()
		d := newDaemon(func(b *box) { b.finish(0) })
		if err := run(d, []string{"true"}, nil, nil, io.Discard); err != nil {
			t.Fatal(err)
		}
		if len(d.pulled) != 0 {
			t.Errorf("pulled %v", d.pulled)
		}
	})

	t.Run("missing image is pulled", func(t *testing.T) {
		t.Parallel()
		d := newDaemon(func(b *box) { b.finish(0) })
		d.images = map[string]bool{}
		d.pullBody = `{"status":"Pulling from library/postgres"}` + "\n" + `{"status":"Download complete"}` + "\n"
		if err := run(d, []string{"true"}, nil, nil, io.Discard); err != nil {
			t.Fatal(err)
		}
		if len(d.pulled) != 1 || d.pulled[0] != "postgres:16" {
			t.Errorf("pulled %v, want postgres:16", d.pulled)
		}
	})

	t.Run("error inside the pull stream", func(t *testing.T) {
		t.Parallel()
		d := newDaemon(func(b *box) { b.finish(0) })
		d.images = map[string]bool{}
		d.pullBody = `{"status":"Pulling"}` + "\n" + `{"error":"manifest unknown","errorDetail":{"message":"manifest unknown"}}` + "\n"
		err := run(d, []string{"true"}, nil, nil, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "manifest unknown") ||
			!strings.Contains(err.Error(), "docker pull postgres:16") || !strings.Contains(err.Error(), "executor.image") {
			t.Errorf("err = %v, want the pull error with fixes", err)
		}
		if len(d.boxesCreated()) != 0 {
			t.Error("no container should be created when the image is unavailable")
		}
	})

	t.Run("pull request fails", func(t *testing.T) {
		t.Parallel()
		d := newDaemon(func(b *box) { b.finish(0) })
		d.images = map[string]bool{}
		d.pullErr = errors.New("no route to host")
		err := run(d, []string{"true"}, nil, nil, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "no route to host") || !strings.Contains(err.Error(), "docker pull postgres:16") {
			t.Errorf("err = %v", err)
		}
	})
}

// ---- running ------------------------------------------------------------------

func TestDemuxAndSuccess(t *testing.T) {
	t.Parallel()

	d := newDaemon(func(b *box) {
		_, _ = b.stdout.Write([]byte("DUMP-BYTES"))
		_, _ = b.stderr.Write([]byte("a warning"))
		_, _ = b.stdout.Write([]byte("-MORE"))
		b.finish(0)
	})
	var out bytes.Buffer
	if err := run(d, []string{"pg_dump"}, nil, nil, &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != "DUMP-BYTES-MORE" {
		t.Errorf("stdout = %q: stderr must never mix into the dump", out.String())
	}
	d.requireAllRemoved(t)
	if d.stopCalls.Load() != 0 {
		t.Error("a successful run needs no stop")
	}
}

func TestNonZeroExitIsAnErrorAndRemoves(t *testing.T) {
	t.Parallel()

	const secret = "hunter2hunter2"
	d := newDaemon(func(b *box) {
		_, _ = b.stdout.Write([]byte("partial"))
		_, _ = b.stderr.Write([]byte("fatal: password=" + secret + " url=postgres://u:" + secret + "@h/d\n"))
		b.finish(3)
	})
	err := run(d, []string{"pg_dump"}, map[string]string{"PGPASSWORD": secret}, nil, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "exit status 3") || !strings.Contains(err.Error(), "fatal:") {
		t.Fatalf("err = %v, want exit status 3 with the stderr text", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error leaks the secret: %v", err)
	}
	d.requireAllRemoved(t)
}

func TestStdinDeliveredAndHalfClosed(t *testing.T) {
	t.Parallel()

	d := newDaemon(func(b *box) {
		_, _ = io.Copy(b.stdout, b.stdinR) // cat: ends only when stdin is half-closed
		b.finish(0)
	})
	var out bytes.Buffer
	if err := run(d, []string{"cat"}, nil, strings.NewReader("hello"), &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != "hello" || !d.boxesCreated()[0].closeWrite.Load() {
		t.Errorf("stdout = %q, closeWrite = %v", out.String(), d.boxesCreated()[0].closeWrite.Load())
	}
	d.requireAllRemoved(t)
}

func TestStdinReadFailureStopsWithoutCleanEOF(t *testing.T) {
	t.Parallel()

	d := newDaemon(func(b *box) {
		if _, err := io.Copy(io.Discard, b.stdinR); err == nil {
			_, _ = b.stdout.Write([]byte("clean-eof")) // only reached on a (wrong) clean EOF
		}
		select {
		case <-b.killed:
			b.finish(143)
		case <-time.After(2 * time.Second):
			b.finish(0) // a regression fails the assertions below instead of hanging
		}
	})
	var out bytes.Buffer
	in := io.MultiReader(strings.NewReader("some"), errReader{})
	err := run(d, []string{"psql"}, nil, in, &out)
	if !errors.Is(err, errBoom) {
		t.Errorf("err = %v, want it to wrap the read error", err)
	}
	if strings.Contains(out.String(), "clean-eof") || d.boxesCreated()[0].closeWrite.Load() {
		t.Error("the command was given a clean end of input after the reader failed")
	}
	d.requireAllRemoved(t)
}

func TestExitBeforeReadingInputIsAnError(t *testing.T) {
	t.Parallel()

	d := newDaemon(func(b *box) { b.finish(0) }) // exits 0 without reading
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()
	err := run(d, []string{"psql"}, nil, pr, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "before reading all of its input") {
		t.Errorf("err = %v, want an early-exit error", err)
	}
	d.requireAllRemoved(t)
}

func TestCancellationStopsAndRemoves(t *testing.T) {
	t.Parallel()

	started := make(chan struct{})
	d := newDaemon(func(b *box) {
		close(started)
		<-b.killed
		b.finish(143)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { <-started; cancel() }()

	err := d.executor(config.Executor{}).Run(ctx, []string{"pg_dump"}, nil, nil, io.Discard)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if d.stopCalls.Load() != 1 {
		t.Errorf("stop called %d times, want 1 (SIGTERM before SIGKILL)", d.stopCalls.Load())
	}
	d.requireAllRemoved(t)
}

func TestStdoutWriteFailureStopsAndRemoves(t *testing.T) {
	t.Parallel()

	d := newDaemon(func(b *box) {
		chunk := bytes.Repeat([]byte("x"), 1024)
		for {
			if _, err := b.stdout.Write(chunk); err != nil {
				break // connection closed by bunker
			}
		}
		<-b.killed
		b.finish(143)
	})
	err := run(d, []string{"pg_dump"}, nil, nil, failingWriter{})
	if !errors.Is(err, errBoom) {
		t.Errorf("err = %v, want it to wrap the write error", err)
	}
	d.requireAllRemoved(t)
}

// Every failure after the container exists must still remove it.
func TestFailuresAfterCreateStillRemoveTheContainer(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		setup   func(d *fakeDaemon)
		wantErr string
	}{
		{name: "attach fails", setup: func(d *fakeDaemon) { d.attachErr = errors.New("hijack failed") }, wantErr: "attaching to the sidecar: hijack failed"},
		{name: "start fails", setup: func(d *fakeDaemon) { d.startErr = errors.New("OCI runtime create failed") }, wantErr: "starting the sidecar: OCI runtime create failed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := newDaemon(func(b *box) { b.finish(0) })
			tt.setup(d)
			err := run(d, []string{"pg_dump"}, nil, nil, io.Discard)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("err = %v, want %q", err, tt.wantErr)
			}
			if len(d.boxesCreated()) != 1 {
				t.Fatalf("created %d containers, want 1", len(d.boxesCreated()))
			}
			d.requireAllRemoved(t)
		})
	}
}

func TestFailedRemovalIsReportedWithTheFix(t *testing.T) {
	t.Parallel()

	t.Run("after a failed run", func(t *testing.T) {
		t.Parallel()
		d := newDaemon(func(b *box) { b.finish(2) })
		d.removeErr = errors.New("device or resource busy")
		err := run(d, []string{"pg_dump"}, nil, nil, io.Discard)
		name := d.boxesCreated()[0].name
		if err == nil || !strings.Contains(err.Error(), "exit status 2") ||
			!strings.Contains(err.Error(), "docker rm -f "+name) {
			t.Errorf("err = %v, want the run error plus how to remove %s", err, name)
		}
	})

	t.Run("after success the dump still succeeds", func(t *testing.T) {
		t.Parallel()
		d := newDaemon(func(b *box) { b.finish(0) })
		d.removeErr = errors.New("device or resource busy")
		if err := run(d, []string{"pg_dump"}, nil, nil, io.Discard); err != nil {
			t.Errorf("a finished dump must not fail because cleanup did: %v", err)
		}
	})
}

func TestTargetErrorsCreateNothing(t *testing.T) {
	t.Parallel()

	d := newDaemon(func(b *box) { b.finish(0) })
	e := d.executor(config.Executor{Container: "no-such-container"})
	err := e.Run(context.Background(), []string{"true"}, nil, nil, io.Discard)
	if err == nil || len(d.boxesCreated()) != 0 {
		t.Errorf("err = %v, containers = %d: nothing should be created for a missing target", err, len(d.boxesCreated()))
	}

	d.target.State.Running = false
	err = d.executor(config.Executor{Container: "db"}).Run(context.Background(), []string{"true"}, nil, nil, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "not running") || len(d.boxesCreated()) != 0 {
		t.Errorf("err = %v", err)
	}
}

func TestCreateFailureHasNothingToRemove(t *testing.T) {
	t.Parallel()

	d := newDaemon(func(b *box) { b.finish(0) })
	d.createErr = errors.New("name already in use")
	err := run(d, []string{"pg_dump"}, nil, nil, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "creating the sidecar container from postgres:16") {
		t.Errorf("err = %v", err)
	}
}

func TestInvalidInput(t *testing.T) {
	t.Parallel()

	d := newDaemon(func(b *box) { b.finish(0) })
	if err := run(d, nil, nil, nil, io.Discard); err == nil {
		t.Error("empty command should fail")
	}
	if err := run(d, []string{"x"}, map[string]string{"A=B": "c"}, nil, io.Discard); err == nil {
		t.Error("bad env name should fail")
	}
	if len(d.boxesCreated()) != 0 {
		t.Error("invalid input must not create containers")
	}
}

func TestConnectionIsClosed(t *testing.T) {
	t.Parallel()

	d := newDaemon(func(b *box) { b.finish(0) })
	if err := run(d, []string{"true"}, nil, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	if d.closeCalls.Load() != 1 {
		t.Errorf("client closed %d times, want 1", d.closeCalls.Load())
	}
}

func TestCreateErrorAfterDaemonCreatedItStillRemoves(t *testing.T) {
	t.Parallel()

	d := newDaemon(func(b *box) { b.finish(0) })
	d.createAfter = true
	d.createErr = errors.New("connection reset")
	err := run(d, []string{"pg_dump"}, nil, nil, io.Discard)
	if err == nil || len(d.boxesCreated()) != 1 {
		t.Fatalf("err = %v, boxes = %d", err, len(d.boxesCreated()))
	}
	d.requireAllRemoved(t)
}

func TestTruncatedStreamIsNotSuccess(t *testing.T) {
	t.Parallel()

	release := make(chan struct{})
	d := newDaemon(func(b *box) {
		_, _ = b.stdout.Write([]byte("half"))
		_ = b.outW.Close() // stream drops cleanly while the command still runs
		<-release
		b.finish(0)
	})
	defer close(release)
	e := d.executor(config.Executor{})
	e.exitGrace = 100 * time.Millisecond
	err := e.Run(context.Background(), []string{"pg_dump"}, nil, nil, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "still running") {
		t.Errorf("err = %v, want a truncated-output error", err)
	}
	d.requireAllRemoved(t)
}
