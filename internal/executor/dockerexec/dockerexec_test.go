package dockerexec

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
	"github.com/docker/docker/errdefs"
	"github.com/docker/docker/pkg/stdcopy"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/executor/executil"
)

// ---- fake daemon ------------------------------------------------------------

// fakeProc is the "process" behind one exec. A program drives it.
type fakeProc struct {
	id       string
	opts     container.ExecOptions
	isKill   bool
	stdinR   *io.PipeReader
	stdinW   *io.PipeWriter
	outR     *io.PipeReader
	outW     *io.PipeWriter
	stdout   io.Writer // stdcopy-framed
	stderr   io.Writer
	killed   chan struct{}
	killOnce sync.Once

	mu          sync.Mutex
	exitCode    int
	running     bool
	runningPoll int // ExecInspect reports Running this many times first
	closeWrite  atomic.Bool
}

func (p *fakeProc) finish(code int) {
	p.mu.Lock()
	p.exitCode, p.running = code, false
	p.mu.Unlock()
	_ = p.outW.Close()
}

func (p *fakeProc) kill() { p.killOnce.Do(func() { close(p.killed) }) }

func (p *fakeProc) marker() string {
	for _, kv := range p.opts.Env {
		if strings.HasPrefix(kv, markerKey+"=") {
			return kv
		}
	}
	return ""
}

type fakeConn struct {
	net.Conn // unused methods panic; only the ones below are called
	p        *fakeProc
}

func (c *fakeConn) Write(b []byte) (int, error) { return c.p.stdinW.Write(b) }
func (c *fakeConn) Close() error {
	c.p.outR.CloseWithError(errors.New("use of closed network connection"))
	return nil
}
func (c *fakeConn) CloseWrite() error {
	c.p.closeWrite.Store(true)
	return c.p.stdinW.Close()
}

type fakeDaemon struct {
	mu         sync.Mutex
	containers map[string]container.InspectResponse
	inspectErr error
	list       []container.Summary
	listErr    error
	createErr  error
	procs      []*fakeProc
	program    func(p *fakeProc)
	// killProgram replaces the default cleanup behaviour (kill the marked
	// processes, exit 0) to simulate a stuck or failing cleanup exec.
	killProgram func(p *fakeProc)
	// attachErr makes attaching a (non-cleanup) exec fail.
	attachErr   error
	killMarkers []string
}

func newDaemon(program func(p *fakeProc)) *fakeDaemon {
	return &fakeDaemon{
		containers: map[string]container.InspectResponse{
			"pg": {ContainerJSONBase: &container.ContainerJSONBase{ID: "cid-pg", State: &container.State{Running: true}}},
		},
		program: program,
	}
}

func (d *fakeDaemon) executor(cfg config.Executor) *Executor {
	return &Executor{
		cfg:            cfg,
		newAPI:         func(string) (API, error) { return d, nil },
		cleanupTimeout: 5 * time.Second,
		inspectTimeout: 2 * time.Second,
	}
}

func (d *fakeDaemon) Close() error { return nil }

func (d *fakeDaemon) ContainerInspect(_ context.Context, id string) (container.InspectResponse, error) {
	if d.inspectErr != nil {
		return container.InspectResponse{}, d.inspectErr
	}
	c, ok := d.containers[id]
	if !ok {
		return container.InspectResponse{}, errdefs.NotFound(fmt.Errorf("no such container: %s", id))
	}
	return c, nil
}

func (d *fakeDaemon) ContainerList(context.Context, container.ListOptions) ([]container.Summary, error) {
	return d.list, d.listErr
}

func (d *fakeDaemon) ContainerExecCreate(_ context.Context, cid string, opts container.ExecOptions) (container.ExecCreateResponse, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.createErr != nil {
		return container.ExecCreateResponse{}, d.createErr
	}
	outR, outW := io.Pipe()
	stdinR, stdinW := io.Pipe()
	p := &fakeProc{
		id: fmt.Sprintf("exec-%d", len(d.procs)), opts: opts, running: true,
		stdinR: stdinR, stdinW: stdinW, outR: outR, outW: outW,
		stdout: stdcopy.NewStdWriter(outW, stdcopy.Stdout),
		stderr: stdcopy.NewStdWriter(outW, stdcopy.Stderr),
		killed: make(chan struct{}),
	}
	p.isKill = len(opts.Cmd) >= 5 && opts.Cmd[0] == "sh" && strings.HasPrefix(opts.Cmd[len(opts.Cmd)-1], markerKey+"=")
	d.procs = append(d.procs, p)
	return container.ExecCreateResponse{ID: p.id}, nil
}

func (d *fakeDaemon) proc(id string) *fakeProc {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, p := range d.procs {
		if p.id == id {
			return p
		}
	}
	return nil
}

func (d *fakeDaemon) ContainerExecAttach(_ context.Context, id string, _ container.ExecAttachOptions) (types.HijackedResponse, error) {
	p := d.proc(id)
	if p.isKill {
		marker := p.opts.Cmd[len(p.opts.Cmd)-1]
		d.mu.Lock()
		d.killMarkers = append(d.killMarkers, marker)
		d.mu.Unlock()
		if d.killProgram != nil {
			go d.killProgram(p)
		} else {
			d.killMarked(marker)
			go p.finish(0)
		}
	} else {
		if d.attachErr != nil {
			return types.HijackedResponse{}, d.attachErr
		}
		go d.program(p)
	}
	return types.HijackedResponse{Conn: &fakeConn{p: p}, Reader: bufio.NewReader(p.outR)}, nil
}

// killMarked ends every target exec that carries marker, as the script would.
func (d *fakeDaemon) killMarked(marker string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, other := range d.procs {
		if !other.isKill && other.marker() == marker {
			other.kill()
		}
	}
}

func (d *fakeDaemon) ContainerExecInspect(_ context.Context, id string) (container.ExecInspect, error) {
	p := d.proc(id)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.runningPoll > 0 {
		p.runningPoll--
		return container.ExecInspect{ExecID: id, Running: true}, nil
	}
	return container.ExecInspect{ExecID: id, Running: p.running, ExitCode: p.exitCode}, nil
}

func (d *fakeDaemon) targets() []*fakeProc {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []*fakeProc
	for _, p := range d.procs {
		if !p.isKill {
			out = append(out, p)
		}
	}
	return out
}

func (d *fakeDaemon) killCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.killMarkers)
}

var errBoom = errors.New("boom")

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errBoom }

// ---- container lookup -------------------------------------------------------

func TestResolve(t *testing.T) {
	t.Parallel()

	summary := func(id string, names ...string) container.Summary { return container.Summary{ID: id, Names: names} }
	stopped := map[string]container.InspectResponse{
		"db": {ContainerJSONBase: &container.ContainerJSONBase{ID: "cid-db", State: &container.State{Running: false}}},
	}

	tests := []struct {
		name    string
		cfg     config.Executor
		setup   func(d *fakeDaemon)
		wantErr string
	}{
		{name: "by name", cfg: config.Executor{Container: "pg"}},
		{name: "unknown name", cfg: config.Executor{Container: "nope"}, wantErr: `container "nope" not found`},
		{name: "stopped", cfg: config.Executor{Container: "db"}, setup: func(d *fakeDaemon) { d.containers = stopped }, wantErr: "not running: start it with: docker start db"},
		{name: "daemon error", cfg: config.Executor{Container: "pg"}, setup: func(d *fakeDaemon) { d.inspectErr = errors.New("kaput") }, wantErr: "looking up container pg: kaput"},
		{name: "by label", cfg: config.Executor{Label: "app=orders"}, setup: func(d *fakeDaemon) { d.list = []container.Summary{summary("cid-1", "/orders")} }},
		{name: "label matches nothing", cfg: config.Executor{Label: "app=orders"}, wantErr: `no running docker container has label "app=orders"`},
		{name: "label matches several", cfg: config.Executor{Label: "app=orders"}, setup: func(d *fakeDaemon) {
			d.list = []container.Summary{summary("1", "/a"), summary("2", "/b")}
		}, wantErr: "matches 2 running containers (a; b)"},
		{name: "list error", cfg: config.Executor{Label: "x=y"}, setup: func(d *fakeDaemon) { d.listErr = errors.New("kaput") }, wantErr: "kaput"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := newDaemon(func(p *fakeProc) { p.finish(0) })
			if tt.setup != nil {
				tt.setup(d)
			}
			err := d.executor(tt.cfg).Run(context.Background(), []string{"true"}, nil, nil, io.Discard)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
			}
			if len(d.targets()) != 0 {
				t.Error("no exec should be created when the container cannot be resolved")
			}
		})
	}
}

func TestNewValidates(t *testing.T) {
	t.Parallel()

	for _, cfg := range []config.Executor{{}, {Container: "a", Label: "b=c"}} {
		if _, err := New(cfg); err == nil {
			t.Errorf("New(%+v) should fail", cfg)
		}
	}
	e, err := Factory(config.Executor{Label: "app=orders"})
	if err != nil || e.Describe() != "docker-exec:label=app=orders" {
		t.Errorf("Factory = %v, %v", e, err)
	}
	e, _ = Factory(config.Executor{Container: "orders-postgres"})
	if e.Describe() != "docker-exec:orders-postgres" {
		t.Errorf("Describe = %q", e.Describe())
	}
}

// ---- exec behaviour ---------------------------------------------------------

func TestExecOptions(t *testing.T) {
	t.Parallel()

	d := newDaemon(func(p *fakeProc) {
		_, _ = io.Copy(io.Discard, p.stdinR) // a real command reads its input
		p.finish(0)
	})
	argv := []string{"pg_dump", "-Fc", "-h", "db"}
	err := d.executor(config.Executor{Container: "pg"}).Run(context.Background(), argv,
		map[string]string{"PGPASSWORD": "s3cret-value"}, strings.NewReader("in"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	targets := d.targets()
	if len(targets) != 1 {
		t.Fatalf("created %d execs, want 1", len(targets))
	}
	o := targets[0].opts
	if o.Tty {
		t.Error("Tty must be false: a TTY corrupts binary dumps")
	}
	if !o.AttachStdout || !o.AttachStderr || !o.AttachStdin {
		t.Errorf("attach flags = stdin %v stdout %v stderr %v", o.AttachStdin, o.AttachStdout, o.AttachStderr)
	}
	if strings.Join(o.Cmd, " ") != strings.Join(argv, " ") {
		t.Errorf("Cmd = %v, want %v", o.Cmd, argv)
	}
	if strings.Contains(strings.Join(o.Cmd, " "), "s3cret-value") {
		t.Error("the password must not be in argv")
	}
	var hasPW, hasMarker bool
	for _, kv := range o.Env {
		hasPW = hasPW || kv == "PGPASSWORD=s3cret-value"
		hasMarker = hasMarker || (strings.HasPrefix(kv, markerKey+"=") && len(kv) > len(markerKey)+16)
	}
	if !hasPW || !hasMarker {
		t.Errorf("Env = %v, want PGPASSWORD and a marker", o.Env)
	}

	// Without stdin, stdin is not attached.
	d2 := newDaemon(func(p *fakeProc) { p.finish(0) })
	if err := d2.executor(config.Executor{Container: "pg"}).Run(context.Background(), []string{"true"}, nil, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	if d2.targets()[0].opts.AttachStdin {
		t.Error("stdin must not be attached when there is none")
	}
}

func TestMarkersAreUniquePerRun(t *testing.T) {
	t.Parallel()

	d := newDaemon(func(p *fakeProc) { p.finish(0) })
	e := d.executor(config.Executor{Container: "pg"})
	for range 2 {
		if err := e.Run(context.Background(), []string{"true"}, nil, nil, io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	ts := d.targets()
	if ts[0].marker() == "" || ts[0].marker() == ts[1].marker() {
		t.Errorf("markers %q and %q must be set and different", ts[0].marker(), ts[1].marker())
	}
}

func TestDemuxStdoutAndStderr(t *testing.T) {
	t.Parallel()

	d := newDaemon(func(p *fakeProc) {
		_, _ = p.stdout.Write([]byte("DUMP-BYTES"))
		_, _ = p.stderr.Write([]byte("a warning"))
		_, _ = p.stdout.Write([]byte("-MORE"))
		p.finish(0)
	})
	var out bytes.Buffer
	if err := d.executor(config.Executor{Container: "pg"}).Run(context.Background(), []string{"pg_dump"}, nil, nil, &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != "DUMP-BYTES-MORE" {
		t.Errorf("stdout = %q: stderr must never mix into the dump", out.String())
	}
}

func TestNonZeroExit(t *testing.T) {
	t.Parallel()

	const secret = "hunter2hunter2"
	d := newDaemon(func(p *fakeProc) {
		_, _ = p.stdout.Write([]byte("partial"))
		_, _ = p.stderr.Write([]byte("fatal: password=" + secret + " url=postgres://u:" + secret + "@h/d\n"))
		p.finish(3)
	})
	err := d.executor(config.Executor{Container: "pg"}).Run(context.Background(), []string{"pg_dump"},
		map[string]string{"PGPASSWORD": secret}, nil, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "exit status 3") || !strings.Contains(err.Error(), "fatal:") {
		t.Fatalf("err = %v, want exit status 3 with the stderr text", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error leaks the secret: %v", err)
	}
	if d.killCount() != 0 {
		t.Error("a command that exited by itself needs no cleanup")
	}
}

func TestExitStatusIsPolledUntilNotRunning(t *testing.T) {
	t.Parallel()

	d := newDaemon(func(p *fakeProc) {
		p.mu.Lock()
		p.runningPoll = 3
		p.mu.Unlock()
		p.finish(7)
	})
	err := d.executor(config.Executor{Container: "pg"}).Run(context.Background(), []string{"x"}, nil, nil, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "exit status 7") {
		t.Errorf("err = %v, want exit status 7 after polling", err)
	}
}

func TestStdinIsDeliveredAndHalfClosed(t *testing.T) {
	t.Parallel()

	d := newDaemon(func(p *fakeProc) {
		_, _ = io.Copy(p.stdout, p.stdinR) // cat: ends only when stdin is half-closed
		p.finish(0)
	})
	var out bytes.Buffer
	if err := d.executor(config.Executor{Container: "pg"}).Run(context.Background(), []string{"cat"}, nil, strings.NewReader("hello"), &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != "hello" {
		t.Errorf("stdout = %q", out.String())
	}
	if !d.targets()[0].closeWrite.Load() {
		t.Error("stdin was not half-closed after the input ended")
	}
}

func TestStdinReadFailureKillsWithoutCleanEOF(t *testing.T) {
	t.Parallel()

	d := newDaemon(func(p *fakeProc) {
		if _, err := io.Copy(io.Discard, p.stdinR); err == nil {
			_, _ = p.stdout.Write([]byte("clean-eof")) // only reached on a (wrong) clean EOF
		}
		select {
		case <-p.killed:
			p.finish(137)
		case <-time.After(2 * time.Second):
			p.finish(0) // a regression fails the assertions below instead of hanging
		}
	})
	var out bytes.Buffer
	in := io.MultiReader(strings.NewReader("some"), iotestErrReader{})
	err := d.executor(config.Executor{Container: "pg"}).Run(context.Background(), []string{"psql"}, nil, in, &out)
	if !errors.Is(err, errBoom) {
		t.Errorf("err = %v, want it to wrap the read error", err)
	}
	if strings.Contains(out.String(), "clean-eof") || d.targets()[0].closeWrite.Load() {
		t.Error("the command was given a clean end of input after the reader failed")
	}
	if d.killCount() != 1 {
		t.Errorf("cleanup ran %d times, want 1", d.killCount())
	}
}

type iotestErrReader struct{}

func (iotestErrReader) Read([]byte) (int, error) { return 0, errBoom }

func TestExitBeforeReadingInputIsAnError(t *testing.T) {
	t.Parallel()

	d := newDaemon(func(p *fakeProc) { p.finish(0) }) // exits 0 without reading
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()
	err := d.executor(config.Executor{Container: "pg"}).Run(context.Background(), []string{"psql"}, nil, pr, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "before reading all of its input") {
		t.Errorf("err = %v, want an early-exit error", err)
	}
}

func TestCancellationKillsTheCommandInTheContainer(t *testing.T) {
	t.Parallel()

	started := make(chan struct{})
	d := newDaemon(func(p *fakeProc) {
		close(started)
		<-p.killed // runs until the cleanup exec kills it
		p.finish(137)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { <-started; cancel() }()

	err := d.executor(config.Executor{Container: "pg"}).Run(ctx, []string{"pg_dump"}, nil, nil, io.Discard)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if d.killCount() != 1 {
		t.Fatalf("cleanup ran %d times, want 1", d.killCount())
	}
	if got, want := d.killMarkers[0], d.targets()[0].marker(); got != want {
		t.Errorf("cleanup marker %q != command marker %q", got, want)
	}
	select {
	case <-d.targets()[0].killed:
	default:
		t.Error("the command was not killed")
	}
}

func TestStdoutWriteFailureKillsTheCommand(t *testing.T) {
	t.Parallel()

	d := newDaemon(func(p *fakeProc) {
		chunk := bytes.Repeat([]byte("x"), 1024)
		for {
			if _, err := p.stdout.Write(chunk); err != nil {
				break // connection closed by bunker
			}
		}
		<-p.killed
		p.finish(137)
	})
	err := d.executor(config.Executor{Container: "pg"}).Run(context.Background(), []string{"pg_dump"}, nil, nil, failingWriter{})
	if !errors.Is(err, errBoom) {
		t.Errorf("err = %v, want it to wrap the write error", err)
	}
	if d.killCount() != 1 {
		t.Errorf("cleanup ran %d times, want 1", d.killCount())
	}
}

func TestFailedCleanupIsReported(t *testing.T) {
	t.Parallel()

	started := make(chan struct{})
	d := newDaemon(func(p *fakeProc) { close(started); <-p.killed; p.finish(137) })
	e := d.executor(config.Executor{Container: "pg"})
	e.newAPI = func(string) (API, error) { return &killFailsAPI{fakeDaemon: d}, nil } // only the cleanup exec fails
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-started; cancel() }()

	err := e.Run(ctx, []string{"pg_dump"}, nil, nil, io.Discard)
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "may still be running in the container") {
		t.Errorf("err = %v, want cancellation plus a warning that the command may still run", err)
	}
	for _, p := range d.targets() {
		p.kill() // let the fake process end
	}
}

// killFailsAPI fails creating the cleanup exec but serves everything else.
type killFailsAPI struct{ *fakeDaemon }

func (k *killFailsAPI) ContainerExecCreate(ctx context.Context, cid string, o container.ExecOptions) (container.ExecCreateResponse, error) {
	if len(o.Cmd) > 0 && o.Cmd[0] == "sh" {
		return container.ExecCreateResponse{}, errors.New("OCI runtime exec failed: sh not found")
	}
	return k.fakeDaemon.ContainerExecCreate(ctx, cid, o)
}

func TestDockerErrors(t *testing.T) {
	t.Parallel()

	d := newDaemon(nil)
	d.createErr = errors.New("daemon says no")
	err := d.executor(config.Executor{Container: "pg"}).Run(context.Background(), []string{"x"}, nil, nil, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "creating exec for x: daemon says no") {
		t.Errorf("err = %v", err)
	}

	e := &Executor{cfg: config.Executor{Container: "pg"}, newAPI: func(string) (API, error) { return nil, errors.New("bad host") }}
	if err := e.Run(context.Background(), []string{"x"}, nil, nil, io.Discard); err == nil || !strings.Contains(err.Error(), "connecting to Docker: bad host") {
		t.Errorf("err = %v", err)
	}
}

func TestInvalidInput(t *testing.T) {
	t.Parallel()

	e := newDaemon(nil).executor(config.Executor{Container: "pg"})
	if err := e.Run(context.Background(), nil, nil, nil, io.Discard); err == nil {
		t.Error("empty command should fail")
	}
	if err := e.Run(context.Background(), []string{"x"}, map[string]string{"A=B": "c"}, nil, io.Discard); err == nil {
		t.Error("bad env name should fail")
	}
}

// runCancelled runs a command that never ends by itself, cancels it once it
// has started, and returns Run's error and how long Run took to return.
func runCancelled(t *testing.T, d *fakeDaemon, e *Executor) (time.Duration, error) {
	t.Helper()
	started := make(chan struct{})
	prog := d.program
	d.program = func(p *fakeProc) { close(started); prog(p) }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { <-started; cancel() }()
	begin := time.Now()
	err := e.Run(ctx, []string{"pg_dump"}, nil, nil, io.Discard)
	return time.Since(begin), err
}

func TestHungCleanupDoesNotHangRun(t *testing.T) {
	t.Parallel()

	d := newDaemon(func(p *fakeProc) { <-p.killed; p.finish(137) })
	d.killProgram = func(*fakeProc) {} // the cleanup exec never produces output or ends
	e := d.executor(config.Executor{Container: "pg"})
	e.cleanupTimeout = 300 * time.Millisecond

	took, err := runCancelled(t, d, e)
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "did not finish within") {
		t.Errorf("err = %v, want cancellation plus a note that the cleanup timed out", err)
	}
	if took > 5*time.Second {
		t.Errorf("Run took %v, want it bounded by the cleanup timeout", took)
	}
	for _, p := range d.targets() {
		p.kill()
	}
}

func TestCleanupExitStatusIsChecked(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		exit      int
		targetEnd bool // the command ends by itself once the cleanup ran
		want      string
	}{
		{name: "missing tools", exit: executil.ExitMissingTools, want: "lacks sh, tr or grep"},
		{name: "survivors", exit: executil.ExitSurvivors, want: "survived SIGKILL"},
		{name: "unexpected status", exit: 42, want: "exit status 42"},
		{name: "nothing found but still running", exit: executil.ExitNothingFound, want: "command is still running"},
		{name: "nothing found and already gone", exit: executil.ExitNothingFound, targetEnd: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := newDaemon(func(p *fakeProc) { <-p.killed; p.finish(137) })
			d.killProgram = func(p *fakeProc) {
				if tt.targetEnd {
					d.killMarked(p.opts.Cmd[len(p.opts.Cmd)-1])
					time.Sleep(50 * time.Millisecond) // let the command finish
				}
				p.finish(tt.exit)
			}
			_, err := runCancelled(t, d, d.executor(config.Executor{Container: "pg"}))
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("err = %v, want context.Canceled", err)
			}
			warned := strings.Contains(err.Error(), "may still be running in the container")
			if tt.want == "" {
				if warned {
					t.Errorf("no warning expected, got %v", err)
				}
			} else if !strings.Contains(err.Error(), tt.want) || !warned {
				t.Errorf("err = %v, want a warning containing %q", err, tt.want)
			}
			for _, p := range d.targets() {
				p.kill()
			}
		})
	}
}

func TestAttachFailureStillStopsAnExecTheDaemonMayHaveStarted(t *testing.T) {
	t.Parallel()

	d := newDaemon(func(p *fakeProc) { p.finish(0) })
	d.attachErr = errors.New("hijack failed")
	err := d.executor(config.Executor{Container: "pg"}).Run(context.Background(), []string{"pg_dump"}, nil, nil, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "starting pg_dump in the container: hijack failed") {
		t.Errorf("err = %v", err)
	}
	if d.killCount() != 1 {
		t.Fatalf("cleanup ran %d times, want 1", d.killCount())
	}
	if got, want := d.killMarkers[0], d.targets()[0].marker(); got != want {
		t.Errorf("cleanup marker %q != command marker %q", got, want)
	}
}
