// Package dockersidecar runs commands in a throwaway container that shares
// the network of a target container. It is for hosts whose own PostgreSQL
// client tools are missing or too old: the sidecar runs postgres:<major>, so
// pg_dump always matches the server.
//
// Each Run creates one container, runs the command as its entrypoint, and
// removes the container on every path, including cancellation and failure.
// Containers are labelled bunker.sidecar so strays can be found with
//
//	docker ps -a --filter label=bunker.sidecar
//
// Output is read with Tty: false and split with stdcopy.StdCopy, because a
// TTY would corrupt binary dumps. Env values travel in the container config
// (never argv); anyone with Docker API access can read them while it exists.
package dockersidecar

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/docker/docker/api/types"
	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/image"
	"github.com/docker/docker/client"
	"github.com/docker/docker/pkg/stdcopy"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/executor"
	"github.com/YOUR_ORG/bunker/internal/executor/dockerutil"
	"github.com/YOUR_ORG/bunker/internal/executor/executil"
)

const (
	defaultRepository = "postgres"
	// probeTag is used until the server version is known (see ForServerMajor).
	// A recent client can talk to older servers, so it is fine for asking the
	// server its version, but it must not be used to dump.
	probeTag = "latest"

	// LabelKey marks every container this package creates.
	LabelKey = "bunker.sidecar"

	stopSeconds    = 2
	cleanupTimeout = 30 * time.Second
	// exitGrace is how long the command may keep running after its output
	// stream ended. Longer means the stream was cut, not finished.
	exitGrace = 30 * time.Second
	pidsLimit = 256
)

// API is the part of Docker that docker-sidecar uses. The real client is
// wrapped by clientAPI; tests use a fake.
type API interface {
	dockerutil.Resolver
	ImageExists(ctx context.Context, ref string) (bool, error)
	ImagePull(ctx context.Context, ref string) (io.ReadCloser, error)
	ContainerCreate(ctx context.Context, cfg *container.Config, host *container.HostConfig, name string) (id string, err error)
	ContainerAttach(ctx context.Context, id string, opts container.AttachOptions) (types.HijackedResponse, error)
	ContainerStart(ctx context.Context, id string) error
	// ContainerWait blocks until the container is not running and returns its exit code.
	ContainerWait(ctx context.Context, id string) (exitCode int64, err error)
	// ContainerStop sends SIGTERM, then SIGKILL after grace.
	ContainerStop(ctx context.Context, id string, grace time.Duration) error
	// ContainerRemove force-removes the container; a missing one is not an error.
	ContainerRemove(ctx context.Context, id string) error
	Close() error
}

// Executor runs commands in sidecar containers.
type Executor struct {
	cfg            config.Executor
	major          int    // 0 until ForServerMajor
	repo, tag      string // set by ForToolset; empty means PostgreSQL
	newAPI         func(dockerHost string) (API, error)
	cleanupTimeout time.Duration
	exitGrace      time.Duration
}

var _ executor.ServerAware = (*Executor)(nil)

// New returns a docker-sidecar executor for cfg. It does not contact Docker.
func New(cfg config.Executor) (*Executor, error) {
	if (cfg.Container == "") == (cfg.Label == "") {
		return nil, errors.New("docker-sidecar needs exactly one of executor.container or executor.label (the container whose network it joins)")
	}
	return &Executor{cfg: cfg, newAPI: newClient, cleanupTimeout: cleanupTimeout, exitGrace: exitGrace}, nil
}

// Factory is the executor.Factory for type "docker-sidecar".
func Factory(cfg config.Executor) (executor.Executor, error) { return New(cfg) }

// ForServerMajor implements executor.ServerAware: it returns an executor that
// runs postgres:<major>. The receiver is unchanged.
func (e *Executor) ForServerMajor(major int) executor.Executor {
	c := *e
	c.major = major
	return &c
}

// ForToolset implements executor.ToolsetAware: it returns an executor that runs
// the image holding t. executor.image still replaces the repository.
func (e *Executor) ForToolset(t executor.Toolset) executor.Executor {
	c := *e
	c.repo, c.tag = t.Image, t.Tag
	return &c
}

// image is the image reference used for new sidecars.
func (e *Executor) image() string {
	repo := cmp.Or(e.cfg.Image, e.repo, defaultRepository)
	tag := e.tag
	if tag == "" && e.major > 0 {
		tag = strconv.Itoa(e.major)
	}
	return repo + ":" + cmp.Or(tag, probeTag)
}

// Describe implements executor.Executor.
func (e *Executor) Describe() string {
	target := e.cfg.Container
	if target == "" {
		target = "label=" + e.cfg.Label
	}
	if e.major == 0 && e.tag == "" {
		return "docker-sidecar:" + target // the image depends on the server, not asked yet
	}
	return "docker-sidecar:" + target + " (" + e.image() + ")"
}

// Run implements executor.Executor. argv becomes the sidecar's entrypoint, so
// the image's own tools are used: pass bare names such as "pg_dump".
func (e *Executor) Run(ctx context.Context, argv []string, env map[string]string,
	stdin io.Reader, stdout io.Writer) (err error) {
	if len(argv) == 0 || argv[0] == "" {
		return errors.New("running command: empty command")
	}
	name := path.Base(argv[0])
	envList, err := envList(env)
	if err != nil {
		return fmt.Errorf("running %s: %w", name, err)
	}

	api, err := e.newAPI(e.cfg.DockerHost)
	if err != nil {
		return fmt.Errorf("connecting to Docker: %w", err)
	}
	defer func() { _ = api.Close() }()

	targetID, err := dockerutil.Resolve(ctx, api, e.cfg)
	if err != nil {
		return err
	}
	ref := e.image()
	if err := ensureImage(ctx, api, ref); err != nil {
		return err
	}

	boxName, err := randomName()
	if err != nil {
		return err
	}
	initProc, pids := true, int64(pidsLimit)
	id, err := api.ContainerCreate(ctx, &container.Config{
		Image:        ref,
		Entrypoint:   argv,
		Env:          envList,
		Tty:          false, // a TTY corrupts binary dumps
		OpenStdin:    stdin != nil,
		StdinOnce:    stdin != nil,
		AttachStdin:  stdin != nil,
		AttachStdout: true,
		AttachStderr: true,
		Labels:       map[string]string{LabelKey: "1"},
	}, &container.HostConfig{
		NetworkMode:    container.NetworkMode("container:" + targetID),
		CapDrop:        []string{"ALL"},
		SecurityOpt:    []string{"no-new-privileges"},
		ReadonlyRootfs: true,
		Tmpfs:          map[string]string{"/tmp": "rw,noexec,nosuid,size=64m"},
		// By default Docker's json-file driver would also write the whole
		// output (the dump!) to a log file on the host. Output is streamed
		// through the attach connection only.
		LogConfig: container.LogConfig{Type: "none"},
		Init:      &initProc,
		Resources: container.Resources{PidsLimit: &pids},
	}, boxName)
	if err != nil {
		// The daemon may have created it before the error (cancel, timeout,
		// dropped connection); it holds the password in its config.
		e.removeByName(ctx, api, boxName)
		return dockerutil.WrapErr("creating the sidecar container from "+ref, err)
	}
	// From here on the container exists and must be removed on every path.
	defer func() { err = e.cleanup(ctx, api, id, boxName, err) }()

	att, err := api.ContainerAttach(ctx, id, container.AttachOptions{
		Stream: true, Stdin: stdin != nil, Stdout: true, Stderr: true,
	})
	if err != nil {
		return dockerutil.WrapErr("attaching to the sidecar", err)
	}
	defer att.Close() // runs before cleanup

	if err := api.ContainerStart(ctx, id); err != nil {
		return dockerutil.WrapErr("starting the sidecar", err)
	}

	runCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() { // closing the connection unblocks the output reader
		select {
		case <-runCtx.Done():
			att.Close()
		case <-stopWatch:
		}
	}()

	var ioErr executil.FirstError
	var stdinDelivered atomic.Bool
	if stdin != nil {
		go func() {
			src := &executil.ErrReader{R: stdin}
			_, copyErr := io.Copy(att.Conn, src)
			switch {
			case src.Err != nil:
				// Never half-close here: the command would see a clean EOF.
				wrapped := fmt.Errorf("reading input for %s: %w", name, src.Err)
				ioErr.Set(wrapped)
				cancel(wrapped)
			case copyErr == nil:
				stdinDelivered.Store(true)
				_ = att.CloseWrite()
			}
			// A write error means the command stopped reading; Run reports it.
		}()
	}

	out := io.Discard
	if stdout != nil {
		out = &executil.GuardWriter{W: stdout, OnErr: func(err error) {
			wrapped := fmt.Errorf("writing output of %s: %w", name, err)
			ioErr.Set(wrapped)
			cancel(wrapped)
		}}
	}
	stderr := executil.NewTailBuffer(executil.RawStderrBytes)
	_, copyErr := stdcopy.StdCopy(out, stderr, att.Reader)

	var code int64
	var waitErr error
	if copyErr == nil && runCtx.Err() == nil {
		// A clean end of stream normally means the command exited. If it is
		// still running after the grace period, the stream was cut and the
		// output is incomplete.
		wctx, wcancel := context.WithTimeout(ctx, e.exitGrace)
		code, waitErr = api.ContainerWait(wctx, id)
		wcancel()
		if errors.Is(waitErr, context.DeadlineExceeded) && ctx.Err() == nil {
			waitErr = fmt.Errorf("output stream closed while %s was still running (the dump is incomplete)", name)
		}
	}

	switch {
	case runCtx.Err() != nil && ctx.Err() != nil:
		return fmt.Errorf("%s: %w", name, ctx.Err())
	case ioErr.Get() != nil:
		return ioErr.Get()
	case copyErr != nil:
		return executil.WithStderr(fmt.Errorf("reading output of %s: %w", name, copyErr), stderr.String(), env)
	case waitErr != nil:
		return dockerutil.WrapErr("waiting for "+name+" to finish", waitErr)
	case code != 0:
		return executil.WithStderr(fmt.Errorf("running %s in the sidecar: exit status %d", name, code), stderr.String(), env)
	case stdin != nil && !stdinDelivered.Load():
		return fmt.Errorf("%s exited before reading all of its input", name)
	}
	return nil
}

// removeByName force-removes a container that may or may not exist.
func (e *Executor) removeByName(ctx context.Context, api API, name string) {
	kctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.cleanupTimeout)
	defer cancel()
	if err := api.ContainerRemove(kctx, name); err != nil {
		slog.Warn("sidecar container may be left behind", "container", name, "error", err, "fix", "docker rm -f "+name)
	}
}

// cleanup stops (if the run failed) and removes the sidecar. It runs even if
// ctx is cancelled, with its own timeout. If removal fails, the error says
// which container is left and how to remove it.
func (e *Executor) cleanup(ctx context.Context, api API, id, name string, runErr error) error {
	kctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.cleanupTimeout)
	defer cancel()

	if runErr != nil {
		// Let pg_dump see SIGTERM and cancel its query before the SIGKILL.
		if err := api.ContainerStop(kctx, id, stopSeconds*time.Second); err != nil && !dockerutil.IsNotFound(err) {
			slog.Debug("stopping sidecar", "container", name, "error", err)
		}
	}
	if err := api.ContainerRemove(kctx, id); err != nil {
		leftover := fmt.Errorf("could not remove the sidecar container %s: %w; remove it with: docker rm -f %s", name, err, name)
		if runErr == nil {
			slog.Warn("sidecar container left behind", "container", name, "error", err, "fix", "docker rm -f "+name)
			return nil
		}
		return fmt.Errorf("%w; %w", runErr, leftover)
	}
	return runErr
}

func envList(env map[string]string) ([]string, error) {
	list := make([]string, 0, len(env))
	for k, v := range env {
		if k == "" || strings.ContainsAny(k, "=\x00") || strings.Contains(v, "\x00") {
			return nil, fmt.Errorf("invalid environment variable name %q", k)
		}
		list = append(list, k+"="+v)
	}
	sort.Strings(list)
	return list, nil
}

func randomName() (string, error) {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("naming the sidecar: %w", err)
	}
	return "bunker-sidecar-" + hex.EncodeToString(b[:]), nil
}

// ensureImage pulls ref if it is not present locally.
func ensureImage(ctx context.Context, api API, ref string) error {
	ok, err := api.ImageExists(ctx, ref)
	if err != nil {
		return dockerutil.WrapErr("checking for image "+ref, err)
	}
	if ok {
		return nil
	}
	slog.Info("pulling image for docker-sidecar", "image", ref)
	rc, err := api.ImagePull(ctx, ref)
	if err != nil {
		return pullErr(ref, err)
	}
	defer func() { _ = rc.Close() }()

	// Pull progress is a JSON stream; failures arrive inside it.
	dec := json.NewDecoder(rc)
	for {
		var msg struct {
			Error string `json:"error"`
		}
		if err := dec.Decode(&msg); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return pullErr(ref, err)
		}
		if msg.Error != "" {
			return pullErr(ref, errors.New(msg.Error))
		}
	}
}

func pullErr(ref string, err error) error {
	return fmt.Errorf("pulling image %s: %w; pre-pull it with: docker pull %s, or set executor.image to a reachable mirror", ref, err, ref)
}

// ---- real client adapter ----------------------------------------------------

// clientAPI adapts *client.Client to API. The adapter keeps OCI platform
// types out of this package's interface.
type clientAPI struct{ *client.Client }

func newClient(dockerHost string) (API, error) {
	c, err := dockerutil.NewClient(dockerHost)
	if err != nil {
		return nil, err
	}
	return clientAPI{c}, nil
}

func (c clientAPI) ImageExists(ctx context.Context, ref string) (bool, error) {
	_, err := c.ImageInspect(ctx, ref)
	switch {
	case err == nil:
		return true, nil
	case dockerutil.IsNotFound(err):
		return false, nil
	}
	return false, err
}

func (c clientAPI) ImagePull(ctx context.Context, ref string) (io.ReadCloser, error) {
	return c.Client.ImagePull(ctx, ref, image.PullOptions{})
}

func (c clientAPI) ContainerCreate(ctx context.Context, cfg *container.Config, host *container.HostConfig, name string) (string, error) {
	resp, err := c.Client.ContainerCreate(ctx, cfg, host, nil, nil, name)
	return resp.ID, err
}

func (c clientAPI) ContainerStart(ctx context.Context, id string) error {
	return c.Client.ContainerStart(ctx, id, container.StartOptions{})
}

func (c clientAPI) ContainerWait(ctx context.Context, id string) (int64, error) {
	results, errs := c.Client.ContainerWait(ctx, id, container.WaitConditionNotRunning)
	select {
	case r := <-results:
		if r.Error != nil {
			return r.StatusCode, errors.New(r.Error.Message)
		}
		return r.StatusCode, nil
	case err := <-errs:
		return 0, err
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (c clientAPI) ContainerStop(ctx context.Context, id string, grace time.Duration) error {
	secs := int(grace / time.Second)
	return c.Client.ContainerStop(ctx, id, container.StopOptions{Timeout: &secs})
}

func (c clientAPI) ContainerRemove(ctx context.Context, id string) error {
	err := c.Client.ContainerRemove(ctx, id, container.RemoveOptions{Force: true, RemoveVolumes: true})
	if dockerutil.IsNotFound(err) {
		return nil
	}
	return err
}
