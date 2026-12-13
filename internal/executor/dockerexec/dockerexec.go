// Package dockerexec runs commands inside an existing container with
// `docker exec` semantics, through the Docker SDK.
//
// Output is read with Tty: false and split with stdcopy.StdCopy, because a TTY
// would corrupt binary dumps. Docker has no API to kill an exec'd process, so
// every command carries a random BUNKER_EXEC_ID marker in its environment; on
// cancellation or failure a second exec finds processes with that marker in
// /proc and kills them. It needs sh, tr and grep in the container, and the
// cleanup must run as a user that can read the command's /proc entries.
//
// Env values (such as PGPASSWORD) travel in the exec's environment, never in
// argv. Anyone with access to the Docker API can still read them, and so can
// root inside the container; that is inherent to passing secrets by env.
package dockerexec

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/docker/docker/api/types"
	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/pkg/stdcopy"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/executor"
	"github.com/YOUR_ORG/bunker/internal/executor/dockerutil"
	"github.com/YOUR_ORG/bunker/internal/executor/executil"
)

const (
	markerKey = "BUNKER_EXEC_ID"

	cleanupTimeout  = 20 * time.Second
	inspectTimeout  = 10 * time.Second
	inspectInterval = 25 * time.Millisecond
)

// API is the part of the Docker client that docker-exec uses. *client.Client
// implements it; tests use a fake.
type API interface {
	ContainerInspect(ctx context.Context, containerID string) (container.InspectResponse, error)
	ContainerList(ctx context.Context, options container.ListOptions) ([]container.Summary, error)
	ContainerExecCreate(ctx context.Context, containerID string, options container.ExecOptions) (container.ExecCreateResponse, error)
	ContainerExecAttach(ctx context.Context, execID string, config container.ExecAttachOptions) (types.HijackedResponse, error)
	ContainerExecInspect(ctx context.Context, execID string) (container.ExecInspect, error)
	Close() error
}

// Executor runs commands in a running container.
type Executor struct {
	cfg            config.Executor
	newAPI         func(dockerHost string) (API, error)
	cleanupTimeout time.Duration
	inspectTimeout time.Duration
}

// New returns a docker-exec executor for cfg. It does not contact Docker;
// the container is looked up on each Run, so a restarted container is found.
func New(cfg config.Executor) (*Executor, error) {
	if (cfg.Container == "") == (cfg.Label == "") {
		return nil, errors.New("docker-exec needs exactly one of executor.container or executor.label")
	}
	return &Executor{cfg: cfg, newAPI: newClient, cleanupTimeout: cleanupTimeout, inspectTimeout: inspectTimeout}, nil
}

// Factory is the executor.Factory for type "docker-exec".
func Factory(cfg config.Executor) (executor.Executor, error) { return New(cfg) }

func newClient(dockerHost string) (API, error) {
	c, err := dockerutil.NewClient(dockerHost)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// Describe implements executor.Executor.
func (e *Executor) Describe() string {
	if e.cfg.Container != "" {
		return "docker-exec:" + e.cfg.Container
	}
	return "docker-exec:label=" + e.cfg.Label
}

// Run implements executor.Executor. argv is run inside the container, so
// bare tool names such as "pg_dump" are looked up on the container's PATH.
// env is passed through the exec's environment, never argv.
func (e *Executor) Run(ctx context.Context, argv []string, env map[string]string,
	stdin io.Reader, stdout io.Writer) error {
	if len(argv) == 0 || argv[0] == "" {
		return errors.New("running command: empty command")
	}
	name := path.Base(argv[0])
	marker, envList, err := execEnv(env)
	if err != nil {
		return fmt.Errorf("running %s: %w", name, err)
	}

	api, err := e.newAPI(e.cfg.DockerHost)
	if err != nil {
		return fmt.Errorf("connecting to Docker: %w", err)
	}
	defer func() { _ = api.Close() }()

	cid, err := dockerutil.Resolve(ctx, api, e.cfg)
	if err != nil {
		return err
	}

	created, err := api.ContainerExecCreate(ctx, cid, container.ExecOptions{
		AttachStdin:  stdin != nil,
		AttachStdout: true,
		AttachStderr: true,
		Tty:          false, // a TTY corrupts binary dumps
		Env:          envList,
		Cmd:          argv,
	})
	if err != nil {
		return dockerutil.WrapErr("creating exec for "+name, err)
	}
	att, err := api.ContainerExecAttach(ctx, created.ID, container.ExecAttachOptions{Tty: false})
	if err != nil {
		err = dockerutil.WrapErr("starting "+name+" in the container", err)
		// Attach is create plus start: the daemon may have started the
		// process before the connection failed, so stop it by its marker.
		if killErr := e.kill(ctx, api, cid, marker, created.ID); killErr != nil {
			err = fmt.Errorf("%w; it may still be running in the container (check with docker top): %w", err, killErr)
		}
		return err
	}
	defer att.Close()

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

	var exit int
	var inspectErr error
	failed := copyErr != nil || runCtx.Err() != nil
	if !failed {
		if exit, inspectErr = e.waitExit(ctx, api, created.ID); inspectErr != nil {
			failed = true
		}
	}
	var killErr error
	if failed {
		killErr = e.kill(ctx, api, cid, marker, created.ID)
	}

	switch {
	case ctx.Err() != nil && failed:
		err = fmt.Errorf("%s: %w", name, ctx.Err())
	case ioErr.Get() != nil:
		err = ioErr.Get()
	case copyErr != nil:
		err = executil.WithStderr(fmt.Errorf("reading output of %s: %w", name, copyErr), stderr.String(), env)
	case inspectErr != nil:
		err = fmt.Errorf("checking how %s ended: %w", name, inspectErr)
	case exit != 0:
		err = executil.WithStderr(fmt.Errorf("running %s in the container: exit status %d", name, exit), stderr.String(), env)
	case stdin != nil && !stdinDelivered.Load():
		err = fmt.Errorf("%s exited before reading all of its input", name)
	}
	if err != nil && killErr != nil {
		err = fmt.Errorf("%w; it may still be running in the container (check with docker top): %w", err, killErr)
	}
	return err
}

// execEnv builds the exec environment and a unique marker for killing it.
func execEnv(env map[string]string) (marker string, list []string, err error) {
	for k, v := range env {
		if k == "" || strings.ContainsAny(k, "=\x00") || strings.Contains(v, "\x00") {
			return "", nil, fmt.Errorf("invalid environment variable name %q", k)
		}
		list = append(list, k+"="+v)
	}
	sort.Strings(list)

	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", nil, fmt.Errorf("creating exec marker: %w", err)
	}
	marker = markerKey + "=" + hex.EncodeToString(b[:])
	return marker, append(list, marker), nil
}

// waitExit reads the exit status once the output stream has closed. The
// daemon can report Running for a moment after that, so it polls briefly.
func (e *Executor) waitExit(ctx context.Context, api API, execID string) (int, error) {
	deadline := time.Now().Add(e.inspectTimeout)
	for {
		info, err := api.ContainerExecInspect(ctx, execID)
		if err != nil {
			return 0, dockerutil.WrapErr("inspecting exec", err)
		}
		if !info.Running {
			return info.ExitCode, nil
		}
		if time.Now().After(deadline) {
			return 0, errors.New("command still running after its output closed")
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(inspectInterval):
		}
	}
}

// kill stops the command and its descendants inside the container. It runs
// even when ctx is already cancelled, with its own timeout that also bounds
// reading the cleanup's output. targetExecID is the command's exec, used to
// check that it really stopped when the scan found nothing.
func (e *Executor) kill(ctx context.Context, api API, containerID, marker, targetExecID string) error {
	kctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.cleanupTimeout)
	defer cancel()

	created, err := api.ContainerExecCreate(kctx, containerID, container.ExecOptions{
		AttachStdout: true,
		AttachStderr: true,
		Cmd:          []string{"sh", "-c", executil.KillScript, "sh", marker},
	})
	if err != nil {
		return dockerutil.WrapErr("creating the cleanup exec (the container needs sh, tr and grep)", err)
	}
	att, err := api.ContainerExecAttach(kctx, created.ID, container.ExecAttachOptions{})
	if err != nil {
		return dockerutil.WrapErr("running the cleanup exec", err)
	}
	defer att.Close()
	go func() { // a stuck cleanup must not outlive its timeout
		<-kctx.Done()
		att.Close()
	}()

	if _, err := stdcopy.StdCopy(io.Discard, io.Discard, att.Reader); err != nil {
		if kctx.Err() != nil {
			return fmt.Errorf("the cleanup exec did not finish within %s", e.cleanupTimeout)
		}
		return fmt.Errorf("waiting for the cleanup exec: %w", err)
	}
	code, err := e.waitExit(kctx, api, created.ID)
	if err != nil {
		return err
	}
	switch code {
	case 0:
		slog.Debug("stopped command in container", "container", containerID)
		return nil
	case executil.ExitNothingFound:
		// Fine if the command is already gone. If it still runs, the scan
		// could not see it (other user, cleared environment).
		info, err := api.ContainerExecInspect(kctx, targetExecID)
		if err != nil {
			return dockerutil.WrapErr("checking the command after cleanup", err)
		}
		if info.Running {
			return errors.New("the cleanup found no process to stop but the command is still running (does it run as another user, or has it cleared its environment?)")
		}
		return nil
	case executil.ExitMissingTools:
		return errors.New("the container lacks sh, tr or grep, which stopping a command needs")
	case executil.ExitSurvivors:
		return errors.New("some processes survived SIGKILL")
	default:
		return fmt.Errorf("the cleanup exec failed with exit status %d", code)
	}
}
