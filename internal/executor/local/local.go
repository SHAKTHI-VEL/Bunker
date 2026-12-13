// Package local runs commands on the host. It is the default executor.
package local

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/executor"
	"github.com/YOUR_ORG/bunker/internal/executor/executil"
)

// defaultWaitDelay bounds how long Run waits for a command that ignores
// SIGTERM, or for I/O copies after it exits, before forcing both closed.
const defaultWaitDelay = 5 * time.Second

// Executor runs commands as child processes of bunker.
type Executor struct {
	waitDelay time.Duration
}

// New returns a local executor.
func New() *Executor { return &Executor{waitDelay: defaultWaitDelay} }

// Factory is the executor.Factory for type "local".
func Factory(config.Executor) (executor.Executor, error) { return New(), nil }

// Describe implements executor.Executor.
func (*Executor) Describe() string { return "local" }

// Run implements executor.Executor. argv[0] is started directly, with no
// shell, so callers pass the full path of the tool (see internal/pgtools).
//
// The child sees a filtered copy of bunker's environment (see buildEnv) plus
// env. Stdout is streamed to stdout. Stdin is copied from stdin; if reading it
// fails the command is killed before it can see an end of input, so a
// truncated stream is never mistaken for a complete one. After Run returns,
// the command has exited and nothing more is written to stdout. One Read on
// stdin that was already blocked may still be pending: its data is dropped.
func (e *Executor) Run(ctx context.Context, argv []string, env map[string]string,
	stdin io.Reader, stdout io.Writer) error {
	if len(argv) == 0 || argv[0] == "" {
		return errors.New("running command: empty command")
	}
	name := filepath.Base(argv[0])
	environ, err := buildEnv(os.Environ(), env, runtime.GOOS == "windows")
	if err != nil {
		return fmt.Errorf("running %s: %w", name, err)
	}

	runCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	cmd := exec.CommandContext(runCtx, argv[0], argv[1:]...) //nolint:gosec // running the requested tool is the purpose
	cmd.Env = environ
	cmd.WaitDelay = e.waitDelay
	configureProcess(cmd)

	stderr := executil.NewTailBuffer(executil.RawStderrBytes)
	cmd.Stderr = stderr

	var ioErr executil.FirstError
	if stdout != nil {
		cmd.Stdout = &executil.GuardWriter{W: stdout, OnErr: func(err error) {
			wrapped := fmt.Errorf("writing output of %s: %w", name, err)
			ioErr.Set(wrapped)
			cancel(wrapped)
		}}
	}

	var stdinPipe io.WriteCloser
	if stdin != nil {
		if stdinPipe, err = cmd.StdinPipe(); err != nil {
			return fmt.Errorf("running %s: %w", name, err)
		}
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("starting %s: %w", name, err)
	}

	// stdinDelivered is set once every byte of stdin was written to the
	// command, just before its input is closed. A command cannot finish
	// normally after reading to the end before this is set, so there is no
	// race with Wait.
	var stdinDelivered atomic.Bool
	if stdin != nil {
		go func() {
			src := &executil.ErrReader{R: stdin}
			_, copyErr := io.Copy(stdinPipe, src)
			switch {
			case src.Err != nil:
				// Do not close stdinPipe: closing would look like a clean EOF.
				// Wait closes it after the killed command exits.
				wrapped := fmt.Errorf("reading input for %s: %w", name, src.Err)
				ioErr.Set(wrapped)
				cancel(wrapped)
			case copyErr == nil:
				stdinDelivered.Store(true)
				_ = stdinPipe.Close()
			}
			// Otherwise the write failed, normally with EPIPE because the
			// command stopped reading; Run reports that below.
		}()
	}

	waitErr := cmd.Wait()
	if waitErr != nil || ioErr.Get() != nil {
		killGroup(cmd) // stragglers that ignored SIGTERM or outlived the leader
	}

	switch {
	case waitErr != nil && ctx.Err() != nil:
		return fmt.Errorf("%s: %w", name, ctx.Err())
	case ioErr.Get() != nil:
		return ioErr.Get()
	case waitErr != nil:
		return executil.WithStderr(fmt.Errorf("running %s: %w", name, waitErr), stderr.String(), env)
	case stdin != nil && !stdinDelivered.Load():
		return fmt.Errorf("%s exited before reading all of its input", name)
	}
	return nil
}

// allowedEnv lists the parent environment variables passed to children, as
// exact names or prefixes (ending in "*"). Everything else, such as cloud
// credentials and BUNKER_* settings, stays out of pg_dump and friends.
var allowedEnv = []string{
	"PATH", "HOME", "USER", "LOGNAME", "LANG", "LANGUAGE", "LC_*", "TZ", "TMPDIR",
	"PG*", // libpq settings such as PGSSLMODE and PGPASSFILE, minus deniedEnv
	"SSL_CERT_FILE", "SSL_CERT_DIR",
	// Windows
	"SYSTEMROOT", "SYSTEMDRIVE", "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PATHEXT", "COMSPEC",
}

// deniedEnv are libpq variables that choose who and where to connect, or
// which password to use. Bunker always sets those explicitly, so an
// operator's shell settings (meant for another database) must not leak in.
var deniedEnv = map[string]bool{
	"PGHOST": true, "PGHOSTADDR": true, "PGPORT": true, "PGDATABASE": true,
	"PGUSER": true, "PGPASSWORD": true, "PGSERVICE": true, "PGOPTIONS": true,
}

func envAllowed(key string) bool {
	k := strings.ToUpper(key)
	if deniedEnv[k] {
		return false
	}
	for _, a := range allowedEnv {
		if p, ok := strings.CutSuffix(a, "*"); ok {
			if strings.HasPrefix(k, p) {
				return true
			}
		} else if k == a {
			return true
		}
	}
	return false
}

// buildEnv returns the child environment: allowed entries from parent, with
// extra added on top (extra wins). With fold set (Windows) names are matched
// case-insensitively, so "Path" and "PATH" are one variable.
func buildEnv(parent []string, extra map[string]string, fold bool) ([]string, error) {
	canon := func(k string) string {
		if fold {
			return strings.ToUpper(k)
		}
		return k
	}
	type entry struct{ name, value string }
	vars := map[string]entry{}
	for _, kv := range parent {
		k, v, ok := strings.Cut(kv, "=")
		if ok && k != "" && envAllowed(k) {
			vars[canon(k)] = entry{k, v}
		}
	}
	for k, v := range extra {
		if k == "" || strings.ContainsAny(k, "=\x00") || strings.Contains(v, "\x00") {
			return nil, fmt.Errorf("invalid environment variable name %q", k)
		}
		vars[canon(k)] = entry{k, v}
	}
	out := make([]string, 0, len(vars))
	for _, e := range vars {
		out = append(out, e.name+"="+e.value)
	}
	sort.Strings(out)
	return out, nil
}
