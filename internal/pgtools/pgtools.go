// Package pgtools finds the PostgreSQL client tools (pg_dump, pg_restore,
// psql) on the host and picks a version that can talk to a given server.
//
// It is used by the local executor only: docker-exec and docker-sidecar use
// the tools inside the container. bunker never installs anything; when no
// suitable tools exist it returns *ErrMissingDependency, which carries the
// exact commands the user can run.
package pgtools

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Tool names that must all be present in the same folder.
var toolNames = []string{"pg_dump", "pg_restore", "psql"}

const versionTimeout = 10 * time.Second

// Tools is a usable set of client tools. All three come from one folder and
// report the same major version.
type Tools struct {
	Dir       string // folder holding the tools
	Major     int    // major version, e.g. 16
	Version   string // full version as printed, e.g. "16.4"
	PgDump    string // full paths
	PgRestore string
	Psql      string
}

// ServerMajor converts server_version_num (as returned by
// `SELECT current_setting('server_version_num')`) to a major version:
// 160004 -> 16, 90624 -> 9.
func ServerMajor(serverVersionNum int) int { return serverVersionNum / 10000 }

// Find looks for client tools whose major version is at least serverMajor and
// returns the lowest such version. If binDir is set (config pg_bin_dir) only
// that folder is considered, so a wrong setting is reported rather than
// silently ignored. On failure the error is *ErrMissingDependency.
func Find(ctx context.Context, serverMajor int, binDir string) (*Tools, error) {
	return newFinder().find(ctx, serverMajor, binDir)
}

type finder struct {
	goos    string
	getenv  func(string) string
	glob    func(pattern string) ([]string, error)
	isExec  func(path string) bool
	version func(ctx context.Context, path string) (string, error)
}

func newFinder() *finder {
	return &finder{
		goos:    runtime.GOOS,
		getenv:  os.Getenv,
		glob:    filepath.Glob,
		isExec:  isExecutableFile,
		version: runVersion,
	}
}

func (f *finder) find(ctx context.Context, serverMajor int, binDir string) (*Tools, error) {
	var best *Tools
	var rejected []Rejection

	for _, dir := range f.candidateDirs(binDir) {
		if !f.isExec(f.toolPath(dir, "pg_dump")) {
			if binDir != "" {
				rejected = append(rejected, Rejection{Dir: dir, Reason: "pg_dump not found there"})
			}
			continue // not a client tools folder; stay quiet about it
		}
		t, reason := f.probe(ctx, dir)
		switch {
		case t == nil:
			rejected = append(rejected, Rejection{Dir: dir, Reason: reason})
		case t.Major < serverMajor:
			rejected = append(rejected, Rejection{
				Dir:    dir,
				Reason: fmt.Sprintf("version %s is older than the server (need %d or newer)", t.Version, serverMajor),
			})
		case best == nil || t.Major < best.Major:
			best = t // strictly lower only, so earlier search locations win ties
		}
	}
	if best != nil {
		slog.Debug("selected postgres client tools", "dir", best.Dir, "version", best.Version, "server_major", serverMajor)
		return best, nil
	}
	return nil, &ErrMissingDependency{ServerMajor: serverMajor, BinDir: binDir, Rejected: rejected}
}

// probe checks that dir holds all three tools with one consistent version.
// It returns nil and a reason when the folder is unusable.
func (f *finder) probe(ctx context.Context, dir string) (*Tools, string) {
	t := &Tools{Dir: dir}
	paths := map[string]*string{"pg_dump": &t.PgDump, "pg_restore": &t.PgRestore, "psql": &t.Psql}
	for _, name := range toolNames {
		p := f.toolPath(dir, name)
		if !f.isExec(p) {
			return nil, name + " is missing"
		}
		*paths[name] = p

		out, err := f.version(ctx, p)
		if err != nil {
			return nil, fmt.Sprintf("%s --version failed: %v", name, err)
		}
		major, ver, err := ParseVersion(out)
		if err != nil {
			return nil, fmt.Sprintf("%s: %v", name, err)
		}
		if t.Major != 0 && major != t.Major {
			return nil, fmt.Sprintf("tools disagree on version (%s is %s, others are %s)", name, ver, t.Version)
		}
		t.Major, t.Version = major, ver
	}
	return t, ""
}

var versionRe = regexp.MustCompile(`\(PostgreSQL\)\s+(\d+)([0-9A-Za-z.]*)`)

// ParseVersion extracts the major and full version from `--version` output,
// such as "pg_dump (PostgreSQL) 16.4 (Ubuntu 16.4-1.pgdg22.04+1)".
func ParseVersion(output string) (major int, version string, err error) {
	m := versionRe.FindStringSubmatch(output)
	if m == nil {
		return 0, "", fmt.Errorf("unrecognised version output %q", truncate(strings.TrimSpace(output), 80))
	}
	major, err = strconv.Atoi(m[1])
	if err != nil {
		return 0, "", fmt.Errorf("unrecognised version output %q", truncate(m[0], 80))
	}
	return major, m[1] + m[2], nil
}

// candidateDirs lists folders to probe, in priority order and without duplicates.
func (f *finder) candidateDirs(binDir string) []string {
	if binDir != "" {
		return []string{binDir}
	}
	var dirs []string
	seen := map[string]bool{}
	add := func(d string) {
		if d != "" && !seen[d] {
			seen[d] = true
			dirs = append(dirs, d)
		}
	}

	for _, pattern := range f.versionedPatterns() {
		matches, err := f.glob(pattern)
		if err != nil {
			continue // a bad pattern must not stop the search
		}
		for _, m := range matches {
			add(m)
		}
	}
	for _, d := range filepath.SplitList(f.getenv("PATH")) {
		// Relative entries ("", ".", "bin") would run whatever is in the
		// current directory, so they are never used.
		if filepath.IsAbs(d) {
			add(filepath.Clean(d))
		}
	}
	return dirs
}

func (f *finder) versionedPatterns() []string {
	if f.goos == "windows" {
		pf := f.getenv("ProgramFiles")
		if pf == "" {
			pf = `C:\Program Files`
		}
		return []string{filepath.Join(pf, "PostgreSQL", "*", "bin")}
	}
	patterns := []string{
		"/usr/lib/postgresql/*/bin", // Debian, Ubuntu (PGDG)
		"/usr/pgsql-*/bin",          // RHEL family (PGDG)
		"/usr/libexec/postgresql*",  // Alpine, Fedora
		"/opt/homebrew/opt/postgresql@*/bin",
		"/usr/local/opt/postgresql@*/bin",
	}
	if prefix := f.getenv("HOMEBREW_PREFIX"); prefix != "" {
		patterns = append(patterns, filepath.Join(prefix, "opt", "postgresql@*", "bin"))
	}
	return patterns
}

func (f *finder) toolPath(dir, name string) string {
	if f.goos == "windows" {
		name += ".exe"
	}
	return filepath.Join(dir, name)
}

func isExecutableFile(path string) bool {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	return runtime.GOOS == "windows" || fi.Mode().Perm()&0o111 != 0
}

func runVersion(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, versionTimeout)
	defer cancel()
	var stdout bytes.Buffer
	cmd := exec.CommandContext(ctx, path, "--version")
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return stdout.String(), nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// Rejection says why a folder with client tools was not used.
type Rejection struct {
	Dir    string
	Reason string
}

// ErrMissingDependency means no installed client tools can be used with the
// server. The CLI maps it to exit code 5.
type ErrMissingDependency struct {
	ServerMajor int
	BinDir      string // the configured pg_bin_dir, if any
	Rejected    []Rejection
}

// ExitCode is the process exit code for a missing or incompatible dependency.
func (e *ErrMissingDependency) ExitCode() int { return 5 }

// Fixes lists the exact steps the user can take, most direct first.
// bunker never runs any of them.
func (e *ErrMissingDependency) Fixes() []string {
	fixes := []string{
		fmt.Sprintf("install matching client tools: ./scripts/install-pg-client.sh %d (use sudo on Linux)", e.ServerMajor),
		"or run the tools in Docker: set executor.type: docker-sidecar (or auto) for this database",
	}
	if e.BinDir != "" {
		fixes = append(fixes, fmt.Sprintf("or point executor.pg_bin_dir at a folder holding pg_dump, pg_restore and psql version %d or newer", e.ServerMajor))
	} else {
		fixes = append(fixes, fmt.Sprintf("or set executor.pg_bin_dir to a folder holding pg_dump, pg_restore and psql version %d or newer", e.ServerMajor))
	}
	return fixes
}

func (e *ErrMissingDependency) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "no usable pg_dump, pg_restore and psql for PostgreSQL %d (need client version %d or newer)", e.ServerMajor, e.ServerMajor)
	if len(e.Rejected) == 0 {
		b.WriteString("; none found")
	}
	for _, r := range e.Rejected {
		fmt.Fprintf(&b, "\n  - %s: %s", r.Dir, r.Reason)
	}
	b.WriteString("\nfix one of:")
	for _, fix := range e.Fixes() {
		fmt.Fprintf(&b, "\n  - %s", fix)
	}
	return b.String()
}

// Is lets errors.Is(err, &ErrMissingDependency{}) match any instance.
func (e *ErrMissingDependency) Is(target error) bool {
	_, ok := target.(*ErrMissingDependency)
	return ok
}

var _ error = (*ErrMissingDependency)(nil)

// AsMissingDependency returns the *ErrMissingDependency in err's chain, if any.
func AsMissingDependency(err error) (*ErrMissingDependency, bool) {
	var e *ErrMissingDependency
	if errors.As(err, &e) {
		return e, true
	}
	return nil, false
}
