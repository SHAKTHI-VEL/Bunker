package pgtools

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeHost is an in-memory host: files that exist and what --version prints.
type fakeHost struct {
	goos     string
	env      map[string]string
	dirs     map[string][]string // glob pattern -> matching dirs
	versions map[string]string   // tool path -> --version output ("" = file exists, version check errors)
	missing  map[string]bool     // tool paths that do not exist
}

func (h *fakeHost) finder() *finder {
	return &finder{
		goos:   h.goos,
		getenv: func(k string) string { return h.env[k] },
		glob: func(p string) ([]string, error) {
			return h.dirs[p], nil
		},
		isExec: func(p string) bool {
			_, ok := h.versions[p]
			return ok && !h.missing[p]
		},
		version: func(_ context.Context, p string) (string, error) {
			v := h.versions[p]
			if v == "" {
				return "", errors.New("exec format error")
			}
			return v, nil
		},
	}
}

// install registers all three tools in dir, printing the given version.
func (h *fakeHost) install(dir, version string) {
	if h.versions == nil {
		h.versions = map[string]string{}
	}
	for _, tool := range toolNames {
		h.versions[filepath.Join(dir, tool)] = fmt.Sprintf("%s (PostgreSQL) %s", tool, version)
	}
}

func newHost() *fakeHost {
	return &fakeHost{goos: "linux", env: map[string]string{}, dirs: map[string][]string{}, versions: map[string]string{}, missing: map[string]bool{}}
}

const debGlob = "/usr/lib/postgresql/*/bin"

func TestFind(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		setup       func(h *fakeHost)
		serverMajor int
		binDir      string
		wantDir     string
		wantMajor   int
		wantErr     []string // substrings of the ErrMissingDependency message
	}{
		{
			name: "lowest version at or above the server",
			setup: func(h *fakeHost) {
				h.dirs[debGlob] = []string{"/usr/lib/postgresql/14/bin", "/usr/lib/postgresql/15/bin", "/usr/lib/postgresql/17/bin"}
				h.install("/usr/lib/postgresql/14/bin", "14.12")
				h.install("/usr/lib/postgresql/15/bin", "15.7")
				h.install("/usr/lib/postgresql/17/bin", "17.0")
			},
			serverMajor: 15,
			wantDir:     "/usr/lib/postgresql/15/bin",
			wantMajor:   15,
		},
		{
			name: "newer client is fine when it is all there is",
			setup: func(h *fakeHost) {
				h.dirs[debGlob] = []string{"/usr/lib/postgresql/17/bin"}
				h.install("/usr/lib/postgresql/17/bin", "17.0 (Debian 17.0-1)")
			},
			serverMajor: 14,
			wantDir:     "/usr/lib/postgresql/17/bin",
			wantMajor:   17,
		},
		{
			name: "only an older client: missing dependency with fixes",
			setup: func(h *fakeHost) {
				h.dirs[debGlob] = []string{"/usr/lib/postgresql/14/bin"}
				h.install("/usr/lib/postgresql/14/bin", "14.12")
			},
			serverMajor: 16,
			wantErr:     []string{"PostgreSQL 16", "/usr/lib/postgresql/14/bin", "older than the server", "./scripts/install-pg-client.sh 16", "docker-sidecar"},
		},
		{
			name:        "nothing installed",
			setup:       func(h *fakeHost) {},
			serverMajor: 16,
			wantErr:     []string{"none found", "./scripts/install-pg-client.sh 16"},
		},
		{
			name: "PATH is searched after versioned folders",
			setup: func(h *fakeHost) {
				h.env["PATH"] = "/usr/local/bin:/usr/bin"
				h.install("/usr/bin", "16.4")
			},
			serverMajor: 16,
			wantDir:     "/usr/bin",
			wantMajor:   16,
		},
		{
			name: "relative PATH entries are never used",
			setup: func(h *fakeHost) {
				h.env["PATH"] = ".:bin::/nowhere"
				h.install(".", "17.0")
				h.install("bin", "17.0")
			},
			serverMajor: 16,
			wantErr:     []string{"none found"},
		},
		{
			name: "tie between versioned folder and PATH goes to the versioned folder",
			setup: func(h *fakeHost) {
				h.dirs[debGlob] = []string{"/usr/lib/postgresql/16/bin"}
				h.env["PATH"] = "/usr/bin"
				h.install("/usr/lib/postgresql/16/bin", "16.4")
				h.install("/usr/bin", "16.4")
			},
			serverMajor: 16,
			wantDir:     "/usr/lib/postgresql/16/bin",
			wantMajor:   16,
		},
		{
			name: "duplicate PATH entries are probed once",
			setup: func(h *fakeHost) {
				h.env["PATH"] = "/usr/bin:/usr/bin/:/usr/bin"
				h.install("/usr/bin", "16.4")
			},
			serverMajor: 16,
			wantDir:     "/usr/bin",
			wantMajor:   16,
		},
		{
			name: "explicit bin dir wins over a lower version elsewhere",
			setup: func(h *fakeHost) {
				h.dirs[debGlob] = []string{"/usr/lib/postgresql/15/bin"}
				h.install("/usr/lib/postgresql/15/bin", "15.7")
				h.install("/opt/pg17/bin", "17.0")
			},
			serverMajor: 15,
			binDir:      "/opt/pg17/bin",
			wantDir:     "/opt/pg17/bin",
			wantMajor:   17,
		},
		{
			name: "explicit bin dir too old does not fall back",
			setup: func(h *fakeHost) {
				h.dirs[debGlob] = []string{"/usr/lib/postgresql/16/bin"}
				h.install("/usr/lib/postgresql/16/bin", "16.4")
				h.install("/opt/pg14/bin", "14.1")
			},
			serverMajor: 16,
			binDir:      "/opt/pg14/bin",
			wantErr:     []string{"/opt/pg14/bin", "older than the server", "point executor.pg_bin_dir"},
		},
		{
			name:        "explicit bin dir without tools",
			setup:       func(h *fakeHost) {},
			serverMajor: 16,
			binDir:      "/typo/bin",
			wantErr:     []string{"/typo/bin: pg_dump not found there"},
		},
		{
			name: "folder missing psql is skipped with a reason",
			setup: func(h *fakeHost) {
				h.dirs[debGlob] = []string{"/usr/lib/postgresql/16/bin"}
				h.install("/usr/lib/postgresql/16/bin", "16.4")
				delete(h.versions, "/usr/lib/postgresql/16/bin/psql")
			},
			serverMajor: 16,
			wantErr:     []string{"psql is missing"},
		},
		{
			name: "tools that disagree on version are skipped",
			setup: func(h *fakeHost) {
				h.dirs[debGlob] = []string{"/usr/lib/postgresql/16/bin"}
				h.install("/usr/lib/postgresql/16/bin", "16.4")
				h.versions["/usr/lib/postgresql/16/bin/pg_restore"] = "pg_restore (PostgreSQL) 14.2"
			},
			serverMajor: 16,
			wantErr:     []string{"tools disagree on version"},
		},
		{
			name: "version check failure is reported and the next folder is tried",
			setup: func(h *fakeHost) {
				h.dirs[debGlob] = []string{"/usr/lib/postgresql/16/bin"}
				h.install("/usr/lib/postgresql/16/bin", "16.4")
				h.versions["/usr/lib/postgresql/16/bin/pg_dump"] = ""
				h.env["PATH"] = "/usr/bin"
				h.install("/usr/bin", "17.0")
			},
			serverMajor: 16,
			wantDir:     "/usr/bin",
			wantMajor:   17,
		},
		{
			name: "garbage version output",
			setup: func(h *fakeHost) {
				h.dirs[debGlob] = []string{"/x/bin"}
				h.install("/x/bin", "16.4")
				h.versions["/x/bin/pg_dump"] = "hello world"
			},
			serverMajor: 16,
			wantErr:     []string{"unrecognised version output"},
		},
		{
			name: "windows uses .exe and Program Files",
			setup: func(h *fakeHost) {
				h.goos = "windows"
				h.env["ProgramFiles"] = `C:\PF`
				h.dirs[filepath.Join(`C:\PF`, "PostgreSQL", "*", "bin")] = []string{filepath.Join(`C:\PF`, "PostgreSQL", "16", "bin")}
				dir := filepath.Join(`C:\PF`, "PostgreSQL", "16", "bin")
				for _, tool := range toolNames {
					h.versions[filepath.Join(dir, tool+".exe")] = tool + " (PostgreSQL) 16.4"
				}
			},
			serverMajor: 16,
			wantDir:     filepath.Join(`C:\PF`, "PostgreSQL", "16", "bin"),
			wantMajor:   16,
		},
		{
			name: "homebrew prefix from the environment",
			setup: func(h *fakeHost) {
				h.env["HOMEBREW_PREFIX"] = "/brew"
				h.dirs[filepath.Join("/brew", "opt", "postgresql@*", "bin")] = []string{"/brew/opt/postgresql@16/bin"}
				h.install("/brew/opt/postgresql@16/bin", "16.4")
			},
			serverMajor: 16,
			wantDir:     "/brew/opt/postgresql@16/bin",
			wantMajor:   16,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newHost()
			tt.setup(h)
			got, err := h.finder().find(context.Background(), tt.serverMajor, tt.binDir)

			if tt.wantErr != nil {
				md, ok := AsMissingDependency(err)
				if !ok {
					t.Fatalf("err = %v, want *ErrMissingDependency (got tools %+v)", err, got)
				}
				for _, want := range tt.wantErr {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("error missing %q:\n%s", want, err)
					}
				}
				if md.ExitCode() != 5 {
					t.Errorf("ExitCode = %d, want 5", md.ExitCode())
				}
				if !errors.Is(err, &ErrMissingDependency{}) {
					t.Error("errors.Is should match any *ErrMissingDependency")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Dir != tt.wantDir || got.Major != tt.wantMajor {
				t.Errorf("got dir %q major %d, want %q %d", got.Dir, got.Major, tt.wantDir, tt.wantMajor)
			}
			for name, p := range map[string]string{"pg_dump": got.PgDump, "pg_restore": got.PgRestore, "psql": got.Psql} {
				if filepath.Dir(p) != got.Dir || !strings.Contains(filepath.Base(p), name) {
					t.Errorf("%s path = %q, want it inside %q", name, p, got.Dir)
				}
			}
		})
	}
}

func TestParseVersion(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in        string
		wantMajor int
		wantVer   string
		wantErr   bool
	}{
		{in: "pg_dump (PostgreSQL) 16.4\n", wantMajor: 16, wantVer: "16.4"},
		{in: "pg_dump (PostgreSQL) 16.4 (Ubuntu 16.4-1.pgdg22.04+1)", wantMajor: 16, wantVer: "16.4"},
		{in: "psql (PostgreSQL) 17beta1", wantMajor: 17, wantVer: "17beta1"},
		{in: "pg_restore (PostgreSQL) 18devel", wantMajor: 18, wantVer: "18devel"},
		{in: "pg_dump (PostgreSQL) 9.6.24", wantMajor: 9, wantVer: "9.6.24"},
		{in: "pg_dump (PostgreSQL) 14.12", wantMajor: 14, wantVer: "14.12"},
		{in: "", wantErr: true},
		{in: "pg_dump 16.4", wantErr: true},
		{in: "command not found", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			t.Parallel()
			major, ver, err := ParseVersion(tt.in)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && (major != tt.wantMajor || ver != tt.wantVer) {
				t.Errorf("got %d %q, want %d %q", major, ver, tt.wantMajor, tt.wantVer)
			}
		})
	}
}

func TestServerMajor(t *testing.T) {
	t.Parallel()

	tests := map[int]int{160004: 16, 140012: 14, 170000: 17, 90624: 9}
	for num, want := range tests {
		if got := ServerMajor(num); got != want {
			t.Errorf("ServerMajor(%d) = %d, want %d", num, got, want)
		}
	}
}

func TestErrMissingDependencyMessageIsActionable(t *testing.T) {
	t.Parallel()

	err := &ErrMissingDependency{ServerMajor: 16, Rejected: []Rejection{{Dir: "/usr/bin", Reason: "psql is missing"}}}
	msg := err.Error()
	for _, want := range []string{
		"PostgreSQL 16", "/usr/bin: psql is missing", "fix one of:",
		"./scripts/install-pg-client.sh 16", "executor.type: docker-sidecar", "executor.pg_bin_dir",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("message missing %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "sudo ./") && !strings.Contains(msg, "use sudo on Linux") {
		t.Error("the install command must not run sudo itself")
	}
}

// TestFindRealExec runs the real --version path against fake tool scripts.
func TestFindRealExec(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts")
	}

	dir := t.TempDir()
	for _, tool := range toolNames {
		script := fmt.Sprintf("#!/bin/sh\necho '%s (PostgreSQL) 16.4'\n", tool)
		if err := os.WriteFile(filepath.Join(dir, tool), []byte(script), 0o755); err != nil { //nolint:gosec // test fixture must be executable
			t.Fatal(err)
		}
	}

	got, err := Find(context.Background(), 15, dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.Major != 16 || got.Version != "16.4" || got.PgDump != filepath.Join(dir, "pg_dump") {
		t.Errorf("got %+v", got)
	}

	_, err = Find(context.Background(), 17, dir)
	if _, ok := AsMissingDependency(err); !ok {
		t.Errorf("err = %v, want *ErrMissingDependency for a server newer than the tools", err)
	}
}
