//go:build integration

package pgtools_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// These tests run scripts/install-pg-client.sh as root inside throwaway
// containers (it needs network access to the distro and PGDG repositories),
// then run the real `bunker doctor` in the same container to prove bunker
// finds the tools where the script put them. bunker itself never runs the
// script; only these tests do, and only inside containers.

const installTimeout = 10 * time.Minute

var (
	buildOnce sync.Once
	bunkerBin string
	buildErr  error
)

// staticBunker builds a static Linux bunker once, for the host's CPU.
func staticBunker(t *testing.T) string {
	t.Helper()
	buildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "bunker-install-test-")
		if err != nil {
			buildErr = err
			return
		}
		bunkerBin = filepath.Join(dir, "bunker")
		cmd := exec.Command("go", "build", "-o", bunkerBin, "./cmd/bunker")
		cmd.Dir = filepath.Join("..", "..")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
		if out, err := cmd.CombinedOutput(); err != nil {
			buildErr = &buildError{err: err, out: string(out)}
		}
	})
	if buildErr != nil {
		t.Fatalf("building bunker: %v", buildErr)
	}
	return bunkerBin
}

type buildError struct {
	err error
	out string
}

func (e *buildError) Error() string { return e.err.Error() + "\n" + e.out }

func scriptPath(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("..", "..", "scripts", "install-pg-client.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal(err)
	}
	return p
}

// docker runs `docker run --rm` with the script mounted at /install.sh.
func docker(t *testing.T, image string, mounts []string, shell string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), installTimeout)
	defer cancel()
	args := []string{"run", "--rm", "-v", scriptPath(t) + ":/install.sh:ro"}
	for _, m := range mounts {
		args = append(args, "-v", m)
	}
	args = append(args, image, "sh", "-c", shell)
	cmd := exec.CommandContext(ctx, "docker", args...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode()
	}
	return -1
}

// bashSetup makes sure bash exists: minimal images such as alpine lack it,
// and the script is a bash script.
const bashSetup = `command -v bash >/dev/null || apk add --no-cache bash >/dev/null; `

const doctorConfig = `
databases:
  db:
    type: postgres
    database: d
    executor: {type: local}
storages:
  s: {type: local, path: /tmp}
`

func TestInstallScriptInstallsToolsBunkerFinds(t *testing.T) {
	tests := []struct {
		image string
		ver   string
		dir   string // where the script says it installs
		// found is how bunker reports the folder. Alpine also adds an
		// unversioned symlink (postgresql -> postgresql16) that matches first.
		found string
	}{
		{"ubuntu:24.04", "16", "/usr/lib/postgresql/16/bin", "/usr/lib/postgresql/16/bin"},
		{"ubuntu:24.04", "14", "/usr/lib/postgresql/14/bin", "/usr/lib/postgresql/14/bin"},
		{"debian:12", "16", "/usr/lib/postgresql/16/bin", "/usr/lib/postgresql/16/bin"},
		{"debian:12", "17", "/usr/lib/postgresql/17/bin", "/usr/lib/postgresql/17/bin"},
		{"rockylinux:9", "16", "/usr/pgsql-16/bin", "/usr/pgsql-16/bin"},
		{"rockylinux:9", "14", "/usr/pgsql-14/bin", "/usr/pgsql-14/bin"},
		{"alpine:3.21", "16", "/usr/libexec/postgresql16", "/usr/libexec/postgresql"},
		{"alpine:3.21", "17", "/usr/libexec/postgresql17", "/usr/libexec/postgresql"},
	}
	for _, tt := range tests {
		t.Run(tt.image+"/pg"+tt.ver, func(t *testing.T) {
			t.Parallel()
			bin := staticBunker(t)
			cfg := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(cfg, []byte(doctorConfig), 0o600); err != nil {
				t.Fatal(err)
			}
			shell := bashSetup + `set -e
bash /install.sh ` + tt.ver + `
for t in pg_dump pg_restore psql; do
  out=$(` + tt.dir + `/$t --version)
  echo "$t: $out"
done
echo ---DOCTOR---
# doctor exits 1 here: there is no database server, only its client tools.
/bunker --config /config.yaml doctor -o json 2>/dev/null || true`
			out, err := docker(t, tt.image, []string{bin + ":/bunker:ro", cfg + ":/config.yaml:ro"}, shell)
			if err != nil {
				t.Fatalf("install failed (exit %d):\n%s", exitCode(err), tail(out, 3000))
			}
			for _, tool := range []string{"pg_dump", "pg_restore", "psql"} {
				if !strings.Contains(out, tool+": "+tool+" (PostgreSQL) "+tt.ver+".") &&
					!strings.Contains(out, tool+": "+"psql (PostgreSQL) "+tt.ver+".") {
					t.Errorf("%s --version did not report PostgreSQL %s:\n%s", tool, tt.ver, tail(out, 1500))
				}
			}
			_, doctor, ok := strings.Cut(out, "---DOCTOR---\n")
			if !ok {
				t.Fatalf("no doctor output:\n%s", tail(out, 1500))
			}
			var rep struct {
				Checks []struct {
					Name   string `json:"check"`
					Status string `json:"status"`
					Detail string `json:"detail"`
				} `json:"checks"`
			}
			if err := json.Unmarshal([]byte(doctor), &rep); err != nil {
				t.Fatalf("doctor output is not JSON: %v\n%s", err, doctor)
			}
			found := false
			for _, c := range rep.Checks {
				if c.Name != "client tools" {
					continue
				}
				found = true
				if c.Status != "ok" || !strings.Contains(c.Detail, tt.found) {
					t.Errorf("bunker did not find the tools in %s: %+v", tt.found, c)
				}
			}
			if !found {
				t.Errorf("doctor reported no client tools row:\n%s", doctor)
			}
		})
	}
}

// install-db-client.sh covers the other databases.
func TestInstallDBClientScript(t *testing.T) {
	dir, err := filepath.Abs(filepath.Join("..", "..", "scripts"))
	if err != nil {
		t.Fatal(err)
	}
	mount := []string{dir + ":/scripts:ro"}
	tests := []struct {
		image, args string
		tools       []string
		wantCode    int
		want        string
	}{
		{image: "ubuntu:24.04", args: "mysql", tools: []string{"mysqldump", "mysql"}},
		{image: "rockylinux:9", args: "mysql", tools: []string{"mysqldump", "mysql"}},
		{image: "fedora:42", args: "mysql", tools: []string{"mysqldump", "mysql"}},
		{image: "debian:12", args: "mariadb", tools: []string{"mariadb-dump", "mariadb"}},
		{image: "ubuntu:24.04", args: "mariadb", tools: []string{"mariadb-dump", "mariadb"}},
		{image: "rockylinux:9", args: "mariadb", tools: []string{"mariadb-dump", "mariadb"}},
		{image: "alpine:3.21", args: "mariadb", tools: []string{"mariadb-dump", "mariadb"}},
		{image: "ubuntu:24.04", args: "mongodb", tools: []string{"mongodump", "mongorestore", "mongosh"}},
		{image: "debian:12", args: "mongodb", tools: []string{"mongodump", "mongorestore", "mongosh"}},
		{image: "rockylinux:9", args: "mongodb", tools: []string{"mongodump", "mongorestore", "mongosh"}},
		{image: "debian:12", args: "postgres 16", tools: []string{"psql"}},
		{image: "debian:12", args: "mysql", tools: []string{"mysqldump", "mysql"}},
		{image: "alpine:3.21", args: "mysql", wantCode: 1, want: "docker-exec"},
		{image: "alpine:3.21", args: "mongodb", wantCode: 1, want: "docker-exec"},
		{image: "debian:12", args: "", wantCode: 2, want: "usage:"},
		{image: "debian:12", args: "oracle", wantCode: 2, want: "usage:"},
		{image: "debian:12", args: "'mysql; touch /pwned'", wantCode: 2, want: "usage:"},
		{image: "debian:12", args: "postgres", wantCode: 2, want: "usage:"},
	}
	for _, tt := range tests {
		t.Run(tt.image+"/"+tt.args, func(t *testing.T) {
			t.Parallel()
			shell := bashSetup + "bash /scripts/install-db-client.sh " + tt.args +
				"; code=$?; test ! -e /pwned || echo PWNED; test $code = 0 || exit $code"
			for _, tool := range tt.tools {
				shell += "; " + tool + " --version || exit 9"
			}
			out, err := docker(t, tt.image, mount, shell)
			if exitCode(err) != tt.wantCode || !strings.Contains(out, tt.want) || strings.Contains(out, "PWNED") {
				t.Errorf("exit = %d, want %d with %q:\n%s", exitCode(err), tt.wantCode, tt.want, tail(out, 2000))
			}
		})
	}
}

// The script's own guard rails need no network.
func TestInstallScriptGuardRails(t *testing.T) {
	tests := []struct {
		name     string
		image    string
		setup    string
		args     string
		wantCode int
		want     string
	}{
		{name: "missing version", image: "debian:12", args: "", wantCode: 2, want: "usage:"},
		{name: "non-numeric version", image: "debian:12", args: "latest", wantCode: 2, want: "usage:"},
		{name: "one-digit version", image: "debian:12", args: "9", wantCode: 2, want: "usage:"},
		{name: "injection attempt in version", image: "debian:12", args: "'16; touch /pwned'", wantCode: 2, want: "usage:"},
		{name: "unsupported OS points at docker-sidecar", image: "debian:12",
			setup: "sed -i 's/^ID=.*/ID=plan9/' /etc/os-release; ", args: "16", wantCode: 1, want: "docker-sidecar"},
		{name: "refuses to install without root", image: "debian:12",
			setup: "useradd -m tester; ", args: "16", wantCode: 1, want: "needs root"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			run := "bash /install.sh " + tt.args
			if strings.Contains(tt.name, "without root") {
				run = "su tester -c 'bash /install.sh " + tt.args + "'"
			}
			shell := tt.setup + run + `; code=$?; test ! -e /pwned || echo PWNED; exit $code`
			out, err := docker(t, tt.image, nil, shell)
			if exitCode(err) != tt.wantCode {
				t.Errorf("exit = %d, want %d:\n%s", exitCode(err), tt.wantCode, tail(out, 1500))
			}
			if !strings.Contains(out, tt.want) {
				t.Errorf("output lacks %q:\n%s", tt.want, tail(out, 1500))
			}
			if strings.Contains(out, "PWNED") {
				t.Error("the version argument was executed")
			}
		})
	}
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "…" + s[len(s)-n:]
}
