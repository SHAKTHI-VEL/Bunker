package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/YOUR_ORG/bunker/internal/cli"
)

var registerOnce sync.Once

// setup registers the real backends once per test binary: the same wiring main uses.
func setup() { registerOnce.Do(registerBackends) }

// run executes bunker with the real backends and returns its exit code and output.
func run(ctx context.Context, cfgPath string, args ...string) (code int, stdout, stderr string) {
	setup()
	var so, se bytes.Buffer
	code = cli.ExecuteContext(ctx, append([]string{"--config", cfgPath}, args...), &so, &se)
	return code, so.String(), se.String()
}

func writeFile(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if name == "config.yaml" && !strings.Contains(body, "lock_dir:") {
		// Parallel tests back up databases with the same name: give each config its own locks.
		body += "\nlock_dir: " + t.TempDir() + "\n"
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// A host without usable client tools must exit 5 with the fix, through the real
// local executor and pgtools, before any connection is attempted. bunker never
// installs software itself (CLAUDE.md rule 10).
func TestMissingClientToolsExit5(t *testing.T) {
	t.Parallel()

	emptyBin := t.TempDir()
	storeDir := t.TempDir()
	cfg := writeFile(t, "config.yaml", `
databases:
  orders:
    type: postgres
    database: orders
    host: 127.0.0.1
    port: 1
    user: postgres
    executor: {type: local, pg_bin_dir: `+emptyBin+`}
storages:
  disk: {type: local, path: `+storeDir+`}
defaults: {storage: disk, compress: none}
`)
	code, stdout, stderr := run(context.Background(), cfg, "backup", "--db", "orders")
	if code != cli.ExitMissingDependency {
		t.Fatalf("exit code = %d, want %d\nstderr: %s", code, cli.ExitMissingDependency, stderr)
	}
	if stdout != "" || !strings.Contains(stderr, "install-pg-client.sh") {
		t.Errorf("stdout = %q, stderr = %q: want the exact fix on stderr and nothing on stdout", stdout, stderr)
	}
	if entries, _ := os.ReadDir(storeDir); len(entries) != 0 {
		t.Errorf("a failed backup wrote %v", entries)
	}
}
