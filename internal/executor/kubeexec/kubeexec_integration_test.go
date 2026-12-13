//go:build integration

package kubeexec

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/database"
	"github.com/YOUR_ORG/bunker/internal/database/postgres"
	"github.com/YOUR_ORG/bunker/internal/detect"
	"github.com/YOUR_ORG/bunker/internal/executor/executortest"
)

// kindCluster creates a throwaway cluster with one postgres pod and points
// KUBECONFIG at it. Skipped when kind or kubectl is missing.
func kindCluster(t *testing.T) {
	t.Helper()
	for _, tool := range []string{"kind", "kubectl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	const name = "bunker-itest"
	kubeconfig := filepath.Join(t.TempDir(), "kubeconfig")
	t.Setenv("KUBECONFIG", kubeconfig)
	run := func(args ...string) {
		out, err := exec.CommandContext(t.Context(), args[0], args[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
	}
	t.Cleanup(func() {
		cmd := exec.Command("kind", "delete", "cluster", "--name", name) //nolint:noctx // t.Context is done
		cmd.Env = append(os.Environ(), "KUBECONFIG="+kubeconfig)
		_ = cmd.Run()
	})
	run("kind", "create", "cluster", "--name", name, "--wait", "120s")
	run("kubectl", "run", "pg", "--image=postgres:17", "--labels=app=pg", "--env=POSTGRES_PASSWORD=pw")
	run("kubectl", "wait", "--for=condition=Ready", "pod/pg", "--timeout=300s")
}

func TestKindCluster(t *testing.T) {
	kindCluster(t)
	e, err := New(config.Executor{Type: "kube-exec", Label: "app=pg"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	sh := func(script string) []string { return []string{"sh", "-c", script} }
	output := func(script string) string {
		var b bytes.Buffer
		if err := e.Run(ctx, sh(script), nil, nil, &b); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}

	t.Run("contract", func(t *testing.T) { executortest.Suite(t, e) })

	t.Run("binary round trip", func(t *testing.T) {
		in := make([]byte, 16<<20)
		if _, err := rand.Read(in); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := e.Run(ctx, []string{"cat"}, map[string]string{"PGPASSWORD": "pw"}, bytes.NewReader(in), &out); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(in, out.Bytes()) {
			t.Errorf("got %d bytes back, want the same %d", out.Len(), len(in))
		}
	})

	// gone waits for no process to have the pattern on its command line.
	gone := func(pattern string) {
		t.Helper()
		for range 100 {
			if output(`n=0; for f in /proc/[0-9]*/cmdline; do tr '\0' ' ' < $f 2>/dev/null | grep -q '^`+pattern+`' && n=$((n+1)); done; echo $n`) == "0\n" {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Errorf("%q is still running in the pod", pattern)
	}

	// A real dump and restore through the driver, in both formats.
	t.Run("postgres backup and restore", func(t *testing.T) {
		db, err := postgres.New("orders", config.Database{Type: "postgres", User: "postgres", Database: "postgres"}, e)
		if err != nil {
			t.Fatal(err)
		}
		psql := func(dbname, query string) string {
			return strings.TrimSpace(output("PGPASSWORD=pw psql -U postgres -d " + dbname + ` -Atqc "` + query + `"`))
		}
		// Ready only means the container runs. TCP answers only once initdb's temporary server is gone.
		output("until pg_isready -q -h 127.0.0.1; do sleep 1; done")
		psql("postgres", "create table t as select g, md5(g::text) m from generate_series(1,50000) g")
		const sum = "select count(*) || ' ' || md5(string_agg(m, '' order by g)) from t"
		want := psql("postgres", sum)
		for format, magic := range map[string]detect.Format{"custom": detect.PostgresCustom, "plain": detect.PlainSQL} {
			var dump bytes.Buffer
			if err := db.Backup(ctx, database.BackupOptions{Format: format}, &dump); err != nil {
				t.Fatalf("%s backup: %v", format, err)
			}
			target := "restored_" + format
			psql("postgres", "create database "+target)
			if err := db.Restore(ctx, database.RestoreOptions{TargetDB: target}, &dump, magic); err != nil {
				t.Fatalf("%s restore: %v", format, err)
			}
			if got := psql(target, sum); got != want {
				t.Errorf("%s: restored %q, want %q", format, got, want)
			}
		}
	})

	t.Run("cancel stops the process", func(t *testing.T) {
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		err := e.Run(cctx, []string{"sleep", "313"}, nil, nil, io.Discard)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("err = %v", err)
		}
		gone("sleep 313")
	})

	t.Run("a failing input is not a clean end of input", func(t *testing.T) {
		boom := errors.New("boom")
		r := io.MultiReader(strings.NewReader("row\n"), errReader{boom})
		err := e.Run(ctx, sh(`cat >/dev/null; touch /tmp/committed`), nil, r, nil)
		if !errors.Is(err, boom) {
			t.Errorf("err = %v", err)
		}
		time.Sleep(2 * time.Second)
		if got := output(`ls /tmp/committed 2>/dev/null || true`); got != "" {
			t.Error("the command saw a normal end of input")
		}
	})
}
