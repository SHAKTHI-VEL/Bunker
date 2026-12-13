package local

import (
	"bytes"
	"context"
	"io"
	"runtime"
	"strings"
	"testing"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/executor/executortest"
)

func TestContract(t *testing.T) {
	t.Parallel()
	executortest.Suite(t, New())
}

func TestFactory(t *testing.T) {
	t.Parallel()

	e, err := Factory(config.Executor{Type: "local"})
	if err != nil || e.Describe() != "local" {
		t.Fatalf("Factory = %v, %v", e, err)
	}
}

func TestBuildEnv(t *testing.T) {
	t.Parallel()

	parent := []string{
		"PATH=/usr/bin", "HOME=/home/u", "LC_ALL=C", "PGSSLMODE=require", "PGPASSFILE=/p",
		"PGPASSWORD=operators-other-db", "PGHOST=other-host", "PGUSER=other", "PGSERVICE=x", "PGOPTIONS=-c x",
		"AWS_SECRET_ACCESS_KEY=leak", "BUNKER_WEBHOOK_URL=leak", "GITHUB_TOKEN=leak", "malformed",
	}
	got, err := buildEnv(parent, map[string]string{"PGPASSWORD": "new", "EXTRA": "1"}, false)
	if err != nil {
		t.Fatal(err)
	}
	want := "EXTRA=1 HOME=/home/u LC_ALL=C PATH=/usr/bin PGPASSFILE=/p PGPASSWORD=new PGSSLMODE=require"
	if strings.Join(got, " ") != want {
		t.Errorf("env = %v\nwant  %s", got, want)
	}

	for _, bad := range []string{"", "A=B", "A\x00"} {
		if _, err := buildEnv(nil, map[string]string{bad: "x"}, false); err == nil {
			t.Errorf("key %q should be rejected", bad)
		}
	}
}

func TestBuildEnvFoldsCaseOnWindows(t *testing.T) {
	t.Parallel()

	got, err := buildEnv([]string{"Path=C:\\old", "SystemRoot=C:\\Windows"}, map[string]string{"PATH": "C:\\new"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if want := `PATH=C:\new SystemRoot=C:\Windows`; strings.Join(got, " ") != want {
		t.Errorf("env = %v, want %s", got, want)
	}
}

func TestChildDoesNotInheritUnlistedEnv(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs sh")
	}
	t.Setenv("AWS_SECRET_ACCESS_KEY", "leak-me")
	t.Setenv("BUNKER_WEBHOOK_URL", "leak-me")
	t.Setenv("PGSSLMODE", "require")

	var out bytes.Buffer
	script := `printf "%s|%s|%s" "$AWS_SECRET_ACCESS_KEY" "$BUNKER_WEBHOOK_URL" "$PGSSLMODE"`
	if err := New().Run(context.Background(), []string{"sh", "-c", script}, nil, nil, &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != "||require" {
		t.Errorf("child saw %q, want only the PG* variable", out.String())
	}
}

func TestStartFailureNamesTheCommandOnly(t *testing.T) {
	t.Parallel()

	err := New().Run(context.Background(), []string{"/nonexistent/dir/pg_dump", "--secret-looking-arg"}, nil, nil, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "pg_dump") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "secret-looking-arg") {
		t.Errorf("error must not echo arguments: %v", err)
	}
}

func TestCommandThatStopsReadingInputIsAnError(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("needs sh")
	}

	in := io.LimitReader(zeroReader{}, 8<<20)
	err := New().Run(context.Background(), []string{"sh", "-c", "exit 0"}, nil, in, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "before reading all of its input") {
		t.Errorf("err = %v, want an early-exit error", err)
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) { clear(p); return len(p), nil }
