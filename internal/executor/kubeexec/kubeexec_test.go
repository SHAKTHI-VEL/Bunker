package kubeexec

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	utilexec "k8s.io/client-go/util/exec"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/executor/executortest"
)

// hostCluster is a "pod" that is this machine: commands run as local processes
// and, as in Kubernetes, a read error on stdin is just the end of input.
type hostCluster struct {
	t    *testing.T
	argv chan []string // every command line, if set
	drop int64         // lose the connection after this much stdout, reporting success
	lose bool          // lose the exit status, reporting success
}

func (hostCluster) target(context.Context) (string, string, error) { return "pod", "ctr", nil }

func (h hostCluster) stream(ctx context.Context, _, _ string, argv []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if h.argv != nil {
		h.argv <- argv
	}
	cmd := exec.Command(argv[0], argv[1:]...) //nolint:gosec,noctx // test commands; a dropped stream does not kill
	if h.drop > 0 && argv[0] == "env" {
		stdout = &dropper{w: stdout, left: h.drop}
	}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	var w io.WriteCloser
	if stdin != nil {
		var err error
		if w, err = cmd.StdinPipe(); err != nil {
			return err
		}
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	if stdin != nil {
		go func() { _, _ = io.Copy(w, stdin); _ = w.Close() }()
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		var ee *exec.ExitError
		if errors.As(err, &ee) && !h.lose {
			return utilexec.CodeExitError{Err: err, Code: ee.ExitCode()}
		}
		if h.lose {
			return nil
		}
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func hostExecutor(t *testing.T, argv chan []string) *Executor {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the cleanup script reads /proc")
	}
	e, err := New(config.Executor{Type: "kube-exec", Pod: "db"})
	if err != nil {
		t.Fatal(err)
	}
	e.connect = func(config.Executor) (cluster, error) { return hostCluster{t: t, argv: argv}, nil }
	return e
}

func TestContract(t *testing.T) {
	t.Parallel()
	executortest.Suite(t, hostExecutor(t, nil))
}

func TestSecretsAreNeverInTheCommandLine(t *testing.T) {
	t.Parallel()

	argv := make(chan []string, 10)
	e := hostExecutor(t, argv)
	var out strings.Builder
	env := map[string]string{"PGPASSWORD": `sp ace $(id) \n "q"`}
	if err := e.Run(context.Background(), []string{"sh", "-c", `printf %s "$PGPASSWORD"; cat`}, env, strings.NewReader("data\nmore"), &out); err != nil {
		t.Fatal(err)
	}
	if want := env["PGPASSWORD"] + "data\nmore"; out.String() != want {
		t.Errorf("stdout = %q, want %q", out.String(), want)
	}
	if cmd := strings.Join(<-argv, " "); strings.Contains(cmd, "sp ace") {
		t.Errorf("the password is in the command line: %s", cmd)
	}
}

// A failing input must not reach the command as a clean end of input, or psql
// would commit what it got.
func TestInputErrorKillsBeforeEndOfInput(t *testing.T) {
	t.Parallel()

	e := hostExecutor(t, nil)
	boom := errors.New("boom")
	var out strings.Builder
	r := io.MultiReader(strings.NewReader("row\n"), errReader{boom})
	err := e.Run(context.Background(), []string{"sh", "-c", `cat >/dev/null; echo COMMITTED`}, nil, r, &out)
	if !errors.Is(err, boom) {
		t.Errorf("err = %v, want boom", err)
	}
	if strings.Contains(out.String(), "COMMITTED") {
		t.Error("the command saw a normal end of input")
	}
}

// dropper loses everything after left bytes, as a cut connection does.
type dropper struct {
	w    io.Writer
	left int64
}

func (d *dropper) Write(p []byte) (int, error) {
	n := min(int64(len(p)), d.left)
	d.left -= n
	if _, err := d.w.Write(p[:n]); err != nil {
		return 0, err
	}
	return len(p), nil
}

// client-go can report a cut connection as success: it must not count as one.
func TestLostConnectionIsNotSuccess(t *testing.T) {
	t.Parallel()

	e := hostExecutor(t, nil)
	e.connect = func(config.Executor) (cluster, error) { return hostCluster{t: t, drop: 4}, nil }
	var out strings.Builder
	err := e.Run(context.Background(), []string{"printf", "half a dump"}, nil, nil, &out)
	if err == nil || !strings.Contains(err.Error(), "lost") {
		t.Errorf("err = %v, want a lost connection", err)
	}
}

// A failed command whose exit status is lost must not count as success.
func TestLostExitStatusOfAFailedCommand(t *testing.T) {
	t.Parallel()

	e := hostExecutor(t, nil)
	e.connect = func(config.Executor) (cluster, error) { return hostCluster{t: t, lose: true}, nil }
	if err := e.Run(context.Background(), []string{"sh", "-c", "printf half; exit 1"}, nil, nil, io.Discard); err == nil {
		t.Error("a failed command was reported as success")
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func TestInvalidEnvIsRefused(t *testing.T) {
	t.Parallel()

	for _, env := range []map[string]string{{"A B": "x"}, {"X": "a\nPGHOST\nevil"}} {
		if _, _, err := envHeader(env); err == nil {
			t.Errorf("envHeader(%q) accepted", env)
		}
	}
}

func TestTarget(t *testing.T) {
	t.Parallel()

	pod := func(name string, phase corev1.PodPhase, containers ...string) *corev1.Pod {
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "db", Labels: map[string]string{"app": name[:2]}}, Status: corev1.PodStatus{Phase: phase}}
		for _, c := range containers {
			p.Spec.Containers = append(p.Spec.Containers, corev1.Container{Name: c})
		}
		return p
	}
	client := fake.NewClientset(
		pod("pg-0", corev1.PodRunning, "postgres"),
		pod("ha-0", corev1.PodRunning, "postgres", "exporter"), pod("ha-1", corev1.PodRunning, "postgres"),
		pod("ol-0", corev1.PodSucceeded, "postgres"),
	)
	tests := []struct {
		name            string
		cfg             config.Executor
		wantPod, wantIn string // wantIn: part of the error
	}{
		{"by name", config.Executor{Pod: "pg-0"}, "pg-0", ""},
		{"by label", config.Executor{Label: "app=pg"}, "pg-0", ""},
		{"container chosen", config.Executor{Pod: "ha-0", Container: "postgres"}, "ha-0", ""},
		{"ambiguous container", config.Executor{Pod: "ha-0"}, "", "executor.container"},
		{"two pods", config.Executor{Label: "app=ha"}, "", "matches 2"},
		{"not running", config.Executor{Pod: "ol-0"}, "", "not running"},
		{"finished pods do not count", config.Executor{Label: "app=ol"}, "", "matches 0"},
		{"missing", config.Executor{Pod: "nope"}, "", "not found"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			name, ctr, err := (&kube{cfg: tt.cfg, client: client, namespace: "db"}).target(context.Background())
			if tt.wantIn != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantIn) {
					t.Errorf("err = %v, want %q", err, tt.wantIn)
				}
				return
			}
			if err != nil || name != tt.wantPod || ctr != "postgres" {
				t.Errorf("target = %q %q %v", name, ctr, err)
			}
		})
	}
}
