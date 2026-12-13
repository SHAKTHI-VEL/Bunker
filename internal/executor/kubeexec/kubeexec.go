// Package kubeexec runs commands inside a Kubernetes pod, like `kubectl exec`
// without a TTY, through client-go.
//
// The exec API has no way to set environment variables, and the command line
// is recorded in API server audit logs. So env values (such as PGPASSWORD) are
// written to the command's stdin ahead of the real input, and a small sh
// wrapper reads them, exports them and execs the command.
//
// Kubernetes keeps an exec'd process running when the stream drops, and closing
// the stream looks to that process like a normal end of input. So to stop a
// command, it is killed first (by a second exec that finds its BUNKER_EXEC_ID
// marker in /proc) and only then is the stream closed; otherwise psql could
// commit a half-fed restore. The container needs sh, tr and grep.
//
// RBAC: get and list on pods, get and create on pods/exec.
package kubeexec

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	remoteconsts "k8s.io/apimachinery/pkg/util/remotecommand"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/remotecommand"
	utilexec "k8s.io/client-go/util/exec"
	"k8s.io/streaming/pkg/httpstream"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/executor"
	"github.com/YOUR_ORG/bunker/internal/executor/executil"
)

const (
	markerKey      = "BUNKER_EXEC_ID"
	cleanupTimeout = 20 * time.Second
	settleTimeout  = 5 * time.Second
	defaultAnnot   = "kubectl.kubernetes.io/default-container"
)

// wrapper reads "NAME\nVALUE\n" pairs up to an empty line, then runs the
// command and, only if it succeeded, prints the sentinel that proves it. read takes one byte at a time from a pipe, so the input after the
// empty line is left for the command. A stream that ends early runs nothing.
const wrapper = `while :; do
  IFS= read -r k || exit 125
  [ -n "$k" ] || break
  IFS= read -r v || exit 125
  export "$k=$v"
done
"$@"
rc=$?
[ "$rc" -eq 0 ] && printf 'bunker-done-%s' "$BUNKER_EXEC_ID"
exit $rc`

var envNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// cluster is what the executor needs from Kubernetes; tests use a fake.
type cluster interface {
	// target resolves the pod and container to run in.
	target(ctx context.Context) (pod, container string, err error)
	// stream runs argv in the container. It returns when the command ends or
	// ctx is cancelled.
	stream(ctx context.Context, pod, container string, argv []string, stdin io.Reader, stdout, stderr io.Writer) error
}

// Executor runs commands in a pod.
type Executor struct {
	cfg     config.Executor
	connect func(config.Executor) (cluster, error)
}

// New returns a kube-exec executor for cfg. It does not contact the cluster;
// the pod is looked up on each Run, so a rescheduled pod is found.
func New(cfg config.Executor) (*Executor, error) {
	if (cfg.Pod == "") == (cfg.Label == "") {
		return nil, errors.New("kube-exec needs exactly one of executor.pod or executor.label")
	}
	return &Executor{cfg: cfg, connect: connect}, nil
}

// Factory is the executor.Factory for type "kube-exec".
func Factory(cfg config.Executor) (executor.Executor, error) { return New(cfg) }

// Describe implements executor.Executor.
func (e *Executor) Describe() string {
	name := e.cfg.Pod
	if name == "" {
		name = "label=" + e.cfg.Label
	}
	if e.cfg.Namespace != "" {
		name = e.cfg.Namespace + "/" + name
	}
	return "kube-exec:" + name
}

// Check implements executor.Checker.
func (e *Executor) Check(ctx context.Context) error {
	c, err := e.connect(e.cfg)
	if err != nil {
		return err
	}
	_, _, err = c.target(ctx)
	return err
}

// Run implements executor.Executor.
func (e *Executor) Run(ctx context.Context, argv []string, env map[string]string,
	stdin io.Reader, stdout io.Writer) error {
	if len(argv) == 0 || argv[0] == "" {
		return errors.New("running command: empty command")
	}
	name := path.Base(argv[0])
	id, header, err := envHeader(env)
	if err != nil {
		return fmt.Errorf("running %s: %w", name, err)
	}
	c, err := e.connect(e.cfg)
	if err != nil {
		return err
	}
	pod, ctr, err := c.target(ctx)
	if err != nil {
		return err
	}

	// The stream is not tied to ctx: the command is killed before it closes.
	streamCtx, closeStream := context.WithCancel(context.WithoutCancel(ctx))
	defer closeStream()
	abort := make(chan error, 1)
	fail := func(err error) {
		select {
		case abort <- err:
		default:
		}
	}
	closed := make(chan struct{})

	in := &input{ctx: ctx, r: stdin, closed: closed, fail: func(err error) {
		fail(fmt.Errorf("reading input for %s: %w", name, err))
	}}
	out := &output{w: stdout, fail: func(err error) {
		fail(fmt.Errorf("writing output of %s: %w", name, err))
	}}
	marker, sentinel := markerKey+"="+id, "bunker-done-"+id
	out.sentinel = sentinel
	stderr := executil.NewTailBuffer(executil.RawStderrBytes)

	done := make(chan error, 1)
	// env(1) puts the marker in the wrapper's own environment, where kill looks.
	cmd := append([]string{"env", marker, "sh", "-c", wrapper, "sh"}, argv...)
	go func() {
		done <- c.stream(streamCtx, pod, ctr, cmd, io.MultiReader(strings.NewReader(header), in), out, stderr)
	}()

	var streamErr, cause, killErr error
	stopped, finished := false, false
	select {
	case streamErr = <-done:
		finished = true
		select {
		case cause = <-abort:
			stopped = true
		default:
			stopped = ctx.Err() != nil
		}
	case cause = <-abort:
		stopped = true
	case <-ctx.Done():
		stopped = true
	}
	// client-go can report a dropped connection as success: only the sentinel,
	// sent after the command's last byte, proves it ran to the end.
	if finished && !out.complete() && streamErr == nil && !stopped {
		streamErr = errors.New("the connection to the pod was lost before the command finished")
	}
	var exitErr utilexec.ExitError
	lost := streamErr != nil && !errors.As(streamErr, &exitErr) // the command may outlive a broken stream
	if stopped || lost {
		var found bool
		found, killErr = kill(ctx, c, pod, ctr, marker)
		if !finished && !found && killErr == nil {
			select { // nothing to kill: it should be finishing on its own
			case streamErr = <-done:
			case <-time.After(settleTimeout):
				killErr = errors.New("the cleanup found no process to stop but the command has not ended")
			}
		}
	}
	close(closed)
	closeStream()
	out.close() // nothing writes to stdout after Run returns

	switch {
	case ctx.Err() != nil && (stopped || streamErr != nil):
		err = fmt.Errorf("%s: %w", name, ctx.Err())
	case cause != nil:
		err = cause
	case errors.As(streamErr, &exitErr):
		err = executil.WithStderr(fmt.Errorf("running %s in the pod: exit status %d", name, exitErr.ExitStatus()), stderr.String(), env)
	case streamErr != nil:
		err = executil.WithStderr(fmt.Errorf("running %s in the pod: %w", name, streamErr), stderr.String(), env)
	case stdin != nil && !in.delivered.Load():
		err = fmt.Errorf("%s exited before reading all of its input", name)
	}
	if err != nil && killErr != nil {
		err = fmt.Errorf("%w; it may still be running in pod %s (check with kubectl exec %s -- ps): %w", err, pod, pod, killErr)
	}
	return err
}

// envHeader builds what the wrapper reads, and the unique id of this exec.
func envHeader(env map[string]string) (id, header string, err error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", "", fmt.Errorf("creating exec marker: %w", err)
	}
	id = hex.EncodeToString(b[:])
	keys := make([]string, 0, len(env))
	for k, v := range env {
		if !envNameRe.MatchString(k) || strings.ContainsAny(v, "\n\x00") {
			return "", "", fmt.Errorf("environment variable %q has an invalid name or a value with a line break", k)
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var h strings.Builder
	for _, k := range keys {
		h.WriteString(k + "\n" + env[k] + "\n")
	}
	h.WriteString("\n")
	return id, h.String(), nil
}

// kill stops every process carrying marker. It runs even when ctx is already
// cancelled. found is false when there was nothing to stop.
func kill(ctx context.Context, c cluster, pod, ctr, marker string) (found bool, err error) {
	kctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	err = c.stream(kctx, pod, ctr, []string{"sh", "-c", executil.KillScript, "sh", marker}, nil, io.Discard, io.Discard)
	var exitErr utilexec.ExitError
	switch {
	case err == nil:
		return true, nil
	case !errors.As(err, &exitErr):
		return false, fmt.Errorf("running the cleanup: %w", err)
	}
	switch exitErr.ExitStatus() {
	case executil.ExitNothingFound:
		return false, nil
	case executil.ExitMissingTools:
		return false, errors.New("the container lacks sh, tr or grep, which stopping a command needs")
	case executil.ExitSurvivors:
		return true, errors.New("some processes survived SIGKILL")
	}
	return false, fmt.Errorf("the cleanup failed with exit status %d", exitErr.ExitStatus())
}

// input passes the caller's stdin to client-go, which treats any read error as
// the end of input. A failed or cancelled read must never look like that, so
// it blocks until the command has been killed.
type input struct {
	ctx       context.Context
	r         io.Reader
	closed    <-chan struct{}
	fail      func(error)
	delivered atomic.Bool
	err       error // a failure still to be reported; Read is not concurrent
}

func (i *input) Read(p []byte) (int, error) {
	if i.r == nil {
		return 0, io.EOF
	}
	if i.err != nil {
		return i.block(i.err)
	}
	n, err := i.r.Read(p)
	if err == nil {
		return n, nil
	}
	if err == io.EOF && i.ctx.Err() == nil { //nolint:errorlint // io.Reader contract: EOF is returned unwrapped
		i.delivered.Store(true)
		return n, io.EOF
	}
	if n > 0 {
		i.err = err // the reader need not repeat it
		return n, nil
	}
	return i.block(err)
}

func (i *input) block(err error) (int, error) {
	i.fail(err)
	<-i.closed
	return 0, err
}

// output passes stdout through, holding back the closing sentinel. It reports
// the first failed write, and stops all writes once closed.
type output struct {
	mu       sync.Mutex
	w        io.Writer
	done     bool
	fail     func(error)
	sentinel string
	held     []byte // the end of what was received, if it may be the sentinel
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.done {
		return 0, errors.New("output closed")
	}
	data := p
	if len(o.held) > 0 {
		data = append(o.held, p...)
	}
	keep := 0
	for n := min(len(data), len(o.sentinel)); n > 0; n-- {
		if string(data[len(data)-n:]) == o.sentinel[:n] {
			keep = n
			break
		}
	}
	if err := o.forward(data[:len(data)-keep]); err != nil {
		return 0, err
	}
	o.held = append([]byte(nil), data[len(data)-keep:]...)
	return len(p), nil
}

func (o *output) forward(p []byte) error {
	if o.w == nil || len(p) == 0 {
		return nil
	}
	n, err := o.w.Write(p)
	if err == nil && n < len(p) {
		err = io.ErrShortWrite
	}
	if err != nil {
		o.fail(err)
	}
	return err
}

// complete reports whether the output ended with the sentinel. If not, what was
// held back is real output and is passed on.
func (o *output) complete() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if string(o.held) == o.sentinel {
		return true
	}
	_ = o.forward(o.held)
	o.held = nil
	return false
}

func (o *output) close() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.done = true
}

// kube is the real cluster.
type kube struct {
	cfg       config.Executor
	client    kubernetes.Interface
	namespace string
	newStream func(u *url.URL) (remotecommand.Executor, error)
}

// connect uses $KUBECONFIG or ~/.kube/config, and the pod's service account
// when running inside a cluster.
func connect(cfg config.Executor) (cluster, error) {
	cc := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		clientcmd.NewDefaultClientConfigLoadingRules(),
		&clientcmd.ConfigOverrides{CurrentContext: cfg.KubeContext})
	rc, err := cc.ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("loading the Kubernetes config (set KUBECONFIG or executor.kube_context): %w", err)
	}
	ns := cfg.Namespace
	if ns == "" {
		if ns, _, err = cc.Namespace(); err != nil {
			return nil, fmt.Errorf("reading the Kubernetes namespace: %w", err)
		}
	}
	client, err := kubernetes.NewForConfig(rc)
	if err != nil {
		return nil, fmt.Errorf("creating the Kubernetes client: %w", err)
	}
	return &kube{cfg: cfg, client: client, namespace: ns, newStream: func(u *url.URL) (remotecommand.Executor, error) {
		// WebSocket only with protocol v5, the first that can close stdin; older clusters get SPDY.
		ws, err := remotecommand.NewWebSocketExecutorForProtocols(rc, "GET", u.String(), remoteconsts.StreamProtocolV5Name)
		if err != nil {
			return nil, err
		}
		spdy, err := remotecommand.NewSPDYExecutor(rc, "POST", u)
		if err != nil {
			return nil, err
		}
		return remotecommand.NewFallbackExecutor(ws, spdy, func(err error) bool {
			return httpstream.IsUpgradeFailure(err) || httpstream.IsHTTPSProxyError(err)
		})
	}}, nil
}

func (k *kube) target(ctx context.Context) (string, string, error) {
	pods := k.client.CoreV1().Pods(k.namespace)
	var pod *corev1.Pod
	if name := k.cfg.Pod; name != "" {
		p, err := pods.Get(ctx, name, metav1.GetOptions{})
		switch {
		case apierrors.IsNotFound(err):
			return "", "", fmt.Errorf("pod %q not found in namespace %q: check executor.pod and executor.namespace", name, k.namespace)
		case err != nil:
			return "", "", fmt.Errorf("looking up pod %s/%s: %w", k.namespace, name, err)
		case p.Status.Phase != corev1.PodRunning || p.DeletionTimestamp != nil:
			return "", "", fmt.Errorf("pod %s/%s is not running: check it with: kubectl -n %s describe pod %s", k.namespace, name, k.namespace, name)
		}
		pod = p
	} else {
		list, err := pods.List(ctx, metav1.ListOptions{LabelSelector: k.cfg.Label})
		if err != nil {
			return "", "", fmt.Errorf("listing pods with label %q in namespace %q: %w", k.cfg.Label, k.namespace, err)
		}
		var names []string
		for i := range list.Items {
			if p := &list.Items[i]; p.Status.Phase == corev1.PodRunning && p.DeletionTimestamp == nil {
				pod = p
				names = append(names, p.Name)
			}
		}
		if len(names) != 1 {
			return "", "", fmt.Errorf("label %q matches %d running pods in namespace %q (%s): it must match exactly one (select the primary, or set executor.pod)",
				k.cfg.Label, len(names), k.namespace, strings.Join(names, ", "))
		}
	}

	want := k.cfg.Container
	if want == "" {
		want = pod.Annotations[defaultAnnot]
	}
	if want == "" && len(pod.Spec.Containers) == 1 {
		want = pod.Spec.Containers[0].Name
	}
	var names []string
	for _, c := range pod.Spec.Containers {
		if c.Name == want {
			return pod.Name, want, nil
		}
		names = append(names, c.Name)
	}
	return "", "", fmt.Errorf("set executor.container to one of the containers of pod %s: %s", pod.Name, strings.Join(names, ", "))
}

func (k *kube) stream(ctx context.Context, pod, ctr string, argv []string, stdin io.Reader, stdout, stderr io.Writer) error {
	u := k.client.CoreV1().RESTClient().Post().Resource("pods").Namespace(k.namespace).Name(pod).SubResource("exec").
		VersionedParams(&corev1.PodExecOptions{
			Container: ctr, Command: argv,
			Stdin: stdin != nil, Stdout: true, Stderr: true,
			TTY: false, // a TTY corrupts binary dumps
		}, scheme.ParameterCodec).URL()
	ex, err := k.newStream(u)
	if err != nil {
		return fmt.Errorf("preparing the exec stream: %w", err)
	}
	return ex.StreamWithContext(ctx, remotecommand.StreamOptions{Stdin: stdin, Stdout: stdout, Stderr: stderr})
}
