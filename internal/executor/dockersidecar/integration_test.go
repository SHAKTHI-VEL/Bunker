//go:build integration

package dockersidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/filters"
	"github.com/docker/docker/api/types/image"
	"github.com/docker/docker/client"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/executor"
	"github.com/YOUR_ORG/bunker/internal/executor/executortest"
)

// The target is a busybox container listening on TCP 5555. The sidecar runs
// the real postgres:16 image, which has sh, tr, grep, head, yes, cat, sleep.
// Set BUNKER_TEST_PG_MAJOR to test another server version.

const targetPort = "15B3" // 5555 in hex, as it appears in /proc/net/tcp

func newTestClient(t *testing.T) *client.Client {
	t.Helper()
	cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := cli.Ping(ctx); err != nil {
		t.Fatalf("Docker is not reachable (make test-int needs Docker): %v", err)
	}
	return cli
}

func startTarget(t *testing.T, cli *client.Client) string {
	t.Helper()
	ctx := context.Background()
	const img = "busybox:1.37"
	if _, err := cli.ImageInspect(ctx, img); err != nil {
		rc, pullErr := cli.ImagePull(ctx, img, image.PullOptions{})
		if pullErr != nil {
			t.Fatalf("image %s is not present and could not be pulled: %v", img, pullErr)
		}
		_, _ = io.Copy(io.Discard, rc)
		_ = rc.Close()
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	name := "bunker-test-target-" + hex.EncodeToString(b[:])
	created, err := cli.ContainerCreate(ctx, &container.Config{
		Image: img,
		Cmd:   []string{"sh", "-c", "nc -l -p 5555 >/dev/null 2>&1 & exec sleep 3600"},
	}, nil, nil, nil, name)
	if err != nil {
		t.Fatalf("creating target container: %v", err)
	}
	t.Cleanup(func() {
		_ = cli.ContainerRemove(context.Background(), created.ID, container.RemoveOptions{Force: true})
	})
	if err := cli.ContainerStart(ctx, created.ID, container.StartOptions{}); err != nil {
		t.Fatalf("starting target container: %v", err)
	}
	return name
}

func pgMajor() int {
	if n, err := strconv.Atoi(os.Getenv("BUNKER_TEST_PG_MAJOR")); err == nil && n > 0 {
		return n
	}
	return 16
}

func sidecarFor(t *testing.T, target string) executor.Executor {
	t.Helper()
	e, err := New(config.Executor{Type: "docker-sidecar", Container: target})
	if err != nil {
		t.Fatal(err)
	}
	return e.ForServerMajor(pgMajor())
}

// sidecars lists every container carrying the bunker.sidecar label.
func sidecars(t *testing.T, cli *client.Client) []string {
	t.Helper()
	list, err := cli.ContainerList(context.Background(), container.ListOptions{
		All: true, Filters: filters.NewArgs(filters.Arg("label", LabelKey)),
	})
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, len(list))
	for i, c := range list {
		names[i] = strings.Join(c.Names, ",")
	}
	return names
}

func requireNoNewSidecars(t *testing.T, cli *client.Client, before []string) {
	t.Helper()
	known := map[string]bool{}
	for _, n := range before {
		known[n] = true
	}
	for _, n := range sidecars(t, cli) {
		if !known[n] {
			t.Errorf("sidecar container %s was left behind (remove with: docker rm -f %s)", n, strings.TrimPrefix(n, "/"))
		}
	}
}

func TestContractAgainstRealDocker(t *testing.T) {
	cli := newTestClient(t)
	before := sidecars(t, cli)
	t.Cleanup(func() { requireNoNewSidecars(t, cli, before) }) // runs after every subtest and the target's removal
	target := startTarget(t, cli)

	executortest.Suite(t, sidecarFor(t, target))
}

func TestSidecarSharesTheTargetsNetwork(t *testing.T) {
	cli := newTestClient(t)
	before := sidecars(t, cli)
	t.Cleanup(func() { requireNoNewSidecars(t, cli, before) })
	target := startTarget(t, cli)
	e := sidecarFor(t, target)

	// The listener lives in the target's network namespace, not in the sidecar's.
	var out bytes.Buffer
	// busybox nc listens on IPv6, so look in both tables.
	script := "cat /proc/net/tcp /proc/net/tcp6 | grep -c ':" + targetPort + " ' || true"
	deadline := time.Now().Add(15 * time.Second)
	for {
		out.Reset()
		if err := e.Run(context.Background(), []string{"sh", "-c", script}, nil, nil, &out); err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(out.String()) != "0" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the sidecar never saw the target's listening socket: it is not sharing the target's network")
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func TestSidecarRunsTheMatchingPostgresTools(t *testing.T) {
	cli := newTestClient(t)
	before := sidecars(t, cli)
	t.Cleanup(func() { requireNoNewSidecars(t, cli, before) })
	target := startTarget(t, cli)

	var out bytes.Buffer
	if err := sidecarFor(t, target).Run(context.Background(), []string{"pg_dump", "--version"}, nil, nil, &out); err != nil {
		t.Fatal(err)
	}
	want := "(PostgreSQL) " + strconv.Itoa(pgMajor())
	if !strings.Contains(out.String(), want) {
		t.Errorf("pg_dump --version = %q, want it to contain %q", out.String(), want)
	}
}

func TestCancelRemovesTheSidecar(t *testing.T) {
	cli := newTestClient(t)
	before := sidecars(t, cli)
	target := startTarget(t, cli)
	e := sidecarFor(t, target)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx, []string{"sleep", "4242"}, nil, nil, io.Discard) }()

	// Prove the sidecar really exists before cancelling, so "gone" means something.
	deadline := time.Now().Add(30 * time.Second)
	for len(sidecars(t, cli)) <= len(before) {
		if time.Now().After(deadline) {
			t.Fatal("the sidecar container never appeared")
		}
		time.Sleep(100 * time.Millisecond)
	}
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("Run did not return after cancellation")
	}
	requireNoNewSidecars(t, cli, before)
}
