//go:build integration

package dockerexec

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/image"
	"github.com/docker/docker/client"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/executor/executortest"
)

// startContainer runs a throwaway container that stays up, and removes it
// when the test ends. The image defaults to busybox, which has sh, tr, grep,
// head, yes, cat and sleep; set BUNKER_TEST_IMAGE to use another.
func startContainer(t *testing.T, cli *client.Client, name string, labels map[string]string) {
	t.Helper()
	ctx := context.Background()

	img := os.Getenv("BUNKER_TEST_IMAGE")
	if img == "" {
		img = "busybox:1.37"
	}
	if _, err := cli.ImageInspect(ctx, img); err != nil {
		rc, pullErr := cli.ImagePull(ctx, img, image.PullOptions{})
		if pullErr != nil {
			t.Fatalf("image %s is not present and could not be pulled: %v", img, pullErr)
		}
		_, _ = io.Copy(io.Discard, rc)
		_ = rc.Close()
	}

	created, err := cli.ContainerCreate(ctx, &container.Config{
		Image: img, Cmd: []string{"sleep", "3600"}, Labels: labels,
	}, nil, nil, nil, name)
	if err != nil {
		t.Fatalf("creating test container: %v", err)
	}
	t.Cleanup(func() {
		_ = cli.ContainerRemove(context.Background(), created.ID, container.RemoveOptions{Force: true})
	})
	if err := cli.ContainerStart(ctx, created.ID, container.StartOptions{}); err != nil {
		t.Fatalf("starting test container: %v", err)
	}
}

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

func TestContractAgainstRealDocker(t *testing.T) {
	cli := newTestClient(t)
	var b [4]byte
	_, _ = rand.Read(b[:])
	name := "bunker-test-" + hex.EncodeToString(b[:])
	startContainer(t, cli, name, nil)

	e, err := New(config.Executor{Type: "docker-exec", Container: name})
	if err != nil {
		t.Fatal(err)
	}
	executortest.Suite(t, e)
}

// A cancelled command must really be gone from the container, not just
// disconnected from.
func TestCancelKillsTheProcessInsideTheContainer(t *testing.T) {
	cli := newTestClient(t)
	var b [4]byte
	_, _ = rand.Read(b[:])
	name := "bunker-test-" + hex.EncodeToString(b[:])
	startContainer(t, cli, name, nil)
	e, _ := New(config.Executor{Type: "docker-exec", Container: name})

	count := func() string {
		var out bytes.Buffer
		if err := e.Run(context.Background(), []string{"sh", "-c", "ps | grep -c '[s]leep 4242' || true"}, nil, nil, &out); err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(out.String())
	}

	// A shell and a child that both ignore SIGTERM.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- e.Run(ctx, []string{"sh", "-c", `trap '' TERM; sleep 4242 & wait`}, nil, nil, io.Discard)
	}()

	// Prove it is really running before cancelling, so "0 left" means something.
	deadline := time.Now().Add(15 * time.Second)
	for count() == "0" {
		if time.Now().After(deadline) {
			t.Fatal("the command never started in the container")
		}
		time.Sleep(100 * time.Millisecond)
	}
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("Run did not return after cancellation")
	}
	if got := count(); got != "0" {
		t.Errorf("%s processes named 'sleep 4242' survived cancellation", got)
	}
}

func TestByLabelAndStoppedContainer(t *testing.T) {
	cli := newTestClient(t)
	var b [4]byte
	_, _ = rand.Read(b[:])
	id := hex.EncodeToString(b[:])
	label := "bunker-test=" + id
	startContainer(t, cli, "bunker-test-"+id, map[string]string{"bunker-test": id})

	e, _ := New(config.Executor{Type: "docker-exec", Label: label})
	var out bytes.Buffer
	if err := e.Run(context.Background(), []string{"echo", "hi"}, nil, nil, &out); err != nil || strings.TrimSpace(out.String()) != "hi" {
		t.Fatalf("by label: %q, %v", out.String(), err)
	}

	if err := cli.ContainerStop(context.Background(), "bunker-test-"+id, container.StopOptions{}); err != nil {
		t.Fatal(err)
	}
	err := e.Run(context.Background(), []string{"echo", "hi"}, nil, nil, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "no running docker container has label") {
		t.Errorf("err = %v, want a no-running-container error", err)
	}
}
