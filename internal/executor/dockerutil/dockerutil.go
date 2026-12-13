// Package dockerutil holds what the Docker-based executors share: finding the
// target container, creating the client and wrapping Docker errors.
package dockerutil

import (
	"context"
	"fmt"
	"strings"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/filters"
	"github.com/docker/docker/client"

	"github.com/YOUR_ORG/bunker/internal/config"
)

// Resolver is the part of the Docker API needed to find a container.
type Resolver interface {
	ContainerInspect(ctx context.Context, containerID string) (container.InspectResponse, error)
	ContainerList(ctx context.Context, options container.ListOptions) ([]container.Summary, error)
}

// NewClient creates a Docker client from the environment (DOCKER_HOST and
// friends), with dockerHost taking precedence when set. It does not connect.
func NewClient(dockerHost string) (*client.Client, error) {
	opts := []client.Opt{client.FromEnv, client.WithAPIVersionNegotiation()}
	if dockerHost != "" {
		opts = append(opts, client.WithHost(dockerHost))
	}
	return client.NewClientWithOpts(opts...)
}

// IsNotFound reports whether err means the Docker object does not exist.
func IsNotFound(err error) bool {
	//nolint:staticcheck // the SDK points to containerd/errdefs, which would be a new direct dependency
	return client.IsErrNotFound(err)
}

// WrapErr adds what was being done to a Docker error, and a next step when
// the daemon cannot be reached.
func WrapErr(op string, err error) error {
	if client.IsErrConnectionFailed(err) {
		return fmt.Errorf("%s: cannot reach the Docker daemon: %w (is Docker running, and are executor.docker_host or DOCKER_HOST right?)", op, err)
	}
	return fmt.Errorf("%s: %w", op, err)
}

// Resolve finds the running container named by cfg.Container (name or ID) or
// cfg.Label, and returns its ID.
func Resolve(ctx context.Context, r Resolver, cfg config.Executor) (string, error) {
	if c := cfg.Container; c != "" {
		info, err := r.ContainerInspect(ctx, c)
		if err != nil {
			if IsNotFound(err) {
				return "", fmt.Errorf("docker container %q not found: check executor.container (list containers with: docker ps --format '{{.Names}}')", c)
			}
			return "", WrapErr("looking up container "+c, err)
		}
		if info.State == nil || !info.State.Running {
			return "", fmt.Errorf("docker container %q is not running: start it with: docker start %s", c, c)
		}
		return info.ID, nil
	}

	l := cfg.Label
	list, err := r.ContainerList(ctx, container.ListOptions{Filters: filters.NewArgs(filters.Arg("label", l))})
	if err != nil {
		return "", WrapErr("listing containers with label "+l, err)
	}
	switch len(list) {
	case 0:
		return "", fmt.Errorf("no running docker container has label %q: check executor.label (try: docker ps --filter label=%s)", l, l)
	case 1:
		return list[0].ID, nil
	}
	names := make([]string, len(list))
	for i, c := range list {
		names[i] = strings.TrimPrefix(strings.Join(c.Names, ","), "/")
	}
	return "", fmt.Errorf("label %q matches %d running containers (%s): make the label unique or set executor.container", l, len(list), strings.Join(names, "; "))
}

// Ping reports whether the Docker daemon answers. It is a quick check, bounded
// by ctx, for deciding whether a Docker-based executor can be used at all.
func Ping(ctx context.Context, dockerHost string) error {
	c, err := NewClient(dockerHost)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Ping(ctx); err != nil {
		return WrapErr("pinging Docker", err)
	}
	return nil
}
