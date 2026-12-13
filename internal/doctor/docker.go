package doctor

import (
	"context"
	"fmt"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/filters"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/executor/dockerutil"
)

// sidecarLabel is the label docker-sidecar puts on every container it creates
// (dockersidecar.LabelKey; not imported so doctor stays free of executors).
const sidecarLabel = "bunker.sidecar"

type realDocker struct{}

func (realDocker) Ping(ctx context.Context, host string) error { return dockerutil.Ping(ctx, host) }

func (realDocker) Target(ctx context.Context, cfg config.Executor) error {
	c, err := dockerutil.NewClient(cfg.DockerHost)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	_, err = dockerutil.Resolve(ctx, c, cfg)
	return err
}

func (realDocker) Strays(ctx context.Context, host string) ([]string, error) {
	c, err := dockerutil.NewClient(host)
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	list, err := c.ContainerList(ctx, container.ListOptions{All: true, Filters: filters.NewArgs(filters.Arg("label", sidecarLabel))})
	if err != nil {
		return nil, fmt.Errorf("listing sidecar containers: %w", err)
	}
	var out []string
	for _, s := range list {
		if s.State == "running" { // a backup may be in progress right now
			continue
		}
		name := s.ID
		if len(s.Names) > 0 && len(s.Names[0]) > 1 {
			name = s.Names[0][1:]
		}
		out = append(out, name)
	}
	return out, nil
}
