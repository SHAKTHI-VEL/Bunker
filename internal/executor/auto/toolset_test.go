package auto

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/executor"
	"github.com/YOUR_ORG/bunker/internal/pgtools"
)

// versionExec answers "--version" and records the other commands.
type versionExec struct {
	version string
	ran     []string
}

func (v *versionExec) Describe() string { return "local" }

func (v *versionExec) Run(_ context.Context, argv []string, _ map[string]string, _ io.Reader, stdout io.Writer) error {
	if len(argv) == 2 && argv[1] == "--version" {
		_, err := io.WriteString(stdout, v.version)
		return err
	}
	v.ran = append(v.ran, argv[0])
	return nil
}

type toolsetSidecar struct {
	versionExec
	bound executor.Toolset
}

func (s *toolsetSidecar) ForToolset(t executor.Toolset) executor.Executor {
	s.bound = t
	return s
}

func TestToolsetChoice(t *testing.T) {
	t.Parallel()
	set := executor.Toolset{Image: "mysql", Tag: "8.4", Names: []string{"mysqldump", "mysql"}, Reject: "MariaDB", Install: "mysql"}
	tests := []struct {
		name      string
		installed bool
		version   string
		dockerErr error
		wantLocal bool
		loopback  bool
		wantErr   string
	}{
		{name: "host tools", installed: true, version: "mysqldump  Ver 8.4.3", wantLocal: true},
		{name: "not installed", version: ""},
		{name: "loopback host, so host tools would miss the container", installed: true, version: "mysqldump  Ver 8.4.3", loopback: true},
		{name: "loopback host and no docker", installed: true, loopback: true, dockerErr: errors.New("no daemon"), wantErr: "remove executor.container"},
		{name: "MariaDB under the MySQL name", installed: true, version: "mysqldump from 11.8.2-MariaDB"},
		{name: "neither", dockerErr: errors.New("no daemon"), wantErr: "install-db-client.sh mysql"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			local, sidecar := &versionExec{version: tt.version}, &toolsetSidecar{}
			e, err := New(config.Executor{Type: "auto", Container: "db"}, Deps{
				Local:           local,
				Sidecar:         func(config.Executor) (executor.Executor, error) { return sidecar, nil },
				DockerReachable: func(context.Context, string) error { return tt.dockerErr },
				LookPath: func(name string) (string, error) {
					if !tt.installed {
						return "", errors.New("not found")
					}
					return "/usr/bin/" + name, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			set := set
			set.Loopback = tt.loopback
			err = executor.ForToolset(e, set).Run(context.Background(), []string{"mysqldump"}, nil, nil, io.Discard)
			if tt.wantErr != "" {
				var coded interface{ ExitCode() int }
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) || !errors.As(err, &coded) || coded.ExitCode() != 5 {
					t.Fatalf("error = %v, want exit 5 with %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := len(local.ran) == 1; got != tt.wantLocal {
				t.Errorf("ran locally = %v, want %v", got, tt.wantLocal)
			}
			if !tt.wantLocal && (len(sidecar.ran) != 1 || sidecar.bound.Tag != "8.4") {
				t.Errorf("sidecar ran %v with %+v", sidecar.ran, sidecar.bound)
			}
		})
	}
}

// PostgreSQL passes its host in PGHOST: the same rule applies to it.
func TestLoopbackTargetNeverUsesHostTools(t *testing.T) {
	t.Parallel()
	for host, wantSidecar := range map[string]bool{"127.0.0.1": true, "localhost": true, "::1": true, "db.internal": false, "/run/postgresql": false} {
		local, sidecar := &versionExec{}, &versionExec{}
		e, err := New(config.Executor{Type: "auto", Container: "db"}, Deps{
			Local:           local,
			Sidecar:         func(config.Executor) (executor.Executor, error) { return sidecar, nil },
			DockerReachable: func(context.Context, string) error { return nil },
			Find: func(context.Context, int, string) (*pgtools.Tools, error) {
				return &pgtools.Tools{Psql: "/usr/bin/psql"}, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := e.Run(context.Background(), []string{"psql"}, map[string]string{"PGHOST": host}, nil, io.Discard); err != nil {
			t.Fatal(err)
		}
		if got := len(sidecar.ran) == 1; got != wantSidecar {
			t.Errorf("host %q: used the sidecar = %v, want %v", host, got, wantSidecar)
		}
	}
}
