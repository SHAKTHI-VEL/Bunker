//go:build integration

// Package pgtest starts real PostgreSQL servers in containers for integration
// tests (testcontainers-go). It is only built with -tags=integration.
package pgtest

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/executor/dockerexec"
)

// Password is the superuser password of every test server.
const Password = "bunker-it-pw"

// Versions is the PostgreSQL major-version matrix.
var Versions = []string{"14", "15", "16", "17"}

// Server is a running PostgreSQL container with database "orders".
type Server struct {
	Version string
	ID      string // container ID
	Host    string // reachable from the test host
	Port    string // mapped port on Host
}

// Start runs postgres:<version> and waits until it accepts connections. The
// container is removed when the test ends.
func Start(t *testing.T, version string) Server {
	t.Helper()
	ctx := context.Background()
	ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		Started: true,
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        "postgres:" + version,
			Env:          map[string]string{"POSTGRES_PASSWORD": Password, "POSTGRES_DB": "orders"},
			ExposedPorts: []string{"5432/tcp"},
			WaitingFor: wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).WithStartupTimeout(3 * time.Minute),
		},
	})
	testcontainers.CleanupContainer(t, ctr)
	if err != nil {
		t.Fatalf("starting postgres:%s: %v", version, err)
	}
	host, err := ctr.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	port, err := ctr.MappedPort(ctx, "5432/tcp")
	if err != nil {
		t.Fatal(err)
	}
	return Server{Version: version, ID: ctr.GetContainerID(), Host: host, Port: port.Port()}
}

// SQL runs one statement against db inside the server container, as the
// superuser, and returns its trimmed output. It is independent of bunker.
func SQL(t *testing.T, s Server, db, stmt string) string {
	t.Helper()
	out, err := TrySQL(s, db, stmt)
	if err != nil {
		t.Fatalf("sql %q on %s: %v", stmt, db, err)
	}
	return out
}

// TrySQL is SQL that returns the error.
func TrySQL(s Server, db, stmt string) (string, error) {
	e, err := dockerexec.New(config.Executor{Type: "docker-exec", Container: s.ID})
	if err != nil {
		return "", err
	}
	var out bytes.Buffer
	err = e.Run(context.Background(),
		[]string{"psql", "--no-psqlrc", "--tuples-only", "--no-align", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", db, "-c", stmt},
		nil, nil, &out)
	return strings.TrimSpace(out.String()), err
}
