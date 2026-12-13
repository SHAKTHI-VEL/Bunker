//go:build integration

package gcs

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/storage"
	"github.com/YOUR_ORG/bunker/internal/storage/blobstore"
	"github.com/YOUR_ORG/bunker/internal/storage/storagetest"
)

// startFake runs fake-gcs-server. Resumable uploads make the server hand out URLs
// built from its public address, so it is bound to a known host port.
func startFake(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	endpoint := fmt.Sprintf("http://127.0.0.1:%d", port)
	ctr, err := testcontainers.GenericContainer(context.Background(), testcontainers.GenericContainerRequest{
		Started: true,
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        "fsouza/fake-gcs-server:latest",
			Cmd:          []string{"-scheme", "http", "-port", "4443", "-external-url", endpoint, "-backend", "memory"},
			ExposedPorts: []string{"4443/tcp"},
			HostConfigModifier: func(hc *container.HostConfig) {
				hc.PortBindings = network.PortMap{network.MustParsePort("4443/tcp"): {{HostIP: netip.MustParseAddr("127.0.0.1"), HostPort: fmt.Sprint(port)}}}
			},
			WaitingFor: wait.ForListeningPort("4443/tcp").WithStartupTimeout(2 * time.Minute),
		},
	})
	testcontainers.CleanupContainer(t, ctr)
	if err != nil {
		t.Fatalf("starting fake-gcs-server: %v", err)
	}
	return endpoint
}

func newStore(t *testing.T, endpoint, prefix string) *blobstore.Store {
	t.Helper()
	var rnd [5]byte
	_, _ = rand.Read(rnd[:])
	bucket := "it-" + hex.EncodeToString(rnd[:])
	resp, err := http.Post(endpoint+"/storage/v1/b?project=test", "application/json", strings.NewReader(`{"name":"`+bucket+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("creating bucket: %s", resp.Status)
	}
	st, err := Factory("it", config.Storage{Type: "gcs", Bucket: bucket, Endpoint: endpoint, Prefix: prefix})
	if err != nil {
		t.Fatal(err)
	}
	s := st.(*blobstore.Store)
	s.PartSize = 1 << 20 // a multiple of 256 KiB, so uploads span several chunks
	return s
}

func TestContractOnFakeGCS(t *testing.T) {
	endpoint := startFake(t)
	t.Run("no prefix", func(t *testing.T) {
		storagetest.Suite(t, func(t *testing.T) storage.Storage { return newStore(t, endpoint, "") })
	})
	t.Run("with a prefix", func(t *testing.T) {
		storagetest.Suite(t, func(t *testing.T) storage.Storage { return newStore(t, endpoint, "bunker/prod/") })
	})
}

func TestLargeUploadRoundTrip(t *testing.T) {
	s := newStore(t, startFake(t), "bunker/")
	data := make([]byte, 7<<20)
	_, _ = rand.Read(data)
	if err := s.Put(context.Background(), "db/big.dump", bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	rc, err := s.Get(context.Background(), "db/big.dump")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rc.Close() }()
	got, err := io.ReadAll(rc)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("round trip: err = %v, equal = %v", err, bytes.Equal(got, data))
	}
}

// A dump that dies after several chunks were sent must not become an object.
func TestFailedUploadCreatesNothing(t *testing.T) {
	s := newStore(t, startFake(t), "")
	boom := errors.New("pg_dump: connection lost")
	if err := s.Put(context.Background(), "db/dead.dump", &deadAfter{n: 5 << 20, err: boom}); !errors.Is(err, boom) {
		t.Fatalf("Put err = %v", err)
	}
	if _, err := s.Get(context.Background(), "db/dead.dump"); !errors.Is(err, storage.ErrNotFound) {
		t.Errorf("Get after a failed upload: %v, want ErrNotFound", err)
	}
	if objs, _ := s.List(context.Background(), ""); len(objs) != 0 {
		t.Errorf("List = %+v", objs)
	}
}

type deadAfter struct {
	n    int
	err  error
	sent int
}

func (d *deadAfter) Read(p []byte) (int, error) {
	if d.sent >= d.n {
		return 0, d.err
	}
	if len(p) > d.n-d.sent {
		p = p[:d.n-d.sent]
	}
	for i := range p {
		p[i] = byte(d.sent + i)
	}
	d.sent += len(p)
	return len(p), nil
}
