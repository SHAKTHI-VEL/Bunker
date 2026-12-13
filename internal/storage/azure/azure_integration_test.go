//go:build integration

package azure

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/storage"
	"github.com/YOUR_ORG/bunker/internal/storage/blobstore"
	"github.com/YOUR_ORG/bunker/internal/storage/storagetest"
)

// Azurite's well-known development account.
const (
	azuriteAccount = "devstoreaccount1"
	azuriteKey     = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="
)

func startAzurite(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		Started: true,
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        "mcr.microsoft.com/azure-storage/azurite:latest",
			Cmd:          []string{"azurite-blob", "--blobHost", "0.0.0.0", "--skipApiVersionCheck", "--loose"},
			ExposedPorts: []string{"10000/tcp"},
			WaitingFor:   wait.ForListeningPort("10000/tcp").WithStartupTimeout(3 * time.Minute),
		},
	})
	testcontainers.CleanupContainer(t, ctr)
	if err != nil {
		t.Fatalf("starting azurite: %v", err)
	}
	host, err := ctr.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	port, err := ctr.MappedPort(ctx, "10000/tcp")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AZURE_STORAGE_ACCOUNT", azuriteAccount)
	t.Setenv("AZURE_STORAGE_KEY", azuriteKey)
	t.Setenv("AZURE_STORAGE_SAS_TOKEN", "")
	t.Setenv("AZURE_STORAGE_CONNECTION_STRING", "")
	return "http://" + host + ":" + port.Port()
}

// newStore opens a fresh container, created through bunker's own client path.
func newStore(t *testing.T, endpoint, prefix string) *blobstore.Store {
	t.Helper()
	var rnd [5]byte
	_, _ = rand.Read(rnd[:])
	name := "it-" + hex.EncodeToString(rnd[:])
	createContainer(t, endpoint, name)
	st, err := Factory("it", config.Storage{Type: "azure", Container: name, Account: azuriteAccount, Endpoint: endpoint, Prefix: prefix})
	if err != nil {
		t.Fatal(err)
	}
	s := st.(*blobstore.Store)
	s.PartSize = 4 << 20
	return s
}

func TestContractOnAzurite(t *testing.T) {
	endpoint := startAzurite(t)
	t.Run("no prefix", func(t *testing.T) {
		storagetest.Suite(t, func(t *testing.T) storage.Storage { return newStore(t, endpoint, "") })
	})
	t.Run("with a prefix", func(t *testing.T) {
		storagetest.Suite(t, func(t *testing.T) storage.Storage { return newStore(t, endpoint, "bunker/prod/") })
	})
}

func TestLargeUploadRoundTrip(t *testing.T) {
	s := newStore(t, startAzurite(t), "bunker/")
	data := make([]byte, 19<<20)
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

// A dump that dies after several blocks were staged must not become a blob.
func TestFailedUploadCommitsNothing(t *testing.T) {
	s := newStore(t, startAzurite(t), "")
	boom := errors.New("pg_dump: connection lost")
	if err := s.Put(context.Background(), "db/dead.dump", &deadAfter{n: 13 << 20, err: boom}); !errors.Is(err, boom) {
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
