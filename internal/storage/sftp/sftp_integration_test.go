//go:build integration

package sftp

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/storage"
	"github.com/YOUR_ORG/bunker/internal/storage/storagetest"
)

// TestOpenSSH runs the contract against a real OpenSSH server, chrooted, with a
// relative storage path.
func TestOpenSSH(t *testing.T) {
	ctx := context.Background()
	ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        "atmoz/sftp:alpine",
			Cmd:          []string{"bunker:" + password + ":::upload"},
			ExposedPorts: []string{"22/tcp"},
			WaitingFor:   wait.ForLog("Server listening on"),
		},
		Started: true,
	})
	testcontainers.CleanupContainer(t, ctr)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ctr.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	port, err := ctr.MappedPort(ctx, "22/tcp")
	if err != nil {
		t.Fatal(err)
	}
	run := func(cmd ...string) string {
		code, out, err := ctr.Exec(ctx, cmd)
		if err != nil || code != 0 {
			t.Fatalf("%v: %d %v", cmd, code, err)
		}
		b, _ := io.ReadAll(out)
		return string(b)
	}
	// Only the ed25519 key is listed, though the server also has an RSA one.
	pub := run("cat", "/etc/ssh/ssh_host_ed25519_key.pub")
	i := strings.Index(pub, "ssh-ed25519")
	if i < 0 {
		t.Fatalf("no host key in %q", pub)
	}
	known := filepath.Join(t.TempDir(), "known_hosts")
	line := fmt.Sprintf("[%s]:%d %s\n", host, port.Num(), strings.TrimSpace(pub[i:]))
	if err := os.WriteFile(known, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	num := int(port.Num())
	var n atomic.Int32
	storagetest.Suite(t, func(t *testing.T) storage.Storage {
		dir := fmt.Sprintf("upload/t%d", n.Add(1))
		run("install", "-d", "-o", "bunker", "/home/bunker/"+dir)
		return store(t, config.Storage{Type: "sftp", Host: host, Port: num, User: "bunker", Path: dir, PasswordEnv: "PW", KnownHosts: known})
	})
	if left := run("sh", "-c", "find /home/bunker/upload -name '*.partial'"); strings.Contains(left, ".partial") {
		t.Errorf("partial files were left behind: %s", left)
	}
}
