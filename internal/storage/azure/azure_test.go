package azure

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/storage"
)

const (
	testKey = "c3VwZXItc2VjcmV0LWF6dXJlLWtleS12YWx1ZQ=="
)

func TestFactoryConfigErrors(t *testing.T) {
	// No t.Parallel: the environment is changed.
	t.Setenv("AZURE_STORAGE_ACCOUNT", "")
	t.Setenv("AZURE_STORAGE_KEY", testKey)
	t.Setenv("AZURE_STORAGE_SAS_TOKEN", "")
	t.Setenv("AZURE_STORAGE_CONNECTION_STRING", "")

	tests := []struct {
		name    string
		cfg     config.Storage
		wantErr string
	}{
		{"no container", config.Storage{Type: "azure", Account: "acct1"}, "needs a container"},
		{"no account anywhere", config.Storage{Type: "azure", Container: "backups"}, "no storage account"},
		{"bad prefix", config.Storage{Type: "azure", Container: "backups", Account: "acct1", Prefix: "../x"}, "invalid prefix"},
		{"bad endpoint", config.Storage{Type: "azure", Container: "backups", Account: "acct1", Endpoint: "ftp://x"}, "endpoint"},
		{"https endpoint", config.Storage{Type: "azure", Container: "backups", Account: "acct1", Endpoint: "https://acct1.blob.core.windows.net"}, "only the Azurite emulator"},
		{"remote http endpoint", config.Storage{Type: "azure", Container: "backups", Account: "acct1", Endpoint: "http://10.0.0.5:10000"}, "local machine"},
		{"endpoint with a path", config.Storage{Type: "azure", Container: "backups", Account: "acct1", Endpoint: "http://127.0.0.1:10000/acct1"}, "just scheme, host and port"},
		{"account in config", config.Storage{Type: "azure", Container: "backups", Account: "acct1"}, ""},
		{"with prefix", config.Storage{Type: "azure", Container: "backups", Account: "acct1", Prefix: "bunker/prod"}, ""},
		{"emulator", config.Storage{Type: "azure", Container: "backups", Account: "devstoreaccount1", Endpoint: "http://127.0.0.1:10000"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := Factory("az", tt.cfg)
			switch {
			case tt.wantErr == "" && (err != nil || s == nil):
				t.Fatalf("err = %v", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Fatalf("err = %v, want %q", err, tt.wantErr)
			}
			if err != nil && strings.Contains(err.Error(), testKey) {
				t.Errorf("the error leaks the account key: %v", err)
			}
		})
	}
}

func TestAccountFromEnvironment(t *testing.T) {
	t.Setenv("AZURE_STORAGE_ACCOUNT", "envacct")
	t.Setenv("AZURE_STORAGE_KEY", testKey)
	if _, err := Factory("az", config.Storage{Type: "azure", Container: "backups"}); err != nil {
		t.Fatal(err)
	}
}

// Without a server every operation must fail with an error that is not "not found"
// and does not contain the key.
func TestOperationsFailCleanlyWithoutAServer(t *testing.T) {
	t.Setenv("AZURE_STORAGE_ACCOUNT", "")
	t.Setenv("AZURE_STORAGE_KEY", testKey)
	t.Setenv("AZURE_STORAGE_SAS_TOKEN", "")
	t.Setenv("AZURE_STORAGE_CONNECTION_STRING", "")
	s, err := Factory("az", config.Storage{Type: "azure", Container: "backups", Account: "devstoreaccount1", Endpoint: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for name, call := range map[string]func() error{
		"put":    func() error { return s.Put(ctx, "db/a.dump", strings.NewReader("x")) },
		"get":    func() error { _, err := s.Get(ctx, "db/a.dump"); return err },
		"list":   func() error { _, err := s.List(ctx, ""); return err },
		"delete": func() error { return s.Delete(ctx, "db/a.dump") },
	} {
		err := call()
		if err == nil {
			t.Errorf("%s succeeded against nothing", name)
			continue
		}
		if errors.Is(err, storage.ErrNotFound) {
			t.Errorf("%s: a connection failure must not look like 'not found': %v", name, err)
		}
		if strings.Contains(err.Error(), testKey) {
			t.Errorf("%s: the error leaks the key: %v", name, err)
		}
	}
}
