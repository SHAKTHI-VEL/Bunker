package s3

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/storage"
)

func TestFactoryConfigErrors(t *testing.T) {
	// No t.Parallel: the environment is changed.
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "")
	t.Setenv("AWS_CONFIG_FILE", t.TempDir()+"/none")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", t.TempDir()+"/none")
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "super-secret-value")

	tests := []struct {
		name    string
		cfg     config.Storage
		wantErr string
	}{
		{"no bucket", config.Storage{Type: "s3", Region: "eu-west-1"}, "needs a bucket"},
		{"no region and no endpoint", config.Storage{Type: "s3", Bucket: "b"}, "no region"},
		{"bad prefix", config.Storage{Type: "s3", Bucket: "b", Region: "eu-west-1", Prefix: "../x"}, "invalid prefix"},
		{"region only", config.Storage{Type: "s3", Bucket: "b", Region: "eu-west-1"}, ""},
		{"prefix", config.Storage{Type: "s3", Bucket: "b", Region: "eu-west-1", Prefix: "bunker/"}, ""},
		{"custom endpoint needs no region", config.Storage{Type: "s3", Bucket: "b", Endpoint: "https://minio.internal:9000"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := Factory("s3-main", tt.cfg)
			switch {
			case tt.wantErr == "" && (err != nil || s == nil):
				t.Fatalf("err = %v", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Fatalf("err = %v, want %q", err, tt.wantErr)
			}
			if err != nil && (strings.Contains(err.Error(), "super-secret-value") || strings.Contains(err.Error(), "AKIDEXAMPLE")) {
				t.Errorf("the error leaks credentials: %v", err)
			}
		})
	}
}

// Without the network the factory must not touch it, and operations fail with an
// error that does not contain the credentials.
func TestOperationsFailCleanlyWithoutAServer(t *testing.T) {
	t.Setenv("AWS_MAX_ATTEMPTS", "1")
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "super-secret-value")
	t.Setenv("AWS_CONFIG_FILE", t.TempDir()+"/none")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", t.TempDir()+"/none")
	s, err := Factory("s3-main", config.Storage{Type: "s3", Bucket: "b", Endpoint: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20e9)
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
		if strings.Contains(err.Error(), "super-secret-value") {
			t.Errorf("%s: the error leaks the secret key: %v", name, err)
		}
	}
}
