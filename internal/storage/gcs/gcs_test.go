package gcs

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/storage"
)

// A stray STORAGE_EMULATOR_HOST must not silently redirect real GCS to a plain-http host.
func TestEmulatorHostEnvironmentIsRefusedWithoutAnEndpoint(t *testing.T) {
	t.Setenv("STORAGE_EMULATOR_HOST", "dev-box:4443")
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", t.TempDir()+"/missing.json")
	_, err := Factory("g", config.Storage{Type: "gcs", Bucket: "b"})
	if err == nil || !strings.Contains(err.Error(), "STORAGE_EMULATOR_HOST") {
		t.Fatalf("err = %v, want a refusal naming STORAGE_EMULATOR_HOST", err)
	}
	// An explicit endpoint is a deliberate choice and wins.
	if _, err := Factory("g", config.Storage{Type: "gcs", Bucket: "b", Endpoint: "http://127.0.0.1:4443"}); err != nil {
		t.Fatal(err)
	}
}

func TestFactoryConfigErrors(t *testing.T) {
	// No t.Parallel: the environment is changed.
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", t.TempDir()+"/missing.json")
	tests := []struct {
		name    string
		cfg     config.Storage
		wantErr string
	}{
		{"no bucket", config.Storage{Type: "gcs"}, "needs a bucket"},
		{"bad prefix", config.Storage{Type: "gcs", Bucket: "b", Prefix: "../x", Endpoint: "http://127.0.0.1:4443"}, "invalid prefix"},
		{"bad endpoint", config.Storage{Type: "gcs", Bucket: "b", Endpoint: "ftp://x"}, "endpoint"},
		{"endpoint with credentials", config.Storage{Type: "gcs", Bucket: "b", Endpoint: "http://u:p@127.0.0.1:4443"}, "credentials"},
		{"endpoint with a path", config.Storage{Type: "gcs", Bucket: "b", Endpoint: "http://127.0.0.1:4443/x"}, "just scheme, host and port"},
		{"no credentials", config.Storage{Type: "gcs", Bucket: "b"}, "no Google credentials"},
		{"emulator needs none", config.Storage{Type: "gcs", Bucket: "b", Endpoint: "http://127.0.0.1:4443"}, ""},
		{"emulator with prefix", config.Storage{Type: "gcs", Bucket: "b", Prefix: "bunker/prod", Endpoint: "http://fake-gcs:4443"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := Factory("g", tt.cfg)
			switch {
			case tt.wantErr == "" && (err != nil || s == nil):
				t.Fatalf("err = %v", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Fatalf("err = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

// With nothing listening, every operation fails with an error that is not
// "not found" (a dead network must not look like a missing backup).
func TestOperationsFailCleanlyWithoutAServer(t *testing.T) {
	s, err := Factory("g", config.Storage{Type: "gcs", Bucket: "b", Endpoint: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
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
		} else if errors.Is(err, storage.ErrNotFound) {
			t.Errorf("%s: a connection failure must not look like 'not found': %v", name, err)
		}
	}
}
