package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/YOUR_ORG/bunker/internal/config"
)

type fakeStore struct{ name string }

func (fakeStore) Put(context.Context, string, io.Reader) error { return nil }
func (fakeStore) Get(_ context.Context, key string) (io.ReadCloser, error) {
	return nil, fmt.Errorf("getting %q: %w", key, ErrNotFound)
}
func (fakeStore) List(context.Context, string) ([]Object, error) { return nil, nil }
func (fakeStore) Delete(context.Context, string) error           { return nil }

var counter atomic.Int64

func uniq(prefix string) string { return fmt.Sprintf("%s-%d", prefix, counter.Add(1)) }

func TestNew(t *testing.T) {
	t.Parallel()

	ok, fail, nilStore := uniq("fake-ok"), uniq("fake-fail"), uniq("fake-nil")
	Register(ok, func(name string, _ config.Storage) (Storage, error) { return fakeStore{name: name}, nil })
	boom := errors.New("bad path")
	Register(fail, func(string, config.Storage) (Storage, error) { return nil, boom })
	Register(nilStore, func(string, config.Storage) (Storage, error) { return nil, nil })

	s, err := New("nfs", config.Storage{Type: ok})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(context.Background(), "k"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get err = %v, want ErrNotFound", err)
	}
	if _, err := New("nfs", config.Storage{Type: fail}); !errors.Is(err, boom) || !strings.Contains(err.Error(), `creating storage "nfs"`) {
		t.Errorf("err = %v, want wrapped factory error", err)
	}
	if _, err := New("nfs", config.Storage{Type: nilStore}); err == nil || !strings.Contains(err.Error(), "factory returned no storage") {
		t.Errorf("err = %v, want nil-result error", err)
	}
	if _, err := New("x", config.Storage{Type: "ftp"}); err == nil || !strings.Contains(err.Error(), `unknown storage type "ftp"`) {
		t.Errorf("err = %v, want unknown storage type", err)
	}
	if len(Types()) < 3 {
		t.Errorf("Types() = %v", Types())
	}
}

func TestValidateKey(t *testing.T) {
	t.Parallel()

	tests := []struct {
		key     string
		wantErr bool
	}{
		{key: "orders-db/2026-12-06T20-30-00Z.dump.zst.age"},
		{key: "orders-db/2026-12-06T20-30-00Z.dump.zst.age.manifest.json"},
		{key: "a"},
		{key: "", wantErr: true},
		{key: "../etc/passwd", wantErr: true},
		{key: "a/../../b", wantErr: true},
		{key: "a/./b", wantErr: true},
		{key: "/etc/passwd", wantErr: true},
		{key: "a//b", wantErr: true},
		{key: "a/", wantErr: true},
		{key: `a\b`, wantErr: true},
		{key: "a\x00b", wantErr: true},
		{key: "a\nb", wantErr: true},
		{key: "orders/x.dump.partial", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%q", tt.key), func(t *testing.T) {
			t.Parallel()
			if err := ValidateKey(tt.key); (err != nil) != tt.wantErr {
				t.Errorf("ValidateKey(%q) = %v, wantErr %v", tt.key, err, tt.wantErr)
			}
		})
	}
}

func TestValidatePrefix(t *testing.T) {
	t.Parallel()

	tests := []struct {
		prefix  string
		wantErr bool
	}{
		{prefix: ""},
		{prefix: "orders-db/"},
		{prefix: "orders-db"},
		{prefix: "orders-db/2026-12"},
		{prefix: "../x", wantErr: true},
		{prefix: "/abs", wantErr: true},
		{prefix: "a/../b/", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%q", tt.prefix), func(t *testing.T) {
			t.Parallel()
			if err := ValidatePrefix(tt.prefix); (err != nil) != tt.wantErr {
				t.Errorf("ValidatePrefix(%q) = %v, wantErr %v", tt.prefix, err, tt.wantErr)
			}
		})
	}
}
