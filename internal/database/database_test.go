package database

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/detect"
	"github.com/YOUR_ORG/bunker/internal/executor"
)

var counter atomic.Int64

// uniq returns a registry name that is unique even when tests run with -count=N.
func uniq(prefix string) string { return fmt.Sprintf("%s-%d", prefix, counter.Add(1)) }

type fakeExec struct{}

func (fakeExec) Run(context.Context, []string, map[string]string, io.Reader, io.Writer) error {
	return nil
}
func (fakeExec) Describe() string { return "fake" }

type fakeDB struct{ name string }

func (f fakeDB) Name() string                                         { return f.name }
func (fakeDB) Version(context.Context) (string, error)                { return "16.4", nil }
func (fakeDB) Backup(context.Context, BackupOptions, io.Writer) error { return nil }
func (fakeDB) Restore(context.Context, RestoreOptions, io.Reader, detect.Format) error {
	return nil
}

func TestNew(t *testing.T) {
	t.Parallel()

	ok, fail, nilDB := uniq("fake-ok"), uniq("fake-fail"), uniq("fake-nil")
	Register(ok, func(name string, cfg config.Database, _ executor.Executor) (Database, error) {
		return fakeDB{name: name}, nil
	})
	boom := errors.New("boom")
	Register(fail, func(string, config.Database, executor.Executor) (Database, error) { return nil, boom })
	Register(nilDB, func(string, config.Database, executor.Executor) (Database, error) { return nil, nil })

	tests := []struct {
		name    string
		typ     string
		exec    executor.Executor
		wantErr string
		wantIs  error
	}{
		{name: "ok", typ: ok, exec: fakeExec{}},
		{name: "factory error is wrapped", typ: fail, exec: fakeExec{}, wantErr: `creating database "orders"`, wantIs: boom},
		{name: "unknown type", typ: "oracle", exec: fakeExec{}, wantErr: `unknown database type "oracle"`},
		{name: "nil executor", typ: ok, wantErr: "no executor given"},
		{name: "factory returns nil", typ: nilDB, exec: fakeExec{}, wantErr: "factory returned no database"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			db, err := New("orders", config.Database{Type: tt.typ}, tt.exec)
			if tt.wantErr == "" {
				if err != nil || db.Name() != "orders" {
					t.Fatalf("New = %v, %v", db, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
			}
			if tt.wantIs != nil && !errors.Is(err, tt.wantIs) {
				t.Errorf("err = %v, want it to wrap %v", err, tt.wantIs)
			}
		})
	}
	if got := Types(); len(got) < 3 {
		t.Errorf("Types() = %v, want the fakes listed", got)
	}
}

func TestBackupOptionsValidate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		format  string
		wantErr bool
	}{
		{format: ""}, {format: "custom"}, {format: "plain"},
		{format: "tar", wantErr: true}, {format: "-Fc", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.format, func(t *testing.T) {
			t.Parallel()
			if err := (BackupOptions{Format: tt.format}).Validate(); (err != nil) != tt.wantErr {
				t.Errorf("err = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestRestoreOptionsValidate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		opts    RestoreOptions
		format  detect.Format
		wantErr string
	}{
		{name: "defaults custom", format: detect.PostgresCustom},
		{name: "defaults plain", format: detect.PlainSQL},
		{name: "jobs with custom", opts: RestoreOptions{Jobs: 4}, format: detect.PostgresCustom},
		{name: "single transaction plain", opts: RestoreOptions{SingleTransaction: true}, format: detect.PlainSQL},
		{name: "clean and create", opts: RestoreOptions{Clean: true, Create: true}, format: detect.PostgresCustom},
		{name: "flag-like target", opts: RestoreOptions{TargetDB: "--help"}, format: detect.PlainSQL, wantErr: "must not start with '-'"},
		{name: "newline in target", opts: RestoreOptions{TargetDB: "a\nDROP"}, format: detect.PlainSQL, wantErr: "control character"},
		{name: "negative jobs", opts: RestoreOptions{Jobs: -1}, format: detect.PostgresCustom, wantErr: "negative"},
		{name: "jobs with plain", opts: RestoreOptions{Jobs: 2}, format: detect.PlainSQL, wantErr: "custom format"},
		{name: "single transaction custom", opts: RestoreOptions{SingleTransaction: true}, format: detect.PostgresCustom, wantErr: "plain format"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.opts.Validate(tt.format)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}
