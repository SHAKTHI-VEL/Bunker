// Package database defines the Database interface that backup and restore
// drive. Concrete drivers (postgres, later mysql) live in subpackages and
// register themselves from cmd/bunker.
package database

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/detect"
	"github.com/YOUR_ORG/bunker/internal/executor"
	"github.com/YOUR_ORG/bunker/internal/registry"
)

// Database dumps and restores one database. Dumps can be many GB, so
// implementations stream and never buffer a whole dump.
type Database interface {
	Name() string
	// Version returns the server version. Errors must not echo credentials.
	Version(ctx context.Context) (string, error)

	// Backup streams a dump to w. It must stop when ctx is cancelled. It does
	// not close w (the pipeline owns closing). It returns an error if the dump
	// tool exits non-zero even when bytes were already written, so the
	// pipeline never finalises a truncated dump.
	Backup(ctx context.Context, opts BackupOptions, w io.Writer) error

	// Restore reads a dump of format f from r. Callers must have verified the
	// checksum (and signature) over the whole object, and peeled decryption
	// and decompression, before calling Restore: it modifies the target and
	// must never run on unverified data. opts must have passed Validate(f).
	// Restore does not close r, and returns any read error from r, since a
	// restore that stops early must not look successful.
	Restore(ctx context.Context, opts RestoreOptions, r io.Reader, f detect.Format) error
}

// Dump formats accepted by BackupOptions.Format.
const (
	FormatCustom  = "custom"
	FormatPlain   = "plain"
	FormatArchive = "archive" // mongodump --archive
)

// BackupOptions control a dump.
type BackupOptions struct {
	// Format is the dump format, such as "custom" or "plain". Empty uses the
	// format from the database config.
	Format string
	// Compressed says bunker compresses the stream itself, so the dump tool
	// must not compress it a second time (pg_dump --compress=0).
	Compressed bool
}

// RestoreOptions control a restore.
type RestoreOptions struct {
	TargetDB          string // database to restore into; empty means the configured one
	Clean             bool   // drop objects before recreating them
	Create            bool   // create the target database
	Jobs              int    // parallel jobs (custom format only)
	SingleTransaction bool   // run in one transaction (plain format only)
}

// Validate checks the options.
func (o BackupOptions) Validate() error {
	switch o.Format {
	case "", FormatCustom, FormatPlain, FormatArchive:
		return nil
	}
	return fmt.Errorf("invalid backup format %q: use %s, %s or %s", o.Format, FormatCustom, FormatPlain, FormatArchive)
}

// Validate checks the options against the dump format f. Names that start
// with "-" or hold control characters are rejected so they can never be read
// as a command-line flag or break out of a statement.
func (o RestoreOptions) Validate(f detect.Format) error {
	if strings.HasPrefix(o.TargetDB, "-") {
		return fmt.Errorf("invalid target database %q: must not start with '-'", o.TargetDB)
	}
	for _, r := range o.TargetDB {
		if r < 0x20 || r == 0x7f {
			return errors.New("invalid target database: contains a control character")
		}
	}
	if o.Jobs < 0 {
		return fmt.Errorf("invalid jobs %d: must not be negative", o.Jobs)
	}
	if o.Jobs > 1 && f != detect.PostgresCustom {
		return fmt.Errorf("invalid jobs %d: parallel restore needs the custom format", o.Jobs)
	}
	if o.SingleTransaction && f != detect.PlainSQL {
		return errors.New("single-transaction restore is only supported for the plain format")
	}
	return nil
}

// Factory builds a Database for the named config entry. exec runs the client
// tools and is never nil.
type Factory func(name string, cfg config.Database, exec executor.Executor) (Database, error)

var factories = registry.New[Factory]("database type")

// Register makes a database type available. Call it from cmd/bunker.
func Register(typ string, f Factory) { factories.Register(typ, f) }

// Types lists the registered database types, sorted.
func Types() []string { return factories.Names() }

// New builds the Database for cfg.Type.
func New(name string, cfg config.Database, exec executor.Executor) (Database, error) {
	f, err := factories.Get(cfg.Type)
	if err != nil {
		return nil, err
	}
	if exec == nil {
		return nil, fmt.Errorf("creating database %q: no executor given", name)
	}
	db, err := f(name, cfg, exec)
	if err != nil {
		return nil, fmt.Errorf("creating database %q: %w", name, err)
	}
	if db == nil {
		return nil, fmt.Errorf("creating database %q: factory returned no database", name)
	}
	return db, nil
}
