// Package storage defines where backups are kept: local paths (including NFS),
// and later S3, Azure Blob and GCS.
package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/registry"
)

// ErrNotFound is returned (wrapped) by Get and Delete when the key does not exist.
var ErrNotFound = errors.New("object not found")

// Object describes a stored object.
type Object struct {
	Key     string
	Size    int64
	ModTime time.Time
}

// Storage keeps backup objects. Implementations stream: Put must not buffer r,
// and an object must never appear complete unless Put fully succeeded (local
// storage writes <name>.partial, fsyncs, then renames).
//
// Every method must call ValidateKey (or ValidatePrefix) on its argument first,
// because keys come from flags, listings and manifests, which are untrusted.
// Keys are slash-separated and relative to the storage root.
type Storage interface {
	// Put stores r under key. It returns any error r returns, including a
	// non-EOF read error: a truncated stream must never be committed. If r
	// fails or ctx is cancelled, nothing is left visible under key. Put
	// replaces an existing object only after the new one is complete.
	// Callers write the data object first and its manifest last, so a
	// manifest never points at an incomplete object.
	Put(ctx context.Context, key string, r io.Reader) error

	// Get opens key. ctx covers the lifetime of the returned stream, and the
	// caller must Close it. A missing key returns an error wrapping ErrNotFound.
	// In-progress objects (such as local *.partial files) are not visible.
	Get(ctx context.Context, key string) (io.ReadCloser, error)

	// List returns objects whose key starts with prefix, with keys relative
	// to the storage root. Matching is by plain string prefix, so callers
	// that mean a directory pass "orders/" and not "orders". An empty prefix
	// lists everything. In-progress objects are not listed.
	List(ctx context.Context, prefix string) ([]Object, error)

	// Delete removes key. A missing key returns an error wrapping ErrNotFound.
	Delete(ctx context.Context, key string) error
}

// PartialSuffix marks in-progress objects. Keys may not end with it, so a
// caller can never address or forge a partial object.
const PartialSuffix = ".partial"

// ValidateKey checks that key is a clean relative path: not empty, no leading
// slash, no backslashes, no NUL or control characters, no empty, "." or ".."
// segments, and no PartialSuffix.
func ValidateKey(key string) error {
	if key == "" {
		return errors.New("invalid storage key: empty")
	}
	if strings.HasSuffix(key, PartialSuffix) {
		return fmt.Errorf("invalid storage key %q: must not end in %s", key, PartialSuffix)
	}
	return validatePath(key)
}

// ValidatePrefix is ValidateKey for List prefixes: it may be empty and may end
// in a slash or a partial name.
func ValidatePrefix(prefix string) error {
	if prefix == "" {
		return nil
	}
	return validatePath(strings.TrimSuffix(prefix, "/"))
}

func validatePath(p string) error {
	if strings.HasPrefix(p, "/") || strings.Contains(p, `\`) {
		return fmt.Errorf("invalid storage key %q: must be a relative path with forward slashes", p)
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("invalid storage key %q: contains a control character", p)
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("invalid storage key %q: empty, \".\" and \"..\" path segments are not allowed", p)
		}
	}
	return nil
}

// Factory builds a Storage for the named config entry.
type Factory func(name string, cfg config.Storage) (Storage, error)

var factories = registry.New[Factory]("storage type")

// Register makes a storage type available. Call it from cmd/bunker.
func Register(typ string, f Factory) { factories.Register(typ, f) }

// Types lists the registered storage types, sorted.
func Types() []string { return factories.Names() }

// New builds the Storage for cfg.Type.
func New(name string, cfg config.Storage) (Storage, error) {
	f, err := factories.Get(cfg.Type)
	if err != nil {
		return nil, err
	}
	s, err := f(name, cfg)
	if err != nil {
		return nil, fmt.Errorf("creating storage %q: %w", name, err)
	}
	if s == nil {
		return nil, fmt.Errorf("creating storage %q: factory returned no storage", name)
	}
	return s, nil
}

// Probe objects are the throwaway keys `bunker doctor` writes at the storage
// root to test writability. Listings and verification ignore them.
const (
	ProbePrefix = "bunker-doctor-"
	ProbeSuffix = ".probe"
)

// IsProbeKey reports whether key names a doctor probe object.
func IsProbeKey(key string) bool {
	return !strings.Contains(key, "/") && strings.HasPrefix(key, ProbePrefix) && strings.HasSuffix(key, ProbeSuffix)
}
