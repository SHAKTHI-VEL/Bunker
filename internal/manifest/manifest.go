// Package manifest is the per-backup JSON record written next to each data
// object: what was backed up, how, and the sha256 restore verifies before it
// touches a database. It never holds secrets (recipients are public keys).
package manifest

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/YOUR_ORG/bunker/internal/storage"
)

// Version is the manifest format this build writes and reads.
const Version = 1

// Suffix is appended to an object key to get its manifest key.
const Suffix = ".manifest.json"

// maxSize bounds what Parse reads: manifests are small, and the file may be hostile.
const maxSize = 1 << 20

// Manifest describes one stored backup.
type Manifest struct {
	Version      int         `json:"version"`
	Tool         string      `json:"tool"`
	Database     Database    `json:"database"`
	Executor     string      `json:"executor"`
	CreatedAt    time.Time   `json:"created_at"`
	DurationMS   int64       `json:"duration_ms"`
	Format       string      `json:"format"`
	Compression  string      `json:"compression"`
	Encryption   *Encryption `json:"encryption,omitempty"`
	ObjectKey    string      `json:"object_key"`
	SizeBytes    int64       `json:"size_bytes"`
	RawSizeBytes int64       `json:"raw_size_bytes"`
	SHA256       string      `json:"sha256"`
	Signature    string      `json:"signature,omitempty"`
}

// Database says what was dumped.
type Database struct {
	Name          string `json:"name"`
	Type          string `json:"type"`
	ServerVersion string `json:"server_version"`
	DBName        string `json:"dbname"`
}

// Encryption says how the object was encrypted. Recipients are public keys.
type Encryption struct {
	Type       string   `json:"type"`
	Recipients []string `json:"recipients"`
}

// signingContext separates manifest signatures from any other use of the key.
const signingContext = "bunker manifest signature v1\n"

// SigningBytes returns the bytes that are signed: a fixed context line followed
// by the manifest as compact JSON with the signature field empty and the time in
// UTC. Parsing and re-encoding a manifest gives the same bytes, so a signature
// made at backup time verifies at restore time. Every field is covered,
// including the object key and the sha256.
func (m Manifest) SigningBytes() ([]byte, error) {
	m.Signature = ""
	m.CreatedAt = m.CreatedAt.UTC()
	b, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("encoding the manifest for signing: %w", err)
	}
	return append([]byte(signingContext), b...), nil
}

// Key returns the manifest key for an object key.
func Key(objectKey string) string { return objectKey + Suffix }

// IsKey reports whether key names a manifest.
func IsKey(key string) bool { return strings.HasSuffix(key, Suffix) }

// ObjectKey returns the object key a manifest key belongs to.
func ObjectKey(manifestKey string) (string, bool) {
	k, ok := strings.CutSuffix(manifestKey, Suffix)
	return k, ok && k != ""
}

// Marshal validates m and encodes it as indented JSON, with the time in UTC.
func (m Manifest) Marshal() ([]byte, error) {
	m.CreatedAt = m.CreatedAt.UTC()
	if err := m.Validate(); err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encoding the manifest: %w", err)
	}
	return append(b, '\n'), nil
}

// Parse reads and validates a manifest. Unknown fields are ignored so a
// newer bunker's extra fields do not break an older one, but a newer Version is refused.
func Parse(r io.Reader) (*Manifest, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxSize+1))
	if err != nil {
		return nil, fmt.Errorf("reading the manifest: %w", err)
	}
	if len(data) > maxSize {
		return nil, errors.New("the manifest is larger than 1 MiB: it is not a bunker manifest")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("the manifest is not valid JSON: %w", err)
	}
	if dec.More() {
		return nil, errors.New("the manifest has data after its JSON object")
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	m.SHA256 = strings.ToLower(m.SHA256)
	return &m, nil
}

// Validate checks that m is complete and safe to act on.
func (m Manifest) Validate() error {
	switch {
	case m.Version > Version:
		return fmt.Errorf("the manifest has version %d, newer than this bunker understands (%d): upgrade bunker", m.Version, Version)
	case m.Version != Version:
		return fmt.Errorf("the manifest has unsupported version %d", m.Version)
	}
	if err := storage.ValidateKey(m.ObjectKey); err != nil {
		return fmt.Errorf("the manifest has a bad object_key: %w", err)
	}
	if b, err := hex.DecodeString(m.SHA256); err != nil || len(b) != 32 {
		return fmt.Errorf("the manifest has an invalid sha256 %q: want 64 hex characters", m.SHA256)
	}
	if m.SizeBytes < 0 || m.RawSizeBytes < 0 {
		return errors.New("the manifest has a negative size")
	}
	if m.Format != "custom" && m.Format != "plain" && m.Format != "archive" {
		return fmt.Errorf("the manifest has an unknown format %q", m.Format)
	}
	if m.Compression == "" {
		return errors.New("the manifest has no compression")
	}
	if m.Database.Name == "" {
		return errors.New("the manifest has no database name")
	}
	if m.CreatedAt.IsZero() {
		return errors.New("the manifest has no created_at")
	}
	if m.Signature != "" {
		if raw, err := base64.StdEncoding.Strict().DecodeString(m.Signature); err != nil || len(raw) != 64 {
			return errors.New("the manifest has a malformed signature")
		}
	}
	if e := m.Encryption; e != nil {
		if e.Type != "age" {
			return fmt.Errorf("the manifest has an unknown encryption type %q", e.Type)
		}
		if len(e.Recipients) == 0 {
			return errors.New("the manifest says the backup is encrypted but lists no recipients")
		}
		for _, r := range e.Recipients {
			if strings.TrimSpace(r) == "" {
				return errors.New("the manifest lists a blank recipient")
			}
		}
	}
	return nil
}
