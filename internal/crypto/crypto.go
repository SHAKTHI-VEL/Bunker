// Package crypto encrypts and decrypts backups with age (filippo.io/age).
// bunker implements no cryptography itself: this package parses keys, enforces
// file permissions and adapts age to the pipeline's Wrap/Unwrap interfaces.
//
// Backup hosts need only recipients (public keys). Identities (private keys)
// are needed only to restore, and are never read with permissions wider than 0600.
package crypto

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"filippo.io/age"
	"filippo.io/age/agessh"
)

// maxIdentityFile bounds how much of an identity file is read.
const maxIdentityFile = 1 << 20

// ParseRecipient parses one recipient: an age1... public key, or an
// ssh-ed25519 / ssh-rsa public key line. Error text never contains key material
// beyond what the caller passed in (recipients are public).
func ParseRecipient(s string) (age.Recipient, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty recipient")
	}
	if strings.HasPrefix(s, "age1pq1") {
		r, err := age.ParseHybridRecipient(s)
		if err != nil {
			return nil, fmt.Errorf("invalid age recipient: %w", err)
		}
		return r, nil
	}
	// Plain X25519 and SSH recipients are not post-quantum, so age deprecates them,
	// but existing keys (age-keygen before v1.3, ssh keys) are in wide use and must
	// keep working. New keys made by 'bunker keygen' are hybrid.
	if strings.HasPrefix(s, "age1") {
		r, err := age.ParseX25519Recipient(s) //nolint:staticcheck // accepting existing keys
		if err != nil {
			return nil, fmt.Errorf("invalid age recipient: %w", err)
		}
		return r, nil
	}
	if strings.HasPrefix(s, "ssh-") {
		r, err := agessh.ParseRecipient(s) //nolint:staticcheck // accepting existing ssh keys
		if err != nil {
			return nil, fmt.Errorf("invalid ssh recipient (only ssh-ed25519 and ssh-rsa are supported): %w", err)
		}
		return r, nil
	}
	return nil, errors.New("unsupported recipient: use an age1... public key or an ssh-ed25519/ssh-rsa public key")
}

// CheckRecipient is ParseRecipient for callers that only validate.
func CheckRecipient(s string) error {
	_, err := ParseRecipient(s)
	return err
}

// Encryptor encrypts a stream to a fixed set of recipients.
type Encryptor struct {
	recipients []age.Recipient
	// Normalised are the recipients as parsed (trimmed, ssh comments dropped), for the manifest.
	Normalised []string
}

// normalise trims s and drops the comment of an ssh public key line, which is
// free text (often an email address) that has no business in a manifest.
func normalise(s string) string {
	f := strings.Fields(s)
	if len(f) >= 2 && strings.HasPrefix(f[0], "ssh-") {
		return f[0] + " " + f[1]
	}
	return strings.TrimSpace(s)
}

// NewEncryptor parses the recipients. At least one is required.
func NewEncryptor(recipients []string) (*Encryptor, error) {
	if len(recipients) == 0 {
		return nil, errors.New("no recipients: add at least one age public key to encryption.recipients")
	}
	e := &Encryptor{}
	var pq, classic int
	for i, s := range recipients {
		r, err := ParseRecipient(s)
		if err != nil {
			return nil, fmt.Errorf("recipient %d: %w", i+1, err)
		}
		n := normalise(s)
		if slices.Contains(e.Normalised, n) {
			return nil, fmt.Errorf("recipient %d is a duplicate of an earlier one", i+1)
		}
		e.Normalised = append(e.Normalised, n)
		if _, ok := r.(*age.HybridRecipient); ok {
			pq++
		} else {
			classic++
		}
		e.recipients = append(e.recipients, r)
	}
	// age refuses this at encryption time, which would be after the dump started.
	if pq > 0 && classic > 0 {
		return nil, errors.New("recipients mix post-quantum keys (age1pq1...) with classic keys (age1... or ssh-...), which age refuses: use only one kind, for example create new keys with 'bunker keygen' for every recipient")
	}
	return e, nil
}

// Wrap encrypts everything written to the result into w. Close finishes the
// age stream (the final authenticated chunk) and does not close w.
func (e *Encryptor) Wrap(w io.Writer) (io.WriteCloser, error) {
	wc, err := age.Encrypt(w, e.recipients...)
	if err != nil {
		return nil, fmt.Errorf("starting age encryption: %w", err)
	}
	return wc, nil
}

// Decryptor decrypts with the identities in a file. The file is read when
// Unwrap is first called, so a restore of an unencrypted backup never needs it.
type Decryptor struct {
	path string
	ids  []age.Identity
}

// NewDecryptor returns a Decryptor for an identity file. Nothing is read yet.
func NewDecryptor(path string) *Decryptor { return &Decryptor{path: path} }

// Unwrap returns the plaintext of the age stream r. A wrong key fails here,
// before any plaintext is produced. A truncated or modified stream fails with
// an error when the read reaches the damage (age authenticates every chunk).
func (d *Decryptor) Unwrap(r io.Reader) (io.Reader, error) {
	if d.ids == nil {
		ids, err := LoadIdentities(d.path)
		if err != nil {
			return nil, err
		}
		d.ids = ids
	}
	pr, err := age.Decrypt(r, d.ids...)
	if err != nil {
		var nm *age.NoIdentityMatchError
		if errors.As(err, &nm) {
			return nil, fmt.Errorf("the identity file %s does not match any recipient of this backup: use the private key of one of its recipients (see the manifest)", d.path)
		}
		return nil, fmt.Errorf("opening the age stream: %w", err)
	}
	return pr, nil
}

// secretFile describes a private key file for readSecretFile's messages.
type secretFile struct {
	what string // "identity file", "signing key file"
	hint string // how to make one, for the error when it is missing
}

// readSecretFile reads a private key file safely: only a regular file (a FIFO
// would block open forever), with no group or other permission bits, checked on
// the open handle so it cannot be swapped between the check and the read, and at
// most maxIdentityFile bytes.
func readSecretFile(path string, sf secretFile) ([]byte, error) {
	if pre, err := os.Stat(path); err == nil && !pre.Mode().IsRegular() {
		return nil, fmt.Errorf("%s %s is not a regular file", sf.what, path)
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%s %s does not exist: create one with '%s'", sf.what, path, sf.hint)
		}
		return nil, fmt.Errorf("opening the %s: %w", sf.what, err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("reading the %s: %w", sf.what, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s %s is not a regular file", sf.what, path)
	}
	if err := checkMode(sf.what, path, fi.Mode()); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxIdentityFile+1))
	if err != nil {
		return nil, fmt.Errorf("reading the %s: %w", sf.what, err)
	}
	if len(data) > maxIdentityFile {
		return nil, fmt.Errorf("%s %s is larger than %d bytes: it is not a key file", sf.what, path, maxIdentityFile)
	}
	return data, nil
}

// LoadIdentities reads an identity file: age secret keys (as written by
// 'bunker keygen' or age-keygen) or an unencrypted OpenSSH private key. It refuses
// a file that others can read.
func LoadIdentities(path string) ([]age.Identity, error) {
	data, err := readSecretFile(path, secretFile{"identity file", "bunker keygen --out " + path})
	if err != nil {
		return nil, err
	}
	if bytes.Contains(data, []byte("-----BEGIN")) {
		id, err := agessh.ParseIdentity(data)
		if err != nil {
			// The error can name a passphrase problem; it never prints key bytes.
			return nil, fmt.Errorf("identity file %s: unusable ssh private key (passphrase-protected keys are not supported; use 'bunker keygen'): %w", path, err)
		}
		return []age.Identity{id}, nil
	}
	if !hasKeyLine(data) {
		return nil, fmt.Errorf("identity file %s contains no keys: create one with 'bunker keygen --out FILE'", path)
	}
	ids, err := age.ParseIdentities(bytes.NewReader(data))
	if err != nil {
		// age's message may quote part of the offending line, which could be a
		// secret, so it is not repeated here.
		return nil, fmt.Errorf("identity file %s: not an age identity file (expected AGE-SECRET-KEY-... lines; a public key is not an identity)", path)
	}
	return ids, nil
}

// ReadPrivateFile reads a private key file under the rules every bunker key
// follows: a regular file, not readable by others, and small.
func ReadPrivateFile(what, path string) ([]byte, error) {
	return readSecretFile(path, secretFile{what, "ssh-keygen -t ed25519 -f " + path})
}

func checkMode(what, path string, m fs.FileMode) error {
	if runtime.GOOS == "windows" {
		return nil // Unix permission bits mean nothing there
	}
	if m.Perm()&0o077 != 0 {
		return fmt.Errorf("%s %s has mode %04o: refusing to read a private key that others can access; run chmod 600 %s", what, path, m.Perm(), path)
	}
	return nil
}

// Generated describes a new key pair. The private key is only in the file.
type Generated struct {
	Path      string
	PublicKey string
}

// Generate creates an age identity file with mode 0600 and returns the public
// key (a post-quantum hybrid key). It never overwrites an existing file.
func Generate(path string, now time.Time) (*Generated, error) {
	id, err := age.GenerateHybridIdentity() // post-quantum hybrid: backups are kept for years
	if err != nil {
		return nil, fmt.Errorf("generating a key: %w", err)
	}
	body := fmt.Sprintf("# created: %s\n# public key: %s\n%s\n", now.UTC().Format(time.RFC3339), id.Recipient(), id)
	if err := writeNewSecretFile(path, body); err != nil {
		return nil, err
	}
	return &Generated{Path: path, PublicKey: id.Recipient().String()}, nil
}

// writeNewSecretFile creates path exclusively with mode 0600, writes body and
// syncs it. A failed write leaves no file behind.
func writeNewSecretFile(path, body string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%s already exists: bunker never overwrites a key; choose another --out", path)
		}
		return fmt.Errorf("creating the key file: %w", err)
	}
	fail := func(what string, err error) error {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("%s the key file: %w", what, err)
	}
	if _, err := io.WriteString(f, body); err != nil {
		return fail("writing", err)
	}
	if err := f.Sync(); err != nil {
		return fail("syncing", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("closing the key file: %w", err)
	}
	return nil
}

// hasKeyLine reports whether data has any line that is neither blank nor a comment.
func hasKeyLine(data []byte) bool {
	for _, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) > 0 && line[0] != '#' {
			return true
		}
	}
	return false
}
