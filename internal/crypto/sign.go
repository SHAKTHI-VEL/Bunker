package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

// signingKeyPrefix starts the secret line of a signing key file.
const signingKeyPrefix = "BUNKER-SIGNING-KEY-1:"

// Signer signs with an Ed25519 private key (crypto/ed25519 from the standard library).
type Signer struct {
	priv ed25519.PrivateKey
}

// LoadSigner reads a signing key file made by GenerateSigningKey. Like identity
// files, it is refused when group or other permission bits are set.
func LoadSigner(path string) (*Signer, error) {
	data, err := readSecretFile(path, secretFile{"signing key file", "bunker keygen --type signing --out " + path})
	if err != nil {
		return nil, err
	}
	for _, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		rest, ok := strings.CutPrefix(string(line), signingKeyPrefix)
		if !ok {
			continue
		}
		seed, err := base64.StdEncoding.Strict().DecodeString(rest)
		if err != nil || len(seed) != ed25519.SeedSize {
			// Never echo the line: it is the secret.
			return nil, fmt.Errorf("signing key file %s: the key line is damaged (want %d bytes of base64)", path, ed25519.SeedSize)
		}
		return &Signer{priv: ed25519.NewKeyFromSeed(seed)}, nil
	}
	return nil, fmt.Errorf("signing key file %s contains no signing key: create one with 'bunker keygen --type signing --out FILE' (an age identity is not a signing key)", path)
}

// Sign returns the base64 signature of msg.
func (s *Signer) Sign(msg []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(s.priv, msg))
}

// PublicKey returns the public key as base64 of its 32 bytes, the form used in the config.
func (s *Signer) PublicKey() string {
	return base64.StdEncoding.EncodeToString(s.priv.Public().(ed25519.PublicKey))
}

// Verifier checks signatures with an Ed25519 public key.
type Verifier struct {
	pub ed25519.PublicKey
}

// ParsePublicKey parses the base64 form printed by 'bunker keygen --type signing'.
func ParsePublicKey(s string) (*Verifier, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(s))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("not a base64 Ed25519 public key (32 bytes)")
	}
	return &Verifier{pub: ed25519.PublicKey(raw)}, nil
}

// Verifier returns a Verifier for the signer's own public key.
func (s *Signer) Verifier() *Verifier {
	return &Verifier{pub: s.priv.Public().(ed25519.PublicKey)}
}

// PublicKey returns the key as base64.
func (v *Verifier) PublicKey() string { return base64.StdEncoding.EncodeToString(v.pub) }

// Verify checks that sig (base64) is a signature of msg by this key.
func (v *Verifier) Verify(msg []byte, sig string) error {
	raw, err := base64.StdEncoding.Strict().DecodeString(sig)
	if err != nil || len(raw) != ed25519.SignatureSize {
		return errors.New("the signature is malformed")
	}
	if !ed25519.Verify(v.pub, msg, raw) {
		return errors.New("the signature does not match: the manifest was changed, or it was signed by another key")
	}
	return nil
}

// GenerateSigningKey creates a signing key file with mode 0600 and returns the
// public key. It never overwrites an existing file.
func GenerateSigningKey(path string, now time.Time) (*Generated, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating a signing key: %w", err)
	}
	pubText := base64.StdEncoding.EncodeToString(pub)
	body := fmt.Sprintf("# bunker signing key (Ed25519), created: %s\n# public key: %s\n%s%s\n",
		now.UTC().Format(time.RFC3339), pubText, signingKeyPrefix, base64.StdEncoding.EncodeToString(priv.Seed()))
	if err := writeNewSecretFile(path, body); err != nil {
		return nil, err
	}
	return &Generated{Path: path, PublicKey: pubText}, nil
}
