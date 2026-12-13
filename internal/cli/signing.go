package cli

import (
	"errors"
	"fmt"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/crypto"
	"github.com/YOUR_ORG/bunker/internal/manifest"
)

// signingVerifier returns the key that checks manifest signatures: the configured
// public key, else the public half of the private key file. It is nil when
// signing is off.
func signingVerifier(s config.Signing) (*crypto.Verifier, error) {
	if !s.Enabled {
		return nil, nil
	}
	if s.PublicKey != "" {
		v, err := crypto.ParsePublicKey(s.PublicKey)
		if err != nil {
			return nil, &usageError{err: fmt.Errorf("signing.public_key: %w: copy the key printed by 'bunker keygen --type signing'", err)}
		}
		return v, nil
	}
	sg, err := crypto.LoadSigner(s.PrivateKeyFile)
	if err != nil {
		return nil, err
	}
	return sg.Verifier(), nil
}

// checkSignature verifies m against v. An unsigned manifest is a failure, not a
// pass: with signing enabled, a missing signature is exactly what an attacker
// who rewrote the manifest would leave.
func checkSignature(v *crypto.Verifier, m manifest.Manifest) error {
	if m.Signature == "" {
		return errors.New("the manifest is not signed")
	}
	msg, err := m.SigningBytes()
	if err != nil {
		return err
	}
	return v.Verify(msg, m.Signature)
}
