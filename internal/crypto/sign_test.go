package crypto

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func newSigner(t *testing.T) (*Signer, *Generated) {
	t.Helper()
	g, err := GenerateSigningKey(filepath.Join(t.TempDir(), "sign.key"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s, err := LoadSigner(g.Path)
	if err != nil {
		t.Fatal(err)
	}
	return s, g
}

func TestSignAndVerify(t *testing.T) {
	t.Parallel()

	s, g := newSigner(t)
	if s.PublicKey() != g.PublicKey || s.Verifier().PublicKey() != g.PublicKey {
		t.Fatal("the loaded key does not match the printed public key")
	}
	v, err := ParsePublicKey(g.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("manifest bytes")
	sig := s.Sign(msg)
	if err := v.Verify(msg, sig); err != nil {
		t.Fatal(err)
	}
	other, _ := newSigner(t)
	ov := other.Verifier()
	tests := []struct {
		name string
		v    *Verifier
		msg  []byte
		sig  string
	}{
		{"changed message", v, []byte("manifest byteS"), sig},
		{"empty message", v, nil, sig},
		{"another key", ov, msg, sig},
		{"not base64", v, msg, "***"},
		{"short", v, msg, sig[:20]},
		{"empty signature", v, msg, ""},
		{"flipped bit", v, msg, flip(sig)},
	}
	for _, tt := range tests {
		if err := tt.v.Verify(tt.msg, tt.sig); err == nil {
			t.Errorf("%s: accepted", tt.name)
		}
	}
	if s.Sign(msg) != sig {
		t.Error("Ed25519 signatures are deterministic: two signatures of one message differ")
	}
}

func flip(sig string) string {
	b := []byte(sig)
	if b[10] == 'A' {
		b[10] = 'B'
	} else {
		b[10] = 'A'
	}
	return string(b)
}

func TestParsePublicKey(t *testing.T) {
	t.Parallel()

	_, g := newSigner(t)
	for in, ok := range map[string]bool{
		g.PublicKey:                 true,
		"  " + g.PublicKey + "\n":   true,
		"":                          false,
		"abc":                       false,
		g.PublicKey[:20]:            false,
		g.PublicKey + g.PublicKey:   false,
		"age1qqqqqqqqqqqqqqqqqqqqq": false,
	} {
		if _, err := ParsePublicKey(in); (err == nil) != ok {
			t.Errorf("%q: err = %v, want ok = %v", in, err, ok)
		}
	}
}

func TestSigningKeyFile(t *testing.T) {
	t.Parallel()

	p := filepath.Join(t.TempDir(), "sign.key")
	g, err := GenerateSigningKey(p, time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
			t.Errorf("mode = %04o", fi.Mode().Perm())
		}
	}
	body, _ := os.ReadFile(p)
	if !strings.Contains(string(body), "# public key: "+g.PublicKey) || !strings.Contains(string(body), signingKeyPrefix) {
		t.Errorf("file = %q", body)
	}
	if _, err := GenerateSigningKey(p, time.Now()); err == nil || !strings.Contains(err.Error(), "never overwrites") {
		t.Errorf("second run: %v", err)
	}
	if after, _ := os.ReadFile(p); string(after) != string(body) {
		t.Error("the key was overwritten")
	}
}

func TestLoadSignerRefusals(t *testing.T) {
	t.Parallel()

	_, g := newSigner(t)
	body, _ := os.ReadFile(g.Path)
	dir := t.TempDir()
	write := func(name, content string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(p, mode)
		return p
	}
	var secret string
	for _, l := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(l, signingKeyPrefix) {
			secret = l
		}
	}
	ageKey := newKey(t)
	tests := []struct {
		name, path, want string
		skipWin          bool
	}{
		{"group readable", write("g", string(body), 0o640), "chmod 600", true},
		{"other readable only", write("o", string(body), 0o604), "chmod 600", true},
		{"missing", filepath.Join(dir, "nope"), "bunker keygen --type signing", false},
		{"directory", dir, "not a regular file", false},
		{"empty", write("empty", "", 0o600), "contains no signing key", false},
		{"an age identity is not a signing key", ageKey.Path, "contains no signing key", false},
		{"truncated key", write("short", secret[:len(secret)-10]+"\n", 0o600), "damaged", false},
		{"too long", write("long", secret+"AAAA\n", 0o600), "damaged", false},
		{"not base64", write("b64", signingKeyPrefix+"!!!!\n", 0o600), "damaged", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if tt.skipWin && runtime.GOOS == "windows" {
				t.Skip("no unix permissions")
			}
			_, err := LoadSigner(tt.path)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
			if strings.Contains(err.Error(), secret[len(signingKeyPrefix):len(signingKeyPrefix)+16]) {
				t.Errorf("the error quotes the secret: %v", err)
			}
		})
	}
	// A signing key is not an age identity either.
	if _, err := LoadIdentities(g.Path); err == nil {
		t.Error("a signing key file was accepted as an age identity")
	}
}
