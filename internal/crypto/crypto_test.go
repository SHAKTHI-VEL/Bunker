package crypto

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

// secretKeyRe matches real key material, not the words in a help message.
var secretKeyRe = regexp.MustCompile(`AGE-SECRET-KEY-(PQ-)?1[A-Z0-9]{20,}`)

func readTestdata(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// keyFile copies a testdata key to a private temp file.
func keyFile(t *testing.T, name string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "id")
	if err := os.WriteFile(p, []byte(readTestdata(t, name)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func encrypt(t *testing.T, e *Encryptor, plain []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := e.Wrap(&out)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func decrypt(d *Decryptor, ct []byte) ([]byte, error) {
	r, err := d.Unwrap(bytes.NewReader(ct))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func newKey(t *testing.T) *Generated {
	t.Helper()
	g, err := Generate(filepath.Join(t.TempDir(), "k"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestRoundTripEveryRecipientCanDecrypt(t *testing.T) {
	t.Parallel()

	a, b := newKey(t), newKey(t)
	plain := bytes.Repeat([]byte("PGDMP row data\x00\xff"), 20000) // several age chunks
	tests := []struct {
		name       string
		recipients []string
		identity   string
	}{
		{"hybrid first of two", []string{a.PublicKey, b.PublicKey}, a.Path},
		{"hybrid second of two", []string{a.PublicKey, b.PublicKey}, b.Path},
		{"ssh-ed25519", []string{readTestdata(t, "ed25519.pub")}, keyFile(t, "ed25519.key", 0o600)},
		{"ssh-rsa", []string{readTestdata(t, "rsa.pub")}, keyFile(t, "rsa.key", 0o600)},
		{"mixed classic x25519 and ssh", []string{legacyX25519Recipient, readTestdata(t, "ed25519.pub")}, keyFile(t, "ed25519.key", 0o600)},
		{"empty plaintext", []string{a.PublicKey}, a.Path},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e, err := NewEncryptor(tt.recipients)
			if err != nil {
				t.Fatal(err)
			}
			p := plain
			if tt.name == "empty plaintext" {
				p = nil
			}
			ct := encrypt(t, e, p)
			if !bytes.HasPrefix(ct, []byte("age-encryption.org/v1")) || bytes.Contains(ct, []byte("PGDMP")) {
				t.Fatalf("output is not an age stream of the plaintext")
			}
			got, err := decrypt(NewDecryptor(tt.identity), ct)
			if err != nil || !bytes.Equal(got, p) {
				t.Fatalf("round trip: err = %v, equal = %v", err, bytes.Equal(got, p))
			}
		})
	}
}

func TestWrongIdentityIsRefusedBeforeAnyPlaintext(t *testing.T) {
	t.Parallel()

	a, other := newKey(t), newKey(t)
	e, _ := NewEncryptor([]string{a.PublicKey})
	ct := encrypt(t, e, []byte("secret"))
	r, err := NewDecryptor(other.Path).Unwrap(bytes.NewReader(ct))
	if err == nil || r != nil || !strings.Contains(err.Error(), "does not match any recipient") {
		t.Fatalf("r = %v, err = %v", r, err)
	}
	if strings.Contains(err.Error(), "AGE-SECRET-KEY") {
		t.Error("error leaks key material")
	}
}

func TestDamagedStreamsFailLoudly(t *testing.T) {
	t.Parallel()

	k := newKey(t)
	e, _ := NewEncryptor([]string{k.PublicKey})
	plain := bytes.Repeat([]byte("x"), 300_000)
	ct := encrypt(t, e, plain)
	tests := map[string][]byte{
		"truncated at a chunk boundary-ish": ct[:len(ct)-1000],
		"truncated by one byte":             ct[:len(ct)-1],
		"flipped payload byte":              append(append([]byte{}, ct[:len(ct)/2]...), append([]byte{ct[len(ct)/2] ^ 1}, ct[len(ct)/2+1:]...)...),
		"header only":                       ct[:bytes.Index(ct, []byte("\n---"))+60],
	}
	for name, bad := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := decrypt(NewDecryptor(k.Path), bad)
			if err == nil {
				t.Fatalf("damaged stream decrypted without error (%d bytes)", len(got))
			}
		})
	}
}

func TestWrapDoesNotCloseTheDestination(t *testing.T) {
	t.Parallel()

	k := newKey(t)
	e, _ := NewEncryptor([]string{k.PublicKey})
	dst := &closeTracker{}
	w, err := e.Wrap(dst)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("x"))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if dst.closed || dst.Len() == 0 {
		t.Errorf("closed = %v, wrote %d bytes: Close must flush and leave dst open", dst.closed, dst.Len())
	}
}

type closeTracker struct {
	bytes.Buffer
	closed bool
}

func (c *closeTracker) Close() error { c.closed = true; return nil }

func TestEncryptorPropagatesWriteErrors(t *testing.T) {
	t.Parallel()

	k := newKey(t)
	e, _ := NewEncryptor([]string{k.PublicKey})
	boom := errors.New("disk full")
	w, err := e.Wrap(errWriter{boom})
	if err == nil {
		_, _ = w.Write(bytes.Repeat([]byte("x"), 200_000))
		err = w.Close()
	}
	if !errors.Is(err, boom) {
		t.Errorf("err = %v, want the write error", err)
	}
}

func TestParseRecipient(t *testing.T) {
	t.Parallel()

	k := newKey(t)
	tests := []struct {
		in      string
		wantErr string
	}{
		{k.PublicKey, ""},
		{"  " + k.PublicKey + "  ", ""},
		{readTestdata(t, "ed25519.pub"), ""},
		{readTestdata(t, "rsa.pub"), ""},
		{"", "empty"},
		{"age1notakey", "invalid age recipient"},
		{"age1pq1notakey", "invalid age recipient"},
		{legacyX25519Recipient, ""},
		{"AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ", "unsupported recipient"},
		{"ssh-dss AAAA", "invalid ssh recipient"},
		{"age1plugin1abc", "invalid age recipient"},
		{"hello", "unsupported recipient"},
	}
	for _, tt := range tests {
		err := CheckRecipient(tt.in)
		switch {
		case tt.wantErr == "" && err != nil:
			t.Errorf("%q: %v", tt.in, err)
		case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
			t.Errorf("%q: err = %v, want %q", tt.in, err, tt.wantErr)
		}
		if err != nil && strings.Contains(err.Error(), "SECRET") {
			t.Errorf("error echoes a secret key: %v", err)
		}
	}
	if _, err := NewEncryptor(nil); err == nil {
		t.Error("no recipients must be refused")
	}
	if _, err := NewEncryptor([]string{k.PublicKey, "nope"}); err == nil || !strings.Contains(err.Error(), "recipient 2") {
		t.Errorf("err = %v, want the failing recipient's position", err)
	}
}

func TestLoadIdentities(t *testing.T) {
	t.Parallel()

	k := newKey(t)
	dir := t.TempDir()
	write := func(name, body string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good, _ := os.ReadFile(k.Path)
	tests := []struct {
		name    string
		path    string
		wantErr string
		skipWin bool
	}{
		{"ok", k.Path, "", false},
		{"ssh ed25519", keyFile(t, "ed25519.key", 0o600), "", false},
		{"read-only owner is fine", write("ro", string(good), 0o400), "", false},
		{"group readable", write("g", string(good), 0o640), "chmod 600", true},
		{"world readable", write("w", string(good), 0o644), "chmod 600", true},
		{"group writable", write("gw", string(good), 0o620), "chmod 600", true},
		{"other readable only", write("o4", string(good), 0o604), "chmod 600", true},
		{"other writable only", write("o2", string(good), 0o602), "chmod 600", true},
		{"other executable only", write("o1", string(good), 0o601), "chmod 600", true},
		{"missing", filepath.Join(dir, "nope"), "bunker keygen", false},
		{"directory", dir, "not a regular file", false},
		{"empty", write("empty", "", 0o600), "contains no keys", false},
		{"only comments", write("c", "# nothing\n", 0o600), "contains no keys", false},
		{"garbage", write("junk", "hello world\n", 0o600), "not an age identity file", false},
		{"public key instead", write("pub", k.PublicKey+"\n", 0o600), "not an age identity file", false},
		{"passphrase protected ssh key", keyFile(t, "encrypted.key", 0o600), "passphrase-protected", false},
		{"too large", write("big", strings.Repeat("#", maxIdentityFile+10), 0o600), "larger than", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if tt.skipWin && runtime.GOOS == "windows" {
				t.Skip("no unix permissions")
			}
			ids, err := LoadIdentities(tt.path)
			switch {
			case tt.wantErr == "" && (err != nil || len(ids) == 0):
				t.Fatalf("ids = %v, err = %v", ids, err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Fatalf("err = %v, want %q", err, tt.wantErr)
			}
			if err != nil && (secretKeyRe.MatchString(err.Error()) || strings.Contains(err.Error(), "PRIVATE KEY")) {
				t.Errorf("error leaks key material: %v", err)
			}
		})
	}
}

func TestWideIdentityFileIsNeverUsedToDecrypt(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("no unix permissions")
	}
	k := newKey(t)
	e, _ := NewEncryptor([]string{k.PublicKey})
	ct := encrypt(t, e, []byte("secret"))
	if err := os.Chmod(k.Path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewDecryptor(k.Path).Unwrap(bytes.NewReader(ct)); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Errorf("err = %v: a world-readable key must not be used", err)
	}
}

func TestDecryptorReadsTheFileLazily(t *testing.T) {
	t.Parallel()

	d := NewDecryptor(filepath.Join(t.TempDir(), "missing"))
	if d == nil {
		t.Fatal("nil")
	}
	if _, err := d.Unwrap(strings.NewReader("age-encryption.org/v1\n")); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("err = %v", err)
	}
}

func TestGenerate(t *testing.T) {
	t.Parallel()

	p := filepath.Join(t.TempDir(), "backup.key")
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	g, err := Generate(p, now)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(p)
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("mode = %04o, want 0600", fi.Mode().Perm())
		}
	}
	body, _ := os.ReadFile(p)
	for _, want := range []string{"# created: 2026-12-12T10:00:00Z", "# public key: " + g.PublicKey, "AGE-SECRET-KEY-"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("file lacks %q", want)
		}
	}
	if strings.Contains(g.PublicKey, "SECRET") || !strings.HasPrefix(g.PublicKey, "age1pq1") {
		t.Errorf("public key = %q", g.PublicKey)
	}
	if err := CheckRecipient(g.PublicKey); err != nil {
		t.Errorf("the printed public key does not parse: %v", err)
	}
	if _, err := LoadIdentities(p); err != nil {
		t.Errorf("a generated key must load: %v", err)
	}
	// Never overwrites.
	if _, err := Generate(p, now); err == nil || !strings.Contains(err.Error(), "never overwrites") {
		t.Errorf("second Generate: err = %v", err)
	}
	after, _ := os.ReadFile(p)
	if !bytes.Equal(body, after) {
		t.Error("the existing key was modified")
	}
	// A failed create leaves nothing behind.
	if _, err := Generate(filepath.Join(t.TempDir(), "no", "such", "dir", "k"), now); err == nil {
		t.Error("expected an error for a missing folder")
	}
	// Two keys differ.
	if g2 := newKey(t); g2.PublicKey == g.PublicKey {
		t.Error("two generated keys are identical")
	}
}

type errWriter struct{ err error }

func (e errWriter) Write([]byte) (int, error) { return 0, e.err }

// legacyX25519Recipient is a classic (not post-quantum) key, as age-keygen made before
// hybrid keys; it is generated once, the same way those were.
var legacyX25519Recipient, legacyX25519Identity = func() (string, string) {
	id, err := age.GenerateX25519Identity() //nolint:staticcheck // the point is to test legacy keys
	if err != nil {
		panic(err)
	}
	return id.Recipient().String(), id.String()
}()

func TestLegacyX25519KeysStillWork(t *testing.T) {
	t.Parallel()

	p := filepath.Join(t.TempDir(), "legacy.key")
	if err := os.WriteFile(p, []byte("# public key: "+legacyX25519Recipient+"\n"+legacyX25519Identity+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := NewEncryptor([]string{legacyX25519Recipient})
	if err != nil {
		t.Fatal(err)
	}
	got, err := decrypt(NewDecryptor(p), encrypt(t, e, []byte("old key")))
	if err != nil || string(got) != "old key" {
		t.Fatalf("got %q, err %v", got, err)
	}
}

func TestMixingPostQuantumAndClassicRecipientsIsRefusedUpFront(t *testing.T) {
	t.Parallel()

	k := newKey(t)
	for _, classic := range []string{legacyX25519Recipient, readTestdata(t, "ed25519.pub")} {
		if _, err := NewEncryptor([]string{k.PublicKey, classic}); err == nil || !strings.Contains(err.Error(), "mix post-quantum") {
			t.Errorf("%.20s: err = %v", classic, err)
		}
		if _, err := NewEncryptor([]string{classic, k.PublicKey}); err == nil {
			t.Errorf("%.20s (other order): no error", classic)
		}
	}
	if _, err := NewEncryptor([]string{k.PublicKey, newKey(t).PublicKey}); err != nil {
		t.Errorf("two hybrid keys: %v", err)
	}
}

// Parse failures must not quote the offending line, which may be a (damaged) secret.
func TestMalformedSecretKeyIsNotQuoted(t *testing.T) {
	t.Parallel()

	k := newKey(t)
	body, _ := os.ReadFile(k.Path)
	var line string
	for _, l := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(l, "AGE-SECRET-KEY-") {
			line = l
		}
	}
	if !secretKeyRe.MatchString(line) {
		t.Fatalf("the generated secret %q is not matched by the leak detector: the check would be vacuous", line[:20])
	}
	p := filepath.Join(t.TempDir(), "damaged")
	if err := os.WriteFile(p, []byte(line[:len(line)-3]+"zzz\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadIdentities(p)
	if err == nil {
		t.Fatal("a damaged key was accepted")
	}
	if strings.Contains(err.Error(), line[20:40]) || secretKeyRe.MatchString(err.Error()) {
		t.Errorf("error quotes the key: %v", err)
	}
}

func TestRecipientsAreNormalisedAndDeduplicated(t *testing.T) {
	t.Parallel()

	k := newKey(t)
	ssh := readTestdata(t, "ed25519.pub") // ends with a comment
	if !strings.Contains(ssh, "test-only") {
		t.Fatal("fixture lost its comment")
	}
	if _, err := NewEncryptor([]string{"  " + k.PublicKey + " \t", ssh}); err == nil {
		t.Fatal("mixing hybrid and ssh should be refused, so use the legacy key for the ssh case below")
	}
	e, err := NewEncryptor([]string{"  " + legacyX25519Recipient + " ", ssh})
	if err != nil {
		t.Fatal(err)
	}
	if got := e.Normalised; len(got) != 2 || got[0] != legacyX25519Recipient || strings.Contains(got[1], "test-only") || !strings.HasPrefix(got[1], "ssh-ed25519 ") {
		t.Errorf("normalised = %q", got)
	}
	if _, err := NewEncryptor([]string{k.PublicKey, " " + k.PublicKey}); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("duplicate: %v", err)
	}
	if _, err := NewEncryptor([]string{ssh, strings.Fields(ssh)[0] + " " + strings.Fields(ssh)[1] + " other-comment"}); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("same ssh key, other comment: %v", err)
	}
}
