package manifest

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func valid() Manifest {
	return Manifest{
		Version: Version, Tool: "bunker v0.1.0",
		Database:  Database{Name: "orders-db", Type: "postgres", ServerVersion: "16.4", DBName: "orders"},
		Executor:  "docker-exec:orders-postgres",
		CreatedAt: time.Date(2026, 12, 6, 21, 30, 0, 0, time.FixedZone("x", 3600)),
		Format:    "custom", Compression: "zstd",
		Encryption: &Encryption{Type: "age", Recipients: []string{"age1qz8x7k"}},
		ObjectKey:  "orders-db/2026-12-06T20-30-00.000Z.dump.zst.age",
		SizeBytes:  10, RawSizeBytes: 40, SHA256: strings.Repeat("ab", 32),
	}
}

func TestRoundTrip(t *testing.T) {
	t.Parallel()

	b, err := valid().Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"created_at": "2026-12-06T20:30:00Z"`) {
		t.Errorf("time must be RFC 3339 UTC:\n%s", b)
	}
	got, err := Parse(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	want := valid()
	want.CreatedAt = want.CreatedAt.UTC()
	if got.ObjectKey != want.ObjectKey || got.SHA256 != want.SHA256 || !got.CreatedAt.Equal(want.CreatedAt) ||
		got.Encryption == nil || got.Encryption.Recipients[0] != "age1qz8x7k" || got.Database.DBName != "orders" {
		t.Errorf("got %+v", got)
	}
	plain := valid()
	plain.Encryption = nil
	b, _ = plain.Marshal()
	if strings.Contains(string(b), "encryption") {
		t.Errorf("unencrypted manifests have no encryption section:\n%s", b)
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*Manifest)
		want   string
	}{
		{"newer version", func(m *Manifest) { m.Version = 2 }, "upgrade bunker"},
		{"no version", func(m *Manifest) { m.Version = 0 }, "unsupported version"},
		{"traversal key", func(m *Manifest) { m.ObjectKey = "../etc/passwd" }, "bad object_key"},
		{"empty key", func(m *Manifest) { m.ObjectKey = "" }, "bad object_key"},
		{"short sha", func(m *Manifest) { m.SHA256 = "abc" }, "invalid sha256"},
		{"non-hex sha", func(m *Manifest) { m.SHA256 = strings.Repeat("zz", 32) }, "invalid sha256"},
		{"negative size", func(m *Manifest) { m.SizeBytes = -1 }, "negative"},
		{"bad format", func(m *Manifest) { m.Format = "tar" }, "unknown format"},
		{"no compression", func(m *Manifest) { m.Compression = "" }, "no compression"},
		{"no db", func(m *Manifest) { m.Database.Name = "" }, "no database name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m := valid()
			tt.mutate(&m)
			if _, err := m.Marshal(); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Marshal err = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestParseRejects(t *testing.T) {
	t.Parallel()

	good, _ := valid().Marshal()
	var extra map[string]any
	_ = json.Unmarshal(good, &extra)
	extra["future_field"] = true
	withExtra, _ := json.Marshal(extra)
	if _, err := Parse(bytes.NewReader(withExtra)); err != nil {
		t.Errorf("unknown fields must be ignored: %v", err)
	}
	for name, in := range map[string]string{
		"empty":    "",
		"not json": "hello",
		"trailing": string(good) + "{}",
		"huge":     `{"tool":"` + strings.Repeat("x", 2<<20) + `"}`,
	} {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	upper := strings.ToUpper(strings.Repeat("ab", 32))
	m := valid()
	m.SHA256 = upper
	b, _ := m.Marshal()
	got, err := Parse(bytes.NewReader(b))
	if err != nil || got.SHA256 != strings.ToLower(upper) {
		t.Errorf("sha256 is normalised to lower case: %v, %v", got, err)
	}
}

func TestKeys(t *testing.T) {
	t.Parallel()

	k := Key("db/a.dump")
	if k != "db/a.dump.manifest.json" || !IsKey(k) || IsKey("db/a.dump") {
		t.Errorf("Key/IsKey: %q", k)
	}
	if o, ok := ObjectKey(k); !ok || o != "db/a.dump" {
		t.Errorf("ObjectKey = %q, %v", o, ok)
	}
	if _, ok := ObjectKey("db/a.dump"); ok {
		t.Error("a data key has no object key")
	}
	if _, ok := ObjectKey(Suffix); ok {
		t.Error("an empty object key is not valid")
	}
}

func TestEncryptionIsValidated(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		enc     *Encryption
		wantErr string
	}{
		{"none", nil, ""},
		{"age with a recipient", &Encryption{Type: "age", Recipients: []string{"age1x"}}, ""},
		{"unknown type", &Encryption{Type: "rot13", Recipients: []string{"x"}}, "unknown encryption type"},
		{"no recipients", &Encryption{Type: "age"}, "no recipients"},
		{"blank recipient", &Encryption{Type: "age", Recipients: []string{"age1x", "  "}}, "blank recipient"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m := valid()
			m.Encryption = tt.enc
			err := m.Validate()
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("err = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

func TestSigningBytes(t *testing.T) {
	t.Parallel()

	m := valid()
	m.Encryption = &Encryption{Type: "age", Recipients: []string{"age1x"}}
	base, err := m.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(base), "bunker manifest signature v1\n") {
		t.Errorf("no domain separation: %q", base[:40])
	}
	// The signature itself and the time zone are not part of what is signed...
	signed := m
	signed.Signature = "anything"
	if b, _ := signed.SigningBytes(); !bytes.Equal(b, base) {
		t.Error("the signature field changed the signed bytes")
	}
	other := m
	other.CreatedAt = m.CreatedAt.In(time.FixedZone("x", 5*3600))
	if b, _ := other.SigningBytes(); !bytes.Equal(b, base) {
		t.Error("the time zone changed the signed bytes")
	}
	// ...and survive a write and read.
	out, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := Parse(bytes.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := back.SigningBytes(); !bytes.Equal(b, base) {
		t.Errorf("a manifest read back signs differently:\n%s\n%s", b, base)
	}
	// Every other field is covered.
	changes := map[string]func(*Manifest){
		"tool":        func(m *Manifest) { m.Tool += "x" },
		"db name":     func(m *Manifest) { m.Database.Name += "x" },
		"db type":     func(m *Manifest) { m.Database.Type += "x" },
		"version":     func(m *Manifest) { m.Database.ServerVersion += "x" },
		"dbname":      func(m *Manifest) { m.Database.DBName += "x" },
		"executor":    func(m *Manifest) { m.Executor += "x" },
		"created":     func(m *Manifest) { m.CreatedAt = m.CreatedAt.Add(time.Millisecond) },
		"duration":    func(m *Manifest) { m.DurationMS++ },
		"format":      func(m *Manifest) { m.Format = "plain" },
		"compression": func(m *Manifest) { m.Compression += "x" },
		"encryption":  func(m *Manifest) { m.Encryption = nil },
		"recipients":  func(m *Manifest) { m.Encryption = &Encryption{Type: "age", Recipients: []string{"age1y"}} },
		"object key":  func(m *Manifest) { m.ObjectKey += "x" },
		"size":        func(m *Manifest) { m.SizeBytes++ },
		"raw size":    func(m *Manifest) { m.RawSizeBytes++ },
		"sha256":      func(m *Manifest) { m.SHA256 = strings.Repeat("e", 64) },
	}
	for name, change := range changes {
		c := m
		change(&c)
		if b, _ := c.SigningBytes(); bytes.Equal(b, base) {
			t.Errorf("changing %s does not change the signed bytes", name)
		}
	}
}

func TestMalformedSignatureIsRefused(t *testing.T) {
	t.Parallel()

	m := valid()
	for _, sig := range []string{"not base64!", "c2ln", base64.StdEncoding.EncodeToString(make([]byte, 65))} {
		m.Signature = sig
		if err := m.Validate(); err == nil || !strings.Contains(err.Error(), "malformed signature") {
			t.Errorf("%q: %v", sig, err)
		}
	}
	m.Signature = base64.StdEncoding.EncodeToString(make([]byte, 64))
	if err := m.Validate(); err != nil {
		t.Error(err)
	}
}

func TestMissingCreatedAtIsRefused(t *testing.T) {
	t.Parallel()

	m := valid()
	m.CreatedAt = time.Time{}
	if err := m.Validate(); err == nil || !strings.Contains(err.Error(), "created_at") {
		t.Errorf("err = %v", err)
	}
}
