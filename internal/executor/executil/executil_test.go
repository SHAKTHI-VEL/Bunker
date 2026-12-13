package executil

import (
	"errors"
	"strings"
	"testing"
)

func TestRedact(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		env  map[string]string
		want string
		gone []string
	}{
		{name: "env secret", in: "bad pw s3cr3t here", env: map[string]string{"PGPASSWORD": "s3cr3t"}, gone: []string{"s3cr3t"}},
		{name: "non-secret env kept", in: "host db.internal", env: map[string]string{"PGHOST": "db.internal"}, want: "host db.internal"},
		{name: "dsn userinfo", in: "postgres://bob:pw123@db/x", gone: []string{"pw123"}, want: "postgres://bob:***@db/x"},
		{name: "password setting", in: "conn password=abc123 dbname=x", gone: []string{"abc123"}, want: "conn password=*** dbname=x"},
		{name: "quoted password", in: `PASSWORD='a b c' host=h`, gone: []string{"a b c"}},
		{name: "longer secret containing a shorter one is masked whole", in: "abcdefgh",
			env: map[string]string{"A_PASSWORD": "abcd", "B_PASSWORD": "abcdefgh"}, want: "***"},
		{name: "one-character secret only matches as a word", in: "pw 1 and 12345",
			env: map[string]string{"PGPASSWORD": "1"}, want: "pw *** and 12345"},
		{name: "short secret with symbols", in: `password authentication failed for "a!"`,
			env: map[string]string{"PGPASSWORD": "a!"}, gone: []string{"a!"}},
		{name: "short secret at line edges", in: "x\nab\ny",
			env: map[string]string{"PGPASSWORD": "ab"}, want: "x\n***\ny"},
		{name: "short secret inside a word is left alone", in: "table abc",
			env: map[string]string{"PGPASSWORD": "ab"}, want: "table abc"},
		{name: "control chars and bad utf8", in: "a\x00b\x1b[31m\xffc", want: "a b [31m?c"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := Redact(tt.in, tt.env)
			for _, g := range tt.gone {
				if strings.Contains(got, g) {
					t.Errorf("Redact(%q) = %q, still contains %q", tt.in, got, g)
				}
			}
			if tt.want != "" && got != tt.want {
				t.Errorf("Redact(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestTailBufferKeepsLastBytes(t *testing.T) {
	t.Parallel()

	b := NewTailBuffer(5)
	_, _ = b.Write([]byte("abc"))
	_, _ = b.Write([]byte("defgh"))
	if got := b.String(); got != "defgh" {
		t.Errorf("tail = %q, want defgh", got)
	}
}

func TestTailBufferDropsPartialFirstLineAfterTruncation(t *testing.T) {
	t.Parallel()

	// The window cuts "hunter2hunter2" in half; the leftover fragment must not survive.
	b := NewTailBuffer(24)
	_, _ = b.Write([]byte("xx hunter2hunter2\nsecond line\nthird"))
	got := Redact(b.String(), map[string]string{"PGPASSWORD": "hunter2hunter2"})
	if strings.Contains(got, "ter2") || strings.Contains(got, "hunter") {
		t.Errorf("tail %q still holds part of the secret", got)
	}
	if !strings.Contains(got, "third") {
		t.Errorf("tail %q lost the newest output", got)
	}

	// Without truncation nothing is dropped.
	c := NewTailBuffer(100)
	_, _ = c.Write([]byte("partial first\nline"))
	if c.String() != "partial first\nline" {
		t.Errorf("untruncated tail changed: %q", c.String())
	}
}

func TestWithStderrDropsLinesThatEchoData(t *testing.T) {
	t.Parallel()

	raw := "ERROR:  duplicate key value violates unique constraint \"users_email_key\"\n" +
		"DETAIL:  Key (email)=(ana@example.com) already exists.\n" +
		"CONTEXT:  COPY users, line 3: \"3\tana@example.com\"\n" +
		"STATEMENT:  INSERT INTO users VALUES ('ana@example.com')\n" +
		"pg_restore: error: could not execute query\n"
	err := WithStderr(errors.New("exit status 1"), raw, nil)
	msg := err.Error()
	if strings.Contains(msg, "ana@example.com") {
		t.Errorf("row data reached the error: %s", msg)
	}
	if !strings.Contains(msg, "duplicate key value") || !strings.Contains(msg, "could not execute query") {
		t.Errorf("the useful lines were dropped: %s", msg)
	}
}
