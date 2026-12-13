// Package executil holds the pieces every executor shares: bounded and
// redacted stderr for error messages, and small I/O guards. Keeping them in
// one place means secret redaction exists once.
package executil

import (
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"
)

const (
	// RawStderrBytes is how much stderr is captured before redaction.
	RawStderrBytes = 8 << 10
	// KeptStderrBytes is how much redacted stderr is kept in an error.
	KeptStderrBytes = 4 << 10
)

var (
	secretKeyRe = regexp.MustCompile(`(?i)pass|secret|token|key|cred|pwd`)
	dsnUserRe   = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://[^\s:/@]*):[^\s@/]*@`)
	passwordRe  = regexp.MustCompile(`(?i)\b(password|passwd|pwd)\s*=\s*('[^']*'|"[^"]*"|\S+)`)
)

// WithStderr appends a redacted, bounded stderr tail to err.
func WithStderr(err error, rawTail string, env map[string]string) error {
	tail := dropDataLines(Redact(rawTail, env))
	if len(tail) > KeptStderrBytes {
		tail = "..." + tail[len(tail)-KeptStderrBytes:]
	}
	if tail == "" {
		return err
	}
	return fmt.Errorf("%w; stderr: %s", err, tail)
}

// dataLinePrefixes start the lines in which PostgreSQL tools echo row values
// or SQL text ("DETAIL:  Key (email)=(a@b.com) already exists"). They must not
// travel into error messages, logs or notifications.
var dataLinePrefixes = []string{"DETAIL:", "CONTEXT:", "QUERY:", "STATEMENT:", "HINT:"}

func dropDataLines(s string) string {
	s = dropMySQLData(s)
	if !strings.Contains(s, ":") {
		return s
	}
	lines := strings.Split(s, "\n")
	kept := lines[:0]
	for _, l := range lines {
		t := strings.TrimSpace(l)
		// Tools prefix messages ("pg_restore: error: ..."), so also match after a "name: " prefix.
		drop := false
		for _, p := range dataLinePrefixes {
			if strings.HasPrefix(t, p) {
				drop = true
				break
			}
		}
		if !drop {
			kept = append(kept, l)
		}
	}
	return strings.Join(kept, "\n")
}

// mysqlValueRe matches where a MySQL error starts quoting a value or SQL text.
// The quote can run over several lines, so everything after it goes.
var mysqlValueRe = regexp.MustCompile(`(?s)\b(Duplicate entry|value:|near) '.*`)

// mongoKeyRe matches the document values in a MongoDB duplicate key error.
// The value can hold line breaks, so everything after it goes.
// shortcut: a value so large that the stderr window cuts off "dup key:" still
// shows its end; capture mongorestore's errors separately if that matters.
var mongoKeyRe = regexp.MustCompile(`(?s)dup key: \{.*`)

// dropMySQLData removes the failing statement the MySQL clients print between
// dashed lines, and the values their error messages quote.
func dropMySQLData(s string) string {
	const rule = "--------------"
	if i := strings.LastIndex(s, rule); i >= 0 {
		s = strings.TrimSpace(s[i+len(rule):])
	}
	return mongoKeyRe.ReplaceAllString(mysqlValueRe.ReplaceAllString(s, "$1 ***"), "dup key: ***")
}

// Redact removes secrets from command output before it goes into an error:
// values of secret-looking env entries, DSN userinfo and password= settings.
func Redact(s string, env map[string]string) string {
	s = strings.ToValidUTF8(s, "?")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\n' && r != '\t' || r == 0x7f {
			return ' '
		}
		return r
	}, s)

	long, short := secretValuesRe(env)
	if long != nil {
		s = long.ReplaceAllString(s, "***")
	}
	if short != nil {
		s = short.ReplaceAllString(s, "${1}***${2}")
	}
	s = dsnUserRe.ReplaceAllString(s, "${1}:***@")
	s = passwordRe.ReplaceAllString(s, "${1}=***")
	return strings.TrimSpace(s)
}

// shortSecret is the length below which a secret is masked only when it
// stands alone between non-word characters, so a one-character password does
// not shred the rest of the output.
const shortSecret = 4

// secretValuesRe returns two patterns that together match every
// secret-looking env value. Longer values come first so a secret that
// contains another is masked whole. The short pattern has two capture groups,
// the characters on either side, which the caller keeps.
func secretValuesRe(env map[string]string) (long, short *regexp.Regexp) {
	var values []string
	for k, v := range env {
		if v != "" && secretKeyRe.MatchString(k) {
			values = append(values, v)
		}
	}
	sort.Slice(values, func(i, j int) bool {
		if len(values[i]) != len(values[j]) {
			return len(values[i]) > len(values[j])
		}
		return values[i] < values[j]
	})
	var longParts, shortParts []string
	for _, v := range values {
		if len(v) < shortSecret {
			shortParts = append(shortParts, regexp.QuoteMeta(v))
		} else {
			longParts = append(longParts, regexp.QuoteMeta(v))
		}
	}
	if len(longParts) > 0 {
		long = regexp.MustCompile(strings.Join(longParts, "|"))
	}
	if len(shortParts) > 0 {
		short = regexp.MustCompile(`(^|\W)(?:` + strings.Join(shortParts, "|") + `)(\W|$)`)
	}
	return long, short
}

// TailBuffer keeps the last Max bytes written to it.
type TailBuffer struct {
	mu        sync.Mutex
	max       int
	buf       []byte
	truncated bool
}

// NewTailBuffer returns a buffer that keeps the last max bytes.
func NewTailBuffer(max int) *TailBuffer { return &TailBuffer{max: max} }

// Write implements io.Writer. It never fails.
func (t *TailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = append(t.buf[:0], t.buf[len(t.buf)-t.max:]...)
		t.truncated = true
	}
	return len(p), nil
}

// String returns the kept bytes. If older output was dropped, the first
// partial line is dropped too: a secret cut in half by the window would
// otherwise survive redaction as an unrecognisable fragment.
func (t *TailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := string(t.buf)
	if t.truncated {
		if i := strings.IndexByte(s, '\n'); i >= 0 {
			s = s[i+1:]
		}
	}
	return s
}

// GuardWriter reports the first write failure so the executor can kill the
// command: a command whose output cannot be delivered must not keep running.
type GuardWriter struct {
	W     io.Writer
	OnErr func(error)
}

// Write implements io.Writer.
func (g *GuardWriter) Write(p []byte) (int, error) {
	n, err := g.W.Write(p)
	if err != nil {
		g.OnErr(err)
	}
	return n, err
}

// ErrReader remembers a non-EOF read error, to tell a failing input from a
// failing destination.
type ErrReader struct {
	R   io.Reader
	Err error
}

// Read implements io.Reader.
func (e *ErrReader) Read(p []byte) (int, error) {
	n, err := e.R.Read(p)
	if err != nil && err != io.EOF { //nolint:errorlint // io.Reader contract: EOF is returned unwrapped
		e.Err = err
	}
	return n, err
}

// FirstError keeps the first error set. The zero value is ready to use.
type FirstError struct {
	mu  sync.Mutex
	err error
}

// Set records err unless one was already recorded.
func (f *FirstError) Set(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err == nil {
		f.err = err
	}
}

// Get returns the first recorded error, or nil.
func (f *FirstError) Get() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.err
}
