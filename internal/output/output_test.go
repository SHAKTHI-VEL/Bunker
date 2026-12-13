package output

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

type rows struct {
	Name string `json:"name"`
}

func (r rows) Table() TableData {
	return TableData{Headers: []string{"NAME"}, Rows: [][]string{{r.Name}, {"with,comma"}}}
}

type plain struct{ A int }

func TestRender(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		format  Format
		value   any
		want    []string
		wantErr string
	}{
		{name: "json", format: JSON, value: rows{Name: "x"}, want: []string{`"name": "x"`}},
		{name: "json non-tabular", format: JSON, value: plain{A: 1}, want: []string{`"A": 1`}},
		{name: "table", format: Table, value: rows{Name: "x"}, want: []string{"NAME", "x"}},
		{name: "csv quotes", format: CSV, value: rows{Name: "x"}, want: []string{"NAME\n", "x\n", `"with,comma"`}},
		{name: "table needs tabular", format: Table, value: plain{}, wantErr: "-o json"},
		{name: "yaml", format: YAML, value: rows{Name: "x"}, want: []string{"name: x"}},
		{name: "wide falls back to the table", format: Wide, value: rows{Name: "x"}, want: []string{"NAME", "x"}},
		{name: "yaml non-tabular", format: YAML, value: plain{A: 1}, want: []string{"A: 1"}},
		{name: "wide needs tabular", format: Wide, value: plain{}, wantErr: "-o json"},
		{name: "unknown format", format: Format("xml"), value: rows{}, wantErr: "invalid output format"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			err := Render(&buf, tt.format, tt.value)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range tt.want {
				if !strings.Contains(buf.String(), w) {
					t.Errorf("output %q missing %q", buf.String(), w)
				}
			}
			if strings.Contains(buf.String(), "\x1b[") {
				t.Errorf("output must not contain colour codes: %q", buf.String())
			}
		})
	}
}

func TestParseFormat(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer // not a terminal
	if f, err := ParseFormat("", &buf); err != nil || f != JSON {
		t.Errorf("empty on non-tty = %v, %v, want json", f, err)
	}
	if f, err := ParseFormat("csv", &buf); err != nil || f != CSV {
		t.Errorf("csv = %v, %v", f, err)
	}
	if _, err := ParseFormat("xml", &buf); err == nil {
		t.Error("xml should be rejected")
	}
}

func TestHumanBytes(t *testing.T) {
	t.Parallel()

	for in, want := range map[int64]string{
		0: "0 B", 1023: "1023 B", 1024: "1.0 KiB", 1536: "1.5 KiB", 1 << 20: "1.0 MiB",
		1503238553: "1.4 GiB", 1 << 40: "1.0 TiB", 1 << 60: "1.0 EiB", -2048: "-2.0 KiB",
	} {
		if got := HumanBytes(in); got != want {
			t.Errorf("HumanBytes(%d) = %q, want %q", in, got, want)
		}
	}
}

type record struct {
	Key       string    `json:"key"`
	Note      string    `json:"note"`
	SizeBytes int64     `json:"size_bytes"`
	OK        bool      `json:"ok"`
	CreatedAt time.Time `json:"created_at"`
	Layers    []string  `json:"layers"`
	Empty     []string  `json:"empty"`
	Nested    struct {
		Name string `json:"name"`
		N    *int   `json:"n"`
	} `json:"nested"`
}

type recordList []record

func (l recordList) Table() TableData {
	d := TableData{Headers: []string{"KEY", "SIZE"}}
	for _, r := range l {
		d.Rows = append(d.Rows, []string{r.Key, HumanBytes(r.SizeBytes)})
	}
	return d
}

func (l recordList) Wide() TableData {
	d := l.Table()
	d.Headers = append(d.Headers, "NOTE")
	for i, r := range l {
		d.Rows[i] = append(d.Rows[i], r.Note)
	}
	return d
}

// Strings that YAML would read as another type, or that need escaping, must survive.
var trickyStrings = []string{
	"true", "false", "yes", "no", "on", "off", "null", "~", "123", "0x1f", "1e3", "1.5", ".inf", "-", "?",
	"2026-12-06T20:30:00Z", "2026-12-06", "12:30:45", "", " leading", "trailing ", "a: b", "# not a comment",
	"- item", "{brace}", "[bracket]", "*alias", "&anchor", "!tag", "%directive", "@at", "`tick`", "'single'", `"double"`,
	"multi\nline", "tab\there", "unicode: héllo ✓", "\u2028sep", "back\\slash", "plain text", "orders/2026-12-06T20-30-00.000Z.dump.zst",
	"=SUM(A1)", "<<", "y", "n", "NaN",
}

func TestYAMLRoundTripsEveryString(t *testing.T) {
	t.Parallel()

	for _, in := range trickyStrings {
		r := record{Key: in, Note: in, Layers: []string{in, "gzip"}}
		var buf bytes.Buffer
		if err := Render(&buf, YAML, r); err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		var back record
		if err := yaml.Unmarshal(buf.Bytes(), &back); err != nil {
			t.Fatalf("%q: output is not valid YAML: %v\n%s", in, err, buf.String())
		}
		if back.Key != in || back.Note != in || back.Layers[0] != in {
			t.Errorf("%q came back as key=%q note=%q layer=%q\n%s", in, back.Key, back.Note, back.Layers[0], buf.String())
		}
	}
}

func TestYAMLMatchesJSON(t *testing.T) {
	t.Parallel()

	n := 7
	r := record{
		Key: "orders/x.dump", Note: "true", SizeBytes: 1503238553, OK: true,
		CreatedAt: time.Date(2026, 12, 6, 19, 30, 0, 0, time.UTC),
		Layers:    []string{"zstd"}, Empty: []string{},
	}
	r.Nested.Name = "n"
	r.Nested.N = &n
	list := []record{r, {Key: "b"}}

	var jb, yb bytes.Buffer
	if err := Render(&jb, JSON, list); err != nil {
		t.Fatal(err)
	}
	if err := Render(&yb, YAML, list); err != nil {
		t.Fatal(err)
	}
	var fromJSON, fromYAML any
	if err := json.Unmarshal(jb.Bytes(), &fromJSON); err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(yb.Bytes(), &fromYAML); err != nil {
		t.Fatalf("%v\n%s", err, yb.String())
	}
	// Normalise numbers (yaml decodes ints as int) by going through JSON again.
	norm := func(v any) any {
		b, _ := json.Marshal(v)
		var out any
		_ = json.Unmarshal(b, &out)
		return out
	}
	if !reflect.DeepEqual(norm(fromJSON), norm(fromYAML)) {
		t.Errorf("yaml and json differ:\njson: %s\nyaml:\n%s", jb.String(), yb.String())
	}
	out := yb.String()
	if !strings.Contains(out, "size_bytes: 1503238553") || !strings.Contains(out, `created_at: "2026-12-06T19:30:00Z"`) {
		t.Errorf("raw bytes and RFC 3339 UTC are required in yaml:\n%s", out)
	}
	if strings.Index(out, "key:") > strings.Index(out, "size_bytes:") || strings.Index(out, "size_bytes:") > strings.Index(out, "created_at:") {
		t.Errorf("fields must keep their struct order:\n%s", out)
	}
	if !strings.Contains(out, "empty: []") || !strings.Contains(out, "n: 7") {
		t.Errorf("empty list and nested values:\n%s", out)
	}
	var empty bytes.Buffer
	if err := Render(&empty, YAML, recordList{}); err != nil || strings.TrimSpace(empty.String()) != "[]" {
		t.Errorf("empty list = %q, %v", empty.String(), err)
	}
}

func TestWide(t *testing.T) {
	t.Parallel()

	l := recordList{{Key: "a", Note: "extra", SizeBytes: 2048}}
	var normal, wide, csvOut bytes.Buffer
	_ = Render(&normal, Table, l)
	_ = Render(&wide, Wide, l)
	_ = Render(&csvOut, CSV, l)
	if strings.Contains(normal.String(), "NOTE") || !strings.Contains(wide.String(), "NOTE") || !strings.Contains(wide.String(), "extra") {
		t.Errorf("table:\n%s\nwide:\n%s", normal.String(), wide.String())
	}
	if strings.Contains(csvOut.String(), "NOTE") {
		t.Errorf("csv is the normal columns:\n%s", csvOut.String())
	}
}

func TestSanitize(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		"plain":               "plain",
		"héllo ✓":             "héllo ✓",
		"a\x1b[31mred\x1b[0m": `a\x1b[31mred\x1b[0m`,
		"two\nlines":          `two\nlines`,
		"tab\there":           `tab\there`,
		"bell\x07":            `bell\x07`,
		"c1\u009bcsi":         `c1\x9bcsi`,
		"del\x7f":             `del\x7f`,
	} {
		if got := Sanitize(in); got != want {
			t.Errorf("Sanitize(%q) = %q, want %q", in, got, want)
		}
	}
	var evil, benign bytes.Buffer
	_ = Render(&evil, Table, rows{Name: "evil\x1b]0;pwned\x07\nFAKE ROW"})
	_ = Render(&benign, Table, rows{Name: "benign"})
	if strings.ContainsAny(evil.String(), "\x1b\x07") || strings.Contains(evil.String(), "\nFAKE") {
		t.Errorf("control characters reached the terminal: %q", evil.String())
	}
	if strings.Count(evil.String(), "\n") != strings.Count(benign.String(), "\n") {
		t.Errorf("a newline in a cell added table lines:\n%s", evil.String())
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("pipe closed") }

type unmarshalable struct{ C chan int }

func TestRenderWritesNothingOnFailure(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	for _, f := range []Format{JSON, YAML} {
		if err := Render(&buf, f, unmarshalable{}); err == nil {
			t.Errorf("%s: want an error", f)
		}
	}
	if buf.Len() != 0 {
		t.Errorf("a failed render wrote %q", buf.String())
	}
	if err := Render(failingWriter{}, JSON, rows{}); err == nil || !strings.Contains(err.Error(), "pipe closed") {
		t.Errorf("write error = %v", err)
	}
}
