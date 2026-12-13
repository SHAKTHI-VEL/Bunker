// Package output renders command results. Commands return structs and never
// print tables themselves. Only stdout data goes through here; logs go to stderr.
package output

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/jedib0t/go-pretty/v6/table"
	"go.yaml.in/yaml/v3"
)

// Format is an output format selected with -o/--output.
type Format string

// Supported formats.
const (
	Table Format = "table"
	Wide  Format = "wide"
	JSON  Format = "json"
	YAML  Format = "yaml"
	CSV   Format = "csv"
)

// ParseFormat validates s. An empty s means table when w is a terminal and
// json otherwise, so piping into jq or a script just works.
func ParseFormat(s string, w io.Writer) (Format, error) {
	switch f := Format(s); f {
	case Table, Wide, JSON, YAML, CSV:
		return f, nil
	case "":
		if isTerminal(w) {
			return Table, nil
		}
		return JSON, nil
	}
	return "", fmt.Errorf("invalid output format %q: use table, wide, json, yaml or csv", s)
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// Tabular is implemented by results that can be shown as rows and columns.
type Tabular interface {
	Table() TableData
}

// TableData is a header row plus string cells.
type TableData struct {
	Headers []string
	Rows    [][]string
}

// Wider is implemented by results that have extra columns for -o wide. Results
// without it show their normal table.
type Wider interface {
	Wide() TableData
}

// Render writes v to w in format f. JSON and YAML encode v with its json tags,
// so both carry the same field names, raw byte counts and RFC 3339 UTC times.
// Table, wide and CSV need v to implement Tabular. The output is built in
// memory and written once, so a failure never leaves half a document on stdout.
func Render(w io.Writer, f Format, v any) error {
	var buf bytes.Buffer
	var err error
	switch f {
	case JSON:
		err = encodeJSON(&buf, v)
	case YAML:
		err = encodeYAML(&buf, v)
	case Table, Wide, CSV:
		t, ok := v.(Tabular)
		if !ok {
			return fmt.Errorf("output format %q is not available for this command: use -o json or -o yaml", f)
		}
		d := t.Table()
		if wd, ok := v.(Wider); ok && f == Wide {
			d = wd.Wide()
		}
		if f == CSV {
			err = encodeCSV(&buf, d)
		} else {
			encodeTable(&buf, d)
		}
	default:
		return fmt.Errorf("invalid output format %q: use table, wide, json, yaml or csv", f)
	}
	if err != nil {
		return err
	}
	if _, err := w.Write(buf.Bytes()); err != nil {
		return fmt.Errorf("writing output: %w", err)
	}
	return nil
}

func encodeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("rendering json: %w", err)
	}
	return nil
}

// encodeYAML renders v as YAML with the same shape and key order as its JSON:
// the JSON is parsed as a YAML node (JSON is valid YAML) and the flow styling
// is dropped.
func encodeYAML(w io.Writer, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("rendering yaml: %w", err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("rendering yaml: %w", err)
	}
	unflow(&doc)
	enc := yaml.NewEncoder(w)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return fmt.Errorf("rendering yaml: %w", err)
	}
	if err := enc.Close(); err != nil {
		return fmt.Errorf("rendering yaml: %w", err)
	}
	return nil
}

// unflow turns JSON's flow and quote styles into block style and leaves the
// quoting to the encoder, which quotes any string that would read back as
// another type (true, 123, null, a timestamp) or needs escaping.
func unflow(n *yaml.Node) {
	n.Style = 0
	for _, c := range n.Content {
		unflow(c)
	}
}

func encodeTable(w *bytes.Buffer, d TableData) {
	tw := table.NewWriter()
	tw.SetStyle(table.StyleLight) // no colour, so output is the same on and off a TTY
	header := make(table.Row, len(d.Headers))
	for i, h := range d.Headers {
		header[i] = Sanitize(h)
	}
	tw.AppendHeader(header)
	for _, r := range d.Rows {
		row := make(table.Row, len(r))
		for i, c := range r {
			row[i] = Sanitize(c)
		}
		tw.AppendRow(row)
	}
	w.WriteString(tw.Render())
	w.WriteByte('\n')
}

func encodeCSV(w *bytes.Buffer, d TableData) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(d.Headers); err != nil {
		return fmt.Errorf("rendering csv: %w", err)
	}
	if err := cw.WriteAll(d.Rows); err != nil {
		return fmt.Errorf("rendering csv: %w", err)
	}
	return nil
}

// Sanitize makes s safe to show in a terminal: control characters (including
// ESC, which starts terminal escape sequences, and the C1 range) become \xNN,
// and newlines and tabs become \n and \t, so a hostile name or a tool's error
// text cannot rewrite the screen or fake extra table rows.
func Sanitize(s string) string {
	clean := true
	for _, r := range s {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || (r >= 0x7f && r <= 0x9f):
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// HumanBytes formats n as a binary size such as "1.4 GiB" (table output only;
// JSON carries raw bytes).
func HumanBytes(n int64) string {
	if n < 0 {
		return "-" + HumanBytes(-n)
	}
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit && exp < 5; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
