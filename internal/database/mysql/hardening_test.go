package mysql

import (
	"bufio"
	"io"
	"strings"
	"testing"

	"github.com/YOUR_ORG/bunker/internal/database"
)

func TestOneDatabase(t *testing.T) {
	t.Parallel()

	long := "INSERT INTO t VALUES ('" + strings.Repeat("x", 100) + "USE `prod`;');\n"
	for name, tc := range map[string]struct {
		dump string
		ok   bool
	}{
		"plain dump":       {"DROP TABLE t;\nSELECT *\n  FROM t\n  USE INDEX (a);\n" + long + "no newline", true},
		"use":              {"SELECT 1;\nUSE `prod`;\nDROP TABLE t;\n", false},
		"use in a comment": {"/* how to run:\nuse app;\n*/\n", true},
		"create database":  {"CREATE DATABASE /*!32312 IF NOT EXISTS*/ `prod`;\n", false},
		"drop database":    {"/*!40000 DROP DATABASE IF EXISTS `prod`*/;\n", false},
		"after a long one": {long + "USE `prod`;\n", false},
	} {
		// A buffer shorter than a line, and tiny reads.
		got, err := io.ReadAll(&oneByte{&oneDatabase{r: bufio.NewReaderSize(strings.NewReader(tc.dump), 64)}})
		switch {
		case tc.ok && (err != nil || string(got) != tc.dump):
			t.Errorf("%s: %q, %v", name, got, err)
		case !tc.ok && (err == nil || strings.Contains(string(got), "`prod`;\n") && !strings.Contains(tc.dump, long)):
			t.Errorf("%s: passed through %q, %v", name, got, err)
		}
	}
}

type oneByte struct{ r io.Reader }

func (o *oneByte) Read(p []byte) (int, error) { return o.r.Read(p[:min(len(p), 7)]) }

func TestSwitchCheckAcrossWrites(t *testing.T) {
	t.Parallel()
	for dump, want := range map[string]bool{"x\nUSE `a`;\ny\n": true, strings.Repeat("x", 2000) + "USE `a`;\n": false} {
		c := &switchCheck{}
		if _, err := io.Copy(c, &oneByte{strings.NewReader(dump)}); err != nil || c.found != want {
			t.Errorf("%.20q: found %v, %v", dump, c.found, err)
		}
	}
}

func TestMarkerMustBeTheLastLine(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]bool{
		"x\n-- Dump completed on 2026-01-01  1:00:00\n":  true,
		"x\n-- Dump completed\n\n":                       true,
		"INSERT INTO t VALUES ('-- Dump completed');\n":  false,
		"-- Dump completed\nINSERT INTO t VALUES (1);\n": false,
		"": false,
	} {
		if got := database.LastLineStarts([]byte(in), CompleteMarker); got != want {
			t.Errorf("%q = %v, want %v", in, got, want)
		}
	}
}
