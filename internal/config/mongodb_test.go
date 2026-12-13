package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMySQLAndMongoDBEntries(t *testing.T) {
	t.Parallel()

	load := func(entry string) (*Config, error) {
		path := filepath.Join(t.TempDir(), "c.yaml")
		body := "databases:\n  a: " + entry + "\nstorages:\n  s: {type: local, path: /b}\n"
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(path)
		if err != nil {
			return nil, err
		}
		return c, c.Validate()
	}
	for typ, want := range map[string]struct {
		port   int
		format string
	}{"mysql": {3306, "plain"}, "mariadb": {3306, "plain"}, "mongodb": {27017, "archive"}} {
		c, err := load("{type: " + typ + ", database: x}")
		if err != nil {
			t.Fatalf("%s: %v", typ, err)
		}
		if d := c.Databases["a"]; d.Port != want.port || d.Format != want.format {
			t.Errorf("%s: port %d format %s", typ, d.Port, d.Format)
		}
	}
	for _, entry := range []string{
		`{type: mariadb, database: x, executor: {type: auto, container: c}}`,
		`{type: mongodb, database: x, executor: {type: docker-sidecar, container: c}}`,
		`{type: mysql, database: x, executor: {type: docker-sidecar, label: a=b}}`,
	} {
		if _, err := load(entry); err != nil {
			t.Errorf("%s: %v", entry, err)
		}
	}
	for entry, want := range map[string]string{
		`{type: mysql, database: x, format: custom}`:          "format",
		`{type: mongodb, database: x, format: plain}`:         "format",
		`{type: mongodb, database: x, user: u}`:               "password_env: required",
		`{type: mongodb, database: x, passfile: /p}`:          "passfile",
		`{type: postgres, database: x, auth_database: admin}`: "auth_database",
	} {
		if _, err := load(entry); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", entry, err, want)
		}
	}
}
