package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSFTPStorage(t *testing.T) {
	t.Parallel()

	load := func(t *testing.T, storage string) (*Config, error) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "config.yaml")
		body := "databases: {db: {type: postgres, database: d}}\nstorages: {s: " + storage + "}\n"
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return c, c.Validate()
	}

	c, err := load(t, `{type: sftp, host: h, user: u, path: backups, password_env: PW}`)
	if err != nil {
		t.Fatal(err)
	}
	s := c.Storages["s"]
	if s.Port != 22 || s.Path != "backups" || !strings.HasSuffix(s.KnownHosts, "known_hosts") || strings.HasPrefix(s.KnownHosts, "~") {
		t.Errorf("storage = %+v: want port 22, the server path untouched and known_hosts expanded", s)
	}

	for body, want := range map[string]string{
		`{type: sftp, user: u, path: /b, password_env: PW}`:                             "host",
		`{type: sftp, host: "a@h", user: u, path: /b, password_env: PW}`:                "host",
		`{type: sftp, host: h, path: /b, password_env: PW}`:                             "user",
		`{type: sftp, host: h, user: u, password_env: PW}`:                              "path",
		`{type: sftp, host: h, user: u, path: /b}`:                                      "exactly one",
		`{type: sftp, host: h, user: u, path: /b, password_env: PW, identity_file: /k}`: "exactly one",
		`{type: sftp, host: h, user: u, path: /b, password_env: PW, bucket: x}`:         "do not apply",
		`{type: sftp, host: h, port: 70000, user: u, path: /b, password_env: PW}`:       "port",
		`{type: sftp, host: h, user: u, path: "~/b", password_env: PW}`:                 "not expanded",
		`{type: sftp, host: h, user: u, path: /b, password_env: "S3cr3t!"}`:             "NAME of an environment",
		`{type: local, path: /b, host: h}`:                                              "apply only to sftp",
	} {
		if _, err := load(t, body); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", body, err, want)
		}
	}
}
