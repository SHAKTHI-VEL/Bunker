package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const minimalYAML = `
databases:
  orders:
    type: postgres
    database: orders
    passfile: ~/.pgpass
    executor:
      type: local
storages:
  s3-main:
    type: s3
    bucket: from-file
defaults:
  storage: s3-main
`

func TestLoadDefaults(t *testing.T) {
	t.Parallel()

	cfg, err := Load(writeConfig(t, minimalYAML))
	if err != nil {
		t.Fatal(err)
	}
	d := cfg.Databases["orders"]
	if d.Port != 5432 || d.Format != "custom" {
		t.Errorf("database defaults = port %d format %q, want 5432 and custom", d.Port, d.Format)
	}
	if cfg.Defaults.Compress != "zstd" {
		t.Errorf("compress default = %q, want zstd", cfg.Defaults.Compress)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("minimal config should be valid: %v", err)
	}
}

func TestLoadEnvOverridesAndHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("BUNKER_STORAGES_S3_MAIN_BUCKET", "from-env")
	t.Setenv("BUNKER_DEFAULTS_COMPRESS", "gzip")
	t.Setenv("BUNKER_ENCRYPTION_ENABLED", "true")
	t.Setenv("BUNKER_ENCRYPTION_RECIPIENTS", "age1aaa,age1bbb")
	t.Setenv("BUNKER_RETENTION_KEEP_LAST", "3")

	cfg, err := Load(writeConfig(t, minimalYAML))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Storages["s3-main"].Bucket; got != "from-env" {
		t.Errorf("bucket = %q, want from-env", got)
	}
	if cfg.Defaults.Compress != "gzip" {
		t.Errorf("compress = %q, want gzip", cfg.Defaults.Compress)
	}
	if !cfg.Encryption.Enabled || len(cfg.Encryption.Recipients) != 2 {
		t.Errorf("encryption = %+v, want enabled with 2 recipients", cfg.Encryption)
	}
	if cfg.Retention.KeepLast != 3 {
		t.Errorf("keep_last = %d, want 3", cfg.Retention.KeepLast)
	}
	if want := filepath.Join(home, ".pgpass"); cfg.Databases["orders"].Passfile != want {
		t.Errorf("passfile = %q, want %q", cfg.Databases["orders"].Passfile, want)
	}
}

func TestLoadErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		body    string
		wantErr string
	}{
		{
			name:    "password in file",
			body:    "databases:\n  a:\n    type: postgres\n    database: a\n    password: hunter2\n",
			wantErr: "passwords are not allowed in the file",
		},
		{
			name:    "unknown key",
			body:    "databases: {}\nstorage: {path: /x}\n",
			wantErr: "invalid keys",
		},
		{
			name:    "bad yaml",
			body:    "databases: [unclosed\n",
			wantErr: "reading config",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := Load(writeConfig(t, tt.body))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
			}
			if strings.Contains(tt.body, "hunter2") && strings.Contains(err.Error(), "hunter2") {
				t.Errorf("error leaks the secret value: %v", err)
			}
		})
	}
}

func TestLoadNotFound(t *testing.T) {
	t.Parallel()

	_, err := Load(filepath.Join(t.TempDir(), "nope.yaml"))
	var nf *NotFoundError
	if !errors.As(err, &nf) {
		t.Fatalf("err = %v, want *NotFoundError", err)
	}
}

func TestLoadExampleConfig(t *testing.T) {
	t.Parallel()

	cfg, err := Load("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("config.example.yaml must stay valid: %v", err)
	}
}

func TestResolvePath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("BUNKER_CONFIG", "")

	got, err := ResolvePath("")
	if err != nil || got != filepath.Join(home, ".config", "bunker", "config.yaml") {
		t.Errorf("default = %q, %v", got, err)
	}
	t.Setenv("BUNKER_CONFIG", "/etc/bunker.yaml")
	if got, _ := ResolvePath(""); got != "/etc/bunker.yaml" {
		t.Errorf("env = %q, want /etc/bunker.yaml", got)
	}
	if got, _ := ResolvePath("~/x.yaml"); got != filepath.Join(home, "x.yaml") {
		t.Errorf("flag = %q, want it to win and expand ~", got)
	}
}

func TestRedacted(t *testing.T) {
	t.Parallel()

	cfg := &Config{Storages: map[string]Storage{
		"a": {Type: "s3", Endpoint: "https://key:secret@minio:9000"},
		"b": {Type: "s3", Endpoint: "https://minio:9000"},
	}}
	out := cfg.Redacted()
	if strings.Contains(out.Storages["a"].Endpoint, "secret") {
		t.Errorf("credentials not masked: %q", out.Storages["a"].Endpoint)
	}
	if out.Storages["b"].Endpoint != "https://minio:9000" {
		t.Errorf("plain endpoint changed: %q", out.Storages["b"].Endpoint)
	}
	if !strings.Contains(cfg.Storages["a"].Endpoint, "secret") {
		t.Error("Redacted must not mutate the original")
	}
}

func TestParseDuration(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in      string
		want    time.Duration
		wantErr bool
	}{
		{in: "36h", want: 36 * time.Hour},
		{in: "30d", want: 30 * 24 * time.Hour},
		{in: "2w", want: 14 * 24 * time.Hour},
		{in: "0d", wantErr: true},
		{in: "-1h", wantErr: true},
		{in: "soon", wantErr: true},
		{in: "xd", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			t.Parallel()
			got, err := ParseDuration(tt.in)
			if (err != nil) != tt.wantErr || got != tt.want {
				t.Errorf("ParseDuration(%q) = %v, %v", tt.in, got, err)
			}
		})
	}
}

func validConfig() *Config {
	return &Config{
		Databases: map[string]Database{"orders": {
			Type: "postgres", Database: "orders", Port: 5432, Format: "custom",
			Executor: Executor{Type: "docker-exec", Container: "pg"},
		}},
		Storages: map[string]Storage{"local": {Type: "local", Path: "/backups"}},
		Defaults: Defaults{Storage: "local", Compress: "zstd"},
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*Config)
		want   string // substring of a problem; empty means valid
	}{
		{name: "valid", mutate: func(*Config) {}},
		{name: "unknown db type", mutate: func(c *Config) { setDB(c, func(d *Database) { d.Type = "sqlite" }) }, want: "databases.orders.type"},
		{name: "missing dbname", mutate: func(c *Config) { setDB(c, func(d *Database) { d.Database = "" }) }, want: "databases.orders.database: required"},
		{name: "bad format", mutate: func(c *Config) { setDB(c, func(d *Database) { d.Format = "tar" }) }, want: "databases.orders.format"},
		{name: "bad port", mutate: func(c *Config) { setDB(c, func(d *Database) { d.Port = 70000 }) }, want: "databases.orders.port"},
		{name: "database name that libpq would parse as a connection string", mutate: func(c *Config) {
			setDB(c, func(d *Database) { d.Database = "x host=evil.example" })
		}, want: "must not contain '='"},
		{name: "database name is a URI", mutate: func(c *Config) {
			setDB(c, func(d *Database) { d.Database = "postgresql://evil/x" })
		}, want: "not a connection URI"},
		{name: "database name looks like a flag", mutate: func(c *Config) {
			setDB(c, func(d *Database) { d.Database = "--help" })
		}, want: "must not start with '-'"},
		{name: "user with a newline", mutate: func(c *Config) {
			setDB(c, func(d *Database) { d.User = "bob\nPGOPTIONS" })
		}, want: "control characters"},
		{name: "host that looks like a flag", mutate: func(c *Config) {
			setDB(c, func(d *Database) { d.Host = "-oProxyCommand=x" })
		}, want: "not a valid host"},
		{name: "passfile with a container executor", mutate: func(c *Config) {
			setDB(c, func(d *Database) {
				d.Passfile = "/home/me/.pgpass"
				d.Executor = Executor{Type: "docker-exec", Container: "pg"}
			})
		}, want: "cannot read a file on this host"},
		{name: "passfile with a local executor", mutate: func(c *Config) {
			setDB(c, func(d *Database) {
				d.Passfile = "/home/me/.pgpass"
				d.Executor = Executor{Type: "local"}
			})
		}},
		{name: "password and passfile", mutate: func(c *Config) {
			setDB(c, func(d *Database) { d.PasswordEnv = "PW"; d.Passfile = "/p" })
		}, want: "only one of password_env and passfile"},
		{name: "password pasted into password_env", mutate: func(c *Config) {
			setDB(c, func(d *Database) { d.PasswordEnv = "s3cret pass!" })
		}, want: "NAME of an environment variable"},
		{name: "unsafe db name", mutate: func(c *Config) {
			c.Databases["../evil"] = c.Databases["orders"]
		}, want: "databases.../evil"},
		{name: "unknown executor", mutate: func(c *Config) { setDB(c, func(d *Database) { d.Executor.Type = "ssh" }) }, want: "executor.type"},
		{name: "docker-exec without target", mutate: func(c *Config) { setDB(c, func(d *Database) { d.Executor.Container = "" }) }, want: "exactly one of container or label"},
		{name: "docker-exec with both", mutate: func(c *Config) { setDB(c, func(d *Database) { d.Executor.Label = "a=b" }) }, want: "exactly one of container or label"},
		{name: "docker-sidecar without target", mutate: func(c *Config) {
			setDB(c, func(d *Database) { d.Executor = Executor{Type: "docker-sidecar"} })
		}, want: "exactly one of container or label"},
		{name: "bad label", mutate: func(c *Config) {
			setDB(c, func(d *Database) { d.Executor = Executor{Type: "docker-exec", Label: "nolabel"} })
		}, want: "key=value"},
		{name: "pg_bin_dir with docker", mutate: func(c *Config) { setDB(c, func(d *Database) { d.Executor.PgBinDir = "/x" }) }, want: "pg_bin_dir"},
		{name: "sidecar image ok", mutate: func(c *Config) {
			setDB(c, func(d *Database) {
				d.Executor = Executor{Type: "docker-sidecar", Container: "pg", Image: "registry.internal:5000/team/postgres"}
			})
		}},
		{name: "sidecar image with tag", mutate: func(c *Config) {
			setDB(c, func(d *Database) {
				d.Executor = Executor{Type: "docker-sidecar", Container: "pg", Image: "postgres:16"}
			})
		}, want: "looks like it has a tag"},
		{name: "sidecar image digest", mutate: func(c *Config) {
			setDB(c, func(d *Database) {
				d.Executor = Executor{Type: "docker-sidecar", Container: "pg", Image: "postgres@sha256:abc"}
			})
		}, want: "not a valid image repository"},
		{name: "sidecar image with a flag-like name", mutate: func(c *Config) {
			setDB(c, func(d *Database) {
				d.Executor = Executor{Type: "docker-sidecar", Container: "pg", Image: "--privileged"}
			})
		}, want: "not a valid image repository"},
		{name: "sidecar image with auto", mutate: func(c *Config) {
			setDB(c, func(d *Database) {
				d.Executor = Executor{Type: "auto", Container: "pg", Image: "registry.internal/postgres"}
			})
		}},
		{name: "image on another executor", mutate: func(c *Config) { setDB(c, func(d *Database) { d.Executor.Image = "postgres" }) }, want: "only applies to the docker-sidecar"},
		{name: "local executor ok", mutate: func(c *Config) { setDB(c, func(d *Database) { d.Executor = Executor{Type: "local"} }) }},
		{name: "local storage without path", mutate: func(c *Config) { c.Storages["local"] = Storage{Type: "local"} }, want: "storages.local.path"},
		{name: "s3 without bucket", mutate: func(c *Config) { c.Storages["local"] = Storage{Type: "s3"} }, want: "storages.local.bucket"},
		{name: "s3 endpoint with credentials", mutate: func(c *Config) {
			c.Storages["local"] = Storage{Type: "s3", Bucket: "b", Endpoint: "https://k:s@minio:9000"}
		}, want: "must not contain credentials"},
		{name: "s3 endpoint not a url", mutate: func(c *Config) {
			c.Storages["local"] = Storage{Type: "s3", Bucket: "b", Endpoint: "minio:9000"}
		}, want: "http:// or https://"},
		{name: "s3 bucket with a slash", mutate: func(c *Config) { c.Storages["local"] = Storage{Type: "s3", Bucket: "a/../b"} }, want: "not a valid bucket name"},
		{name: "s3 endpoint with a query", mutate: func(c *Config) {
			c.Storages["local"] = Storage{Type: "s3", Bucket: "b", Endpoint: "https://minio:9000/?x=1"}
		}, want: "query string"},
		{name: "azure ok", mutate: func(c *Config) {
			c.Storages["local"] = Storage{Type: "azure", Container: "backups", Account: "acct1", Prefix: "bunker/"}
		}},
		{name: "azure https endpoint", mutate: func(c *Config) {
			c.Storages["local"] = Storage{Type: "azure", Container: "backups", Endpoint: "https://x.blob.core.windows.net"}
		}, want: "only the Azurite emulator"},
		{name: "azure remote endpoint", mutate: func(c *Config) {
			c.Storages["local"] = Storage{Type: "azure", Container: "backups", Endpoint: "http://azurite:10000"}
		}, want: "local machine"},
		{name: "azure emulator endpoint ok", mutate: func(c *Config) {
			c.Storages["local"] = Storage{Type: "azure", Container: "backups", Endpoint: "http://127.0.0.1:10000"}
		}},
		{name: "gcs ok", mutate: func(c *Config) { c.Storages["local"] = Storage{Type: "gcs", Bucket: "my-backups", Prefix: "bunker/"} }},
		{name: "gcs emulator ok", mutate: func(c *Config) {
			c.Storages["local"] = Storage{Type: "gcs", Bucket: "bkt", Endpoint: "http://fake-gcs:4443"}
		}},
		{name: "gcs without bucket", mutate: func(c *Config) { c.Storages["local"] = Storage{Type: "gcs"} }, want: "storages.local.bucket"},
		{name: "gcs bad bucket", mutate: func(c *Config) { c.Storages["local"] = Storage{Type: "gcs", Bucket: "a/b"} }, want: "not a valid GCS bucket name"},
		{name: "gcs uppercase bucket", mutate: func(c *Config) { c.Storages["local"] = Storage{Type: "gcs", Bucket: "MyBucket"} }, want: "not a valid GCS bucket name"},
		{name: "gcs ip-like bucket", mutate: func(c *Config) { c.Storages["local"] = Storage{Type: "gcs", Bucket: "192.168.5.4"} }, want: "not a valid GCS bucket name"},
		{name: "gcs short bucket", mutate: func(c *Config) { c.Storages["local"] = Storage{Type: "gcs", Bucket: "ab"} }, want: "not a valid GCS bucket name"},
		{name: "gcs with a region", mutate: func(c *Config) { c.Storages["local"] = Storage{Type: "gcs", Bucket: "bkt", Region: "eu"} }, want: "do not apply to gcs"},
		{name: "gcs endpoint with credentials", mutate: func(c *Config) {
			c.Storages["local"] = Storage{Type: "gcs", Bucket: "b", Endpoint: "http://u:p@h:4443"}
		}, want: "credentials"},
		{name: "gcs bad prefix", mutate: func(c *Config) { c.Storages["local"] = Storage{Type: "gcs", Bucket: "bkt", Prefix: "a/../b"} }, want: "storages.local.prefix"},
		{name: "azure without container", mutate: func(c *Config) { c.Storages["local"] = Storage{Type: "azure"} }, want: "storages.local.container"},
		{name: "azure bad container", mutate: func(c *Config) { c.Storages["local"] = Storage{Type: "azure", Container: "Bad_Name"} }, want: "3-63 lowercase"},
		{name: "azure bad account", mutate: func(c *Config) { c.Storages["local"] = Storage{Type: "azure", Container: "backups", Account: "A/B"} }, want: "storages.local.account"},
		{name: "azure with a bucket", mutate: func(c *Config) {
			c.Storages["local"] = Storage{Type: "azure", Container: "backups", Bucket: "x"}
		}, want: "do not apply to azure"},
		{name: "azure bad prefix", mutate: func(c *Config) {
			c.Storages["local"] = Storage{Type: "azure", Container: "backups", Prefix: "../x"}
		}, want: "storages.local.prefix"},
		{name: "s3 with an account", mutate: func(c *Config) { c.Storages["local"] = Storage{Type: "s3", Bucket: "b", Account: "acct1"} }, want: "do not apply to s3"},
		{name: "timezone and a CRON_TZ prefix", mutate: func(c *Config) {
			c.Schedules = []Schedule{{Name: "n", Cron: "CRON_TZ=UTC 0 3 * * *", Timezone: "Asia/Kolkata", Database: "orders"}}
		}, want: "not both timezone"},
		{name: "unknown storage type", mutate: func(c *Config) { c.Storages["local"] = Storage{Type: "ftp"} }, want: "storages.local.type"},
		{name: "default storage missing", mutate: func(c *Config) { c.Defaults.Storage = "nope" }, want: "defaults.storage"},
		{name: "bad compress", mutate: func(c *Config) { c.Defaults.Compress = "lz4" }, want: "defaults.compress"},
		{name: "bad output", mutate: func(c *Config) { c.Defaults.Output = "xml" }, want: "defaults.output"},
		{name: "encryption without recipients", mutate: func(c *Config) { c.Encryption.Enabled = true }, want: "encryption.recipients"},
		{name: "blank recipient", mutate: func(c *Config) { c.Encryption.Recipients = []string{" "} }, want: "encryption.recipients[0]"},
		{name: "signing without keys", mutate: func(c *Config) { c.Signing.Enabled = true }, want: "signing:"},
		{name: "negative keep_last", mutate: func(c *Config) { c.Retention.KeepLast = -1 }, want: "retention.keep_last"},
		{name: "bad keep_within", mutate: func(c *Config) { c.Retention.KeepWithin = "forever" }, want: "retention.keep_within"},
		{name: "good schedule", mutate: func(c *Config) {
			c.Schedules = []Schedule{{Name: "nightly", Cron: "0 2 * * *", Timezone: "Asia/Kolkata", Database: "orders"}}
		}},
		{name: "bad cron", mutate: func(c *Config) {
			c.Schedules = []Schedule{{Name: "n", Cron: "every day", Database: "orders"}}
		}, want: "schedules[n].cron"},
		{name: "bad timezone", mutate: func(c *Config) {
			c.Schedules = []Schedule{{Name: "n", Cron: "0 2 * * *", Timezone: "Mars/Base", Database: "orders"}}
		}, want: "schedules[n].timezone"},
		{name: "schedule unknown database", mutate: func(c *Config) {
			c.Schedules = []Schedule{{Name: "n", Cron: "0 2 * * *", Database: "ghost"}}
		}, want: "schedules[n].database"},
		{name: "schedule unknown storage", mutate: func(c *Config) {
			c.Schedules = []Schedule{{Name: "n", Cron: "0 2 * * *", Database: "orders", Storage: "ghost"}}
		}, want: "schedules[n].storage"},
		{name: "schedule needs a storage", mutate: func(c *Config) {
			c.Defaults.Storage = ""
			c.Schedules = []Schedule{{Name: "n", Cron: "0 2 * * *", Database: "orders"}}
		}, want: "schedules[n].storage: required"},
		{name: "duplicate schedule", mutate: func(c *Config) {
			s := Schedule{Name: "n", Cron: "0 2 * * *", Database: "orders"}
			c.Schedules = []Schedule{s, s}
		}, want: "duplicate schedule name"},
		{name: "webhook url pasted", mutate: func(c *Config) {
			c.Notifications.Webhook = Webhook{URLEnv: "https://hooks.example/x?token=1"}
		}, want: "NAME of an environment variable"},
		{name: "bad webhook event", mutate: func(c *Config) {
			c.Notifications.Webhook = Webhook{URLEnv: "HOOK", On: []string{"always"}}
		}, want: "notifications.webhook.on"},
		{name: "webhook events without url", mutate: func(c *Config) {
			c.Notifications.Webhook = Webhook{On: []string{"failure"}}
		}, want: "set url_env"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := validConfig()
			tt.mutate(cfg)
			err := cfg.Validate()
			if tt.want == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("err = %v, want *ValidationError containing %q", err, tt.want)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestValidateReportsEveryProblem(t *testing.T) {
	t.Parallel()

	cfg := validConfig()
	cfg.Defaults.Compress = "lz4"
	cfg.Retention.KeepLast = -1
	var ve *ValidationError
	if err := cfg.Validate(); !errors.As(err, &ve) || len(ve.Problems) != 2 {
		t.Fatalf("err = %v, want 2 problems", err)
	}
}

func setDB(c *Config, f func(*Database)) {
	d := c.Databases["orders"]
	f(&d)
	c.Databases["orders"] = d
}

func TestLocalStorageValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		st   Storage
		want string
	}{
		{name: "absolute path", st: Storage{Type: "local", Path: "/mnt/backups"}},
		{name: "relative path", st: Storage{Type: "local", Path: "backups"}, want: "must be an absolute path"},
		{name: "dot path", st: Storage{Type: "local", Path: "./backups"}, want: "must be an absolute path"},
		{name: "cloud setting on local", st: Storage{Type: "local", Path: "/b", Bucket: "x"}, want: "does not apply to local storage"},
		{name: "endpoint on local", st: Storage{Type: "local", Path: "/b", Endpoint: "https://x"}, want: "does not apply to local storage"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var p problems
			validateStorage(&p, "nfs", tt.st)
			got := strings.Join(p, "\n")
			if tt.want == "" && got != "" || tt.want != "" && !strings.Contains(got, tt.want) {
				t.Errorf("problems = %q, want %q", got, tt.want)
			}
		})
	}
}
