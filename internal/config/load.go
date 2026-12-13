package config

import (
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/viper"
)

const (
	envPrefix  = "BUNKER"
	envPathVar = "BUNKER_CONFIG"
)

// NotFoundError is returned when the config file does not exist.
type NotFoundError struct{ Path string }

func (e *NotFoundError) Error() string {
	return fmt.Sprintf("config file %s not found: copy config.example.yaml there or pass --config FILE", e.Path)
}

// ResolvePath picks the config file: the explicit flag value, then
// $BUNKER_CONFIG, then ~/.config/bunker/config.yaml.
func ResolvePath(flag string) (string, error) {
	if flag != "" {
		return expandHome(flag)
	}
	if p := os.Getenv(envPathVar); p != "" {
		return expandHome(p)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("finding home directory: %w (pass --config FILE)", err)
	}
	return filepath.Join(home, ".config", "bunker", "config.yaml"), nil
}

// Load reads the config file at path, applies BUNKER_* environment overrides
// and defaults, and expands "~" in file paths. It does not validate; call
// Validate for that.
//
// An environment variable overrides a key that is present in the file or has
// a default: BUNKER_STORAGES_S3_MAIN_BUCKET sets storages.s3-main.bucket.
// Unknown keys are an error, so secrets pasted into the file are caught.
func Load(path string) (*Config, error) {
	v := viper.New()
	v.SetConfigFile(path)
	v.SetConfigType("yaml")
	v.SetEnvPrefix(envPrefix)
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_", "-", "_"))
	v.AutomaticEnv()
	setDefaults(v)

	if err := v.ReadInConfig(); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, &NotFoundError{Path: path}
		}
		return nil, fmt.Errorf("reading config %s: %w", path, err)
	}

	var c Config
	if err := v.UnmarshalExact(&c); err != nil {
		msg := err.Error()
		if strings.Contains(msg, "invalid keys") && strings.Contains(msg, "password") {
			return nil, fmt.Errorf("parsing config %s: %w (passwords are not allowed in the file: use password_env or passfile)", path, err)
		}
		return nil, fmt.Errorf("parsing config %s: %w", path, err)
	}
	if err := c.applyDefaults(); err != nil {
		return nil, fmt.Errorf("loading config %s: %w", path, err)
	}
	return &c, nil
}

// setDefaults registers defaults. It also makes optional scalar keys known to
// viper, which is what lets environment variables override them.
func setDefaults(v *viper.Viper) {
	v.SetDefault("defaults.storage", "")
	v.SetDefault("defaults.compress", "zstd")
	v.SetDefault("defaults.output", "")
	v.SetDefault("encryption.enabled", false)
	v.SetDefault("encryption.recipients", []string{})
	v.SetDefault("encryption.identity_file", "")
	v.SetDefault("signing.enabled", false)
	v.SetDefault("signing.private_key_file", "")
	v.SetDefault("signing.public_key", "")
	v.SetDefault("retention.keep_last", 0)
	v.SetDefault("retention.keep_within", "")
}

func (c *Config) applyDefaults() error {
	var err error
	expand := func(p *string) {
		if err != nil || *p == "" {
			return
		}
		*p, err = expandHome(*p)
	}

	for name, d := range c.Databases {
		if d.Port == 0 {
			switch d.Type {
			case "mysql", "mariadb":
				d.Port = 3306
			case "mongodb":
				d.Port = 27017
			default:
				d.Port = 5432
			}
		}
		if d.Format == "" {
			d.Format = DefaultFormat(d.Type)
		}
		if d.Executor.Type == "" {
			d.Executor.Type = "local"
		}
		expand(&d.Passfile)
		expand(&d.Executor.PgBinDir)
		c.Databases[name] = d
	}
	for name, s := range c.Storages {
		if s.Type != "sftp" {
			expand(&s.Path) // an sftp path is on the server, where "~" is not our home
		} else {
			if s.Port == 0 {
				s.Port = 22
			}
			if s.KnownHosts == "" {
				s.KnownHosts = "~/.ssh/known_hosts"
			}
		}
		expand(&s.IdentityFile)
		expand(&s.KnownHosts)
		c.Storages[name] = s
	}
	expand(&c.Encryption.IdentityFile)
	expand(&c.Signing.PrivateKeyFile)
	if c.Notifications.Webhook.URLEnv != "" && len(c.Notifications.Webhook.On) == 0 {
		c.Notifications.Webhook.On = []string{"failure"}
	}
	return err
}

// expandHome replaces a leading "~" or "~/" with the user's home directory.
func expandHome(p string) (string, error) {
	if p != "~" && !strings.HasPrefix(p, "~/") {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("expanding %q: %w", p, err)
	}
	return filepath.Join(home, strings.TrimPrefix(p, "~")), nil
}

// Redacted returns a copy that is safe to print: credentials embedded in
// storage endpoint URLs are masked. Everything else in the config is already
// non-secret by design.
func (c *Config) Redacted() *Config {
	out := *c
	out.Storages = make(map[string]Storage, len(c.Storages))
	for name, s := range c.Storages {
		s.Endpoint = redactURL(s.Endpoint)
		out.Storages[name] = s
	}
	return &out
}

func redactURL(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "REDACTED"
	}
	if u.User != nil {
		u.User = url.UserPassword("REDACTED", "REDACTED")
	}
	return u.String()
}
