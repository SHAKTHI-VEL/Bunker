package config

import (
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/robfig/cron/v3"

	"github.com/YOUR_ORG/bunker/internal/crypto"
)

var (
	nameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
	imageRe   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/-]*$`)
	envNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

	databaseTypes = []string{"postgres", "mysql", "mariadb", "mongodb"}
	executorTypes = []string{"local", "docker-exec", "docker-sidecar", "auto", "kube-exec"}
	storageTypes  = []string{"local", "s3", "azure", "gcs", "sftp"}
	dbFormats     = []string{"custom", "plain", "archive"}
	compressors   = []string{"none", "gzip", "zstd"}
	outputFormats = []string{"table", "wide", "json", "yaml", "csv"}
	notifyEvents  = []string{"failure", "success"}
)

// ValidationError lists every problem found in a config.
type ValidationError struct{ Problems []string }

func (e *ValidationError) Error() string {
	return "invalid config:\n  - " + strings.Join(e.Problems, "\n  - ")
}

type problems []string

func (p *problems) addf(format string, args ...any) {
	*p = append(*p, fmt.Sprintf(format, args...))
}

func oneOf(allowed []string) string { return strings.Join(allowed, ", ") }

// Validate checks the config and returns a *ValidationError listing every
// problem, or nil.
func (c *Config) Validate() error {
	var p problems

	for _, name := range slices.Sorted(maps.Keys(c.Databases)) {
		validateDatabase(&p, name, c.Databases[name])
	}
	for _, name := range slices.Sorted(maps.Keys(c.Storages)) {
		validateStorage(&p, name, c.Storages[name])
	}
	c.validateDefaults(&p)

	if c.Encryption.Enabled && len(c.Encryption.Recipients) == 0 {
		p.addf("encryption.recipients: at least one recipient is required when encryption is enabled")
	}
	for i, r := range c.Encryption.Recipients {
		if strings.TrimSpace(r) == "" {
			p.addf("encryption.recipients[%d]: must not be empty", i)
		}
	}
	if c.Signing.Enabled && c.Signing.PrivateKeyFile == "" && c.Signing.PublicKey == "" {
		p.addf("signing: set private_key_file (to sign backups) and/or public_key (to verify them) when signing is enabled")
	}
	if c.Signing.PublicKey != "" {
		if _, err := crypto.ParsePublicKey(c.Signing.PublicKey); err != nil {
			p.addf("signing.public_key: %v", err)
		}
	}
	if c.Retention.KeepLast < 0 {
		p.addf("retention.keep_last: must not be negative")
	}
	if _, err := c.Retention.KeepWithinDuration(); err != nil {
		p.addf("retention.keep_within: %v", err)
	}

	if c.LockDir != "" && !filepath.IsAbs(c.LockDir) {
		p.addf("lock_dir: %q must be an absolute path (a relative one depends on the working directory, so cron and your shell would use different locks)", c.LockDir)
	}

	c.validateSchedules(&p)
	validateWebhook(&p, c.Notifications.Webhook)

	if len(p) == 0 {
		return nil
	}
	return &ValidationError{Problems: p}
}

func validateDatabase(p *problems, name string, d Database) {
	at := "databases." + name
	if !nameRe.MatchString(name) {
		p.addf("%s: name must use lowercase letters, digits, '-' or '_' (it becomes part of object keys)", at)
	}
	if !slices.Contains(databaseTypes, d.Type) {
		p.addf("%s.type: %q is not supported (use one of: %s)", at, d.Type, oneOf(databaseTypes))
	}
	if d.Database == "" {
		p.addf("%s.database: required", at)
	}
	if d.Port < 1 || d.Port > 65535 {
		p.addf("%s.port: %d is out of range (1-65535)", at, d.Port)
	}
	switch {
	case !slices.Contains(dbFormats, d.Format):
		p.addf("%s.format: %q is not supported (use one of: %s)", at, d.Format, oneOf(dbFormats))
	case slices.Contains(databaseTypes, d.Type) && !FormatAllowed(d.Type, d.Format):
		p.addf("%s.format: %q is not a %s format: leave format out", at, d.Format, d.Type)
	}
	if d.AuthDatabase != "" && d.Type != "mongodb" {
		p.addf("%s.auth_database: applies only to mongodb", at)
	}
	if d.PasswordEnv != "" && d.Passfile != "" {
		p.addf("%s: set only one of password_env and passfile", at)
	}
	if d.PasswordEnv != "" && !envNameRe.MatchString(d.PasswordEnv) {
		p.addf("%s.password_env: must be the NAME of an environment variable, not a password", at)
	}
	switch d.Type {
	case "postgres":
		validatePostgres(p, at, d)
	case "mysql", "mariadb", "mongodb":
		validateOther(p, at, d)
	}
	validateExecutor(p, at+".executor", d.Executor)
}

// validateOther checks MySQL, MariaDB and MongoDB entries.
func validateOther(p *problems, at string, d Database) {
	if d.Type == "mongodb" {
		// mongosh, which asks for the version, can read neither.
		if d.Passfile != "" {
			p.addf("%s.passfile: not available for mongodb: use password_env", at)
		}
		if d.User != "" && d.PasswordEnv == "" {
			p.addf("%s.password_env: required with user", at)
		}
	}
	for _, f := range []struct{ name, value string }{{"database", d.Database}, {"user", d.User}, {"host", d.Host}} {
		if strings.HasPrefix(f.value, "-") || strings.ContainsAny(f.value, "\t\r\n\x00") {
			p.addf("%s.%s: %q must not start with '-' or hold control characters", at, f.name, f.value)
		}
	}
	if d.Passfile != "" && d.Executor.Type != "local" {
		p.addf("%s.passfile: a container cannot read a file on this host; use password_env with %s", at, d.Executor.Type)
	}
}

// validatePostgres checks values that become libpq settings. libpq treats a
// database name containing "=" or starting with a URI scheme as a whole
// connection string, which could redirect the connection, so such names are
// refused. bunker passes these values in PG* environment variables, never on
// the command line.
func validatePostgres(p *problems, at string, d Database) {
	if bad := unsafeConnValue(d.Database); bad != "" {
		p.addf("%s.database: %q %s", at, d.Database, bad)
	}
	if bad := unsafeConnValue(d.User); bad != "" {
		p.addf("%s.user: %q %s", at, d.User, bad)
	}
	if strings.HasPrefix(d.Host, "-") || strings.ContainsAny(d.Host, " \t\r\n=") {
		p.addf("%s.host: %q is not a valid host name, address or socket directory", at, d.Host)
	}
	if d.Passfile != "" && (d.Executor.Type == "docker-exec" || d.Executor.Type == "docker-sidecar" || d.Executor.Type == "kube-exec") {
		p.addf("%s.passfile: a container cannot read a file on this host; use password_env with %s", at, d.Executor.Type)
	}
}

func unsafeConnValue(v string) string {
	switch {
	case strings.HasPrefix(v, "-"):
		return "must not start with '-'"
	case strings.Contains(v, "="):
		return "must not contain '='"
	case strings.HasPrefix(v, "postgres://"), strings.HasPrefix(v, "postgresql://"):
		return "must be a name, not a connection URI"
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return "must not contain control characters"
		}
	}
	return ""
}

func validateExecutor(p *problems, at string, e Executor) {
	if !slices.Contains(executorTypes, e.Type) {
		p.addf("%s.type: %q is not supported (use one of: %s)", at, e.Type, oneOf(executorTypes))
		return
	}
	hasContainer, hasLabel := e.Container != "", e.Label != ""
	if e.Image != "" {
		switch {
		case e.Type != "docker-sidecar" && e.Type != "auto":
			p.addf("%s.image: only applies to the docker-sidecar executor (or auto, which falls back to it)", at)
		case !imageRe.MatchString(e.Image) || strings.Contains(e.Image, "@"):
			p.addf("%s.image: %q is not a valid image repository (give the name without a tag; the server version is the tag)", at, e.Image)
		case strings.LastIndex(e.Image, ":") > strings.LastIndex(e.Image, "/") && !strings.Contains(e.Image[strings.LastIndex(e.Image, ":")+1:], "/"):
			p.addf("%s.image: %q looks like it has a tag; give the repository only (the server version is the tag)", at, e.Image)
		}
	}
	if e.Type != "kube-exec" && (e.Pod != "" || e.Namespace != "" || e.KubeContext != "") {
		p.addf("%s: pod, namespace and kube_context only apply to the kube-exec executor", at)
	}
	switch e.Type {
	case "kube-exec":
		if (e.Pod != "") == hasLabel {
			p.addf("%s: set exactly one of pod or label for kube-exec", at)
		}
		if e.PgBinDir != "" || e.DockerHost != "" {
			p.addf("%s: pg_bin_dir and docker_host do not apply to kube-exec", at)
		}
	case "docker-exec", "docker-sidecar":
		if hasContainer == hasLabel {
			p.addf("%s: set exactly one of container or label for %s", at, e.Type)
		}
		if e.PgBinDir != "" {
			p.addf("%s.pg_bin_dir: only applies to the local and auto executors", at)
		}
	default:
		if hasContainer && hasLabel {
			p.addf("%s: set only one of container or label", at)
		}
	}
	if hasLabel && !strings.Contains(e.Label, "=") {
		p.addf("%s.label: %q must look like key=value", at, e.Label)
	}
}

func validateStorage(p *problems, name string, s Storage) {
	at := "storages." + name
	if !nameRe.MatchString(name) {
		p.addf("%s: name must use lowercase letters, digits, '-' or '_'", at)
	}
	if !slices.Contains(storageTypes, s.Type) {
		p.addf("%s.type: %q is not supported (use one of: %s)", at, s.Type, oneOf(storageTypes))
		return
	}
	if s.Type != "sftp" && (s.Host != "" || s.Port != 0 || s.User != "" || s.IdentityFile != "" || s.PasswordEnv != "" || s.KnownHosts != "") {
		p.addf("%s: host, port, user, identity_file, password_env and known_hosts apply only to sftp storage", at)
	}
	switch s.Type {
	case "sftp":
		if s.Host == "" || strings.HasPrefix(s.Host, "-") || strings.ContainsAny(s.Host, " /@\t\r\n") {
			p.addf("%s.host: required for sftp storage, a host name or address without user or path (got %q)", at, s.Host)
		}
		if s.Port < 1 || s.Port > 65535 {
			p.addf("%s.port: %d is not a port number", at, s.Port)
		}
		if s.User == "" {
			p.addf("%s.user: required for sftp storage", at)
		}
		if s.Path == "" {
			p.addf("%s.path: required for sftp storage (an existing folder on the server)", at)
		}
		if (s.IdentityFile == "") == (s.PasswordEnv == "") {
			p.addf("%s: set exactly one of identity_file or password_env", at)
		}
		if s.PasswordEnv != "" && !envNameRe.MatchString(s.PasswordEnv) {
			p.addf("%s.password_env: must be the NAME of an environment variable, not a password", at)
		}
		if strings.HasPrefix(s.Path, "~") {
			p.addf("%s.path: \"~\" is not expanded on the server: a relative path already starts in the login directory", at)
		}
		if s.Bucket != "" || s.Container != "" || s.Account != "" || s.Region != "" || s.Prefix != "" || s.Endpoint != "" {
			p.addf("%s: bucket, container, account, region, prefix and endpoint do not apply to sftp storage", at)
		}
	case "local":
		switch {
		case s.Path == "":
			p.addf("%s.path: required for local storage", at)
		case !filepath.IsAbs(s.Path):
			p.addf("%s.path: %q must be an absolute path (a relative one depends on the working directory, which differs between cron, systemd and your shell)", at, s.Path)
		}
		for _, f := range []struct{ name, value string }{{"bucket", s.Bucket}, {"container", s.Container}, {"account", s.Account}, {"region", s.Region}, {"prefix", s.Prefix}, {"endpoint", s.Endpoint}} {
			if f.value != "" {
				p.addf("%s.%s: does not apply to local storage (it is for s3, azure and gcs)", at, f.name)
			}
		}
	case "s3":
		if s.Bucket == "" {
			p.addf("%s.bucket: required for s3 storage", at)
		}
		validateEndpoint(p, at+".endpoint", s.Endpoint)
		if s.Bucket != "" && !bucketNameOK(s.Bucket) {
			p.addf("%s.bucket: %q is not a valid bucket name (no slashes, spaces, \"..\" or control characters)", at, s.Bucket)
		}
		if s.Path != "" {
			p.addf("%s.path: does not apply to s3 storage (use bucket and prefix)", at)
		}
		if s.Container != "" || s.Account != "" {
			p.addf("%s: container and account do not apply to s3 storage (they are for azure)", at)
		}
		if err := storagePrefixError(s.Prefix); err != nil {
			p.addf("%s.prefix: %v", at, err)
		}
	case "gcs":
		switch {
		case s.Bucket == "":
			p.addf("%s.bucket: required for gcs storage", at)
		case !gcsBucketOK(s.Bucket):
			p.addf("%s.bucket: %q is not a valid GCS bucket name (3-63 lowercase letters, digits, '-', '_' or '.', starting and ending with a letter or digit)", at, s.Bucket)
		}
		if msg := GCSEndpointError(s.Endpoint); msg != "" {
			p.addf("%s.endpoint: %s", at, msg)
		}
		if s.Path != "" || s.Container != "" || s.Account != "" || s.Region != "" {
			p.addf("%s: path, container, account and region do not apply to gcs storage (use bucket and prefix)", at)
		}
		if err := storagePrefixError(s.Prefix); err != nil {
			p.addf("%s.prefix: %v", at, err)
		}
	case "azure":
		switch {
		case s.Container == "":
			p.addf("%s.container: required for azure storage", at)
		case !azureContainerOK(s.Container):
			p.addf("%s.container: %q must be 3-63 lowercase letters, digits or single hyphens", at, s.Container)
		}
		if s.Account != "" && !azureAccountOK(s.Account) {
			p.addf("%s.account: %q must be 3-24 lowercase letters and digits", at, s.Account)
		}
		if msg := AzureEndpointError(s.Endpoint); msg != "" {
			p.addf("%s.endpoint: %s", at, msg)
		}
		if s.Bucket != "" || s.Path != "" || s.Region != "" {
			p.addf("%s: bucket, path and region do not apply to azure storage (use account, container and prefix)", at)
		}
		if err := storagePrefixError(s.Prefix); err != nil {
			p.addf("%s.prefix: %v", at, err)
		}
	}
}

// AzureEndpointError explains why an Azure endpoint is unusable, or returns "". An
// endpoint selects the Azurite emulator, which the Azure client only supports over
// plain http on the local machine; real Azure needs no endpoint (account is enough).
// The azure factory calls this too, so validation and run time cannot disagree.
func AzureEndpointError(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "must be an http URL for the Azurite emulator, such as http://127.0.0.1:10000"
	}
	if u.User != nil {
		return "must not contain credentials; use the standard Azure credential environment instead"
	}
	if u.Scheme != "http" {
		return "only the Azurite emulator uses an endpoint, and only over http (real Azure needs just account and container)"
	}
	switch u.Hostname() {
	case "localhost", "127.0.0.1", "::1":
	default:
		return "must point at the local machine (localhost or 127.0.0.1); real Azure needs just account and container"
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "must be just scheme, host and port (the account is added automatically)"
	}
	return ""
}

// gcsBucketOK checks Google's bucket rules (names with dots may be longer, up to
// 222 characters, in 63-character parts; names that look like an IP are refused).
func gcsBucketOK(b string) bool {
	if len(b) < 3 || len(b) > 222 || strings.Contains(b, "..") {
		return false
	}
	alnum := func(r byte) bool { return r >= 'a' && r <= 'z' || r >= '0' && r <= '9' }
	if !alnum(b[0]) || !alnum(b[len(b)-1]) {
		return false
	}
	for i := 0; i < len(b); i++ {
		if !alnum(b[i]) && b[i] != '-' && b[i] != '_' && b[i] != '.' {
			return false
		}
	}
	for _, part := range strings.Split(b, ".") {
		if len(part) > 63 {
			return false
		}
	}
	if _, err := netip.ParseAddr(b); err == nil {
		return false
	}
	return true
}

// GCSEndpointError explains why a GCS endpoint is unusable, or returns "". An
// endpoint selects an emulator (fake-gcs-server); real Google Cloud Storage needs
// none. The gcs factory calls this too, so validation and run time agree.
func GCSEndpointError(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "must be an http:// or https:// URL of a GCS emulator, such as http://127.0.0.1:4443"
	}
	if u.User != nil {
		return "must not contain credentials; use Application Default Credentials instead"
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "must be just scheme, host and port"
	}
	return ""
}

func azureContainerOK(c string) bool {
	if len(c) < 3 || len(c) > 63 || strings.HasPrefix(c, "-") || strings.HasSuffix(c, "-") || strings.Contains(c, "--") {
		return false
	}
	for _, r := range c {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	return true
}

func azureAccountOK(a string) bool {
	if len(a) < 3 || len(a) > 24 {
		return false
	}
	for _, r := range a {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

// bucketNameOK is deliberately looser than AWS's rules (S3-compatible stores differ)
// but keeps a name from addressing another bucket or path through a path-style URL.
func bucketNameOK(b string) bool {
	if len(b) < 1 || len(b) > 255 || strings.Contains(b, "..") {
		return false
	}
	for _, r := range b {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '.' && r != '_' {
			return false
		}
	}
	return true
}

// storagePrefixError checks a key prefix such as "bunker/prod/": relative, with no
// "." or ".." segments, empty segments or control characters.
func storagePrefixError(prefix string) error {
	trimmed := strings.Trim(strings.TrimSpace(prefix), "/")
	if trimmed == "" {
		return nil
	}
	if strings.HasPrefix(strings.TrimSpace(prefix), "//") || strings.Contains(trimmed, `\`) {
		return fmt.Errorf("%q must be a relative folder path with single forward slashes", prefix)
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%q must not contain empty, \".\" or \"..\" segments", prefix)
		}
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%q must not contain control characters", prefix)
		}
	}
	return nil
}

func validateEndpoint(p *problems, at, raw string) {
	if raw == "" {
		return
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		p.addf("%s: must be an http:// or https:// URL", at)
		return
	}
	if u.User != nil {
		p.addf("%s: must not contain credentials; use the standard cloud credential environment instead", at)
	}
	if u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		p.addf("%s: must not contain a query string or fragment", at)
	}
}

func (c *Config) validateDefaults(p *problems) {
	d := c.Defaults
	if d.Storage != "" {
		if _, ok := c.Storages[d.Storage]; !ok {
			p.addf("defaults.storage: %q is not defined under storages", d.Storage)
		}
	}
	if !slices.Contains(compressors, d.Compress) {
		p.addf("defaults.compress: %q is not supported (use one of: %s)", d.Compress, oneOf(compressors))
	}
	if d.Output != "" && !slices.Contains(outputFormats, d.Output) {
		p.addf("defaults.output: %q is not supported (use one of: %s)", d.Output, oneOf(outputFormats))
	}
}

func (c *Config) validateSchedules(p *problems) {
	seen := map[string]bool{}
	for i, s := range c.Schedules {
		at := fmt.Sprintf("schedules[%d]", i)
		if s.Name == "" {
			p.addf("%s.name: required", at)
		} else {
			at = fmt.Sprintf("schedules[%s]", s.Name)
			if !nameRe.MatchString(s.Name) {
				p.addf("%s: name must use lowercase letters, digits, '-' or '_'", at)
			}
			if seen[s.Name] {
				p.addf("%s: duplicate schedule name", at)
			}
			seen[s.Name] = true
		}
		if _, err := cron.ParseStandard(s.Cron); err != nil {
			p.addf("%s.cron: %q is not a valid 5-field cron expression: %v", at, s.Cron, err)
		}
		if tz := strings.TrimSpace(s.Cron); strings.HasPrefix(tz, "CRON_TZ=") || strings.HasPrefix(tz, "TZ=") {
			if s.Timezone != "" {
				p.addf("%s: set the timezone with timezone:, not both timezone: and a CRON_TZ=/TZ= prefix in cron", at)
			}
		}
		if s.Timezone != "" {
			if _, err := time.LoadLocation(s.Timezone); err != nil {
				p.addf("%s.timezone: unknown timezone %q (use an IANA name such as Asia/Kolkata)", at, s.Timezone)
			}
		}
		if _, ok := c.Databases[s.Database]; !ok {
			p.addf("%s.database: %q is not defined under databases", at, s.Database)
		}
		switch {
		case s.Storage != "":
			if _, ok := c.Storages[s.Storage]; !ok {
				p.addf("%s.storage: %q is not defined under storages", at, s.Storage)
			}
		case c.Defaults.Storage == "":
			p.addf("%s.storage: required when defaults.storage is not set", at)
		}
		if s.Compress != "" && !slices.Contains(compressors, s.Compress) {
			p.addf("%s.compress: %q is not supported (use one of: %s)", at, s.Compress, oneOf(compressors))
		}
	}
}

func validateWebhook(p *problems, w Webhook) {
	if w.URLEnv == "" {
		if len(w.On) > 0 {
			p.addf("notifications.webhook.on: set url_env to the environment variable holding the webhook URL")
		}
		return
	}
	if !envNameRe.MatchString(w.URLEnv) {
		p.addf("notifications.webhook.url_env: must be the NAME of an environment variable, not a URL")
	}
	for _, ev := range w.On {
		if !slices.Contains(notifyEvents, ev) {
			p.addf("notifications.webhook.on: %q is not supported (use one of: %s)", ev, oneOf(notifyEvents))
		}
	}
}
