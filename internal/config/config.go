// Package config loads and validates the bunker configuration file.
//
// The file never holds secrets: passwords come from an environment variable
// named by password_env, or from a passfile.
package config

// Config is the whole bunker configuration.
type Config struct {
	Databases     map[string]Database `mapstructure:"databases" json:"databases"`
	Storages      map[string]Storage  `mapstructure:"storages" json:"storages"`
	Defaults      Defaults            `mapstructure:"defaults" json:"defaults"`
	Encryption    Encryption          `mapstructure:"encryption" json:"encryption"`
	Signing       Signing             `mapstructure:"signing" json:"signing"`
	Retention     Retention           `mapstructure:"retention" json:"retention"`
	Schedules     []Schedule          `mapstructure:"schedules" json:"schedules"`
	Notifications Notifications       `mapstructure:"notifications" json:"notifications"`
	// LockDir holds the lock files that keep two bunker processes off one database.
	// Empty means the user's cache directory. It must be an absolute path on a local disk.
	LockDir string `mapstructure:"lock_dir" json:"lock_dir,omitempty"`
}

// DefaultFormat returns the dump format a database type uses when none is configured.
func DefaultFormat(dbType string) string {
	switch dbType {
	case "mysql", "mariadb":
		return "plain"
	case "mongodb":
		return "archive"
	}
	return "custom"
}

// FormatAllowed reports whether a database type can be dumped in format.
func FormatAllowed(dbType, format string) bool {
	switch dbType {
	case "mysql", "mariadb", "mongodb":
		return format == DefaultFormat(dbType)
	}
	return format == "custom" || format == "plain"
}

// Database describes one database to back up.
type Database struct {
	Type        string   `mapstructure:"type" json:"type"`
	Host        string   `mapstructure:"host" json:"host,omitempty"`
	Port        int      `mapstructure:"port" json:"port,omitempty"`
	Database    string   `mapstructure:"database" json:"database"`
	User        string   `mapstructure:"user" json:"user,omitempty"`
	PasswordEnv string   `mapstructure:"password_env" json:"password_env,omitempty"`
	Passfile    string   `mapstructure:"passfile" json:"passfile,omitempty"`
	Format      string   `mapstructure:"format" json:"format"`
	Executor    Executor `mapstructure:"executor" json:"executor"`
	// AuthDatabase is where a mongodb user is defined. Default "admin".
	AuthDatabase string `mapstructure:"auth_database" json:"auth_database,omitempty"`
}

// Executor says where dump and restore commands run.
type Executor struct {
	Type       string `mapstructure:"type" json:"type"`
	Container  string `mapstructure:"container" json:"container,omitempty"`
	Label      string `mapstructure:"label" json:"label,omitempty"`
	DockerHost string `mapstructure:"docker_host" json:"docker_host,omitempty"`
	PgBinDir   string `mapstructure:"pg_bin_dir" json:"pg_bin_dir,omitempty"`
	// Image is the repository docker-sidecar runs, without a tag: the
	// server's major version is the tag. Defaults to "postgres". Set it to
	// use a private mirror, such as registry.internal/postgres.
	Image string `mapstructure:"image" json:"image,omitempty"`
	// The rest are for kube-exec. Container and Label above also apply: the
	// container within the pod, and a pod label selector.
	Pod         string `mapstructure:"pod" json:"pod,omitempty"`
	Namespace   string `mapstructure:"namespace" json:"namespace,omitempty"`
	KubeContext string `mapstructure:"kube_context" json:"kube_context,omitempty"`
}

// Storage describes where backups are written.
type Storage struct {
	Type      string `mapstructure:"type" json:"type"`
	Path      string `mapstructure:"path" json:"path,omitempty"`
	Bucket    string `mapstructure:"bucket" json:"bucket,omitempty"`
	Container string `mapstructure:"container" json:"container,omitempty"`
	Account   string `mapstructure:"account" json:"account,omitempty"` // azure storage account name (not a secret)
	Region    string `mapstructure:"region" json:"region,omitempty"`
	Prefix    string `mapstructure:"prefix" json:"prefix,omitempty"`
	Endpoint  string `mapstructure:"endpoint" json:"endpoint,omitempty"`
	// The rest are for sftp. path above is then the folder on the server.
	Host         string `mapstructure:"host" json:"host,omitempty"`
	Port         int    `mapstructure:"port" json:"port,omitempty"`
	User         string `mapstructure:"user" json:"user,omitempty"`
	IdentityFile string `mapstructure:"identity_file" json:"identity_file,omitempty"`
	PasswordEnv  string `mapstructure:"password_env" json:"password_env,omitempty"`
	KnownHosts   string `mapstructure:"known_hosts" json:"known_hosts,omitempty"`
}

// Defaults are used when a command or schedule does not say otherwise.
type Defaults struct {
	Storage  string `mapstructure:"storage" json:"storage,omitempty"`
	Compress string `mapstructure:"compress" json:"compress"`
	Output   string `mapstructure:"output" json:"output,omitempty"`
}

// Encryption configures age encryption. Backup hosts need only recipients.
type Encryption struct {
	Enabled      bool     `mapstructure:"enabled" json:"enabled"`
	Recipients   []string `mapstructure:"recipients" json:"recipients"`
	IdentityFile string   `mapstructure:"identity_file" json:"identity_file,omitempty"`
}

// Signing configures Ed25519 manifest signing.
type Signing struct {
	Enabled        bool   `mapstructure:"enabled" json:"enabled"`
	PrivateKeyFile string `mapstructure:"private_key_file" json:"private_key_file,omitempty"`
	PublicKey      string `mapstructure:"public_key" json:"public_key,omitempty"`
}

// Retention is the policy applied by prune and the daemon.
type Retention struct {
	KeepLast   int    `mapstructure:"keep_last" json:"keep_last,omitempty"`
	KeepWithin string `mapstructure:"keep_within" json:"keep_within,omitempty"`
}

// Schedule is one cron job for `bunker daemon`.
type Schedule struct {
	Name     string `mapstructure:"name" json:"name"`
	Cron     string `mapstructure:"cron" json:"cron"`
	Timezone string `mapstructure:"timezone" json:"timezone,omitempty"`
	Database string `mapstructure:"database" json:"database"`
	Storage  string `mapstructure:"storage" json:"storage,omitempty"`
	Compress string `mapstructure:"compress" json:"compress,omitempty"`
}

// Notifications configures where results are reported.
type Notifications struct {
	Webhook Webhook `mapstructure:"webhook" json:"webhook"`
}

// Webhook is read from an environment variable, since URLs often hold tokens.
type Webhook struct {
	URLEnv string   `mapstructure:"url_env" json:"url_env,omitempty"`
	On     []string `mapstructure:"on" json:"on,omitempty"`
}
