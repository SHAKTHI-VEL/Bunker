package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/crypto"
	"github.com/YOUR_ORG/bunker/internal/database"
	"github.com/YOUR_ORG/bunker/internal/manifest"
	"github.com/YOUR_ORG/bunker/internal/notify"
	"github.com/YOUR_ORG/bunker/internal/output"
	"github.com/YOUR_ORG/bunker/internal/pipeline"
	"github.com/YOUR_ORG/bunker/internal/storage"
)

// backupResult is what `bunker backup` returns.
type backupResult struct {
	Database     string    `json:"database"`
	Storage      string    `json:"storage"`
	Key          string    `json:"key"`
	ManifestKey  string    `json:"manifest_key"`
	Format       string    `json:"format"`
	Compression  string    `json:"compression"`
	Encrypted    bool      `json:"encrypted"`
	Signed       bool      `json:"signed"`
	SizeBytes    int64     `json:"size_bytes"`
	RawSizeBytes int64     `json:"raw_size_bytes"`
	SHA256       string    `json:"sha256"`
	CreatedAt    time.Time `json:"created_at"`
	DurationMS   int64     `json:"duration_ms"`
}

func (r backupResult) Table() output.TableData {
	return output.TableData{
		Headers: []string{"DATABASE", "STORAGE", "KEY", "FORMAT", "COMPRESSION", "ENCRYPTED", "SIGNED", "SIZE", "RAW SIZE", "SHA256", "DURATION"},
		Rows: [][]string{{
			r.Database, r.Storage, r.Key, r.Format, r.Compression, yesNo(r.Encrypted), yesNo(r.Signed),
			output.HumanBytes(r.SizeBytes), output.HumanBytes(r.RawSizeBytes), r.SHA256,
			(time.Duration(r.DurationMS) * time.Millisecond).Round(time.Millisecond).String(),
		}},
	}
}

// Wide adds the manifest key and the creation time in UTC.
func (r backupResult) Wide() output.TableData {
	d := r.Table()
	d.Headers = append(d.Headers, "MANIFEST", "CREATED (UTC)")
	d.Rows[0] = append(d.Rows[0], r.ManifestKey, r.CreatedAt.UTC().Format(time.RFC3339))
	return d
}

type backupFlags struct {
	db, storage, compress, format string
	recipients                    []string
	holder                        string // who is running, for the "lock held" message; default "bunker backup"
	locked                        bool   // the caller already holds the database's lock (the daemon, around backup and prune)
}

func newBackupCmd(opts *rootOptions) *cobra.Command {
	var f backupFlags
	var notifyOn bool
	cmd := &cobra.Command{
		Use:   "backup",
		Short: "Back up one database to a storage",
		Long: "backup streams a dump through compression into the storage, then writes a manifest next to it.\n" +
			"The data object is written first and the manifest last, so a manifest never points at an\n" +
			"incomplete object; if the manifest cannot be written the data object is removed again.",
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := output.ParseFormat(opts.output, cmd.OutOrStdout())
			if err != nil {
				return &usageError{err: err}
			}
			cfg, err := opts.loadValidConfig()
			if err != nil {
				return err
			}
			var n notify.Notifier
			if notifyOn {
				if cfg.Notifications.Webhook.URLEnv == "" {
					return &usageError{err: errors.New("--notify needs notifications.webhook in the config (url_env names the environment variable that holds the webhook URL)")}
				}
				if n, err = newNotifier(cfg, opts.deps, opts.logger); err != nil {
					return err
				}
			}
			started := opts.deps.Now()
			res, err := runBackup(cmd.Context(), cfg, f, opts.deps, opts.logger)
			report(cmd.Context(), n, opts.deps, opts.logger, runOutcome{database: f.db, storage: f.storage, res: res, err: err, started: started})
			if err != nil {
				return err
			}
			return output.Render(cmd.OutOrStdout(), format, res)
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&f.db, "db", "", "database to back up (as named in the config)")
	fl.StringVar(&f.storage, "storage", "", "storage to write to (default: defaults.storage)")
	fl.StringVar(&f.compress, "compress", "", "compression: none, gzip or zstd (default: defaults.compress)")
	fl.StringVar(&f.format, "format", "", "dump format: custom or plain, for postgres (default: the database's format)")
	fl.BoolVar(&notifyOn, "notify", false, "report the result to notifications.webhook (for cron jobs; the daemon always reports)")
	fl.StringArrayVar(&f.recipients, "recipient", nil, "encrypt to this age or ssh public key (repeatable; replaces encryption.recipients)")
	return cmd
}

// loadValidConfig loads and validates the config, with a hint on failure.
func (o *rootOptions) loadValidConfig() (*config.Config, error) {
	cfg, path, err := o.loadConfig()
	if err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w\nfix the problems above, or run 'bunker config validate'", path, err)
	}
	return cfg, nil
}

func runBackup(ctx context.Context, cfg *config.Config, f backupFlags, d deps, log *slog.Logger) (*backupResult, error) {
	// With encryption on, a backup that cannot be encrypted is an error, never a
	// plaintext fallback.
	var (
		enc        pipeline.Encryptor
		recipients []string // as parsed, for the manifest
	)
	if cfg.Encryption.Enabled || len(f.recipients) > 0 {
		recipients = cfg.Encryption.Recipients
		if len(f.recipients) > 0 {
			recipients = f.recipients
		}
		e, err := crypto.NewEncryptor(recipients)
		if err != nil {
			return nil, &usageError{err: fmt.Errorf("encryption: %w", err)}
		}
		enc, recipients = e, e.Normalised
	}
	if enc == nil && len(cfg.Encryption.Recipients) > 0 {
		log.Warn("encryption.recipients are configured but encryption.enabled is false: this backup will be stored unencrypted")
	}
	// With signing on, a backup that cannot be signed is an error, never an unsigned backup.
	var signer *crypto.Signer
	if cfg.Signing.Enabled {
		if cfg.Signing.PrivateKeyFile == "" {
			return nil, &usageError{err: errors.New("signing is enabled but signing.private_key_file is not set: this machine can verify backups but not sign them; set the key file, or turn signing off for it")}
		}
		sg, err := crypto.LoadSigner(cfg.Signing.PrivateKeyFile)
		if err != nil {
			return nil, err
		}
		if want := cfg.Signing.PublicKey; want != "" && strings.TrimSpace(want) != sg.PublicKey() {
			return nil, fmt.Errorf("signing.public_key does not belong to signing.private_key_file (the key file's public key is %s): fix the config so restores verify what this machine signs", sg.PublicKey())
		}
		signer = sg
	}

	dbName, err := pick("db", f.db, "", cfg.Databases)
	if err != nil {
		return nil, err
	}
	stName, err := pick("storage", f.storage, cfg.Defaults.Storage, cfg.Storages)
	if err != nil {
		return nil, err
	}
	dbCfg := cfg.Databases[dbName]

	compName := f.compress
	if compName == "" {
		compName = cfg.Defaults.Compress
	}
	if compName == "" {
		compName = "none"
	}
	comp, err := d.Compressor(compName)
	if err != nil {
		return nil, &usageError{err: fmt.Errorf("--compress: %w", err)}
	}
	dumpFormat := f.format
	if dumpFormat == "" {
		dumpFormat = dbCfg.Format
	}
	if dumpFormat == "" {
		dumpFormat = config.DefaultFormat(dbCfg.Type)
	}
	if err := (database.BackupOptions{Format: dumpFormat}).Validate(); err != nil {
		return nil, &usageError{err: fmt.Errorf("--format: %w", err)}
	}
	if !config.FormatAllowed(dbCfg.Type, dumpFormat) {
		return nil, &usageError{err: fmt.Errorf("--format: %s backups use %q, not %q", dbCfg.Type, config.DefaultFormat(dbCfg.Type), dumpFormat)}
	}

	// One backup, restore or prune of a database at a time, across processes: a daemon, a
	// cron job and a manual run must not write the same keys or race on retention. Taken
	// after the cheap argument checks, so a usage error is never masked by exit 4, and held
	// until the manifest is written (the deferred release runs last).
	if !f.locked {
		holder := f.holder
		if holder == "" {
			holder = "bunker backup"
		}
		lk, err := acquireLock(cfg, dbLockName(dbName), holder)
		if err != nil {
			return nil, err
		}
		defer func() { _ = lk.Release() }()
	}

	ex, err := d.NewExecutor(dbCfg.Executor)
	if err != nil {
		return nil, fmt.Errorf("setting up the executor for %q: %w", dbName, err)
	}
	db, err := d.NewDatabase(dbName, dbCfg, ex)
	if err != nil {
		return nil, err
	}
	store, err := d.NewStorage(stName, cfg.Storages[stName])
	if err != nil {
		return nil, fmt.Errorf("setting up storage %q: %w", stName, err)
	}

	version, err := db.Version(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading the server version of %q (run 'bunker doctor --db %s' for a diagnosis): %w", dbName, dbName, err)
	}

	created := d.Now().UTC().Truncate(time.Millisecond)
	key, err := pipeline.ObjectKey(dbName, created, dumpFormat, comp, enc != nil)
	if err != nil {
		return nil, err
	}
	log.Info("backing up", "database", dbName, "storage", stName, "key", key, "format", dumpFormat, "compression", comp.Name(), "encrypted", enc != nil, "executor", ex.Describe())

	res, err := pipeline.Backup(ctx, pipeline.BackupParams{
		DB: db, DBOptions: database.BackupOptions{Format: dumpFormat}, Compressor: comp, Encryptor: enc, Store: store, Key: key,
	})
	if err != nil {
		// Some S3 servers answer a missing bucket with a bare "access denied": name the storage to check.
		return nil, fmt.Errorf("backing up %q to storage %q: %w", dbName, stName, err)
	}

	m := manifest.Manifest{
		Version:      manifest.Version,
		Tool:         "bunker " + Version,
		Database:     manifest.Database{Name: dbName, Type: dbCfg.Type, ServerVersion: version, DBName: dbCfg.Database},
		Executor:     ex.Describe(),
		CreatedAt:    created,
		DurationMS:   res.Duration.Milliseconds(),
		Format:       dumpFormat,
		Compression:  comp.Name(),
		ObjectKey:    key,
		SizeBytes:    res.Size,
		RawSizeBytes: res.RawSize,
		SHA256:       res.SHA256,
	}
	if enc != nil {
		m.Encryption = &manifest.Encryption{Type: "age", Recipients: recipients}
	}
	if signer != nil {
		msg, err := m.SigningBytes()
		if err != nil {
			cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			_ = store.Delete(cctx, key) // a backup without its manifest must not be left behind
			return nil, fmt.Errorf("signing the manifest failed, so the backup was removed again: %w", err)
		}
		m.Signature = signer.Sign(msg)
	}
	mkey := manifest.Key(key)
	// The data is complete and the manifest tiny: a Ctrl-C now must not throw
	// away a finished multi-GB backup, so the manifest write ignores cancellation.
	mctx, mcancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer mcancel()
	if err := putManifest(mctx, store, mkey, m); err != nil {
		// Every backup has a manifest: without one this object cannot be verified.
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if derr := store.Delete(cctx, key); derr != nil && !errors.Is(derr, storage.ErrNotFound) {
			return nil, fmt.Errorf("writing the manifest failed (%w) and the data object %q could not be removed (%w): delete it by hand", err, key, derr)
		}
		return nil, fmt.Errorf("writing the manifest failed, so the backup was removed again: %w", err)
	}
	return &backupResult{
		Database: dbName, Storage: stName, Key: key, ManifestKey: mkey, Format: dumpFormat, Compression: comp.Name(), Encrypted: enc != nil, Signed: signer != nil,
		SizeBytes: res.Size, RawSizeBytes: res.RawSize, SHA256: res.SHA256, CreatedAt: created, DurationMS: res.Duration.Milliseconds(),
	}, nil
}

func putManifest(ctx context.Context, store storage.Storage, key string, m manifest.Manifest) error {
	b, err := m.Marshal()
	if err != nil {
		return err
	}
	return store.Put(ctx, key, bytes.NewReader(b))
}
