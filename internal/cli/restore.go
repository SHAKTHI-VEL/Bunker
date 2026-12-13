package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/crypto"
	"github.com/YOUR_ORG/bunker/internal/database"
	"github.com/YOUR_ORG/bunker/internal/manifest"
	"github.com/YOUR_ORG/bunker/internal/output"
	"github.com/YOUR_ORG/bunker/internal/pipeline"
	"github.com/YOUR_ORG/bunker/internal/storage"
)

// restoreResult is what `bunker restore` returns.
type restoreResult struct {
	Database   string   `json:"database"`
	TargetDB   string   `json:"target_db,omitempty"`
	Source     string   `json:"source"`
	Format     string   `json:"format"`
	Layers     []string `json:"layers"`
	Verified   bool     `json:"verified"`
	DurationMS int64    `json:"duration_ms"`
}

func (r restoreResult) Table() output.TableData {
	return output.TableData{
		Headers: []string{"DATABASE", "TARGET DB", "SOURCE", "FORMAT", "LAYERS", "VERIFIED", "DURATION"},
		Rows: [][]string{{
			r.Database, r.TargetDB, r.Source, r.Format, strings.Join(r.Layers, ","), fmt.Sprint(r.Verified),
			(time.Duration(r.DurationMS) * time.Millisecond).Round(time.Millisecond).String(),
		}},
	}
}

type restoreFlags struct {
	db, storage, key, file, sha256    string
	targetDB                          string
	clean, create, insecureSkipVerify bool
	allowDatabaseMismatch             bool
	jobs                              int
	identity                          string
}

func newRestoreCmd(opts *rootOptions) *cobra.Command {
	var f restoreFlags
	cmd := &cobra.Command{
		Use:   "restore",
		Short: "Restore a backup into a database",
		Long: "restore verifies the backup's sha256 against its manifest before it touches the database, then\n" +
			"peels compression by magic bytes and restores. Use --storage and --key for a stored backup, or\n" +
			"--file for a local copy (with --sha256, or a <file>.manifest.json next to it).\n" +
			"--db is always required: bunker never picks the database to overwrite for you.\n\n" +
			"The checksum comes from an unsigned manifest stored next to the backup. It protects against\n" +
			"corruption and truncation, not against someone who can write to the storage and can replace\n" +
			"both files. With signing.enabled the manifest signature is checked first (exit 3 if it is missing\n" +
			"or wrong), which closes that gap; otherwise pass --sha256 from a source you trust.",
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := output.ParseFormat(opts.output, cmd.OutOrStdout())
			if err != nil {
				return &usageError{err: err}
			}
			if (f.key == "") == (f.file == "") {
				return &usageError{err: errors.New("give exactly one of --key (a stored backup) or --file (a local file)")}
			}
			if f.sha256 != "" && f.insecureSkipVerify {
				return &usageError{err: errors.New("--sha256 and --insecure-skip-verify contradict each other: drop --insecure-skip-verify to verify against your hash")}
			}
			if f.sha256 != "" && f.key != "" {
				return &usageError{err: errors.New("--sha256 applies to --file; a stored backup is verified against its manifest")}
			}
			if f.db == "" {
				return &usageError{err: errors.New("--db is required: name the configured database to restore into (bunker does not choose the database to overwrite)")}
			}
			cfg, err := opts.loadValidConfig()
			if err != nil {
				return err
			}
			res, err := runRestore(cmd.Context(), cfg, f, opts.deps, opts.logger)
			if err != nil {
				return err
			}
			return output.Render(cmd.OutOrStdout(), format, res)
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&f.db, "db", "", "configured database to restore into (required)")
	fl.StringVar(&f.storage, "storage", "", "storage holding the backup (default: defaults.storage)")
	fl.StringVar(&f.key, "key", "", "object key of the backup in the storage (see 'bunker list')")
	fl.StringVar(&f.file, "file", "", "restore from a local file instead of a storage")
	fl.StringVar(&f.sha256, "sha256", "", "expected sha256 of the --file (hex); default: read <file>.manifest.json")
	fl.StringVar(&f.targetDB, "target-db", "", "restore into this database instead of the configured one")
	fl.BoolVar(&f.clean, "clean", false, "drop existing objects before recreating them")
	fl.BoolVar(&f.create, "create", false, "create the target database (custom format)")
	fl.StringVar(&f.identity, "identity", "", "age identity (private key) file for an encrypted backup (default: encryption.identity_file)")
	fl.IntVar(&f.jobs, "jobs", 0, "parallel jobs (not supported: bunker streams and never writes temporary files)")
	fl.BoolVar(&f.allowDatabaseMismatch, "allow-database-mismatch", false, "restore a backup whose manifest names a different database than --db")
	fl.BoolVar(&f.insecureSkipVerify, "insecure-skip-verify", false, "restore without verifying the checksum (data may be corrupt or tampered with)")
	return cmd
}

func runRestore(ctx context.Context, cfg *config.Config, f restoreFlags, d deps, log *slog.Logger) (*restoreResult, error) {
	dbName, err := pick("db", f.db, "", cfg.Databases)
	if err != nil {
		return nil, err
	}
	dbCfg := cfg.Databases[dbName]
	// With signing on, the signed manifest is the only accepted source of the checksum:
	// a bare --sha256 proves nothing about who made the backup.
	var sigKey *crypto.Verifier
	if cfg.Signing.Enabled && !f.insecureSkipVerify {
		if f.sha256 != "" {
			return nil, &usageError{err: errors.New("signing is enabled, so --sha256 alone is refused: restore from the signed manifest (keep <file>.manifest.json next to the file), or pass --insecure-skip-verify")}
		}
		if sigKey, err = signingVerifier(cfg.Signing); err != nil {
			return nil, err
		}
	} else if cfg.Signing.Enabled {
		log.Warn("signing is enabled but --insecure-skip-verify skips the signature check")
	}

	// Not while a backup of this database runs (nor a prune that could delete the object being
	// read, nor a second restore): take the same lock, after the cheap argument checks above.
	lk, err := acquireLock(cfg, dbLockName(dbName), "bunker restore")
	if err != nil {
		return nil, err
	}
	defer func() { _ = lk.Release() }()

	var (
		open   func(context.Context) (io.ReadCloser, error)
		sum    string
		source string
		expEnc *bool // what the manifest says about encryption, if known
	)
	if f.key != "" {
		stName, err := pick("storage", f.storage, cfg.Defaults.Storage, cfg.Storages)
		if err != nil {
			return nil, err
		}
		if err := storage.ValidateKey(f.key); err != nil {
			return nil, &usageError{err: fmt.Errorf("--key: %w", err)}
		}
		store, err := d.NewStorage(stName, cfg.Storages[stName])
		if err != nil {
			return nil, fmt.Errorf("setting up storage %q: %w", stName, err)
		}
		open = func(ctx context.Context) (io.ReadCloser, error) { return store.Get(ctx, f.key) }
		source = stName + ":" + f.key
		if !f.insecureSkipVerify {
			var m *manifest.Manifest
			if m, err = manifestFromStorage(ctx, store, f.key); err != nil {
				return nil, err
			}
			if err := checkDatabase(*m, dbName, dbCfg.Type, f.allowDatabaseMismatch); err != nil {
				return nil, err
			}
			if err := verifyManifestSignature(sigKey, *m, log); err != nil {
				return nil, err
			}
			sum = m.SHA256
			expEnc = boolPtr(m.Encryption != nil)
		}
	} else {
		if f.storage != "" {
			return nil, &usageError{err: errors.New("--storage goes with --key, not with --file")}
		}
		fi, err := os.Stat(f.file)
		if err != nil {
			return nil, fmt.Errorf("--file: %w", err)
		}
		if !fi.Mode().IsRegular() {
			return nil, &usageError{err: fmt.Errorf("--file %s is not a regular file", f.file)}
		}
		open = func(context.Context) (io.ReadCloser, error) { return os.Open(f.file) }
		source = f.file
		if !f.insecureSkipVerify {
			var m *manifest.Manifest
			if sum, m, err = checksumForFile(f.file, f.sha256); err != nil {
				return nil, err
			}
			if m != nil {
				if err := verifyManifestSignature(sigKey, *m, log); err != nil {
					return nil, err
				}
				if err := checkDatabase(*m, dbName, dbCfg.Type, f.allowDatabaseMismatch); err != nil {
					return nil, err
				}
				log.Info("restoring from a local file", "manifest_object_key", m.ObjectKey, "created_at", m.CreatedAt.UTC().Format(time.RFC3339))
				expEnc = boolPtr(m.Encryption != nil)
			}
		}
	}

	ex, err := d.NewExecutor(dbCfg.Executor)
	if err != nil {
		return nil, fmt.Errorf("setting up the executor for %q: %w", dbName, err)
	}
	db, err := d.NewDatabase(dbName, dbCfg, ex)
	if err != nil {
		return nil, err
	}
	log.Info("restoring", "database", dbName, "source", source, "target_db", f.targetDB, "verify", sum != "", "executor", ex.Describe())
	if sum == "" {
		log.Warn("restoring without checksum verification", "source", source)
	}

	var dec pipeline.Decryptor
	if idFile := cmp.Or(f.identity, cfg.Encryption.IdentityFile); idFile != "" {
		dec = crypto.NewDecryptor(idFile) // read only if the backup turns out to be encrypted
	}
	res, err := pipeline.Restore(ctx, pipeline.RestoreParams{
		DB:        db,
		Decryptor: dec, ExpectEncrypted: expEnc,
		DBOptions: database.RestoreOptions{
			TargetDB: f.targetDB, Clean: f.clean, Create: f.create, Jobs: f.jobs,
		},
		Open:               open,
		SHA256:             sum,
		InsecureSkipVerify: f.insecureSkipVerify,
		Compressors:        d.Compressors(),
	})
	if err != nil {
		if errors.Is(err, pipeline.ErrEncrypted) {
			return nil, fmt.Errorf("%w\npass --identity FILE (or set encryption.identity_file) with the private key of one of the backup's recipients", err)
		}
		return nil, err
	}
	layers := make([]string, len(res.Layers))
	for i, l := range res.Layers {
		layers[i] = string(l)
	}
	return &restoreResult{
		Database: dbName, TargetDB: f.targetDB, Source: source, Format: string(res.Format), Layers: layers,
		Verified: res.Verified, DurationMS: res.Duration.Milliseconds(),
	}, nil
}

// unverifiable marks a backup that cannot be verified (exit code 3).
func unverifiable(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{pipeline.ErrVerification}, args...)...)
}

func hasKey(objs []storage.Object, key string) bool {
	for _, o := range objs {
		if o.Key == key {
			return true
		}
	}
	return false
}

// manifestFromStorage reads and checks the manifest next to key.
func manifestFromStorage(ctx context.Context, store storage.Storage, key string) (*manifest.Manifest, error) {
	mkey := manifest.Key(key)
	rc, err := store.Get(ctx, mkey)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			if objs, lerr := store.List(ctx, key); lerr == nil && !hasKey(objs, key) {
				return nil, fmt.Errorf("no backup at %q: check the key with 'bunker list'", key)
			}
			return nil, unverifiable("no manifest at %q, so the backup cannot be verified: check the key with 'bunker list', or pass --insecure-skip-verify to restore unverified data", mkey)
		}
		return nil, fmt.Errorf("reading the manifest %q: %w", mkey, err)
	}
	defer func() { _ = rc.Close() }()
	m, err := manifest.Parse(rc)
	if err != nil {
		return nil, unverifiable("manifest %q is unusable (%v): restore with --insecure-skip-verify only if you trust the backup", mkey, err)
	}
	if m.ObjectKey != key {
		return nil, unverifiable("manifest %q describes %q, not %q: it was copied or renamed; refusing to trust it", mkey, m.ObjectKey, key)
	}
	return m, nil
}

// checksumForFile returns --sha256, or the sha256 in <file>.manifest.json.
func checksumForFile(path, flag string) (string, *manifest.Manifest, error) {
	if flag != "" {
		return strings.ToLower(strings.TrimSpace(flag)), nil, nil
	}
	f, err := os.Open(path + manifest.Suffix)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil, unverifiable("no checksum for %s: pass --sha256, keep its %s next to it, or pass --insecure-skip-verify to restore unverified data", path, manifest.Suffix)
		}
		return "", nil, fmt.Errorf("reading the manifest next to %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	m, err := manifest.Parse(f)
	if err != nil {
		return "", nil, unverifiable("the manifest next to %s is unusable (%v)", path, err)
	}
	return m.SHA256, m, nil
}

func boolPtr(b bool) *bool { return &b }

// checkDatabaseName refuses a backup of another database unless allowed.
func checkDatabase(m manifest.Manifest, dbName, dbType string, allow bool) error {
	// Never overridable: one engine's dump must not be fed to another's client.
	if m.Database.Type != "" && m.Database.Type != dbType {
		return fmt.Errorf("the backup is of a %s database but %q is %s", m.Database.Type, dbName, dbType)
	}
	if m.Database.Name != dbName && !allow {
		return fmt.Errorf("the backup was taken from database %q but --db is %q: restoring it over %q would replace that data with another database's; pass --allow-database-mismatch if that is what you want", m.Database.Name, dbName, dbName)
	}
	return nil
}

// verifyManifestSignature enforces the signature when a key is configured (exit 3 on
// failure) and says so when a signed manifest is restored without one.
func verifyManifestSignature(v *crypto.Verifier, m manifest.Manifest, log *slog.Logger) error {
	if v == nil {
		if m.Signature != "" {
			log.Warn("the manifest is signed but signing is not enabled in the config, so the signature was not checked")
		}
		return nil
	}
	if err := checkSignature(v, m); err != nil {
		return unverifiable("%v: signing is enabled, so this backup cannot be trusted; do not restore it, use another backup, or pass --insecure-skip-verify if you accept the risk", err)
	}
	return nil
}
