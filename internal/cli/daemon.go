package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/crypto"
	"github.com/YOUR_ORG/bunker/internal/database"
	"github.com/YOUR_ORG/bunker/internal/notify"
	"github.com/YOUR_ORG/bunker/internal/scheduler"
)

func newDaemonCmd(opts *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "daemon",
		Short: "Run the configured schedules until stopped",
		Long: "daemon runs each entry under schedules: in the config on its cron expression (5 fields, in the entry's\n" +
			"timezone, default local time). Each run is a normal `bunker backup`; after a successful run the retention\n" +
			"policy (retention:) is applied to that database's backups, if any rule is configured. A run that is still\n" +
			"going when its next tick arrives makes that tick skipped, never overlapped. Failures are logged and the next\n" +
			"tick runs as usual.\n\n" +
			"SIGINT or SIGTERM cancels running backups (the child pg_dump is killed and no partial object is left) and\n" +
			"the daemon exits 0 once they have stopped. The config is read at start: restart to apply changes. Logs go\n" +
			"to stderr; stdout stays empty. Stopping can take a moment (a finished dump's manifest is still written): give\n" +
			"systemd TimeoutStopSec of several minutes. Missed ticks (downtime, a skipped overlap, a local time that does\n" +
			"not exist on a DST change) are not caught up.\n\n" +
			"Only one daemon runs per lock directory (a second exits 4). Each backup takes the database's lock, so a cron-run\n" +
			"`bunker backup` or a restore of the same database never overlaps a scheduled run: it exits 4 instead.",
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := opts.loadValidConfig()
			if err != nil {
				return err
			}
			return runDaemon(cmd.Context(), cfg, opts.deps, opts.logger)
		},
	}
}

// runDaemon checks everything it can without touching a database, then schedules.
func runDaemon(ctx context.Context, cfg *config.Config, d deps, log *slog.Logger) error {
	if len(cfg.Schedules) == 0 {
		return &usageError{err: errors.New("no schedules configured: add entries under schedules: in the config (see config.example.yaml), or use 'bunker backup' from cron")}
	}
	if err := daemonPreflight(cfg, d); err != nil {
		return err
	}
	// One daemon per lock directory: a second one would only fail every tick on the
	// per-database locks, so refuse it at the door with exit code 4.
	dl, err := acquireLock(cfg, "daemon", "bunker daemon")
	if err != nil {
		return err
	}
	defer func() { _ = dl.Release() }()
	n, err := newNotifier(cfg, d, log)
	if err != nil {
		return err
	}
	jobs, err := daemonJobs(cfg, d, log, n)
	if err != nil {
		return err
	}
	s, err := scheduler.New(log, jobs)
	if err != nil {
		return &usageError{err: err}
	}
	next := s.Next()
	names := make([]string, 0, len(next))
	for n := range next {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		log.Info("scheduled", "job", n, "next_run", next[n].UTC().Format(time.RFC3339))
	}
	for _, s := range cfg.Schedules {
		if strings.HasPrefix(strings.TrimSpace(s.Cron), "@every") {
			log.Warn("@every counts from the moment the daemon starts, ignores the timezone, and is not a wall-clock time: a daemon that restarts more often than the interval never fires; prefer a cron expression for real schedules", "schedule", s.Name)
		}
	}
	log.Info("daemon started", "jobs", len(jobs), "retention", retentionConfigured(cfg), "notifications", n != nil)
	if err := s.Run(ctx); err != nil {
		return err
	}
	log.Info("daemon stopped")
	return nil
}

// daemonPreflight turns the mistakes a backup would hit at 3 a.m. into a start-up
// failure: unusable recipients or signing key, unknown storage or compressor.
// It does not contact the database or storage (that is `bunker doctor`).
func daemonPreflight(cfg *config.Config, d deps) error {
	if cfg.Encryption.Enabled {
		if _, err := crypto.NewEncryptor(cfg.Encryption.Recipients); err != nil {
			return &usageError{err: fmt.Errorf("encryption: %w", err)}
		}
	}
	if cfg.Signing.Enabled {
		if cfg.Signing.PrivateKeyFile == "" {
			return &usageError{err: errors.New("signing is enabled but signing.private_key_file is not set: scheduled backups would fail to sign; set the key file")}
		}
		sg, err := crypto.LoadSigner(cfg.Signing.PrivateKeyFile)
		if err != nil {
			return err
		}
		if want := cfg.Signing.PublicKey; want != "" && strings.TrimSpace(want) != sg.PublicKey() {
			return fmt.Errorf("signing.public_key does not belong to signing.private_key_file (the key file's public key is %s)", sg.PublicKey())
		}
	}
	if retentionConfigured(cfg) {
		if _, err := policyFor(cfg, pruneFlags{}); err != nil {
			return err
		}
	}
	for _, s := range cfg.Schedules {
		dbCfg := cfg.Databases[s.Database]
		ex, err := d.NewExecutor(dbCfg.Executor)
		if err != nil {
			return fmt.Errorf("schedule %q: setting up the executor for %q: %w", s.Name, s.Database, err)
		}
		if _, err := d.NewDatabase(s.Database, dbCfg, ex); err != nil {
			return fmt.Errorf("schedule %q: %w", s.Name, err)
		}
		if dbCfg.Format != "" {
			if err := (database.BackupOptions{Format: dbCfg.Format}).Validate(); err != nil {
				return &usageError{err: fmt.Errorf("schedule %q: databases.%s.format: %w", s.Name, s.Database, err)}
			}
		}
		stName, err := pick("storage", s.Storage, cfg.Defaults.Storage, cfg.Storages)
		if err != nil {
			return fmt.Errorf("schedule %q: %w", s.Name, err)
		}
		if _, err := d.NewStorage(stName, cfg.Storages[stName]); err != nil {
			return fmt.Errorf("schedule %q: setting up storage %q: %w", s.Name, stName, err)
		}
		comp := s.Compress
		if comp == "" {
			comp = cfg.Defaults.Compress
		}
		if comp == "" {
			comp = "none"
		}
		if _, err := d.Compressor(comp); err != nil {
			return &usageError{err: fmt.Errorf("schedule %q: compress: %w", s.Name, err)}
		}
	}
	return nil
}

func retentionConfigured(cfg *config.Config) bool {
	return cfg.Retention.KeepLast > 0 || cfg.Retention.KeepWithin != ""
}

// dbLocks serialises the runs of one database: two schedules for it (say hourly and
// nightly) can tick together, and two backups taken in the same millisecond would
// write the same object key and corrupt each other. Waiting is cancellable.
type dbLocks struct {
	mu sync.Mutex
	m  map[string]chan struct{}
}

func (l *dbLocks) acquire(ctx context.Context, name string) (release func(), err error) {
	l.mu.Lock()
	if l.m == nil {
		l.m = map[string]chan struct{}{}
	}
	ch, ok := l.m[name]
	if !ok {
		ch = make(chan struct{}, 1)
		l.m[name] = ch
	}
	l.mu.Unlock()
	select {
	case ch <- struct{}{}:
		return func() { <-ch }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func daemonJobs(cfg *config.Config, d deps, log *slog.Logger, n notify.Notifier) ([]scheduler.Job, error) {
	locks := &dbLocks{}
	jobs := make([]scheduler.Job, 0, len(cfg.Schedules))
	for _, s := range cfg.Schedules {
		var loc *time.Location
		if s.Timezone != "" {
			l, err := time.LoadLocation(s.Timezone)
			if err != nil {
				return nil, &usageError{err: fmt.Errorf("schedule %q: timezone: %w", s.Name, err)}
			}
			loc = l
		}
		stName, err := pick("storage", s.Storage, cfg.Defaults.Storage, cfg.Storages)
		if err != nil {
			return nil, fmt.Errorf("schedule %q: %w", s.Name, err)
		}
		jobs = append(jobs, scheduler.Job{
			Name: s.Name, Spec: s.Cron, Location: loc,
			Run: func(ctx context.Context) error {
				jlog := log.With("job", s.Name, "database", s.Database)
				started := d.Now()
				res, err := runScheduled(ctx, cfg, s, stName, locks, d, jlog)
				// After the locks are released: a slow webhook must not hold up other runs.
				report(ctx, n, d, jlog, runOutcome{job: s.Name, database: s.Database, storage: stName, res: res, err: err, started: started})
				return err
			},
		})
	}
	return jobs, nil
}

// runScheduled is one tick: backup, then retention. It returns the backup result once the
// backup succeeded, even when retention then failed.
func runScheduled(ctx context.Context, cfg *config.Config, s config.Schedule, stName string, locks *dbLocks, d deps, jlog *slog.Logger) (*backupResult, error) {
	release, err := locks.acquire(ctx, s.Database)
	if err != nil {
		return nil, err
	}
	defer release()
	// The file lock covers backup and the prune after it, so a manual run or a restore
	// cannot slip in between and see a half-pruned storage.
	lk, err := acquireLock(cfg, dbLockName(s.Database), "bunker daemon ("+s.Name+")")
	if err != nil {
		return nil, fmt.Errorf("backup of %q not started: %w", s.Database, err)
	}
	defer func() { _ = lk.Release() }()
	res, err := runBackup(ctx, cfg, backupFlags{db: s.Database, storage: stName, compress: s.Compress, locked: true}, d, jlog)
	if err != nil {
		return nil, fmt.Errorf("backup of %q failed: %w", s.Database, err)
	}
	jlog.Info("backup complete", "key", res.Key, "size_bytes", res.SizeBytes, "sha256", res.SHA256)
	if !retentionConfigured(cfg) {
		return res, nil
	}
	if ctx.Err() != nil {
		jlog.Info("shutting down: retention skipped; it runs after the next backup")
		return res, nil
	}
	// The backup is safe; a retention problem is reported without calling it a backup failure.
	rep, perr := runPrune(ctx, cfg, pruneFlags{storage: stName, db: s.Database, locked: true}, d, jlog)
	deleted := 0
	for _, r := range rep {
		if r.Action == actionDeleted {
			deleted++
		}
	}
	jlog.Info("retention applied", "deleted", deleted, "examined", len(rep))
	if perr != nil {
		if ctx.Err() != nil {
			jlog.Info("shutting down: retention interrupted; it runs after the next backup", "error", perr)
			return res, nil
		}
		return res, fmt.Errorf("the backup succeeded (%s) but applying retention failed: %w", res.Key, perr)
	}
	return res, nil
}
