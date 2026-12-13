package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/manifest"
	"github.com/YOUR_ORG/bunker/internal/output"
	"github.com/YOUR_ORG/bunker/internal/retention"
	"github.com/YOUR_ORG/bunker/internal/storage"
)

// Actions in the prune report.
const (
	actionKeep        = "keep"
	actionWouldDelete = "would delete"
	actionDeleted     = "deleted"
	actionFailed      = "failed"
	actionSkipped     = "skipped"
)

// pruneRow is one backup in the report. JSON: raw bytes, RFC 3339 UTC.
type pruneRow struct {
	Key       string    `json:"key"`
	Database  string    `json:"database"`
	CreatedAt time.Time `json:"created_at"`
	SizeBytes int64     `json:"size_bytes"`
	Action    string    `json:"action"`
	Reason    string    `json:"reason"`
}

// pruneReport is what `bunker prune` returns: a JSON array.
type pruneReport []pruneRow

func (p pruneReport) Table() output.TableData {
	d := output.TableData{Headers: []string{"KEY", "CREATED", "SIZE", "ACTION", "REASON"}}
	for _, r := range p {
		d.Rows = append(d.Rows, []string{r.Key, r.CreatedAt.Local().Format("2006-01-02 15:04:05"), output.HumanBytes(r.SizeBytes), r.Action, r.Reason})
	}
	return d
}

type pruneFlags struct {
	storage, db string
	dryRun      bool
	locked      bool // the caller already holds the database's lock (the daemon)
	keepLast    int
	keepWithin  string
}

func newPruneCmd(opts *rootOptions) *cobra.Command {
	var f pruneFlags
	cmd := &cobra.Command{
		Use:   "prune",
		Short: "Delete backups that fall outside the retention policy",
		Long: "prune applies the retention policy (retention.keep_last and retention.keep_within, or --keep-last and\n" +
			"--keep-within) to each configured database's backups in a storage and deletes the rest. A backup is kept if\n" +
			"any rule keeps it. Safety rules: the newest good backup is never deleted; only good backups (valid manifest\n" +
			"matching the object, valid signature when signing is on) are ever deleted or counted, so backups with a missing\n" +
			"or bad manifest are kept and reported; a policy with no rules is refused. The object is deleted before its\n" +
			"manifest. Run with --dry-run first: it prints the same plan and deletes nothing.",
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
			rep, runErr := runPrune(cmd.Context(), cfg, f, opts.deps, opts.logger)
			if rep == nil {
				return runErr
			}
			if err := output.Render(cmd.OutOrStdout(), format, rep); err != nil {
				return err
			}
			return runErr
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&f.storage, "storage", "", "storage to prune (default: defaults.storage)")
	fl.StringVar(&f.db, "db", "", "prune only this database's backups")
	fl.BoolVar(&f.dryRun, "dry-run", false, "show what would be deleted and delete nothing")
	fl.IntVar(&f.keepLast, "keep-last", 0, "keep the newest N good backups (overrides the config)")
	fl.StringVar(&f.keepWithin, "keep-within", "", "keep good backups newer than this, e.g. 30d (overrides the config)")
	return cmd
}

// policyFor merges the config's retention with the flags: any flag replaces the config.
func policyFor(cfg *config.Config, f pruneFlags) (retention.Policy, error) {
	if f.keepLast < 0 {
		return retention.Policy{}, &usageError{err: errors.New("--keep-last must not be negative")}
	}
	// Start from the config; a flag replaces only its own rule, so --keep-last 1 can
	// never silently drop a configured keep_within.
	p := retention.Policy{KeepLast: cfg.Retention.KeepLast}
	d, err := cfg.Retention.KeepWithinDuration()
	if err != nil {
		return p, &usageError{err: fmt.Errorf("retention.keep_within: %w", err)}
	}
	p.KeepWithin = d
	if f.keepLast > 0 {
		p.KeepLast = f.keepLast
	}
	if f.keepWithin != "" {
		fd, err := config.ParseDuration(f.keepWithin)
		if err != nil {
			return p, &usageError{err: fmt.Errorf("--keep-within: %w", err)}
		}
		p.KeepWithin = fd
	}
	if p.IsZero() {
		return p, &usageError{err: errors.New("no retention rule: set retention.keep_last or retention.keep_within in the config, or pass --keep-last or --keep-within")}
	}
	return p, nil
}

// runPrune plans and, unless dry-run, deletes. It returns the report even when some
// deletions failed (with the error), and a nil report when it could not plan.
func runPrune(ctx context.Context, cfg *config.Config, f pruneFlags, d deps, log *slog.Logger) (pruneReport, error) {
	policy, err := policyFor(cfg, f)
	if err != nil {
		return nil, err
	}
	log.Info("retention policy", "keep_last", policy.KeepLast, "keep_within", policy.KeepWithin.String(), "dry_run", f.dryRun)
	if !cfg.Signing.Enabled && !f.dryRun {
		log.Warn("signing is off, so prune trusts unsigned manifests (their dates and sizes): anyone who can write to the storage could make it delete real backups; enable signing, or give the backup credential no delete rights")
	}
	stName, err := pick("storage", f.storage, cfg.Defaults.Storage, cfg.Storages)
	if err != nil {
		return nil, err
	}
	if _, ok := cfg.Databases[f.db]; f.db != "" && !ok {
		return nil, &usageError{err: fmt.Errorf("unknown database %q: configured databases are %s", f.db, namesOf(cfg.Databases))}
	}
	// A real prune deletes backups, so it must not run while a backup, a restore (which reads
	// the object twice) or another prune of those databases does. A dry run only reads.
	if !f.dryRun && !f.locked {
		scope := []string{f.db}
		if f.db == "" {
			scope = sortedKeys(cfg.Databases)
		}
		for _, name := range scope {
			lk, err := acquireLock(cfg, dbLockName(name), "bunker prune")
			if err != nil {
				return nil, err
			}
			defer func() { _ = lk.Release() }()
		}
	}
	store, err := d.NewStorage(stName, cfg.Storages[stName])
	if err != nil {
		return nil, fmt.Errorf("setting up storage %q: %w", stName, err)
	}
	lf := listFlags{db: f.db, sortBy: "created"}
	sv, err := signingVerifier(cfg.Signing)
	if err != nil {
		return nil, err
	}
	if sv != nil {
		lf.sigCheck = func(m manifest.Manifest) error { return checkSignature(sv, m) }
	}
	rows, err := listBackups(ctx, store, lf)
	if err != nil {
		return nil, err
	}

	// Group by the folder the object lives in, never by what a manifest claims.
	groups := map[string][]backupRow{}
	for _, r := range rows {
		groups[dbOfKey(r.Key)] = append(groups[dbOfKey(r.Key)], r)
	}
	names := make([]string, 0, len(groups))
	for n := range groups {
		names = append(names, n)
	}
	sort.Strings(names)

	now := d.Now()
	rep := pruneReport{}
	var toDelete []pruneRow
	for _, name := range names {
		if _, configured := cfg.Databases[name]; !configured {
			log.Warn("not pruning a folder that is not a configured database", "folder", name)
			for _, r := range groups[name] {
				rep = append(rep, pruneRow{Key: r.Key, Database: name, CreatedAt: r.CreatedAt, SizeBytes: r.SizeBytes, Action: actionKeep, Reason: "kept: not a configured database"})
			}
			continue
		}
		bs := make([]retention.Backup, 0, len(groups[name]))
		byKey := map[string]backupRow{}
		for _, r := range groups[name] {
			byKey[r.Key] = r
			good, why := r.Status == statusOK, r.Status
			switch {
			case !good:
			case strings.Count(r.Key, "/") != 1:
				good, why = false, "not in the <database>/<file> layout"
			case r.Database != name:
				good, why = false, fmt.Sprintf("its manifest names database %q", r.Database)
			}
			bs = append(bs, retention.Backup{Key: r.Key, CreatedAt: r.CreatedAt, Good: good, Why: why})
		}
		ds, err := retention.Plan(bs, policy, now)
		if err != nil {
			return nil, err
		}
		for _, dec := range ds {
			r := byKey[dec.Key]
			row := pruneRow{Key: r.Key, Database: name, CreatedAt: r.CreatedAt, SizeBytes: r.SizeBytes, Action: actionKeep, Reason: dec.Reason}
			if dec.Delete {
				row.Action = actionWouldDelete
				toDelete = append(toDelete, row)
			}
			rep = append(rep, row)
		}
	}
	if f.dryRun || len(toDelete) == 0 {
		return rep, ctx.Err()
	}

	index := map[string]int{}
	for i, r := range rep {
		index[r.Key] = i
	}
	var failed int
	for _, r := range toDelete {
		if err := ctx.Err(); err != nil {
			for _, rest := range toDelete {
				if j := index[rest.Key]; rep[j].Action == actionWouldDelete {
					rep[j].Action, rep[j].Reason = actionSkipped, "interrupted before this backup was deleted"
				}
			}
			return rep, fmt.Errorf("prune interrupted: %w (the report shows what was deleted and what was skipped)", err)
		}
		i := index[r.Key]
		if err := deleteBackup(ctx, store, r.Key); err != nil {
			failed++
			rep[i].Action, rep[i].Reason = actionFailed, "could not be deleted completely: see the error on stderr"
			log.Warn("could not delete a backup", "key", r.Key, "error", err.Error())
			continue
		}
		rep[i].Action = actionDeleted
		log.Info("deleted", "key", r.Key)
	}
	if failed > 0 {
		return rep, fmt.Errorf("%d of %d deletions failed (see the report); nothing else was affected", failed, len(toDelete))
	}
	return rep, nil
}

// deleteBackup removes the object first, then its manifest. A failure between the two
// leaves a manifest with no object, which verify reports and prune never counts as good.
func deleteBackup(ctx context.Context, store storage.Storage, key string) error {
	if err := store.Delete(ctx, key); err != nil && !errors.Is(err, storage.ErrNotFound) {
		return fmt.Errorf("deleting the object: %w", err)
	}
	// The object is gone: finish the job even if the run was interrupted, or an orphan manifest stays behind.
	mctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := store.Delete(mctx, manifest.Key(key)); err != nil && !errors.Is(err, storage.ErrNotFound) {
		return fmt.Errorf("deleting the manifest (the object is already gone, delete %q by hand): %w", manifest.Key(key), err)
	}
	return nil
}
