package cli

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/YOUR_ORG/bunker/internal/manifest"
	"github.com/YOUR_ORG/bunker/internal/output"
	"github.com/YOUR_ORG/bunker/internal/storage"
)

// Backup statuses shown by list.
const (
	statusOK               = "ok"
	statusNoManifest       = "no manifest"
	statusBadManifest      = "manifest invalid"
	statusManifestMismatch = "manifest mismatch"
	statusSizeMismatch     = "size mismatch"
	statusBadSignature     = "signature invalid"
)

// backupRow is one stored backup. JSON carries raw bytes and RFC 3339 UTC.
type backupRow struct {
	Key         string    `json:"key"`
	Database    string    `json:"database"`
	CreatedAt   time.Time `json:"created_at"`
	SizeBytes   int64     `json:"size_bytes"`
	Format      string    `json:"format,omitempty"`
	Compression string    `json:"compression,omitempty"`
	SHA256      string    `json:"sha256,omitempty"`
	Status      string    `json:"status"`
}

// backupList is what `bunker list` returns: a JSON array, so `| jq '.[]'` works.
type backupList []backupRow

func (l backupList) Table() output.TableData {
	d := output.TableData{Headers: []string{"KEY", "DATABASE", "CREATED", "SIZE", "FORMAT", "COMPRESSION", "STATUS"}}
	for _, r := range l {
		d.Rows = append(d.Rows, []string{
			r.Key, r.Database, r.CreatedAt.Local().Format("2006-01-02 15:04:05"), output.HumanBytes(r.SizeBytes),
			r.Format, r.Compression, r.Status,
		})
	}
	return d
}

// Wide adds the checksum and the exact creation time in UTC.
func (l backupList) Wide() output.TableData {
	d := l.Table()
	d.Headers = append(d.Headers, "CREATED (UTC)", "SHA256")
	for i, r := range l {
		d.Rows[i] = append(d.Rows[i], r.CreatedAt.UTC().Format(time.RFC3339), r.SHA256)
	}
	return d
}

type listFlags struct {
	storage, db, sortBy string
	limit               int
	// sigCheck, when set (signing is enabled), must accept every manifest for the
	// backup to be "ok". It is not a flag.
	sigCheck func(manifest.Manifest) error
}

func newListCmd(opts *rootOptions) *cobra.Command {
	var f listFlags
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the backups in a storage",
		Long: "list shows the backups in a storage, newest first. STATUS says whether the manifest next to\n" +
			"each backup is present and consistent with the object (a size mismatch means a truncated or replaced object).",
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := output.ParseFormat(opts.output, cmd.OutOrStdout())
			if err != nil {
				return &usageError{err: err}
			}
			if f.sortBy != "created" && f.sortBy != "size" {
				return &usageError{err: fmt.Errorf("invalid --sort %q: use created or size", f.sortBy)}
			}
			if f.limit < 0 {
				return &usageError{err: fmt.Errorf("invalid --limit %d: must not be negative", f.limit)}
			}
			cfg, err := opts.loadValidConfig()
			if err != nil {
				return err
			}
			stName, err := pick("storage", f.storage, cfg.Defaults.Storage, cfg.Storages)
			if err != nil {
				return err
			}
			if _, ok := cfg.Databases[f.db]; f.db != "" && !ok {
				return &usageError{err: fmt.Errorf("unknown database %q: configured databases are %s", f.db, namesOf(cfg.Databases))}
			}
			store, err := opts.deps.NewStorage(stName, cfg.Storages[stName])
			if err != nil {
				return fmt.Errorf("setting up storage %q: %w", stName, err)
			}
			sv, err := signingVerifier(cfg.Signing)
			if err != nil {
				return err
			}
			if sv != nil {
				f.sigCheck = func(m manifest.Manifest) error { return checkSignature(sv, m) }
			}
			rows, err := listBackups(cmd.Context(), store, f)
			if err != nil {
				return err
			}
			return output.Render(cmd.OutOrStdout(), format, rows)
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&f.storage, "storage", "", "storage to list (default: defaults.storage)")
	fl.StringVar(&f.db, "db", "", "only backups of this database")
	fl.StringVar(&f.sortBy, "sort", "created", "sort by created (newest first) or size (largest first)")
	fl.IntVar(&f.limit, "limit", 0, "show at most this many backups (0: all)")
	return cmd
}

func namesOf[T any](m map[string]T) string {
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	return listOrNone(names)
}

func listBackups(ctx context.Context, store storage.Storage, f listFlags) (backupList, error) {
	prefix := ""
	if f.db != "" {
		prefix = f.db + "/"
	}
	objs, err := store.List(ctx, prefix)
	if err != nil {
		return nil, fmt.Errorf("listing the storage: %w", err)
	}
	have := make(map[string]bool, len(objs))
	for _, o := range objs {
		have[o.Key] = true
	}
	rows := backupList{}
	for _, o := range objs {
		if manifest.IsKey(o.Key) || storage.IsProbeKey(o.Key) {
			continue
		}
		row := backupRow{Key: o.Key, Database: dbOfKey(o.Key), CreatedAt: o.ModTime.UTC(), SizeBytes: o.Size, Status: statusNoManifest}
		if have[manifest.Key(o.Key)] {
			if err := applyManifest(ctx, store, &row, o, f.sigCheck); err != nil {
				return nil, err
			}
		}
		rows = append(rows, row)
	}
	switch f.sortBy {
	case "size":
		sort.SliceStable(rows, func(i, j int) bool { return rows[i].SizeBytes > rows[j].SizeBytes })
	default:
		sort.SliceStable(rows, func(i, j int) bool { return rows[i].CreatedAt.After(rows[j].CreatedAt) })
	}
	if f.limit > 0 && len(rows) > f.limit {
		rows = rows[:f.limit]
	}
	return rows, ctx.Err()
}

// applyManifest fills row from the object's manifest and sets its status.
// A read failure is returned (not shown as "manifest invalid"): a transient
// error must never look like a damaged manifest.
func applyManifest(ctx context.Context, store storage.Storage, row *backupRow, o storage.Object, sigCheck func(manifest.Manifest) error) error {
	rc, err := store.Get(ctx, manifest.Key(o.Key))
	if err != nil {
		return fmt.Errorf("reading the manifest of %q: %w", o.Key, err)
	}
	defer func() { _ = rc.Close() }()
	m, err := manifest.Parse(rc)
	if err != nil {
		row.Status = statusBadManifest
		return nil //nolint:nilerr // an unparsable manifest is a status, not a failure of list
	}
	row.Format, row.Compression, row.SHA256, row.CreatedAt = m.Format, m.Compression, m.SHA256, m.CreatedAt.UTC()
	row.Database = m.Database.Name
	switch {
	case m.ObjectKey != o.Key:
		row.Status = statusManifestMismatch
	case m.SizeBytes != o.Size:
		row.Status = statusSizeMismatch
	case sigCheck != nil && sigCheck(*m) != nil:
		row.Status = statusBadSignature
	default:
		row.Status = statusOK
	}
	return nil
}

// dbOfKey is the folder an object lives in: backups are "<db>/<timestamp>...".
func dbOfKey(key string) string {
	if i := strings.Index(key, "/"); i > 0 {
		return key[:i]
	}
	return ""
}

func sortedKeys[T any](m map[string]T) []string {
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}
