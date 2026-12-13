package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/YOUR_ORG/bunker/internal/manifest"
	"github.com/YOUR_ORG/bunker/internal/output"
	"github.com/YOUR_ORG/bunker/internal/pipeline"
	"github.com/YOUR_ORG/bunker/internal/storage"
	"github.com/YOUR_ORG/bunker/internal/verify"
)

// verifyReport is what `bunker verify` returns: a JSON array with every check.
type verifyReport []verify.Result

// resultWord never says a plain "ok" for a backup with skipped checks: "ok (partial)"
// means nothing failed, but something (such as the signature) could not be checked.
func resultWord(r verify.Result) string {
	switch {
	case r.Errored:
		return "ERROR"
	case !r.OK():
		return "FAILED"
	case r.Skipped() > 0:
		return "ok (partial)"
	}
	return "ok"
}

func (v verifyReport) Table() output.TableData {
	d := output.TableData{Headers: []string{"KEY", "RESULT", "CHECKS", "DETAIL"}}
	for _, r := range v {
		var ok, skip, fail int
		var skipped string
		for _, c := range r.Checks {
			switch c.Status {
			case verify.OK:
				ok++
			case verify.Skip:
				skip++
				if skipped == "" {
					skipped = c.Name + ": " + c.Detail
				}
			case verify.Fail:
				fail++
			}
		}
		detail := r.Failure()
		if detail == "" {
			detail = skipped
		}
		d.Rows = append(d.Rows, []string{r.Key, resultWord(r), fmt.Sprintf("%d ok, %d failed, %d skipped", ok, fail, skip), detail})
	}
	return d
}

// Wide has one row per check.
func (v verifyReport) Wide() output.TableData {
	d := output.TableData{Headers: []string{"KEY", "CHECK", "STATUS", "DETAIL"}}
	for _, r := range v {
		for _, c := range r.Checks {
			d.Rows = append(d.Rows, []string{r.Key, c.Name, string(c.Status), c.Detail})
		}
	}
	return d
}

type verifyFlags struct {
	storage, key, db string
	strict           bool
}

func newVerifyCmd(opts *rootOptions) *cobra.Command {
	var f verifyFlags
	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Check stored backups without touching any database",
		Long: "verify reads each backup once and checks its manifest, size, sha256, outer layer and dump format\n" +
			"(by magic bytes), and that it decompresses cleanly to the size the manifest records. With --key it checks\n" +
			"one backup, otherwise every backup in the storage (optionally only one --db); it also reports backups without\n" +
			"a manifest and manifests without a backup. Encrypted backups are checked as far as possible without the\n" +
			"identity, and the signature is checked when signing.enabled is set (otherwise it is skipped, shown as 'ok (partial)'); --strict\n" +
			"makes any skipped check a failure. verify proves the object is the one the manifest describes and decodes\n" +
			"cleanly; it cannot prove a custom archive is complete beyond its header, and an unsigned manifest can be\n" +
			"rewritten together with the data unless signing is on. Restoring into a scratch database is the only full test. The exit code is\n" +
			"3 if any backup fails, so it works in CI and cron.",
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := output.ParseFormat(opts.output, cmd.OutOrStdout())
			if err != nil {
				return &usageError{err: err}
			}
			if f.key != "" && f.db != "" {
				return &usageError{err: errors.New("--key and --db cannot be combined: --key names one backup")}
			}
			if f.key != "" {
				if err := storage.ValidateKey(f.key); err != nil {
					return &usageError{err: fmt.Errorf("--key: %w", err)}
				}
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
			comps := opts.deps.Compressors()
			var vopts verify.Options
			sv, err := signingVerifier(cfg.Signing)
			if err != nil {
				return err
			}
			if sv != nil {
				vopts.Signature = func(m manifest.Manifest) error { return checkSignature(sv, m) }
			}

			report := verifyReport{}
			if f.key != "" {
				r, err := verify.Object(cmd.Context(), store, f.key, comps, vopts)
				if errors.Is(err, storage.ErrNotFound) {
					return fmt.Errorf("%w: check the key with 'bunker list'", err)
				}
				if err != nil {
					return err
				}
				report = append(report, r)
			} else {
				prefix := ""
				if f.db != "" {
					prefix = f.db + "/"
				}
				rs, err := verify.All(cmd.Context(), store, prefix, comps, vopts)
				report = append(report, rs...)
				if err != nil {
					// Show what was obtained (stdout), then fail: exit 1, not 3, because
					// a storage error is not a verdict about any backup.
					if rerr := output.Render(cmd.OutOrStdout(), format, report); rerr != nil {
						return rerr
					}
					return fmt.Errorf("verification stopped early (the report above is incomplete): %w", err)
				}
				if len(rs) == 0 {
					opts.logger.Warn("no backups found to verify", "storage", stName, "prefix", prefix)
				}
			}
			if err := output.Render(cmd.OutOrStdout(), format, report); err != nil {
				return err
			}
			var failed []string
			skipped := 0
			for _, r := range report {
				if !r.OK() || (f.strict && r.Skipped() > 0) {
					failed = append(failed, r.Key)
				}
				skipped += r.Skipped()
			}
			if skipped > 0 && !f.strict {
				opts.logger.Warn("some checks could not be made (see the report); use --strict to treat that as a failure", "skipped", skipped)
			}
			if len(failed) > 0 {
				shown := failed
				more := ""
				if len(shown) > 5 {
					more = fmt.Sprintf(" and %d more", len(shown)-5)
					shown = shown[:5]
				}
				return fmt.Errorf("%w: %d of %d backups failed verification (%s%s): do not restore them; take a new backup, and restore an older one that verifies",
					pipeline.ErrVerification, len(failed), len(report), strings.Join(shown, ", "), more)
			}
			return nil
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&f.storage, "storage", "", "storage to verify (default: defaults.storage)")
	fl.StringVar(&f.key, "key", "", "verify only this backup (see 'bunker list')")
	fl.StringVar(&f.db, "db", "", "verify only backups of this database")
	fl.BoolVar(&f.strict, "strict", false, "treat any check that could not be made (signature, encrypted contents) as a failure")
	return cmd
}
