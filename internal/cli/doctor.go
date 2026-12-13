package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/YOUR_ORG/bunker/internal/doctor"
	"github.com/YOUR_ORG/bunker/internal/output"
)

func newDoctorCmd(opts *rootOptions) *cobra.Command {
	var sel doctor.Selection
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Check that this machine can run the configured backups",
		Long: "doctor checks the config, each database (reachable, client tools, Docker), each storage\n" +
			"(writable) and key file permissions. Every failing row has a fix. The exit code is non-zero\n" +
			"if any check fails (5 if a tool or Docker is missing), so it works in CI and provisioning scripts.",
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := output.ParseFormat(opts.output, cmd.OutOrStdout())
			if err != nil {
				return &usageError{err: err}
			}
			var report *doctor.Report
			cfg, path, err := opts.loadConfig()
			if err == nil {
				err = cfg.Validate()
			}
			if err != nil {
				report = doctor.ConfigFailure(path, err)
			} else {
				report, err = doctor.Run(cmd.Context(), cfg, sel, doctor.DefaultDeps())
				if err != nil {
					return &usageError{err: err}
				}
			}
			if err := output.Render(cmd.OutOrStdout(), format, report); err != nil {
				return err
			}
			if err := report.Err(); err != nil {
				return err
			}
			if n := report.Count(doctor.Warn); n > 0 {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "doctor: %d warning(s); see the table above\n", n)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&sel.Database, "db", "", "check only this database")
	cmd.Flags().StringVar(&sel.Storage, "storage", "", "check only this storage")
	return cmd
}
