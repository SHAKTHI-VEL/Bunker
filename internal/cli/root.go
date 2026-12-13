// Package cli holds the cobra commands. Commands return structs and
// internal/output renders them; stdout is for data only, logs go to stderr.
package cli

import (
	"context"
	"fmt"
	"io"
	"log/slog"

	"github.com/spf13/cobra"
)

// NewRootCmd builds the root command. Output is written to stdout, and logs
// and errors to stderr.
func NewRootCmd(stdout, stderr io.Writer) *cobra.Command {
	return newRootCmd(stdout, stderr, defaultDeps())
}

func newRootCmd(stdout, stderr io.Writer, d deps) *cobra.Command {
	opts := &rootOptions{deps: d}

	root := &cobra.Command{
		Use:           "bunker",
		Short:         "Back up and restore databases",
		Long:          "bunker streams database dumps through optional compression and encryption to pluggable storage.",
		Version:       Version,
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          noArgs,
		RunE:          showHelp,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			level, err := parseLogLevel(opts.logLevel)
			if err != nil {
				return &usageError{err: err}
			}
			opts.logger = newLogger(stderr, level)
			slog.SetDefault(opts.logger) // libraries log through the default
			return nil
		},
	}
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.SetVersionTemplate("bunker {{.Version}}\n")
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return &usageError{err: err}
	})
	pf := root.PersistentFlags()
	pf.StringVar(&opts.logLevel, "log-level", "info", "log level: debug, info, warn, error")
	pf.StringVar(&opts.configPath, "config", "", "config file (default $BUNKER_CONFIG or ~/.config/bunker/config.yaml)")
	pf.StringVarP(&opts.output, "output", "o", "", "output format: table, wide, json, yaml, csv (default table on a terminal, json otherwise)")

	root.AddCommand(newConfigCmd(opts), newDoctorCmd(opts), newBackupCmd(opts), newRestoreCmd(opts), newListCmd(opts), newVerifyCmd(opts), newKeygenCmd(opts), newPruneCmd(opts), newDaemonCmd(opts))

	return root
}

// rootOptions holds the values of the global flags.
type rootOptions struct {
	logLevel   string
	configPath string
	output     string
	deps       deps
	logger     *slog.Logger // set by the root's PersistentPreRunE; commands log here, not to the global default
}

// noArgs rejects positional arguments as a usage error.
func noArgs(cmd *cobra.Command, args []string) error {
	if err := cobra.NoArgs(cmd, args); err != nil {
		return &usageError{err: err}
	}
	return nil
}

func showHelp(cmd *cobra.Command, _ []string) error { return cmd.Help() }

// Execute runs bunker with args and returns the process exit code.
func Execute(args []string, stdout, stderr io.Writer) int {
	return ExecuteContext(context.Background(), args, stdout, stderr)
}

// ExecuteContext is Execute with a caller-supplied context for cancellation.
func ExecuteContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return executeWith(ctx, args, stdout, stderr, defaultDeps())
}

func executeWith(ctx context.Context, args []string, stdout, stderr io.Writer, d deps) int {
	root := newRootCmd(stdout, stderr, d)
	root.SetArgs(args)
	if err := root.ExecuteContext(ctx); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		if exitCodeFor(err) == ExitUsage {
			_, _ = fmt.Fprintln(stderr, "run 'bunker --help' for usage")
		}
		return exitCodeFor(err)
	}
	return ExitOK
}

func parseLogLevel(s string) (slog.Level, error) {
	var l slog.Level
	if err := l.UnmarshalText([]byte(s)); err != nil {
		return 0, fmt.Errorf("invalid --log-level %q: use debug, info, warn or error", s)
	}
	return l, nil
}

func newLogger(w io.Writer, level slog.Level) *slog.Logger {
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: level}))
}
