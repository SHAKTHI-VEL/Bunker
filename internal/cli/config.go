package cli

import (
	"fmt"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/output"
)

func newConfigCmd(opts *rootOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Inspect and validate the configuration",
		Args:  noArgs,
		RunE:  showHelp,
	}
	cmd.AddCommand(newConfigValidateCmd(opts), newConfigShowCmd(opts))
	return cmd
}

// loadConfig reads the config file chosen by --config, $BUNKER_CONFIG or the default.
func (o *rootOptions) loadConfig() (*config.Config, string, error) {
	path, err := config.ResolvePath(o.configPath)
	if err != nil {
		return nil, "", err
	}
	cfg, err := config.Load(path)
	if err != nil {
		return nil, path, err
	}
	return cfg, path, nil
}

// validateResult is what `config validate` returns when the config is valid.
type validateResult struct {
	Path      string `json:"path"`
	Status    string `json:"status"`
	Databases int    `json:"databases"`
	Storages  int    `json:"storages"`
	Schedules int    `json:"schedules"`
}

func (r validateResult) Table() output.TableData {
	return output.TableData{
		Headers: []string{"PATH", "STATUS", "DATABASES", "STORAGES", "SCHEDULES"},
		Rows: [][]string{{
			r.Path, r.Status,
			strconv.Itoa(r.Databases), strconv.Itoa(r.Storages), strconv.Itoa(r.Schedules),
		}},
	}
}

func newConfigValidateCmd(opts *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "validate",
		Short: "Check the config file and report every problem",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := output.ParseFormat(opts.output, cmd.OutOrStdout())
			if err != nil {
				return &usageError{err: err}
			}
			cfg, path, err := opts.loadConfig()
			if err != nil {
				return err
			}
			if err := cfg.Validate(); err != nil {
				return fmt.Errorf("%s: %w\nfix the problems above and run 'bunker config validate' again", path, err)
			}
			return output.Render(cmd.OutOrStdout(), format, validateResult{
				Path:      path,
				Status:    "valid",
				Databases: len(cfg.Databases),
				Storages:  len(cfg.Storages),
				Schedules: len(cfg.Schedules),
			})
		},
	}
}

func newConfigShowCmd(opts *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "show",
		Short: "Print the effective config (file, defaults and BUNKER_* overrides)",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := output.ParseFormat(opts.output, cmd.OutOrStdout())
			if err != nil {
				return &usageError{err: err}
			}
			if format == output.Table || format == output.Wide {
				format = output.JSON // the config is a tree, not rows
			}
			cfg, _, err := opts.loadConfig()
			if err != nil {
				return err
			}
			return output.Render(cmd.OutOrStdout(), format, cfg.Redacted())
		},
	}
}
