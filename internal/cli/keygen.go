package cli

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/YOUR_ORG/bunker/internal/crypto"
	"github.com/YOUR_ORG/bunker/internal/output"
)

// keygenResult is what `bunker keygen` returns. It never contains the private key.
type keygenResult struct {
	Path      string `json:"path"`
	PublicKey string `json:"public_key"`
}

func (r keygenResult) Table() output.TableData {
	return output.TableData{Headers: []string{"IDENTITY FILE", "PUBLIC KEY"}, Rows: [][]string{{r.Path, r.PublicKey}}}
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func newKeygenCmd(opts *rootOptions) *cobra.Command {
	var out, kind string
	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Create a key for encrypting backups (age) or signing manifests",
		Long: "keygen writes a new private key to --out with mode 0600 and prints the public key. With the default\n" +
			"--type age it is an age identity for encryption; with --type signing it is an Ed25519 key for signing manifests.\n" +
			"Put the public key in encryption.recipients on every backup host; keep the identity file only on\n" +
			"machines that restore, and store a copy offline. Losing every identity loses every backup.\n" +
			"bunker never overwrites an existing file.",
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := output.ParseFormat(opts.output, cmd.OutOrStdout())
			if err != nil {
				return &usageError{err: err}
			}
			if out == "" {
				return &usageError{err: errors.New("--out is required: where to write the identity file, for example ~/.config/bunker/backup.key")}
			}
			var g *crypto.Generated
			switch kind {
			case "age":
				g, err = crypto.Generate(out, opts.deps.Now())
				if err == nil {
					opts.logger.Info("identity written: keep it offline and out of backups of this host; add the public key to encryption.recipients", "path", g.Path)
				}
			case "signing":
				g, err = crypto.GenerateSigningKey(out, opts.deps.Now())
				if err == nil {
					opts.logger.Info("signing key written: set signing.private_key_file on backup hosts and signing.public_key (the printed key) wherever backups are restored or verified", "path", g.Path)
				}
			default:
				return &usageError{err: fmt.Errorf("--type %q: use age (encryption keys) or signing (manifest signatures)", kind)}
			}
			if err != nil {
				return err
			}
			return output.Render(cmd.OutOrStdout(), format, keygenResult{Path: g.Path, PublicKey: g.PublicKey})
		},
	}
	cmd.Flags().StringVar(&out, "out", "", "key file to create (required)")
	cmd.Flags().StringVar(&kind, "type", "age", "kind of key: age (encrypt backups) or signing (sign manifests)")
	return cmd
}
