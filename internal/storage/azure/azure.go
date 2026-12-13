// Package azure stores backups in Azure Blob Storage (or the Azurite emulator),
// through gocloud.dev/blob.
//
// Uploads stream as block blobs: Put stages bounded blocks and commits the block
// list at the end, so the blob appears only when complete and replaces an old one
// atomically. If the source fails or the context is cancelled nothing is committed;
// staged blocks that were never committed are not visible and Azure discards them
// after seven days, so there is nothing to abort or clean up.
//
// Credentials come from the standard Azure sources and are never taken from the
// bunker config or logged: AZURE_STORAGE_KEY (with the account name), a SAS token
// (AZURE_STORAGE_SAS_TOKEN), a connection string (AZURE_STORAGE_CONNECTION_STRING),
// or, when none of those is set, azidentity's default chain (environment service
// principal, workload identity, managed identity, Azure CLI login).
package azure

import (
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strings"

	"gocloud.dev/blob"
	"gocloud.dev/blob/azureblob"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/storage"
	"github.com/YOUR_ORG/bunker/internal/storage/blobstore"
)

// Factory builds the Azure storage for a config entry. It makes no network call:
// bad credentials or a missing container show up on first use (`bunker doctor`
// tests them).
func Factory(name string, cfg config.Storage) (storage.Storage, error) {
	if cfg.Container == "" {
		return nil, errors.New("azure storage needs a container")
	}
	account := cfg.Account
	if account == "" {
		account = os.Getenv("AZURE_STORAGE_ACCOUNT")
	}
	if account == "" {
		return nil, fmt.Errorf("storage %q: no storage account: set account in the config or AZURE_STORAGE_ACCOUNT in the environment", name)
	}
	prefix, err := blobstore.NormalisePrefix(cfg.Prefix)
	if err != nil {
		return nil, fmt.Errorf("storage %q: %w", name, err)
	}
	opts := azureblob.NewDefaultServiceURLOptions()
	opts.AccountName = account
	if cfg.Endpoint != "" {
		// Azurite or another emulator: http://host:port, with the account in the path.
		if msg := config.AzureEndpointError(cfg.Endpoint); msg != "" {
			return nil, fmt.Errorf("storage %q: endpoint %s", name, msg)
		}
		u, _ := url.Parse(cfg.Endpoint)
		opts.IsLocalEmulator = true
		opts.IsCDN = false // an environment setting must not change the emulator URL
		opts.Protocol = "http"
		opts.StorageDomain = u.Host
		slog.Debug("using an Azure emulator endpoint", "storage", name)
	}
	svcURL, err := azureblob.NewServiceURL(opts)
	if err != nil {
		return nil, fmt.Errorf("storage %q: %w", name, safeErr(err))
	}
	client, err := azureblob.NewDefaultClient(svcURL, azureblob.ContainerName(cfg.Container))
	if err != nil {
		hint := "check the credential environment"
		if cfg.Endpoint != "" {
			hint = "the emulator needs AZURE_STORAGE_KEY (Azurite's development key)"
		}
		return nil, fmt.Errorf("storage %q: creating the Azure client (%s): %w", name, hint, safeErr(err))
	}
	bkt, err := azureblob.OpenBucket(nil, client, nil) //nolint:staticcheck // ctx is unused by the driver
	if err != nil {
		return nil, fmt.Errorf("opening container %q: %w", cfg.Container, err)
	}
	if prefix != "" {
		bkt = blob.PrefixedBucket(bkt, prefix)
	}
	return blobstore.New(bkt), nil
}

// safeErr drops anything that could echo a credential from an Azure SDK error:
// the SAS token and connection string travel in URLs and env values.
func safeErr(err error) error {
	msg := err.Error()
	for _, env := range []string{"AZURE_STORAGE_KEY", "AZURE_STORAGE_SAS_TOKEN", "AZURE_STORAGE_CONNECTION_STRING", "AZURE_STORAGEBLOB_CONNECTIONSTRING"} {
		if v := os.Getenv(env); v != "" {
			msg = strings.ReplaceAll(msg, v, "[redacted]")
		}
	}
	return errors.New(msg)
}
