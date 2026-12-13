// Package gcs stores backups in Google Cloud Storage (or an emulator such as
// fake-gcs-server), through gocloud.dev/blob.
//
// Uploads stream as resumable uploads: Put sends the source in bounded chunks and
// the object only comes into existence when the last chunk finalises it, replacing
// any old object atomically. If the source fails or the context is cancelled the
// resumable session is abandoned, nothing is created, and Google discards the
// session after a week, so there is nothing to clean up.
//
// Credentials come from Application Default Credentials and are never taken from
// the bunker config or logged: GOOGLE_APPLICATION_CREDENTIALS (a service account
// key file), the gcloud user login, or the attached service account on GCE, GKE
// (workload identity) and Cloud Run.
package gcs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"

	gcstorage "cloud.google.com/go/storage"
	"gocloud.dev/blob"
	"gocloud.dev/blob/gcsblob"
	"gocloud.dev/gcp"
	"google.golang.org/api/option"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/storage"
	"github.com/YOUR_ORG/bunker/internal/storage/blobstore"
)

// Factory builds the GCS storage for a config entry. Without an endpoint it needs
// Application Default Credentials at once; it makes no network call otherwise (bad
// permissions or a missing bucket show up on first use; `bunker doctor` tests them).
func Factory(name string, cfg config.Storage) (storage.Storage, error) {
	if cfg.Bucket == "" {
		return nil, errors.New("gcs storage needs a bucket")
	}
	prefix, err := blobstore.NormalisePrefix(cfg.Prefix)
	if err != nil {
		return nil, fmt.Errorf("storage %q: %w", name, err)
	}
	ctx := context.Background()
	var clientOpts []option.ClientOption
	if cfg.Endpoint != "" {
		// An emulator: no authentication, JSON API under <endpoint>/storage/v1/.
		if msg := config.GCSEndpointError(cfg.Endpoint); msg != "" {
			return nil, fmt.Errorf("storage %q: endpoint %s", name, msg)
		}
		u, _ := url.Parse(cfg.Endpoint)
		slog.Warn("the gcs endpoint disables authentication: use it only for an emulator", "storage", name, "endpoint", u.Scheme+"://"+u.Host)
		clientOpts = []option.ClientOption{
			option.WithoutAuthentication(),
			option.WithEndpoint(u.Scheme + "://" + u.Host + "/storage/v1/"),
			gcstorage.WithJSONReads(), // emulators do not serve the XML read path for keys with slashes
		}
	} else {
		// The Google client would silently send everything, unauthenticated and in
		// plain text, to this host; a stray value in a shell or unit file must not do that.
		if h := os.Getenv("STORAGE_EMULATOR_HOST"); h != "" {
			return nil, fmt.Errorf("storage %q: STORAGE_EMULATOR_HOST is set (to %q), which would send backups unauthenticated to that host instead of Google: unset it, or set endpoint: in the config to use an emulator on purpose", name, h)
		}
		creds, err := gcp.DefaultCredentials(ctx)
		if err != nil {
			return nil, fmt.Errorf("storage %q: no Google credentials: set GOOGLE_APPLICATION_CREDENTIALS to a service account key file, run `gcloud auth application-default login`, or run on a machine with a service account: %w", name, err)
		}
		clientOpts = []option.ClientOption{option.WithTokenSource(gcp.CredentialsTokenSource(creds))}
	}
	client, err := gcstorage.NewClient(ctx, clientOpts...)
	if err != nil {
		return nil, fmt.Errorf("storage %q: creating the Google client: %w", name, err)
	}
	// A dump cannot be replayed, so one transient 503 or connection reset must not lose it.
	// The client does not retry an upload without a precondition by default; chunks of a
	// resumable upload are addressed by offset, so repeating one is safe.
	client.SetRetry(gcstorage.WithPolicy(gcstorage.RetryAlways))
	bkt, err := gcsblob.OpenBucket(ctx, nil, cfg.Bucket, &gcsblob.Options{Client: client})
	if err != nil {
		return nil, fmt.Errorf("opening bucket %q: %w", cfg.Bucket, err)
	}
	if prefix != "" {
		bkt = blob.PrefixedBucket(bkt, prefix)
	}
	return blobstore.New(bkt), nil
}
