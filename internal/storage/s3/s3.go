// Package s3 stores backups in Amazon S3 or an S3-compatible store (MinIO,
// Ceph, Cloudflare R2, ...), through gocloud.dev/blob.
//
// Uploads stream: Put reads the source in bounded parts and uploads them as a
// multipart upload, so memory use is a few part buffers however large the dump
// is, and an object only becomes visible when the final part is committed. If
// the source fails or the context is cancelled, the upload is aborted: nothing
// appears under the key and an existing object stays as it was (S3 replaces an
// object atomically when an upload completes).
//
// Credentials come from the standard AWS chain (environment, shared config,
// instance or task role); bunker never takes them from its own config file and
// never logs them. With a custom endpoint, path-style addressing is used.
package s3

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"gocloud.dev/blob"
	"gocloud.dev/blob/s3blob"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/storage"
	"github.com/YOUR_ORG/bunker/internal/storage/blobstore"
)

const defaultRegion = "us-east-1" // used for custom endpoints, which ignore it

// Factory builds the S3 storage for a config entry. It makes no network call:
// bad credentials or a missing bucket show up on first use (`bunker doctor`
// tests them).
func Factory(name string, cfg config.Storage) (storage.Storage, error) {
	if cfg.Bucket == "" {
		return nil, errors.New("s3 storage needs a bucket")
	}
	ctx := context.Background()
	var loadOpts []func(*awsconfig.LoadOptions) error
	if cfg.Region != "" {
		loadOpts = append(loadOpts, awsconfig.WithRegion(cfg.Region))
	}
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, loadOpts...)
	if err != nil {
		return nil, fmt.Errorf("loading the AWS configuration: %w", err)
	}
	if awsCfg.Region == "" {
		if cfg.Endpoint == "" {
			return nil, fmt.Errorf("storage %q: no region: set region in the config or AWS_REGION in the environment", name)
		}
		awsCfg.Region = defaultRegion
	}
	prefix, err := blobstore.NormalisePrefix(cfg.Prefix)
	if err != nil {
		return nil, fmt.Errorf("storage %q: %w", name, err)
	}
	client := awss3.NewFromConfig(awsCfg, func(o *awss3.Options) {
		if cfg.Endpoint == "" {
			return
		}
		o.BaseEndpoint = aws.String(cfg.Endpoint)
		o.UsePathStyle = true
		// Many S3-compatible stores do not implement the SDK's newer default checksums.
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	})
	if u, err := url.Parse(cfg.Endpoint); err == nil && u.Scheme == "http" {
		slog.Warn("the s3 endpoint uses http: backups and credentials signatures travel unencrypted; use https outside a trusted network", "storage", name)
	}
	bkt, err := s3blob.OpenBucketV2(ctx, client, cfg.Bucket, nil)
	if err != nil {
		return nil, fmt.Errorf("opening bucket %q: %w", cfg.Bucket, err)
	}
	if prefix != "" {
		bkt = blob.PrefixedBucket(bkt, prefix)
	}
	st := blobstore.New(bkt)
	st.Abort = func(key, uploadID string) {
		// A fresh context: this runs after the caller's was cancelled.
		var err error
		for attempt := 0; attempt < 3; attempt++ {
			if attempt > 0 {
				time.Sleep(time.Duration(attempt) * time.Second)
			}
			actx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			_, err = client.AbortMultipartUpload(actx, &awss3.AbortMultipartUploadInput{
				Bucket: aws.String(cfg.Bucket), Key: aws.String(prefix + key), UploadId: aws.String(uploadID),
			})
			cancel()
			var gone *s3types.NoSuchUpload
			if err == nil || errors.As(err, &gone) { // already aborted by the SDK itself
				return
			}
		}
		slog.Warn("could not abort an incomplete multipart upload; it keeps using space until a bucket lifecycle rule removes it",
			"storage", name, "key", prefix+key, "error", err)
	}
	return st, nil
}
