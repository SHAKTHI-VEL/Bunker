//go:build integration

package s3

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/storage"
	"github.com/YOUR_ORG/bunker/internal/storage/blobstore"
	"github.com/YOUR_ORG/bunker/internal/storage/storagetest"
)

// A real S3-compatible server. MinIO no longer publishes images, so the tests use
// SeaweedFS, which speaks the S3 protocol (path-style, no authentication unless
// configured). The same code path serves AWS S3 itself.
const s3ServerImage = "chrislusf/seaweedfs:4.56"

type server struct {
	endpoint string
	client   *awss3.Client
}

func startServer(t *testing.T) server {
	t.Helper()
	ctx := context.Background()
	ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		Started: true,
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        s3ServerImage,
			Cmd:          []string{"server", "-s3", "-dir=/data", "-master.volumeSizeLimitMB=128", "-volume.max=2000"},
			ExposedPorts: []string{"8333/tcp"},
			WaitingFor:   wait.ForListeningPort("8333/tcp").WithStartupTimeout(3 * time.Minute),
		},
	})
	testcontainers.CleanupContainer(t, ctr)
	if err != nil {
		t.Fatalf("starting %s: %v", s3ServerImage, err)
	}
	host, err := ctr.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	port, err := ctr.MappedPort(ctx, "8333/tcp")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_ACCESS_KEY_ID", "bunker-it")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "bunker-it-secret")
	t.Setenv("AWS_CONFIG_FILE", t.TempDir()+"/none")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", t.TempDir()+"/none")
	endpoint := "http://" + host + ":" + port.Port()
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(defaultRegion))
	if err != nil {
		t.Fatal(err)
	}
	client := awss3.NewFromConfig(awsCfg, func(o *awss3.Options) {
		o.BaseEndpoint = aws.String(endpoint)
		o.UsePathStyle = true
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	})
	return server{endpoint: endpoint, client: client}
}

// newBucket creates a fresh bucket, retrying while the server's filer starts up.
func (s server) newBucket(t *testing.T) string {
	t.Helper()
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	name := "bunker-it-" + hex.EncodeToString(rnd[:])
	deadline := time.Now().Add(30 * time.Second)
	for {
		_, err := s.client.CreateBucket(context.Background(), &awss3.CreateBucketInput{Bucket: aws.String(name)})
		if err == nil {
			// The server allocates storage volumes lazily and answers 500 until it has: wait
			// until a real write works, so tests fail only on bunker's own behaviour.
			_, err = s.client.PutObject(context.Background(), &awss3.PutObjectInput{
				Bucket: aws.String(name), Key: aws.String("warmup"), Body: bytes.NewReader([]byte("x")),
			})
			if err == nil {
				_, err = s.client.DeleteObject(context.Background(), &awss3.DeleteObjectInput{Bucket: aws.String(name), Key: aws.String("warmup")})
			}
		}
		if err == nil {
			return name
		}
		if time.Now().After(deadline) {
			t.Fatalf("creating bucket %s: %v", name, err)
		}
		time.Sleep(time.Second)
	}
}

func (s server) store(t *testing.T, bucket, prefix string) *blobstore.Store {
	t.Helper()
	st, err := Factory("it", config.Storage{Type: "s3", Bucket: bucket, Prefix: prefix, Endpoint: s.endpoint})
	if err != nil {
		t.Fatal(err)
	}
	store := st.(*blobstore.Store)
	store.PartSize = 5 << 20 // the S3 minimum, so multi-MiB uploads are multipart
	return store
}

func TestContractOnAnS3Server(t *testing.T) {
	srv := startServer(t)
	t.Run("no prefix", func(t *testing.T) {
		storagetest.Suite(t, func(t *testing.T) storage.Storage { return srv.store(t, srv.newBucket(t), "") })
	})
	t.Run("with a prefix", func(t *testing.T) {
		storagetest.Suite(t, func(t *testing.T) storage.Storage { return srv.store(t, srv.newBucket(t), "bunker/prod/") })
	})
}

// A source that dies after several parts were uploaded must abort the multipart
// upload: no object, no orphaned parts that would be billed forever.
func TestFailedUploadLeavesNoMultipartUploadBehind(t *testing.T) {
	srv := startServer(t)
	bucket := srv.newBucket(t)
	s := srv.store(t, bucket, "pre/fix/") // with a prefix: the abort must use prefix+key
	boom := errors.New("pg_dump: connection lost")
	if err := s.Put(context.Background(), "db/dead.dump", &deadAfter{n: 17 << 20, err: boom}); !errors.Is(err, boom) {
		t.Fatalf("Put err = %v", err)
	}
	uploads := func(when string) int {
		out, err := srv.client.ListMultipartUploads(context.Background(), &awss3.ListMultipartUploadsInput{Bucket: aws.String(bucket)})
		if err != nil {
			t.Fatalf("listing multipart uploads (needed to prove the abort): %v", err)
		}
		t.Logf("%s: %d incomplete multipart uploads", when, len(out.Uploads))
		return len(out.Uploads)
	}
	time.Sleep(time.Second)
	afterFailure := uploads("after the failing source")
	// Cancelled mid-upload too.
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(300 * time.Millisecond); cancel() }()
	if err := s.Put(ctx, "db/cancelled.dump", &deadAfter{n: 400 << 20, err: io.ErrUnexpectedEOF, slow: true}); err == nil {
		t.Fatal("a cancelled upload succeeded")
	}
	time.Sleep(time.Second)
	afterCancel := uploads("after the cancelled upload")
	if afterFailure != 0 {
		t.Errorf("a failing source left %d multipart upload(s) behind: the failed Put must abort them", afterFailure)
	}
	if afterCancel != 0 {
		t.Errorf("a cancelled Put left %d multipart upload(s) behind", afterCancel)
	}
	if objs, _ := s.List(context.Background(), ""); len(objs) != 0 {
		t.Errorf("List = %+v", objs)
	}
}

type deadAfter struct {
	n    int
	err  error
	slow bool
	sent int
}

func (d *deadAfter) Read(p []byte) (int, error) {
	if d.sent >= d.n {
		return 0, d.err
	}
	if d.slow {
		time.Sleep(20 * time.Millisecond)
	}
	if len(p) > d.n-d.sent {
		p = p[:d.n-d.sent]
	}
	if len(p) > 1<<20 {
		p = p[:1<<20]
	}
	for i := range p {
		p[i] = byte(d.sent + i)
	}
	d.sent += len(p)
	return len(p), nil
}

// A dump-sized object (many parts) comes back byte for byte.
func TestLargeUploadRoundTrip(t *testing.T) {
	srv := startServer(t)
	s := srv.store(t, srv.newBucket(t), "bunker/")
	data := make([]byte, 23<<20)
	_, _ = rand.Read(data)
	if err := s.Put(context.Background(), "db/big.dump", bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	rc, err := s.Get(context.Background(), "db/big.dump")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rc.Close() }()
	got, err := io.ReadAll(rc)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("round trip: err = %v, equal = %v", err, bytes.Equal(got, data))
	}
}
