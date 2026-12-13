//go:build integration

package main

// Harness for the black-box tests: the compiled bunker binary, run as a user
// runs it, against real servers. See docs/TESTING.md.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/YOUR_ORG/bunker/internal/pgtest"
)

// Secrets handed to bunker. None may ever show up in its output or manifests.
const (
	bbSFTPPassword  = "sftp-Secr3t-9q"
	bbDBPassword    = "db-Secr3t-7x"
	bbS3Secret      = "s3-Secr3t-4k"
	bbS3Key         = "bunker-bb"
	bbHookToken     = "hook-Secr3t-2m"
	bbWrongPassword = "wrong-Secr3t-0z"
)

var bbSecrets = []string{pgtest.Password, bbSFTPPassword, bbDBPassword, bbS3Secret, bbHookToken, bbWrongPassword}

var bbBinary = sync.OnceValues(func() (string, error) {
	dir, err := os.MkdirTemp("", "bunker-bin-")
	if err != nil {
		return "", err
	}
	bin := filepath.Join(dir, "bunker")
	out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("go build: %w: %s", err, out)
	}
	return bin, nil
})

// bb is one isolated setup: a config file, a local storage folder, a lock folder.
type bb struct {
	t    *testing.T
	dir  string
	cfg  string
	root string // local storage
	env  map[string]string
}

type bbRun struct {
	code        int
	out, errOut string
	maxRSSKiB   int64
}

func bbNew(t *testing.T, yaml string) *bb {
	t.Helper()
	dir := t.TempDir()
	b := &bb{t: t, dir: dir, cfg: filepath.Join(dir, "config.yaml"), root: filepath.Join(dir, "store")}
	b.env = map[string]string{
		"HOME": dir, "PATH": os.Getenv("PATH"),
		"PW": pgtest.Password, "DBPW": bbDBPassword, "SFTPPW": bbSFTPPassword, "BADPW": bbWrongPassword,
		"AWS_ACCESS_KEY_ID": bbS3Key, "AWS_SECRET_ACCESS_KEY": bbS3Secret,
		"AWS_CONFIG_FILE": dir + "/none", "AWS_SHARED_CREDENTIALS_FILE": dir + "/none",
	}
	if h := os.Getenv("DOCKER_HOST"); h != "" {
		b.env["DOCKER_HOST"] = h
	}
	if err := os.Mkdir(b.root, 0o700); err != nil {
		t.Fatal(err)
	}
	b.config(yaml)
	return b
}

// config writes the file; {root}, {dir} and {locks} are replaced.
func (b *bb) config(yaml string) {
	b.t.Helper()
	yaml = strings.NewReplacer("{root}", b.root, "{dir}", b.dir, "{locks}", filepath.Join(b.dir, "locks")).Replace(yaml)
	if err := os.WriteFile(b.cfg, []byte(yaml), 0o600); err != nil {
		b.t.Fatal(err)
	}
}

// command is bunker with this setup's config and environment, not yet started.
func (b *bb) command(ctx context.Context, args ...string) *exec.Cmd {
	b.t.Helper()
	bin, err := bbBinary()
	if err != nil {
		b.t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, bin, append([]string{"--config", b.cfg}, args...)...)
	for k, v := range b.env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	cmd.Dir = b.dir
	return cmd
}

func (b *bb) run(args ...string) bbRun {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := b.command(ctx, args...)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		b.t.Fatal(err)
	}
	r := bbRun{code: cmd.ProcessState.ExitCode(), out: out.String(), errOut: errOut.String(), maxRSSKiB: maxRSSKiB(cmd.ProcessState)}
	b.noSecrets(strings.Join(args, " "), r.out+r.errOut)
	return r
}

func (b *bb) noSecrets(what, text string) {
	b.t.Helper()
	for _, s := range bbSecrets {
		if strings.Contains(text, s) {
			b.t.Errorf("SECRET LEAKED by %q: %s", what, strings.ReplaceAll(text, s, "<<"+s[:4]+"…>>"))
		}
	}
}

// ok runs and requires exit 0.
func (b *bb) ok(args ...string) bbRun {
	b.t.Helper()
	r := b.run(args...)
	if r.code != 0 {
		b.t.Fatalf("bunker %v: exit %d\n%s%s", args, r.code, r.out, r.errOut)
	}
	return r
}

// fails runs and requires the exit code and, if given, each text in stderr or stdout.
func (b *bb) fails(code int, want string, args ...string) bbRun {
	b.t.Helper()
	r := b.run(args...)
	if r.code != code || !strings.Contains(r.errOut+r.out, want) {
		b.t.Errorf("bunker %v: exit %d, want %d with %q\n%s%s", args, r.code, code, want, r.out, r.errOut)
	}
	return r
}

type bbBackup struct {
	Key         string `json:"key"`
	ManifestKey string `json:"manifest_key"`
	Size        int64  `json:"size_bytes"`
	RawSize     int64  `json:"raw_size_bytes"`
	Encrypted   bool   `json:"encrypted"`
	Signed      bool   `json:"signed"`
}

func (b *bb) backup(args ...string) bbBackup {
	b.t.Helper()
	r := b.ok(append([]string{"backup", "-o", "json"}, args...)...)
	var res bbBackup
	b.decode(r.out, &res)
	if res.Key == "" {
		b.t.Fatalf("no key in %q", r.out)
	}
	return res
}

// decode requires stdout to be exactly one JSON value (logs belong on stderr).
func (b *bb) decode(out string, v any) {
	b.t.Helper()
	d := json.NewDecoder(strings.NewReader(out))
	if err := d.Decode(v); err != nil {
		b.t.Fatalf("stdout is not JSON: %v: %q", err, out)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		b.t.Fatalf("stdout holds more than one JSON value: %q", out)
	}
}

type bbRow struct {
	Key      string `json:"key"`
	Database string `json:"database"`
	Size     int64  `json:"size_bytes"`
	Status   string `json:"status"`
}

func (b *bb) list(args ...string) []bbRow {
	b.t.Helper()
	var rows []bbRow
	b.decode(b.ok(append([]string{"list", "-o", "json"}, args...)...).out, &rows)
	return rows
}

// files lists every file in the local storage, relative to it.
func (b *bb) files() []string {
	b.t.Helper()
	var files []string
	err := filepath.WalkDir(b.root, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(b.root, p)
			files = append(files, rel)
		}
		return err
	})
	if err != nil {
		b.t.Fatal(err)
	}
	return files
}

func (b *bb) read(key string) []byte {
	b.t.Helper()
	data, err := os.ReadFile(filepath.Join(b.root, key))
	if err != nil {
		b.t.Fatal(err)
	}
	return data
}

func (b *bb) write(key string, data []byte) {
	b.t.Helper()
	if err := os.WriteFile(filepath.Join(b.root, key), data, 0o600); err != nil {
		b.t.Fatal(err)
	}
}

// --- servers ---

type bbServer struct {
	host, port, id string
	ctr            testcontainers.Container
}

func bbStart(t *testing.T, req testcontainers.ContainerRequest, port string) bbServer {
	t.Helper()
	ctx := context.Background()
	ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: req, Started: true})
	testcontainers.CleanupContainer(t, ctr)
	if err != nil {
		t.Fatalf("starting %s: %v", req.Image, err)
	}
	s := bbServer{ctr: ctr, id: ctr.GetContainerID()}
	if port == "" {
		return s
	}
	if s.host, err = ctr.Host(ctx); err != nil {
		t.Fatal(err)
	}
	p, err := ctr.MappedPort(ctx, port+"/tcp")
	if err != nil {
		t.Fatal(err)
	}
	s.port = p.Port()
	return s
}

func (s bbServer) exec(t *testing.T, cmd ...string) (string, int) {
	t.Helper()
	code, out, err := s.ctr.Exec(context.Background(), cmd, tcexec.Multiplexed())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(out)
	return strings.TrimSpace(string(b)), code
}

func (s bbServer) until(t *testing.T, cmd ...string) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Minute); ; time.Sleep(time.Second) {
		if _, code := s.exec(t, cmd...); code == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("never ready: %v", cmd)
		}
	}
}

// bbS3 starts SeaweedFS and creates bucket "backups".
func bbS3(t *testing.T) (endpoint string, client *awss3.Client, ctr testcontainers.Container) {
	t.Helper()
	s := bbStart(t, testcontainers.ContainerRequest{
		Image:        "chrislusf/seaweedfs:4.56",
		Cmd:          []string{"server", "-s3", "-dir=/data", "-master.volumeSizeLimitMB=1024", "-volume.max=200"},
		ExposedPorts: []string{"8333/tcp"},
		WaitingFor:   wait.ForListeningPort("8333/tcp").WithStartupTimeout(3 * time.Minute),
	}, "8333")
	endpoint = "http://" + s.host + ":" + s.port
	cfg, err := awsconfig.LoadDefaultConfig(context.Background(), awsconfig.WithRegion("us-east-1"),
		awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(bbS3Key, bbS3Secret, "")))
	if err != nil {
		t.Fatal(err)
	}
	client = awss3.NewFromConfig(cfg, func(o *awss3.Options) {
		o.BaseEndpoint, o.UsePathStyle = aws.String(endpoint), true
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	})
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(time.Second) {
		_, err = client.CreateBucket(context.Background(), &awss3.CreateBucketInput{Bucket: aws.String("backups")})
		if err == nil || strings.Contains(err.Error(), "BucketAlready") {
			// Volumes are allocated lazily: wait until a write works.
			_, err = client.PutObject(context.Background(), &awss3.PutObjectInput{Bucket: aws.String("backups"), Key: aws.String("warmup"), Body: strings.NewReader("x")})
			if err == nil {
				_, err = client.DeleteObject(context.Background(), &awss3.DeleteObjectInput{Bucket: aws.String("backups"), Key: aws.String("warmup")})
			}
		}
		if err == nil {
			return endpoint, client, s.ctr
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
}

// bbSFTP starts OpenSSH with user bunker and folder upload, and returns a
// known_hosts line for it.
func bbSFTP(t *testing.T) (s bbServer, knownHosts string) {
	t.Helper()
	s = bbStart(t, testcontainers.ContainerRequest{
		Image:        "atmoz/sftp:alpine",
		Cmd:          []string{"bunker:" + bbSFTPPassword + ":::upload"},
		ExposedPorts: []string{"22/tcp"},
		WaitingFor:   wait.ForLog("Server listening on"),
	}, "22")
	pub, code := s.exec(t, "cat", "/etc/ssh/ssh_host_ed25519_key.pub")
	f := strings.Fields(pub)
	if code != 0 || len(f) < 2 {
		t.Fatalf("host key: %q", pub)
	}
	return s, fmt.Sprintf("[%s]:%s %s %s\n", s.host, s.port, f[0], f[1])
}
