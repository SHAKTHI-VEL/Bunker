package sftp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	pkgsftp "github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/storage"
	"github.com/YOUR_ORG/bunker/internal/storage/storagetest"
)

const password = "s3cret-pw"

func newKey(t *testing.T) (ssh.Signer, []byte) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	return signer, pem.EncodeToMemory(block)
}

// serve runs an SSH server with the sftp subsystem on this machine's own file
// system, and returns a config whose known_hosts trusts it.
func serve(t *testing.T) config.Storage {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the test server serves local paths")
	}
	host, _ := newKey(t)
	sc := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			if string(pw) == password {
				return nil, nil
			}
			return nil, io.ErrClosedPipe
		},
		PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil },
	}
	sc.AddHostKey(host)
	l, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // test listener
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			nc, err := l.Accept()
			if err != nil {
				return
			}
			go handle(nc, sc)
		}
	}()
	addr := l.Addr().String()
	known := filepath.Join(t.TempDir(), "known_hosts")
	line := knownhosts.Line([]string{addr}, host.PublicKey())
	if err := os.WriteFile(known, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h, p, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(p)
	return config.Storage{Type: "sftp", Host: h, Port: port, User: "bunker", Path: t.TempDir(), PasswordEnv: "PW", KnownHosts: known}
}

func handle(nc net.Conn, sc *ssh.ServerConfig) {
	defer func() { _ = nc.Close() }()
	_, chans, reqs, err := ssh.NewServerConn(nc, sc)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nch := range chans {
		ch, creqs, err := nch.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range creqs {
				_ = r.Reply(r.Type == "subsystem", nil)
				if r.Type != "subsystem" {
					continue
				}
				srv, err := pkgsftp.NewServer(ch)
				if err != nil {
					return
				}
				go func() { _ = srv.Serve(); _ = ch.Close() }()
			}
		}()
	}
}

func env(k string) string {
	if k == "PW" {
		return password
	}
	return ""
}

func store(t *testing.T, cfg config.Storage) *Store {
	t.Helper()
	s, err := New(cfg, env)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestContract(t *testing.T) {
	t.Parallel()
	storagetest.Suite(t, func(t *testing.T) storage.Storage { return store(t, serve(t)) })
}

func TestIdentityFileAndItsPermissions(t *testing.T) {
	t.Parallel()
	cfg := serve(t)
	_, pemKey := newKey(t)
	cfg.PasswordEnv, cfg.IdentityFile = "", filepath.Join(t.TempDir(), "id")
	if err := os.WriteFile(cfg.IdentityFile, pemKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store(t, cfg).Put(context.Background(), "db/a.dump", strings.NewReader("x")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfg.IdentityFile, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := store(t, cfg).List(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Errorf("a group-readable key was used: %v", err)
	}
}

func TestUntrustedHostKeyIsRefused(t *testing.T) {
	t.Parallel()
	cfg := serve(t)
	other, _ := newKey(t)
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	for name, content := range map[string]string{
		"a different key": knownhosts.Line([]string{addr}, other.PublicKey()) + "\n",
		"unknown host":    "",
	} {
		if err := os.WriteFile(cfg.KnownHosts, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		err := store(t, cfg).Put(context.Background(), "db/a.dump", strings.NewReader("x"))
		if err == nil || !strings.Contains(err.Error(), "known_hosts") {
			t.Errorf("%s: err = %v, want a host key refusal", name, err)
		}
	}
	if entries, _ := os.ReadDir(cfg.Path); len(entries) != 0 {
		t.Errorf("data reached an untrusted server: %v", entries)
	}
}

func TestWrongPasswordIsNotEchoed(t *testing.T) {
	t.Parallel()
	s, err := New(serve(t), func(string) string { return "wrong-guess" })
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.List(context.Background(), "")
	if err == nil || strings.Contains(err.Error(), "wrong-guess") {
		t.Errorf("err = %v", err)
	}
}

func TestOnlyAWholeObjectEndsCleanly(t *testing.T) {
	t.Parallel()
	if err := readError(10, 10, nil); err != nil {
		t.Error(err)
	}
	for name, err := range map[string]error{"short": readError(9, 10, nil), "grown": readError(11, 10, nil), "lost": readError(3, 10, io.EOF)} {
		if err == nil || errors.Is(err, io.EOF) {
			t.Errorf("%s: %v would pass as the end of the object", name, err)
		}
	}
}

func TestMissingRootAndLinks(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg := serve(t)
	missing := cfg
	missing.Path = filepath.Join(cfg.Path, "not-mounted")
	if err := store(t, missing).Put(ctx, "db/a.dump", strings.NewReader("x")); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("missing root: %v", err)
	}
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(cfg.Path, "link")); err != nil {
		t.Fatal(err)
	}
	s := store(t, cfg)
	if _, err := s.Get(ctx, "link/secret"); err == nil {
		t.Error("Get followed a link out of the storage")
	}
	if err := s.Put(ctx, "link/new", strings.NewReader("x")); err == nil {
		t.Error("Put followed a link out of the storage")
	}
	if objs, err := s.List(ctx, ""); err != nil || len(objs) != 0 {
		t.Errorf("List = %v, %v", objs, err)
	}
}
