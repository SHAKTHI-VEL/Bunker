// Package sftp stores backups in a folder on an SSH server.
//
// Put streams into a hidden "<random>.partial" file next to the object, asks the
// server to flush it (fsync@openssh.com, where supported), checks its size and
// renames it over the final name (posix-rename@openssh.com, atomic). A failed
// or cancelled upload never leaves something that looks complete.
//
// The server's host key must be in known_hosts; there is no option to skip that
// check. The folder (path) must already exist. Symbolic links below it are not
// followed. SFTP cannot sync a folder, so a server crash right after Put can
// lose the new name.
package sftp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	pkgsftp "github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/crypto"
	"github.com/YOUR_ORG/bunker/internal/storage"
)

const (
	dialTimeout = 30 * time.Second
	// cancelGrace is how long a cancelled operation may use the connection to
	// remove its partial file before the connection is closed under it.
	cancelGrace   = 10 * time.Second
	uploadWorkers = 32
)

// Store is a storage backed by an SFTP folder. Every operation opens its own
// connection, so a long-running daemon never holds a dead one.
//
// shortcut: a handshake per call makes `list` over hundreds of backups slow;
// cache one connection with reconnect if that bites.
type Store struct {
	addr, root string
	ssh        func() (*ssh.ClientConfig, error)
}

var _ storage.Storage = (*Store)(nil)

// Factory is the storage.Factory for type "sftp".
func Factory(_ string, cfg config.Storage) (storage.Storage, error) { return New(cfg, os.Getenv) }

// New returns a store for cfg. It reads no files and contacts nothing.
func New(cfg config.Storage, getenv func(string) string) (*Store, error) {
	if cfg.Host == "" || cfg.User == "" || cfg.Path == "" {
		return nil, errors.New("sftp storage needs host, user and path")
	}
	if (cfg.IdentityFile == "") == (cfg.PasswordEnv == "") {
		return nil, errors.New("sftp storage needs exactly one of identity_file or password_env")
	}
	port := cfg.Port
	if port == 0 {
		port = 22
	}
	s := &Store{addr: net.JoinHostPort(cfg.Host, strconv.Itoa(port)), root: path.Clean(cfg.Path)}
	s.ssh = func() (*ssh.ClientConfig, error) { return clientConfig(cfg, s.addr, getenv) }
	return s, nil
}

func clientConfig(cfg config.Storage, addr string, getenv func(string) string) (*ssh.ClientConfig, error) {
	known, err := knownhosts.New(cfg.KnownHosts)
	if err != nil {
		return nil, fmt.Errorf("reading known_hosts (add the server with: ssh-keyscan %s, after checking its fingerprint): %w", cfg.Host, err)
	}
	var auth ssh.AuthMethod
	if cfg.PasswordEnv != "" {
		pw := getenv(cfg.PasswordEnv)
		if pw == "" {
			return nil, fmt.Errorf("environment variable %s (sftp password) is not set", cfg.PasswordEnv)
		}
		auth = ssh.Password(pw)
	} else {
		data, err := crypto.ReadPrivateFile("sftp identity file", cfg.IdentityFile)
		if err != nil {
			return nil, err
		}
		key, err := ssh.ParsePrivateKey(data)
		if err != nil {
			return nil, fmt.Errorf("sftp identity file %s: not a usable private key (passphrase-protected keys are not supported): %w", cfg.IdentityFile, err)
		}
		auth = ssh.PublicKeys(key)
	}
	return &ssh.ClientConfig{
		User: cfg.User, Auth: []ssh.AuthMethod{auth}, Timeout: dialTimeout,
		HostKeyCallback:   known,
		HostKeyAlgorithms: knownAlgorithms(known, addr),
	}, nil
}

// knownAlgorithms asks the server for the kinds of host key known_hosts holds
// for it. Without this it may offer another kind and look like an impostor.
func knownAlgorithms(known ssh.HostKeyCallback, addr string) []string {
	var ke *knownhosts.KeyError
	if !errors.As(known(addr, &net.TCPAddr{IP: net.IPv4zero}, noKey{}), &ke) {
		return nil
	}
	var algos []string
	for _, k := range ke.Want { // host certificates (@cert-authority) are not supported
		if t := k.Key.Type(); t == ssh.KeyAlgoRSA {
			algos = append(algos, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256)
		} else {
			algos = append(algos, t)
		}
	}
	return algos
}

// noKey matches no known host key, which makes known_hosts list the ones it has.
type noKey struct{}

func (noKey) Type() string                        { return "none" }
func (noKey) Marshal() []byte                     { return nil }
func (noKey) Verify([]byte, *ssh.Signature) error { return errors.New("no key") }

type session struct {
	*pkgsftp.Client
	conn *ssh.Client
	stop func() bool
}

// close drops the SSH connection first: closing the sftp client alone waits for
// the server, and a stalled server would hang bunker for good.
func (c *session) close() {
	c.stop()
	_ = c.conn.Close()
	_ = c.Close()
}

// connect dials the server. A cancelled ctx closes the connection, after grace.
func (s *Store) connect(ctx context.Context, grace time.Duration) (*session, error) {
	cc, err := s.ssh()
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: dialTimeout}
	nc, err := d.DialContext(ctx, "tcp", s.addr)
	if err != nil {
		return nil, fmt.Errorf("connecting to %s: %w", s.addr, err)
	}
	stop := context.AfterFunc(ctx, func() { time.AfterFunc(grace, func() { _ = nc.Close() }) })
	fail := func(err error) (*session, error) {
		stop()
		_ = nc.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	_ = nc.SetDeadline(time.Now().Add(dialTimeout))
	sc, chans, reqs, err := ssh.NewClientConn(nc, s.addr, cc)
	if err != nil {
		var ke *knownhosts.KeyError
		if errors.As(err, &ke) {
			return fail(fmt.Errorf("the host key of %s is not the one in known_hosts, or is missing: check the server's fingerprint before adding it: %w", s.addr, err))
		}
		return fail(fmt.Errorf("signing in to %s as %s: %w", s.addr, cc.User, err))
	}
	conn := ssh.NewClient(sc, chans, reqs)
	client, err := pkgsftp.NewClient(conn, pkgsftp.UseConcurrentWrites(true))
	if err != nil {
		_ = conn.Close()
		return fail(fmt.Errorf("starting sftp on %s: %w", s.addr, err))
	}
	_ = nc.SetDeadline(time.Time{})
	return &session{Client: client, conn: conn, stop: stop}, nil
}

func (s *Store) full(key string) string { return path.Join(s.root, key) }

func (s *Store) checkRoot(c *session) error {
	fi, err := c.Stat(s.root)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("storage path %s does not exist on the server: create it first", s.root)
	}
	if err != nil {
		return fmt.Errorf("checking storage path %s: %w", s.root, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("storage path %s is not a directory", s.root)
	}
	return nil
}

var errNotDir = errors.New("is a file, not a directory")

// walkTo checks each folder of the slash-separated rel, refusing links. With
// create it makes missing ones; without, it reports a missing one as false.
func (s *Store) walkTo(c *session, rel string, create bool) (bool, error) {
	if rel == "." {
		return true, nil
	}
	cur := s.root
	for _, comp := range strings.Split(rel, "/") {
		cur = path.Join(cur, comp)
		fi, err := c.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			if !create {
				return false, nil
			}
			merr := c.Mkdir(cur)
			if fi, err = c.Lstat(cur); err != nil && merr != nil {
				return false, fmt.Errorf("creating folder %s: %w", cur, merr)
			}
		}
		switch {
		case err != nil:
			return false, fmt.Errorf("checking %s: %w", cur, err)
		case fi.Mode()&fs.ModeSymlink != 0:
			return false, fmt.Errorf("%s is a symbolic link: bunker does not follow links inside a storage", cur)
		case !fi.IsDir():
			return false, fmt.Errorf("%s %w", cur, errNotDir)
		}
	}
	return true, nil
}

// source counts what was read and remembers a failure, whatever the library
// makes of it: a truncated stream must never be committed.
type source struct {
	ctx context.Context
	r   io.Reader
	n   int64
	err error
}

func (s *source) Read(p []byte) (int, error) {
	if err := s.ctx.Err(); err != nil {
		s.err = err
		return 0, err
	}
	n, err := s.r.Read(p)
	s.n += int64(n)
	if err != nil && err != io.EOF { //nolint:errorlint // io.Reader contract: EOF is returned unwrapped
		s.err = err
	}
	return n, err
}

// Put implements storage.Storage.
func (s *Store) Put(ctx context.Context, key string, r io.Reader) (err error) {
	if err := storage.ValidateKey(key); err != nil {
		return err
	}
	if r == nil {
		return errors.New("storing an object: no data given")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("storing %q: %w", key, err)
	}
	c, err := s.connect(ctx, cancelGrace)
	if err != nil {
		return fmt.Errorf("storing %q: %w", key, err)
	}
	defer c.close()
	defer func() {
		if err != nil && ctx.Err() != nil {
			err = fmt.Errorf("storing %q: %w", key, ctx.Err())
		}
	}()
	if err := s.checkRoot(c); err != nil {
		return err
	}
	dir := path.Dir(key)
	if _, err := s.walkTo(c, dir, true); err != nil {
		return fmt.Errorf("storing %q: %w", key, err)
	}
	if fi, lerr := c.Lstat(s.full(key)); lerr == nil && fi.IsDir() {
		return fmt.Errorf("storing %q: a folder with that name exists", key)
	}

	var suffix [6]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return fmt.Errorf("storing %q: %w", key, err)
	}
	tmp := s.full(path.Join(dir, "."+hex.EncodeToString(suffix[:])+storage.PartialSuffix))
	f, err := c.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return fmt.Errorf("storing %q: creating the temporary file: %w", key, err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = f.Close()
			if rerr := c.Remove(tmp); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
				slog.Warn("could not remove a partial upload; it is hidden and safe to delete", "file", tmp, "error", rerr)
			}
		}
	}()
	// Backups are not for other users of the server.
	if err := f.Chmod(0o640); err != nil {
		slog.Debug("the sftp server did not accept the file mode", "error", err)
	}

	src := &source{ctx: ctx, r: r}
	_, err = f.ReadFromWithConcurrency(src, uploadWorkers)
	if src.err != nil {
		return fmt.Errorf("storing %q: %w", key, src.err)
	}
	if err != nil {
		return fmt.Errorf("storing %q: %w", key, err)
	}
	if _, ok := c.HasExtension("fsync@openssh.com"); ok {
		if err := f.Sync(); err != nil {
			return fmt.Errorf("storing %q: syncing to disk: %w", key, err)
		}
	}
	// Writes are sent in parallel: make sure all of it is really there.
	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("storing %q: checking the upload: %w", key, err)
	}
	if fi.Size() != src.n {
		return fmt.Errorf("storing %q: the server has %d of %d bytes", key, fi.Size(), src.n)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("storing %q: closing: %w", key, err)
	}
	if err := ctx.Err(); err != nil { // a last chance to abort before the object appears
		return fmt.Errorf("storing %q: %w", key, err)
	}
	// Without the extension a plain rename refuses to replace, which loses nothing.
	rename := c.Rename
	if _, ok := c.HasExtension("posix-rename@openssh.com"); ok {
		rename = c.PosixRename
	}
	if err := rename(tmp, s.full(key)); err != nil {
		return fmt.Errorf("storing %q: moving into place: %w", key, err)
	}
	committed = true
	return nil
}

// locate reports whether key is a regular file there, and its size.
func (s *Store) locate(c *session, key string) (ok bool, size int64, err error) {
	if err := s.checkRoot(c); err != nil {
		return false, 0, err
	}
	ok, err = s.walkTo(c, path.Dir(key), false)
	if errors.Is(err, errNotDir) {
		return false, 0, nil
	}
	if err != nil || !ok {
		return false, 0, err
	}
	fi, err := c.Lstat(s.full(key))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, 0, nil
	case err != nil:
		return false, 0, err
	case fi.Mode()&fs.ModeSymlink != 0:
		return false, 0, fmt.Errorf("%s is a symbolic link: bunker does not follow links inside a storage", key)
	}
	return fi.Mode().IsRegular(), fi.Size(), nil
}

// open validates key, connects and confirms the object exists.
func (s *Store) open(ctx context.Context, op, key string) (*session, int64, error) {
	if err := storage.ValidateKey(key); err != nil {
		return nil, 0, err
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, fmt.Errorf("%s %q: %w", op, key, err)
	}
	c, err := s.connect(ctx, 0)
	if err != nil {
		return nil, 0, fmt.Errorf("%s %q: %w", op, key, err)
	}
	ok, size, err := s.locate(c, key)
	if err == nil && !ok {
		err = storage.ErrNotFound
	}
	if err != nil {
		c.close()
		return nil, 0, fmt.Errorf("%s %q: %w", op, key, err)
	}
	return c, size, nil
}

// Get implements storage.Storage.
func (s *Store) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	c, size, err := s.open(ctx, "getting", key)
	if err != nil {
		return nil, err
	}
	f, err := c.Open(s.full(key))
	if err != nil {
		c.close()
		return nil, fmt.Errorf("getting %q: %w", key, err)
	}
	// WriteTo keeps several reads in flight, which matters over a slow link.
	pr, pw := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		n, err := f.WriteTo(pw)
		pw.CloseWithError(readError(n, size, err))
	}()
	return &reader{ctx: ctx, pr: pr, done: done, c: c}, nil
}

// readError makes sure only a whole object ends cleanly. The library skips over
// a short answer from the server, and a lost connection reads like end of file.
func readError(got, want int64, err error) error {
	switch {
	case err != nil:
		return fmt.Errorf("reading from the sftp server: %v", err) //nolint:errorlint // must not match io.EOF
	case got != want:
		return fmt.Errorf("read %d of %d bytes from the sftp server: %w", got, want, io.ErrUnexpectedEOF)
	}
	return nil
}

type reader struct {
	ctx  context.Context
	pr   *io.PipeReader
	done <-chan struct{}
	c    *session
}

func (r *reader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := r.pr.Read(p)
	if err != nil && r.ctx.Err() != nil {
		err = r.ctx.Err()
	}
	return n, err
}

func (r *reader) Close() error {
	_ = r.pr.Close()
	r.c.close()
	<-r.done
	return nil
}

// Delete implements storage.Storage.
func (s *Store) Delete(ctx context.Context, key string) error {
	c, _, err := s.open(ctx, "deleting", key)
	if err != nil {
		return err
	}
	defer c.close()
	if err := c.Remove(s.full(key)); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			err = storage.ErrNotFound
		}
		return fmt.Errorf("deleting %q: %w", key, err)
	}
	return nil
}

// List implements storage.Storage. A folder that cannot be read is an error,
// never a silently shorter list.
func (s *Store) List(ctx context.Context, prefix string) ([]storage.Object, error) {
	if err := storage.ValidatePrefix(prefix); err != nil {
		return nil, err
	}
	c, err := s.connect(ctx, 0)
	if err != nil {
		return nil, fmt.Errorf("listing %q: %w", prefix, err)
	}
	defer c.close()
	if err := s.checkRoot(c); err != nil {
		return nil, err
	}
	start := "."
	if i := strings.LastIndex(prefix, "/"); i > 0 {
		start = prefix[:i]
	}
	ok, err := s.walkTo(c, start, false)
	if errors.Is(err, errNotDir) || (err == nil && !ok) {
		return nil, nil
	}
	var out []storage.Object
	var walk func(rel string) error
	walk = func(rel string) error {
		entries, err := c.ReadDirContext(ctx, s.full(rel))
		if errors.Is(err, fs.ErrNotExist) && rel != start {
			return nil // removed while walking
		}
		if err != nil {
			return fmt.Errorf("reading folder %s: %w", s.full(rel), err)
		}
		for _, e := range entries {
			// The server chooses these names: keep them inside the folder.
			name := e.Name()
			if name == "." || name == ".." || strings.Contains(name, "/") {
				continue
			}
			p := path.Join(rel, name)
			switch {
			case e.IsDir():
				if strings.HasPrefix(p+"/", prefix) || strings.HasPrefix(prefix, p+"/") {
					if err := walk(p); err != nil {
						return err
					}
				}
			case e.Mode().IsRegular() && !strings.HasSuffix(name, storage.PartialSuffix) && strings.HasPrefix(p, prefix):
				out = append(out, storage.Object{Key: p, Size: e.Size(), ModTime: e.ModTime().UTC()})
			}
		}
		return nil
	}
	if err == nil {
		err = walk(start)
	}
	if cerr := ctx.Err(); cerr != nil {
		err = cerr
	}
	if err != nil {
		return nil, fmt.Errorf("listing %q: %w", prefix, err)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}
