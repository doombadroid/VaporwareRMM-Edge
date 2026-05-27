package federation

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"vaporrmm/server/internal/crypto"
)

// DefaultTokenStorePath is where the federation bearer token is persisted
// on Linux (Edge's primary deployment target).
const DefaultTokenStorePath = "/etc/vaporrmm/federation_token.json"

// tokenStoreEnvelopeVersion versions the on-disk JSON so a future format
// change is detected rather than silently mis-parsed.
const tokenStoreEnvelopeVersion = 1

// ErrNoToken is returned by Get when no token file exists — i.e. the Edge
// is standalone, not paired with a Vantage.
var ErrNoToken = errors.New("federation token store: no token persisted")

// tokenEnvelope is the on-disk JSON. Token holds crypto.Encrypt
// ciphertext ("enc:..."), never plaintext.
type tokenEnvelope struct {
	Version   int    `json:"version"`
	Token     string `json:"token"`      // ciphertext (enc:...)
	ExpiresAt int64  `json:"expires_at"` // unix seconds
}

// FileTokenStore persists the Edge federation bearer token to a single
// JSON file, encrypted at rest with crypto.Encrypt (AES-256-GCM). It
// satisfies TokenStore.
//
// Atomicity: Set writes a sibling ".new" file, fsyncs it, then renames it
// over the canonical path. POSIX rename(2) is atomic, so a reader (or a
// crash) never observes a half-written token — the canonical file is
// either the previous value or the complete new value. (On Windows,
// rename over an existing file is not guaranteed atomic; Edge's primary
// target is Linux, and this limitation is documented for a future port.)
//
// Single-process only: Edge is intentionally single-node (#22 Q10
// multi-node is Vantage-only). There is no cross-process lock; two
// processes writing this file concurrently could interleave Set/Clear.
// That topology is out of scope by design.
type FileTokenStore struct {
	path string
}

// NewFileTokenStore returns a store at path, or DefaultTokenStorePath
// when path is empty.
func NewFileTokenStore(path string) *FileTokenStore {
	if path == "" {
		path = DefaultTokenStorePath
	}
	return &FileTokenStore{path: path}
}

// Set encrypts the token and atomically persists it. It fails closed if
// encryption is not configured, so a plaintext token never reaches disk.
func (s *FileTokenStore) Set(token string, expiresAt time.Time) error {
	if err := crypto.MustBeEnabled(); err != nil {
		return fmt.Errorf("federation token store: refusing to persist token: %w", err)
	}
	ct, err := crypto.Encrypt(token)
	if err != nil {
		return fmt.Errorf("federation token store: encrypt: %w", err)
	}
	blob, err := json.Marshal(tokenEnvelope{
		Version:   tokenStoreEnvelopeVersion,
		Token:     ct,
		ExpiresAt: expiresAt.Unix(),
	})
	if err != nil {
		return fmt.Errorf("federation token store: marshal: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("federation token store: mkdir: %w", err)
	}
	return atomicWriteFile(s.path, blob)
}

// Get reads and decrypts the persisted token. Returns ErrNoToken when the
// file is absent (standalone Edge), and a descriptive error when the file
// exists but is corrupt or undecryptable. It also fails closed when
// encryption is unavailable, so on-disk ciphertext is never handed back
// as if it were a plaintext token.
func (s *FileTokenStore) Get() (string, time.Time, error) {
	if err := crypto.MustBeEnabled(); err != nil {
		return "", time.Time{}, fmt.Errorf("federation token store: cannot read token: %w", err)
	}
	blob, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return "", time.Time{}, ErrNoToken
	}
	if err != nil {
		return "", time.Time{}, fmt.Errorf("federation token store: read: %w", err)
	}
	var env tokenEnvelope
	if err := json.Unmarshal(blob, &env); err != nil {
		return "", time.Time{}, fmt.Errorf("federation token store: corrupt envelope: %w", err)
	}
	if env.Version != tokenStoreEnvelopeVersion {
		return "", time.Time{}, fmt.Errorf("federation token store: unsupported envelope version %d", env.Version)
	}
	plain, err := crypto.Decrypt(env.Token)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("federation token store: decrypt: %w", err)
	}
	return plain, time.Unix(env.ExpiresAt, 0), nil
}

// Clear removes the token file and every temp sibling left by an
// interrupted atomic write (F6 unpair). atomicWriteFile uses os.CreateTemp,
// which produces randomly-named "<path>.<rand>.new" files, so a fixed
// "<path>.new" no longer matches — glob the pattern instead (codex
// round-3 #2). An absent file is not an error.
func (s *FileTokenStore) Clear() error {
	var errs []error
	if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, fmt.Errorf("remove canonical: %w", err))
	}
	matches, err := filepath.Glob(s.path + ".*.new")
	if err != nil {
		errs = append(errs, fmt.Errorf("glob temp siblings: %w", err))
	}
	for _, m := range matches {
		if err := os.Remove(m); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove %s: %w", m, err))
		}
	}
	// Flush the parent directory so the unlink(s) are durable: a token file
	// that reappears after power loss would silently defeat unpair and let a
	// stale federation token keep authenticating. Same durability contract as
	// atomicWriteFile (codex round 7). A missing dir means nothing was ever
	// persisted — not an error.
	if err := fsyncDir(filepath.Dir(s.path)); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// fsyncDir flushes a directory's metadata so a contained create/rename/unlink
// is durable across power loss. Any caller that mutates directory entries (an
// atomic rename, or an unlink on unpair) must call this before reporting
// success.
func fsyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("federation token store: open dir for fsync: %w", err)
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		return fmt.Errorf("federation token store: directory fsync failed: %w", err)
	}
	if err := d.Close(); err != nil {
		return fmt.Errorf("federation token store: directory close failed: %w", err)
	}
	return nil
}

// atomicWriteFile writes data to <path>.new, fsyncs it, renames it over
// path, then fsyncs the parent directory so the rename survives power
// loss. The ".new" temp is cleaned up if anything fails before the
// rename.
func atomicWriteFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	// Unique temp name so overlapping Set() calls never share a temp inode
	// (codex round-1 #2): a fixed "<path>.new" let a second writer truncate
	// or interleave the first writer's bytes, breaking the atomic-write
	// guarantee. CreateTemp also creates with 0o600 on Unix.
	f, err := os.CreateTemp(dir, filepath.Base(path)+".*.new")
	if err != nil {
		return fmt.Errorf("federation token store: create temp: %w", err)
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	// Explicit chmod for platforms where CreateTemp's default mode differs.
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("federation token store: chmod temp: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("federation token store: write tmp: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("federation token store: fsync tmp: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("federation token store: close tmp: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("federation token store: rename: %w", err)
	}
	cleanup = false
	// Directory fsync is part of the durability contract: the rename is
	// durable across power loss only once the parent directory's metadata
	// is flushed. Surface failures instead of swallowing them, so Set
	// never reports success on a half-durable write (codex round-1 #6).
	return fsyncDir(dir)
}
