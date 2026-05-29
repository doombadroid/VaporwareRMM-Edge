package federation

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"vaporrmm/server/internal/crypto"
	"vaporrmm/server/internal/db"
)

// The crypto package's init() requires SECRETS_ENCRYPTION_KEY at process
// start (or it os.Exit(1)s), matching CI. TestMain then pins a known key
// so encryption is deterministic across this package's tests, AND brings
// up a SQLite memory DB so the F4b dispatcher / poll handler can call
// events.AuditLogTenantSync without panicking (audit writes to db.DB).
func TestMain(m *testing.M) {
	if err := crypto.SetKeyForTests("fmZn0pFd/f58gKeknlaECEbcMDh5oQ+nRhFB/sAMScY="); err != nil {
		panic(err)
	}
	// Init an in-memory SQLite for the audit + commands table so the F4b
	// dispatcher and poll handler can write audit rows without a real DB
	// (test env). file::memory:?cache=shared lets multiple driver
	// connections see the same in-memory DB — :memory: alone is per-
	// connection and the dispatcher goroutine pool would see different
	// empty DBs from the goroutine running migrations.
	if db.DB == nil {
		_ = os.Setenv("DATABASE_PATH", "file::memory:?cache=shared")
		if err := db.Init(); err != nil {
			panic(fmt.Sprintf("federation tests: db.Init: %v", err))
		}
		db.DB.DB.SetMaxOpenConns(1)
	}
	os.Exit(m.Run())
}

func tempStore(t *testing.T) *FileTokenStore {
	t.Helper()
	return NewFileTokenStore(filepath.Join(t.TempDir(), "federation_token.json"))
}

func TestFileTokenStore_SetGetRoundTrip(t *testing.T) {
	s := tempStore(t)
	exp := time.Now().Add(30 * 24 * time.Hour)
	if err := s.Set("vet_secrettoken", exp); err != nil {
		t.Fatalf("Set: %v", err)
	}
	tok, gotExp, err := s.Get()
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if tok != "vet_secrettoken" {
		t.Errorf("token = %q", tok)
	}
	if gotExp.Unix() != exp.Unix() {
		t.Errorf("expiry = %d, want %d", gotExp.Unix(), exp.Unix())
	}
}

func TestFileTokenStore_EncryptedAtRest(t *testing.T) {
	s := tempStore(t)
	const secret = "vet_plaintext_must_not_appear"
	if err := s.Set(secret, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("Set: %v", err)
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatalf("read raw: %v", err)
	}
	if strings.Contains(string(raw), secret) {
		t.Fatalf("plaintext token found on disk: %s", raw)
	}
	if !strings.Contains(string(raw), "enc:") {
		t.Errorf("expected ciphertext (enc: prefix) on disk, got: %s", raw)
	}
}

func TestFileTokenStore_AtomicWrite_StaleNewIgnored(t *testing.T) {
	s := tempStore(t)
	if err := s.Set("vet_A", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("Set A: %v", err)
	}
	// Simulate a crash mid-write: a ".new" sibling with garbage, left
	// behind because the process died before the rename. The canonical
	// file must be untouched, and Get must never read the ".new".
	if err := os.WriteFile(s.path+".new", []byte("garbage half-write"), 0o600); err != nil {
		t.Fatalf("seed stale .new: %v", err)
	}
	tok, _, err := s.Get()
	if err != nil {
		t.Fatalf("Get after stale .new: %v", err)
	}
	if tok != "vet_A" {
		t.Errorf("canonical value changed by stale .new: got %q", tok)
	}
	// A subsequent successful Set overwrites the canonical file atomically.
	if err := s.Set("vet_B", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("Set B: %v", err)
	}
	tok, _, err = s.Get()
	if err != nil || tok != "vet_B" {
		t.Fatalf("after Set B: tok=%q err=%v", tok, err)
	}
}

func TestFileTokenStore_Clear(t *testing.T) {
	s := tempStore(t)
	if err := s.Set("vet_x", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if err := s.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if _, _, err := s.Get(); !errors.Is(err, ErrNoToken) {
		t.Fatalf("after Clear want ErrNoToken, got %v", err)
	}
	if _, err := os.Stat(s.path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("file still exists after Clear")
	}
}

func TestFileTokenStore_GetMissing_ReturnsErrNoToken(t *testing.T) {
	s := tempStore(t)
	if _, _, err := s.Get(); !errors.Is(err, ErrNoToken) {
		t.Fatalf("want ErrNoToken on missing file, got %v", err)
	}
}

func TestFileTokenStore_AtomicWrite_ConcurrentSetsNoInterference(t *testing.T) {
	s := tempStore(t)
	const n = 100
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_ = s.Set(fmt.Sprintf("vet_val_%03d", i), time.Now().Add(time.Hour))
		}(i)
	}
	wg.Wait()

	// The canonical file must hold exactly one well-formed value, never a
	// truncated or byte-interleaved mix from two writers sharing a temp.
	tok, _, err := s.Get()
	if err != nil {
		t.Fatalf("Get after %d concurrent Sets: %v", n, err)
	}
	if !strings.HasPrefix(tok, "vet_val_") || len(tok) != len("vet_val_000") {
		t.Errorf("token looks interleaved/garbled: %q", tok)
	}
	// No leftover temp files — every writer's unique temp was either renamed
	// away or cleaned up.
	entries, err := os.ReadDir(filepath.Dir(s.path))
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".new") {
			t.Errorf("leftover temp file after concurrent writes: %s", e.Name())
		}
	}
}

func TestFileTokenStore_Clear_RemovesAllTempSiblings(t *testing.T) {
	dir := t.TempDir()
	s := NewFileTokenStore(filepath.Join(dir, "token.json"))
	// Simulate interrupted writes: randomly-named temp siblings (the
	// os.CreateTemp pattern) plus the canonical file.
	for _, name := range []string{"token.json.abc123.new", "token.json.def456.new", "token.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "token.json") {
			t.Errorf("expected all token files removed, found leftover: %s", e.Name())
		}
	}
}

func TestFileTokenStore_Clear_MissingDirNotError(t *testing.T) {
	// A never-paired Edge: the directory was never created. Clear must still
	// succeed — the post-removal directory fsync must tolerate a missing dir
	// rather than reporting failure (codex round 7).
	s := NewFileTokenStore(filepath.Join(t.TempDir(), "never", "exists", "token.json"))
	if err := s.Clear(); err != nil {
		t.Fatalf("Clear on never-created store: %v", err)
	}
}

func TestFileTokenStore_CorruptFile(t *testing.T) {
	s := tempStore(t)
	if err := os.WriteFile(s.path, []byte("{not valid json"), 0o600); err != nil {
		t.Fatalf("seed corrupt: %v", err)
	}
	_, _, err := s.Get()
	if err == nil || errors.Is(err, ErrNoToken) {
		t.Fatalf("want a corrupt-file error, got %v", err)
	}
	if !strings.Contains(err.Error(), "corrupt") {
		t.Errorf("error should describe corruption: %v", err)
	}
}
