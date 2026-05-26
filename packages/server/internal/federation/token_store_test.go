package federation

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vaporrmm/server/internal/crypto"
)

// The crypto package's init() requires SECRETS_ENCRYPTION_KEY at process
// start (or it os.Exit(1)s), matching CI. TestMain then pins a known key
// so encryption is deterministic across this package's tests.
func TestMain(m *testing.M) {
	if err := crypto.SetKeyForTests("fmZn0pFd/f58gKeknlaECEbcMDh5oQ+nRhFB/sAMScY="); err != nil {
		panic(err)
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
