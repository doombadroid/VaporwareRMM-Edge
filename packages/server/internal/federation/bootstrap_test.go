package federation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testEd25519PEM(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func testBundle(vantageURL, pemKey string) EnrollmentBundle {
	return EnrollmentBundle{
		EnrollmentToken:     "vrt_testenrollmenttoken",
		TailscaleAuthKey:    "tskey-auth-testkey123456",
		VantageJWTPublicKey: pemKey,
		VantageURL:          vantageURL,
		ExpiresAt:           time.Now().Add(time.Hour).Unix(),
		TenantID:            "tenant-uuid-1",
		Notes:               "acme HQ",
	}
}

type fakeTailscale struct {
	upErr    error
	id       string
	ip       string
	idErr    error
	upCalled bool
}

func (f *fakeTailscale) Up(ctx context.Context, key, host string) error {
	f.upCalled = true
	return f.upErr
}
func (f *fakeTailscale) SelfIdentity(ctx context.Context) (string, string, error) {
	return f.id, f.ip, f.idErr
}

func registerMock(t *testing.T, status int, body any) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/edge/register" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		writeJSON(w, status, body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func bootstrapTestDeps(t *testing.T, ts tailscaleJoiner, store TokenStore, hc *http.Client, audited *bool, started **Client) bootstrapDeps {
	dir := t.TempDir()
	return bootstrapDeps{
		ts:          ts,
		tokenStore:  store,
		httpClient:  hc,
		hostname:    func() (string, error) { return "edge-test", nil },
		edgeVersion: "0.1.0",
		configPath:  filepath.Join(dir, "federation.json"),
		jwtKeyPath:  filepath.Join(dir, "jwt.enc"),
		auditPaired: func(edgeID, vantageURL string) { *audited = true },
		startLoop:   func(c *Client) { *started = c },
	}
}

func TestValidateBundle_RejectsMalformed(t *testing.T) {
	good := testBundle("https://vantage.example.ts.net", testEd25519PEM(t))
	if _, err := ValidateBundle(good); err != nil {
		t.Fatalf("good bundle rejected: %v", err)
	}
	cases := map[string]func(EnrollmentBundle) EnrollmentBundle{
		"missing enrollment token": func(b EnrollmentBundle) EnrollmentBundle { b.EnrollmentToken = ""; return b },
		"bad enrollment prefix":    func(b EnrollmentBundle) EnrollmentBundle { b.EnrollmentToken = "xyz"; return b },
		"missing tailscale key":    func(b EnrollmentBundle) EnrollmentBundle { b.TailscaleAuthKey = ""; return b },
		"bad tailscale charset":    func(b EnrollmentBundle) EnrollmentBundle { b.TailscaleAuthKey = "tskey-bad key!"; return b },
		"no tenant":                func(b EnrollmentBundle) EnrollmentBundle { b.TenantID = ""; return b },
		"http url":                 func(b EnrollmentBundle) EnrollmentBundle { b.VantageURL = "http://insecure.example"; return b },
		"unparseable url":          func(b EnrollmentBundle) EnrollmentBundle { b.VantageURL = "://nope"; return b },
		"bad pem":                  func(b EnrollmentBundle) EnrollmentBundle { b.VantageJWTPublicKey = "not pem"; return b },
		"expired":                  func(b EnrollmentBundle) EnrollmentBundle { b.ExpiresAt = time.Now().Add(-time.Hour).Unix(); return b },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ValidateBundle(mutate(testBundle("https://vantage.example.ts.net", testEd25519PEM(t)))); err == nil {
				t.Errorf("expected rejection for %q", name)
			}
		})
	}
}

func TestBootstrap_HappyPath(t *testing.T) {
	srv := registerMock(t, http.StatusOK, map[string]any{
		"edge_id":               "edge-1",
		"edge_token":            "vet_happytoken",
		"token_expires_at":      time.Now().Add(30 * 24 * time.Hour).Unix(),
		"poll_interval_seconds": 15,
	})
	ts := &fakeTailscale{id: "node-abc", ip: "100.64.0.9"}
	store := &memTokenStore{}
	audited := false
	var started *Client
	deps := bootstrapTestDeps(t, ts, store, srv.Client(), &audited, &started)

	if err := bootstrapWith(context.Background(), testBundle(srv.URL, testEd25519PEM(t)), deps); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if !ts.upCalled {
		t.Error("tailscale Up was not called")
	}
	if tok, calls := store.snapshot(); tok != "vet_happytoken" || calls != 1 {
		t.Errorf("token not persisted: token=%q calls=%d", tok, calls)
	}
	if !audited {
		t.Error("auditPaired not called — chain head would not be seeded for first poll")
	}
	if started == nil {
		t.Error("startLoop not called — poll loop not started after pair")
	}
}

func TestBootstrap_Register401_NoRuntime(t *testing.T) {
	srv := registerMock(t, http.StatusUnauthorized, map[string]any{"error": "unknown enrollment token"})
	store := &memTokenStore{}
	audited := false
	var started *Client
	deps := bootstrapTestDeps(t, &fakeTailscale{id: "n", ip: "100.64.0.1"}, store, srv.Client(), &audited, &started)

	err := bootstrapWith(context.Background(), testBundle(srv.URL, testEd25519PEM(t)), deps)
	if !errors.Is(err, ErrEnrollmentInvalid) {
		t.Fatalf("want ErrEnrollmentInvalid, got %v", err)
	}
	if started != nil {
		t.Error("runtime started despite registration failure")
	}
	if audited {
		t.Error("audit fired despite registration failure")
	}
}

func TestBootstrap_Register409_Consumed(t *testing.T) {
	srv := registerMock(t, http.StatusConflict, map[string]any{"error": "enrollment token already consumed"})
	var started *Client
	audited := false
	deps := bootstrapTestDeps(t, &fakeTailscale{id: "n", ip: "100.64.0.1"}, &memTokenStore{}, srv.Client(), &audited, &started)

	err := bootstrapWith(context.Background(), testBundle(srv.URL, testEd25519PEM(t)), deps)
	if !errors.Is(err, ErrEnrollmentConsumed) {
		t.Fatalf("want ErrEnrollmentConsumed, got %v", err)
	}
	if started != nil {
		t.Error("runtime started despite 409")
	}
}

func TestBootstrap_ConfigPersistFails_TokenCleared(t *testing.T) {
	// Register succeeds (token persisted), but SaveConfig then fails. The
	// token must be cleared so MaybeStart never sees a new config paired
	// with a stale token (codex round-1 #1).
	srv := registerMock(t, http.StatusOK, map[string]any{
		"edge_id":               "e1",
		"edge_token":            "vet_committed",
		"token_expires_at":      time.Now().Add(30 * 24 * time.Hour).Unix(),
		"poll_interval_seconds": 15,
	})
	store := &memTokenStore{}
	var started *Client
	audited := false
	deps := bootstrapTestDeps(t, &fakeTailscale{id: "n", ip: "100.64.0.1"}, store, srv.Client(), &audited, &started)
	// Force SaveConfig to fail: a regular file as the parent makes
	// MkdirAll(parent) fail with ENOTDIR.
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	deps.configPath = filepath.Join(blocker, "federation.json")

	err := bootstrapWith(context.Background(), testBundle(srv.URL, testEd25519PEM(t)), deps)
	if err == nil {
		t.Fatal("expected error when config persist fails")
	}
	if store.clearCount() < 1 {
		t.Errorf("token not cleared on partial failure (clearCount=%d)", store.clearCount())
	}
	if tok, _ := store.snapshot(); tok != "" {
		t.Errorf("token still present after cleanup: %q", tok)
	}
	if started != nil {
		t.Error("runtime started despite partial-bootstrap failure")
	}
}

func TestBootstrap_TailnetJoinFailure_NoRegister(t *testing.T) {
	// If the tailnet join fails, registration must not be attempted.
	srv := registerMock(t, http.StatusOK, map[string]any{"edge_id": "x", "edge_token": "vet_x", "token_expires_at": 1, "poll_interval_seconds": 15})
	ts := &fakeTailscale{upErr: errors.New("tailscale up: auth key rejected")}
	store := &memTokenStore{}
	var started *Client
	audited := false
	deps := bootstrapTestDeps(t, ts, store, srv.Client(), &audited, &started)

	err := bootstrapWith(context.Background(), testBundle(srv.URL, testEd25519PEM(t)), deps)
	if err == nil {
		t.Fatal("expected error on tailnet join failure")
	}
	if tok, _ := store.snapshot(); tok != "" {
		t.Errorf("token persisted despite join failure: %q", tok)
	}
	if started != nil {
		t.Error("runtime started despite join failure")
	}
}
