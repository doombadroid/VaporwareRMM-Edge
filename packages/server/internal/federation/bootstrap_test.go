package federation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
		startLoop:   func(c *Client, _ time.Duration, _ string) { *started = c },
		// Fast identity polling so empty-identity tests don't sit on the
		// 4-minute production budget.
		identityPollTimeout:    100 * time.Millisecond,
		identityInitialBackoff: 1 * time.Millisecond,
		identityMaxBackoff:     5 * time.Millisecond,
	}
}

// idResult is one scripted SelfIdentity return.
type idResult struct{ id, ip string }

// sequenceTailscale returns successive SelfIdentity results, clamping to the
// last entry so "always empty" or "empty then approved" are both expressible.
type sequenceTailscale struct {
	results  []idResult
	upErr    error
	upCalled bool
	calls    int
}

func (s *sequenceTailscale) Up(ctx context.Context, key, host string) error {
	s.upCalled = true
	return s.upErr
}
func (s *sequenceTailscale) SelfIdentity(ctx context.Context) (string, string, error) {
	i := s.calls
	s.calls++
	if i >= len(s.results) {
		i = len(s.results) - 1
	}
	return s.results[i].id, s.results[i].ip, nil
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

func containsArg(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}

// authKeyFileArg returns the path from a "--auth-key=file:<path>" arg, or "".
func authKeyFileArg(args []string) string {
	for _, a := range args {
		if p, ok := strings.CutPrefix(a, "--auth-key=file:"); ok {
			return p
		}
	}
	return ""
}

func argsContainSubstring(args []string, sub string) bool {
	for _, a := range args {
		if strings.Contains(a, sub) {
			return true
		}
	}
	return false
}

func TestCLITailscale_Up_PreservesExistingFlags(t *testing.T) {
	var upArgs []string
	runner := func(ctx context.Context, args ...string) ([]byte, error) {
		switch {
		case len(args) >= 2 && args[0] == "debug" && args[1] == "prefs":
			return []byte(`{"RunSSH":true,"RouteAll":true,"CorpDNS":false,"ShieldsUp":true,"OperatorUser":"alice","AdvertiseRoutes":["10.0.0.0/24","0.0.0.0/0","::/0"],"AdvertiseTags":["tag:edge","tag:msp"]}`), nil
		case args[0] == "up":
			upArgs = append([]string(nil), args...)
			return nil, nil
		}
		return nil, nil
	}
	ts := cliTailscale{run: runner}
	if err := ts.Up(context.Background(), "tskey-auth-x", "edge-1"); err != nil {
		t.Fatalf("Up: %v", err)
	}
	for _, want := range []string{
		"up", "--force-reauth", "--hostname=edge-1",
		"--ssh=true", "--accept-routes=true", "--accept-dns=false", "--shields-up=true",
		"--operator=alice", "--advertise-exit-node", "--advertise-routes=10.0.0.0/24",
		"--advertise-tags=tag:edge,tag:msp",
	} {
		if !containsArg(upArgs, want) {
			t.Errorf("tailscale up missing %q; got %v", want, upArgs)
		}
	}
	// The auth key is handed over by file path, never plaintext in argv.
	if authKeyFileArg(upArgs) == "" {
		t.Errorf("expected an --auth-key=file: arg; got %v", upArgs)
	}
	if argsContainSubstring(upArgs, "tskey-auth-x") {
		t.Errorf("plaintext auth key leaked into argv: %v", upArgs)
	}
}

// TestFlagsFromPrefs_AllBooleanPreferencesEmittedExplicitly is the forcing
// function for the recurring "missed Tailscale preference" class (rounds 1,
// 2, 7): every boolean preference in tailscalePrefs must be emitted with its
// value in BOTH directions, so a false value can't silently revert to a
// Tailscale default on re-join. Adding a boolean to the struct + flagsFromPrefs
// REQUIRES adding it here, or this test fails in CI.
func TestFlagsFromPrefs_AllBooleanPreferencesEmittedExplicitly(t *testing.T) {
	booleanPrefs := []struct {
		flag     string
		setTrue  func(*tailscalePrefs) // makes the flag emit =true
		setFalse func(*tailscalePrefs) // makes the flag emit =false
	}{
		{"--ssh", func(p *tailscalePrefs) { p.RunSSH = true }, func(p *tailscalePrefs) { p.RunSSH = false }},
		{"--accept-routes", func(p *tailscalePrefs) { p.RouteAll = true }, func(p *tailscalePrefs) { p.RouteAll = false }},
		{"--accept-dns", func(p *tailscalePrefs) { p.CorpDNS = true }, func(p *tailscalePrefs) { p.CorpDNS = false }},
		{"--shields-up", func(p *tailscalePrefs) { p.ShieldsUp = true }, func(p *tailscalePrefs) { p.ShieldsUp = false }},
		// NoSNAT is inverted: SNAT on (flag=true) means NoSNAT=false.
		{"--snat-subnet-routes", func(p *tailscalePrefs) { p.NoSNAT = false }, func(p *tailscalePrefs) { p.NoSNAT = true }},
	}
	for _, tc := range booleanPrefs {
		t.Run(tc.flag+"=true", func(t *testing.T) {
			var p tailscalePrefs
			tc.setTrue(&p)
			if got := flagsFromPrefs(p); !slices.Contains(got, tc.flag+"=true") {
				t.Errorf("want %q in %v", tc.flag+"=true", got)
			}
		})
		t.Run(tc.flag+"=false", func(t *testing.T) {
			var p tailscalePrefs
			tc.setFalse(&p)
			if got := flagsFromPrefs(p); !slices.Contains(got, tc.flag+"=false") {
				t.Errorf("want %q in %v", tc.flag+"=false", got)
			}
		})
	}
}

// TestFlagsFromPrefs_AllNonBooleanPreferencesEmitted is the round-8 half of
// the "missed Tailscale preference" forcing function: every NON-boolean
// preference (string/slice/derived-presence) must be re-emitted when set, or
// it silently reverts on --force-reauth. Together with the boolean test
// (round 7) it covers the full preference surface flagsFromPrefs emits.
// Adding a non-boolean preference REQUIRES a row here.
//
// netfilter-mode/auto-update/stateful-filtering are intentionally absent:
// flagsFromPrefs deliberately does NOT emit them (see its doc comment), so
// they have no row.
func TestFlagsFromPrefs_AllNonBooleanPreferencesEmitted(t *testing.T) {
	cases := []struct {
		name     string
		setPref  func(*tailscalePrefs)
		wantFlag string
	}{
		{"operator", func(p *tailscalePrefs) { p.OperatorUser = "ops" }, "--operator=ops"},
		{"advertise_routes", func(p *tailscalePrefs) { p.AdvertiseRoutes = []string{"10.0.0.0/24"} }, "--advertise-routes=10.0.0.0/24"},
		{"advertise_exit_node", func(p *tailscalePrefs) { p.AdvertiseRoutes = []string{"0.0.0.0/0"} }, "--advertise-exit-node"},
		{"advertise_tags", func(p *tailscalePrefs) { p.AdvertiseTags = []string{"tag:edge", "tag:msp"} }, "--advertise-tags=tag:edge,tag:msp"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var p tailscalePrefs
			tc.setPref(&p)
			if got := flagsFromPrefs(p); !slices.Contains(got, tc.wantFlag) {
				t.Errorf("want %q in flagsFromPrefs output, got %v", tc.wantFlag, got)
			}
		})
	}
}

func TestCLITailscale_Up_TolerantOfMissingPrefs(t *testing.T) {
	var upArgs []string
	runner := func(ctx context.Context, args ...string) ([]byte, error) {
		if args[0] == "debug" {
			return nil, errors.New("tailscale not running")
		}
		if args[0] == "up" {
			upArgs = append([]string(nil), args...)
			return nil, nil
		}
		return nil, nil
	}
	ts := cliTailscale{run: runner}
	if err := ts.Up(context.Background(), "tskey-auth-x", "edge-1"); err != nil {
		t.Fatalf("Up: %v", err)
	}
	// Fallback: up + auth-key(file) + force-reauth + hostname, no captured flags.
	if len(upArgs) != 4 || upArgs[0] != "up" ||
		authKeyFileArg(upArgs) == "" ||
		!containsArg(upArgs, "--force-reauth") ||
		!containsArg(upArgs, "--hostname=edge-1") {
		t.Errorf("expected fallback [up --auth-key=file: --force-reauth --hostname], got %v", upArgs)
	}
	if argsContainSubstring(upArgs, "tskey-auth-x") {
		t.Errorf("plaintext auth key leaked into argv: %v", upArgs)
	}
}

func TestCLITailscale_Up_UsesForceReauth(t *testing.T) {
	var upArgs []string
	runner := func(ctx context.Context, args ...string) ([]byte, error) {
		if args[0] == "debug" {
			return nil, errors.New("no prefs")
		}
		if args[0] == "up" {
			upArgs = append([]string(nil), args...)
		}
		return nil, nil
	}
	ts := cliTailscale{run: runner}
	if err := ts.Up(context.Background(), "tskey-auth-z", ""); err != nil {
		t.Fatalf("Up: %v", err)
	}
	if !containsArg(upArgs, "--force-reauth") {
		t.Errorf("tailscale up must include --force-reauth; got %v", upArgs)
	}
	if authKeyFileArg(upArgs) == "" {
		t.Errorf("tailscale up must hand the auth key over by file; got %v", upArgs)
	}
	if argsContainSubstring(upArgs, "tskey-auth-z") {
		t.Errorf("plaintext auth key leaked into argv: %v", upArgs)
	}
}

// TestCLITailscale_Up_AuthKeyViaFileNotArgv is the forcing function for the
// argv-exposure class (codex round 8 #1): the auth key must reach tailscale
// through a 0600 file referenced by --auth-key=file:, never on the command
// line, and the file must be removed once `up` returns.
func TestCLITailscale_Up_AuthKeyViaFileNotArgv(t *testing.T) {
	const secret = "tskey-auth-SUPERSECRET12345"
	var upArgs []string
	var keyFileContents, keyFilePath string
	runner := func(ctx context.Context, args ...string) ([]byte, error) {
		if args[0] == "debug" {
			return nil, errors.New("no prefs")
		}
		if args[0] == "up" {
			upArgs = append([]string(nil), args...)
			// Read the key the way tailscale would, while the file still exists.
			if keyFilePath = authKeyFileArg(args); keyFilePath != "" {
				b, _ := os.ReadFile(keyFilePath)
				keyFileContents = string(b)
				if fi, err := os.Stat(keyFilePath); err == nil && fi.Mode().Perm() != 0o600 {
					t.Errorf("auth key file mode = %v, want 0600", fi.Mode().Perm())
				}
			}
		}
		return nil, nil
	}
	ts := cliTailscale{run: runner}
	if err := ts.Up(context.Background(), secret, "edge-1"); err != nil {
		t.Fatalf("Up: %v", err)
	}
	if argsContainSubstring(upArgs, secret) {
		t.Errorf("auth key leaked into argv: %v", upArgs)
	}
	if keyFilePath == "" {
		t.Fatalf("no --auth-key=file: arg passed; got %v", upArgs)
	}
	if keyFileContents != secret {
		t.Errorf("auth key file content = %q, want the key", keyFileContents)
	}
	// The temp file must be removed once Up returns (no secret left on disk).
	if _, err := os.Stat(keyFilePath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("auth key file %q not removed after Up (stat err=%v)", keyFilePath, err)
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

func TestBootstrap_ExpiredBundle_WrapsBundleValidation(t *testing.T) {
	b := testBundle("https://vantage.example.ts.net", testEd25519PEM(t))
	b.ExpiresAt = time.Now().Add(-time.Hour).Unix()
	var started *Client
	audited := false
	deps := bootstrapTestDeps(t, &fakeTailscale{}, &memTokenStore{}, nil, &audited, &started)
	err := bootstrapWith(context.Background(), b, deps)
	if !errors.Is(err, ErrBundleValidation) {
		t.Fatalf("want ErrBundleValidation, got %v", err)
	}
	if started != nil {
		t.Error("runtime started on an invalid bundle")
	}
}

func TestBootstrap_TokenPersistFailure_DoesNotLogPlaintextToken(t *testing.T) {
	const token = "vet_aBcDeFgHsecretsuffix999"
	srv := registerMock(t, http.StatusOK, map[string]any{
		"edge_id":               "e1",
		"edge_token":            token,
		"token_expires_at":      time.Now().Add(time.Hour).Unix(),
		"poll_interval_seconds": 15,
	})
	store := &memTokenStore{setErr: errors.New("disk full")}
	var started *Client
	audited := false
	deps := bootstrapTestDeps(t, &fakeTailscale{id: "n", ip: "100.64.0.1"}, store, srv.Client(), &audited, &started)

	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	if err := bootstrapWith(context.Background(), testBundle(srv.URL, testEd25519PEM(t)), deps); err == nil {
		t.Fatal("expected a token-persist error")
	}
	logs := buf.String()
	if !strings.Contains(logs, "vet_aBcD") {
		t.Errorf("log should contain the 8-char token prefix for identification; got:\n%s", logs)
	}
	if strings.Contains(logs, "secretsuffix") {
		t.Errorf("log LEAKED the plaintext token suffix:\n%s", logs)
	}
	if !strings.Contains(logs, "token_hash") {
		t.Errorf("log should include a token_hash field; got:\n%s", logs)
	}
}

func intervalCaptureDeps(t *testing.T, srv *httptest.Server, got *time.Duration) bootstrapDeps {
	t.Helper()
	dir := t.TempDir()
	return bootstrapDeps{
		ts:          &fakeTailscale{id: "n", ip: "100.64.0.1"},
		tokenStore:  &memTokenStore{},
		httpClient:  srv.Client(),
		hostname:    func() (string, error) { return "edge", nil },
		edgeVersion: "0.1.0",
		configPath:  filepath.Join(dir, "federation.json"),
		jwtKeyPath:  filepath.Join(dir, "jwt.enc"),
		auditPaired: func(string, string) {},
		startLoop:   func(_ *Client, iv time.Duration, _ string) { *got = iv },
	}
}

func TestBootstrap_HonorsRegisteredPollInterval(t *testing.T) {
	srv := registerMock(t, http.StatusOK, map[string]any{
		"edge_id": "e1", "edge_token": "vet_x",
		"token_expires_at": time.Now().Add(time.Hour).Unix(), "poll_interval_seconds": 60,
	})
	var got time.Duration
	if err := bootstrapWith(context.Background(), testBundle(srv.URL, testEd25519PEM(t)), intervalCaptureDeps(t, srv, &got)); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if got != 60*time.Second {
		t.Errorf("forwarded interval = %v, want 60s", got)
	}
	if rt := NewRuntime(nil, got); rt.interval != 60*time.Second {
		t.Errorf("runtime interval = %v, want 60s (Vantage-assigned)", rt.interval)
	}
}

func TestBootstrap_FallsBackToDefaultWhenIntervalZero(t *testing.T) {
	srv := registerMock(t, http.StatusOK, map[string]any{
		"edge_id": "e1", "edge_token": "vet_x",
		"token_expires_at": time.Now().Add(time.Hour).Unix(), "poll_interval_seconds": 0,
	})
	var got time.Duration = -1
	if err := bootstrapWith(context.Background(), testBundle(srv.URL, testEd25519PEM(t)), intervalCaptureDeps(t, srv, &got)); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if got != 0 {
		t.Errorf("forwarded interval = %v, want 0 (Vantage unset)", got)
	}
	// NewRuntime maps 0 → DefaultPollInterval, so the loop never polls at 0.
	if rt := NewRuntime(nil, got); rt.interval != DefaultPollInterval {
		t.Errorf("runtime interval = %v, want default %v", rt.interval, DefaultPollInterval)
	}
}

func TestValidateVantageURL_Strict(t *testing.T) {
	cases := []struct {
		name    string
		url     string
		wantErr bool
	}{
		{"valid_https", "https://vantage.example.com", false},
		{"valid_https_with_port", "https://vantage.example.com:8443", false},
		{"valid_trailing_slash", "https://vantage.example.com/", false},
		{"reject_http", "http://vantage.example.com", true},
		{"reject_path", "https://vantage.example.com/foo", true},
		{"reject_query", "https://vantage.example.com?token=abc", true},
		{"reject_fragment", "https://vantage.example.com#section", true},
		{"reject_userinfo_only", "https://user@vantage.example.com", true},
		{"reject_userinfo_password", "https://user:pass@vantage.example.com", true},
		{"reject_no_scheme", "vantage.example.com", true},
		{"reject_empty", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateVantageURL(tc.url)
			if (err != nil) != tc.wantErr {
				t.Errorf("validateVantageURL(%q): err=%v, wantErr=%v", tc.url, err, tc.wantErr)
			}
			if tc.wantErr && err != nil && !errors.Is(err, ErrBundleValidation) {
				t.Errorf("rejection must wrap ErrBundleValidation; got %v", err)
			}
		})
	}
}

func TestBootstrap_EmptyTailscaleIdentity_FailsBeforeRegister(t *testing.T) {
	srv := registerMock(t, http.StatusOK, map[string]any{
		"edge_id": "e", "edge_token": "vet_x",
		"token_expires_at": time.Now().Add(time.Hour).Unix(), "poll_interval_seconds": 15,
	})
	store := &memTokenStore{}
	var started *Client
	audited := false
	deps := bootstrapTestDeps(t, &fakeTailscale{id: "", ip: "100.64.0.1"}, store, srv.Client(), &audited, &started)
	err := bootstrapWith(context.Background(), testBundle(srv.URL, testEd25519PEM(t)), deps)
	if !errors.Is(err, ErrTailscaleJoinFailed) {
		t.Fatalf("want ErrTailscaleJoinFailed, got %v", err)
	}
	if started != nil {
		t.Error("runtime started despite empty tailscale identity")
	}
	if tok, _ := store.snapshot(); tok != "" {
		t.Error("token persisted despite empty tailscale identity (register should not have run)")
	}
}

func TestBootstrap_EmptyTailscaleIP_FailsBeforeRegister(t *testing.T) {
	srv := registerMock(t, http.StatusOK, map[string]any{
		"edge_id": "e", "edge_token": "vet_x",
		"token_expires_at": time.Now().Add(time.Hour).Unix(), "poll_interval_seconds": 15,
	})
	store := &memTokenStore{}
	var started *Client
	audited := false
	deps := bootstrapTestDeps(t, &fakeTailscale{id: "node-abc", ip: ""}, store, srv.Client(), &audited, &started)
	err := bootstrapWith(context.Background(), testBundle(srv.URL, testEd25519PEM(t)), deps)
	if !errors.Is(err, ErrTailscaleJoinFailed) {
		t.Fatalf("want ErrTailscaleJoinFailed, got %v", err)
	}
	if started != nil {
		t.Error("runtime started despite empty tailscale IP")
	}
}

func TestBootstrap_WaitsForIdentityWhenPendingApproval(t *testing.T) {
	srv := registerMock(t, http.StatusOK, map[string]any{
		"edge_id": "edge-approved", "edge_token": "vet_approved",
		"token_expires_at": time.Now().Add(time.Hour).Unix(), "poll_interval_seconds": 15,
	})
	// Empty for the first three polls (pending approval), then identity lands.
	ts := &sequenceTailscale{results: []idResult{{"", ""}, {"", ""}, {"", ""}, {"node-ok", "100.64.0.5"}}}
	store := &memTokenStore{}
	var started *Client
	audited := false
	deps := bootstrapTestDeps(t, ts, store, srv.Client(), &audited, &started)
	deps.identityInitialBackoff = 5 * time.Millisecond
	deps.identityMaxBackoff = 20 * time.Millisecond
	deps.identityPollTimeout = 2 * time.Second

	start := time.Now()
	if err := bootstrapWith(context.Background(), testBundle(srv.URL, testEd25519PEM(t)), deps); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if ts.calls < 4 {
		t.Errorf("SelfIdentity called %d times, want >= 4 (must poll through the pending-approval window)", ts.calls)
	}
	// Must have backed off between polls (5+10+20ms ≈ 35ms minimum), not spun.
	if elapsed := time.Since(start); elapsed < 30*time.Millisecond {
		t.Errorf("bootstrap returned in %v; expected backoff waits between polls", elapsed)
	}
	if tok, _ := store.snapshot(); tok != "vet_approved" {
		t.Errorf("token not persisted after delayed identity: %q", tok)
	}
	if started == nil {
		t.Error("poll loop not started after delayed-approval pairing")
	}
}

func TestBootstrap_TimesOutOnPersistentlyEmptyIdentity(t *testing.T) {
	srv := registerMock(t, http.StatusOK, map[string]any{
		"edge_id": "e", "edge_token": "vet_x",
		"token_expires_at": time.Now().Add(time.Hour).Unix(), "poll_interval_seconds": 15,
	})
	ts := &sequenceTailscale{results: []idResult{{"", ""}}} // never approved
	store := &memTokenStore{}
	var started *Client
	audited := false
	deps := bootstrapTestDeps(t, ts, store, srv.Client(), &audited, &started)
	deps.identityInitialBackoff = 2 * time.Millisecond
	deps.identityMaxBackoff = 4 * time.Millisecond
	deps.identityPollTimeout = 30 * time.Millisecond

	err := bootstrapWith(context.Background(), testBundle(srv.URL, testEd25519PEM(t)), deps)
	if !errors.Is(err, ErrTailscaleJoinFailed) {
		t.Fatalf("want ErrTailscaleJoinFailed, got %v", err)
	}
	if !strings.Contains(err.Error(), "approval") {
		t.Errorf("timeout error should hint at device approval; got %v", err)
	}
	if started != nil {
		t.Error("runtime started despite identity timeout")
	}
	if tok, _ := store.snapshot(); tok != "" {
		t.Error("token persisted despite identity timeout (register must not run)")
	}
}

func TestBootstrap_IdentityPoll_RespectsContextCancel(t *testing.T) {
	// Long poll budget, but the context is cancelled (server shutdown) mid-wait.
	// Cancellation must win over the timeout.
	srv := registerMock(t, http.StatusOK, map[string]any{
		"edge_id": "e", "edge_token": "vet_x",
		"token_expires_at": time.Now().Add(time.Hour).Unix(), "poll_interval_seconds": 15,
	})
	ts := &sequenceTailscale{results: []idResult{{"", ""}}} // never approved
	store := &memTokenStore{}
	var started *Client
	audited := false
	deps := bootstrapTestDeps(t, ts, store, srv.Client(), &audited, &started)
	deps.identityPollTimeout = 10 * time.Second
	deps.identityInitialBackoff = 40 * time.Millisecond
	deps.identityMaxBackoff = 40 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(20 * time.Millisecond); cancel() }()

	start := time.Now()
	err := bootstrapWith(ctx, testBundle(srv.URL, testEd25519PEM(t)), deps)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("cancellation took %v; should beat the 10s timeout quickly", elapsed)
	}
	if started != nil {
		t.Error("runtime started despite cancelled bootstrap")
	}
}

// persistFailButStoredTokenStore simulates a post-rename persist failure:
// the token file is on disk (Set recorded it) but Set still returns an error
// (e.g. parent-dir fsync failed after the rename).
type persistFailButStoredTokenStore struct {
	tok     string
	cleared bool
}

func (s *persistFailButStoredTokenStore) Set(t string, _ time.Time) error {
	s.tok = t // file is on disk
	return errors.New("dir fsync failed after rename")
}
func (s *persistFailButStoredTokenStore) Get() (string, time.Time, error) {
	if s.cleared || s.tok == "" {
		return "", time.Time{}, ErrNoToken
	}
	return s.tok, time.Now().Add(time.Hour), nil
}
func (s *persistFailButStoredTokenStore) Clear() error { s.cleared = true; s.tok = ""; return nil }

func TestBootstrap_PostRenameTokenPersistFailure_ClearsState(t *testing.T) {
	srv := registerMock(t, http.StatusOK, map[string]any{
		"edge_id": "e1", "edge_token": "vet_floating",
		"token_expires_at": time.Now().Add(time.Hour).Unix(), "poll_interval_seconds": 15,
	})
	store := &persistFailButStoredTokenStore{}
	var started *Client
	audited := false
	deps := bootstrapTestDeps(t, &fakeTailscale{id: "n", ip: "100.64.0.1"}, store, srv.Client(), &audited, &started)

	err := bootstrapWith(context.Background(), testBundle(srv.URL, testEd25519PEM(t)), deps)
	if err == nil {
		t.Fatal("expected a token-persist error")
	}
	if !store.cleared {
		t.Error("token store not cleared after post-rename persist failure; the already-paired guard would block a retry")
	}
	if _, _, gerr := store.Get(); !errors.Is(gerr, ErrNoToken) {
		t.Errorf("token still present after cleanup; Get err=%v", gerr)
	}
	if started != nil {
		t.Error("runtime started despite persist failure")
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
