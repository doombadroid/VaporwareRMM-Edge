package handlers

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"vaporrmm/server/internal/crypto"
	"vaporrmm/server/internal/db"
	"vaporrmm/server/internal/federation"

	"github.com/gofiber/fiber/v2"
)

// Test DB lifecycle invariant for the handlers package:
//
//   - db.DB is initialised EXACTLY ONCE, via handlerDBOnce.Do(). Every test
//     helper shares that single global initialisation.
//   - crypto.encKey is set ONCE in TestMain via crypto.SetKeyForTests. Never
//     per-test: writing the global races the fire-and-forget events.AuditLog
//     goroutines that prior tests leave reading crypto.encKey (audit-chain
//     signing) and db.DB.
//   - Per-test setup calls ResetForTests to truncate tables to a known-empty
//     state.
//   - Per-test cleanup MUST NOT call db.DB.Close(): closing the shared global
//     leaves later tests with a closed connection ("database is closed").
//   - Per-test cleanup MUST NOT call db.Init() to "reopen": db.DB is
//     write-once for the package's whole test run.
//
// Every DB-touching helper routes through setupHandlerDB to hold this:
// setupHandlerDB, tailscaleTestEnv, brandingTestEnv, popTestEnv, and the
// inline setups in oidc_session_test.go / oidc_e2e_test.go. A new helper that
// needs the DB MUST call setupHandlerDB rather than re-implementing init.
var handlerDBOnce sync.Once

// TestMain pins the encryption key ONCE for the whole package. crypto reads
// SECRETS_ENCRYPTION_KEY only in init() at process start, so an os.Setenv from
// a test helper never changes the in-memory key — and under
// DEV_ALLOW_UNENCRYPTED_SECRETS=1 the token store would silently persist
// plaintext. It MUST be set exactly once and before any test runs:
// SetKeyForTests writes the unsynchronised encKey global, while the bootstrap
// handler's fire-and-forget events.AuditLog goroutine reads it to sign the
// audit chain, so a per-test write would race those lingering goroutines
// (codex round 7).
func TestMain(m *testing.M) {
	if err := crypto.SetKeyForTests("fmZn0pFd/f58gKeknlaECEbcMDh5oQ+nRhFB/sAMScY="); err != nil {
		panic("handlers test setup: set crypto key: " + err.Error())
	}
	os.Exit(m.Run())
}

func setupHandlerDB(t *testing.T) {
	t.Helper()
	// Encryption key is pinned once in TestMain (crypto.SetKeyForTests) — doing
	// it per-test would race the fire-and-forget audit goroutines reading encKey.
	dir := t.TempDir()
	// Point federation state at empty per-test temp paths so CurrentStatus
	// reports "not paired" deterministically (the already-paired guard).
	os.Setenv("FEDERATION_TOKEN_PATH", dir+"/ftoken.json")
	os.Setenv("FEDERATION_CONFIG_PATH", dir+"/fed.json")
	// Initialise the DB exactly ONCE for the package and never close it
	// per-test: the bootstrap handler's fire-and-forget events.AuditLog
	// goroutine can outlive the test, so reassigning/closing the global
	// db.DB between tests is a data race. A stable db.DB + per-test
	// ResetForTests keeps these tests isolated without that race. (Uses a
	// package-stable temp dir, not t.TempDir, which is removed per-test.)
	handlerDBOnce.Do(func() {
		if os.Getenv("DATABASE_URL") == "" {
			d, err := os.MkdirTemp("", "fed-handler-db-*")
			if err != nil {
				panic("setupHandlerDB mkdtemp: " + err.Error())
			}
			os.Setenv("DATABASE_PATH", d+"/h.db")
		}
		if err := db.Init(); err != nil {
			panic("setupHandlerDB db init: " + err.Error())
		}
	})
	if err := db.ResetForTests(); err != nil {
		t.Fatalf("db reset: %v", err)
	}
}

// validBundleJSON returns a structurally valid enrollment bundle as JSON
// (passes federation.ValidateBundle), so handler tests reach the bootstrap
// step.
func validBundleJSON(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	blob, err := json.Marshal(federation.EnrollmentBundle{
		EnrollmentToken:     "vrt_testenroll",
		TailscaleAuthKey:    "tskey-auth-test123",
		VantageJWTPublicKey: pemKey,
		VantageURL:          "https://v.example.ts.net",
		ExpiresAt:           time.Now().Add(time.Hour).Unix(),
		TenantID:            "t1",
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(blob)
}

// TestBootstrapErrStatus verifies every federation bootstrap error maps to
// the right HTTP status + machine code, and that only genuinely unexpected
// errors fall through to 500 (codex round-1 #4). Sentinels are wrapped to
// mimic how Bootstrap returns them in production.
// TestBootstrapErrStatus_AllKnownErrorsClassified pins the status+code for
// every error federation.Bootstrap can surface — using the concrete error
// TYPES it actually returns (TokenPersistError, RateLimitedError) so the
// struct→sentinel errors.Is wiring is exercised too. Sentinels that map to
// 500 are listed explicitly, so a 500 here is asserted as deliberate.
func TestBootstrapErrStatus_AllKnownErrorsClassified(t *testing.T) {
	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{"enrollment_invalid", federation.ErrEnrollmentInvalid, fiber.StatusUnprocessableEntity, "enrollment_invalid"},
		{"enrollment_consumed", federation.ErrEnrollmentConsumed, fiber.StatusConflict, "enrollment_consumed"},
		{"version_too_old", federation.ErrVersionTooOld, fiber.StatusUpgradeRequired, "edge_version_below_minimum"},
		{"bundle_validation", fmt.Errorf("bootstrap: %w", federation.ErrBundleValidation), fiber.StatusBadRequest, "bundle_validation_failed"},
		{"tailscale_join", fmt.Errorf("bootstrap: %w", federation.ErrTailscaleJoinFailed), fiber.StatusServiceUnavailable, "tailscale_join_failed"},
		{"token_persist_struct", &federation.TokenPersistError{NewToken: "vet_test", ExpiresAt: 0, Err: errors.New("disk full")}, fiber.StatusInternalServerError, "token_persist_failed"},
		{"rate_limited_struct", &federation.RateLimitedError{RetryAfter: 30 * time.Second}, fiber.StatusServiceUnavailable, "vantage_rate_limited"},
		{"vantage_unreachable", federation.ErrVantageUnreachable, fiber.StatusServiceUnavailable, "vantage_unreachable"},
		{"deadline_exceeded", context.DeadlineExceeded, fiber.StatusGatewayTimeout, "bootstrap_timeout"},
		{"protocol_violation", fmt.Errorf("bootstrap: %w", federation.ErrProtocolViolation), fiber.StatusBadGateway, "vantage_protocol_violation"},
		{"unexpected_internal", errors.New("boom"), fiber.StatusInternalServerError, "internal_error"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, code := bootstrapErrStatus(tc.err)
			if status != tc.wantStatus || code != tc.wantCode {
				t.Errorf("got (%d, %q), want (%d, %q)", status, code, tc.wantStatus, tc.wantCode)
			}
		})
	}
}

// TestBootstrapErrStatus_AllExportedSentinelsCovered is the forcing
// function that ends the recurring "missing sentinel case" finding (rounds
// 1, 2, 4): every bootstrap-relevant sentinel must map to something other
// than the default 500/internal_error. A new sentinel that Bootstrap can
// return must be added both to bootstrapErrStatus and to this list, or the
// suite fails before merge.
func TestBootstrapErrStatus_AllExportedSentinelsCovered(t *testing.T) {
	bootstrapSentinels := []error{
		federation.ErrEnrollmentInvalid,
		federation.ErrEnrollmentConsumed,
		federation.ErrVersionTooOld,
		federation.ErrBundleValidation,
		federation.ErrTailscaleJoinFailed,
		federation.ErrTokenPersistFailed,
		federation.ErrRateLimited,
		federation.ErrVantageUnreachable,
		federation.ErrProtocolViolation,
		// Poll/events-only sentinels (ErrTokenExpired,
		// ErrTokenRotatedConcurrently) cannot surface from Bootstrap and
		// are intentionally excluded.
	}
	for _, s := range bootstrapSentinels {
		t.Run(s.Error(), func(t *testing.T) {
			status, code := bootstrapErrStatus(s)
			if status == fiber.StatusInternalServerError && code == "internal_error" {
				t.Errorf("sentinel %v falls through to default 500/internal_error; add an explicit case to bootstrapErrStatus", s)
			}
		})
	}
}

// TestBootstrapHandler_DetachesFromRequestContext proves the handler runs
// bootstrap on a context detached from the request: even when the request's
// UserContext is already cancelled (client disconnected), bootstrap gets a
// live context carrying the 5-minute bound (codex round-2 #3).
func TestBootstrapHandler_DetachesFromRequestContext(t *testing.T) {
	setupHandlerDB(t)
	orig := federationBootstrap
	t.Cleanup(func() { federationBootstrap = orig })

	type capture struct {
		err        error
		deadline   time.Time
		deadlineOK bool
	}
	done := make(chan capture, 1)
	federationBootstrap = func(ctx context.Context, b federation.EnrollmentBundle, ver string) error {
		d, ok := ctx.Deadline()
		done <- capture{err: ctx.Err(), deadline: d, deadlineOK: ok}
		return nil
	}

	app := fiber.New()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel() // simulate a client that already disconnected
	app.Use(func(c *fiber.Ctx) error {
		c.SetUserContext(cancelled)
		c.Locals("user_id", "u1")
		return c.Next()
	})
	app.Post("/bootstrap", bootstrapHandlerFunc(Config{BuildVersion: "0.1.0"}, context.Background()))

	req := httptest.NewRequest("POST", "/bootstrap", strings.NewReader(validBundleJSON(t)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatalf("app.Test: %v", err)
	}
	if resp.StatusCode != fiber.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	res := <-done
	if res.err != nil {
		t.Errorf("bootstrap got a cancelled context (Err=%v); must be detached from the request", res.err)
	}
	if !res.deadlineOK || time.Until(res.deadline) < 4*time.Minute {
		t.Errorf("bootstrap context should carry the detached ~5m deadline; ok=%v until=%v", res.deadlineOK, time.Until(res.deadline))
	}
}

// TestBootstrapHandler_RateLimitSetsRetryAfter verifies a register throttle
// surfaces as 503 + Retry-After + a machine code, not a 500 (codex round-2 #2).
func TestBootstrapHandler_RateLimitSetsRetryAfter(t *testing.T) {
	setupHandlerDB(t)
	orig := federationBootstrap
	t.Cleanup(func() { federationBootstrap = orig })
	federationBootstrap = func(ctx context.Context, b federation.EnrollmentBundle, ver string) error {
		return fmt.Errorf("federation bootstrap: register: %w", &federation.RateLimitedError{RetryAfter: 30 * time.Second})
	}

	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error { c.Locals("user_id", "u1"); return c.Next() })
	app.Post("/bootstrap", bootstrapHandlerFunc(Config{BuildVersion: "0.1.0"}, context.Background()))

	req := httptest.NewRequest("POST", "/bootstrap", strings.NewReader(validBundleJSON(t)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatalf("app.Test: %v", err)
	}
	if resp.StatusCode != fiber.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", resp.StatusCode)
	}
	if ra := resp.Header.Get("Retry-After"); ra != "30" {
		t.Errorf("Retry-After = %q, want \"30\"", ra)
	}
	var body struct {
		Code string `json:"code"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if body.Code != "vantage_rate_limited" {
		t.Errorf("code = %q, want vantage_rate_limited", body.Code)
	}
}

// TestBootstrap_EnrollmentInvalid_Returns422NotAuthFailure verifies an
// invalid enrollment token maps to 422, not 401 — a 401 would trip the
// dashboard's axios login redirect and hide the error (codex round 5).
func TestBootstrap_EnrollmentInvalid_Returns422NotAuthFailure(t *testing.T) {
	setupHandlerDB(t)
	orig := federationBootstrap
	t.Cleanup(func() { federationBootstrap = orig })
	federationBootstrap = func(context.Context, federation.EnrollmentBundle, string) error {
		return fmt.Errorf("federation bootstrap: register: %w", federation.ErrEnrollmentInvalid)
	}
	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error { c.Locals("user_id", "u1"); return c.Next() })
	app.Post("/bootstrap", bootstrapHandlerFunc(Config{BuildVersion: "0.1.0"}, context.Background()))
	req := httptest.NewRequest("POST", "/bootstrap", strings.NewReader(validBundleJSON(t)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatalf("app.Test: %v", err)
	}
	if resp.StatusCode == fiber.StatusUnauthorized {
		t.Fatal("enrollment failure returned 401 — would trip the axios /login redirect")
	}
	if resp.StatusCode != fiber.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422", resp.StatusCode)
	}
	var b struct {
		Code string `json:"code"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&b)
	if b.Code != "enrollment_invalid" {
		t.Errorf("code = %q, want enrollment_invalid", b.Code)
	}
}

// TestBootstrap_AlreadyPaired_Returns409 verifies a second bootstrap on an
// already-paired Edge is refused (409) without touching the live token
// (codex round 5).
func TestBootstrap_AlreadyPaired_Returns409(t *testing.T) {
	setupHandlerDB(t) // sets FEDERATION_TOKEN_PATH to an empty temp path
	// Seed a persisted token so CurrentStatus reports Paired.
	store := federation.NewFileTokenStore(os.Getenv("FEDERATION_TOKEN_PATH"))
	if err := store.Set("vet_existing", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("seed token: %v", err)
	}
	orig := federationBootstrap
	t.Cleanup(func() { federationBootstrap = orig })
	called := false
	federationBootstrap = func(context.Context, federation.EnrollmentBundle, string) error {
		called = true
		return nil
	}

	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error { c.Locals("user_id", "u1"); return c.Next() })
	app.Post("/bootstrap", bootstrapHandlerFunc(Config{BuildVersion: "0.1.0"}, context.Background()))
	req := httptest.NewRequest("POST", "/bootstrap", strings.NewReader(validBundleJSON(t)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatalf("app.Test: %v", err)
	}
	if resp.StatusCode != fiber.StatusConflict {
		t.Fatalf("status = %d, want 409", resp.StatusCode)
	}
	var b struct {
		Code string `json:"code"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&b)
	if b.Code != "already_paired" {
		t.Errorf("code = %q, want already_paired", b.Code)
	}
	if called {
		t.Error("federationBootstrap must not run when already paired")
	}
	if tok, _, _ := store.Get(); tok != "vet_existing" {
		t.Errorf("existing token overwritten: %q", tok)
	}
}

// TestBootstrapHandler_RejectsConcurrentInvocation verifies a second
// bootstrap while one is in flight gets 409 bootstrap_in_flight rather than
// interleaving (codex round-5 #2).
func TestBootstrapHandler_RejectsConcurrentInvocation(t *testing.T) {
	setupHandlerDB(t)
	orig := federationBootstrap
	t.Cleanup(func() { federationBootstrap = orig })
	entered := make(chan struct{})
	release := make(chan struct{})
	federationBootstrap = func(ctx context.Context, b federation.EnrollmentBundle, ver string) error {
		close(entered) // we hold the mutex now
		<-release      // block so a concurrent call collides
		return nil
	}

	// Separate app instances per goroutine: fiber's app.Test is not safe to
	// call concurrently on one app. The mutex under test (bootstrapMu) is
	// process-global, so two apps still contend for it.
	mkApp := func() *fiber.App {
		a := fiber.New()
		a.Use(func(c *fiber.Ctx) error { c.Locals("user_id", "u1"); return c.Next() })
		a.Post("/bootstrap", bootstrapHandlerFunc(Config{BuildVersion: "0.1.0"}, context.Background()))
		return a
	}
	body := validBundleJSON(t)
	mkReq := func() *http.Request {
		r := httptest.NewRequest("POST", "/bootstrap", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		return r
	}

	// First call acquires the lock and blocks inside federationBootstrap.
	done1 := make(chan int, 1)
	go func() {
		resp, _ := mkApp().Test(mkReq(), -1)
		done1 <- resp.StatusCode
	}()
	<-entered

	// Second, concurrent call must be rejected immediately.
	resp2, err := mkApp().Test(mkReq(), -1)
	if err != nil {
		t.Fatalf("app.Test: %v", err)
	}
	if resp2.StatusCode != fiber.StatusConflict {
		t.Fatalf("concurrent bootstrap status = %d, want 409", resp2.StatusCode)
	}
	var b2 struct {
		Code string `json:"code"`
	}
	_ = json.NewDecoder(resp2.Body).Decode(&b2)
	if b2.Code != "bootstrap_in_flight" {
		t.Errorf("code = %q, want bootstrap_in_flight", b2.Code)
	}

	// Release the first call; it must succeed.
	close(release)
	if code := <-done1; code != fiber.StatusOK {
		t.Errorf("first bootstrap status = %d, want 200", code)
	}
}

// TestBootstrapHandler_ServerShutdownCancels proves a server-lifecycle
// cancellation aborts an in-flight bootstrap and surfaces 503
// server_shutting_down (codex round-3 #3) — the complement of the
// client-disconnect test above (which shows disconnect does NOT abort).
func TestBootstrapHandler_ServerShutdownCancels(t *testing.T) {
	setupHandlerDB(t)
	orig := federationBootstrap
	t.Cleanup(func() { federationBootstrap = orig })
	federationBootstrap = func(ctx context.Context, b federation.EnrollmentBundle, ver string) error {
		<-ctx.Done() // server shutdown propagates to the detached bootstrap ctx
		return ctx.Err()
	}

	serverCtx, serverCancel := context.WithCancel(context.Background())
	serverCancel() // simulate shutdown already underway

	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error { c.Locals("user_id", "u1"); return c.Next() })
	app.Post("/bootstrap", bootstrapHandlerFunc(Config{BuildVersion: "0.1.0"}, serverCtx))

	req := httptest.NewRequest("POST", "/bootstrap", strings.NewReader(validBundleJSON(t)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatalf("app.Test: %v", err)
	}
	if resp.StatusCode != fiber.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", resp.StatusCode)
	}
	var body struct {
		Code string `json:"code"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if body.Code != "server_shutting_down" {
		t.Errorf("code = %q, want server_shutting_down", body.Code)
	}
}
