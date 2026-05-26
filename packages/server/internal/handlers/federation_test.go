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
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"vaporrmm/server/internal/federation"

	"github.com/gofiber/fiber/v2"
)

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
func TestBootstrapErrStatus(t *testing.T) {
	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{"enrollment invalid", federation.ErrEnrollmentInvalid, fiber.StatusUnauthorized, "enrollment_invalid"},
		{"enrollment consumed", federation.ErrEnrollmentConsumed, fiber.StatusConflict, "enrollment_consumed"},
		{"version too old", federation.ErrVersionTooOld, fiber.StatusUpgradeRequired, "edge_version_below_minimum"},
		{"bundle validation", fmt.Errorf("bootstrap: %w", federation.ErrBundleValidation), fiber.StatusBadRequest, "bundle_validation_failed"},
		{"tailscale join", fmt.Errorf("bootstrap: %w", federation.ErrTailscaleJoinFailed), fiber.StatusServiceUnavailable, "tailscale_join_failed"},
		{"token persist", fmt.Errorf("bootstrap: %w", federation.ErrTokenPersistFailed), fiber.StatusInternalServerError, "token_persist_failed"},
		{"unexpected", errors.New("boom"), fiber.StatusInternalServerError, "internal_error"},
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

// TestBootstrapHandler_DetachesFromRequestContext proves the handler runs
// bootstrap on a context detached from the request: even when the request's
// UserContext is already cancelled (client disconnected), bootstrap gets a
// live context carrying the 5-minute bound (codex round-2 #3).
func TestBootstrapHandler_DetachesFromRequestContext(t *testing.T) {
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
	app.Post("/bootstrap", bootstrapHandlerFunc(Config{BuildVersion: "0.1.0"}))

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
