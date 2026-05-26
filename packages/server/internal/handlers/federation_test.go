package handlers

import (
	"errors"
	"fmt"
	"testing"

	"vaporrmm/server/internal/federation"

	"github.com/gofiber/fiber/v2"
)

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
