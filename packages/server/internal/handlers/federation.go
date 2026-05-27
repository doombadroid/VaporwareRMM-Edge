package handlers

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"vaporrmm/server/internal/auth"
	"vaporrmm/server/internal/events"
	"vaporrmm/server/internal/federation"

	"github.com/gofiber/fiber/v2"
)

// RegisterFederationRoutes mounts the Edge-internal federation admin
// endpoints (#22 F3). All are super_admin-only: pairing this Edge with a
// Vantage is an instance-wide action, not per-tenant.
func RegisterFederationRoutes(api fiber.Router, cfg Config, serverCtx context.Context) {
	// Tenant-readable, minimal network indicator (any authed user),
	// mirroring /tailscale/connection's read-only transparency card.
	// Carries only whether this Edge is paired and the Vantage URL —
	// operational detail (sync times, last error) stays super_admin-only
	// on /federation/status below.
	api.Get("/federation/network", func(c *fiber.Ctx) error {
		s := federation.CurrentStatus()
		return c.JSON(fiber.Map{"paired": s.Paired, "vantage_url": s.VantageURL})
	})

	fed := api.Group("/federation", auth.SuperAdminMiddleware())

	// Structure-check a bundle and return a non-secret preview for the
	// operator to confirm before pairing. No side effects.
	fed.Post("/validate-bundle", func(c *fiber.Ctx) error {
		var bundle federation.EnrollmentBundle
		if err := c.BodyParser(&bundle); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid bundle JSON"})
		}
		preview, err := federation.ValidateBundle(bundle)
		if err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
		}
		// preview carries only vantage_url, tenant_id, expiry, notes.
		return c.JSON(preview)
	})

	// Consume the bundle and pair: join tailnet, register, persist token,
	// start the poll loop.
	fed.Post("/bootstrap", bootstrapHandlerFunc(cfg, serverCtx))

	// Full federation status for the Settings → Federation page.
	fed.Get("/status", func(c *fiber.Ctx) error {
		return c.JSON(federation.CurrentStatus())
	})
}

// federationBootstrap is the bootstrap entry point as a package var so
// tests can substitute a stub.
var federationBootstrap = federation.Bootstrap

// bootstrapMu serializes /federation/bootstrap. Edge is single-process
// (#22 Q10), so a process-local mutex is sufficient; a concurrent call gets
// 409 immediately rather than queueing behind a multi-second pair.
var bootstrapMu sync.Mutex

// bootstrapHandlerFunc handles POST /federation/bootstrap: consume the
// bundle and pair (join tailnet, register, persist token, start poll loop).
func bootstrapHandlerFunc(cfg Config, serverCtx context.Context) fiber.Handler {
	return func(c *fiber.Ctx) error {
		// Reject (not queue) a concurrent bootstrap so two pairs can't
		// interleave their token+config writes (codex round-5 #2).
		if !bootstrapMu.TryLock() {
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{
				"error": "another bootstrap is in flight; wait for it to finish or retry",
				"code":  "bootstrap_in_flight",
			})
		}
		defer bootstrapMu.Unlock()

		var bundle federation.EnrollmentBundle
		if err := c.BodyParser(&bundle); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid bundle JSON"})
		}
		// Validate up front for a precise 400 before any side effect.
		if _, err := federation.ValidateBundle(bundle); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
		}
		// Refuse if already paired — F3 is pair-only; unpair/re-pair is F6.
		// A second pair would overwrite the live token and, on a later write
		// failure, clear it and break the working federation (codex round 5).
		if st := federation.CurrentStatus(); st.Paired {
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{
				"error":       "Edge is already paired with Vantage; unpair before pairing again",
				"code":        "already_paired",
				"vantage_url": st.VantageURL,
				"remediation": "unpair ships in F6; for now stop the edge, remove /etc/vaporrmm/federation.json and federation_token.json, then restart",
			})
		}
		userID, _ := c.Locals("user_id").(string)
		// Detach from the REQUEST context (client disconnect mid-pair must
		// not abort an in-flight bootstrap — Vantage may consume the
		// single-use enrollment token any moment after Register starts;
		// codex round-2 #3) but inherit from the SERVER lifecycle context,
		// so a server shutdown cancels it instead of stalling shutdown for
		// up to 5 minutes (codex round-3 #3).
		ctx, cancel := context.WithTimeout(serverCtx, 5*time.Minute)
		defer cancel()
		if err := federationBootstrap(ctx, bundle, cfg.BuildVersion); err != nil {
			// A shutdown-cancelled bootstrap is not a pairing failure.
			if errors.Is(err, context.Canceled) && serverCtx.Err() != nil {
				slog.Warn("federation bootstrap canceled by server shutdown; partial state may exist",
					"remediation", "verify Vantage state and re-run bootstrap if needed")
				return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
					"error": "server shutdown during bootstrap", "code": "server_shutting_down",
				})
			}
			status, code := bootstrapErrStatus(err)
			// Surface Vantage's backoff to the operator's UI on a throttle.
			var rl *federation.RateLimitedError
			if errors.As(err, &rl) && rl.RetryAfter > 0 {
				c.Set("Retry-After", strconv.Itoa(int(rl.RetryAfter.Seconds())))
			}
			events.AuditLog(userID, "federation.pair_failed", "federation", bundle.TenantID, err.Error(), c.IP())
			return c.Status(status).JSON(fiber.Map{"error": err.Error(), "code": code})
		}
		events.AuditLog(userID, "federation.pair", "federation", bundle.TenantID, "paired with "+bundle.VantageURL, c.IP())
		return c.JSON(fiber.Map{"ok": true, "vantage_url": bundle.VantageURL})
	}
}

// bootstrapErrStatus maps a Bootstrap failure to an HTTP status + machine
// code so the wizard can show a precise message. Every recoverable or
// client-correctable error gets a 4xx; only genuinely unexpected failures
// fall through to 500 (codex round-1 #4).
func bootstrapErrStatus(err error) (int, string) {
	switch {
	case errors.Is(err, federation.ErrEnrollmentInvalid):
		// 422 not 401: a 401 trips the dashboard's axios interceptor, which
		// redirects to /login — the operator would never see the bundle
		// error in the pairing UI (codex round 5).
		return fiber.StatusUnprocessableEntity, "enrollment_invalid"
	case errors.Is(err, federation.ErrEnrollmentConsumed):
		return fiber.StatusConflict, "enrollment_consumed"
	case errors.Is(err, federation.ErrVersionTooOld):
		return fiber.StatusUpgradeRequired, "edge_version_below_minimum"
	case errors.Is(err, federation.ErrRateLimited):
		// 503 not 429: the throttle is Vantage→Edge, not the operator's
		// browser → Edge. "Service unavailable, retry after N" lets the
		// wizard surface "Vantage is throttling registration."
		return fiber.StatusServiceUnavailable, "vantage_rate_limited"
	case errors.Is(err, federation.ErrBundleValidation):
		return fiber.StatusBadRequest, "bundle_validation_failed"
	case errors.Is(err, federation.ErrTailscaleJoinFailed):
		return fiber.StatusServiceUnavailable, "tailscale_join_failed"
	case errors.Is(err, federation.ErrTokenPersistFailed):
		return fiber.StatusInternalServerError, "token_persist_failed"
	case errors.Is(err, federation.ErrVantageUnreachable):
		return fiber.StatusServiceUnavailable, "vantage_unreachable"
	case errors.Is(err, context.DeadlineExceeded):
		// 504: Edge is the gateway to Vantage and the upstream pair
		// exceeded its deadline. (context.Canceled from server shutdown is
		// handled in the handler before this, as server_shutting_down.)
		return fiber.StatusGatewayTimeout, "bootstrap_timeout"
	case errors.Is(err, federation.ErrProtocolViolation):
		// 502: Vantage (upstream) sent a malformed/contract-violating
		// response (e.g. registration without an edge_token; codex round 6).
		return fiber.StatusBadGateway, "vantage_protocol_violation"
	default:
		return fiber.StatusInternalServerError, "internal_error"
	}
}
