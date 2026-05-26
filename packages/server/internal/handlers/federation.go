package handlers

import (
	"context"
	"errors"
	"time"

	"vaporrmm/server/internal/auth"
	"vaporrmm/server/internal/events"
	"vaporrmm/server/internal/federation"

	"github.com/gofiber/fiber/v2"
)

// RegisterFederationRoutes mounts the Edge-internal federation admin
// endpoints (#22 F3). All are super_admin-only: pairing this Edge with a
// Vantage is an instance-wide action, not per-tenant.
func RegisterFederationRoutes(api fiber.Router, cfg Config) {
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
	// start the poll loop. Long-running (network + tailnet join), so a
	// generous timeout.
	fed.Post("/bootstrap", func(c *fiber.Ctx) error {
		var bundle federation.EnrollmentBundle
		if err := c.BodyParser(&bundle); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid bundle JSON"})
		}
		// Validate up front for a precise 400 before any side effect.
		if _, err := federation.ValidateBundle(bundle); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
		}
		userID, _ := c.Locals("user_id").(string)
		ctx, cancel := context.WithTimeout(c.UserContext(), 90*time.Second)
		defer cancel()
		if err := federation.Bootstrap(ctx, bundle, cfg.BuildVersion); err != nil {
			events.AuditLog(userID, "federation.pair_failed", "federation", bundle.TenantID, err.Error(), c.IP())
			return c.Status(bootstrapErrStatus(err)).JSON(fiber.Map{"error": err.Error()})
		}
		events.AuditLog(userID, "federation.pair", "federation", bundle.TenantID, "paired with "+bundle.VantageURL, c.IP())
		return c.JSON(fiber.Map{"ok": true, "vantage_url": bundle.VantageURL})
	})

	// Full federation status for the Settings → Federation page.
	fed.Get("/status", func(c *fiber.Ctx) error {
		return c.JSON(federation.CurrentStatus())
	})
}

// bootstrapErrStatus maps a Bootstrap failure to an HTTP status so the
// wizard can show a precise message.
func bootstrapErrStatus(err error) int {
	switch {
	case errors.Is(err, federation.ErrEnrollmentInvalid):
		return fiber.StatusUnauthorized
	case errors.Is(err, federation.ErrEnrollmentConsumed):
		return fiber.StatusConflict
	case errors.Is(err, federation.ErrVersionTooOld):
		return fiber.StatusUpgradeRequired
	default:
		return fiber.StatusInternalServerError
	}
}
