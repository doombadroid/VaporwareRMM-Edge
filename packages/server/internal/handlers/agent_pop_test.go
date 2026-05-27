package handlers

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"sync/atomic"

	"vaporrmm/models"
	"vaporrmm/server/internal/auth"
	"vaporrmm/server/internal/db"
	"vaporrmm/server/internal/events"
	"vaporrmm/server/internal/redis"

	"github.com/alicebob/miniredis/v2"
	"github.com/gofiber/fiber/v2"
	goredis "github.com/redis/go-redis/v9"
)

// permissiveOutboundClient returns an http.Client without the
// SSRF guard — used only by the webhook rate-limit tests, which
// need to reach an httptest.Server bound to 127.0.0.1.
func permissiveOutboundClient(d time.Duration) *http.Client {
	return &http.Client{
		Timeout:   d,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}},
	}
}

// popTestEnv wires a Fiber app with only the agent-registration
// route plus a clean DB for each test. Registration secret is set
// to "test-reg" so the auth precondition is satisfied without
// touching tenants table state.
func popTestEnv(t *testing.T) *fiber.App {
	t.Helper()
	// Init-once DB + per-test ResetForTests; key pinned in TestMain. See the
	// DB lifecycle invariant in federation_test.go.
	setupHandlerDB(t)
	os.Setenv("REGISTRATION_SECRET", "test-reg")
	os.Unsetenv("VAPOR_REFUSE_LEGACY_BYPASS_AFTER")
	auth.JWTSecret = "agent-pop-test-jwt-secret-needs-to-be-long-enough"
	// Reset rate-limit state between tests; the registration route
	// has a 10/min per-IP gate and the table tests blow past it.
	auth.ResetRateLimitStoreForTests()
	t.Cleanup(func() {
		// Drain async audit/webhook goroutines so their writes land against
		// the shared db.DB before the next test's ResetForTests truncates it.
		// The global is init-once and never closed (see the invariant in
		// federation_test.go), which is what removed the prior db.DB-reassign
		// race; this drain keeps the audit/webhook writes deterministic.
		events.WaitAsyncOpsForTests()
		auth.TokenMu.Lock()
		auth.RegisteredTokens = make(map[string]*models.AgentToken)
		auth.TokenMu.Unlock()
		events.ResetRegistrationConflictWebhookBucketsForTests()
		auth.ResetRateLimitStoreForTests()
	})

	app := fiber.New(fiber.Config{DisableStartupMessage: true})
	RegisterAgentRoutes(app, Config{})
	return app
}

func registerOnce(t *testing.T, app *fiber.App, bearer, existing, hostname, mac string) *http.Response {
	t.Helper()
	body, _ := json.Marshal(map[string]interface{}{
		"hostname":      hostname,
		"mac_address":   mac,
		"os":            "linux",
		"os_version":    "test",
		"local_ip":      "10.0.0.1",
		"cpu":           "test-cpu",
		"agent_version": "test-1",
	})
	req := httptest.NewRequest(http.MethodPost, "/agent/register", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+bearer)
	if existing != "" {
		req.Header.Set("X-Existing-Agent-Token", existing)
	}
	req.Header.Set("X-Registration-Secret", "test-reg")
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatalf("app.Test: %v", err)
	}
	return resp
}

func deviceIDFor(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]interface{}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode register body: %v body=%s", err, string(raw))
	}
	id, _ := out["device_id"].(string)
	if id == "" {
		t.Fatalf("no device_id in response: %s", string(raw))
	}
	return id
}

// TestReRegister_RequiresPoP: a second register with the same
// hostname+MAC but NO X-Existing-Agent-Token header returns 409.
func TestReRegister_RequiresPoP(t *testing.T) {
	app := popTestEnv(t)

	t1 := strings.Repeat("a", 40)
	resp1 := registerOnce(t, app, t1, "", "host-pop-1", "aa:bb:cc:dd:ee:01")
	if resp1.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp1.Body)
		t.Fatalf("first register expected 200, got %d body=%s", resp1.StatusCode, string(body))
	}
	deviceID := deviceIDFor(t, resp1)
	// Burn the one-time legacy bypass so the next no-PoP attempt
	// hits the standard 409 path. Without this, the first
	// registration's row (previous_token_hash IS NULL) would still
	// qualify for the upgrade bypass and the second register would
	// 200 instead of 409.
	if _, err := db.DB.Exec(`UPDATE devices SET legacy_pop_bypass_used = 1 WHERE id = ?`, deviceID); err != nil {
		t.Fatalf("mark bypass consumed: %v", err)
	}

	t2 := strings.Repeat("b", 40)
	resp2 := registerOnce(t, app, t2, "", "host-pop-1", "aa:bb:cc:dd:ee:01")
	if resp2.StatusCode != http.StatusConflict {
		body, _ := io.ReadAll(resp2.Body)
		t.Fatalf("second register without PoP expected 409, got %d body=%s", resp2.StatusCode, string(body))
	}
	resp2.Body.Close()
}

// TestReRegister_WrongTokenReturns409: header carrying a token
// that doesn't match current or previous returns 409 and writes an
// audit row with verdict=rejected.
func TestReRegister_WrongTokenReturns409(t *testing.T) {
	app := popTestEnv(t)

	t1 := strings.Repeat("a", 40)
	resp1 := registerOnce(t, app, t1, "", "host-pop-2", "aa:bb:cc:dd:ee:02")
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("first register expected 200, got %d", resp1.StatusCode)
	}
	deviceID := deviceIDFor(t, resp1)
	if _, err := db.DB.Exec(`UPDATE devices SET legacy_pop_bypass_used = 1 WHERE id = ?`, deviceID); err != nil {
		t.Fatalf("mark bypass consumed: %v", err)
	}

	t2 := strings.Repeat("b", 40)
	wrong := strings.Repeat("z", 40)
	resp2 := registerOnce(t, app, t2, wrong, "host-pop-2", "aa:bb:cc:dd:ee:02")
	if resp2.StatusCode != http.StatusConflict {
		t.Fatalf("wrong-PoP register expected 409, got %d", resp2.StatusCode)
	}
	resp2.Body.Close()

	events.WaitAsyncOpsForTests()
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM audit_logs WHERE action = 'device.register.pop_rejected'`).Scan(&n); err != nil {
		t.Fatalf("audit count: %v", err)
	}
	if n < 1 {
		t.Errorf("expected at least 1 device.register.pop_rejected audit row, got %d", n)
	}
}

// TestReRegister_CurrentTokenAccepted: re-register presenting the
// current token in X-Existing-Agent-Token succeeds.
func TestReRegister_CurrentTokenAccepted(t *testing.T) {
	app := popTestEnv(t)
	tok := strings.Repeat("a", 40)
	resp1 := registerOnce(t, app, tok, "", "host-pop-3", "aa:bb:cc:dd:ee:03")
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("first register expected 200, got %d", resp1.StatusCode)
	}
	resp1.Body.Close()

	// Same token in both bearer and PoP header — no rotation but
	// PoP succeeds via the current-row hash match.
	resp2 := registerOnce(t, app, tok, tok, "host-pop-3", "aa:bb:cc:dd:ee:03")
	if resp2.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp2.Body)
		t.Fatalf("re-register with current token expected 200, got %d body=%s", resp2.StatusCode, string(body))
	}
	resp2.Body.Close()
}

// TestReRegister_PreviousTokenWithinGraceWindow: register T1, rotate
// to T2, then re-register with T1 as PoP. Outcome should be 200,
// audit tagged grace_window_used_rotation_ack (we touch
// devices.last_seen post-rotation to simulate a heartbeat).
func TestReRegister_PreviousTokenWithinGraceWindow(t *testing.T) {
	app := popTestEnv(t)
	t1 := strings.Repeat("a", 40)
	t2 := strings.Repeat("b", 40)
	t3 := strings.Repeat("c", 40)

	r1 := registerOnce(t, app, t1, "", "host-pop-4", "aa:bb:cc:dd:ee:04")
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("first register expected 200, got %d", r1.StatusCode)
	}
	deviceID := deviceIDFor(t, r1)

	// Rotate: T1 -> T2 (PoP with T1, bearer T2). previous_token_hash
	// is now hash(T1).
	r2 := registerOnce(t, app, t2, t1, "host-pop-4", "aa:bb:cc:dd:ee:04")
	if r2.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(r2.Body)
		t.Fatalf("rotation expected 200, got %d body=%s", r2.StatusCode, string(body))
	}
	r2.Body.Close()

	// Simulate a heartbeat under T2 — bumps devices.last_seen past
	// previous_token_rotated_at, so the next previous-token PoP is
	// classified rotation_ack (in-flight stale request after a
	// rotation the agent did successfully observe).
	now := time.Now().Unix() + 1
	if _, err := db.DB.Exec(`UPDATE devices SET last_seen = ? WHERE id = ?`, now, deviceID); err != nil {
		t.Fatalf("bump last_seen: %v", err)
	}

	// Re-register with T1 still as PoP and T3 as the new bearer.
	r3 := registerOnce(t, app, t3, t1, "host-pop-4", "aa:bb:cc:dd:ee:04")
	if r3.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(r3.Body)
		t.Fatalf("grace-window register expected 200, got %d body=%s", r3.StatusCode, string(body))
	}
	r3.Body.Close()

	events.WaitAsyncOpsForTests()
	var details string
	if err := db.DB.QueryRow(`SELECT details FROM audit_logs WHERE action = 'device.register.pop_grace' ORDER BY id DESC LIMIT 1`).Scan(&details); err != nil {
		t.Fatalf("audit lookup: %v", err)
	}
	if !strings.Contains(details, "grace_window_used_rotation_ack") {
		t.Errorf("expected rotation_ack tag in audit details, got %q", details)
	}

	// crash_recovery sub-case: rotate again, do NOT bump last_seen,
	// then re-present the previous token. devices.last_seen should
	// still be older than the rotation that just happened, so the
	// verdict comes back crash_recovery.
	t4 := strings.Repeat("d", 40)
	t5 := strings.Repeat("e", 40)
	// Rewind last_seen so we're sure it's BEFORE the rotation
	// we're about to do.
	if _, err := db.DB.Exec(`UPDATE devices SET last_seen = ? WHERE id = ?`, 1, deviceID); err != nil {
		t.Fatalf("rewind last_seen: %v", err)
	}
	rR := registerOnce(t, app, t4, t3, "host-pop-4", "aa:bb:cc:dd:ee:04")
	if rR.StatusCode != http.StatusOK {
		t.Fatalf("crash-recovery rotation expected 200, got %d", rR.StatusCode)
	}
	rR.Body.Close()
	// Force last_seen to pre-rotation again — the rotation Exec
	// above did UPDATE last_seen = now, which would make the next
	// grace-window register look like rotation_ack.
	if _, err := db.DB.Exec(`UPDATE devices SET last_seen = ? WHERE id = ?`, 1, deviceID); err != nil {
		t.Fatalf("rewind last_seen after rotation: %v", err)
	}
	rC := registerOnce(t, app, t5, t3, "host-pop-4", "aa:bb:cc:dd:ee:04")
	if rC.StatusCode != http.StatusOK {
		t.Fatalf("crash-recovery PoP expected 200, got %d", rC.StatusCode)
	}
	rC.Body.Close()

	events.WaitAsyncOpsForTests()
	if err := db.DB.QueryRow(`SELECT details FROM audit_logs WHERE action = 'device.register.pop_grace' ORDER BY id DESC LIMIT 1`).Scan(&details); err != nil {
		t.Fatalf("audit lookup crash: %v", err)
	}
	if !strings.Contains(details, "grace_window_used_crash_recovery") {
		t.Errorf("expected crash_recovery tag in audit details, got %q", details)
	}
}

// TestReRegister_PreviousTokenAfterGraceWindow: rewind
// previous_token_rotated_at to >60s ago and assert PoP with the
// previous token is rejected.
func TestReRegister_PreviousTokenAfterGraceWindow(t *testing.T) {
	app := popTestEnv(t)
	t1 := strings.Repeat("a", 40)
	t2 := strings.Repeat("b", 40)

	r1 := registerOnce(t, app, t1, "", "host-pop-5", "aa:bb:cc:dd:ee:05")
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("first register expected 200, got %d", r1.StatusCode)
	}
	r1.Body.Close()

	r2 := registerOnce(t, app, t2, t1, "host-pop-5", "aa:bb:cc:dd:ee:05")
	if r2.StatusCode != http.StatusOK {
		t.Fatalf("rotation expected 200, got %d", r2.StatusCode)
	}
	r2.Body.Close()

	// Backdate previous_token_rotated_at past the grace window.
	long := time.Now().Unix() - int64(auth.AgentPoPGraceWindow.Seconds()) - 10
	if _, err := db.DB.Exec(
		`UPDATE agent_tokens SET previous_token_rotated_at = ? WHERE hostname = ? AND previous_token_hash IS NOT NULL`,
		long, "host-pop-5",
	); err != nil {
		t.Fatalf("backdate: %v", err)
	}

	t3 := strings.Repeat("c", 40)
	r3 := registerOnce(t, app, t3, t1, "host-pop-5", "aa:bb:cc:dd:ee:05")
	if r3.StatusCode != http.StatusConflict {
		body, _ := io.ReadAll(r3.Body)
		t.Fatalf("post-window register expected 409, got %d body=%s", r3.StatusCode, string(body))
	}
	r3.Body.Close()
}

// TestReRegister_LegacyBypass: device row exists, all its agent_tokens
// rows have been pruned. First re-register with no PoP header is
// accepted via the legacy bypass; second re-register from same device
// requires PoP.
func TestReRegister_LegacyBypass(t *testing.T) {
	app := popTestEnv(t)
	t1 := strings.Repeat("a", 40)

	r1 := registerOnce(t, app, t1, "", "host-pop-6", "aa:bb:cc:dd:ee:06")
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("first register expected 200, got %d", r1.StatusCode)
	}
	deviceID := deviceIDFor(t, r1)

	// Simulate pre-Codex-#6 state: device row exists but every
	// token row for it has been pruned. Clear in-memory cache too so
	// VerifyAgentPoP sees the truly-empty state.
	if _, err := db.DB.Exec(`DELETE FROM agent_tokens WHERE device_id = ?`, deviceID); err != nil {
		t.Fatalf("clear tokens: %v", err)
	}
	auth.TokenMu.Lock()
	auth.RegisteredTokens = make(map[string]*models.AgentToken)
	auth.TokenMu.Unlock()

	t2 := strings.Repeat("b", 40)
	r2 := registerOnce(t, app, t2, "", "host-pop-6", "aa:bb:cc:dd:ee:06")
	if r2.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(r2.Body)
		t.Fatalf("legacy-bypass register expected 200, got %d body=%s", r2.StatusCode, string(body))
	}
	r2.Body.Close()

	events.WaitAsyncOpsForTests()
	var bypassRows int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM audit_logs WHERE action = 'legacy_agent_pop_bypass'`).Scan(&bypassRows); err != nil {
		t.Fatalf("audit count: %v", err)
	}
	if bypassRows < 1 {
		t.Errorf("expected legacy_agent_pop_bypass audit row, got %d", bypassRows)
	}

	// Second re-register from same device WITHOUT PoP must 409 —
	// the bypass latch is consumed.
	t3 := strings.Repeat("c", 40)
	r3 := registerOnce(t, app, t3, "", "host-pop-6", "aa:bb:cc:dd:ee:06")
	if r3.StatusCode != http.StatusConflict {
		body, _ := io.ReadAll(r3.Body)
		t.Fatalf("second register after bypass expected 409, got %d body=%s", r3.StatusCode, string(body))
	}
	r3.Body.Close()
}

// TestReRegister_LegacyBypassRefusedAfterCutoff: same scenario as
// above but with VAPOR_REFUSE_LEGACY_BYPASS_AFTER set to a past
// timestamp. First re-register without PoP must 409.
func TestReRegister_LegacyBypassRefusedAfterCutoff(t *testing.T) {
	app := popTestEnv(t)
	t1 := strings.Repeat("a", 40)

	r1 := registerOnce(t, app, t1, "", "host-pop-7", "aa:bb:cc:dd:ee:07")
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("first register expected 200, got %d", r1.StatusCode)
	}
	deviceID := deviceIDFor(t, r1)

	if _, err := db.DB.Exec(`DELETE FROM agent_tokens WHERE device_id = ?`, deviceID); err != nil {
		t.Fatalf("clear tokens: %v", err)
	}
	auth.TokenMu.Lock()
	auth.RegisteredTokens = make(map[string]*models.AgentToken)
	auth.TokenMu.Unlock()

	os.Setenv("VAPOR_REFUSE_LEGACY_BYPASS_AFTER", time.Now().Add(-1*time.Hour).UTC().Format(time.RFC3339))
	defer os.Unsetenv("VAPOR_REFUSE_LEGACY_BYPASS_AFTER")

	t2 := strings.Repeat("b", 40)
	r2 := registerOnce(t, app, t2, "", "host-pop-7", "aa:bb:cc:dd:ee:07")
	if r2.StatusCode != http.StatusConflict {
		body, _ := io.ReadAll(r2.Body)
		t.Fatalf("post-cutoff bypass register expected 409, got %d body=%s", r2.StatusCode, string(body))
	}
	r2.Body.Close()
}

// TestReRegister_LegacyBypassOnPoPReject covers the realistic upgrade
// path: a pre-Codex-#6 agent has an active agent_tokens row that was
// inserted by old code (is_legacy_pre_codex_6 = 1, set by migration
// 050 at upgrade time). The operator deploys the new binary, the
// agent restarts with a fresh-generated bearer and either no
// persisted token or a stale persisted token. VerifyAgentPoP returns
// PoPReject (the active row exists but presented PoP doesn't match).
// Without this branch, every restarted legacy endpoint would 409
// forever.
//
// The seed: simulate the migration-050 effect with an UPDATE.
// migration 050 marks every row that existed at upgrade time as
// is_legacy_pre_codex_6 = 1. In a real upgrade, that flip happens to
// rows the OLD code wrote; in this test we synthesize it.
func TestReRegister_LegacyBypassOnPoPReject(t *testing.T) {
	app := popTestEnv(t)
	t1 := strings.Repeat("a", 40)

	r1 := registerOnce(t, app, t1, "", "host-pop-legacy-reject", "aa:bb:cc:dd:ee:08")
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("first register expected 200, got %d", r1.StatusCode)
	}
	deviceID := deviceIDFor(t, r1)

	// Synthesize the post-migration-050 state: mark the active
	// agent_tokens row as a pre-Codex-#6 row.
	if _, err := db.DB.Exec(
		`UPDATE agent_tokens SET is_legacy_pre_codex_6 = 1 WHERE device_id = ? AND (superseded_at IS NULL OR superseded_at = 0)`,
		deviceID,
	); err != nil {
		t.Fatalf("mark active row legacy: %v", err)
	}

	// Upgraded agent re-registers with a NEW bearer and a wrong
	// X-Existing-Agent-Token (simulating either a stale persisted
	// token from before upgrade or a generated value the agent had
	// no way to know matched the DB row). VerifyAgentPoP → PoPReject.
	// ActiveTokenIsLegacy → true (row is_legacy_pre_codex_6 = 1).
	// IsLegacyAgentEligibleForBypass → true. Bypass fires once → 200.
	t2 := strings.Repeat("b", 40)
	wrongExisting := strings.Repeat("x", 40)
	r2 := registerOnce(t, app, t2, wrongExisting, "host-pop-legacy-reject", "aa:bb:cc:dd:ee:08")
	if r2.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(r2.Body)
		t.Fatalf("legacy bypass on PoPReject expected 200, got %d body=%s", r2.StatusCode, string(body))
	}
	r2.Body.Close()

	events.WaitAsyncOpsForTests()
	var bypassRows int
	if err := db.DB.QueryRow(
		`SELECT COUNT(*) FROM audit_logs WHERE action = 'legacy_agent_pop_bypass' AND resource_id = ?`,
		deviceID,
	).Scan(&bypassRows); err != nil {
		t.Fatalf("audit count: %v", err)
	}
	if bypassRows < 1 {
		t.Errorf("expected legacy_agent_pop_bypass audit row, got %d", bypassRows)
	}

	// Second re-register with another wrong PoP MUST 409 — the
	// bypass latch is consumed and the active row is now a Codex-#6
	// row (previous_token_hash carries t1's hash).
	t3 := strings.Repeat("c", 40)
	stillWrong := strings.Repeat("y", 40)
	r3 := registerOnce(t, app, t3, stillWrong, "host-pop-legacy-reject", "aa:bb:cc:dd:ee:08")
	if r3.StatusCode != http.StatusConflict {
		body, _ := io.ReadAll(r3.Body)
		t.Fatalf("second register after bypass expected 409, got %d body=%s", r3.StatusCode, string(body))
	}
	r3.Body.Close()
}

// TestReRegister_FreshAgentCannotBypassEvenWithoutPreviousToken is
// the Codex second-pass regression: a freshly-registered Codex-#6
// device has is_legacy_pre_codex_6 = 0 (default) on its active row.
// The first pass's discriminator (previous_token_hash IS NULL)
// matched this case too, which would have let an attacker holding
// REGISTRATION_SECRET take over any newly-enrolled device once. With
// the explicit column, the bypass is denied and the wrong-PoP
// re-register returns 409.
func TestReRegister_FreshAgentCannotBypassEvenWithoutPreviousToken(t *testing.T) {
	app := popTestEnv(t)
	t1 := strings.Repeat("a", 40)

	r1 := registerOnce(t, app, t1, "", "host-fresh-no-bypass", "aa:bb:cc:dd:ee:0b")
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("first register expected 200, got %d", r1.StatusCode)
	}
	deviceID := deviceIDFor(t, r1)

	// Confirm the seed state: row exists, has no previous_token_hash
	// (first registration), and crucially is_legacy_pre_codex_6 = 0
	// because the migration-050 backfill ran before this row was
	// inserted.
	var isLegacy int
	var hasPrior bool
	if err := db.DB.QueryRow(
		`SELECT is_legacy_pre_codex_6, previous_token_hash IS NOT NULL FROM agent_tokens
		   WHERE device_id = ? AND (superseded_at IS NULL OR superseded_at = 0)`,
		deviceID,
	).Scan(&isLegacy, &hasPrior); err != nil {
		t.Fatalf("read active row: %v", err)
	}
	if isLegacy != 0 {
		t.Fatalf("fresh registration should have is_legacy_pre_codex_6 = 0, got %d", isLegacy)
	}
	if hasPrior {
		t.Fatal("fresh registration should have NULL previous_token_hash")
	}

	// Wrong PoP against a fresh row MUST 409. Under the first pass's
	// rule (previous_token_hash IS NULL → legacy), this would have
	// 200'd via the one-time bypass and rotated the bearer to the
	// attacker.
	t2 := strings.Repeat("b", 40)
	wrong := strings.Repeat("x", 40)
	r2 := registerOnce(t, app, t2, wrong, "host-fresh-no-bypass", "aa:bb:cc:dd:ee:0b")
	if r2.StatusCode != http.StatusConflict {
		body, _ := io.ReadAll(r2.Body)
		t.Fatalf("wrong-PoP on fresh agent expected 409, got %d body=%s", r2.StatusCode, string(body))
	}
	r2.Body.Close()

	// And legacy_pop_bypass_used MUST still be 0 — the bypass latch
	// was not consumed because the bypass never fired.
	var used int
	if err := db.DB.QueryRow(`SELECT legacy_pop_bypass_used FROM devices WHERE id = ?`, deviceID).Scan(&used); err != nil {
		t.Fatalf("read bypass flag: %v", err)
	}
	if used != 0 {
		t.Errorf("legacy_pop_bypass_used should remain 0 on denied bypass, got %d", used)
	}
}

// TestConflictWebhookRateLimit: 10 conflicts on the same device
// within 1 hour fire exactly 1 webhook + 10 audit rows.
func TestConflictWebhookRateLimit(t *testing.T) {
	app := popTestEnv(t)
	events.SetWebhookOutboundForTests(func(string) error { return nil }, permissiveOutboundClient)
	t.Cleanup(func() { events.SetWebhookOutboundForTests(nil, nil) })

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-VaporRMM-Event") == "device.registration_conflict" {
			hits.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	now := time.Now().Unix()
	if _, err := db.DB.Exec(
		`INSERT INTO webhooks (id, url, secret, events, enabled, tenant_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		"webhook-pop-2", srv.URL, "", "device.registration_conflict", 1, "default", now,
	); err != nil {
		t.Fatalf("seed webhook: %v", err)
	}

	t1 := strings.Repeat("a", 40)
	r1 := registerOnce(t, app, t1, "", "host-pop-8", "aa:bb:cc:dd:ee:08")
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("first register expected 200, got %d", r1.StatusCode)
	}
	deviceID := deviceIDFor(t, r1)
	// Mark the legacy bypass consumed so the first wrong-PoP
	// re-register below produces 409 instead of taking the
	// PoPReject+legacy-row bypass branch. The rate-limit semantics
	// are what this test exercises, not the migration bypass.
	if _, err := db.DB.Exec(`UPDATE devices SET legacy_pop_bypass_used = 1 WHERE id = ?`, deviceID); err != nil {
		t.Fatalf("mark bypass consumed: %v", err)
	}

	// The /agent/register handler is rate-limited 10/min per IP.
	// Reset so the 10-conflict burst below doesn't get throttled
	// before all 10 conflict-handler paths execute.
	auth.ResetRateLimitStoreForTests()

	wrong := strings.Repeat("z", 40)
	for i := 0; i < 10; i++ {
		bearer := fmt.Sprintf("%040d", i)
		rr := registerOnce(t, app, bearer, wrong, "host-pop-8", "aa:bb:cc:dd:ee:08")
		if rr.StatusCode != http.StatusConflict {
			t.Fatalf("conflict #%d expected 409, got %d", i, rr.StatusCode)
		}
		rr.Body.Close()
	}

	events.WaitAsyncOpsForTests()
	if got := hits.Load(); got != 1 {
		t.Errorf("expected exactly 1 webhook fire, got %d", got)
	}
	var auditRows int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM audit_logs WHERE action = 'device.register.pop_rejected'`).Scan(&auditRows); err != nil {
		t.Fatalf("audit count: %v", err)
	}
	if auditRows != 10 {
		t.Errorf("expected 10 audit rows, got %d", auditRows)
	}
}

// TestConflictWebhookSecondHour: conflict, advance bucket window
// by 1h, conflict again, assert 2 webhook fires total.
func TestConflictWebhookSecondHour(t *testing.T) {
	app := popTestEnv(t)
	events.SetWebhookOutboundForTests(func(string) error { return nil }, permissiveOutboundClient)
	t.Cleanup(func() { events.SetWebhookOutboundForTests(nil, nil) })

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-VaporRMM-Event") == "device.registration_conflict" {
			hits.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	now := time.Now().Unix()
	if _, err := db.DB.Exec(
		`INSERT INTO webhooks (id, url, secret, events, enabled, tenant_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		"webhook-pop-3", srv.URL, "", "device.registration_conflict", 1, "default", now,
	); err != nil {
		t.Fatalf("seed webhook: %v", err)
	}

	t1 := strings.Repeat("a", 40)
	r1 := registerOnce(t, app, t1, "", "host-pop-9", "aa:bb:cc:dd:ee:09")
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("first register expected 200, got %d", r1.StatusCode)
	}
	deviceID := deviceIDFor(t, r1)
	if _, err := db.DB.Exec(`UPDATE devices SET legacy_pop_bypass_used = 1 WHERE id = ?`, deviceID); err != nil {
		t.Fatalf("mark bypass consumed: %v", err)
	}

	wrong := strings.Repeat("z", 40)
	rB := strings.Repeat("b", 40)
	rr := registerOnce(t, app, rB, wrong, "host-pop-9", "aa:bb:cc:dd:ee:09")
	if rr.StatusCode != http.StatusConflict {
		t.Fatalf("first conflict expected 409, got %d", rr.StatusCode)
	}
	rr.Body.Close()
	events.WaitAsyncOpsForTests()
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected 1 webhook after first conflict, got %d", got)
	}

	// Simulate >1h elapsed.
	events.AdvanceConflictWebhookWindowStartForTests("default", deviceID, 3601)

	rC := strings.Repeat("c", 40)
	rr2 := registerOnce(t, app, rC, wrong, "host-pop-9", "aa:bb:cc:dd:ee:09")
	if rr2.StatusCode != http.StatusConflict {
		t.Fatalf("second-window conflict expected 409, got %d", rr2.StatusCode)
	}
	rr2.Body.Close()
	events.WaitAsyncOpsForTests()
	if got := hits.Load(); got != 2 {
		t.Errorf("expected 2 webhook fires across two windows, got %d", got)
	}
}

// TestConflictWebhookRateLimitDistributed simulates two server
// instances behind a load balancer sharing one Redis backend. Each
// "instance" sees a conflict for the same device; the second must
// observe the first's INCR via Redis and suppress the webhook.
// Without the Redis-backed limiter, each process's in-memory map
// would fire its own webhook and the documented 1/device/hour cap
// would be violated under HA. Resetting in-memory state between the
// two registers ensures the suppression has to come from Redis.
func TestConflictWebhookRateLimitDistributed(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("miniredis: %v", err)
	}
	defer mr.Close()
	prev := redis.Client
	redis.Client = goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	t.Cleanup(func() {
		_ = redis.Client.Close()
		redis.Client = prev
	})

	app := popTestEnv(t)
	events.SetWebhookOutboundForTests(func(string) error { return nil }, permissiveOutboundClient)
	t.Cleanup(func() { events.SetWebhookOutboundForTests(nil, nil) })

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-VaporRMM-Event") == "device.registration_conflict" {
			hits.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	now := time.Now().Unix()
	if _, err := db.DB.Exec(
		`INSERT INTO webhooks (id, url, secret, events, enabled, tenant_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		"webhook-pop-distributed", srv.URL, "", "device.registration_conflict", 1, "default", now,
	); err != nil {
		t.Fatalf("seed webhook: %v", err)
	}

	t1 := strings.Repeat("a", 40)
	r1 := registerOnce(t, app, t1, "", "host-pop-dist", "aa:bb:cc:dd:ee:0a")
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("first register expected 200, got %d", r1.StatusCode)
	}
	deviceID := deviceIDFor(t, r1)
	if _, err := db.DB.Exec(`UPDATE devices SET legacy_pop_bypass_used = 1 WHERE id = ?`, deviceID); err != nil {
		t.Fatalf("mark bypass consumed: %v", err)
	}
	auth.ResetRateLimitStoreForTests()

	wrong := strings.Repeat("z", 40)

	// Instance A fires a conflict; Redis INCR returns 1; webhook fires.
	rA := registerOnce(t, app, strings.Repeat("b", 40), wrong, "host-pop-dist", "aa:bb:cc:dd:ee:0a")
	if rA.StatusCode != http.StatusConflict {
		t.Fatalf("instance-A conflict expected 409, got %d", rA.StatusCode)
	}
	rA.Body.Close()
	events.WaitAsyncOpsForTests()

	// Wipe in-memory bucket map: this is the "second instance"
	// (which has its own empty map but shares Redis with A).
	events.ResetRegistrationConflictWebhookBucketsForTests()
	auth.ResetRateLimitStoreForTests()

	// Instance B fires a conflict for the same device; Redis INCR
	// returns 2; webhook suppressed.
	rB := registerOnce(t, app, strings.Repeat("c", 40), wrong, "host-pop-dist", "aa:bb:cc:dd:ee:0a")
	if rB.StatusCode != http.StatusConflict {
		t.Fatalf("instance-B conflict expected 409, got %d", rB.StatusCode)
	}
	rB.Body.Close()
	events.WaitAsyncOpsForTests()

	if got := hits.Load(); got != 1 {
		t.Errorf("expected exactly 1 webhook fire across two instances sharing Redis, got %d", got)
	}

	// Redis key carries the documented schema; the existence proves
	// the limiter actually touched Redis rather than the in-memory
	// fallback.
	keys := mr.Keys()
	found := false
	for _, k := range keys {
		if strings.HasPrefix(k, "webhook_ratelimit:registration_conflict:default:") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected Redis key webhook_ratelimit:registration_conflict:default:* but saw %v", keys)
	}
}

// TestConflictWebhookRateLimitFixedWindow is the Codex second-pass
// regression: the previous EXPIRE-on-every-call pattern turned the
// 1/device/hour cap into a sliding window. Under sustained conflict
// traffic, the key never expired and the webhook stayed suppressed
// indefinitely. The fix uses EXPIRE ... NX so the TTL is set only on
// the first increment in a window. After the hour elapses the key
// expires, the next increment resets it, and another webhook fires.
//
// Uses miniredis.FastForward to advance the limiter's clock without
// real-time waits.
func TestConflictWebhookRateLimitFixedWindow(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("miniredis: %v", err)
	}
	defer mr.Close()
	prev := redis.Client
	redis.Client = goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	t.Cleanup(func() {
		_ = redis.Client.Close()
		redis.Client = prev
	})

	app := popTestEnv(t)
	events.SetWebhookOutboundForTests(func(string) error { return nil }, permissiveOutboundClient)
	t.Cleanup(func() { events.SetWebhookOutboundForTests(nil, nil) })

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-VaporRMM-Event") == "device.registration_conflict" {
			hits.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	now := time.Now().Unix()
	if _, err := db.DB.Exec(
		`INSERT INTO webhooks (id, url, secret, events, enabled, tenant_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		"webhook-pop-fixed-window", srv.URL, "", "device.registration_conflict", 1, "default", now,
	); err != nil {
		t.Fatalf("seed webhook: %v", err)
	}

	t1 := strings.Repeat("a", 40)
	r1 := registerOnce(t, app, t1, "", "host-pop-fixed", "aa:bb:cc:dd:ee:0c")
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("first register expected 200, got %d", r1.StatusCode)
	}
	wrong := strings.Repeat("z", 40)

	// Six conflicts inside hour 1, FastForward by 10 minutes between
	// each so the limiter sees a full hour of traffic. EXPIRE ... NX
	// must NOT reset the TTL on increments 2-6; the key must expire
	// at +60min from the first increment.
	for i := 0; i < 6; i++ {
		bearer := fmt.Sprintf("%040d", i)
		rr := registerOnce(t, app, bearer, wrong, "host-pop-fixed", "aa:bb:cc:dd:ee:0c")
		if rr.StatusCode != http.StatusConflict {
			t.Fatalf("conflict #%d hour 1 expected 409, got %d", i, rr.StatusCode)
		}
		rr.Body.Close()
		mr.FastForward(10 * time.Minute)
		auth.ResetRateLimitStoreForTests()
	}
	events.WaitAsyncOpsForTests()
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected exactly 1 webhook in hour 1, got %d (sliding window would suppress, fixed window fires once)", got)
	}

	// Advance another 5 minutes to push past +60min from the first
	// increment. Key expires; next INCR starts a fresh window.
	mr.FastForward(5 * time.Minute)
	auth.ResetRateLimitStoreForTests()

	// Six more conflicts inside hour 2, same FastForward cadence.
	for i := 0; i < 6; i++ {
		bearer := fmt.Sprintf("%040d", 100+i)
		rr := registerOnce(t, app, bearer, wrong, "host-pop-fixed", "aa:bb:cc:dd:ee:0c")
		if rr.StatusCode != http.StatusConflict {
			t.Fatalf("conflict #%d hour 2 expected 409, got %d", i, rr.StatusCode)
		}
		rr.Body.Close()
		mr.FastForward(10 * time.Minute)
		auth.ResetRateLimitStoreForTests()
	}
	events.WaitAsyncOpsForTests()
	if got := hits.Load(); got != 2 {
		t.Errorf("expected exactly 2 webhook fires across two hours, got %d", got)
	}
}
