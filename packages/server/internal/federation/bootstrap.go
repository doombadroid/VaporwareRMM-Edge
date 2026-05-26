package federation

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"vaporrmm/server/internal/crypto"
	"vaporrmm/server/internal/events"
)

// DefaultJWTPublicKeyPath is where Vantage's JWT public key is persisted
// (encrypted at rest). F5 reads it to validate drill-through SSO JWTs.
const DefaultJWTPublicKeyPath = "/etc/vaporrmm/vantage_jwt_pubkey.enc"

// tailscaleKeyCharset guards the auth key before it is handed to the
// tailscale CLI. exec.CommandContext passes args without a shell so this
// is defense-in-depth, matching Edge's existing Tailscale convention.
var tailscaleKeyCharset = regexp.MustCompile(`^[a-zA-Z0-9_:-]+$`)

// JWTPublicKeyPath resolves the Vantage JWT public key location.
func JWTPublicKeyPath() string {
	if p := os.Getenv("FEDERATION_JWT_KEY_PATH"); p != "" {
		return p
	}
	return DefaultJWTPublicKeyPath
}

// BundlePreview is the non-secret view of an enrollment bundle returned to
// the operator for confirmation before pairing.
type BundlePreview struct {
	VantageURL       string `json:"vantage_url"`
	TenantID         string `json:"tenant_id"`
	ExpiresAt        int64  `json:"expires_at"`
	ExpiresInSeconds int64  `json:"expires_in_seconds"`
	Notes            string `json:"notes"`
}

// ValidateBundle checks an enrollment bundle's structure with no side
// effects and returns a preview for operator confirmation. Used both by
// Bootstrap and by the validate-bundle endpoint.
func ValidateBundle(b EnrollmentBundle) (BundlePreview, error) {
	if !strings.HasPrefix(b.EnrollmentToken, "vrt_") {
		return BundlePreview{}, errors.New("enrollment_token missing or malformed (expected vrt_ prefix)")
	}
	if b.TailscaleAuthKey == "" || !strings.HasPrefix(b.TailscaleAuthKey, "tskey-") {
		return BundlePreview{}, errors.New("tailscale_auth_key missing or malformed (expected tskey- prefix)")
	}
	if !tailscaleKeyCharset.MatchString(b.TailscaleAuthKey) {
		return BundlePreview{}, errors.New("tailscale_auth_key contains illegal characters")
	}
	if b.TenantID == "" {
		return BundlePreview{}, errors.New("tenant_id is required")
	}
	if err := validateVantageURL(b.VantageURL); err != nil {
		return BundlePreview{}, err
	}
	if err := validateEd25519PEM(b.VantageJWTPublicKey); err != nil {
		return BundlePreview{}, fmt.Errorf("vantage_jwt_public_key: %w", err)
	}
	now := time.Now().Unix()
	if b.ExpiresAt <= now {
		return BundlePreview{}, fmt.Errorf("enrollment bundle expired at %d (now %d)", b.ExpiresAt, now)
	}
	return BundlePreview{
		VantageURL:       b.VantageURL,
		TenantID:         b.TenantID,
		ExpiresAt:        b.ExpiresAt,
		ExpiresInSeconds: b.ExpiresAt - now,
		Notes:            b.Notes,
	}, nil
}

func validateVantageURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("vantage_url is not parseable: %w", err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("vantage_url must be https, got %q", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("vantage_url has no host")
	}
	return nil
}

func validateEd25519PEM(pemStr string) error {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return errors.New("not valid PEM")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("not a parseable public key: %w", err)
	}
	if _, ok := key.(ed25519.PublicKey); !ok {
		return fmt.Errorf("expected an Ed25519 public key, got %T", key)
	}
	return nil
}

// tailscaleJoiner abstracts the Tailscale CLI so bootstrap is testable
// without a real tailnet.
type tailscaleJoiner interface {
	Up(ctx context.Context, authKey, hostname string) error
	SelfIdentity(ctx context.Context) (id, ip string, err error)
}

// cliTailscale invokes the tailscale CLI (Edge's existing pattern; cf.
// handlers/integrations.go).
type cliTailscale struct{}

func (cliTailscale) Up(ctx context.Context, authKey, hostname string) error {
	args := []string{"up", "--authkey=" + authKey}
	if hostname != "" {
		args = append(args, "--hostname="+hostname)
	}
	out, err := exec.CommandContext(ctx, "tailscale", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("tailscale up: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (cliTailscale) SelfIdentity(ctx context.Context) (string, string, error) {
	out, err := exec.CommandContext(ctx, "tailscale", "status", "--json").Output()
	if err != nil {
		return "", "", fmt.Errorf("tailscale status: %w", err)
	}
	var st struct {
		Self struct {
			ID           string   `json:"ID"`
			TailscaleIPs []string `json:"TailscaleIPs"`
		} `json:"Self"`
	}
	if err := json.Unmarshal(out, &st); err != nil {
		return "", "", fmt.Errorf("parse tailscale status: %w", err)
	}
	ip := ""
	if len(st.Self.TailscaleIPs) > 0 {
		ip = st.Self.TailscaleIPs[0]
	}
	return st.Self.ID, ip, nil
}

// bootstrapDeps are the injectable seams Bootstrap runs against.
type bootstrapDeps struct {
	ts          tailscaleJoiner
	tokenStore  TokenStore
	httpClient  *http.Client
	hostname    func() (string, error)
	edgeVersion string
	configPath  string
	jwtKeyPath  string
	// auditPaired seeds the audit chain (so the first poll has a chain
	// head to attest) and records the pairing. Injectable for tests.
	auditPaired func(edgeID, vantageURL string)
	// startLoop starts the federation poll loop after a successful pair.
	startLoop func(client *Client)
}

// Bootstrap is the production entry point: consume the enrollment bundle,
// join the tailnet, register with Vantage, persist the token, and start
// the poll loop. edgeVersion is the semver reported to Vantage (#22 Q6).
func Bootstrap(ctx context.Context, b EnrollmentBundle, edgeVersion string) error {
	return bootstrapWith(ctx, b, bootstrapDeps{
		ts:          cliTailscale{},
		tokenStore:  NewFileTokenStore(TokenStorePath()),
		httpClient:  &http.Client{Timeout: 30 * time.Second},
		hostname:    os.Hostname,
		edgeVersion: edgeVersion,
		configPath:  ConfigPath(),
		jwtKeyPath:  JWTPublicKeyPath(),
		auditPaired: func(edgeID, vantageURL string) {
			// Synchronous so the chain head exists before the poll loop's
			// first request (Vantage 400s on an empty/zero chain head).
			events.AuditLogTenantSync("default", "system", "federation.paired", "federation", edgeID,
				"paired with Vantage at "+vantageURL, "")
		},
		startLoop: func(client *Client) { startRuntime(client, 0) },
	})
}

// bootstrapWith runs the bootstrap sequence against injected deps.
//
// Persistence is ordered so the Edge token is the single commit point and
// on-disk state is all-or-nothing. config (federation.json) and the
// Vantage JWT key are written ONLY after a successful Register + token
// persist; if either later write fails, the token is cleared so a
// subsequent MaybeStart never combines a new VantageURL with a stale token
// from a prior pairing (codex round-1 #1).
//
// Failure surfaces, logged loudly:
//
//   - Register fails after the tailnet join: tailnet membership persists.
//     We do NOT auto-leave — the bundle's auth key is single-use and
//     already consumed by the join (#22 Q3); abandoning the pair needs a
//     manual `tailscale logout`. No persistent Edge state was written.
//   - Edge token issued but unpersistable (TokenPersistError): Vantage
//     believes the token is live but the Edge can't store it; logged for
//     manual recovery. No config/key was written.
//   - config or JWT-key write fails after the token persisted: the token
//     is cleared (and the config file removed) so no partial state
//     survives; the operator re-runs bootstrap.
func bootstrapWith(ctx context.Context, b EnrollmentBundle, d bootstrapDeps) error {
	// ---- Phase 1: validate (no side effects) ----
	if _, err := ValidateBundle(b); err != nil {
		return fmt.Errorf("invalid enrollment bundle: %w", err)
	}
	// Fail fast if at-rest encryption is unavailable — we refuse to write
	// the token or JWT key in plaintext, so there's no point joining the
	// tailnet first.
	if err := crypto.MustBeEnabled(); err != nil {
		return fmt.Errorf("federation bootstrap: %w", err)
	}

	// ---- Phase 2: join tailnet ----
	hostname := ""
	if d.hostname != nil {
		if h, err := d.hostname(); err == nil {
			hostname = h
		} else {
			slog.Warn("federation bootstrap: could not read hostname", "error", err)
		}
	}
	if err := d.ts.Up(ctx, b.TailscaleAuthKey, hostname); err != nil {
		return fmt.Errorf("federation bootstrap: tailnet join failed (no compensation needed; not yet registered): %w", err)
	}
	identity, ip, err := d.ts.SelfIdentity(ctx)
	if err != nil {
		// Joined the tailnet but cannot read our identity. Loud — the
		// operator may need to inspect the node manually.
		slog.Error("federation bootstrap: joined tailnet but failed to read tailnet identity; registration aborted", "error", err)
		return fmt.Errorf("federation bootstrap: read tailnet identity: %w", err)
	}

	// ---- Phase 3: register (Register persists the Edge token = commit) ----
	client := NewClient(Config{
		VantageURL:  b.VantageURL,
		EdgeVersion: d.edgeVersion,
		HTTPClient:  d.httpClient,
		TokenStore:  d.tokenStore,
		ChainHead:   eventsChainHead{},
		Checkpoint:  eventsCheckpoint{},
	})
	resp, err := client.Register(ctx, RegisterRequest{
		EnrollmentToken: b.EnrollmentToken,
		EdgeVersion:     d.edgeVersion,
		EdgeHostname:    hostname,
		TailnetIdentity: identity,
		TailnetIP:       ip,
	})
	if err != nil {
		var tpe *TokenPersistError
		if errors.As(err, &tpe) {
			// Near-impossible (fresh filesystem write failure). Vantage
			// issued the token; we could not persist it. Log it so the
			// operator can recover; the Edge will 401 next request.
			slog.Error("federation bootstrap: edge token issued but could NOT be persisted — manual recovery needed",
				"floating_token", tpe.NewToken, "error", tpe.Err)
			return fmt.Errorf("federation bootstrap: token persist failed after registration: %w", tpe.Err)
		}
		// Tailnet already joined; registration failed. Loud, no auto-leave.
		slog.Error("federation bootstrap: registration failed after tailnet join — Edge is on the tailnet but not registered; `tailscale logout` to abandon", "error", err)
		return fmt.Errorf("federation bootstrap: register: %w", err)
	}

	// ---- Phase 4: persist config + JWT key, AFTER the token commit ----
	// All-or-nothing: if either write fails, clear the just-persisted
	// token so a later MaybeStart never combines a new VantageURL with a
	// stale token from a prior pairing (codex round-1 #1).
	if err := SaveConfig(d.configPath, FederationConfig{VantageURL: b.VantageURL, TenantID: b.TenantID}); err != nil {
		if clearErr := d.tokenStore.Clear(); clearErr != nil {
			slog.Error("federation bootstrap: config persist failed AND token cleanup failed; manual intervention required",
				"config_error", err, "clear_error", clearErr)
		}
		return fmt.Errorf("federation bootstrap: persist config: %w", err)
	}
	if err := persistVantageJWTKey(d.jwtKeyPath, b.VantageJWTPublicKey); err != nil {
		if clearErr := d.tokenStore.Clear(); clearErr != nil {
			slog.Error("federation bootstrap: jwt key persist failed AND token cleanup failed; manual intervention required",
				"jwt_error", err, "clear_error", clearErr)
		}
		_ = os.Remove(d.configPath) // best-effort: revert the config just written
		return fmt.Errorf("federation bootstrap: persist jwt public key: %w", err)
	}

	// ---- Phase 5: side effects after all state is durable ----
	if d.auditPaired != nil {
		d.auditPaired(resp.EdgeID, b.VantageURL)
	}
	if d.startLoop != nil {
		d.startLoop(client)
	}
	slog.Info("federation bootstrap: paired with Vantage", "edge_id", resp.EdgeID, "vantage_url", b.VantageURL)
	return nil
}

// persistVantageJWTKey stores Vantage's JWT public key encrypted at rest.
// The key is public, but encrypting it makes a swap-the-key attack on
// drill-through SSO (F5) require the at-rest encryption key too.
func persistVantageJWTKey(path, pemKey string) error {
	ct, err := crypto.Encrypt(pemKey)
	if err != nil {
		return fmt.Errorf("encrypt: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("mkdir: %w", err)
	}
	return atomicWriteFile(path, []byte(ct))
}
