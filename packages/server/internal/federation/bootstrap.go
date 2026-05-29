package federation

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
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

// validateVantageURL requires a bare HTTPS origin (scheme + host[:port]).
// It rejects embedded credentials (which would be persisted to
// federation.json and surfaced via /federation/network), and any
// path/query/fragment (Client.post appends "/api/edge/..." to this URL, so
// a path would misroute every request). Errors wrap ErrBundleValidation so
// bootstrapErrStatus maps them to 400 (codex rounds 3,4).
func validateVantageURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: vantage_url is not parseable: %v", ErrBundleValidation, err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("%w: vantage_url must be https, got %q", ErrBundleValidation, u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("%w: vantage_url has no host", ErrBundleValidation)
	}
	if u.User != nil {
		return fmt.Errorf("%w: vantage_url must not contain embedded credentials", ErrBundleValidation)
	}
	if u.Path != "" && u.Path != "/" {
		return fmt.Errorf("%w: vantage_url must be a bare origin (no path), got %q", ErrBundleValidation, u.Path)
	}
	if u.RawQuery != "" {
		return fmt.Errorf("%w: vantage_url must not contain a query string", ErrBundleValidation)
	}
	if u.Fragment != "" {
		return fmt.Errorf("%w: vantage_url must not contain a fragment", ErrBundleValidation)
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
// handlers/integrations.go). run is the command seam — production shells
// out to the tailscale binary; tests inject a fake.
type cliTailscale struct {
	run func(ctx context.Context, args ...string) ([]byte, error)
}

// newCLITailscale builds a cliTailscale backed by the real tailscale
// binary. Stderr from a failed command is folded into the error so
// operational messages ("requires mentioning all non-default flags", etc.)
// surface to the caller.
func newCLITailscale() cliTailscale {
	return cliTailscale{run: func(ctx context.Context, args ...string) ([]byte, error) {
		out, err := exec.CommandContext(ctx, "tailscale", args...).Output()
		if err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) && len(ee.Stderr) > 0 {
				return out, fmt.Errorf("%w: %s", err, strings.TrimSpace(string(ee.Stderr)))
			}
		}
		return out, err
	}}
}

// Up joins the tailnet with the bundle's auth key. `tailscale up` resets
// any non-default flag that isn't repeated on the invocation, so we first
// capture the Edge's current preferences and re-pass the common flags
// (codex round-1 #3). Capture is best-effort: on failure we warn and
// proceed with just the auth key, which works on a fresh Edge and only
// risks the "requires mentioning all non-default flags" error on an Edge
// that already had custom Tailscale config.
//
// The auth key is handed to tailscale via a private file (--auth-key=file:),
// never on the command line: --authkey=<key> in argv is world-visible
// through /proc/<pid>/cmdline and `ps` for the lifetime of the command, so
// any unprivileged user on the host could capture and replay it (codex
// round 8 #1).
//
// Preserved flags: --ssh, --advertise-exit-node, --advertise-routes,
// --advertise-tags, --operator, --accept-routes, --accept-dns. Other custom
// flags may need to be re-set manually after bootstrap.
func (c cliTailscale) Up(ctx context.Context, authKey, hostname string) error {
	flags, err := captureExistingTailscaleFlags(ctx, c.run)
	if err != nil {
		slog.Warn("federation bootstrap: could not capture existing tailscale flags; bootstrap may fail if this Edge has non-default tailscale config",
			"error", err)
		flags = nil
	}
	keyPath, cleanup, err := writeAuthKeyFile(authKey)
	if err != nil {
		return fmt.Errorf("tailscale up: %w", err)
	}
	defer cleanup()
	// --force-reauth makes the bundle's auth key actually re-authenticate
	// this node into the bundle's tailnet even if it was already logged into
	// a different tailnet (BYO Tailscale). Federating intentionally leaves
	// the prior tailnet (codex round 6).
	args := []string{"up", "--auth-key=file:" + keyPath, "--force-reauth"}
	if hostname != "" {
		args = append(args, "--hostname="+hostname)
	}
	args = append(args, flags...)
	if _, err := c.run(ctx, args...); err != nil {
		return fmt.Errorf("tailscale up: %w", err)
	}
	return nil
}

// writeAuthKeyFile writes the auth key to a private (0600) temp file so it
// can be handed to `tailscale up --auth-key=file:<path>` instead of on the
// command line. Threat model: the only thing exposed in argv is the file
// PATH; the key bytes live in a 0600 file readable solely by this process's
// owner (and root), and the file is removed the instant `up` returns. This
// is materially better than --authkey=<key>, which exposes the secret to
// every user on the host via /proc/<pid>/cmdline and `ps`. Tailscale's
// --auth-key supports the "file:" scheme exactly for this (verified against
// the deployment target's `tailscale up --help`, v1.96.5).
func writeAuthKeyFile(key string) (path string, cleanup func(), err error) {
	noop := func() {}
	f, err := os.CreateTemp("", "vaporrmm-tsauth-*.key")
	if err != nil {
		return "", noop, fmt.Errorf("create auth key file: %w", err)
	}
	path = f.Name()
	cleanup = func() { _ = os.Remove(path) }
	// CreateTemp is already 0600 on Unix; set it explicitly so the guarantee
	// is independent of platform defaults.
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		cleanup()
		return "", noop, fmt.Errorf("chmod auth key file: %w", err)
	}
	if _, err := f.WriteString(key); err != nil {
		_ = f.Close()
		cleanup()
		return "", noop, fmt.Errorf("write auth key file: %w", err)
	}
	if err := f.Close(); err != nil {
		cleanup()
		return "", noop, fmt.Errorf("close auth key file: %w", err)
	}
	return path, cleanup, nil
}

// Identity-poll schedule (codex round 8 #2). On a tailnet with device
// approval enabled, `tailscale up` consumes the single-use auth key
// immediately but Self.ID/IP only materialize once a Vantage admin approves
// the node. The poll budget sits inside the ~5-minute total bootstrap budget
// (handler detaches a 5-minute context, codex round 3).
const (
	defaultIdentityPollTimeout    = 4 * time.Minute
	defaultIdentityInitialBackoff = 2 * time.Second
	defaultIdentityMaxBackoff     = 30 * time.Second
)

// waitForTailnetIdentity polls SelfIdentity until the node has BOTH an ID and
// an IP, or the timeout elapses. Aborting on the first empty read (codex
// round 6) stranded operators whose tailnet requires device approval: the
// auth key is already spent, the enrollment token unused, and the empty
// interval (waiting for the admin to approve) is exactly when identity is
// not yet available. Bounded polling lets bootstrap proceed automatically as
// soon as approval lands (codex round 8 #2).
//
// A hard SelfIdentity error is returned immediately (no retry — it is not a
// "pending" signal). The loop honors both ctx cancellation (server shutdown)
// and its own deadline; whichever fires first wins.
func waitForTailnetIdentity(ctx context.Context, ts tailscaleJoiner, timeout, initialBackoff, maxBackoff time.Duration) (id, ip string, err error) {
	deadline := time.Now().Add(timeout)
	backoff := initialBackoff
	for {
		id, ip, err = ts.SelfIdentity(ctx)
		if err != nil {
			return "", "", fmt.Errorf("%w: read tailnet identity: %w", ErrTailscaleJoinFailed, err)
		}
		if id != "" && ip != "" {
			return id, ip, nil
		}
		// Empty identity — node likely pending approval. Stop if the next
		// backoff would overrun the deadline.
		if time.Now().Add(backoff).After(deadline) {
			return "", "", fmt.Errorf("%w: tailnet identity not available within %v (device approval pending? approve this Edge's node in the Vantage admin; if approval takes longer, re-issue the enrollment and retry)", ErrTailscaleJoinFailed, timeout)
		}
		slog.Info("federation bootstrap: tailnet identity not yet available, waiting (node may be pending device approval)",
			"backoff", backoff.String(), "id_empty", id == "", "ip_empty", ip == "")
		select {
		case <-ctx.Done():
			return "", "", ctx.Err()
		case <-time.After(backoff):
		}
		if backoff *= 2; backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func (c cliTailscale) SelfIdentity(ctx context.Context) (string, string, error) {
	out, err := c.run(ctx, "status", "--json")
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

// tailscalePrefs is the subset of `tailscale debug prefs` we map back to
// `tailscale up` flags.
type tailscalePrefs struct {
	RunSSH          bool     `json:"RunSSH"`    // --ssh
	RouteAll        bool     `json:"RouteAll"`  // --accept-routes
	CorpDNS         bool     `json:"CorpDNS"`   // --accept-dns (Tailscale default is TRUE)
	ShieldsUp       bool     `json:"ShieldsUp"` // --shields-up
	NoSNAT          bool     `json:"NoSNAT"`    // --snat-subnet-routes (INVERTED: flag = !NoSNAT)
	OperatorUser    string   `json:"OperatorUser"`
	AdvertiseRoutes []string `json:"AdvertiseRoutes"`
	AdvertiseTags   []string `json:"AdvertiseTags"` // --advertise-tags (ACL tags)
}

// captureExistingTailscaleFlags reads the Edge's current Tailscale prefs
// (`tailscale debug prefs` dumps the prefs struct) and maps them to the
// `up` flags that must be repeated to avoid being stripped.
func captureExistingTailscaleFlags(ctx context.Context, run func(ctx context.Context, args ...string) ([]byte, error)) ([]string, error) {
	out, err := run(ctx, "debug", "prefs")
	if err != nil {
		return nil, fmt.Errorf("tailscale debug prefs: %w", err)
	}
	var p tailscalePrefs
	if err := json.Unmarshal(out, &p); err != nil {
		return nil, fmt.Errorf("parse tailscale prefs: %w", err)
	}
	return flagsFromPrefs(p), nil
}

// flagsFromPrefs maps captured prefs to `tailscale up` flags. Boolean flags
// are emitted EXPLICITLY (--flag=true/false), never by omission: several
// Tailscale bool prefs default to true (notably --accept-dns), so omitting
// the flag when the recorded value is false would silently flip the Edge
// back to the default on re-join (codex round-2 #1). String/slice/presence
// flags (--operator, --advertise-routes, --advertise-exit-node,
// --advertise-tags) keep emit-when-set semantics.
//
// Adding a Tailscale preference: add the field to tailscalePrefs (JSON name
// per tailscale ipn.Prefs), emit it here, and add it to the matching forcing
// test — which fails CI if a struct field isn't emitted, closing the
// recurring "missed preference" class:
//   - boolean prefs → TestFlagsFromPrefs_AllBooleanPreferencesEmittedExplicitly
//     (round 7): asserts both =true and =false are emitted.
//   - string/slice prefs → TestFlagsFromPrefs_AllNonBooleanPreferencesEmitted
//     (round 8): asserts the flag is emitted when the pref is set.
//
// Deliberately NOT replayed, to avoid breaking `tailscale up` for real
// operators (worse than a reset preference):
//   - --exit-node-allow-lan-access: only valid with --exit-node (which we
//     don't capture); Tailscale rejects it standalone.
//   - --netfilter-mode: an enum, not boolean; mis-mapping risks connectivity.
//   - --auto-update: a nested AutoUpdatePrefs struct, version-variant.
//   - --stateful-filtering: a newer flag; emitting it unconditionally would
//     "unknown flag" on older tailscale binaries and abort bootstrap.
//
// Only stable, independent boolean flags are emitted unconditionally.
func flagsFromPrefs(p tailscalePrefs) []string {
	flags := []string{
		fmt.Sprintf("--ssh=%t", p.RunSSH),
		fmt.Sprintf("--accept-routes=%t", p.RouteAll),
		fmt.Sprintf("--accept-dns=%t", p.CorpDNS),
		fmt.Sprintf("--shields-up=%t", p.ShieldsUp),
		// Inverted: the flag enables SNAT; the pref records its absence.
		fmt.Sprintf("--snat-subnet-routes=%t", !p.NoSNAT),
	}
	if p.OperatorUser != "" {
		flags = append(flags, "--operator="+p.OperatorUser)
	}
	// ACL tags decide what this node may reach; dropping them on re-auth
	// silently changes the Edge's permissions (codex round 8 #3).
	if len(p.AdvertiseTags) > 0 {
		flags = append(flags, "--advertise-tags="+strings.Join(p.AdvertiseTags, ","))
	}
	// Advertising as an exit node is sugar for advertising the default
	// routes; split them out so we re-pass --advertise-exit-node plus any
	// genuine subnet routes.
	var subnet []string
	exitNode := false
	for _, r := range p.AdvertiseRoutes {
		if r == "0.0.0.0/0" || r == "::/0" {
			exitNode = true
			continue
		}
		subnet = append(subnet, r)
	}
	if exitNode {
		flags = append(flags, "--advertise-exit-node")
	}
	if len(subnet) > 0 {
		flags = append(flags, "--advertise-routes="+strings.Join(subnet, ","))
	}
	return flags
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
	// startLoop starts the federation poll loop after a successful pair,
	// with the poll interval Vantage assigned at registration. tenantID
	// scopes federated dispatch + tag sync to the paired tenant (codex
	// review of PR #26 round 4 #3).
	startLoop func(client *Client, interval time.Duration, tenantID string)
	// Identity-poll schedule; zero values fall back to the package defaults
	// (production). Tests inject tiny values to keep polling fast.
	identityPollTimeout    time.Duration
	identityInitialBackoff time.Duration
	identityMaxBackoff     time.Duration
}

// Bootstrap is the production entry point: consume the enrollment bundle,
// join the tailnet, register with Vantage, persist the token, and start
// the poll loop. edgeVersion is the semver reported to Vantage (#22 Q6).
func Bootstrap(ctx context.Context, b EnrollmentBundle, edgeVersion string) error {
	return bootstrapWith(ctx, b, bootstrapDeps{
		ts:          newCLITailscale(),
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
		startLoop: func(client *Client, interval time.Duration, tenantID string) {
			startRuntime(client, interval, tenantID)
		},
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
		return fmt.Errorf("%w: %w", ErrBundleValidation, err)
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
		return fmt.Errorf("%w (no compensation needed; not yet registered): %w", ErrTailscaleJoinFailed, err)
	}
	// `tailscale status` can return an empty Self.ID / no IP for a while when
	// the node is pending device approval. The auth key is already consumed,
	// so aborting now would strand the operator; poll until identity
	// materializes or the budget elapses (codex round 8 #2, was round-6
	// immediate abort).
	timeout, initialBackoff, maxBackoff := d.identityPollTimeout, d.identityInitialBackoff, d.identityMaxBackoff
	if timeout <= 0 {
		timeout = defaultIdentityPollTimeout
	}
	if initialBackoff <= 0 {
		initialBackoff = defaultIdentityInitialBackoff
	}
	if maxBackoff <= 0 {
		maxBackoff = defaultIdentityMaxBackoff
	}
	identity, ip, err := waitForTailnetIdentity(ctx, d.ts, timeout, initialBackoff, maxBackoff)
	if err != nil {
		// Joined the tailnet but identity never became available (hard error,
		// timeout, or shutdown). Loud — the operator may need to approve the
		// node or inspect it manually.
		slog.Error("federation bootstrap: tailnet identity unavailable after join; registration aborted",
			"error", err,
			"remediation", "if the node is pending approval, approve it in the Vantage admin and it will register automatically; otherwise check `tailscale status`")
		return err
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
			// issued the token; the Edge could not persist it. Log a
			// REDACTED identifier — never the plaintext, which a log reader
			// could replay as Edge bearer auth (codex round-3 #1). The
			// token_prefix aids visual scanning and token_hash gives a
			// stable cross-reference; neither is usable as a credential.
			sum := sha256.Sum256([]byte(tpe.NewToken))
			prefix := tpe.NewToken
			if len(prefix) > 8 {
				prefix = prefix[:8]
			}
			slog.Error("federation bootstrap: edge token issued but could NOT be persisted; manual recovery may be needed",
				"token_prefix", prefix,
				"token_hash", hex.EncodeToString(sum[:])[:16],
				"expires_at", tpe.ExpiresAt,
				"remediation", "revoke and reissue the enrollment at Vantage; the floating token is intentionally redacted and unrecoverable from logs",
				"error", tpe.Err)
			// The token file may be on disk (e.g. parent-dir fsync failed
			// AFTER the rename) even though Set errored. Best-effort Clear so
			// the already-paired guard (round 6) doesn't block a re-pair
			// (codex round 6). config/JWT aren't written this early, but
			// remove them defensively.
			if clearErr := d.tokenStore.Clear(); clearErr != nil {
				slog.Error("federation bootstrap: token persist failed AND cleanup failed; manual cleanup may be required",
					"clear_error", clearErr,
					"remediation", "remove /etc/vaporrmm/federation_token.json before retrying")
			}
			_ = os.Remove(d.configPath)
			_ = os.Remove(d.jwtKeyPath)
			return fmt.Errorf("federation bootstrap: token persist failed after registration: %w", err)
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
		// Honor the poll interval Vantage assigned at registration (#22 Q1
		// allows a per-Edge cadence); 0/unset falls back to the default via
		// NewRuntime (codex round-5 #1).
		d.startLoop(client, time.Duration(resp.PollIntervalSeconds)*time.Second, b.TenantID)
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
