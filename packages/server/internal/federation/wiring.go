package federation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"vaporrmm/server/internal/events"
)

// DefaultConfigPath holds the non-secret federation config (Vantage URL,
// tenant id) on Linux. The bearer token (encrypted) and JWT public key
// live in separate files.
const DefaultConfigPath = "/etc/vaporrmm/federation.json"

// TokenStorePath / ConfigPath resolve the on-disk locations, honouring
// env overrides so tests and non-standard deployments can relocate them.
func TokenStorePath() string {
	if p := os.Getenv("FEDERATION_TOKEN_PATH"); p != "" {
		return p
	}
	return DefaultTokenStorePath
}

func ConfigPath() string {
	if p := os.Getenv("FEDERATION_CONFIG_PATH"); p != "" {
		return p
	}
	return DefaultConfigPath
}

// FederationConfig is the non-secret federation configuration persisted
// at ConfigPath(). Stored as JSON (not env-style) for consistency with
// the token envelope and to reuse the atomic writer.
type FederationConfig struct {
	VantageURL string `json:"vantage_url"`
	TenantID   string `json:"tenant_id"`
}

// LoadConfig reads the federation config. Returns ErrNoToken-style
// behaviour via a wrapped os.ErrNotExist the caller can test with
// errors.Is(err, os.ErrNotExist).
func LoadConfig(path string) (FederationConfig, error) {
	var c FederationConfig
	blob, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(blob, &c); err != nil {
		return c, fmt.Errorf("federation config: corrupt: %w", err)
	}
	return c, nil
}

// SaveConfig atomically persists the federation config (no secrets).
func SaveConfig(path string, c FederationConfig) error {
	blob, err := json.Marshal(c)
	if err != nil {
		return fmt.Errorf("federation config: marshal: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("federation config: mkdir: %w", err)
	}
	return atomicWriteFile(path, blob)
}

// ---- events-backed collaborators (production wiring) ----

type eventsChainHead struct{}

func (eventsChainHead) LatestChainHead() (int64, string, error) { return events.LatestChainHead() }

type eventsCheckpoint struct{}

func (eventsCheckpoint) RecordVantageChainCheckpoint(seq int64, sig, during string) error {
	return events.RecordVantageChainCheckpoint(seq, sig, during)
}

// NewProductionClient wires a Client to the real audit-chain-backed
// providers and the given token store.
func NewProductionClient(vantageURL, edgeVersion string, ts TokenStore) *Client {
	return NewClient(Config{
		VantageURL:  vantageURL,
		EdgeVersion: edgeVersion,
		TokenStore:  ts,
		ChainHead:   eventsChainHead{},
		Checkpoint:  eventsCheckpoint{},
	})
}

// ---- process-wide runtime lifecycle ----

var (
	fedMu      sync.Mutex
	fedRuntime *Runtime
)

// startRuntime installs and starts a runtime as the process singleton,
// replacing (and stopping) any existing one. Used by MaybeStart at boot
// and by Bootstrap after a successful pair.
func startRuntime(client *Client, interval time.Duration, tenantID string) *Runtime {
	rt := NewRuntime(client, interval)
	rt.SetTenantID(tenantID)
	rt.SetCommandStore(NewDBCommandStore(tenantID))
	fedMu.Lock()
	defer fedMu.Unlock()
	// Hold fedMu across the whole sequence and publish fedRuntime only AFTER
	// Start. Otherwise a concurrent Stop() could observe the new runtime
	// before it's started (running=false), no-op against it, and let this
	// Start() leak the poll goroutine (codex round 3). Start() only launches
	// a goroutine (non-blocking), so holding the lock here is cheap; the
	// only blocking step is old.Stop(), whose poll goroutine never touches
	// fedMu, so no deadlock. (Lock ordering: handler bootstrapMu → fedMu;
	// nothing acquires fedMu then bootstrapMu, so no deadlock there either.)
	if fedRuntime != nil {
		fedRuntime.Stop()
	}
	rt.Start(context.Background())
	fedRuntime = rt
	return rt
}

// MaybeStart starts the federation poll loop if this Edge is paired (a
// token is persisted) and its config is complete. Otherwise the Edge
// operates standalone — the existing behaviour is unchanged. Call once at
// startup. edgeVersion is the semver reported to Vantage (#22 Q6).
func MaybeStart(edgeVersion string) {
	ts := NewFileTokenStore(TokenStorePath())
	if _, _, err := ts.Get(); err != nil {
		if errors.Is(err, ErrNoToken) {
			slog.Info("federation: not paired; Edge operating standalone")
		} else {
			slog.Warn("federation: token present but unreadable; operating standalone (re-pair to fix)", "error", err)
		}
		return
	}
	cfg, err := LoadConfig(ConfigPath())
	if err != nil || cfg.VantageURL == "" {
		slog.Warn("federation: token present but config missing/incomplete; cannot start poll loop (re-pair to fix)", "error", err)
		return
	}
	client := NewProductionClient(cfg.VantageURL, edgeVersion, ts)
	// cfg.TenantID is the paired tenant. F4b scopes federated command
	// dispatch + tag sync to this tenant (codex review of PR #26 round 4
	// #3); a missing/empty tenant_id from a legacy config implies the
	// pre-multi-tenant default tenant. Operators with a multi-tenant Edge
	// MUST re-pair on F4b so the config has a real tenant_id; the system
	// logs a warning so this is visible.
	tenantID := cfg.TenantID
	if tenantID == "" {
		slog.Warn("federation: paired config has no tenant_id; falling back to 'default' (re-pair to scope cross-tenant dispatch)")
		tenantID = "default"
	}
	startRuntime(client, 0, tenantID)
	slog.Info("federation: paired; poll loop started", "vantage_url", cfg.VantageURL, "tenant_id", tenantID)
}

// Stop halts the process-wide federation runtime (called on shutdown).
func Stop() {
	fedMu.Lock()
	defer fedMu.Unlock()
	if fedRuntime != nil {
		fedRuntime.Stop()
		fedRuntime = nil
	}
}

// currentRuntime returns the process singleton (may be nil).
func currentRuntime() *Runtime {
	fedMu.Lock()
	defer fedMu.Unlock()
	return fedRuntime
}

// Federation status values surfaced to the operator (codex round-5 #3).
const (
	StatusUnpaired               = "unpaired"
	StatusActive                 = "active"
	StatusDisconnected           = "disconnected"             // transient: Vantage unreachable
	StatusManualRecoveryRequired = "manual_recovery_required" // terminal until re-pair
)

// StatusSnapshot is the federation state rendered by the settings page
// (#22 / F3 commit 7). It carries no secrets.
type StatusSnapshot struct {
	Status         string    `json:"status"`
	Paired         bool      `json:"paired"`
	VantageURL     string    `json:"vantage_url"`
	TenantID       string    `json:"tenant_id"`
	Connected      bool      `json:"connected"`
	LastSync       time.Time `json:"last_sync"`
	LastError      string    `json:"last_error"`
	LastErrorAt    time.Time `json:"last_error_at"`
	TokenExpiresAt time.Time `json:"token_expires_at"`
}

// CurrentStatus gathers federation state from the token store, config,
// and the running runtime. Used by the status endpoint and settings page.
func CurrentStatus() StatusSnapshot {
	var s StatusSnapshot
	ts := NewFileTokenStore(TokenStorePath())
	if _, exp, err := ts.Get(); err == nil {
		s.Paired = true
		s.TokenExpiresAt = exp
	}
	if cfg, err := LoadConfig(ConfigPath()); err == nil {
		s.VantageURL = cfg.VantageURL
		s.TenantID = cfg.TenantID
	}
	rt := currentRuntime()
	if rt != nil {
		s.Connected = rt.IsConnected()
		s.LastSync = rt.LastSuccessfulSync()
		if err, at := rt.LastError(); err != nil {
			s.LastError = err.Error()
			s.LastErrorAt = at
		}
	}
	s.Status = StatusUnpaired
	if s.Paired {
		switch {
		case rt != nil && rt.RecoveryRequired():
			s.Status = StatusManualRecoveryRequired
		case s.Connected:
			s.Status = StatusActive
		default:
			s.Status = StatusDisconnected
		}
	}
	return s
}
