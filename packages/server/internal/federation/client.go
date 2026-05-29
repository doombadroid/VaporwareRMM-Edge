// Package federation is the Edge-side client for VaporwareRMM Vantage
// (federation v1, design lock VaporwareRMM-Edge#22, phase F3).
//
// It lets a standalone Edge become a federated Edge: consume an
// operator-delivered enrollment bundle, register with Vantage, poll for
// operator commands, push events out-of-band, and rotate its bearer
// token. The package ships the protocol layer only — F4 wires command
// delivery to endpoints, F5 consumes drill-through SSO, F6 unpairs.
//
// The contracts implemented here mirror the Vantage server byte-for-byte
// (Vantage handlers/edge_federation.go, locked in F2 / PR #1). When the
// two disagree, Vantage is authoritative.
//
// Single-process assumption: Edge is intentionally single-node (#22 Q10
// multi-node is Vantage-only). TokenStore, ChainHeadProvider and
// CheckpointRecorder are interfaces so the runtime can inject the real
// DB/file-backed implementations and tests can inject in-memory fakes.
package federation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// DefaultEdgeVersion is the semver the client reports to Vantage (#22 Q6)
// when the caller does not supply one. Overridden at construction by the
// real build version.
const DefaultEdgeVersion = "0.1.0"

// ---- Wire types (match Vantage handlers/edge_federation.go) ----

// ChainHead is the (seq, signature) pair attesting an audit hash chain's
// latest entry. Exchanged on every poll/events request (#22 Q9).
type ChainHead struct {
	Seq       int64  `json:"seq"`
	Signature string `json:"signature"`
}

// EnrollmentBundle is the operator-delivered bootstrap payload (#22 Q3).
// Delivered out-of-band to the Edge install; consumed exactly once.
type EnrollmentBundle struct {
	EnrollmentToken     string `json:"enrollment_token"`
	TailscaleAuthKey    string `json:"tailscale_auth_key"`
	VantageJWTPublicKey string `json:"vantage_jwt_public_key"`
	VantageURL          string `json:"vantage_url"`
	ExpiresAt           int64  `json:"expires_at"`
	TenantID            string `json:"tenant_id"`
	Notes               string `json:"notes"`
}

// RegisterRequest is the POST /api/edge/register body. tailnet_identity
// and tailnet_ip are only known after the bundle's Tailscale auth key
// joins the tailnet, so bootstrap (F3 commit 5) fills them — the bundle
// alone is insufficient to build this.
type RegisterRequest struct {
	EnrollmentToken string `json:"enrollment_token"`
	EdgeVersion     string `json:"edge_version"`
	EdgeHostname    string `json:"edge_hostname"`
	TailnetIdentity string `json:"tailnet_identity"`
	TailnetIP       string `json:"tailnet_ip"`
}

// RegisterResponse is the 200 body from /api/edge/register.
type RegisterResponse struct {
	EdgeID              string `json:"edge_id"`
	EdgeToken           string `json:"edge_token"`
	TokenExpiresAt      int64  `json:"token_expires_at"`
	PollIntervalSeconds int    `json:"poll_interval_seconds"`
}

// PollRequest is the POST /api/edge/poll body.
//
// SupportsCancelSignal is the F4b capability advertisement
// (VaporwareRMM-Vantage#3): set to true on every poll so Vantage allows
// the wider Decision 6 cancel window (delivered_to_edge → cancelled).
// A non-F4b Edge would decode to false at Vantage and stay on
// queued-only cancellation. This Edge IS F4b, so the client sets it
// unconditionally.
type PollRequest struct {
	EdgeVersion          string    `json:"edge_version"`
	AuditChainHead       ChainHead `json:"audit_chain_head"`
	SupportsCancelSignal bool      `json:"supports_cancel_signal"`
}

// Command is one command Vantage hands the Edge in a poll response. F4b
// adds the parsed shape; F3 left this as a raw byte slice for the dispatch
// layer to interpret. correlation_id is the cross-side idempotency anchor
// (Decision 4); target_endpoint_id names the device row that runs it;
// command_type is restricted to "restart_service" in F4b (Decision 3).
// command_params is type-checked at the dispatch layer per command_type.
type Command struct {
	CorrelationID    string          `json:"correlation_id"`
	TargetEndpointID string          `json:"target_endpoint_id"`
	CommandType      string          `json:"command_type"`
	CommandParams    json.RawMessage `json:"command_params"`
}

// AllowedCommandTypes is the F4b command-type allowlist (Decision 3).
// Vantage's command_queue CHECK constraint enforces the same set; the
// client also enforces it as a protocol violation so a future expansion
// does not silently let an unrecognised type reach the dispatch layer.
var AllowedCommandTypes = map[string]bool{
	"restart_service": true,
}

// PollResponse is the 200 body from /api/edge/poll.
//
// NewEdgeToken arrives as JSON null when no rotation is due; null
// decodes to "" in a Go string, so callers test NewEdgeToken != "".
// NewTokenExpiresAt is omitted entirely unless rotating, decoding to 0.
//
// F4b additions:
//   - Commands: parsed []Command; each entry's correlation_id,
//     target_endpoint_id, command_type, and command_params are
//     validated as ErrProtocolViolation if empty / unknown.
//   - CancelledCorrelationIDs: F4b cancel-signal restoration. Edge drops
//     local 'received' rows whose correlation_id appears here BEFORE
//     dispatch (Decision 6).
//   - CancelSignalComplete: *bool so a missing field decodes to nil
//     (codex review of PR #26 round 2 #5). nil = protocol violation —
//     a stale or version-skewed Vantage might omit the flag and the
//     Edge would otherwise mis-interpret missing-as-false vs missing-
//     as-true; Poll() rejects nil explicitly.
type PollResponse struct {
	VantageVersion          string    `json:"vantage_version"`
	AuditChainHead          ChainHead `json:"audit_chain_head"`
	Commands                []Command `json:"commands"`
	CancelledCorrelationIDs []string  `json:"cancelled_correlation_ids"`
	CancelSignalComplete    *bool     `json:"cancel_signal_complete"`
	NewEdgeToken            string    `json:"new_edge_token"`
	NewTokenExpiresAt       int64     `json:"new_token_expires_at"`
	NextPollAfterSeconds    int       `json:"next_poll_after_seconds"`
	MinRequiredEdgeVersion  string    `json:"min_required_edge_version"`
}

// ---- Ack + tag sync wire types ----

// AckCommandsRequest is the POST /api/edge/commands/ack body. Idempotent:
// re-acking an already-delivered command is a benign no-op at Vantage
// (Decision 2). The Edge sends both newly-persisted and re-delivered
// correlation_ids in every batch; Vantage de-dupes via the
// command_queue.state predicate.
type AckCommandsRequest struct {
	AckedCorrelationIDs []string `json:"acked_correlation_ids"`
}

// AckCommandsResponse is the 200 body of /api/edge/commands/ack.
type AckCommandsResponse struct {
	Acked int `json:"acked"`
}

// TagSync is one entry in the F4b tag-sync payload (Decision 7). Vantage
// uses Edge-mirrored tag membership to expand operator tag-targets into
// explicit endpoint_ids at enqueue time.
type TagSync struct {
	Name        string   `json:"name"`
	EndpointIDs []string `json:"endpoint_ids"`
}

// SyncTagsRequest is the POST /api/edge/tags/sync body. Wipe-and-replace
// semantics — Vantage drops every prior membership row for this Edge and
// installs the supplied set in one tx.
type SyncTagsRequest struct {
	Tags []TagSync `json:"tags"`
}

// SyncTagsResponse is the 200 body of /api/edge/tags/sync.
type SyncTagsResponse struct {
	SyncedTags        int `json:"synced_tags"`
	SyncedMemberships int `json:"synced_memberships"`
}

// Command lifecycle event types (F4a allowlist + F4b additions). Edge sends
// these via PushEvents; Vantage's /api/edge/events handler routes them into
// the command_queue state machine.
const (
	EventCommandDeliveredToEndpoint = "command.delivered_to_endpoint"
	EventCommandExecuting           = "command.executing"
	EventCommandResult              = "command.result"
)

// Command result statuses for EventCommandResult payloads.
const (
	CommandResultSucceeded = "succeeded"
	CommandResultFailed    = "failed"
	CommandResultCancelled = "cancelled"
)

// Event is one out-of-band event pushed to /api/edge/events. Accepted
// types (F2 allowlist): heartbeat, alert, command_result,
// inventory_summary.
type Event struct {
	CorrelationID string          `json:"correlation_id"`
	Type          string          `json:"type"`
	OccurredAt    int64           `json:"occurred_at"`
	Payload       json.RawMessage `json:"payload"`
}

// EventsRequest is the POST /api/edge/events body. Vantage caps a batch
// at MaxEventsPerBatch; over that it returns 400.
type EventsRequest struct {
	Events         []Event   `json:"events"`
	AuditChainHead ChainHead `json:"audit_chain_head"`
}

// RejectedEvent is one entry in the events response rejected list.
type RejectedEvent struct {
	CorrelationID string `json:"correlation_id"`
	Reason        string `json:"reason"`
}

// EventsResponse is the 200 body from /api/edge/events.
type EventsResponse struct {
	Accepted int             `json:"accepted"`
	Rejected []RejectedEvent `json:"rejected"`
}

// MaxEventsPerBatch mirrors Vantage's server-side cap. The client does
// not pre-reject oversized batches — Vantage owns the limit and returns
// 400, which the client surfaces — but callers can use this to chunk.
const MaxEventsPerBatch = 100

// ---- Collaborator interfaces ----

// TokenStore abstracts bearer-token persistence. Set MUST be atomic
// (rename-after-fsync or DB transaction): the F2 rotation contract
// requires the new token to be durable before any subsequent request.
type TokenStore interface {
	Get() (token string, expiresAt time.Time, err error)
	Set(token string, expiresAt time.Time) error
	Clear() error
}

// ChainHeadProvider reads Edge's current audit chain head for inclusion
// in poll/events requests.
type ChainHeadProvider interface {
	LatestChainHead() (seq int64, signature string, err error)
}

// CheckpointRecorder stores Vantage's chain head as reported in poll
// responses (cross-attestation, #22 Q9). Append-only.
type CheckpointRecorder interface {
	RecordVantageChainCheckpoint(seq int64, signature, recordedDuring string) error
}

// CommandStore abstracts the Edge-side commands table (migration 054).
// The federation runtime uses it to persist commands received in poll
// responses (Decision 2 persist-then-ack) and to drive subsequent
// lifecycle transitions (dispatch, cancel signal, agent result).
//
// Returning the subset of correlation_ids that were NEWLY inserted lets
// the runtime distinguish first-delivery from Vantage re-delivery. Both
// classes still need to be acked (ack is idempotent at Vantage), but
// only newly-persisted commands proceed to dispatch.
type CommandStore interface {
	// PersistReceived idempotently inserts each command in state 'received'
	// via INSERT ... ON CONFLICT (correlation_id) DO NOTHING and returns the
	// correlation_ids that the INSERT actually wrote (i.e., were not
	// previously present). Order matches the input slice (filtered).
	PersistReceived(ctx context.Context, cmds []Command) (newCorrelationIDs []string, err error)

	// MarkAcked stamps acked_at on the supplied correlation_ids after a
	// successful /api/edge/commands/ack. PickReceived gates on acked_at IS
	// NOT NULL — an unacked row stays out of dispatch so a Vantage-side
	// cancellation that arrives during an ack-outage cannot race a
	// dispatcher tick (codex review of PR #26 round 4 #2).
	MarkAcked(ctx context.Context, correlationIDs []string, ackedAt int64) error

	// PickReceived returns up to limit commands currently in state 'received'
	// that the dispatcher should hand to the agent. The rows are NOT
	// transitioned here — MarkDeliveredToEndpoint does that under CAS. The
	// dispatcher reads command_params + target_endpoint_id to build the
	// agent-side payload.
	PickReceived(ctx context.Context, limit int) ([]ReceivedCommand, error)

	// PickInFlight returns commands currently in state 'delivered_to_endpoint'
	// whose result is being awaited. delivered_to_endpoint_at is exposed so
	// the dispatcher can apply the agent_unreachable timeout consistently
	// across restarts.
	PickInFlight(ctx context.Context, limit int) ([]InFlightCommand, error)

	// LookupDevice returns the OS class and hostname for the device named
	// by deviceID (target_endpoint_id at Vantage). exists=false means the
	// device row does not exist on this Edge — the dispatcher fails the
	// command with reason "endpoint_unknown" rather than holding it in
	// 'received' forever.
	LookupDevice(ctx context.Context, deviceID string) (osClass, hostname string, exists bool, err error)

	// QueueAgentCommand atomically (a) inserts a row into device_commands
	// so the next agent poll for deviceID picks it up AND (b) stores the
	// device_commands.id on the federation command row's agent_cmd_id
	// column. Persisting the handle keys the orphan recovery in
	// resumeInFlight (codex review of PR #26 round 2 #2): without it a
	// process crash between INSERT and the agent's terminal result would
	// leave the pending device_commands row in place and the agent on its
	// next poll would still run the restart even though the federation
	// command was marked failed(agent_unreachable).
	//
	// The agent-side transport is the existing pre-federation
	// device_commands table; F4b does NOT introduce a new agent RPC.
	QueueAgentCommand(ctx context.Context, correlationID, deviceID, cmdType, cmdBody string) (agentCmdID string, err error)

	// WaitAgentCommand polls device_commands by agentCmdID until status is
	// 'completed' or 'failed', or the deadline elapses. Returns the agent's
	// reported status + output. A deadline timeout returns ("", "", error)
	// — the dispatcher maps that to agent_unreachable.
	WaitAgentCommand(ctx context.Context, agentCmdID string, deadline time.Time) (status, output string, err error)

	// CancelAgentCommand transitions a 'pending' device_commands row to
	// 'failed' so a slow / offline agent that polls AFTER the dispatcher
	// timed out will not still pick up and run the command. CAS on
	// status='pending' is idempotent: if the agent already started the row
	// (status='completed'|'failed'), the no-op is the right outcome — the
	// row is already terminal.
	CancelAgentCommand(ctx context.Context, agentCmdID, reason string) error

	// GetAgentResult returns the current device_commands.status + output for
	// agentCmdID. exists=false means the row never existed (e.g. a stale
	// agent_cmd_id whose insert had been rolled back). Used by resumeInFlight
	// to detect commands the agent completed while the dispatcher was down
	// (codex review of PR #26 round 3 #4) so the federation row inherits the
	// real terminal result instead of being clobbered with agent_unreachable.
	GetAgentResult(ctx context.Context, agentCmdID string) (status, output string, exists bool, err error)

	// MarkDeliveredToEndpoint transitions commands.state 'received' →
	// 'delivered_to_endpoint' via CAS (RowsAffected==1 means we won),
	// stamping delivered_to_endpoint_at = now. Returns false on CAS miss
	// so the dispatcher can skip the rest of its per-row work without
	// surfacing it as an error.
	MarkDeliveredToEndpoint(ctx context.Context, correlationID string) (transitioned bool, err error)

	// MarkResult transitions any non-terminal state →
	// succeeded|failed|cancelled, setting result_status + result_message +
	// terminal_at. CAS-misses are benign (already terminal); the
	// transitioned bool tells the dispatcher whether to push the
	// command.result event.
	MarkResult(ctx context.Context, correlationID, status, message string) (transitioned bool, err error)

	// MarkCancelledIfReceived transitions state='received' → 'cancelled'
	// via CAS, returning transitioned=true on the winning UPDATE. The poll
	// handler calls this for every correlation_id in the response's
	// cancelled_correlation_ids list BEFORE dispatch — a command already
	// past 'received' (delivered_to_endpoint or beyond) was handed to the
	// agent and runs to completion (Decision 6 cancel-window cutoff).
	MarkCancelledIfReceived(ctx context.Context, correlationID, message string) (transitioned bool, err error)

	// RecordEmittedState updates last_emitted_state for a correlation_id
	// after the matching command.* event has been confirmed by Vantage's
	// /api/edge/events handler (HTTP 200). Pairs with PickStaleEmissions
	// for the outbox retry loop (codex review of PR #26 round 1 #4).
	RecordEmittedState(ctx context.Context, correlationID, state string) error

	// PickStaleEmissions returns rows whose local state has advanced past
	// last_emitted_state (i.e. an event was attempted while Vantage was
	// unreachable). The dispatcher tick re-emits the event for each so
	// Vantage's view of the command converges even after a transient
	// outage. state='received' is excluded — no event is sent at that
	// stage.
	PickStaleEmissions(ctx context.Context, limit int) ([]StaleEmission, error)
}

// ReceivedCommand is the dispatcher's view of a single state='received' row
// picked for delivery to the agent. The command_params are the raw bytes
// the dispatcher type-asserts per command_type.
type ReceivedCommand struct {
	CorrelationID    string
	TargetEndpointID string
	CommandType      string
	CommandParams    json.RawMessage
	ReceivedAt       int64
}

// InFlightCommand is the dispatcher's view of a state='delivered_to_endpoint'
// row whose agent result is still being awaited. The dispatcher uses
// DeliveredToEndpointAt to enforce the dispatch-to-result timeout across
// process restarts. AgentCmdID is the persisted device_commands handle —
// resumeInFlight cancels it before terminal-failing the row (codex review
// of PR #26 round 2 #2).
type InFlightCommand struct {
	CorrelationID         string
	TargetEndpointID      string
	CommandType           string
	CommandParams         json.RawMessage
	DeliveredToEndpointAt int64
	AgentCmdID            string
}

// StaleEmission is one row whose local state has advanced past
// last_emitted_state. The dispatcher re-emits the appropriate event for
// the current state; ResultStatus + ResultMessage are populated for
// terminal states so the retry carries the same payload the original
// emit would have. LastEmittedState lets the dispatcher detect a missing
// prerequisite event (e.g. terminal state but delivered_to_endpoint was
// never confirmed) so it can replay precursors in order — Vantage's
// state-machine CAS rejects out-of-order transitions and would otherwise
// strand the row permanently (codex review of PR #26 round 3 #1).
type StaleEmission struct {
	CorrelationID    string
	State            string
	LastEmittedState string
	ResultStatus     string
	ResultMessage    string
	// DeliveredToEndpointAt is 0 when the row never reached
	// delivered_to_endpoint locally (e.g. a pre-dispatch CAS-miss or a
	// QueueAgentCommand-time ErrEndpointDisappeared). The dispatcher uses
	// this to suppress the round-3 precursor replay when the device never
	// received work (codex review of PR #26 round 4 #4); synthesising
	// delivered_to_endpoint for a row whose dispatch failed before the
	// agent insert would lie to Vantage.
	DeliveredToEndpointAt int64
}

// ---- Sentinel errors ----
//
// Any new sentinel that federation.Bootstrap (or Register) can surface MUST
// also be added to handlers/federation.go's bootstrapErrStatus switch AND to
// TestBootstrapErrStatus_AllExportedSentinelsCovered's bootstrapSentinels
// list — the suite fails if a bootstrap-relevant sentinel is left mapped to
// the default 500 (codex round-4: ends the recurring missing-case finding).
// Poll/events-only sentinels (ErrTokenExpired, ErrTokenRotatedConcurrently)
// are exempt; they never reach bootstrap.

var (
	// ErrEnrollmentInvalid is returned by Register on 401 (enrollment
	// token unknown or expired).
	ErrEnrollmentInvalid = errors.New("federation: enrollment token invalid or expired")
	// ErrEnrollmentConsumed is returned by Register on 409.
	ErrEnrollmentConsumed = errors.New("federation: enrollment token already consumed")
	// ErrVersionTooOld is returned on 426. The concrete error is a
	// *VersionRefusedError carrying the server's version fields.
	ErrVersionTooOld = errors.New("federation: edge version below minimum required")
	// ErrTokenRotatedConcurrently is returned on 401 with response code
	// "token_concurrently_rotated": the presented token was superseded
	// server-side. The Edge must re-enroll.
	ErrTokenRotatedConcurrently = errors.New("federation: token rotated concurrently; re-enroll")
	// ErrTokenExpired is returned on a generic 401 (missing, expired, or
	// unknown bearer token) from poll/events.
	ErrTokenExpired = errors.New("federation: edge token missing, expired, or unknown")
	// ErrVantageUnreachable wraps any transport error (network, timeout,
	// connection refused). Drives the "operate standalone" logic (#22
	// Q7): a federated Edge keeps managing endpoints while Vantage is
	// down. The concrete error is an *UnreachableError.
	ErrVantageUnreachable = errors.New("federation: vantage unreachable")
	// ErrRateLimited is returned on 429. The concrete error is a
	// *RateLimitedError carrying Retry-After.
	ErrRateLimited = errors.New("federation: rate limited")
	// ErrBundleValidation wraps any enrollment-bundle structure failure
	// surfaced during bootstrap (the handler maps it to 400).
	ErrBundleValidation = errors.New("federation: enrollment bundle validation failed")
	// ErrTailscaleJoinFailed wraps a tailnet join / identity-read failure
	// during bootstrap (the handler maps it to 503 — retryable infra).
	ErrTailscaleJoinFailed = errors.New("federation: tailscale join failed")
	// ErrTokenPersistFailed wraps a failure to persist the issued Edge
	// token (the handler maps it to 500). *TokenPersistError matches it
	// via errors.Is.
	ErrTokenPersistFailed = errors.New("federation: token persist failed")
	// ErrProtocolViolation is returned when Vantage's response breaks the F2
	// contract — e.g. a 200 poll response with no audit_chain_head.
	ErrProtocolViolation = errors.New("federation: vantage protocol violation")
	// ErrEndpointDisappeared signals the target device row vanished between
	// LookupDevice and the QueueAgentCommand insert (codex review of PR #26
	// round 3 #2). The dispatcher maps it to dispatchFailureEndpointUnknown
	// so the operator sees the same terminal reason as a fresh
	// device-unknown lookup miss.
	ErrEndpointDisappeared = errors.New("federation: target endpoint disappeared during dispatch")
)

// VersionRefusedError carries Vantage's version-refusal detail (426).
type VersionRefusedError struct {
	RequiredMinVersion string
	CurrentVersion     string
}

func (e *VersionRefusedError) Error() string {
	return fmt.Sprintf("federation: edge version %s below required minimum %s",
		e.CurrentVersion, e.RequiredMinVersion)
}
func (e *VersionRefusedError) Is(target error) bool { return target == ErrVersionTooOld }

// RateLimitedError carries the Retry-After hint from a 429.
type RateLimitedError struct {
	RetryAfter time.Duration
}

func (e *RateLimitedError) Error() string {
	return fmt.Sprintf("federation: rate limited; retry after %s", e.RetryAfter)
}
func (e *RateLimitedError) Is(target error) bool { return target == ErrRateLimited }

// UnreachableError wraps the underlying transport failure.
type UnreachableError struct{ Err error }

func (e *UnreachableError) Error() string { return "federation: vantage unreachable: " + e.Err.Error() }
func (e *UnreachableError) Unwrap() error { return e.Err }
func (e *UnreachableError) Is(target error) bool {
	return target == ErrVantageUnreachable
}

// TokenPersistError is returned when a freshly issued/rotated token could
// not be saved to the TokenStore. The token is now "floating" — Vantage
// considers it live but the Edge could not persist it. NewToken is
// exposed (not embedded in Error()) so the caller can log it for manual
// operator recovery without it leaking into every err-printing log line.
type TokenPersistError struct {
	NewToken  string
	ExpiresAt int64
	Err       error
}

func (e *TokenPersistError) Error() string {
	return "federation: failed to persist edge token: " + e.Err.Error()
}
func (e *TokenPersistError) Unwrap() error        { return e.Err }
func (e *TokenPersistError) Is(target error) bool { return target == ErrTokenPersistFailed }

// ---- Client ----

// Client speaks the Edge→Vantage federation protocol. The bearer token
// is read from TokenStore on every authenticated call — the client never
// caches it in memory, so TokenStore is the single source of truth and
// rotation takes effect immediately.
type Client struct {
	vantageURL  string
	edgeVersion string
	httpClient  *http.Client
	tokenStore  TokenStore
	chainHead   ChainHeadProvider
	checkpoint  CheckpointRecorder
}

// Config configures a Client. VantageURL, TokenStore, ChainHead and
// Checkpoint are required for full operation; tests may supply fakes.
type Config struct {
	VantageURL  string
	EdgeVersion string
	HTTPClient  *http.Client
	TokenStore  TokenStore
	ChainHead   ChainHeadProvider
	Checkpoint  CheckpointRecorder
}

// NewClient builds a Client. A nil HTTPClient gets a default with a 30s
// timeout. A trailing slash on VantageURL is trimmed so path joins are
// clean.
func NewClient(cfg Config) *Client {
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	ev := cfg.EdgeVersion
	if ev == "" {
		ev = DefaultEdgeVersion
	}
	return &Client{
		vantageURL:  strings.TrimRight(cfg.VantageURL, "/"),
		edgeVersion: ev,
		httpClient:  hc,
		tokenStore:  cfg.TokenStore,
		chainHead:   cfg.ChainHead,
		checkpoint:  cfg.Checkpoint,
	}
}

// EdgeVersion returns the semver the client reports to Vantage.
func (c *Client) EdgeVersion() string { return c.edgeVersion }

// Register consumes an enrollment token and obtains a long-lived Edge
// bearer token, persisting it via TokenStore before returning. The
// caller (bootstrap) supplies tailnet_identity/tailnet_ip discovered
// after the tailnet join; EnrollmentToken comes from the bundle.
//
// On a successful 200 whose token cannot be persisted, Register returns a
// *TokenPersistError carrying the floating token so the operator can
// recover manually.
func (c *Client) Register(ctx context.Context, req RegisterRequest) (RegisterResponse, error) {
	if req.EdgeVersion == "" {
		req.EdgeVersion = c.edgeVersion
	}
	status, body, hdr, err := c.post(ctx, "/api/edge/register", "", req)
	if err != nil {
		return RegisterResponse{}, err
	}
	switch status {
	case http.StatusOK:
		var resp RegisterResponse
		if derr := json.Unmarshal(body, &resp); derr != nil {
			return RegisterResponse{}, fmt.Errorf("federation: register: decode response: %w", derr)
		}
		// Validate before persisting: a 200 with an empty edge_token would
		// persist "" (FileTokenStore accepts it), then every request omits
		// the Authorization header and 401s — with the enrollment token
		// already consumed, the operator is stuck (codex round 6).
		if resp.EdgeID == "" {
			return RegisterResponse{}, fmt.Errorf("%w: registration response missing edge_id", ErrProtocolViolation)
		}
		if resp.EdgeToken == "" {
			return RegisterResponse{}, fmt.Errorf("%w: registration response missing edge_token", ErrProtocolViolation)
		}
		if resp.TokenExpiresAt <= time.Now().Unix() {
			return RegisterResponse{}, fmt.Errorf("%w: registration response token already expired (expires_at=%d)", ErrProtocolViolation, resp.TokenExpiresAt)
		}
		if serr := c.tokenStore.Set(resp.EdgeToken, time.Unix(resp.TokenExpiresAt, 0)); serr != nil {
			return resp, &TokenPersistError{NewToken: resp.EdgeToken, ExpiresAt: resp.TokenExpiresAt, Err: serr}
		}
		return resp, nil
	case http.StatusUnauthorized:
		return RegisterResponse{}, ErrEnrollmentInvalid
	case http.StatusConflict:
		return RegisterResponse{}, ErrEnrollmentConsumed
	case http.StatusUpgradeRequired:
		return RegisterResponse{}, versionRefused(body)
	case http.StatusTooManyRequests:
		return RegisterResponse{}, &RateLimitedError{RetryAfter: retryAfter(hdr)}
	default:
		return RegisterResponse{}, unexpectedStatus("register", status, body)
	}
}

// Poll sends a poll request and returns Vantage's response. It reads the
// bearer token and the Edge chain head, and — on success — persists any
// rotated token (atomically, before returning) and records Vantage's
// chain head as a checkpoint. Token persistence happens before checkpoint
// recording so a checkpoint write failure never strands a rotated token.
func (c *Client) Poll(ctx context.Context) (PollResponse, error) {
	token, _, err := c.tokenStore.Get()
	if err != nil {
		return PollResponse{}, fmt.Errorf("federation: poll: read token: %w", err)
	}
	seq, sig, err := c.chainHead.LatestChainHead()
	if err != nil {
		return PollResponse{}, fmt.Errorf("federation: poll: read chain head: %w", err)
	}
	req := PollRequest{
		EdgeVersion:          c.edgeVersion,
		AuditChainHead:       ChainHead{Seq: seq, Signature: sig},
		SupportsCancelSignal: true,
	}
	status, body, hdr, err := c.post(ctx, "/api/edge/poll", token, req)
	if err != nil {
		return PollResponse{}, err
	}
	switch status {
	case http.StatusOK:
		var resp PollResponse
		if derr := json.Unmarshal(body, &resp); derr != nil {
			return PollResponse{}, fmt.Errorf("federation: poll: decode response: %w", derr)
		}
		// Validate Vantage's response against the F2 contract before acting
		// on it (codex round 7 sweep). vantage_version is required for
		// compatibility checks.
		if resp.VantageVersion == "" {
			return PollResponse{}, fmt.Errorf("%w: poll response missing vantage_version", ErrProtocolViolation)
		}
		// Vantage guarantees a non-empty chain head in every poll response
		// (F2 contract). A missing one is a protocol violation — version
		// skew or a Vantage bug — and accepting it silently would let
		// cross-attestation proceed without an anchor (codex round 5).
		if resp.AuditChainHead.Seq <= 0 || resp.AuditChainHead.Signature == "" {
			return PollResponse{}, fmt.Errorf("%w: poll response missing audit_chain_head", ErrProtocolViolation)
		}
		// A rotation must carry a future expiry, or we'd persist a token
		// that is already dead (codex round 7).
		if resp.NewEdgeToken != "" && resp.NewTokenExpiresAt <= time.Now().Unix() {
			return PollResponse{}, fmt.Errorf("%w: new_edge_token provided but new_token_expires_at (%d) is not in the future", ErrProtocolViolation, resp.NewTokenExpiresAt)
		}
		// F4b validation: each Command must carry non-empty correlation_id,
		// non-empty target_endpoint_id, a recognised command_type, and a
		// non-empty command_params payload (codex review of PR #26 round 2
		// #6 — an absent params field stays as nil json.RawMessage and the
		// Postgres JSONB NOT NULL insert would fail PersistReceived for the
		// whole batch without acking, redelivering the malformed batch
		// forever).
		for i, cmd := range resp.Commands {
			if cmd.CorrelationID == "" {
				return PollResponse{}, fmt.Errorf("%w: poll response commands[%d] missing correlation_id", ErrProtocolViolation, i)
			}
			if cmd.TargetEndpointID == "" {
				return PollResponse{}, fmt.Errorf("%w: poll response commands[%d] missing target_endpoint_id (correlation_id=%s)", ErrProtocolViolation, i, cmd.CorrelationID)
			}
			if !AllowedCommandTypes[cmd.CommandType] {
				return PollResponse{}, fmt.Errorf("%w: poll response commands[%d] unknown command_type %q (correlation_id=%s)", ErrProtocolViolation, i, cmd.CommandType, cmd.CorrelationID)
			}
			if len(cmd.CommandParams) == 0 {
				return PollResponse{}, fmt.Errorf("%w: poll response commands[%d] missing command_params (correlation_id=%s)", ErrProtocolViolation, i, cmd.CorrelationID)
			}
		}
		// F4b validation: cancelled_correlation_ids entries must be non-empty.
		// An empty string here would silently no-op at Edge while masking a
		// Vantage-side bug.
		for i, cid := range resp.CancelledCorrelationIDs {
			if cid == "" {
				return PollResponse{}, fmt.Errorf("%w: poll response cancelled_correlation_ids[%d] is empty", ErrProtocolViolation, i)
			}
		}
		// cancel_signal_complete MUST be present (codex round 2 #5). A
		// missing field decodes to nil; the runtime cannot distinguish
		// "Vantage doesn't know about cancel signals" from "Vantage said
		// degraded". Reject as protocol violation; Vantage version skew is
		// the operator's problem to resolve.
		if resp.CancelSignalComplete == nil {
			return PollResponse{}, fmt.Errorf("%w: poll response missing cancel_signal_complete", ErrProtocolViolation)
		}
		// Atomic-persist contract (F2): the old token is dead the
		// instant Vantage issued the new one. Persist before returning
		// so no subsequent request uses the stale token.
		if resp.NewEdgeToken != "" {
			if serr := c.tokenStore.Set(resp.NewEdgeToken, time.Unix(resp.NewTokenExpiresAt, 0)); serr != nil {
				return PollResponse{}, &TokenPersistError{
					NewToken: resp.NewEdgeToken, ExpiresAt: resp.NewTokenExpiresAt, Err: serr,
				}
			}
		}
		// Record Vantage's chain head (cross-attestation). Guaranteed
		// non-empty by the protocol-violation check above.
		if c.checkpoint != nil {
			if rerr := c.checkpoint.RecordVantageChainCheckpoint(
				resp.AuditChainHead.Seq, resp.AuditChainHead.Signature, "poll"); rerr != nil {
				return PollResponse{}, fmt.Errorf("federation: poll: record checkpoint: %w", rerr)
			}
		}
		return resp, nil
	case http.StatusUnauthorized:
		if parseAPIError(body).codeString() == "token_concurrently_rotated" {
			return PollResponse{}, ErrTokenRotatedConcurrently
		}
		return PollResponse{}, ErrTokenExpired
	case http.StatusUpgradeRequired:
		return PollResponse{}, versionRefused(body)
	case http.StatusTooManyRequests:
		return PollResponse{}, &RateLimitedError{RetryAfter: retryAfter(hdr)}
	default:
		return PollResponse{}, unexpectedStatus("poll", status, body)
	}
}

// AckCommands acks a batch of correlation_ids the Edge has persisted locally
// (F4b Decision 2 — persist-then-ack). Idempotent at Vantage: re-acking an
// already-delivered command is a benign no-op. The Edge sends every
// correlation_id from the poll's commands list (both newly persisted and
// re-delivered) in each batch.
//
// Returns the number Vantage marked as newly transitioned to
// delivered_to_edge (re-acks count zero). The runtime treats AckCommands as
// fire-and-recoverable: if it fails, the next poll re-delivers and re-acks.
func (c *Client) AckCommands(ctx context.Context, correlationIDs []string) (AckCommandsResponse, error) {
	token, _, err := c.tokenStore.Get()
	if err != nil {
		return AckCommandsResponse{}, fmt.Errorf("federation: ack commands: read token: %w", err)
	}
	req := AckCommandsRequest{AckedCorrelationIDs: correlationIDs}
	status, body, hdr, err := c.post(ctx, "/api/edge/commands/ack", token, req)
	if err != nil {
		return AckCommandsResponse{}, err
	}
	switch status {
	case http.StatusOK:
		var resp AckCommandsResponse
		if derr := json.Unmarshal(body, &resp); derr != nil {
			return AckCommandsResponse{}, fmt.Errorf("federation: ack commands: decode response: %w", derr)
		}
		if resp.Acked < 0 {
			return AckCommandsResponse{}, fmt.Errorf("%w: ack response acked is negative (%d)", ErrProtocolViolation, resp.Acked)
		}
		return resp, nil
	case http.StatusUnauthorized:
		if parseAPIError(body).codeString() == "token_concurrently_rotated" {
			return AckCommandsResponse{}, ErrTokenRotatedConcurrently
		}
		return AckCommandsResponse{}, ErrTokenExpired
	case http.StatusTooManyRequests:
		return AckCommandsResponse{}, &RateLimitedError{RetryAfter: retryAfter(hdr)}
	default:
		return AckCommandsResponse{}, unexpectedStatus("ack commands", status, body)
	}
}

// SyncTags pushes the Edge's current tag → endpoint_ids membership map to
// Vantage (F4b Decision 7). Wipe-and-replace semantics at Vantage: prior
// memberships for this Edge are dropped and the supplied set is installed
// in one tx. Vantage uses this mirror to expand operator tag-targets into
// explicit endpoint_ids at enqueue time.
func (c *Client) SyncTags(ctx context.Context, tags []TagSync) (SyncTagsResponse, error) {
	token, _, err := c.tokenStore.Get()
	if err != nil {
		return SyncTagsResponse{}, fmt.Errorf("federation: sync tags: read token: %w", err)
	}
	req := SyncTagsRequest{Tags: tags}
	status, body, hdr, err := c.post(ctx, "/api/edge/tags/sync", token, req)
	if err != nil {
		return SyncTagsResponse{}, err
	}
	switch status {
	case http.StatusOK:
		var resp SyncTagsResponse
		if derr := json.Unmarshal(body, &resp); derr != nil {
			return SyncTagsResponse{}, fmt.Errorf("federation: sync tags: decode response: %w", derr)
		}
		if resp.SyncedTags < 0 || resp.SyncedMemberships < 0 {
			return SyncTagsResponse{}, fmt.Errorf("%w: sync tags response counts negative (tags=%d memberships=%d)", ErrProtocolViolation, resp.SyncedTags, resp.SyncedMemberships)
		}
		return resp, nil
	case http.StatusUnauthorized:
		if parseAPIError(body).codeString() == "token_concurrently_rotated" {
			return SyncTagsResponse{}, ErrTokenRotatedConcurrently
		}
		return SyncTagsResponse{}, ErrTokenExpired
	case http.StatusTooManyRequests:
		return SyncTagsResponse{}, &RateLimitedError{RetryAfter: retryAfter(hdr)}
	default:
		return SyncTagsResponse{}, unexpectedStatus("sync tags", status, body)
	}
}

// PushEvents pushes a batch of out-of-band events. It includes the Edge
// chain head (required by Vantage; an empty head yields a 400 the client
// surfaces). Oversized batches (> MaxEventsPerBatch) are rejected by
// Vantage with 400; the client relays that error.
func (c *Client) PushEvents(ctx context.Context, events []Event) (EventsResponse, error) {
	token, _, err := c.tokenStore.Get()
	if err != nil {
		return EventsResponse{}, fmt.Errorf("federation: events: read token: %w", err)
	}
	seq, sig, err := c.chainHead.LatestChainHead()
	if err != nil {
		return EventsResponse{}, fmt.Errorf("federation: events: read chain head: %w", err)
	}
	req := EventsRequest{
		Events:         events,
		AuditChainHead: ChainHead{Seq: seq, Signature: sig},
	}
	status, body, hdr, err := c.post(ctx, "/api/edge/events", token, req)
	if err != nil {
		return EventsResponse{}, err
	}
	switch status {
	case http.StatusOK:
		var resp EventsResponse
		if derr := json.Unmarshal(body, &resp); derr != nil {
			return EventsResponse{}, fmt.Errorf("federation: events: decode response: %w", derr)
		}
		// Validate the response shape (codex round 7 sweep).
		if resp.Accepted < 0 {
			return EventsResponse{}, fmt.Errorf("%w: events response accepted is negative (%d)", ErrProtocolViolation, resp.Accepted)
		}
		for i, rj := range resp.Rejected {
			if rj.CorrelationID == "" || rj.Reason == "" {
				return EventsResponse{}, fmt.Errorf("%w: events response rejected[%d] missing correlation_id or reason", ErrProtocolViolation, i)
			}
		}
		return resp, nil
	case http.StatusUnauthorized:
		if parseAPIError(body).codeString() == "token_concurrently_rotated" {
			return EventsResponse{}, ErrTokenRotatedConcurrently
		}
		return EventsResponse{}, ErrTokenExpired
	case http.StatusTooManyRequests:
		return EventsResponse{}, &RateLimitedError{RetryAfter: retryAfter(hdr)}
	default:
		return EventsResponse{}, unexpectedStatus("events", status, body)
	}
}

// ---- HTTP plumbing ----

// post marshals reqBody, POSTs it to path with the canonical lowercase
// "bearer " scheme (F2 round-7 fix; Vantage parses case-insensitively but
// lowercase is the agreed canonical form), and returns the status, body
// bytes, and response headers. Any transport failure is wrapped as
// *UnreachableError so callers can branch on ErrVantageUnreachable.
func (c *Client) post(ctx context.Context, path, authToken string, reqBody any) (int, []byte, http.Header, error) {
	buf, err := json.Marshal(reqBody)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("federation: marshal request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.vantageURL+path, bytes.NewReader(buf))
	if err != nil {
		return 0, nil, nil, fmt.Errorf("federation: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if authToken != "" {
		req.Header.Set("Authorization", "bearer "+authToken)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, nil, &UnreachableError{Err: err}
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		// The exchange did not complete; treat as an outage so the
		// runtime keeps Edge operating standalone and retries.
		return resp.StatusCode, nil, resp.Header, &UnreachableError{Err: err}
	}
	return resp.StatusCode, body, resp.Header, nil
}

// apiError is the shape of a Vantage error body. Code is sometimes a JSON
// number (e.g. 401, 429) and sometimes a string (e.g.
// "token_concurrently_rotated"), so it decodes as any.
type apiError struct {
	Error              string `json:"error"`
	Code               any    `json:"code"`
	RequiredMinVersion string `json:"required_min_version"`
	CurrentVersion     string `json:"current_version"`
}

func parseAPIError(body []byte) apiError {
	var e apiError
	_ = json.Unmarshal(body, &e)
	return e
}

func (e apiError) codeString() string {
	switch v := e.Code.(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	default:
		return ""
	}
}

func versionRefused(body []byte) error {
	ae := parseAPIError(body)
	return &VersionRefusedError{
		RequiredMinVersion: ae.RequiredMinVersion,
		CurrentVersion:     ae.CurrentVersion,
	}
}

func unexpectedStatus(op string, status int, body []byte) error {
	msg := strings.TrimSpace(parseAPIError(body).Error)
	if msg == "" {
		msg = strings.TrimSpace(string(body))
	}
	return fmt.Errorf("federation: %s: unexpected status %d: %s", op, status, msg)
}

// retryAfter parses the Retry-After header (delta-seconds or HTTP-date).
// Returns 0 when absent or unparseable.
func retryAfter(h http.Header) time.Duration {
	if h == nil {
		return 0
	}
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs < 0 {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}
