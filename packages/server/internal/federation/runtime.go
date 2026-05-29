package federation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"sync"
	"time"

	"vaporrmm/server/internal/events"
)

// DefaultPollInterval is the federation poll cadence (#22 Q1) when the
// caller does not override it and the server has not throttled via
// next_poll_after_seconds.
const DefaultPollInterval = 15 * time.Second

// Runtime owns the long-running poll loop for a federated Edge. It polls
// Vantage on a schedule, tolerates outages without disrupting local
// endpoint management (#22 Q7), and exposes connection status for the
// settings page.
//
// Single-process by design (#22 Q10): status lives in process memory.
type Runtime struct {
	client       *Client
	interval     time.Duration
	commandStore CommandStore
	// tenantID is the paired tenant from FederationConfig. F4b scopes
	// federated dispatch + tag sync to this tenant (codex review of PR #26
	// round 4 #3) so a Vantage command naming a foreign endpoint_id, or a
	// tag-sync push containing other tenants' device ids, cannot escape
	// the pairing.
	tenantID string

	startMu sync.Mutex
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	running bool

	statusMu             sync.RWMutex
	connected            bool
	lastSync             time.Time
	lastErr              error
	lastErrAt            time.Time
	pollCount            int
	recoveryRequired     bool
	cancelSignalComplete bool
	lastPollSucceededAt  time.Time

	// dispatchSignal nudges the dispatcher to run a tick immediately
	// after pollOnce commits persist + cancel-apply. The dispatcher's
	// timer fallback (DispatchTickInterval) covers outbox retry while
	// polls are quiet; this channel closes the cancel-vs-tick race by
	// aligning dispatch to fresh poll state (codex review of PR #26
	// round 2 #3).
	dispatchSignal chan struct{}

	// onPollComplete, when non-nil, fires after each poll cycle finishes
	// (success or failure). Test-only synchronisation hook.
	onPollComplete func()
}

// NewRuntime builds a Runtime. A non-positive interval uses
// DefaultPollInterval. The commandStore is optional — nil disables F4b
// command persistence and ack (the wiring layer in production sets it;
// runtime tests that don't exercise commands can leave it nil).
//
// cancelSignalComplete defaults to false: the Edge holds dispatch until
// the first successful poll confirms an authoritative cancel signal. A
// process restart with state='received' rows left over from a prior run
// would otherwise dispatch commands that may have been operator-cancelled
// at Vantage while the Edge was offline (Decision 6 — best-effort cancel
// is preserved across restarts). The first poll's value sticks via the
// cancel-signal handling in pollOnce; thereafter dispatcher ticks unless
// a subsequent poll explicitly degrades the signal.
func NewRuntime(client *Client, interval time.Duration) *Runtime {
	if interval <= 0 {
		interval = DefaultPollInterval
	}
	return &Runtime{
		client:         client,
		interval:       interval,
		dispatchSignal: make(chan struct{}, 1),
	}
}

// SetCommandStore wires the F4b command persistence layer onto a Runtime
// before Start is called. Production wiring uses the db-backed store;
// tests inject in-memory fakes.
func (r *Runtime) SetCommandStore(s CommandStore) {
	r.startMu.Lock()
	defer r.startMu.Unlock()
	r.commandStore = s
}

// SetTenantID records the paired tenant. F4b dispatch + tag sync scope to
// it (codex review of PR #26 round 4 #3). Empty tenantID falls back to
// 'default' for backwards compatibility with pre-multi-tenant Edge configs.
func (r *Runtime) SetTenantID(id string) {
	r.startMu.Lock()
	defer r.startMu.Unlock()
	r.tenantID = id
}

// Start launches the poll goroutine. Calling Start on an already-running
// runtime is a no-op. If a CommandStore is configured, also launches the
// dispatcher goroutine that drains state='received' commands to the agent
// (F4b commit 4).
func (r *Runtime) Start(ctx context.Context) {
	r.startMu.Lock()
	defer r.startMu.Unlock()
	if r.running {
		return
	}
	cctx, cancel := context.WithCancel(ctx)
	r.cancel = cancel
	r.running = true
	r.wg.Add(1)
	go r.run(cctx)
	if r.commandStore != nil {
		r.wg.Add(1)
		go r.runDispatcher(cctx)
	}
	// F4b tag sync (Decision 7): wipe-and-replace Vantage's mirror of
	// this Edge's tag → device_ids map on every TagSyncInterval. No
	// CommandStore dependency — the device tag CSV is the existing
	// pre-federation column in devices.tags.
	r.wg.Add(1)
	go r.runTagSync(cctx)
}

// Stop cancels the poll goroutine and waits for it to exit. Safe to call
// when not running.
func (r *Runtime) Stop() {
	r.startMu.Lock()
	if !r.running {
		r.startMu.Unlock()
		return
	}
	r.cancel()
	r.running = false
	r.startMu.Unlock()
	r.wg.Wait()
}

func (r *Runtime) run(ctx context.Context) {
	defer r.wg.Done()
	timer := time.NewTimer(r.interval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		next := r.pollOnce(ctx)
		if r.onPollComplete != nil {
			r.onPollComplete()
		}
		// A token-persist failure is terminal: every further poll would
		// 401. Stop the loop until the operator re-pairs (codex round-5 #3).
		if r.RecoveryRequired() {
			slog.Warn("federation: poll loop stopped — manual recovery required (re-pair this Edge)")
			return
		}
		if next <= 0 {
			next = r.interval
		}
		timer.Reset(next)
	}
}

// pollOnce performs one poll and returns the duration to wait before the
// next one. Errors never propagate out: a federated Edge keeps managing
// endpoints while Vantage is unreachable (#22 Q7), so the loop logs and
// retries at the base interval (no aggressive backoff — we want fast
// recovery when Vantage returns).
func (r *Runtime) pollOnce(ctx context.Context) time.Duration {
	resp, err := r.client.Poll(ctx)
	if err != nil {
		r.recordError(err)
		// Token-persist failure after a rotation is terminal: Vantage
		// already invalidated the old token and we could not store the new
		// one, so every further poll would 401. Require a manual re-pair and
		// stop the loop (codex round-5 #3). Log a REDACTED identifier, never
		// the plaintext (codex round-3 #1).
		var tpe *TokenPersistError
		if errors.As(err, &tpe) {
			sum := sha256.Sum256([]byte(tpe.NewToken))
			prefix := tpe.NewToken
			if len(prefix) > 8 {
				prefix = prefix[:8]
			}
			slog.Error("federation: rotation persist failed; the new token is unrecoverable, federation requires manual repair",
				"token_prefix", prefix,
				"token_hash", hex.EncodeToString(sum[:])[:16],
				"expires_at", tpe.ExpiresAt,
				"remediation", "re-pair this Edge with a fresh enrollment bundle; revoke the floating token at Vantage first")
			r.setRecoveryRequired()
			return r.interval
		}
		// A 401 (expired/unknown token, or replaced by concurrent rotation)
		// is also terminal: the bearer is permanently invalid, so polling
		// forever is futile. Stop and require a manual re-pair (codex round
		// 6), mirroring the TokenPersistError path above.
		if errors.Is(err, ErrTokenExpired) || errors.Is(err, ErrTokenRotatedConcurrently) {
			slog.Error("federation: edge token rejected by Vantage; manual recovery required",
				"error", err,
				"remediation", "the bearer token is permanently invalid (expired, revoked, or replaced by concurrent rotation); re-pair Edge with a fresh enrollment bundle")
			r.setRecoveryRequired()
			return r.interval
		}
		// Honor the server's backoff signal: a 429 carries Retry-After,
		// which we wait out instead of hammering Vantage at the base
		// interval and prolonging the disconnection (codex round-1 #5).
		var rl *RateLimitedError
		if errors.As(err, &rl) {
			backoff := rl.RetryAfter
			if backoff <= 0 {
				backoff = r.interval
			}
			slog.Info("federation poll: rate limited by vantage; honoring Retry-After", "retry_after", backoff)
			return backoff
		}
		switch {
		case errors.Is(err, ErrVantageUnreachable):
			// Expected and routine — Vantage outages must not spam logs.
			slog.Info("federation poll: vantage unreachable; operating standalone", "error", err)
		case errors.Is(err, ErrProtocolViolation):
			// Vantage broke the contract (e.g. missing chain head). Loud,
			// surfaced via LastError; keep polling in case Vantage recovers.
			slog.Error("federation poll: vantage protocol violation", "error", err)
		case errors.Is(err, ErrVersionTooOld):
			slog.Warn("federation poll: this Edge version is below Vantage's minimum; upgrade required", "error", err)
		default:
			slog.Info("federation poll failed; will retry", "error", err)
		}
		return r.interval
	}
	r.recordSuccess()

	// Vantage's chain head is already recorded by Client.Poll. Now
	// persist-then-ack the received commands (Decision 2 ordering — if
	// persist succeeds but ack fails, Vantage re-delivers on the next
	// poll and the Edge dedupes via correlation_id UNIQUE; if ack
	// succeeded but persist failed, the row is lost — so persist FIRST).
	// CancelSignalComplete is a *bool — Client.Poll validates non-nil
	// before returning, so deref is safe here.
	cancelComplete := *resp.CancelSignalComplete
	// If Vantage degraded the cancel signal, close the dispatcher gate
	// IMMEDIATELY so a tick in this poll's window does not dispatch a
	// row that may already be cancel-targeted. The complete=true case
	// is handled AFTER the cancel-signal apply loop below — opening the
	// gate before persisting cancellations would let dispatchTick race
	// the cancel-apply (codex review of PR #26 round 1 #1).
	if !cancelComplete {
		r.statusMu.Lock()
		r.cancelSignalComplete = false
		r.statusMu.Unlock()
	}

	if r.commandStore != nil && len(resp.Commands) > 0 {
		newIDs, perr := r.commandStore.PersistReceived(ctx, resp.Commands)
		if perr != nil {
			slog.Error("federation poll: persist received commands", "error", perr, "count", len(resp.Commands))
		} else {
			// Signed audit chain entry per newly-persisted command
			// (Decision 8 — Edge signs every lifecycle transition into
			// its own audit chain; the chain head cross-attests to
			// Vantage on the next poll request).
			for _, cid := range newIDs {
				events.AuditLogTenantSync("default", "system", "command.received", "command", cid, "received via federation poll", "")
			}
			// Ack EVERY correlation_id in this batch, not just newly-
			// persisted ones — Vantage's ack endpoint is idempotent and
			// will benignly no-op re-acks. Acking re-delivered commands
			// keeps Vantage's view fresh in case the prior ack was lost.
			ackIDs := make([]string, 0, len(resp.Commands))
			for _, cmd := range resp.Commands {
				ackIDs = append(ackIDs, cmd.CorrelationID)
			}
			if _, aerr := r.client.AckCommands(ctx, ackIDs); aerr != nil {
				slog.Error("federation poll: ack commands", "error", aerr,
					"acked", len(ackIDs), "newly_persisted", len(newIDs))
				// Codex round 4 #2: rows stay acked_at IS NULL on failure
				// so PickReceived skips them until a later poll's re-ack
				// succeeds. Without this gate Vantage would still see the
				// rows as 'queued' (cancellable) while the dispatcher
				// already handed them to the agent — operator-cancel-mid-
				// dispatch race.
			} else {
				if merr := r.commandStore.MarkAcked(ctx, ackIDs, time.Now().Unix()); merr != nil {
					slog.Warn("federation poll: mark acked", "error", merr, "count", len(ackIDs))
				}
				if len(newIDs) > 0 {
					slog.Info("federation poll: persisted new commands", "count", len(newIDs))
				}
			}
		}
	}
	// F4b cancel-signal honor (Decision 6): for each correlation_id Vantage
	// reports as cancelled, transition the local row 'received' → 'cancelled'
	// BEFORE the dispatcher picks it up. Rows already past 'received'
	// (delivered_to_endpoint, executing, terminal) ignore the signal and run
	// to completion — Vantage either widens its CAS to accept the eventual
	// terminal result (which lands on the cancelled row as an
	// executed_after_cancel audit, see VaporwareRMM-Vantage#4) or refuses
	// cancellation at the API tier altogether for delivered_to_endpoint+.
	if r.commandStore != nil && len(resp.CancelledCorrelationIDs) > 0 {
		var cancelled, ignored int
		for _, cid := range resp.CancelledCorrelationIDs {
			t, err := r.commandStore.MarkCancelledIfReceived(ctx, cid, "cancelled by operator via vantage cancel signal")
			if err != nil {
				slog.Error("federation poll: mark cancelled-if-received", "error", err, "correlation_id", cid)
				continue
			}
			if t {
				cancelled++
				events.AuditLogTenantSync("default", "system", "command.cancelled", "command", cid, "cancelled by vantage signal before dispatch", "")
				// Confirm the cancellation back to Vantage so the signal
				// stops replaying in subsequent poll responses
				// (VaporwareRMM-Vantage#4 round 2 #6 — cancellation_
				// confirmed_at filter on the cancel signal). status=
				// cancelled is accepted by Vantage's events handler;
				// MarkTerminal's CAS misses because the row is already
				// cancelled, so the confirmation lands as a confirmed
				// signal, not a state change.
				r.emitLifecycleEvent(ctx, EventCommandResult, cid, "cancelled", map[string]any{
					"status":  CommandResultCancelled,
					"message": "edge dropped before dispatch",
				})
			} else {
				ignored++
			}
		}
		if cancelled > 0 || ignored > 0 {
			slog.Info("federation poll: applied cancel signal",
				"cancelled", cancelled,
				"ignored_past_received", ignored,
				"cancel_signal_complete", cancelComplete)
		}
	} else if !cancelComplete {
		slog.Info("federation poll: cancel signal degraded; dispatcher will skip this cycle",
			"cancel_signal_complete", cancelComplete)
	}

	// Cancel-apply (above) is now committed. Safe to open the dispatcher
	// gate. Setting the flag here — AFTER both persist and cancel-apply —
	// closes the race where a tick that fired during persist could pick a
	// row that the cancel-apply loop was about to transition (codex
	// review of PR #26 round 1 #1). Also stamp lastPollSucceededAt so the
	// dispatcher tick can gate on poll-recency (codex PR #26 round 2 #3 —
	// the sticky flag would otherwise allow dispatch ticks long after a
	// successful poll, missing fresh cancellations Vantage committed in
	// the meantime).
	if cancelComplete {
		r.statusMu.Lock()
		r.cancelSignalComplete = true
		r.lastPollSucceededAt = time.Now()
		r.statusMu.Unlock()
		// Signal the dispatcher to run a tick now that the poll's
		// cancel-apply is durable. The dispatcher's separate timer
		// fallback (DispatchTickInterval) still fires for outbox retry
		// when polls go quiet.
		select {
		case r.dispatchSignal <- struct{}{}:
		default:
		}
	}

	return time.Duration(resp.NextPollAfterSeconds) * time.Second
}

// SendEvent pushes a single event to Vantage out-of-band. F4 uses this to
// flow command results back. Errors are returned to the caller (unlike
// the poll loop, this is an explicit, caller-driven action).
func (r *Runtime) SendEvent(ctx context.Context, e Event) error {
	_, err := r.client.PushEvents(ctx, []Event{e})
	return err
}

func (r *Runtime) recordSuccess() {
	r.statusMu.Lock()
	defer r.statusMu.Unlock()
	r.connected = true
	r.lastSync = time.Now()
	r.lastErr = nil
	r.pollCount++
}

func (r *Runtime) recordError(err error) {
	r.statusMu.Lock()
	defer r.statusMu.Unlock()
	r.connected = false
	r.lastErr = err
	r.lastErrAt = time.Now()
	r.pollCount++
}

func (r *Runtime) setRecoveryRequired() {
	r.statusMu.Lock()
	defer r.statusMu.Unlock()
	r.recoveryRequired = true
}

// RecoveryRequired reports whether the poll loop stopped because a token
// rotation could not be persisted. It is terminal until the operator
// re-pairs the Edge with a fresh enrollment bundle.
func (r *Runtime) RecoveryRequired() bool {
	r.statusMu.RLock()
	defer r.statusMu.RUnlock()
	return r.recoveryRequired
}

// IsConnected reports whether the most recent poll succeeded.
func (r *Runtime) IsConnected() bool {
	r.statusMu.RLock()
	defer r.statusMu.RUnlock()
	return r.connected
}

// CancelSignalComplete reports the last poll's cancel_signal_complete flag.
// false means Vantage withheld this cycle's signal; the dispatcher gates
// its tick on this to avoid dispatching a row that may have been operator-
// cancelled without the Edge seeing the cancellation correlation_id.
func (r *Runtime) CancelSignalComplete() bool {
	r.statusMu.RLock()
	defer r.statusMu.RUnlock()
	return r.cancelSignalComplete
}

// LastPollSucceededAt returns the wall-clock time of the most recent
// poll that returned a complete cancel signal. The dispatcher tick uses
// this to refuse stale dispatches — between polls the gate is true (last
// poll was healthy), but the operator may have cancelled a command at
// Vantage after the poll committed; without a recency check the
// dispatcher would still dispatch a row whose cancellation arrives in
// the NEXT poll (codex review of PR #26 round 2 #3).
func (r *Runtime) LastPollSucceededAt() time.Time {
	r.statusMu.RLock()
	defer r.statusMu.RUnlock()
	return r.lastPollSucceededAt
}

// LastSuccessfulSync returns the time of the most recent successful poll
// (zero time if never).
func (r *Runtime) LastSuccessfulSync() time.Time {
	r.statusMu.RLock()
	defer r.statusMu.RUnlock()
	return r.lastSync
}

// LastError returns the most recent poll error and when it occurred.
// Returns (nil, zero) when the last poll succeeded or none has run.
func (r *Runtime) LastError() (error, time.Time) {
	r.statusMu.RLock()
	defer r.statusMu.RUnlock()
	return r.lastErr, r.lastErrAt
}
