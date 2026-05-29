package federation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"vaporrmm/server/internal/events"
)

// DispatchTickInterval is how often the dispatcher polls the commands table
// for state='received' rows ready to hand to the agent. 2 seconds is short
// enough to feel responsive to the operator (cancel-via-dashboard converges
// in one poll cycle) and long enough to avoid pointless DB pressure when
// idle. Exposed as a var so dispatcher tests can drop the interval to
// millisecond range without waiting out the production cadence.
var DispatchTickInterval = 2 * time.Second

// DispatchPickLimit caps how many received rows the dispatcher claims in one
// tick. Matches Vantage's per-poll delivery cap so a backlog doesn't
// monopolise one tick.
const DispatchPickLimit = 50

// DispatchTimeout is the budget from queueing an agent command until the
// agent reports a terminal status. restart_service is fast (typically <5s);
// 90s leaves headroom for a heavily-loaded agent or a service whose
// systemctl restart takes a while. After this elapses the dispatcher marks
// the command failed with reason "agent_unreachable" — the timeout includes
// agent crash/network blip recovery paths because Edge has no separate
// liveness signal. Var so dispatcher tests can drop the budget to
// milliseconds without waiting the production cadence.
var DispatchTimeout = 90 * time.Second

// commandResultFailedAgentUnreachable + ..._Malformed are the
// dispatcher-side fallback messages when the agent does not return a usable
// terminal result. These get into Vantage's audit + operator view via
// command.result event with status=failed.
const (
	dispatchFailureAgentUnreachable     = "agent_unreachable"
	dispatchFailureAgentResultMalformed = "agent_result_malformed"
	dispatchFailureEndpointUnknown      = "endpoint_unknown"
	dispatchFailureUnsupportedOSClass   = "unsupported_os_class"
)

// runDispatcher is the dispatch goroutine. It pulls state='received' rows
// from the commands table, hands each off to the existing agent transport
// (device_commands row that the agent polls for), and tracks the lifecycle
// to a terminal succeeded|failed.
//
// One per-tick fan-out: each tick claims up to DispatchPickLimit rows and
// spawns a worker goroutine per row. Workers self-terminate when the
// command reaches a terminal state or the timeout elapses. The dispatcher
// also resumes await for command rows already in 'delivered_to_endpoint'
// state at startup (process restart recovery).
//
// Single-process Edge (#22 Q10): no inter-instance coordination needed.
// Concurrent ticks across goroutines would risk picking the same row
// twice — the dispatcher tick itself is serialized, and each row's first
// state transition is a CAS so a duplicate worker no-ops on its second
// MarkDeliveredToEndpoint attempt.
func (r *Runtime) runDispatcher(ctx context.Context) {
	defer r.wg.Done()
	ticker := time.NewTicker(DispatchTickInterval)
	defer ticker.Stop()
	// Resume any in-flight commands from a prior process. Their
	// delivered_to_endpoint_at is already stamped, so the timeout maths
	// stays correct across restart.
	r.resumeInFlight(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-r.dispatchSignal:
		}
		r.dispatchTick(ctx)
	}
}

// resumeInFlight re-spawns waiters for commands left in
// delivered_to_endpoint state by a prior process. Without this they would
// sit forever after a crash; the timeout would never fire because nothing
// reads the row.
//
// Drain in a loop until PickInFlight returns empty (codex review of PR #26
// round 2 #4) — a busy Edge can have far more than DispatchPickLimit rows
// in delivered_to_endpoint at crash time, and a single batch would leave
// row 51+ stuck forever.
//
// Each row gets MarkResult(failed, agent_unreachable) AND
// CancelAgentCommand on its persisted agent_cmd_id (codex round 2 #2 — the
// agent_cmd_id is now stored on the commands row so the dispatcher can
// clear the pending device_commands row even after a crash).
func (r *Runtime) resumeInFlight(ctx context.Context) {
	if r.commandStore == nil {
		return
	}
	for {
		inFlight, err := r.commandStore.PickInFlight(ctx, DispatchPickLimit)
		if err != nil {
			slog.Error("dispatcher: resume in-flight pick failed", "error", err)
			return
		}
		if len(inFlight) == 0 {
			return
		}
		for _, cmd := range inFlight {
			// Codex round 3 #4: if the agent already produced a terminal
			// result while the dispatcher was down (a restart that lands
			// after the agent's poll cycle has completed), forward THAT
			// result instead of unconditionally cancelling+failing the row.
			// CancelAgentCommand no-ops once status is terminal, and the
			// blind markFailureAndEmit would clobber a real success/failure
			// with agent_unreachable.
			if cmd.AgentCmdID != "" {
				status, output, exists, gerr := r.commandStore.GetAgentResult(ctx, cmd.AgentCmdID)
				if gerr != nil {
					slog.Warn("dispatcher: read agent result during resume",
						"error", gerr, "correlation_id", cmd.CorrelationID, "agent_cmd_id", cmd.AgentCmdID)
				} else if exists && (status == "completed" || status == "failed") {
					resultStatus := CommandResultSucceeded
					if status == "failed" {
						resultStatus = CommandResultFailed
					}
					resultMessage := truncate(output, 512)
					transitioned, rerr := r.commandStore.MarkResult(ctx, cmd.CorrelationID, resultStatus, resultMessage)
					if rerr != nil {
						slog.Error("dispatcher: mark result during resume", "error", rerr, "correlation_id", cmd.CorrelationID)
					} else if transitioned {
						auditCommandTransition("command.terminal", cmd.CorrelationID, fmt.Sprintf("status=%s message=%s (resumed)", resultStatus, truncate(resultMessage, 200)))
						r.emitLifecycleEvent(ctx, EventCommandResult, cmd.CorrelationID, resultStatus, map[string]any{
							"status":  resultStatus,
							"message": resultMessage,
						})
					}
					continue
				}
				// Codex round 4 #1: if the agent row is still pending and
				// the DispatchTimeout budget hasn't elapsed (a normal Edge
				// restart inside the 90s wait window), re-spawn a waiter
				// for the remaining budget instead of cancelling+failing.
				// Without this every restart during the normal wait
				// turned a healthy in-flight command into a spurious
				// agent_unreachable.
				if exists && status == "pending" && cmd.DeliveredToEndpointAt > 0 {
					elapsed := time.Since(time.Unix(cmd.DeliveredToEndpointAt, 0))
					if elapsed < DispatchTimeout {
						remaining := DispatchTimeout - elapsed
						r.wg.Add(1)
						go func(cmd InFlightCommand, remaining time.Duration) {
							defer r.wg.Done()
							r.awaitInFlightTerminal(ctx, cmd, time.Now().Add(remaining))
						}(cmd, remaining)
						continue
					}
				}
				if cerr := r.commandStore.CancelAgentCommand(ctx, cmd.AgentCmdID, "dispatcher restart"); cerr != nil {
					slog.Warn("dispatcher: cancel orphan agent command",
						"error", cerr, "correlation_id", cmd.CorrelationID, "agent_cmd_id", cmd.AgentCmdID)
				}
			}
			r.markFailureAndEmit(ctx, cmd.CorrelationID, dispatchFailureAgentUnreachable,
				"dispatcher restart: in-flight command lost its agent handle")
		}
		if len(inFlight) < DispatchPickLimit {
			return
		}
	}
}

// dispatchTick processes one batch of state='received' rows.
func (r *Runtime) dispatchTick(ctx context.Context) {
	if r.commandStore == nil {
		return
	}
	// Always run the outbox retry: stale emissions accumulate while
	// Vantage is unreachable and need to be drained whenever the next
	// dispatch tick fires, independent of the cancel-signal gate (the
	// gate protects against UN-cancelled dispatch; outbox retries are
	// past-state confirmations that are safe regardless of cancel
	// signal state).
	r.reEmitStaleEvents(ctx)
	// Gate on cancel-signal completeness (Decision 6 / F4b — see
	// VaporwareRMM-Vantage#4 round 4 #3 + round 5 #1). When the last poll
	// did NOT carry an authoritative cancel signal, a local 'received' row
	// may have been operator-cancelled at Vantage without the
	// correlation_id appearing in cancelled_correlation_ids. Skipping the
	// tick keeps the row in 'received' until the next poll yields a
	// complete signal — at which point either the row is cancelled
	// (caught by pollOnce above) or the signal confirms it's safe to
	// dispatch. The poll loop continues regardless; this just defers
	// per-row dispatch.
	if !r.CancelSignalComplete() {
		return
	}
	// Gate on poll recency (codex review of PR #26 round 2 #3). A "sticky"
	// cancelSignalComplete=true from an old poll lets dispatch ticks fire
	// indefinitely against stale state. If the operator cancels a command
	// at Vantage between polls, the next dispatch tick would still
	// dispatch — its CancelSignalComplete=true is from BEFORE the cancel.
	// Require that the last poll succeeded within poll-interval + grace
	// before dispatching: a poll older than this is by definition a stale
	// view of Vantage's state. The pollOnce signal-driven path (see
	// dispatchSignal) is the primary trigger; this gate is the safety net
	// for the timer-fallback path.
	dispatchGracePeriod := r.interval + 5*time.Second
	if last := r.LastPollSucceededAt(); last.IsZero() || time.Since(last) > dispatchGracePeriod {
		return
	}
	received, err := r.commandStore.PickReceived(ctx, DispatchPickLimit)
	if err != nil {
		slog.Error("dispatcher: pick received failed", "error", err)
		return
	}
	for _, cmd := range received {
		// Per-row goroutine so a slow agent does not block sibling rows.
		r.wg.Add(1)
		go func(cmd ReceivedCommand) {
			defer r.wg.Done()
			r.dispatchOne(ctx, cmd)
		}(cmd)
	}
}

// dispatchOne handles a single received command end-to-end: build agent
// payload from command_type, queue agent command, wait for terminal, push
// lifecycle events. Failures along the way mark the command failed with a
// descriptive reason and emit command.result(failed) so Vantage's view
// converges with Edge's.
func (r *Runtime) dispatchOne(ctx context.Context, cmd ReceivedCommand) {
	osClass, _, exists, err := r.commandStore.LookupDevice(ctx, cmd.TargetEndpointID)
	if err != nil {
		slog.Error("dispatcher: device lookup failed", "error", err, "correlation_id", cmd.CorrelationID)
		return
	}
	if !exists {
		r.markFailureAndEmit(ctx, cmd.CorrelationID, dispatchFailureEndpointUnknown,
			fmt.Sprintf("device %s not present on this Edge", cmd.TargetEndpointID))
		return
	}
	cmdType, cmdBody, perr := buildAgentPayload(cmd.CommandType, osClass, cmd.CommandParams)
	if perr != nil {
		r.markFailureAndEmit(ctx, cmd.CorrelationID, dispatchFailureUnsupportedOSClass, perr.Error())
		return
	}
	// Claim the row BEFORE queuing agent work (codex review of PR #26 round
	// 1 #2). If we INSERT into device_commands first and then the CAS misses
	// (concurrent worker, cancel signal between pick and CAS, etc.), an
	// orphan device_commands row is left in 'pending' and the agent will
	// still run it on its next poll — double-execute or cancelled-execute.
	// Doing the CAS first means we own the row before any agent-visible
	// state exists; on a CAS-miss we return without side effects.
	transitioned, terr := r.commandStore.MarkDeliveredToEndpoint(ctx, cmd.CorrelationID)
	if terr != nil {
		slog.Error("dispatcher: mark delivered_to_endpoint failed", "error", terr, "correlation_id", cmd.CorrelationID)
		return
	}
	if !transitioned {
		// Concurrent dispatcher worker won, or row transitioned (e.g.
		// cancelled) between pick and CAS — no agent-visible work yet.
		return
	}
	agentCmdID, qerr := r.commandStore.QueueAgentCommand(ctx, cmd.CorrelationID, cmd.TargetEndpointID, cmdType, cmdBody)
	if qerr != nil {
		slog.Error("dispatcher: queue agent command failed", "error", qerr, "correlation_id", cmd.CorrelationID)
		// Codex round 3 #2: the target device disappeared between
		// LookupDevice and the insert tx. Surface as endpoint_unknown so
		// the operator sees the real cause; agent_unreachable would imply
		// the agent existed but didn't respond.
		reason := dispatchFailureAgentUnreachable
		if errors.Is(qerr, ErrEndpointDisappeared) {
			reason = dispatchFailureEndpointUnknown
		}
		r.markFailureAndEmit(ctx, cmd.CorrelationID, reason, qerr.Error())
		return
	}
	// Signed audit chain entry for the dispatched transition (Decision 8 —
	// Edge signs results into its own audit chain, cross-attested to
	// Vantage via the chain head in subsequent poll requests).
	auditCommandTransition("command.dispatched", cmd.CorrelationID, fmt.Sprintf("dispatched to endpoint %s as agent_cmd=%s", cmd.TargetEndpointID, agentCmdID))
	// Push command.delivered_to_endpoint so Vantage's view advances.
	r.emitLifecycleEvent(ctx, EventCommandDeliveredToEndpoint, cmd.CorrelationID, "delivered_to_endpoint", nil)

	// Wait for agent result with the global timeout.
	deadline := time.Now().Add(DispatchTimeout)
	status, output, werr := r.commandStore.WaitAgentCommand(ctx, agentCmdID, deadline)
	if werr != nil {
		// Deadline elapsed or ctx cancelled. Cancel the pending device_
		// commands row first so a slow agent that polls AFTER our timeout
		// will not still pick up and run the restart (codex review of
		// PR #26 round 1 #6). CAS on status='pending' is idempotent —
		// if the agent already moved it, we no-op.
		if cerr := r.commandStore.CancelAgentCommand(ctx, agentCmdID, "dispatch timeout"); cerr != nil {
			slog.Warn("dispatcher: cancel pending agent command failed",
				"error", cerr, "correlation_id", cmd.CorrelationID, "agent_cmd_id", agentCmdID)
		}
		r.markFailureAndEmit(ctx, cmd.CorrelationID, dispatchFailureAgentUnreachable, werr.Error())
		return
	}
	// Agent reported a terminal status. Map to Edge command result.
	var resultStatus, resultMessage string
	switch status {
	case "completed":
		resultStatus = CommandResultSucceeded
		resultMessage = truncate(output, 512)
	case "failed":
		resultStatus = CommandResultFailed
		resultMessage = truncate(output, 512)
	default:
		// Should not happen given WaitAgentCommand contract; defensive.
		r.markFailureAndEmit(ctx, cmd.CorrelationID, dispatchFailureAgentResultMalformed,
			fmt.Sprintf("agent returned non-terminal status %q", status))
		return
	}
	transitioned2, rerr := r.commandStore.MarkResult(ctx, cmd.CorrelationID, resultStatus, resultMessage)
	if rerr != nil {
		slog.Error("dispatcher: mark result failed", "error", rerr, "correlation_id", cmd.CorrelationID)
		return
	}
	if transitioned2 {
		// Signed audit chain entry for the terminal transition.
		auditCommandTransition("command.terminal", cmd.CorrelationID, fmt.Sprintf("status=%s message=%s", resultStatus, truncate(resultMessage, 200)))
		r.emitLifecycleEvent(ctx, EventCommandResult, cmd.CorrelationID, resultStatus, map[string]any{
			"status":  resultStatus,
			"message": resultMessage,
		})
	}
}

// awaitInFlightTerminal waits for the agent's terminal result on an
// already-delivered command picked up by resumeInFlight (codex review of
// PR #26 round 4 #1). It shares the wait-then-mark shape with the tail
// of dispatchOne but skips the pre-dispatch CAS + delivered_to_endpoint
// event (both already happened in the prior process). On deadline
// elapse we fall through to the same cancel-then-fail path as
// dispatchOne so a slow agent doesn't keep executing past the original
// budget.
func (r *Runtime) awaitInFlightTerminal(ctx context.Context, cmd InFlightCommand, deadline time.Time) {
	status, output, werr := r.commandStore.WaitAgentCommand(ctx, cmd.AgentCmdID, deadline)
	if werr != nil {
		if cerr := r.commandStore.CancelAgentCommand(ctx, cmd.AgentCmdID, "dispatch timeout (resumed)"); cerr != nil {
			slog.Warn("dispatcher: cancel agent command (resumed) failed",
				"error", cerr, "correlation_id", cmd.CorrelationID, "agent_cmd_id", cmd.AgentCmdID)
		}
		r.markFailureAndEmit(ctx, cmd.CorrelationID, dispatchFailureAgentUnreachable, werr.Error())
		return
	}
	var resultStatus, resultMessage string
	switch status {
	case "completed":
		resultStatus = CommandResultSucceeded
		resultMessage = truncate(output, 512)
	case "failed":
		resultStatus = CommandResultFailed
		resultMessage = truncate(output, 512)
	default:
		r.markFailureAndEmit(ctx, cmd.CorrelationID, dispatchFailureAgentResultMalformed,
			fmt.Sprintf("agent returned non-terminal status %q (resumed)", status))
		return
	}
	transitioned, rerr := r.commandStore.MarkResult(ctx, cmd.CorrelationID, resultStatus, resultMessage)
	if rerr != nil {
		slog.Error("dispatcher: mark result (resumed) failed", "error", rerr, "correlation_id", cmd.CorrelationID)
		return
	}
	if transitioned {
		auditCommandTransition("command.terminal", cmd.CorrelationID, fmt.Sprintf("status=%s message=%s (resumed-wait)", resultStatus, truncate(resultMessage, 200)))
		r.emitLifecycleEvent(ctx, EventCommandResult, cmd.CorrelationID, resultStatus, map[string]any{
			"status":  resultStatus,
			"message": resultMessage,
		})
	}
}

// markFailureAndEmit is the failure terminal path: CAS-transition the row
// to failed (no-op if already terminal) and emit command.result(failed).
// reason becomes the result_message so the operator sees a concrete cause.
func (r *Runtime) markFailureAndEmit(ctx context.Context, correlationID, reason, detail string) {
	msg := reason
	if detail != "" {
		msg = reason + ": " + truncate(detail, 480)
	}
	transitioned, err := r.commandStore.MarkResult(ctx, correlationID, CommandResultFailed, msg)
	if err != nil {
		slog.Error("dispatcher: mark failure result failed", "error", err, "correlation_id", correlationID)
		return
	}
	if transitioned {
		// Signed audit chain entry for the dispatcher-side failure.
		auditCommandTransition("command.terminal", correlationID, fmt.Sprintf("status=failed message=%s", truncate(msg, 200)))
		r.emitLifecycleEvent(ctx, EventCommandResult, correlationID, "failed", map[string]any{
			"status":  CommandResultFailed,
			"message": msg,
		})
	}
}

// auditCommandTransition writes a signed audit log entry to the Edge's
// audit chain for a single command lifecycle event (Decision 8 — Edge
// signs results into its own audit chain). The audit row carries the
// transition action + correlation_id; the chain head flows to Vantage via
// the next poll request's audit_chain_head, providing cross-attestation
// without the Edge having to surface per-command audit content to Vantage
// (which would violate Q4's coordination-plane boundary).
//
// system actor + default tenant — F4b's dispatcher runs as a system
// component, not on behalf of a specific operator (the operator's intent
// was already audited at Vantage's command.enqueue). tenant_id is the
// Edge-default tenant because the commands table does not carry tenant_id
// in F4b (the dispatcher path looks up device tenant on each call; for
// audit forensics 'default' is sufficient on a single-tenant Edge).
//
// AuditLogTenantSync logs but does not return errors — see the comment on
// the events package. F4b's dispatch path therefore proceeds even if the
// audit write fails; an audit gap is logged loudly via slog and the chain
// recovers on the next signed entry (audit rows are not strictly per-
// command; they cluster the entire chain).
func auditCommandTransition(action, correlationID, details string) {
	events.AuditLogTenantSync("default", "system", action, "command", correlationID, details, "")
}

// emitLifecycleEvent pushes a single command lifecycle event to Vantage
// out-of-band and records last_emitted_state=newState ONLY if Vantage's
// EventsResponse confirms the event was accepted (codex review of PR #26
// round 2 #1). A 200 response with the event in the Rejected list (e.g.
// Vantage's state-machine CAS won't accept the transition) would
// otherwise look like success and the row would never retry; the
// dispatcher's reEmitStale tick picks it up on every tick until the
// underlying issue clears.
//
// newState is the state the event represents (e.g. 'delivered_to_endpoint'
// for command.delivered_to_endpoint, 'succeeded' for command.result.status=
// succeeded). For non-terminal-bookkeeping events that do NOT track via
// last_emitted_state (e.g. an intermediate progress signal), pass "".
func (r *Runtime) emitLifecycleEvent(ctx context.Context, eventType, correlationID, newState string, payload map[string]any) {
	var raw json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			slog.Error("dispatcher: marshal event payload", "error", err, "type", eventType, "correlation_id", correlationID)
			return
		}
		raw = b
	}
	evt := Event{
		CorrelationID: correlationID,
		Type:          eventType,
		OccurredAt:    time.Now().Unix(),
		Payload:       raw,
	}
	resp, err := r.client.PushEvents(ctx, []Event{evt})
	if err != nil {
		slog.Warn("dispatcher: send lifecycle event failed; will retry on next dispatcher tick",
			"error", err, "type", eventType, "correlation_id", correlationID)
		return
	}
	// Inspect rejected list — a 200 response can still reject individual
	// events (Vantage's state-machine CAS may not accept the transition
	// yet, or the event was malformed). Only record emitted state if our
	// event was actually accepted.
	for _, rj := range resp.Rejected {
		if rj.CorrelationID == correlationID {
			slog.Warn("dispatcher: vantage rejected lifecycle event; will retry on next dispatcher tick",
				"reason", rj.Reason, "type", eventType, "correlation_id", correlationID)
			return
		}
	}
	if resp.Accepted < 1 {
		slog.Warn("dispatcher: vantage returned 200 with accepted=0; treating as not delivered",
			"type", eventType, "correlation_id", correlationID)
		return
	}
	if newState != "" && r.commandStore != nil {
		if err := r.commandStore.RecordEmittedState(ctx, correlationID, newState); err != nil {
			slog.Warn("dispatcher: record emitted state",
				"error", err, "state", newState, "correlation_id", correlationID)
		}
	}
}

// reEmitStaleEvents re-attempts lifecycle events for rows whose local
// state has advanced past last_emitted_state — the outbox retry path for
// transient Vantage outages (codex review of PR #26 round 1 #4). Called
// on every dispatcher tick.
func (r *Runtime) reEmitStaleEvents(ctx context.Context) {
	if r.commandStore == nil {
		return
	}
	stale, err := r.commandStore.PickStaleEmissions(ctx, DispatchPickLimit)
	if err != nil {
		slog.Error("dispatcher: pick stale emissions failed", "error", err)
		return
	}
	for _, s := range stale {
		switch s.State {
		case "delivered_to_endpoint":
			r.emitLifecycleEvent(ctx, EventCommandDeliveredToEndpoint, s.CorrelationID, s.State, nil)
		case "succeeded", "failed", "cancelled":
			// Codex round 3 #1: if the local row reached a terminal state
			// but delivered_to_endpoint was never confirmed by Vantage,
			// Vantage's state-machine CAS rejects the terminal transition
			// (it still thinks the command is in 'queued' / pre-delivered).
			// Replay the missing precursor first; only emit the terminal
			// once Vantage has accepted delivered_to_endpoint. The terminal
			// event will then be picked up on the NEXT dispatcher tick when
			// last_emitted_state has advanced to delivered_to_endpoint.
			//
			// Codex round 4 #4: only replay the precursor if the row
			// actually reached delivered_to_endpoint locally
			// (delivered_to_endpoint_at > 0). A failure path that never
			// queued an agent command — endpoint_unknown,
			// unsupported_os_class, ErrEndpointDisappeared during
			// QueueAgentCommand — has no delivered event to synthesise; a
			// blind precursor replay would tell Vantage the device received
			// work it never did. cancelled also skips the precursor (a
			// cancel can fire pre-delivery via the cancel signal).
			if s.LastEmittedState == "" && s.State != "cancelled" && s.DeliveredToEndpointAt > 0 {
				r.emitLifecycleEvent(ctx, EventCommandDeliveredToEndpoint, s.CorrelationID, "delivered_to_endpoint", nil)
				continue
			}
			r.emitLifecycleEvent(ctx, EventCommandResult, s.CorrelationID, s.State, map[string]any{
				"status":  s.State,
				"message": s.ResultMessage,
			})
		default:
			// 'executing' is currently unused; skip until a future
			// command type emits it.
		}
	}
}

// buildAgentPayload turns (command_type, os_class, command_params) into the
// (agent cmd_type, agent cmd_body) pair the existing agent transport
// understands. F4b ships restart_service only.
//
// Agent allowlist is {shell, script, patch_install} — powershell is NOT
// an accepted type (codex review of PR #26 round 1 #7). Windows targets
// therefore use shell with a powershell.exe -NonInteractive -Command
// wrapper: the agent runs cmd.exe /C <body> which dispatches into
// PowerShell. -NonInteractive ensures no prompt blocks the call and the
// timeout still applies.
func buildAgentPayload(commandType, osClass string, params json.RawMessage) (string, string, error) {
	switch commandType {
	case "restart_service":
		var p struct {
			ServiceName string `json:"service_name"`
		}
		if err := json.Unmarshal(params, &p); err != nil || p.ServiceName == "" {
			return "", "", fmt.Errorf("restart_service: missing or invalid service_name")
		}
		if !looksSafeServiceName(p.ServiceName) {
			return "", "", fmt.Errorf("restart_service: service_name contains shell-meaningful characters")
		}
		switch osClass {
		case "linux-server", "linux-workstation":
			return "shell", fmt.Sprintf("systemctl restart %s", p.ServiceName), nil
		case "windows-server", "windows-workstation":
			return "shell", fmt.Sprintf(`powershell.exe -NonInteractive -Command "Restart-Service -Name %s -Force"`, p.ServiceName), nil
		default:
			return "", "", fmt.Errorf("restart_service: unsupported os_class %q", osClass)
		}
	default:
		return "", "", fmt.Errorf("unknown command_type %q", commandType)
	}
}

// looksSafeServiceName mirrors playbooks/restart_service.go: alphanumeric +
// - _ . @, length-bounded. The Edge already validated this at Vantage
// enqueue time, but the agent runs the string as a shell argument so we
// re-check at dispatch time.
func looksSafeServiceName(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '-' || r == '_' || r == '.' || r == '@':
		default:
			return false
		}
	}
	return true
}

// truncate caps a string for inclusion in lifecycle messages. Vantage's
// command_queue.result_message is a brief operator-facing string; endpoint
// output stays on the Edge (Q4) so we are free to clip aggressively here.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.TrimRight(s[:n], "\x00") + "...[truncated]"
}
