package federation

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"vaporrmm/server/internal/db"

	"github.com/google/uuid"
)

// DBCommandStore is the production CommandStore: a thin adapter over the
// commands table created in migration 054. Wired in by federation/wiring.go.
//
// Single-process Edge (#22 Q10) — no internal concurrency control beyond
// what Postgres/SQLite already provide for the UPDATE/INSERT statements.
//
// tenantID is the paired tenant: LookupDevice + QueueAgentCommand filter
// devices by it so a Vantage command naming a foreign-tenant endpoint_id
// resolves to exists=false (codex review of PR #26 round 4 #3). The
// dispatcher then maps it to dispatchFailureEndpointUnknown rather than
// queueing a restart on the wrong tenant's device.
type DBCommandStore struct {
	tenantID string
}

// NewDBCommandStore constructs a DBCommandStore scoped to the paired
// tenant. tenantID="" is accepted for tests/legacy single-tenant Edges and
// matches any tenant — production wiring sets it from FederationConfig.
func NewDBCommandStore(tenantID string) *DBCommandStore {
	return &DBCommandStore{tenantID: tenantID}
}

// PersistReceived inserts each command in state 'received' with received_at
// = now. ON CONFLICT (correlation_id) DO NOTHING dedupes Vantage re-
// deliveries (Decision 4) — the returned slice carries only correlation_ids
// the INSERT actually wrote.
//
// One statement per command on purpose: ON CONFLICT ... RETURNING gives
// per-row "actually inserted" feedback without needing to read RowsAffected
// across a multi-row INSERT (which would conflate inserts and skipped
// duplicates). The Edge runs one poll cycle per 15s and Vantage's command
// delivery cap is 50, so the loop ceiling is bounded.
func (*DBCommandStore) PersistReceived(ctx context.Context, cmds []Command) ([]string, error) {
	now := time.Now().Unix()
	newIDs := make([]string, 0, len(cmds))
	for _, cmd := range cmds {
		res, err := db.DB.Exec(`
			INSERT INTO commands (
				correlation_id, target_endpoint_id, command_type, command_params,
				state, received_at
			) VALUES (?, ?, ?, ?, 'received', ?)
			ON CONFLICT (correlation_id) DO NOTHING`,
			cmd.CorrelationID, cmd.TargetEndpointID, cmd.CommandType,
			string(cmd.CommandParams), now,
		)
		if err != nil {
			return nil, fmt.Errorf("commands: persist received %s: %w", cmd.CorrelationID, err)
		}
		ra, raerr := res.RowsAffected()
		if raerr != nil {
			return nil, fmt.Errorf("commands: persist received %s: rows affected: %w", cmd.CorrelationID, raerr)
		}
		if ra > 0 {
			newIDs = append(newIDs, cmd.CorrelationID)
		}
	}
	return newIDs, nil
}

// MarkAcked stamps acked_at = now for the supplied correlation_ids. The
// dispatcher only picks rows whose acked_at IS NOT NULL (codex review of
// PR #26 round 4 #2). Called after a successful /api/edge/commands/ack;
// an ack failure leaves the column NULL and the next poll's re-ack
// flips it on retry.
//
// Idempotent: re-stamping a row already acked is a no-op (the timestamp
// would only move forward; we keep the original ack-success time so the
// telemetry stays truthful).
func (*DBCommandStore) MarkAcked(ctx context.Context, correlationIDs []string, ackedAt int64) error {
	if len(correlationIDs) == 0 {
		return nil
	}
	for _, cid := range correlationIDs {
		if _, err := db.DB.Exec(`
			UPDATE commands SET acked_at = ?
			WHERE correlation_id = ? AND acked_at IS NULL`,
			ackedAt, cid,
		); err != nil {
			return fmt.Errorf("commands: mark acked %s: %w", cid, err)
		}
	}
	return nil
}

// PickReceived returns up to limit state='received' commands ordered by
// received_at ASC so older rows drain first.
func (*DBCommandStore) PickReceived(ctx context.Context, limit int) ([]ReceivedCommand, error) {
	rows, err := db.DB.Query(`
		SELECT correlation_id, target_endpoint_id, command_type, command_params, received_at
		FROM commands
		WHERE state = 'received' AND acked_at IS NOT NULL
		ORDER BY received_at ASC
		LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("commands: pick received: %w", err)
	}
	defer rows.Close()
	out := []ReceivedCommand{}
	for rows.Next() {
		var cmd ReceivedCommand
		var params string
		if err := rows.Scan(&cmd.CorrelationID, &cmd.TargetEndpointID, &cmd.CommandType, &params, &cmd.ReceivedAt); err != nil {
			return nil, fmt.Errorf("commands: pick received scan: %w", err)
		}
		cmd.CommandParams = json.RawMessage(params)
		out = append(out, cmd)
	}
	return out, rows.Err()
}

// PickInFlight returns commands awaiting agent result.
func (*DBCommandStore) PickInFlight(ctx context.Context, limit int) ([]InFlightCommand, error) {
	rows, err := db.DB.Query(`
		SELECT correlation_id, target_endpoint_id, command_type, command_params,
		       delivered_to_endpoint_at, COALESCE(agent_cmd_id, '')
		FROM commands
		WHERE state = 'delivered_to_endpoint'
		ORDER BY delivered_to_endpoint_at ASC
		LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("commands: pick in-flight: %w", err)
	}
	defer rows.Close()
	out := []InFlightCommand{}
	for rows.Next() {
		var cmd InFlightCommand
		var params string
		var dteAt sql.NullInt64
		if err := rows.Scan(&cmd.CorrelationID, &cmd.TargetEndpointID, &cmd.CommandType, &params, &dteAt, &cmd.AgentCmdID); err != nil {
			return nil, fmt.Errorf("commands: pick in-flight scan: %w", err)
		}
		cmd.CommandParams = json.RawMessage(params)
		if dteAt.Valid {
			cmd.DeliveredToEndpointAt = dteAt.Int64
		}
		out = append(out, cmd)
	}
	return out, rows.Err()
}

// LookupDevice resolves target_endpoint_id → (os_class, hostname). The
// hostname is the agent-poll path's :hostname segment (devices.hostname).
//
// Tenant-scoped (codex review of PR #26 round 4 #3): a device id that does
// not belong to the paired tenantID returns exists=false. An empty
// tenantID (test wiring / legacy single-tenant Edge) skips the filter.
func (s *DBCommandStore) LookupDevice(ctx context.Context, deviceID string) (string, string, bool, error) {
	var osClass sql.NullString
	var hostname string
	var err error
	if s.tenantID == "" {
		err = db.DB.QueryRow(`SELECT os_class, hostname FROM devices WHERE id = ?`, deviceID).Scan(&osClass, &hostname)
	} else {
		err = db.DB.QueryRow(`SELECT os_class, hostname FROM devices WHERE id = ? AND tenant_id = ?`,
			deviceID, s.tenantID).Scan(&osClass, &hostname)
	}
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", "", false, nil
	case err != nil:
		return "", "", false, fmt.Errorf("commands: lookup device %s: %w", deviceID, err)
	}
	return osClass.String, hostname, true, nil
}

// QueueAgentCommand inserts a device_commands row in 'pending' status AND
// stores its id on the federation commands row's agent_cmd_id column —
// atomically in one tx (codex review of PR #26 round 2 #2). The agent's
// GET /agent/:hostname/commands handler picks the row up on its next
// poll.
//
// Payload shape (codex review of PR #26 round 1 #3): the agent decodes
// device_commands.payload as the full CommandRequest envelope (id, type,
// payload{command}, created_at) — NOT just {"command": ...}. The dashboard
// command path already marshals the full envelope; F4b matches that wire
// shape so real agents accept the command instead of rejecting it as
// unsupported and timing out as agent_unreachable.
func (s *DBCommandStore) QueueAgentCommand(ctx context.Context, correlationID, deviceID, cmdType, cmdBody string) (string, error) {
	if cmdBody == "" {
		return "", fmt.Errorf("commands: queue agent command: empty body (unsupported os_class?)")
	}
	cmdID := uuid.New().String()
	now := time.Now().Unix()
	envelope := map[string]any{
		"id":         cmdID,
		"type":       cmdType,
		"payload":    map[string]string{"command": cmdBody},
		"created_at": time.Now().UTC().Format(time.RFC3339Nano),
	}
	payload, err := json.Marshal(envelope)
	if err != nil {
		return "", fmt.Errorf("commands: queue agent command: marshal payload: %w", err)
	}
	tx, err := db.DB.Begin()
	if err != nil {
		return "", fmt.Errorf("commands: queue agent command: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	// Codex round 3 #2: the INSERT ... SELECT ... FROM devices affects zero
	// rows if the target device was deleted/deduplicated between LookupDevice
	// and this tx. Without the RowsAffected check the tx would still commit
	// (the UPDATE below is unconditional), the dispatcher would emit
	// delivered_to_endpoint, then fail with agent_unreachable on the
	// non-existent device_commands row. Surface the missing-endpoint as a
	// queue failure so the dispatcher's caller marks the command failed with
	// endpoint_unknown instead of claiming a delivery that never happened.
	//
	// Codex round 4 #3: tenant filter on the SELECT guarantees that even if
	// LookupDevice was bypassed (programmer error / future caller) the row
	// will not be inserted with a foreign tenant's device.
	var res sql.Result
	if s.tenantID == "" {
		res, err = tx.Exec(db.DB.Q(`
			INSERT INTO device_commands (id, device_id, type, payload, status, created_at, tenant_id)
			SELECT ?, ?, ?, ?, 'pending', ?, COALESCE(d.tenant_id, 'default')
			FROM devices d WHERE d.id = ?`),
			cmdID, deviceID, cmdType, string(payload), now, deviceID,
		)
	} else {
		res, err = tx.Exec(db.DB.Q(`
			INSERT INTO device_commands (id, device_id, type, payload, status, created_at, tenant_id)
			SELECT ?, ?, ?, ?, 'pending', ?, d.tenant_id
			FROM devices d WHERE d.id = ? AND d.tenant_id = ?`),
			cmdID, deviceID, cmdType, string(payload), now, deviceID, s.tenantID,
		)
	}
	if err != nil {
		return "", fmt.Errorf("commands: queue agent command: insert device_commands: %w", err)
	}
	ra, raerr := res.RowsAffected()
	if raerr != nil {
		return "", fmt.Errorf("commands: queue agent command: rows affected: %w", raerr)
	}
	if ra == 0 {
		return "", ErrEndpointDisappeared
	}
	if _, err := tx.Exec(db.DB.Q(`
		UPDATE commands SET agent_cmd_id = ? WHERE correlation_id = ?`),
		cmdID, correlationID,
	); err != nil {
		return "", fmt.Errorf("commands: queue agent command: store agent_cmd_id: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commands: queue agent command: commit: %w", err)
	}
	return cmdID, nil
}

// WaitAgentCommand polls device_commands.status with exponential backoff
// (500ms → 1s → 2s → 4s cap) — same shape as the playbook bridge so a
// 100-concurrent-dispatch storm does not flood the DB. Returns the status
// + output; a deadline elapse returns (last_status, "", deadline-error).
func (*DBCommandStore) WaitAgentCommand(ctx context.Context, agentCmdID string, deadline time.Time) (string, string, error) {
	wait := 500 * time.Millisecond
	const maxWait = 4 * time.Second
	var lastStatus string
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return lastStatus, "", ctx.Err()
		default:
		}
		var status, output sql.NullString
		if err := db.DB.QueryRow(`SELECT status, COALESCE(output,'') FROM device_commands WHERE id = ?`, agentCmdID).Scan(&status, &output); err != nil {
			return lastStatus, "", fmt.Errorf("commands: wait agent command: %w", err)
		}
		lastStatus = status.String
		if status.String == "completed" || status.String == "failed" {
			return status.String, output.String, nil
		}
		time.Sleep(wait)
		if wait < maxWait {
			wait *= 2
			if wait > maxWait {
				wait = maxWait
			}
		}
	}
	return lastStatus, "", fmt.Errorf("commands: wait agent command %s: deadline elapsed (last status=%s)", agentCmdID, lastStatus)
}

// MarkDeliveredToEndpoint CAS-transitions received → delivered_to_endpoint.
func (*DBCommandStore) MarkDeliveredToEndpoint(ctx context.Context, correlationID string) (bool, error) {
	now := time.Now().Unix()
	res, err := db.DB.Exec(`
		UPDATE commands
		SET state = 'delivered_to_endpoint', delivered_to_endpoint_at = ?
		WHERE correlation_id = ? AND state = 'received'`,
		now, correlationID,
	)
	if err != nil {
		return false, fmt.Errorf("commands: mark delivered_to_endpoint %s: %w", correlationID, err)
	}
	ra, raerr := res.RowsAffected()
	if raerr != nil {
		return false, fmt.Errorf("commands: mark delivered_to_endpoint %s: rows affected: %w", correlationID, raerr)
	}
	return ra > 0, nil
}

// RecordEmittedState writes last_emitted_state after a successful event
// push. CAS on (correlation_id, state) prevents overwriting a later state's
// emission with a stale earlier one (an in-flight retry that races a fresh
// transition).
func (*DBCommandStore) RecordEmittedState(ctx context.Context, correlationID, state string) error {
	_, err := db.DB.Exec(`
		UPDATE commands SET last_emitted_state = ?
		WHERE correlation_id = ? AND state = ?`,
		state, correlationID, state,
	)
	if err != nil {
		return fmt.Errorf("commands: record emitted state %s/%s: %w", correlationID, state, err)
	}
	return nil
}

// PickStaleEmissions returns rows where state has advanced past
// last_emitted_state. state='received' is excluded — no event is emitted
// at that point. Ordered by received_at ASC so an offline-then-online
// Edge drains the backlog deterministically.
func (*DBCommandStore) PickStaleEmissions(ctx context.Context, limit int) ([]StaleEmission, error) {
	rows, err := db.DB.Query(`
		SELECT correlation_id, state, COALESCE(last_emitted_state, ''),
		       COALESCE(result_status, ''), COALESCE(result_message, ''),
		       COALESCE(delivered_to_endpoint_at, 0)
		FROM commands
		WHERE state != 'received'
		  AND (last_emitted_state IS NULL OR last_emitted_state != state)
		ORDER BY received_at ASC
		LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("commands: pick stale emissions: %w", err)
	}
	defer rows.Close()
	out := []StaleEmission{}
	for rows.Next() {
		var s StaleEmission
		if err := rows.Scan(&s.CorrelationID, &s.State, &s.LastEmittedState, &s.ResultStatus, &s.ResultMessage, &s.DeliveredToEndpointAt); err != nil {
			return nil, fmt.Errorf("commands: pick stale emissions scan: %w", err)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// GetAgentResult returns the current device_commands.status + output for the
// row identified by agentCmdID. exists=false means the row never existed
// (e.g. its insert was rolled back). Used by resumeInFlight to detect
// commands the agent completed while the dispatcher was offline so the
// federation command inherits the real terminal status (codex review of
// PR #26 round 3 #4).
func (*DBCommandStore) GetAgentResult(ctx context.Context, agentCmdID string) (string, string, bool, error) {
	var status, output sql.NullString
	err := db.DB.QueryRow(`
		SELECT status, COALESCE(output, '')
		FROM device_commands
		WHERE id = ?`, agentCmdID).Scan(&status, &output)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", "", false, nil
	case err != nil:
		return "", "", false, fmt.Errorf("commands: get agent result %s: %w", agentCmdID, err)
	}
	return status.String, output.String, true, nil
}

// CancelAgentCommand CAS-transitions a 'pending', not-yet-claimed
// device_commands row to 'failed'. Prevents a delayed-poll agent from
// still picking up and running a command that the dispatcher already
// gave up on (codex review of PR #26 round 1 #6).
//
// started_at IS NULL gate (codex review of PR #26 round 4 #5): the agent
// GET handler stamps started_at when it claims a row. Once claimed, the
// agent may be mid-execution and cancelling here would race the
// /results POST — let the agent's eventual terminal status win. The
// federation row's dispatch timeout still bounds how long Edge waits;
// after that elapses we report agent_unreachable but DO NOT clobber the
// agent's row.
func (*DBCommandStore) CancelAgentCommand(ctx context.Context, agentCmdID, reason string) error {
	now := time.Now().Unix()
	_, err := db.DB.Exec(`
		UPDATE device_commands
		SET status = 'failed', output = ?, finished_at = ?
		WHERE id = ? AND status = 'pending' AND started_at IS NULL`,
		"federation: "+reason, now, agentCmdID,
	)
	if err != nil {
		return fmt.Errorf("commands: cancel agent command %s: %w", agentCmdID, err)
	}
	return nil
}

// MarkCancelledIfReceived CAS-transitions received → cancelled.
func (*DBCommandStore) MarkCancelledIfReceived(ctx context.Context, correlationID, message string) (bool, error) {
	now := time.Now().Unix()
	res, err := db.DB.Exec(`
		UPDATE commands
		SET state = 'cancelled', result_status = 'cancelled', result_message = ?, terminal_at = ?
		WHERE correlation_id = ? AND state = 'received'`,
		message, now, correlationID,
	)
	if err != nil {
		return false, fmt.Errorf("commands: mark cancelled-if-received %s: %w", correlationID, err)
	}
	ra, raerr := res.RowsAffected()
	if raerr != nil {
		return false, fmt.Errorf("commands: mark cancelled-if-received %s: rows affected: %w", correlationID, raerr)
	}
	return ra > 0, nil
}

// MarkResult CAS-transitions any non-terminal state → succeeded|failed|cancelled.
func (*DBCommandStore) MarkResult(ctx context.Context, correlationID, status, message string) (bool, error) {
	if status != "succeeded" && status != "failed" && status != "cancelled" {
		return false, fmt.Errorf("commands: mark result %s: invalid status %q", correlationID, status)
	}
	now := time.Now().Unix()
	res, err := db.DB.Exec(`
		UPDATE commands
		SET state = ?, result_status = ?, result_message = ?, terminal_at = ?
		WHERE correlation_id = ? AND state NOT IN ('succeeded', 'failed', 'cancelled')`,
		status, status, message, now, correlationID,
	)
	if err != nil {
		return false, fmt.Errorf("commands: mark result %s: %w", correlationID, err)
	}
	ra, raerr := res.RowsAffected()
	if raerr != nil {
		return false, fmt.Errorf("commands: mark result %s: rows affected: %w", correlationID, raerr)
	}
	return ra > 0, nil
}
