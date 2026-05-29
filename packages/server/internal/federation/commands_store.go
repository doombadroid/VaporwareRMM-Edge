package federation

import (
	"context"
	"fmt"
	"time"

	"vaporrmm/server/internal/db"
)

// DBCommandStore is the production CommandStore: a thin adapter over the
// commands table created in migration 054. Wired in by federation/wiring.go.
//
// Single-process Edge (#22 Q10) — no internal concurrency control beyond
// what Postgres/SQLite already provide for the UPDATE/INSERT statements.
type DBCommandStore struct{}

// NewDBCommandStore constructs a DBCommandStore. There is no per-store
// state; the type is a marker so the runtime can be configured with a
// CommandStore interface value rather than reaching into db.DB directly.
func NewDBCommandStore() *DBCommandStore { return &DBCommandStore{} }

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
func (DBCommandStore) PersistReceived(ctx context.Context, cmds []Command) ([]string, error) {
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
