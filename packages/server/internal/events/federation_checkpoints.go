package events

import (
	"database/sql"
	"errors"
	"time"

	"vaporrmm/server/internal/db"
)

// LatestChainHead returns the most recent audit chain entry's (seq,
// signature). The federation client uses it to attest Edge's chain state
// to Vantage on every poll/events request (#22 Q9). Returns (0, "", nil)
// when the audit log is empty.
//
// F3 audit note (phases 1 & 2): Edge assigns chain_seq PER TENANT (see
// loadLastAuditState). This query is intentionally GLOBAL — it takes the
// row with the highest chain_seq across all tenants — matching the locked
// F3 spec. A federated Edge is effectively single-tenant (one Edge ↔ one
// Vantage ↔ one tenant, #22 Q3/Q8), so the global head equals that
// tenant's head. If an Edge ever federates while genuinely multi-tenant,
// this needs a tenant predicate plus a way for Edge to learn its
// federated tenant_id locally. Flagged; not a blocker for the locked
// topology. F3 computes no signatures — it only reads existing ones.
func LatestChainHead() (seq int64, signature string, err error) {
	err = db.DB.QueryRow(`
		SELECT chain_seq, signature FROM audit_logs
		ORDER BY chain_seq DESC LIMIT 1
	`).Scan(&seq, &signature)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", nil
	}
	if err != nil {
		return 0, "", err
	}
	return seq, signature, nil
}

// RecordVantageChainCheckpoint stores Vantage's chain head as reported in
// a poll response (cross-attestation, #22 Q9). vantage_audit_checkpoints
// is append-only: the same (chain_seq, signature) is recorded on every
// poll until Vantage's chain advances, so there is deliberately no UNIQUE
// constraint — the table is an observation log, not a chain.
//
// It validates the head defensively (Vantage always returns a real one,
// but a 0/empty value would silently corrupt the attestation record).
func RecordVantageChainCheckpoint(seq int64, signature, recordedDuring string) error {
	if signature == "" {
		return errors.New("vantage checkpoint signature is empty")
	}
	if seq <= 0 {
		return errors.New("vantage checkpoint seq must be positive")
	}
	_, err := db.DB.Exec(`
		INSERT INTO vantage_audit_checkpoints (chain_seq, signature, recorded_at, recorded_during)
		VALUES (?, ?, ?, ?)
	`, seq, signature, time.Now().Unix(), recordedDuring)
	return err
}
