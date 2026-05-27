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
// Compaction awareness: when the highest-seq row is a compaction record,
// the effective chain head signature is the end_sig it bridges to (the
// signature of the last deleted row), NOT the compaction record's own
// signature. This MUST match loadLastAuditState — both the writer (next
// chain link) and Vantage (cross-attestation) treat end_sig as the head,
// so attesting the compaction record's own sig would be rejected as a
// chain mismatch (codex round 7).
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
	var sigN sql.NullString
	var seqN sql.NullInt64
	var actionN sql.NullString
	var detailsN sql.NullString
	err = db.DB.QueryRow(`
		SELECT signature, chain_seq, action, details FROM audit_logs
		ORDER BY chain_seq DESC LIMIT 1
	`).Scan(&sigN, &seqN, &actionN, &detailsN)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", nil
	}
	if err != nil {
		return 0, "", err
	}
	if seqN.Valid {
		seq = seqN.Int64
	}
	if actionN.Valid && actionN.String == AuditCompactionAction && detailsN.Valid {
		if end := compactionEndSig(detailsN.String); end != "" {
			return seq, end, nil
		}
	}
	if sigN.Valid {
		signature = sigN.String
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
