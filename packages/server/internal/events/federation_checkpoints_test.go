package events

import (
	"testing"

	"vaporrmm/server/internal/db"
)

func TestLatestChainHead_Empty(t *testing.T) {
	setupTestDB(t)
	seq, sig, err := LatestChainHead()
	if err != nil {
		t.Fatalf("LatestChainHead: %v", err)
	}
	if seq != 0 || sig != "" {
		t.Errorf("empty audit log: got (%d, %q), want (0, \"\")", seq, sig)
	}
}

func TestLatestChainHead_ReturnsLatest(t *testing.T) {
	setupTestDB(t)
	AuditLogTenantSync("default", "u1", "act.one", "rt", "ri", "d1", "1.2.3.4")
	AuditLogTenantSync("default", "u1", "act.two", "rt", "ri", "d2", "1.2.3.4")
	AuditLogTenantSync("default", "u1", "act.three", "rt", "ri", "d3", "1.2.3.4")

	seq, sig, err := LatestChainHead()
	if err != nil {
		t.Fatalf("LatestChainHead: %v", err)
	}
	if seq != 3 {
		t.Errorf("seq = %d, want 3", seq)
	}
	if sig == "" {
		t.Errorf("signature is empty; chain head should be signed")
	}
	// The returned signature must be the actual head row's signature.
	var wantSig string
	if err := db.DB.QueryRow(`SELECT signature FROM audit_logs WHERE chain_seq = 3`).Scan(&wantSig); err != nil {
		t.Fatalf("read head sig: %v", err)
	}
	if sig != wantSig {
		t.Errorf("signature = %q, want head row's %q", sig, wantSig)
	}
}

// TestLatestChainHead_CompactionRecordHead is the forcing function for the
// recurring "chain-head computation ignores compaction" class: when the
// highest-seq row is a compaction record, the effective head signature is the
// end_sig it bridges to (the last deleted row's sig), NOT the compaction
// record's own signature. LatestChainHead must agree with loadLastAuditState,
// or Edge attests a head sig Vantage rejects as a chain mismatch.
func TestLatestChainHead_CompactionRecordHead(t *testing.T) {
	setupTestDB(t)
	for i := 0; i < 5; i++ {
		writeRow(t, "test.row", "d")
	}
	// The end_sig the chain bridges to is the signature of the last
	// (highest-seq) row before compaction.
	var lastSig string
	var lastTS int64
	if err := db.DB.QueryRow(`SELECT signature, created_at FROM audit_logs WHERE tenant_id='default' ORDER BY chain_seq DESC LIMIT 1`).Scan(&lastSig, &lastTS); err != nil {
		t.Fatalf("read last row: %v", err)
	}
	// Compact ALL rows so the compaction record becomes the only row, and
	// therefore the chain head.
	deleted, crID, err := CompactAuditChainForTenant("default", lastTS+1)
	if err != nil {
		t.Fatalf("compact: %v", err)
	}
	if deleted != 5 {
		t.Fatalf("expected all 5 rows compacted, got %d", deleted)
	}
	var headAction, crOwnSig string
	if err := db.DB.QueryRow(`SELECT action FROM audit_logs ORDER BY chain_seq DESC LIMIT 1`).Scan(&headAction); err != nil {
		t.Fatalf("read head action: %v", err)
	}
	if headAction != AuditCompactionAction {
		t.Fatalf("head action = %q, want the compaction record as head", headAction)
	}
	if err := db.DB.QueryRow(`SELECT signature FROM audit_logs WHERE id = ?`, crID).Scan(&crOwnSig); err != nil {
		t.Fatalf("read CR own sig: %v", err)
	}

	seq, sig, err := LatestChainHead()
	if err != nil {
		t.Fatalf("LatestChainHead: %v", err)
	}
	if sig != lastSig {
		t.Errorf("LatestChainHead sig = %q, want bridged end_sig %q", sig, lastSig)
	}
	if sig == crOwnSig {
		t.Errorf("LatestChainHead returned the compaction record's own signature; must return the bridged end_sig")
	}
	if seq <= 0 {
		t.Errorf("seq = %d, want positive", seq)
	}
	// Must agree with the writer's view of the head.
	wantSig, wantSeq, err := loadLastAuditState("default")
	if err != nil {
		t.Fatalf("loadLastAuditState: %v", err)
	}
	if sig != wantSig || seq != wantSeq {
		t.Errorf("LatestChainHead (%d,%q) disagrees with loadLastAuditState (%d,%q)", seq, sig, wantSeq, wantSig)
	}
}

func TestRecordVantageChainCheckpoint_EmptySignature(t *testing.T) {
	setupTestDB(t)
	if err := RecordVantageChainCheckpoint(5, "", "poll"); err == nil {
		t.Fatal("expected error for empty signature")
	}
}

func TestRecordVantageChainCheckpoint_NonPositiveSeq(t *testing.T) {
	setupTestDB(t)
	if err := RecordVantageChainCheckpoint(0, "sig", "poll"); err == nil {
		t.Fatal("expected error for non-positive seq")
	}
}

func TestRecordVantageChainCheckpoint_HappyPath(t *testing.T) {
	setupTestDB(t)
	if err := RecordVantageChainCheckpoint(42, "vansig", "poll"); err != nil {
		t.Fatalf("RecordVantageChainCheckpoint: %v", err)
	}
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM vantage_audit_checkpoints`).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 1 {
		t.Fatalf("rows = %d, want 1", n)
	}
	var seq int64
	var sig, during string
	if err := db.DB.QueryRow(
		`SELECT chain_seq, signature, recorded_during FROM vantage_audit_checkpoints LIMIT 1`,
	).Scan(&seq, &sig, &during); err != nil {
		t.Fatalf("read row: %v", err)
	}
	if seq != 42 || sig != "vansig" || during != "poll" {
		t.Errorf("row = (%d, %q, %q), want (42, \"vansig\", \"poll\")", seq, sig, during)
	}
}

// Append-only: the same head recorded twice yields two rows (no UNIQUE
// rejection). This is the property that makes chain_seq deliberately
// non-unique here.
func TestRecordVantageChainCheckpoint_AppendOnlyAllowsRepeat(t *testing.T) {
	setupTestDB(t)
	for i := 0; i < 3; i++ {
		if err := RecordVantageChainCheckpoint(7, "samehead", "poll"); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM vantage_audit_checkpoints WHERE chain_seq = 7`).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 3 {
		t.Errorf("rows = %d, want 3 (append-only allows repeat observations)", n)
	}
}

// Schema-layer guarantee (F3 audit phase 1): the table rejects
// chain_seq <= 0 and empty signature independently of the Go-level
// validation in RecordVantageChainCheckpoint, so a future code path that
// skips that helper can't corrupt the attestation log.
func TestVantageCheckpoints_SchemaRejectsInvalid(t *testing.T) {
	setupTestDB(t)
	if _, err := db.DB.Exec(
		`INSERT INTO vantage_audit_checkpoints (chain_seq, signature, recorded_at) VALUES (?, ?, ?)`,
		0, "sig", 1,
	); err == nil {
		t.Error("schema accepted chain_seq=0; CHECK (chain_seq > 0) missing")
	}
	if _, err := db.DB.Exec(
		`INSERT INTO vantage_audit_checkpoints (chain_seq, signature, recorded_at) VALUES (?, ?, ?)`,
		5, "", 1,
	); err == nil {
		t.Error("schema accepted empty signature; CHECK (signature <> '') missing")
	}
}
