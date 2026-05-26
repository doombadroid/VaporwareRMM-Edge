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
