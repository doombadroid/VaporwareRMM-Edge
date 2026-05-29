package federation

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"vaporrmm/server/internal/db"
	"vaporrmm/server/internal/events"
)

// setupIntegrationDB stands up a real (SQLite temp, or shared Postgres
// when DATABASE_URL is set) database so the production events-backed chain
// head + checkpoint wiring runs for real. Mirrors events.setupTestDB.
func setupIntegrationDB(t *testing.T) {
	t.Helper()
	// Stash the TestMain-shared db.DB so we can restore it on cleanup.
	// Re-running db.Init() in cleanup created subtly-different SQLite
	// memory instances; preserving the original pointer is simpler.
	oldDB := db.DB
	if os.Getenv("DATABASE_URL") == "" {
		os.Setenv("DATABASE_PATH", filepath.Join(t.TempDir(), "fed_integration.db"))
	}
	if err := db.Init(); err != nil {
		t.Fatalf("db init: %v", err)
	}
	if err := db.ResetForTests(); err != nil {
		t.Fatalf("db reset: %v", err)
	}
	t.Cleanup(func() {
		if db.DB != nil && os.Getenv("DATABASE_URL") == "" {
			db.DB.Close()
		}
		db.DB = oldDB
	})
}

// mockVantage is a stateful in-memory stand-in for the Vantage federation
// endpoints. Behaviour (rotation, version refusal) is flipped by the test
// between phases; request observations are recorded for assertions.
type mockVantage struct {
	mu sync.Mutex

	registerCount int
	pollCount     int
	eventsCount   int

	lastPollToken  string
	lastPollSeq    int64
	lastEventToken string
	eventTypes     []string

	currentToken string // the token Vantage currently considers valid
	rotateTo     string // non-empty => next poll rotates to this token
	refuse426    bool   // true => polls return 426
}

func newMockVantage() *mockVantage {
	return &mockVantage{currentToken: "vet_initial"}
}

func (m *mockVantage) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/edge/register", m.register)
	mux.HandleFunc("/api/edge/poll", m.poll)
	mux.HandleFunc("/api/edge/events", m.events)
	return mux
}

func bearerOf(r *http.Request) string {
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	const scheme = "bearer "
	if len(h) >= len(scheme) && strings.EqualFold(h[:len(scheme)], scheme) {
		return strings.TrimSpace(h[len(scheme):])
	}
	return ""
}

func (m *mockVantage) register(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	m.registerCount++
	tok := m.currentToken
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"edge_id":               "edge-integration-1",
		"edge_token":            tok,
		"token_expires_at":      time.Now().Add(30 * 24 * time.Hour).Unix(),
		"poll_interval_seconds": 15,
	})
}

func (m *mockVantage) poll(w http.ResponseWriter, r *http.Request) {
	var body struct {
		EdgeVersion    string `json:"edge_version"`
		AuditChainHead struct {
			Seq       int64  `json:"seq"`
			Signature string `json:"signature"`
		} `json:"audit_chain_head"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)

	m.mu.Lock()
	m.pollCount++
	m.lastPollToken = bearerOf(r)
	m.lastPollSeq = body.AuditChainHead.Seq
	refuse := m.refuse426
	rotateTo := m.rotateTo
	m.rotateTo = ""
	if rotateTo != "" {
		m.currentToken = rotateTo
	}
	m.mu.Unlock()

	if refuse {
		writeJSON(w, http.StatusUpgradeRequired, map[string]any{
			"error":                "edge version below minimum required",
			"code":                 "edge_version_below_minimum",
			"required_min_version": "9.9.9",
			"current_version":      body.EdgeVersion,
		})
		return
	}

	resp := map[string]any{
		"vantage_version":           "0.1.0",
		"audit_chain_head":          map[string]any{"seq": 678, "signature": "vansig"},
		"commands":                  []any{},
		"cancel_signal_complete":    true,
		"next_poll_after_seconds":   0, // → runtime uses its (short) base interval
		"min_required_edge_version": "0.1.0",
	}
	if rotateTo != "" {
		resp["new_edge_token"] = rotateTo
		resp["new_token_expires_at"] = time.Now().Add(30 * 24 * time.Hour).Unix()
	} else {
		resp["new_edge_token"] = nil
	}
	writeJSON(w, http.StatusOK, resp)
}

func (m *mockVantage) events(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Events []struct {
			Type string `json:"type"`
		} `json:"events"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	m.mu.Lock()
	m.eventsCount++
	m.lastEventToken = bearerOf(r)
	for _, e := range body.Events {
		m.eventTypes = append(m.eventTypes, e.Type)
	}
	n := len(body.Events)
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"accepted": n, "rejected": []any{}})
}

func (m *mockVantage) polls() int           { m.mu.Lock(); defer m.mu.Unlock(); return m.pollCount }
func (m *mockVantage) events_() int         { m.mu.Lock(); defer m.mu.Unlock(); return m.eventsCount }
func (m *mockVantage) lastToken() string    { m.mu.Lock(); defer m.mu.Unlock(); return m.lastPollToken }
func (m *mockVantage) lastSeq() int64       { m.mu.Lock(); defer m.mu.Unlock(); return m.lastPollSeq }
func (m *mockVantage) setRotate(tok string) { m.mu.Lock(); m.rotateTo = tok; m.mu.Unlock() }
func (m *mockVantage) setRefuse(v bool)     { m.mu.Lock(); m.refuse426 = v; m.mu.Unlock() }

// TestFederation_F3_FullFlow drives the Edge federation client through the
// whole F3 lifecycle against a mock Vantage and a real audit-chain DB:
// bootstrap → poll → events → token rotation → version refusal → stop.
func TestFederation_F3_FullFlow(t *testing.T) {
	setupIntegrationDB(t)

	mv := newMockVantage()
	srv := httptest.NewTLSServer(mv.handler())
	defer srv.Close()

	dir := t.TempDir()
	tokenStore := NewFileTokenStore(filepath.Join(dir, "token.json"))
	var rt *Runtime

	deps := bootstrapDeps{
		ts:          &fakeTailscale{id: "node-int", ip: "100.64.0.50"},
		tokenStore:  tokenStore,
		httpClient:  srv.Client(),
		hostname:    func() (string, error) { return "edge-int", nil },
		edgeVersion: "0.1.0",
		configPath:  filepath.Join(dir, "federation.json"),
		jwtKeyPath:  filepath.Join(dir, "jwt.enc"),
		// Real audit write so the chain head is seeded (Vantage 400s on an
		// empty chain head — exactly what F3's first poll must avoid).
		auditPaired: func(edgeID, vantageURL string) {
			events.AuditLogTenantSync("default", "system", "federation.paired", "federation", edgeID, "paired with "+vantageURL, "")
		},
		startLoop: func(c *Client, _ time.Duration, _ string) {
			rt = NewRuntime(c, 20*time.Millisecond) // fast for test; ignore registered interval
			rt.Start(context.Background())
		},
	}

	// Step 1-2: bootstrap from a bundle pointing at the mock Vantage.
	bundle := testBundle(srv.URL, testEd25519PEM(t))
	if err := bootstrapWith(context.Background(), bundle, deps); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if rt == nil {
		t.Fatal("runtime not started by bootstrap")
	}
	defer rt.Stop()

	if tok, _, err := tokenStore.Get(); err != nil || tok != "vet_initial" {
		t.Fatalf("edge token not persisted: tok=%q err=%v", tok, err)
	}

	// Step 3: a poll lands with the bearer token and a seeded chain head.
	if !waitFor(t, 2*time.Second, func() bool { return mv.polls() >= 1 }) {
		t.Fatal("no poll observed")
	}
	if got := mv.lastToken(); got != "vet_initial" {
		t.Errorf("poll Authorization token = %q, want vet_initial", got)
	}
	if seq := mv.lastSeq(); seq < 1 {
		t.Errorf("poll chain head seq = %d, want >= 1 (bootstrap seeds the chain)", seq)
	}

	// Step 4: an out-of-band event reaches Vantage.
	if err := rt.SendEvent(context.Background(), Event{
		CorrelationID: "c1", Type: "command_result", OccurredAt: time.Now().Unix(), Payload: json.RawMessage(`{}`),
	}); err != nil {
		t.Fatalf("SendEvent: %v", err)
	}
	if mv.events_() < 1 {
		t.Errorf("event not received by Vantage")
	}

	// Step 5: rotation. Vantage's next poll response carries a new token;
	// the client must atomically persist it and use it on the next poll.
	mv.setRotate("vet_rotated")
	if !waitFor(t, 2*time.Second, func() bool {
		tok, _, _ := tokenStore.Get()
		return tok == "vet_rotated"
	}) {
		t.Fatal("rotated token was not atomically persisted to the token store")
	}
	if !waitFor(t, 2*time.Second, func() bool { return mv.lastToken() == "vet_rotated" }) {
		t.Fatal("subsequent poll did not present the rotated token")
	}

	// Step 6: version refusal (426). The loop must log and continue, not die.
	pollsBefore := mv.polls()
	mv.setRefuse(true)
	if !waitFor(t, 2*time.Second, func() bool { return mv.polls() >= pollsBefore+2 }) {
		t.Fatal("poll loop stopped after a 426 refusal")
	}
	if rt.IsConnected() {
		t.Errorf("IsConnected = true during sustained 426 refusal")
	}
	// Clearing the refusal recovers without intervention.
	mv.setRefuse(false)
	if !waitFor(t, 2*time.Second, func() bool { return rt.IsConnected() }) {
		t.Fatal("did not recover after 426 cleared")
	}

	// Step 7: clean shutdown.
	done := make(chan struct{})
	go func() { rt.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop did not return within 2s")
	}
}
