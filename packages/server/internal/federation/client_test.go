package federation

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---- in-memory fakes ----

type memTokenStore struct {
	mu         sync.Mutex
	token      string
	expiresAt  time.Time
	setCalls   int
	clearCalls int
	setErr     error
	getErr     error
}

func (m *memTokenStore) Get() (string, time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.token, m.expiresAt, m.getErr
}
func (m *memTokenStore) Set(token string, expiresAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.setErr != nil {
		return m.setErr
	}
	m.token, m.expiresAt, m.setCalls = token, expiresAt, m.setCalls+1
	return nil
}
func (m *memTokenStore) Clear() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.token, m.expiresAt = "", time.Time{}
	m.clearCalls++
	return nil
}
func (m *memTokenStore) clearCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.clearCalls
}
func (m *memTokenStore) snapshot() (string, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.token, m.setCalls
}

type memChainHead struct {
	seq int64
	sig string
	err error
}

func (m *memChainHead) LatestChainHead() (int64, string, error) { return m.seq, m.sig, m.err }

type checkpointCall struct {
	seq    int64
	sig    string
	during string
}

type memCheckpoint struct {
	mu    sync.Mutex
	calls []checkpointCall
	err   error
}

func (m *memCheckpoint) RecordVantageChainCheckpoint(seq int64, sig, during string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return m.err
	}
	m.calls = append(m.calls, checkpointCall{seq, sig, during})
	return nil
}
func (m *memCheckpoint) snapshot() []checkpointCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]checkpointCall, len(m.calls))
	copy(out, m.calls)
	return out
}

func newTestClient(t *testing.T, h http.HandlerFunc, ts *memTokenStore, ch *memChainHead, cp *memCheckpoint) (*Client, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c := NewClient(Config{
		VantageURL:  srv.URL,
		EdgeVersion: "0.1.0",
		HTTPClient:  srv.Client(),
		TokenStore:  ts,
		ChainHead:   ch,
		Checkpoint:  cp,
	})
	return c, srv
}

// ---- Register ----

func TestRegister_HappyPath_StoresToken(t *testing.T) {
	ts := &memTokenStore{}
	var gotPath, gotMethod string
	var gotReq RegisterRequest
	h := func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotMethod = r.URL.Path, r.Method
		_ = json.NewDecoder(r.Body).Decode(&gotReq)
		// Unauth endpoint: no Authorization header expected.
		if r.Header.Get("Authorization") != "" {
			t.Errorf("register must not send Authorization header")
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"edge_id":               "edge-uuid-1",
			"edge_token":            "vet_abc123",
			"token_expires_at":      time.Now().Add(30 * 24 * time.Hour).Unix(),
			"poll_interval_seconds": 15,
		})
	}
	c, _ := newTestClient(t, h, ts, &memChainHead{}, &memCheckpoint{})

	resp, err := c.Register(context.Background(), RegisterRequest{
		EnrollmentToken: "vrt_enroll", EdgeVersion: "0.1.0",
		EdgeHostname: "edge-acme-hq", TailnetIdentity: "node-x", TailnetIP: "100.64.0.5",
	})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if gotPath != "/api/edge/register" || gotMethod != http.MethodPost {
		t.Errorf("path/method = %s %s", gotMethod, gotPath)
	}
	if gotReq.EnrollmentToken != "vrt_enroll" || gotReq.TailnetIP != "100.64.0.5" {
		t.Errorf("request body not transmitted: %+v", gotReq)
	}
	if resp.EdgeToken != "vet_abc123" || resp.EdgeID != "edge-uuid-1" {
		t.Errorf("response = %+v", resp)
	}
	if tok, calls := ts.snapshot(); tok != "vet_abc123" || calls != 1 {
		t.Errorf("token not persisted atomically: token=%q setCalls=%d", tok, calls)
	}
}

func TestRegister_401_EnrollmentInvalid(t *testing.T) {
	c, _ := newTestClient(t, statusHandler(http.StatusUnauthorized, `{"error":"unknown enrollment token"}`),
		&memTokenStore{}, &memChainHead{}, &memCheckpoint{})
	_, err := c.Register(context.Background(), RegisterRequest{EnrollmentToken: "x", EdgeVersion: "0.1.0"})
	if !errors.Is(err, ErrEnrollmentInvalid) {
		t.Fatalf("want ErrEnrollmentInvalid, got %v", err)
	}
}

func TestRegister_409_EnrollmentConsumed(t *testing.T) {
	c, _ := newTestClient(t, statusHandler(http.StatusConflict, `{"error":"enrollment token already consumed"}`),
		&memTokenStore{}, &memChainHead{}, &memCheckpoint{})
	_, err := c.Register(context.Background(), RegisterRequest{EnrollmentToken: "x", EdgeVersion: "0.1.0"})
	if !errors.Is(err, ErrEnrollmentConsumed) {
		t.Fatalf("want ErrEnrollmentConsumed, got %v", err)
	}
}

func TestRegister_426_VersionTooOld(t *testing.T) {
	body := `{"error":"edge version below minimum required","code":"edge_version_below_minimum","required_min_version":"0.2.0","current_version":"0.1.0"}`
	c, _ := newTestClient(t, statusHandler(http.StatusUpgradeRequired, body),
		&memTokenStore{}, &memChainHead{}, &memCheckpoint{})
	_, err := c.Register(context.Background(), RegisterRequest{EnrollmentToken: "x", EdgeVersion: "0.1.0"})
	if !errors.Is(err, ErrVersionTooOld) {
		t.Fatalf("want ErrVersionTooOld, got %v", err)
	}
	var vre *VersionRefusedError
	if !errors.As(err, &vre) || vre.RequiredMinVersion != "0.2.0" || vre.CurrentVersion != "0.1.0" {
		t.Fatalf("version fields not surfaced: %v", err)
	}
}

func TestRegister_429_RateLimited(t *testing.T) {
	h := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "12")
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "rate limit exceeded", "code": 429})
	}
	c, _ := newTestClient(t, h, &memTokenStore{}, &memChainHead{}, &memCheckpoint{})
	_, err := c.Register(context.Background(), RegisterRequest{EnrollmentToken: "x", EdgeVersion: "0.1.0"})
	if !errors.Is(err, ErrRateLimited) {
		t.Fatalf("want ErrRateLimited, got %v", err)
	}
	var rle *RateLimitedError
	if !errors.As(err, &rle) || rle.RetryAfter != 12*time.Second {
		t.Fatalf("Retry-After not parsed: %v", err)
	}
}

func registerOK(edgeID, edgeToken string, expiresAt int64) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"edge_id": edgeID, "edge_token": edgeToken,
			"token_expires_at": expiresAt, "poll_interval_seconds": 15,
		})
	}
}

func TestClient_Register_RejectsEmptyToken(t *testing.T) {
	ts := &memTokenStore{}
	c, _ := newTestClient(t, registerOK("e123", "", time.Now().Add(time.Hour).Unix()), ts, &memChainHead{}, &memCheckpoint{})
	_, err := c.Register(context.Background(), RegisterRequest{EnrollmentToken: "vrt_x", EdgeVersion: "0.1.0"})
	if !errors.Is(err, ErrProtocolViolation) {
		t.Fatalf("want ErrProtocolViolation, got %v", err)
	}
	if _, calls := ts.snapshot(); calls != 0 {
		t.Errorf("TokenStore.Set must not be called on empty edge_token (calls=%d)", calls)
	}
}

func TestClient_Register_RejectsMissingEdgeID(t *testing.T) {
	ts := &memTokenStore{}
	c, _ := newTestClient(t, registerOK("", "vet_abc", time.Now().Add(time.Hour).Unix()), ts, &memChainHead{}, &memCheckpoint{})
	_, err := c.Register(context.Background(), RegisterRequest{EnrollmentToken: "vrt_x", EdgeVersion: "0.1.0"})
	if !errors.Is(err, ErrProtocolViolation) {
		t.Fatalf("want ErrProtocolViolation, got %v", err)
	}
	if _, calls := ts.snapshot(); calls != 0 {
		t.Errorf("TokenStore.Set must not be called on missing edge_id (calls=%d)", calls)
	}
}

func TestClient_Register_RejectsExpiredToken(t *testing.T) {
	ts := &memTokenStore{}
	c, _ := newTestClient(t, registerOK("e123", "vet_abc", time.Now().Add(-time.Hour).Unix()), ts, &memChainHead{}, &memCheckpoint{})
	_, err := c.Register(context.Background(), RegisterRequest{EnrollmentToken: "vrt_x", EdgeVersion: "0.1.0"})
	if !errors.Is(err, ErrProtocolViolation) {
		t.Fatalf("want ErrProtocolViolation, got %v", err)
	}
	if _, calls := ts.snapshot(); calls != 0 {
		t.Errorf("TokenStore.Set must not be called on already-expired token (calls=%d)", calls)
	}
}

// TestClient_AllRequiredResponseFieldsValidated is the forcing function for
// the recurring "unvalidated Vantage response field" class (rounds 6, 7):
// for every required field of every response, an empty/zero value must yield
// ErrProtocolViolation. Adding a required field requires a row here.
func TestClient_AllRequiredResponseFieldsValidated(t *testing.T) {
	future := time.Now().Add(time.Hour).Unix()
	past := time.Now().Add(-time.Hour).Unix()
	validChain := func() map[string]any { return map[string]any{"seq": 1, "signature": "s"} }
	call := func(endpoint string, body map[string]any) error {
		ts := &memTokenStore{token: "vet_live", expiresAt: time.Now().Add(time.Hour)}
		c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) { writeJSON(w, http.StatusOK, body) },
			ts, &memChainHead{seq: 1, sig: "s"}, &memCheckpoint{})
		switch endpoint {
		case "register":
			_, err := c.Register(context.Background(), RegisterRequest{EnrollmentToken: "vrt_x", EdgeVersion: "0.1.0"})
			return err
		case "poll":
			_, err := c.Poll(context.Background())
			return err
		default:
			_, err := c.PushEvents(context.Background(), []Event{{CorrelationID: "c", Type: "heartbeat", Payload: json.RawMessage("{}")}})
			return err
		}
	}
	validCmd := func(overrides map[string]any) map[string]any {
		c := map[string]any{
			"correlation_id":     "cid-1",
			"target_endpoint_id": "host-a",
			"command_type":       "restart_service",
			"command_params":     map[string]string{"service_name": "nginx"},
		}
		for k, v := range overrides {
			c[k] = v
		}
		return c
	}
	cases := []struct {
		name     string
		endpoint string
		body     map[string]any
	}{
		{"register_empty_edge_id", "register", map[string]any{"edge_id": "", "edge_token": "vet_x", "token_expires_at": future, "poll_interval_seconds": 15}},
		{"register_empty_token", "register", map[string]any{"edge_id": "e", "edge_token": "", "token_expires_at": future, "poll_interval_seconds": 15}},
		{"register_expired_token", "register", map[string]any{"edge_id": "e", "edge_token": "vet_x", "token_expires_at": past, "poll_interval_seconds": 15}},
		{"poll_chain_seq_zero", "poll", map[string]any{"vantage_version": "0.1.0", "audit_chain_head": map[string]any{"seq": 0, "signature": "s"}, "commands": []any{}}},
		{"poll_chain_sig_empty", "poll", map[string]any{"vantage_version": "0.1.0", "audit_chain_head": map[string]any{"seq": 1, "signature": ""}, "commands": []any{}}},
		{"poll_vantage_version_empty", "poll", map[string]any{"vantage_version": "", "audit_chain_head": validChain(), "commands": []any{}}},
		{"poll_rotation_no_expiry", "poll", map[string]any{"vantage_version": "0.1.0", "audit_chain_head": validChain(), "commands": []any{}, "new_edge_token": "vet_new", "new_token_expires_at": 0}},
		{"poll_rotation_past_expiry", "poll", map[string]any{"vantage_version": "0.1.0", "audit_chain_head": validChain(), "commands": []any{}, "new_edge_token": "vet_new", "new_token_expires_at": past}},
		// F4b command-field validation (Decision 4 idempotency + Decision 3
		// command-type allowlist). Adding a required field on Command forces
		// a new row here.
		{"poll_command_empty_correlation_id", "poll", map[string]any{"vantage_version": "0.1.0", "audit_chain_head": validChain(), "commands": []any{validCmd(map[string]any{"correlation_id": ""})}}},
		{"poll_command_empty_target_endpoint_id", "poll", map[string]any{"vantage_version": "0.1.0", "audit_chain_head": validChain(), "commands": []any{validCmd(map[string]any{"target_endpoint_id": ""})}}},
		{"poll_command_unknown_command_type", "poll", map[string]any{"vantage_version": "0.1.0", "audit_chain_head": validChain(), "commands": []any{validCmd(map[string]any{"command_type": "wipe_disk"})}}},
		{"poll_command_empty_command_type", "poll", map[string]any{"vantage_version": "0.1.0", "audit_chain_head": validChain(), "commands": []any{validCmd(map[string]any{"command_type": ""})}}},
		{"poll_cancelled_correlation_id_empty", "poll", map[string]any{"vantage_version": "0.1.0", "audit_chain_head": validChain(), "commands": []any{}, "cancelled_correlation_ids": []any{""}}},
		{"events_accepted_negative", "events", map[string]any{"accepted": -1, "rejected": []any{}}},
		{"events_rejected_missing_reason", "events", map[string]any{"accepted": 0, "rejected": []any{map[string]any{"correlation_id": "c", "reason": ""}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := call(tc.endpoint, tc.body); !errors.Is(err, ErrProtocolViolation) {
				t.Errorf("%s: want ErrProtocolViolation, got %v", tc.name, err)
			}
		})
	}
}

// ---- Poll ----

func TestPoll_HappyPath_NoRotation(t *testing.T) {
	ts := &memTokenStore{token: "vet_live", expiresAt: time.Now().Add(20 * 24 * time.Hour)}
	ch := &memChainHead{seq: 12345, sig: "edgesig"}
	cp := &memCheckpoint{}
	var gotAuth string
	var gotReq PollRequest
	h := func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&gotReq)
		writeJSON(w, http.StatusOK, map[string]any{
			"vantage_version":           "0.1.0",
			"audit_chain_head":          map[string]any{"seq": 678, "signature": "vansig"},
			"commands":                  []any{},
			"cancel_signal_complete":    true,
			"new_edge_token":            nil,
			"next_poll_after_seconds":   15,
			"min_required_edge_version": "0.1.0",
		})
	}
	c, _ := newTestClient(t, h, ts, ch, cp)

	resp, err := c.Poll(context.Background())
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if gotAuth != "bearer vet_live" {
		t.Errorf("Authorization header = %q, want lowercase 'bearer vet_live'", gotAuth)
	}
	if gotReq.AuditChainHead.Seq != 12345 || gotReq.AuditChainHead.Signature != "edgesig" {
		t.Errorf("edge chain head not sent: %+v", gotReq.AuditChainHead)
	}
	if resp.AuditChainHead.Seq != 678 || resp.NextPollAfterSeconds != 15 {
		t.Errorf("response = %+v", resp)
	}
	if _, calls := ts.snapshot(); calls != 0 {
		t.Errorf("no rotation expected, but TokenStore.Set called %d times", calls)
	}
	calls := cp.snapshot()
	if len(calls) != 1 || calls[0].seq != 678 || calls[0].sig != "vansig" || calls[0].during != "poll" {
		t.Errorf("vantage chain head not recorded: %+v", calls)
	}
}

func TestPoll_WithRotation_PersistsAtomically(t *testing.T) {
	ts := &memTokenStore{token: "vet_old", expiresAt: time.Now().Add(3 * 24 * time.Hour)}
	cp := &memCheckpoint{}
	newExp := time.Now().Add(30 * 24 * time.Hour).Unix()
	h := func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"vantage_version":           "0.1.0",
			"audit_chain_head":          map[string]any{"seq": 679, "signature": "vansig2"},
			"commands":                  []any{},
			"cancel_signal_complete":    true,
			"new_edge_token":            "vet_rotated",
			"new_token_expires_at":      newExp,
			"next_poll_after_seconds":   15,
			"min_required_edge_version": "0.1.0",
		})
	}
	c, _ := newTestClient(t, h, ts, &memChainHead{seq: 1, sig: "s"}, cp)

	resp, err := c.Poll(context.Background())
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if resp.NewEdgeToken != "vet_rotated" {
		t.Errorf("resp.NewEdgeToken = %q", resp.NewEdgeToken)
	}
	if tok, calls := ts.snapshot(); tok != "vet_rotated" || calls != 1 {
		t.Errorf("rotated token not persisted: token=%q setCalls=%d", tok, calls)
	}
	if calls := cp.snapshot(); len(calls) != 1 || calls[0].seq != 679 {
		t.Errorf("checkpoint not recorded on rotation poll: %+v", calls)
	}
}

func TestPoll_RotationPersistFailure_ReturnsFloatingToken(t *testing.T) {
	ts := &memTokenStore{token: "vet_old", expiresAt: time.Now().Add(3 * 24 * time.Hour), setErr: errors.New("disk full")}
	h := func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"vantage_version":           "0.1.0",
			"audit_chain_head":          map[string]any{"seq": 1, "signature": "s"},
			"commands":                  []any{},
			"cancel_signal_complete":    true,
			"new_edge_token":            "vet_rotated_lost",
			"new_token_expires_at":      time.Now().Add(30 * 24 * time.Hour).Unix(),
			"next_poll_after_seconds":   15,
			"min_required_edge_version": "0.1.0",
		})
	}
	c, _ := newTestClient(t, h, ts, &memChainHead{seq: 1, sig: "s"}, &memCheckpoint{})
	_, err := c.Poll(context.Background())
	var tpe *TokenPersistError
	if !errors.As(err, &tpe) || tpe.NewToken != "vet_rotated_lost" {
		t.Fatalf("want *TokenPersistError carrying floating token, got %v", err)
	}
}

func TestPoll_401_TokenConcurrentlyRotated(t *testing.T) {
	ts := &memTokenStore{token: "vet_stale", expiresAt: time.Now().Add(time.Hour)}
	body := `{"error":"token has been rotated concurrently","code":"token_concurrently_rotated"}`
	c, _ := newTestClient(t, statusHandler(http.StatusUnauthorized, body), ts, &memChainHead{seq: 1, sig: "s"}, &memCheckpoint{})
	_, err := c.Poll(context.Background())
	if !errors.Is(err, ErrTokenRotatedConcurrently) {
		t.Fatalf("want ErrTokenRotatedConcurrently, got %v", err)
	}
}

func TestPoll_401_GenericExpired(t *testing.T) {
	ts := &memTokenStore{token: "vet_exp", expiresAt: time.Now().Add(time.Hour)}
	body := `{"error":"edge token expired","code":401}`
	c, _ := newTestClient(t, statusHandler(http.StatusUnauthorized, body), ts, &memChainHead{seq: 1, sig: "s"}, &memCheckpoint{})
	_, err := c.Poll(context.Background())
	if !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("want ErrTokenExpired, got %v", err)
	}
}

func TestPoll_NetworkError_Unreachable(t *testing.T) {
	ts := &memTokenStore{token: "vet_live", expiresAt: time.Now().Add(time.Hour)}
	srv := httptest.NewServer(statusHandler(http.StatusOK, `{}`))
	c := NewClient(Config{
		VantageURL: srv.URL, EdgeVersion: "0.1.0", HTTPClient: srv.Client(),
		TokenStore: ts, ChainHead: &memChainHead{seq: 1, sig: "s"}, Checkpoint: &memCheckpoint{},
	})
	srv.Close() // now unreachable
	_, err := c.Poll(context.Background())
	if !errors.Is(err, ErrVantageUnreachable) {
		t.Fatalf("want ErrVantageUnreachable, got %v", err)
	}
}

// ---- PushEvents ----

func TestPoll_RejectsResponseWithoutChainHead(t *testing.T) {
	ts := &memTokenStore{token: "vet_live", expiresAt: time.Now().Add(time.Hour)}
	cp := &memCheckpoint{}
	c, _ := newTestClient(t, statusHandler(http.StatusOK,
		`{"vantage_version":"0.1.0","audit_chain_head":{"seq":0,"signature":""},"commands":[],"new_edge_token":null,"next_poll_after_seconds":15,"min_required_edge_version":"0.1.0"}`),
		ts, &memChainHead{seq: 1, sig: "s"}, cp)
	_, err := c.Poll(context.Background())
	if !errors.Is(err, ErrProtocolViolation) {
		t.Fatalf("want ErrProtocolViolation, got %v", err)
	}
	if len(cp.snapshot()) != 0 {
		t.Errorf("checkpoint must NOT be recorded on protocol violation")
	}
}

func TestPoll_RejectsResponseWithEmptySignature(t *testing.T) {
	ts := &memTokenStore{token: "vet_live", expiresAt: time.Now().Add(time.Hour)}
	cp := &memCheckpoint{}
	c, _ := newTestClient(t, statusHandler(http.StatusOK,
		`{"vantage_version":"0.1.0","audit_chain_head":{"seq":42,"signature":""},"commands":[],"new_edge_token":null,"next_poll_after_seconds":15,"min_required_edge_version":"0.1.0"}`),
		ts, &memChainHead{seq: 1, sig: "s"}, cp)
	_, err := c.Poll(context.Background())
	if !errors.Is(err, ErrProtocolViolation) {
		t.Fatalf("want ErrProtocolViolation, got %v", err)
	}
	if len(cp.snapshot()) != 0 {
		t.Errorf("checkpoint must NOT be recorded")
	}
}

func TestPushEvents_HappyPath(t *testing.T) {
	ts := &memTokenStore{token: "vet_live", expiresAt: time.Now().Add(time.Hour)}
	var gotAuth string
	var gotReq EventsRequest
	h := func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&gotReq)
		writeJSON(w, http.StatusOK, map[string]any{"accepted": 2, "rejected": []any{}})
	}
	c, _ := newTestClient(t, h, ts, &memChainHead{seq: 9, sig: "edgesig"}, &memCheckpoint{})

	resp, err := c.PushEvents(context.Background(), []Event{
		{CorrelationID: "c1", Type: "heartbeat", OccurredAt: 1, Payload: json.RawMessage(`{}`)},
		{CorrelationID: "c2", Type: "alert", OccurredAt: 2, Payload: json.RawMessage(`{}`)},
	})
	if err != nil {
		t.Fatalf("PushEvents: %v", err)
	}
	if resp.Accepted != 2 {
		t.Errorf("accepted = %d, want 2", resp.Accepted)
	}
	if gotAuth != "bearer vet_live" {
		t.Errorf("Authorization = %q, want lowercase bearer", gotAuth)
	}
	if len(gotReq.Events) != 2 || gotReq.AuditChainHead.Seq != 9 {
		t.Errorf("events/chain head not sent: %+v", gotReq)
	}
}

func TestPushEvents_BatchTooLarge_ServerRejects(t *testing.T) {
	ts := &memTokenStore{token: "vet_live", expiresAt: time.Now().Add(time.Hour)}
	c, _ := newTestClient(t, statusHandler(http.StatusBadRequest, `{"error":"batch size 101 exceeds max 100"}`),
		ts, &memChainHead{seq: 1, sig: "s"}, &memCheckpoint{})
	big := make([]Event, 101)
	for i := range big {
		big[i] = Event{CorrelationID: "c", Type: "heartbeat", Payload: json.RawMessage(`{}`)}
	}
	_, err := c.PushEvents(context.Background(), big)
	if err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("want surfaced 400 error, got %v", err)
	}
}

// ---- F4b AckCommands ----

func TestAckCommands_HappyPath(t *testing.T) {
	ts := &memTokenStore{token: "vet_live", expiresAt: time.Now().Add(time.Hour)}
	var gotPath, gotMethod string
	var gotReq AckCommandsRequest
	h := func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotMethod = r.URL.Path, r.Method
		_ = json.NewDecoder(r.Body).Decode(&gotReq)
		writeJSON(w, http.StatusOK, map[string]any{"acked": 2})
	}
	c, _ := newTestClient(t, h, ts, &memChainHead{}, &memCheckpoint{})

	resp, err := c.AckCommands(context.Background(), []string{"cid-1", "cid-2"})
	if err != nil {
		t.Fatalf("AckCommands: %v", err)
	}
	if gotPath != "/api/edge/commands/ack" || gotMethod != http.MethodPost {
		t.Errorf("path/method = %s %s", gotMethod, gotPath)
	}
	if len(gotReq.AckedCorrelationIDs) != 2 || gotReq.AckedCorrelationIDs[0] != "cid-1" {
		t.Errorf("req body not transmitted: %+v", gotReq)
	}
	if resp.Acked != 2 {
		t.Errorf("acked = %d, want 2", resp.Acked)
	}
}

// TestAckCommands_NegativeCount_Protocol: defends against a Vantage bug
// returning a nonsense acked count; the Edge surfaces it as
// ErrProtocolViolation so the runtime treats the response as unreliable.
func TestAckCommands_NegativeCount_Protocol(t *testing.T) {
	ts := &memTokenStore{token: "vet_live", expiresAt: time.Now().Add(time.Hour)}
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"acked": -1})
	}, ts, &memChainHead{}, &memCheckpoint{})
	_, err := c.AckCommands(context.Background(), []string{"cid-1"})
	if !errors.Is(err, ErrProtocolViolation) {
		t.Fatalf("want ErrProtocolViolation, got %v", err)
	}
}

// ---- F4b SyncTags ----

func TestSyncTags_HappyPath(t *testing.T) {
	ts := &memTokenStore{token: "vet_live", expiresAt: time.Now().Add(time.Hour)}
	var gotPath, gotMethod string
	var gotReq SyncTagsRequest
	h := func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotMethod = r.URL.Path, r.Method
		_ = json.NewDecoder(r.Body).Decode(&gotReq)
		writeJSON(w, http.StatusOK, map[string]any{"synced_tags": 2, "synced_memberships": 5})
	}
	c, _ := newTestClient(t, h, ts, &memChainHead{}, &memCheckpoint{})

	resp, err := c.SyncTags(context.Background(), []TagSync{
		{Name: "linux-prod", EndpointIDs: []string{"h1", "h2"}},
		{Name: "web-tier", EndpointIDs: []string{"h2", "h3", "h4"}},
	})
	if err != nil {
		t.Fatalf("SyncTags: %v", err)
	}
	if gotPath != "/api/edge/tags/sync" || gotMethod != http.MethodPost {
		t.Errorf("path/method = %s %s", gotMethod, gotPath)
	}
	if len(gotReq.Tags) != 2 || gotReq.Tags[0].Name != "linux-prod" {
		t.Errorf("req body not transmitted: %+v", gotReq)
	}
	if resp.SyncedTags != 2 || resp.SyncedMemberships != 5 {
		t.Errorf("response = %+v", resp)
	}
}

// TestSyncTags_NegativeCount_Protocol: defends against nonsense counts in
// Vantage's response, same as AckCommands.
func TestSyncTags_NegativeCount_Protocol(t *testing.T) {
	ts := &memTokenStore{token: "vet_live", expiresAt: time.Now().Add(time.Hour)}
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"synced_tags": -1, "synced_memberships": 0})
	}, ts, &memChainHead{}, &memCheckpoint{})
	_, err := c.SyncTags(context.Background(), []TagSync{{Name: "x", EndpointIDs: []string{"h1"}}})
	if !errors.Is(err, ErrProtocolViolation) {
		t.Fatalf("want ErrProtocolViolation, got %v", err)
	}
}

// TestPoll_SupportsCancelSignal_Set: F4b Edge advertises cancel-signal
// support unconditionally so Vantage allows the wider Decision 6 cancel
// window (VaporwareRMM-Vantage#3).
func TestPoll_SupportsCancelSignal_Set(t *testing.T) {
	ts := &memTokenStore{token: "vet_live", expiresAt: time.Now().Add(20 * 24 * time.Hour)}
	var gotReq PollRequest
	h := func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotReq)
		writeJSON(w, http.StatusOK, map[string]any{
			"vantage_version":           "0.1.0",
			"audit_chain_head":          map[string]any{"seq": 1, "signature": "s"},
			"commands":                  []any{},
			"cancelled_correlation_ids": []any{},
			"cancel_signal_complete":    true,
			"next_poll_after_seconds":   15,
		})
	}
	c, _ := newTestClient(t, h, ts, &memChainHead{seq: 1, sig: "edgesig"}, &memCheckpoint{})

	if _, err := c.Poll(context.Background()); err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if !gotReq.SupportsCancelSignal {
		t.Error("F4b Edge must advertise supports_cancel_signal=true on every poll")
	}
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func statusHandler(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}
