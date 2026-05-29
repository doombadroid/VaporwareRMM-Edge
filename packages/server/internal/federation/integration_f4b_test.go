package federation

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vaporrmm/server/internal/db"
)

// integrationVantage is the F4b mock Vantage for end-to-end tests. Drives
// commands into a poll response, captures acks + events + tag syncs.
type integrationVantage struct {
	mu sync.Mutex

	// Driven by tests.
	commands              []Command
	cancelled             []string
	cancelSignalComplete  bool
	srv                   *httptest.Server
	pollCallCount         int64
	ackCallBatches        [][]string
	receivedEvents        []Event
	tagSyncs              []SyncTagsRequest
	commandsAlreadyServed bool
}

func newIntegrationVantage(t *testing.T) *integrationVantage {
	v := &integrationVantage{cancelSignalComplete: true}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/edge/poll", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&v.pollCallCount, 1)
		v.mu.Lock()
		cmds := []Command{}
		if !v.commandsAlreadyServed {
			cmds = v.commands
			v.commandsAlreadyServed = true
		}
		cancelled := append([]string{}, v.cancelled...)
		complete := v.cancelSignalComplete
		v.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"vantage_version":           "0.1.0",
			"audit_chain_head":          map[string]any{"seq": 1, "signature": "vsig"},
			"commands":                  cmds,
			"cancelled_correlation_ids": cancelled,
			"cancel_signal_complete":    complete,
			"next_poll_after_seconds":   0,
			"min_required_edge_version": "0.1.0",
		})
	})
	mux.HandleFunc("/api/edge/commands/ack", func(w http.ResponseWriter, r *http.Request) {
		var body AckCommandsRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		v.mu.Lock()
		v.ackCallBatches = append(v.ackCallBatches, body.AckedCorrelationIDs)
		v.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acked": len(body.AckedCorrelationIDs)})
	})
	mux.HandleFunc("/api/edge/events", func(w http.ResponseWriter, r *http.Request) {
		var body EventsRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		v.mu.Lock()
		v.receivedEvents = append(v.receivedEvents, body.Events...)
		v.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"accepted": len(body.Events), "rejected": []any{}})
	})
	mux.HandleFunc("/api/edge/tags/sync", func(w http.ResponseWriter, r *http.Request) {
		var body SyncTagsRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		v.mu.Lock()
		v.tagSyncs = append(v.tagSyncs, body)
		v.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"synced_tags": len(body.Tags), "synced_memberships": 0})
	})
	v.srv = httptest.NewServer(mux)
	t.Cleanup(v.srv.Close)
	return v
}

func (v *integrationVantage) eventsForCorrelation(cid string) []Event {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := []Event{}
	for _, e := range v.receivedEvents {
		if e.CorrelationID == cid {
			out = append(out, e)
		}
	}
	return out
}

// integrationEdge brings up an Edge runtime backed by the in-memory DB
// from TestMain. Returns the runtime + the mock Vantage; cleans up Stop +
// devices truncation.
func integrationEdge(t *testing.T, v *integrationVantage) *Runtime {
	withFastDispatcher(t)
	withFastTagSync(t)
	resetDevices(t)
	if _, err := db.DB.Exec(`DELETE FROM commands`); err != nil {
		t.Fatalf("delete commands: %v", err)
	}
	if _, err := db.DB.Exec(`DELETE FROM device_commands`); err != nil {
		t.Fatalf("delete device_commands: %v", err)
	}
	ts := &memTokenStore{token: "vet_int", expiresAt: time.Now().Add(20 * 24 * time.Hour)}
	c := NewClient(Config{
		VantageURL: v.srv.URL, EdgeVersion: "0.1.0",
		HTTPClient: v.srv.Client(), TokenStore: ts,
		ChainHead: &memChainHead{seq: 1, sig: "edgesig"}, Checkpoint: &memCheckpoint{},
	})
	rt := NewRuntime(c, 5*time.Millisecond)
	rt.SetCommandStore(NewDBCommandStore(""))
	rt.Start(context.Background())
	t.Cleanup(rt.Stop)
	return rt
}

// TestFederation_F4b_CommandLifecycle: Vantage enqueues a command → Edge
// polls + persists + acks → dispatcher sends to mock agent → agent reports
// completed → Edge transitions to succeeded → pushes command.delivered_to_
// endpoint + command.result(succeeded). Audit chain has one row per
// transition.
func TestFederation_F4b_CommandLifecycle(t *testing.T) {
	v := newIntegrationVantage(t)
	v.commands = []Command{{
		CorrelationID:    "cid-life",
		TargetEndpointID: "host-life",
		CommandType:      "restart_service",
		CommandParams:    json.RawMessage(`{"service_name":"nginx"}`),
	}}
	rt := integrationEdge(t, v)
	_ = rt
	seedDevice(t, "host-life", "host-life.local", "linux-prod")
	if _, err := db.DB.Exec(`UPDATE devices SET os_class='linux-server' WHERE id=?`, "host-life"); err != nil {
		t.Fatalf("set os_class: %v", err)
	}
	// Stand-in agent: poll for the device_commands row and mark it
	// completed. Mimics the real agent's GET /agent/:hostname/commands +
	// POST /agent/:hostname/results path.
	go func() {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			var id string
			if err := db.DB.QueryRow(
				`SELECT id FROM device_commands WHERE device_id = ? AND status = 'pending'`, "host-life",
			).Scan(&id); err == nil {
				_, _ = db.DB.Exec(
					`UPDATE device_commands SET status = 'completed', output = 'service restarted' WHERE id = ?`, id,
				)
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()

	// Edge picks up the command, persists, acks, dispatches, succeeds.
	if !waitFor(t, 5*time.Second, func() bool {
		var st string
		_ = db.DB.QueryRow(`SELECT state FROM commands WHERE correlation_id = ?`, "cid-life").Scan(&st)
		return st == "succeeded"
	}) {
		var st string
		_ = db.DB.QueryRow(`SELECT state FROM commands WHERE correlation_id = ?`, "cid-life").Scan(&st)
		t.Fatalf("command did not reach succeeded; state=%s", st)
	}
	// Events pushed: command.delivered_to_endpoint AND command.result.
	if !waitFor(t, 2*time.Second, func() bool {
		evs := v.eventsForCorrelation("cid-life")
		hasD, hasR := false, false
		for _, e := range evs {
			if e.Type == EventCommandDeliveredToEndpoint {
				hasD = true
			}
			if e.Type == EventCommandResult {
				var p struct{ Status string }
				_ = json.Unmarshal(e.Payload, &p)
				if p.Status == CommandResultSucceeded {
					hasR = true
				}
			}
		}
		return hasD && hasR
	}) {
		t.Errorf("expected delivered_to_endpoint + result(succeeded), got %+v", v.eventsForCorrelation("cid-life"))
	}
	// Audit chain has at least command.received, command.dispatched,
	// command.terminal — the chain itself is exercised by the chain
	// hash test elsewhere; here we just check our actions landed.
	var auditN int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM audit_logs WHERE action IN ('command.received','command.dispatched','command.terminal') AND resource_id = ?`, "cid-life").Scan(&auditN); err != nil {
		t.Fatalf("audit count: %v", err)
	}
	if auditN < 3 {
		t.Errorf("audit rows for cid-life = %d, want >= 3 (received + dispatched + terminal)", auditN)
	}
}

// TestFederation_F4b_CancelFlow: Vantage delivers a command AND a cancel
// signal for it in the same poll — the Edge transitions 'received' →
// 'cancelled' BEFORE the dispatcher picks it up. command.result(cancelled)
// confirmation is pushed. The mock agent never sees the dispatch.
func TestFederation_F4b_CancelFlow(t *testing.T) {
	v := newIntegrationVantage(t)
	v.commands = []Command{{
		CorrelationID:    "cid-cxl-int",
		TargetEndpointID: "host-cxl",
		CommandType:      "restart_service",
		CommandParams:    json.RawMessage(`{"service_name":"nginx"}`),
	}}
	v.cancelled = []string{"cid-cxl-int"}
	rt := integrationEdge(t, v)
	_ = rt
	seedDevice(t, "host-cxl", "host-cxl.local", "linux-prod")
	if _, err := db.DB.Exec(`UPDATE devices SET os_class='linux-server' WHERE id=?`, "host-cxl"); err != nil {
		t.Fatalf("set os_class: %v", err)
	}

	if !waitFor(t, 3*time.Second, func() bool {
		var st string
		_ = db.DB.QueryRow(`SELECT state FROM commands WHERE correlation_id = ?`, "cid-cxl-int").Scan(&st)
		return st == "cancelled"
	}) {
		var st string
		_ = db.DB.QueryRow(`SELECT state FROM commands WHERE correlation_id = ?`, "cid-cxl-int").Scan(&st)
		t.Fatalf("command did not reach cancelled; state=%s", st)
	}
	// command.result with status=cancelled pushed back to Vantage.
	if !waitFor(t, 2*time.Second, func() bool {
		for _, e := range v.eventsForCorrelation("cid-cxl-int") {
			if e.Type == EventCommandResult {
				var p struct{ Status string }
				_ = json.Unmarshal(e.Payload, &p)
				if p.Status == CommandResultCancelled {
					return true
				}
			}
		}
		return false
	}) {
		t.Errorf("command.result(cancelled) confirmation not observed: %+v", v.eventsForCorrelation("cid-cxl-int"))
	}
	// Agent must NOT have received a device_commands row.
	var agentN int
	_ = db.DB.QueryRow(`SELECT COUNT(*) FROM device_commands WHERE device_id = ?`, "host-cxl").Scan(&agentN)
	if agentN != 0 {
		t.Errorf("agent received dispatch despite cancel-signal: %d rows", agentN)
	}
}

// TestFederation_F4b_AgentUnreachable: dispatcher queues the command but
// the agent never picks it up; after DispatchTimeout the command fails
// with reason agent_unreachable.
func TestFederation_F4b_AgentUnreachable(t *testing.T) {
	// Drop the dispatch timeout to a few ms so the test doesn't wait 90s.
	origTimeout := DispatchTimeout
	DispatchTimeout = 50 * time.Millisecond
	t.Cleanup(func() { DispatchTimeout = origTimeout })

	v := newIntegrationVantage(t)
	v.commands = []Command{{
		CorrelationID:    "cid-deadagent",
		TargetEndpointID: "host-dead",
		CommandType:      "restart_service",
		CommandParams:    json.RawMessage(`{"service_name":"nginx"}`),
	}}
	rt := integrationEdge(t, v)
	_ = rt
	seedDevice(t, "host-dead", "host-dead.local", "linux-prod")
	if _, err := db.DB.Exec(`UPDATE devices SET os_class='linux-server' WHERE id=?`, "host-dead"); err != nil {
		t.Fatalf("set os_class: %v", err)
	}
	// NO mock agent — the device_commands row stays pending until the
	// dispatcher's WaitAgentCommand deadline elapses.

	if !waitFor(t, 5*time.Second, func() bool {
		var st, msg string
		_ = db.DB.QueryRow(`SELECT state, COALESCE(result_message,'') FROM commands WHERE correlation_id = ?`, "cid-deadagent").Scan(&st, &msg)
		return st == "failed" && strings.Contains(msg, "agent_unreachable")
	}) {
		var st, msg string
		_ = db.DB.QueryRow(`SELECT state, COALESCE(result_message,'') FROM commands WHERE correlation_id = ?`, "cid-deadagent").Scan(&st, &msg)
		t.Fatalf("command did not reach failed(agent_unreachable); state=%s msg=%s", st, msg)
	}
	// command.result(failed) pushed.
	if !waitFor(t, 2*time.Second, func() bool {
		for _, e := range v.eventsForCorrelation("cid-deadagent") {
			if e.Type == EventCommandResult {
				var p struct{ Status, Message string }
				_ = json.Unmarshal(e.Payload, &p)
				if p.Status == CommandResultFailed && strings.Contains(p.Message, "agent_unreachable") {
					return true
				}
			}
		}
		return false
	}) {
		t.Errorf("expected result(failed agent_unreachable), got %+v", v.eventsForCorrelation("cid-deadagent"))
	}
}
