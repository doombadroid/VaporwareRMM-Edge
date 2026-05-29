package federation

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// memCommandStore is an in-memory CommandStore for runtime tests. Tracks
// which correlation_ids have been persisted so PersistReceived can return
// only the newly-inserted subset on each call.
type memCommandStore struct {
	mu       sync.Mutex
	seen     map[string]bool
	persists [][]Command // history per call
	err      error       // injected failure
}

func (m *memCommandStore) PersistReceived(_ context.Context, cmds []Command) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	if m.seen == nil {
		m.seen = map[string]bool{}
	}
	m.persists = append(m.persists, cmds)
	newIDs := []string{}
	for _, cmd := range cmds {
		if !m.seen[cmd.CorrelationID] {
			m.seen[cmd.CorrelationID] = true
			newIDs = append(newIDs, cmd.CorrelationID)
		}
	}
	return newIDs, nil
}

func (m *memCommandStore) seenIDs() map[string]bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]bool{}
	for k, v := range m.seen {
		out[k] = v
	}
	return out
}

// The dispatch-side methods below are minimal stubs — they return empty /
// no-op so the persist-then-ack tests in this file do not engage the
// dispatcher. Dispatcher-specific tests use a fuller fake configured per-
// test.
func (m *memCommandStore) PickReceived(_ context.Context, _ int) ([]ReceivedCommand, error) {
	return nil, nil
}
func (m *memCommandStore) PickInFlight(_ context.Context, _ int) ([]InFlightCommand, error) {
	return nil, nil
}
func (m *memCommandStore) LookupDevice(_ context.Context, _ string) (string, string, bool, error) {
	return "", "", false, nil
}
func (m *memCommandStore) QueueAgentCommand(_ context.Context, _, _, _, _ string) (string, error) {
	return "", nil
}
func (m *memCommandStore) WaitAgentCommand(_ context.Context, _ string, _ time.Time) (string, string, error) {
	return "", "", nil
}
func (m *memCommandStore) MarkDeliveredToEndpoint(_ context.Context, _ string) (bool, error) {
	return false, nil
}
func (m *memCommandStore) MarkResult(_ context.Context, _, _, _ string) (bool, error) {
	return false, nil
}
func (m *memCommandStore) MarkCancelledIfReceived(_ context.Context, _, _ string) (bool, error) {
	return false, nil
}
func (m *memCommandStore) CancelAgentCommand(_ context.Context, _, _ string) error { return nil }
func (m *memCommandStore) GetAgentResult(_ context.Context, _ string) (string, string, bool, error) {
	return "", "", false, nil
}
func (m *memCommandStore) MarkAcked(_ context.Context, _ []string, _ int64) error  { return nil }
func (m *memCommandStore) RecordEmittedState(_ context.Context, _, _ string) error { return nil }
func (m *memCommandStore) PickStaleEmissions(_ context.Context, _ int) ([]StaleEmission, error) {
	return nil, nil
}

// dispatchableCommandStore is a richer in-memory fake that exercises the
// dispatcher end-to-end. It maintains a tiny commands table, a fake
// devices table, and a fake device_commands queue.
type dispatchableCommandStore struct {
	mu sync.Mutex
	// Commands keyed by correlation_id.
	cmds map[string]*memCmd
	// Devices keyed by id.
	devices map[string]struct {
		osClass  string
		hostname string
	}
	// device_commands keyed by id.
	agentCmds map[string]*memAgentCmd
	// Capture every lifecycle event posted via the events endpoint of
	// the test server (set externally).
	pickReceivedCalls int
	// Failure injection
	queueErr error
}

type memCmd struct {
	correlationID         string
	targetEndpointID      string
	commandType           string
	commandParams         json.RawMessage
	state                 string // received | delivered_to_endpoint | succeeded | failed | cancelled
	resultStatus          string
	resultMessage         string
	receivedAt            int64
	deliveredToEndpointAt int64
	lastEmittedState      string
	agentCmdID            string
	ackedAt               int64
}

type memAgentCmd struct {
	deviceID string
	cmdType  string
	body     string
	status   string // pending | completed | failed
	output   string
}

func newDispatchableStore() *dispatchableCommandStore {
	return &dispatchableCommandStore{
		cmds: map[string]*memCmd{},
		devices: map[string]struct {
			osClass  string
			hostname string
		}{},
		agentCmds: map[string]*memAgentCmd{},
	}
}

func (s *dispatchableCommandStore) seedReceived(c ReceivedCommand) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cmds[c.CorrelationID] = &memCmd{
		correlationID:    c.CorrelationID,
		targetEndpointID: c.TargetEndpointID,
		commandType:      c.CommandType,
		commandParams:    c.CommandParams,
		state:            "received",
		receivedAt:       c.ReceivedAt,
		// Tests seeding pre-acked rows directly; production goes through
		// PersistReceived → MarkAcked. Stamp non-zero so PickReceived's
		// acked_at gate (round 4 #2) lets the dispatcher pick it up.
		ackedAt: 1,
	}
}

func (s *dispatchableCommandStore) seedDevice(id, osClass, hostname string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.devices[id] = struct {
		osClass  string
		hostname string
	}{osClass, hostname}
}

// Simulate the agent reporting back on a queued device command.
func (s *dispatchableCommandStore) finishAgentCmd(id, status, output string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ac, ok := s.agentCmds[id]; ok {
		ac.status = status
		ac.output = output
	}
}

// CommandStore implementation
func (s *dispatchableCommandStore) PersistReceived(_ context.Context, cmds []Command) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	newIDs := []string{}
	for _, cmd := range cmds {
		if _, exists := s.cmds[cmd.CorrelationID]; exists {
			continue
		}
		s.cmds[cmd.CorrelationID] = &memCmd{
			correlationID:    cmd.CorrelationID,
			targetEndpointID: cmd.TargetEndpointID,
			commandType:      cmd.CommandType,
			commandParams:    cmd.CommandParams,
			state:            "received",
		}
		newIDs = append(newIDs, cmd.CorrelationID)
	}
	return newIDs, nil
}

func (s *dispatchableCommandStore) MarkAcked(_ context.Context, correlationIDs []string, ackedAt int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, cid := range correlationIDs {
		if c, ok := s.cmds[cid]; ok && c.ackedAt == 0 {
			c.ackedAt = ackedAt
		}
	}
	return nil
}

func (s *dispatchableCommandStore) PickReceived(_ context.Context, limit int) ([]ReceivedCommand, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pickReceivedCalls++
	out := []ReceivedCommand{}
	for _, c := range s.cmds {
		if c.state != "received" {
			continue
		}
		// Round 4 #2 ack gate.
		if c.ackedAt == 0 {
			continue
		}
		out = append(out, ReceivedCommand{
			CorrelationID:    c.correlationID,
			TargetEndpointID: c.targetEndpointID,
			CommandType:      c.commandType,
			CommandParams:    c.commandParams,
			ReceivedAt:       c.receivedAt,
		})
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (s *dispatchableCommandStore) PickInFlight(_ context.Context, _ int) ([]InFlightCommand, error) {
	return nil, nil
}

func (s *dispatchableCommandStore) LookupDevice(_ context.Context, deviceID string) (string, string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.devices[deviceID]
	if !ok {
		return "", "", false, nil
	}
	return d.osClass, d.hostname, true, nil
}

func (s *dispatchableCommandStore) QueueAgentCommand(_ context.Context, correlationID, deviceID, cmdType, body string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.queueErr != nil {
		return "", s.queueErr
	}
	id := "agentcmd-" + deviceID + "-" + cmdType
	s.agentCmds[id] = &memAgentCmd{deviceID: deviceID, cmdType: cmdType, body: body, status: "pending"}
	if c, ok := s.cmds[correlationID]; ok {
		c.agentCmdID = id
	}
	return id, nil
}

func (s *dispatchableCommandStore) WaitAgentCommand(ctx context.Context, agentCmdID string, deadline time.Time) (string, string, error) {
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return "", "", ctx.Err()
		default:
		}
		s.mu.Lock()
		ac, ok := s.agentCmds[agentCmdID]
		if ok && (ac.status == "completed" || ac.status == "failed") {
			st, out := ac.status, ac.output
			s.mu.Unlock()
			return st, out, nil
		}
		s.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	return "", "", errors.New("wait agent command: deadline elapsed")
}

func (s *dispatchableCommandStore) MarkDeliveredToEndpoint(_ context.Context, correlationID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.cmds[correlationID]
	if !ok || c.state != "received" {
		return false, nil
	}
	c.state = "delivered_to_endpoint"
	c.deliveredToEndpointAt = time.Now().Unix()
	return true, nil
}

func (s *dispatchableCommandStore) MarkResult(_ context.Context, correlationID, status, message string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.cmds[correlationID]
	if !ok {
		return false, nil
	}
	if c.state == "succeeded" || c.state == "failed" || c.state == "cancelled" {
		return false, nil
	}
	c.state = status
	c.resultStatus = status
	c.resultMessage = message
	return true, nil
}

func (s *dispatchableCommandStore) CancelAgentCommand(_ context.Context, agentCmdID, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ac, ok := s.agentCmds[agentCmdID]; ok && ac.status == "pending" {
		ac.status = "failed"
	}
	return nil
}

func (s *dispatchableCommandStore) GetAgentResult(_ context.Context, agentCmdID string) (string, string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ac, ok := s.agentCmds[agentCmdID]
	if !ok {
		return "", "", false, nil
	}
	return ac.status, ac.output, true, nil
}

func (s *dispatchableCommandStore) RecordEmittedState(_ context.Context, correlationID, state string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.cmds[correlationID]; ok && c.state == state {
		c.lastEmittedState = state
	}
	return nil
}

func (s *dispatchableCommandStore) PickStaleEmissions(_ context.Context, limit int) ([]StaleEmission, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []StaleEmission{}
	for _, c := range s.cmds {
		if c.state == "received" {
			continue
		}
		if c.lastEmittedState == c.state {
			continue
		}
		out = append(out, StaleEmission{
			CorrelationID:    c.correlationID,
			State:            c.state,
			LastEmittedState: c.lastEmittedState,
			ResultStatus:     c.resultStatus,
			ResultMessage:    c.resultMessage,
		})
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (s *dispatchableCommandStore) MarkCancelledIfReceived(_ context.Context, correlationID, message string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.cmds[correlationID]
	if !ok || c.state != "received" {
		return false, nil
	}
	c.state = "cancelled"
	c.resultStatus = "cancelled"
	c.resultMessage = message
	return true, nil
}

func (s *dispatchableCommandStore) cmdState(correlationID string) (string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.cmds[correlationID]
	if !ok {
		return "missing", ""
	}
	return c.state, c.resultMessage
}

// eventCapture aggregates events.go pushes from the dispatcher.
type eventCapture struct {
	mu sync.Mutex
	es []Event
}

func (e *eventCapture) snapshot() []Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]Event, len(e.es))
	copy(out, e.es)
	return out
}

// f4bDispatchHandler routes /api/edge/events to the capture, /api/edge/poll
// to a noop response (commands handled via the store).
func f4bDispatchHandler(ec *eventCapture) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/edge/poll":
			writeJSON(w, http.StatusOK, map[string]any{
				"vantage_version":           "0.1.0",
				"audit_chain_head":          map[string]any{"seq": 1, "signature": "v"},
				"commands":                  []any{},
				"cancelled_correlation_ids": []any{},
				"cancel_signal_complete":    true,
				"next_poll_after_seconds":   0,
			})
		case "/api/edge/events":
			var body EventsRequest
			_ = json.NewDecoder(r.Body).Decode(&body)
			ec.mu.Lock()
			ec.es = append(ec.es, body.Events...)
			ec.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"accepted": len(body.Events), "rejected": []any{}})
		default:
			http.NotFound(w, r)
		}
	}
}

// withFastDispatcher temporarily shortens the dispatch tick so tests do not
// have to wait the 2s production cadence.
func withFastDispatcher(t *testing.T) {
	t.Helper()
	orig := DispatchTickInterval
	DispatchTickInterval = 5 * time.Millisecond
	t.Cleanup(func() { DispatchTickInterval = orig })
}

// TestDispatcher_RestartServiceLinux_Succeeds: agent reports completed →
// command transitions delivered_to_endpoint → succeeded; both lifecycle
// events emitted.
func TestDispatcher_RestartServiceLinux_Succeeds(t *testing.T) {
	withFastDispatcher(t)
	ec := &eventCapture{}
	c, _ := runtimeClient(t, f4bDispatchHandler(ec))
	store := newDispatchableStore()
	store.seedDevice("host-1", "linux-server", "host1.example")
	store.seedReceived(ReceivedCommand{
		CorrelationID:    "cid-ok",
		TargetEndpointID: "host-1",
		CommandType:      "restart_service",
		CommandParams:    json.RawMessage(`{"service_name":"nginx"}`),
	})
	rt := NewRuntime(c, 5*time.Millisecond) // short poll: first poll arms cancelSignalComplete
	rt.SetCommandStore(store)
	rt.Start(context.Background())
	defer rt.Stop()

	// Wait for dispatcher to queue the agent command, then complete it.
	if !waitFor(t, 2*time.Second, func() bool {
		store.mu.Lock()
		defer store.mu.Unlock()
		_, ok := store.agentCmds["agentcmd-host-1-shell"]
		return ok
	}) {
		t.Fatalf("agent command not queued")
	}
	store.finishAgentCmd("agentcmd-host-1-shell", "completed", "ok")

	if !waitFor(t, 2*time.Second, func() bool {
		st, _ := store.cmdState("cid-ok")
		return st == "succeeded"
	}) {
		st, msg := store.cmdState("cid-ok")
		t.Fatalf("command did not reach succeeded: state=%s msg=%s", st, msg)
	}
	if !waitFor(t, 2*time.Second, func() bool {
		hasD, hasR := false, false
		for _, e := range ec.snapshot() {
			if e.CorrelationID != "cid-ok" {
				continue
			}
			if e.Type == EventCommandDeliveredToEndpoint {
				hasD = true
			}
			if e.Type == EventCommandResult {
				hasR = true
			}
		}
		return hasD && hasR
	}) {
		t.Errorf("lifecycle events missing: %+v", ec.snapshot())
	}
}

// TestDispatcher_EndpointUnknown_Fails: a target_endpoint_id with no
// matching device row fails the command immediately with reason
// endpoint_unknown.
func TestDispatcher_EndpointUnknown_Fails(t *testing.T) {
	withFastDispatcher(t)
	ec := &eventCapture{}
	c, _ := runtimeClient(t, f4bDispatchHandler(ec))
	store := newDispatchableStore()
	store.seedReceived(ReceivedCommand{
		CorrelationID:    "cid-unknown",
		TargetEndpointID: "no-such-host",
		CommandType:      "restart_service",
		CommandParams:    json.RawMessage(`{"service_name":"nginx"}`),
	})
	rt := NewRuntime(c, 5*time.Millisecond)
	rt.SetCommandStore(store)
	rt.Start(context.Background())
	defer rt.Stop()

	if !waitFor(t, 2*time.Second, func() bool {
		st, _ := store.cmdState("cid-unknown")
		return st == "failed"
	}) {
		st, msg := store.cmdState("cid-unknown")
		t.Fatalf("expected failed for unknown endpoint, got state=%s msg=%s", st, msg)
	}
	_, msg := store.cmdState("cid-unknown")
	if msg == "" || msg[:len("endpoint_unknown")] != "endpoint_unknown" {
		t.Errorf("result_message=%q, want endpoint_unknown prefix", msg)
	}
}

// f4bPollWithCancelHandler returns a poll handler that hands out commands +
// cancelled_correlation_ids per call. Useful for cancel-signal tests where
// the runtime needs to receive both lists in one poll cycle.
func f4bPollWithCancelHandler(t *testing.T, cmds []Command, cancelled []string, complete bool, ec *eventCapture, ackCap *ackCapture) http.HandlerFunc {
	var pollCalls int64
	return func(w http.ResponseWriter, r *http.Request) {
		t.Helper()
		switch r.URL.Path {
		case "/api/edge/poll":
			outCmds := []Command{}
			outCancelled := []string{}
			if atomic.AddInt64(&pollCalls, 1) == 1 {
				outCmds = cmds
				outCancelled = cancelled
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"vantage_version":           "0.1.0",
				"audit_chain_head":          map[string]any{"seq": 1, "signature": "v"},
				"commands":                  outCmds,
				"cancelled_correlation_ids": outCancelled,
				"cancel_signal_complete":    complete,
				"next_poll_after_seconds":   0,
			})
		case "/api/edge/commands/ack":
			var body AckCommandsRequest
			_ = json.NewDecoder(r.Body).Decode(&body)
			if ackCap != nil {
				ackCap.mu.Lock()
				ackCap.batches = append(ackCap.batches, body.AckedCorrelationIDs)
				ackCap.mu.Unlock()
			}
			writeJSON(w, http.StatusOK, map[string]any{"acked": len(body.AckedCorrelationIDs)})
		case "/api/edge/events":
			var body EventsRequest
			_ = json.NewDecoder(r.Body).Decode(&body)
			if ec != nil {
				ec.mu.Lock()
				ec.es = append(ec.es, body.Events...)
				ec.mu.Unlock()
			}
			writeJSON(w, http.StatusOK, map[string]any{"accepted": len(body.Events), "rejected": []any{}})
		default:
			http.NotFound(w, r)
		}
	}
}

// TestRuntime_CancelSignal_DropsReceivedBeforeDispatch: a poll that delivers
// a command AND its cancellation in the same cycle transitions the local
// row to 'cancelled' BEFORE the dispatcher dispatches it. command.result
// (status=cancelled) is pushed back so Vantage's signal stops replaying.
func TestRuntime_CancelSignal_DropsReceivedBeforeDispatch(t *testing.T) {
	withFastDispatcher(t)
	ec := &eventCapture{}
	ackCap := &ackCapture{}
	cmd := Command{
		CorrelationID: "cid-cxl", TargetEndpointID: "host-1",
		CommandType:   "restart_service",
		CommandParams: json.RawMessage(`{"service_name":"nginx"}`),
	}
	h := f4bPollWithCancelHandler(t, []Command{cmd}, []string{"cid-cxl"}, true, ec, ackCap)
	c, _ := runtimeClient(t, h)
	store := newDispatchableStore()
	store.seedDevice("host-1", "linux-server", "host1")
	rt := NewRuntime(c, 5*time.Millisecond)
	rt.SetCommandStore(store)
	rt.Start(context.Background())
	defer rt.Stop()

	// Wait for the persist + cancel-signal application.
	if !waitFor(t, 2*time.Second, func() bool {
		st, _ := store.cmdState("cid-cxl")
		return st == "cancelled"
	}) {
		st, msg := store.cmdState("cid-cxl")
		t.Fatalf("cmd not cancelled; state=%s msg=%s", st, msg)
	}
	// command.result with status=cancelled must be observed.
	if !waitFor(t, 2*time.Second, func() bool {
		for _, e := range ec.snapshot() {
			if e.CorrelationID == "cid-cxl" && e.Type == EventCommandResult {
				var p struct{ Status string }
				_ = json.Unmarshal(e.Payload, &p)
				if p.Status == CommandResultCancelled {
					return true
				}
			}
		}
		return false
	}) {
		t.Errorf("command.result(cancelled) confirmation not observed: %+v", ec.snapshot())
	}
	// Dispatcher must NOT have queued an agent command (no agent_cmds for host-1).
	store.mu.Lock()
	for id := range store.agentCmds {
		if strings.Contains(id, "host-1") {
			store.mu.Unlock()
			t.Fatalf("dispatcher queued agent command after cancel-signal: %s", id)
		}
	}
	store.mu.Unlock()
}

// TestRuntime_CancelSignalIncomplete_GatesDispatcher: a poll with
// cancel_signal_complete=false signals Vantage's signal is degraded; the
// dispatcher MUST NOT dispatch local 'received' rows until a subsequent
// poll confirms a complete signal.
func TestRuntime_CancelSignalIncomplete_GatesDispatcher(t *testing.T) {
	withFastDispatcher(t)
	ec := &eventCapture{}
	// Always returns cancel_signal_complete=false, no commands, no cancels.
	h := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/edge/poll":
			writeJSON(w, http.StatusOK, map[string]any{
				"vantage_version":           "0.1.0",
				"audit_chain_head":          map[string]any{"seq": 1, "signature": "v"},
				"commands":                  []any{},
				"cancelled_correlation_ids": []any{},
				"cancel_signal_complete":    false,
				"next_poll_after_seconds":   0,
			})
		case "/api/edge/events":
			var body EventsRequest
			_ = json.NewDecoder(r.Body).Decode(&body)
			ec.mu.Lock()
			ec.es = append(ec.es, body.Events...)
			ec.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"accepted": len(body.Events), "rejected": []any{}})
		}
	}
	c, _ := runtimeClient(t, h)
	store := newDispatchableStore()
	store.seedDevice("host-1", "linux-server", "host1")
	store.seedReceived(ReceivedCommand{
		CorrelationID:    "cid-gated",
		TargetEndpointID: "host-1",
		CommandType:      "restart_service",
		CommandParams:    json.RawMessage(`{"service_name":"nginx"}`),
	})
	rt := NewRuntime(c, 5*time.Millisecond)
	rt.SetCommandStore(store)
	rt.Start(context.Background())
	defer rt.Stop()

	// Give the dispatcher plenty of ticks to run. The row should stay
	// 'received' because cancel_signal_complete=false gates the tick.
	time.Sleep(50 * time.Millisecond)
	if st, _ := store.cmdState("cid-gated"); st != "received" {
		t.Errorf("state=%s, want received (dispatcher should be gated on cancel_signal_complete=false)", st)
	}
	if !waitFor(t, 2*time.Second, func() bool {
		return !rt.CancelSignalComplete()
	}) {
		t.Errorf("cancelSignalComplete=true after degraded poll; want false")
	}
}

// TestDispatcher_UnsupportedOSClass_Fails: a device whose os_class is not
// in the restart_service support list fails with unsupported_os_class.
func TestDispatcher_UnsupportedOSClass_Fails(t *testing.T) {
	withFastDispatcher(t)
	ec := &eventCapture{}
	c, _ := runtimeClient(t, f4bDispatchHandler(ec))
	store := newDispatchableStore()
	store.seedDevice("host-mac", "darwin", "mac.example")
	store.seedReceived(ReceivedCommand{
		CorrelationID:    "cid-mac",
		TargetEndpointID: "host-mac",
		CommandType:      "restart_service",
		CommandParams:    json.RawMessage(`{"service_name":"nginx"}`),
	})
	rt := NewRuntime(c, 5*time.Millisecond)
	rt.SetCommandStore(store)
	rt.Start(context.Background())
	defer rt.Stop()

	if !waitFor(t, 2*time.Second, func() bool {
		st, _ := store.cmdState("cid-mac")
		return st == "failed"
	}) {
		st, msg := store.cmdState("cid-mac")
		t.Fatalf("expected failed for unsupported os_class, got state=%s msg=%s", st, msg)
	}
}

// runtimeClient builds a Client whose Poll hits the given handler, with
// in-memory fakes for the collaborators (no real DB needed).
func runtimeClient(t *testing.T, h http.HandlerFunc) (*Client, *memTokenStore) {
	t.Helper()
	ts := &memTokenStore{token: "vet_live", expiresAt: time.Now().Add(20 * 24 * time.Hour)}
	c, _ := newTestClient(t, h, ts, &memChainHead{seq: 1, sig: "edgesig"}, &memCheckpoint{})
	return c, ts
}

// waitFor polls cond until true or the deadline elapses.
func waitFor(t *testing.T, timeout time.Duration, cond func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(2 * time.Millisecond)
	}
	return cond()
}

func okPollHandler(counter *int64) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(counter, 1)
		writeJSON(w, http.StatusOK, map[string]any{
			"vantage_version":           "0.1.0",
			"audit_chain_head":          map[string]any{"seq": 678, "signature": "vansig"},
			"commands":                  []any{},
			"cancel_signal_complete":    true,
			"new_edge_token":            nil,
			"next_poll_after_seconds":   0, // exercise the "fall back to base interval" path
			"min_required_edge_version": "0.1.0",
		})
	}
}

func TestRuntime_PollsOnSchedule(t *testing.T) {
	var n int64
	c, _ := runtimeClient(t, okPollHandler(&n))
	rt := NewRuntime(c, 15*time.Millisecond)
	rt.Start(context.Background())
	defer rt.Stop()

	if !waitFor(t, 2*time.Second, func() bool { return atomic.LoadInt64(&n) >= 3 }) {
		t.Fatalf("expected >=3 polls, got %d", atomic.LoadInt64(&n))
	}
	if !rt.IsConnected() {
		t.Errorf("IsConnected = false after successful polls")
	}
	if rt.LastSuccessfulSync().IsZero() {
		t.Errorf("LastSuccessfulSync not set after successful polls")
	}
}

func TestRuntime_PollErrorDoesNotKillLoop(t *testing.T) {
	var n int64
	// Persistent 5xx (transient/unexpected server error): the loop must keep
	// retrying, not die. (401 and token-persist are TERMINAL — covered by
	// TestRuntime_PermanentTokenRejection_StopsPolling etc.)
	h := func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&n, 1)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"vantage boom"}`))
	}
	c, _ := runtimeClient(t, h)
	rt := NewRuntime(c, 15*time.Millisecond)
	rt.Start(context.Background())
	defer rt.Stop()

	if !waitFor(t, 2*time.Second, func() bool { return atomic.LoadInt64(&n) >= 3 }) {
		t.Fatalf("loop stopped retrying after transient errors; polls=%d", atomic.LoadInt64(&n))
	}
	if rt.IsConnected() {
		t.Errorf("IsConnected = true despite persistent errors")
	}
	if rt.RecoveryRequired() {
		t.Errorf("a transient 5xx must NOT trip terminal recovery state")
	}
}

func TestRuntime_PermanentTokenRejection_StopsPolling(t *testing.T) {
	var n int64
	h := func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&n, 1)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"edge token expired","code":401}`))
	}
	c, _ := runtimeClient(t, h)
	rt := NewRuntime(c, 15*time.Millisecond)
	rt.Start(context.Background())
	defer rt.Stop()

	if !waitFor(t, 2*time.Second, func() bool { return rt.RecoveryRequired() }) {
		t.Fatal("expected RecoveryRequired after a permanent 401")
	}
	after := atomic.LoadInt64(&n)
	time.Sleep(90 * time.Millisecond) // would be ~6 polls at 15ms if still looping
	if got := atomic.LoadInt64(&n); got != after {
		t.Errorf("kept polling after permanent 401: %d -> %d", after, got)
	}
}

func TestRuntime_ConcurrentRotation_StopsPolling(t *testing.T) {
	var n int64
	h := func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&n, 1)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"token rotated concurrently","code":"token_concurrently_rotated"}`))
	}
	c, _ := runtimeClient(t, h)
	rt := NewRuntime(c, 15*time.Millisecond)
	rt.Start(context.Background())
	defer rt.Stop()

	if !waitFor(t, 2*time.Second, func() bool { return rt.RecoveryRequired() }) {
		t.Fatal("expected RecoveryRequired after a concurrent-rotation 401")
	}
}

func TestRuntime_StopCancelsCleanly(t *testing.T) {
	var n int64
	c, _ := runtimeClient(t, okPollHandler(&n))
	rt := NewRuntime(c, 15*time.Millisecond)
	rt.Start(context.Background())

	waitFor(t, time.Second, func() bool { return atomic.LoadInt64(&n) >= 1 })

	done := make(chan struct{})
	go func() { rt.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop did not return within 2s")
	}

	// No further polls after Stop.
	after := atomic.LoadInt64(&n)
	time.Sleep(60 * time.Millisecond)
	if got := atomic.LoadInt64(&n); got != after {
		t.Errorf("polls continued after Stop: %d -> %d", after, got)
	}
}

func TestRuntime_DoubleStartIsNoOp(t *testing.T) {
	var n int64
	c, _ := runtimeClient(t, okPollHandler(&n))
	rt := NewRuntime(c, 15*time.Millisecond)
	rt.Start(context.Background())
	rt.Start(context.Background()) // must not spawn a second goroutine
	defer rt.Stop()
	if !waitFor(t, time.Second, func() bool { return atomic.LoadInt64(&n) >= 1 }) {
		t.Fatal("runtime did not poll")
	}
}

func TestRuntime_HonorsRetryAfter(t *testing.T) {
	var mu sync.Mutex
	var times []time.Time
	first := true
	h := func(w http.ResponseWriter, r *http.Request) {
		// Only count /poll requests — the tag-sync goroutine also hits the
		// test server now, and those calls would otherwise inflate `times`
		// and defeat the cadence assertion.
		if r.URL.Path != "/api/edge/poll" {
			writeJSON(w, http.StatusOK, map[string]any{"synced_tags": 0, "synced_memberships": 0})
			return
		}
		mu.Lock()
		times = append(times, time.Now())
		rl := first
		first = false
		mu.Unlock()
		if rl {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate limited","code":429}`))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"vantage_version":           "0.1.0",
			"audit_chain_head":          map[string]any{"seq": 1, "signature": "s"},
			"commands":                  []any{},
			"cancel_signal_complete":    true,
			"new_edge_token":            nil,
			"next_poll_after_seconds":   0,
			"min_required_edge_version": "0.1.0",
		})
	}
	c, _ := runtimeClient(t, h)
	rt := NewRuntime(c, 20*time.Millisecond) // base interval far below Retry-After
	rt.Start(context.Background())
	defer rt.Stop()

	if !waitFor(t, 4*time.Second, func() bool { mu.Lock(); defer mu.Unlock(); return len(times) >= 2 }) {
		t.Fatal("expected at least 2 polls")
	}
	mu.Lock()
	gap := times[1].Sub(times[0])
	mu.Unlock()
	// Without honoring Retry-After the second poll would land ~20ms later.
	if gap < 900*time.Millisecond {
		t.Errorf("Retry-After not honored: gap between poll 1 and 2 = %v, want >= ~1s", gap)
	}
}

func TestRuntime_TokenPersistError_StopsPolling(t *testing.T) {
	var n int64
	// Poll returns a rotation; TokenStore.Set fails → Client.Poll returns
	// *TokenPersistError, which the loop must treat as terminal.
	ts := &memTokenStore{token: "vet_old", expiresAt: time.Now().Add(time.Hour), setErr: errors.New("disk full")}
	h := func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&n, 1)
		writeJSON(w, http.StatusOK, map[string]any{
			"vantage_version":           "0.1.0",
			"audit_chain_head":          map[string]any{"seq": 1, "signature": "s"},
			"commands":                  []any{},
			"cancel_signal_complete":    true,
			"new_edge_token":            "vet_rotated",
			"new_token_expires_at":      time.Now().Add(30 * 24 * time.Hour).Unix(),
			"next_poll_after_seconds":   0,
			"min_required_edge_version": "0.1.0",
		})
	}
	c, _ := newTestClient(t, h, ts, &memChainHead{seq: 1, sig: "edgesig"}, &memCheckpoint{})
	rt := NewRuntime(c, 15*time.Millisecond)
	rt.Start(context.Background())
	defer rt.Stop()

	if !waitFor(t, 2*time.Second, func() bool { return rt.RecoveryRequired() }) {
		t.Fatal("expected RecoveryRequired after rotation-persist failure")
	}
	after := atomic.LoadInt64(&n)
	time.Sleep(90 * time.Millisecond) // would be ~6 polls at 15ms if still looping
	if got := atomic.LoadInt64(&n); got != after {
		t.Errorf("poll loop kept polling after terminal token-persist error: %d -> %d", after, got)
	}
	if rt.IsConnected() {
		t.Errorf("IsConnected should be false in the recovery state")
	}
}

func TestStartRuntime_PublishesAfterStartAndStopClears(t *testing.T) {
	var polled int32
	h := func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&polled, 1)
		writeJSON(w, http.StatusOK, map[string]any{
			"vantage_version":           "0.1.0",
			"audit_chain_head":          map[string]any{"seq": 678, "signature": "vansig"},
			"commands":                  []any{},
			"cancel_signal_complete":    true,
			"new_edge_token":            nil,
			"next_poll_after_seconds":   0,
			"min_required_edge_version": "0.1.0",
		})
	}
	ts := &memTokenStore{token: "vet_live", expiresAt: time.Now().Add(time.Hour)}
	c, _ := newTestClient(t, h, ts, &memChainHead{seq: 1, sig: "edgesig"}, &memCheckpoint{})
	t.Cleanup(Stop)

	rt := startRuntime(c, 15*time.Millisecond, "default")
	if currentRuntime() != rt {
		t.Fatal("startRuntime did not publish the runtime singleton")
	}
	// The published runtime must actually be polling — i.e. Start ran before
	// it was published, so a concurrent Stop can't miss it (codex round 3).
	if !waitFor(t, 2*time.Second, func() bool { return atomic.LoadInt32(&polled) > 0 }) {
		t.Fatal("published runtime is not polling; Start did not run before publish")
	}
	Stop()
	if currentRuntime() != nil {
		t.Error("Stop did not clear the runtime singleton")
	}
}

func TestRuntime_SendEvent(t *testing.T) {
	var gotAuth string
	var gotBody []byte
	h := func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotBody, _ = io.ReadAll(r.Body)
		writeJSON(w, http.StatusOK, map[string]any{"accepted": 1, "rejected": []any{}})
	}
	c, _ := runtimeClient(t, h)
	rt := NewRuntime(c, time.Hour) // long interval; we only test SendEvent

	err := rt.SendEvent(context.Background(), Event{CorrelationID: "c1", Type: "command_result", OccurredAt: 1})
	if err != nil {
		t.Fatalf("SendEvent: %v", err)
	}
	if gotAuth != "bearer vet_live" {
		t.Errorf("Authorization = %q", gotAuth)
	}
	if len(gotBody) == 0 {
		t.Errorf("server received empty body")
	}
}

// ---- F4b persist-then-ack flow ----

// pollHandlerWithCommands returns a poll handler that hands out the supplied
// commands once, then empties thereafter (to avoid infinite re-delivery and
// matching ack count assertions). Also captures ack requests.
type ackCapture struct {
	mu      sync.Mutex
	batches [][]string
}

func (a *ackCapture) snapshot() [][]string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([][]string, len(a.batches))
	copy(out, a.batches)
	return out
}

func f4bPollAndAckHandler(t *testing.T, firstCommands []Command, ackCap *ackCapture) http.HandlerFunc {
	var pollCalls int64
	return func(w http.ResponseWriter, r *http.Request) {
		t.Helper()
		switch r.URL.Path {
		case "/api/edge/poll":
			cmds := []Command{}
			if atomic.AddInt64(&pollCalls, 1) == 1 {
				cmds = firstCommands
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"vantage_version":           "0.1.0",
				"audit_chain_head":          map[string]any{"seq": 1, "signature": "vansig"},
				"commands":                  cmds,
				"cancelled_correlation_ids": []any{},
				"cancel_signal_complete":    true,
				"next_poll_after_seconds":   0,
			})
		case "/api/edge/commands/ack":
			var body AckCommandsRequest
			_ = json.NewDecoder(r.Body).Decode(&body)
			ackCap.mu.Lock()
			ackCap.batches = append(ackCap.batches, body.AckedCorrelationIDs)
			ackCap.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acked": len(body.AckedCorrelationIDs)})
		default:
			http.NotFound(w, r)
		}
	}
}

// TestRuntime_PollPersistsAndAcksCommands: a poll that returns two new
// commands → both persisted, both correlation_ids acked.
func TestRuntime_PollPersistsAndAcksCommands(t *testing.T) {
	ackCap := &ackCapture{}
	cmds := []Command{
		{CorrelationID: "cid-A", TargetEndpointID: "host-1", CommandType: "restart_service", CommandParams: json.RawMessage(`{"service_name":"nginx"}`)},
		{CorrelationID: "cid-B", TargetEndpointID: "host-2", CommandType: "restart_service", CommandParams: json.RawMessage(`{"service_name":"redis"}`)},
	}
	c, _ := runtimeClient(t, f4bPollAndAckHandler(t, cmds, ackCap))
	store := &memCommandStore{}
	rt := NewRuntime(c, 15*time.Millisecond)
	rt.SetCommandStore(store)
	rt.Start(context.Background())
	defer rt.Stop()

	if !waitFor(t, 2*time.Second, func() bool {
		seen := store.seenIDs()
		return seen["cid-A"] && seen["cid-B"]
	}) {
		t.Fatalf("commands not persisted; seen=%v", store.seenIDs())
	}
	if !waitFor(t, 2*time.Second, func() bool {
		for _, batch := range ackCap.snapshot() {
			if len(batch) == 2 && batch[0] == "cid-A" && batch[1] == "cid-B" {
				return true
			}
		}
		return false
	}) {
		t.Fatalf("ack batch not observed: %v", ackCap.snapshot())
	}
}

// TestRuntime_PollDeDupesRedeliveredCommands: a poll returning the same
// commands twice persists each only once (correlation_id UNIQUE / ON CONFLICT
// DO NOTHING). Both responses still get acked (Decision 2 — re-acks benign).
func TestRuntime_PollDeDupesRedeliveredCommands(t *testing.T) {
	ackCap := &ackCapture{}
	cmd := Command{CorrelationID: "cid-dup", TargetEndpointID: "host-1", CommandType: "restart_service", CommandParams: json.RawMessage(`{"service_name":"nginx"}`)}
	// Custom handler: returns the same command on EVERY poll.
	h := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/edge/poll":
			writeJSON(w, http.StatusOK, map[string]any{
				"vantage_version":           "0.1.0",
				"audit_chain_head":          map[string]any{"seq": 1, "signature": "v"},
				"commands":                  []Command{cmd},
				"cancelled_correlation_ids": []any{},
				"cancel_signal_complete":    true,
				"next_poll_after_seconds":   0,
			})
		case "/api/edge/commands/ack":
			var body AckCommandsRequest
			_ = json.NewDecoder(r.Body).Decode(&body)
			ackCap.mu.Lock()
			ackCap.batches = append(ackCap.batches, body.AckedCorrelationIDs)
			ackCap.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acked": 0})
		}
	}
	c, _ := runtimeClient(t, h)
	store := &memCommandStore{}
	rt := NewRuntime(c, 15*time.Millisecond)
	rt.SetCommandStore(store)
	rt.Start(context.Background())
	defer rt.Stop()

	// Wait for at least 3 ack batches (one per poll). Persisted set must
	// still be exactly {cid-dup} regardless of re-delivery count.
	if !waitFor(t, 2*time.Second, func() bool {
		return len(ackCap.snapshot()) >= 3
	}) {
		t.Fatalf("not enough acks observed: %v", ackCap.snapshot())
	}
	seen := store.seenIDs()
	if !seen["cid-dup"] || len(seen) != 1 {
		t.Errorf("persisted set after re-deliveries=%v, want {cid-dup}", seen)
	}
	for _, batch := range ackCap.snapshot() {
		if len(batch) != 1 || batch[0] != "cid-dup" {
			t.Errorf("ack batch=%v, want [cid-dup] (re-ack is idempotent)", batch)
		}
	}
}
