package federation

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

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
			"new_edge_token":            nil,
			"next_poll_after_seconds":   0,
			"min_required_edge_version": "0.1.0",
		})
	}
	ts := &memTokenStore{token: "vet_live", expiresAt: time.Now().Add(time.Hour)}
	c, _ := newTestClient(t, h, ts, &memChainHead{seq: 1, sig: "edgesig"}, &memCheckpoint{})
	t.Cleanup(Stop)

	rt := startRuntime(c, 15*time.Millisecond)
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
