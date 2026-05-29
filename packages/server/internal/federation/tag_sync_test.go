package federation

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vaporrmm/server/internal/db"
)

// withFastTagSync drops the tag-sync interval so tests don't wait the
// production 5-minute cadence.
func withFastTagSync(t *testing.T) {
	t.Helper()
	orig := TagSyncInterval
	TagSyncInterval = 5 * time.Millisecond
	t.Cleanup(func() { TagSyncInterval = orig })
}

// seedDevice inserts a device row with the supplied tag CSV. The columns
// included are the minimum the devices schema demands (id, hostname,
// tenant_id, tags) — additional columns default to their migration
// defaults.
func seedDevice(t *testing.T, id, hostname, tags string) {
	t.Helper()
	if _, err := db.DB.Exec(`INSERT INTO devices (id, hostname, tags, tenant_id) VALUES (?, ?, ?, 'default')`,
		id, hostname, tags,
	); err != nil {
		t.Fatalf("seed device %s: %v", id, err)
	}
}

// resetDevices truncates devices so each tag-sync test starts clean.
// Re-inits the shared TestMain :memory: DB if a prior test (notably
// integration_test) replaced and closed it — the pointer in db.DB might
// be live but stale schema state otherwise. Cheap on SQLite memory.
func resetDevices(t *testing.T) {
	t.Helper()
	if _, err := db.DB.Exec(`DELETE FROM devices`); err != nil {
		// Most likely cause: devices table missing because integration_test's
		// DB swap left db.DB pointing at a fresh empty memory DB. Re-init.
		t.Logf("delete devices initial attempt: %v; re-initing TestMain DB", err)
		oldDB := db.DB
		_ = os.Setenv("DATABASE_PATH", "file::memory:?cache=shared")
		if err := db.Init(); err != nil {
			t.Fatalf("db re-init: %v", err)
		}
		db.DB.DB.SetMaxOpenConns(1)
		if oldDB != nil {
			_ = oldDB.Close()
		}
		if _, err := db.DB.Exec(`DELETE FROM devices`); err != nil {
			t.Fatalf("delete devices after re-init: %v", err)
		}
	}
}

// tagSyncCapture captures POST /api/edge/tags/sync request bodies for
// assertions. The handler answers with a static success response.
type tagSyncCapture struct {
	mu      sync.Mutex
	calls   []SyncTagsRequest
	pushCnt int64
}

func (c *tagSyncCapture) snapshot() []SyncTagsRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]SyncTagsRequest, len(c.calls))
	copy(out, c.calls)
	return out
}

func tagSyncHandler(cap *tagSyncCapture) http.HandlerFunc {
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
		case "/api/edge/tags/sync":
			var body SyncTagsRequest
			_ = json.NewDecoder(r.Body).Decode(&body)
			cap.mu.Lock()
			cap.calls = append(cap.calls, body)
			cap.mu.Unlock()
			atomic.AddInt64(&cap.pushCnt, 1)
			writeJSON(w, http.StatusOK, map[string]any{
				"synced_tags":        len(body.Tags),
				"synced_memberships": sumMemberships(body.Tags),
			})
		default:
			http.NotFound(w, r)
		}
	}
}

func sumMemberships(tags []TagSync) int {
	n := 0
	for _, t := range tags {
		n += len(t.EndpointIDs)
	}
	return n
}

// TestTagSync_BuildsAndPushesMembership: devices with CSV tags get inverted
// into tag → device_ids and pushed via SyncTags. The wire is sorted by
// tag name + device id for stable bytes.
func TestTagSync_BuildsAndPushesMembership(t *testing.T) {
	withFastTagSync(t)
	resetDevices(t)
	seedDevice(t, "host-a", "h-a", "linux-prod,web-tier")
	seedDevice(t, "host-b", "h-b", "linux-prod,db-tier")
	seedDevice(t, "host-c", "h-c", "web-tier")
	cap := &tagSyncCapture{}
	c, _ := runtimeClient(t, tagSyncHandler(cap))
	rt := NewRuntime(c, time.Hour) // poll is slow; tag sync drives the test
	rt.Start(context.Background())
	defer rt.Stop()

	if !waitFor(t, 2*time.Second, func() bool { return len(cap.snapshot()) >= 1 }) {
		t.Fatalf("no SyncTags call observed")
	}
	first := cap.snapshot()[0]
	expectTag := func(name string, ids ...string) {
		t.Helper()
		for _, tg := range first.Tags {
			if tg.Name != name {
				continue
			}
			if len(tg.EndpointIDs) != len(ids) {
				t.Errorf("tag %s ids=%v, want %v", name, tg.EndpointIDs, ids)
				return
			}
			for i, id := range ids {
				if tg.EndpointIDs[i] != id {
					t.Errorf("tag %s ids[%d]=%s, want %s", name, i, tg.EndpointIDs[i], id)
				}
			}
			return
		}
		t.Errorf("tag %s missing from sync; got %+v", name, first.Tags)
	}
	expectTag("db-tier", "host-b")
	expectTag("linux-prod", "host-a", "host-b")
	expectTag("web-tier", "host-a", "host-c")
}

// TestTagSync_EmptyAndWhitespaceTagsDropped: empty CSV tokens (from
// leading/trailing commas or double commas) and whitespace are stripped.
// A device with only an empty tag contributes nothing.
func TestTagSync_EmptyAndWhitespaceTagsDropped(t *testing.T) {
	withFastTagSync(t)
	resetDevices(t)
	seedDevice(t, "host-x", "h-x", ",linux-prod, , web-tier ,")
	seedDevice(t, "host-empty", "h-empty", "")
	seedDevice(t, "host-only-spaces", "h-os", "  ,  ")
	cap := &tagSyncCapture{}
	c, _ := runtimeClient(t, tagSyncHandler(cap))
	rt := NewRuntime(c, time.Hour)
	rt.Start(context.Background())
	defer rt.Stop()

	if !waitFor(t, 2*time.Second, func() bool { return len(cap.snapshot()) >= 1 }) {
		t.Fatalf("no SyncTags call observed")
	}
	got := cap.snapshot()[0]
	if len(got.Tags) != 2 {
		t.Errorf("tags=%d, want 2 (linux-prod, web-tier); got %+v", len(got.Tags), got.Tags)
	}
	for _, tg := range got.Tags {
		if tg.Name != "linux-prod" && tg.Name != "web-tier" {
			t.Errorf("unexpected tag in sync: %q", tg.Name)
		}
		for _, id := range tg.EndpointIDs {
			if id != "host-x" {
				t.Errorf("unexpected device in tag %s: %s", tg.Name, id)
			}
		}
	}
}

// TestTagSync_PeriodicallyResyncs: the sync runs on every tick. With
// a 5ms interval, several syncs land in a 100ms window.
func TestTagSync_PeriodicallyResyncs(t *testing.T) {
	withFastTagSync(t)
	resetDevices(t)
	seedDevice(t, "host-a", "h-a", "linux-prod")
	cap := &tagSyncCapture{}
	c, _ := runtimeClient(t, tagSyncHandler(cap))
	rt := NewRuntime(c, time.Hour)
	rt.Start(context.Background())
	defer rt.Stop()

	if !waitFor(t, 2*time.Second, func() bool { return atomic.LoadInt64(&cap.pushCnt) >= 3 }) {
		t.Fatalf("expected >=3 syncs, got %d", atomic.LoadInt64(&cap.pushCnt))
	}
}

// TestTagSync_VantageErrorIsNonFatal: a 500 from Vantage is logged but
// the next tick still pushes.
func TestTagSync_VantageErrorIsNonFatal(t *testing.T) {
	withFastTagSync(t)
	resetDevices(t)
	seedDevice(t, "host-a", "h-a", "linux-prod")
	var syncCalls int64
	h := func(w http.ResponseWriter, r *http.Request) {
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
		case "/api/edge/tags/sync":
			n := atomic.AddInt64(&syncCalls, 1)
			if n <= 2 {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"vantage boom"}`))
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"synced_tags": 1, "synced_memberships": 1})
		}
	}
	c, _ := runtimeClient(t, h)
	rt := NewRuntime(c, time.Hour)
	rt.Start(context.Background())
	defer rt.Stop()

	if !waitFor(t, 2*time.Second, func() bool { return atomic.LoadInt64(&syncCalls) >= 3 }) {
		t.Fatalf("expected >=3 attempts after 500, got %d", atomic.LoadInt64(&syncCalls))
	}
}
