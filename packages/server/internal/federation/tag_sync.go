package federation

import (
	"context"
	"database/sql"
	"log/slog"
	"strings"
	"time"

	"vaporrmm/server/internal/db"
)

// TagSyncInterval is how often the Edge re-computes its tag membership
// and pushes the snapshot to Vantage (Decision 7). 5 minutes balances
// staleness (operator tag-targeted enqueues expand against this mirror)
// against load: a 1000-device Edge serializes ~50KB per sync. Var so
// tests can drop to milliseconds.
var TagSyncInterval = 5 * time.Minute

// runTagSync is the periodic goroutine that recomputes the Edge's
// tag → device_ids map and pushes it to Vantage via /api/edge/tags/sync.
// Wipe-and-replace semantics at Vantage: prior memberships for this Edge
// are dropped and the supplied set is installed in one tx (Decision 7).
//
// The Edge's tag model is the CSV column devices.tags (pre-federation;
// installed via migration 003). F4b parses it on every sync rather than
// maintaining a normalized table — the wire shape Vantage expects
// (TagSync{Name, EndpointIDs[]}) is what it is regardless of how the
// Edge stores it locally, and the parse cost is dominated by the network
// round-trip in practice.
//
// Failure handling is non-fatal: a transient Vantage error logs and
// retries on the next tick. Stale tag mirrors at Vantage are a brief
// operational annoyance (tag-targeted enqueues might miss recently-
// added devices for ≤TagSyncInterval), not a correctness issue.
func (r *Runtime) runTagSync(ctx context.Context) {
	defer r.wg.Done()
	// One sync at startup so the mirror is warm before the first poll
	// cycle — operators typically tag-target right after pairing.
	r.tagSyncOnce(ctx)
	ticker := time.NewTicker(TagSyncInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		r.tagSyncOnce(ctx)
	}
}

// tagSyncOnce performs a single tag sync cycle: read devices, build the
// map, push to Vantage.
func (r *Runtime) tagSyncOnce(ctx context.Context) {
	tags, err := computeTagMembership(ctx, r.tenantID)
	if err != nil {
		slog.Error("tag sync: compute membership failed", "error", err)
		return
	}
	if _, err := r.client.SyncTags(ctx, tags); err != nil {
		slog.Warn("tag sync: vantage push failed; will retry next cycle",
			"error", err, "tags", len(tags))
		return
	}
	slog.Info("tag sync: pushed to vantage", "tags", len(tags))
}

// computeTagMembership reads every device's tags CSV and inverts it into
// a tag → []device_ids map, serialized as []TagSync for the wire.
//
// Tags are case-sensitive and whitespace-trimmed per-token. Empty tokens
// (from a leading/trailing comma or a double comma) drop out. A device
// with no tags contributes nothing. The output is sorted by tag name so
// the wire bytes are stable across calls for a stable input — easier on
// Vantage's diff machinery and on integration-test snapshots.
func computeTagMembership(ctx context.Context, tenantID string) ([]TagSync, error) {
	// COALESCE(tags,'') defends against pre-existing/manual/imported rows
	// where devices.tags is NULL — Scan into a plain string would otherwise
	// fail and abort the entire sync (codex review of PR #26 round 1 #5),
	// stranding Vantage's tag mirror across every device.
	//
	// Tenant filter (codex review of PR #26 round 4 #3): without this a
	// multi-tenant Edge leaks every tenant's device ids into Vantage's
	// tag mirror for the paired tenant; a Vantage tag-targeted enqueue
	// then expands into other tenants' devices. Empty tenantID
	// (legacy/test wiring) skips the filter.
	var (
		rows *sql.Rows
		err  error
	)
	if tenantID == "" {
		rows, err = db.DB.Query(`SELECT id, COALESCE(tags, '') FROM devices`)
	} else {
		rows, err = db.DB.Query(`SELECT id, COALESCE(tags, '') FROM devices WHERE tenant_id = ?`, tenantID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	membership := map[string][]string{}
	for rows.Next() {
		var id, tagsCSV string
		if err := rows.Scan(&id, &tagsCSV); err != nil {
			return nil, err
		}
		// Codex round 3 #3: a CSV like "prod,prod" (manual/imported row,
		// dedup never enforced at insert time) would append the device id
		// twice for the same tag. Vantage's wipe-and-replace tx then either
		// rejects the duplicate (composite-PK violation) or expands the
		// target set with duplicates on tag-targeted enqueue. Dedupe per
		// device — a tag → device link is set-valued, not multiset.
		seen := map[string]struct{}{}
		for _, raw := range strings.Split(tagsCSV, ",") {
			tag := strings.TrimSpace(raw)
			if tag == "" {
				continue
			}
			if _, dup := seen[tag]; dup {
				continue
			}
			seen[tag] = struct{}{}
			membership[tag] = append(membership[tag], id)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Build the sorted output. Vantage's wipe-and-replace tx doesn't care
	// about order, but stable bytes make wire diffs predictable.
	names := make([]string, 0, len(membership))
	for name := range membership {
		names = append(names, name)
	}
	sortStrings(names)
	out := make([]TagSync, 0, len(names))
	for _, name := range names {
		ids := membership[name]
		sortStrings(ids)
		out = append(out, TagSync{Name: name, EndpointIDs: ids})
	}
	return out, nil
}

// sortStrings is a tiny dependency-free string sort so tag_sync.go does
// not import "sort" just for one call.
func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j-1] > s[j]; j-- {
			s[j-1], s[j] = s[j], s[j-1]
		}
	}
}
