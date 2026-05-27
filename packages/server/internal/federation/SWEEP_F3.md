# F3 sweep — six-phase audit (pre-Codex)

Run BEFORE involving Codex, per the F2 retrospective (eleven rounds
because the audit came after, not before — see Vantage `CLAUDE.md` →
"The six-phase audit pattern" and "F2 retrospective"). The pattern is
documented in the **Vantage** repo, not Edge's; F3 is the first Edge phase
to apply it.

Scope audited: `packages/server/internal/federation/*` (client, token
store, runtime, wiring, bootstrap), `internal/events/federation_checkpoints.go`,
`internal/handlers/federation.go`, db migration `053`, and the dashboard
pairing surfaces.

Result: **1 fix applied** (Phase 1, CHECK constraints), **1 design item
flagged** (Phase 2, per-tenant chain head — disposition pre-approved),
plus documented dispositions. No other violations.

---

## Phase 1 — Schema audit

`vantage_audit_checkpoints` (migration 053) — Edge's append-only log of
Vantage's chain head, symmetric to Vantage's `audit_checkpoints` (F2).

| Concern | Finding | Disposition |
|---|---|---|
| UNIQUE on `chain_seq` | None | **Correct — intentional.** The same head is recorded on every poll until Vantage's chain advances; this is an *observation log*, not the chain. UNIQUE would reject legitimate repeats. Matches Vantage's `audit_checkpoints` (F2 SWEEP), and contrasts the chain table itself (`audit_log.chain_seq`) where uniqueness *is* required. |
| `chain_seq` / `signature` invariants | Enforced only in Go (`RecordVantageChainCheckpoint`) | **FIX APPLIED.** Added `CHECK (chain_seq > 0)` and `CHECK (signature <> '')` to the table (both dialects). Vantage `CLAUDE.md` Pattern 8 / F2 round-10 (`008_constraints_sweep`): the schema must enforce its own invariants so a future code path that skips the helper can't corrupt the log. Verified by `TestVantageCheckpoints_SchemaRejectsInvalid`. Migration 053 is unmerged, so fixed in place (vs. F2's separate sweep migration, which fixed an already-merged 007). |
| `recorded_during` CHECK (enum) | None | Deferred. Only `'poll'` is written today; F4 will add `'events'`/`'command_result'`. A CHECK now would be a premature closed-enum that F4 must immediately widen. |
| FK | None | **Correct.** The column references Vantage's chain, which has no local table to reference. |
| Index | `idx_vantage_checkpoints_recorded_at` | Serves the deferred Q9 v1.1 verification CLI (linear read by time). No query filters `chain_seq`, so no index there. One index (vs. Vantage's two) because Edge records a single counterparty. |
| Dialect | `INTEGER PRIMARY KEY AUTOINCREMENT` (SQLite) / `BIGSERIAL PRIMARY KEY` (Postgres) via `PostgresSQL` override | Compliant; mirrors `tenant_oidc_configs`. |

Token store JSON envelope (`token_store.go`): carries a `version` field
(=1); `Get` rejects unknown versions rather than mis-parsing. Token field
holds `crypto.Encrypt` ciphertext (AES-256-GCM = authenticated, so
tampering fails decryption). Compliant.

## Phase 2 — Audit chain verification correctness

F3 **computes no signatures.** `LatestChainHead` reads an existing
`(chain_seq, signature)`; `RecordVantageChainCheckpoint` stores Vantage's
already-signed values verbatim. Grep confirms no `Sign`/`HMAC`/`sha256` in
F3 code. No signature-recompute path was introduced. N/A by construction.

**FLAGGED (disposition pre-approved):** `LatestChainHead` queries
`audit_logs` **globally** (`ORDER BY chain_seq DESC LIMIT 1`), but Edge
assigns `chain_seq` **per tenant** (`loadLastAuditState`). For the locked
topology this is correct — a federated Edge is effectively single-tenant
(one Edge ↔ one Vantage ↔ one tenant, #22 Q3/Q8), so the global head
equals that tenant's head. If an Edge ever federates while genuinely
multi-tenant, this needs a tenant predicate plus a local notion of "the
federated tenant_id". Documented inline in `federation_checkpoints.go`.
Not a blocker; kept as the locked spec dictates.

## Phase 3 — UPDATE statement audit

No SQL `UPDATE` statements in F3 (grep confirms; the only write is the
checkpoint `INSERT`). The two "update-like" mutations:

| Mutation | Mechanism | Disposition |
|---|---|---|
| `FileTokenStore.Set` (rotation persist) | write `.new` → fsync → `rename(2)` → fsync dir | **Atomic on Linux** (POSIX `rename` over an existing path is atomic), Edge's primary target. A concurrent reader (`Get`, called by `PushEvents`) sees either the old or the complete new file — never a partial write, which is exactly why rotation persistence is safe against an in-flight event push. Windows `rename`-over-existing is not guaranteed atomic; documented for a future port. |
| `Runtime` last-sync / connected fields | in-memory, `sync.RWMutex` | Single-process by design (#22 Q10 multi-node is Vantage-only). No cross-request shared state. Documented on the type. |

Concurrency note: only the single poll goroutine calls `Set`; `PushEvents`
only calls `Get`. No concurrent `Set`/`Set` (which would race on the
shared `.new` path) is possible under the single-writer invariant.

## Phase 4 — DELETE statement audit

No SQL `DELETE` in F3. `FileTokenStore.Clear` removes the token file
(plus any stale `.new`). It is the F6 unpair primitive — not wired into a
running path in F3. Single-process invariant means no concurrent
`Set`/`Clear`. Documented.

## Phase 5 — Handler structure audit

| Handler | Structure | Disposition |
|---|---|---|
| `POST /federation/validate-bundle` | parse → `ValidateBundle` (pure) → return | No mutations. Compliant. |
| `POST /federation/bootstrap` | parse → validate → `Bootstrap` → audit (async) → respond | Compliant. The pre-validate gives a clean 400 before any side effect; bootstrap failures map to precise statuses (401/409/426/500). |
| `GET /federation/status`, `GET /federation/network` | read-only | n/a |

`Bootstrap` internal ordering (validate → persist config+JWT key → join
tailnet → register → audit+start): the **edge token persist is the
effective commit.** Config and JWT-key writes are idempotent prerequisites
that are *inert without a token* — `MaybeStart` starts the loop only when
**both** a token and config exist, so a failure before the token persist
leaves the Edge standalone on next boot regardless of stale config. Two
failure surfaces can't be made atomic (filesystem + tailnet + network) and
are handled with loud compensation logging, mirroring F2's
`mintEnrollmentToken` documented-tradeoff disposition:

- register fails after tailnet join → logged; no auto-`tailscale logout`
  (the single-use auth key is already spent, #22 Q3);
- token issued but unpersistable (`TokenPersistError`) → the floating
  token is logged for manual recovery; the Edge 401s next request and must
  re-enroll.

Minor (low severity): the chain-seed audit write (`auditPaired`) is
best-effort (`AuditLogTenantSync` logs on failure, doesn't return). If it
fails, polls 400 until any audited action seeds the chain. DB-write
failure on a freshly-paired Edge is rare; any subsequent admin action
recovers it. Left as-is.

Gating: `validate-bundle` / `bootstrap` / `status` are `super_admin`-only
(`auth.SuperAdminMiddleware`) under the `/api/v1` group, so they also carry
the session-cookie + CSRF double-submit protection. No extra rate limiter
(F2 SWEEP Checkpoint 6: `/api/v1/*` are session+CSRF gated → n/a, unlike
the unauthenticated Vantage `/register`). `network` is any-authed and
returns only `{paired, vantage_url}`, mirroring the `/tailscale/connection`
transparency indicator (#18).

## Phase 6 — Configuration audit

| Item | Finding | Disposition |
|---|---|---|
| New env vars | `FEDERATION_TOKEN_PATH`, `FEDERATION_CONFIG_PATH`, `FEDERATION_JWT_KEY_PATH` | All optional, with `/etc/vaporrmm/*` defaults. The bundle provides everything operationally; none are required. |
| `/etc/vaporrmm` existence | Handled | `Set`, `SaveConfig`, `persistVantageJWTKey` all `os.MkdirAll(dir, 0o700)` before writing. Files are `0o600`. |
| Encryption | Required for persistence | Token + JWT key gate on `crypto.MustBeEnabled()`; `Bootstrap` fails fast if absent (no plaintext secret ever written). `crypto.Encrypt` alone passes through in the dev opt-out, hence the explicit gate. |
| `edge_version` | `buildVersion` (default `"dev"`) | Release builds set a semver via ldflags. A `"dev"` Edge pairing with a Vantage that enforces `MINIMUM_REQUIRED_EDGE_VERSION` would be refused (426); with no minimum set (dev), it's accepted. Documented; acceptable for the dev-only case. |

---

## Findings summary

1. **Phase 1 — CHECK constraints (FIXED).** `vantage_audit_checkpoints`
   now enforces `chain_seq > 0` and `signature <> ''` at the schema layer.
2. **Phase 2 — per-tenant chain head (FLAGGED, accepted).** Global query;
   correct for the locked single-tenant-federated topology; documented for
   a future multi-tenant Edge.

All other phases: compliant, several with explicit documented tradeoffs
(atomic-rename, single-process state, bootstrap multi-step compensation).

## F2-retrospective question — did the audit find anything beyond what Codex iteration would have found?

**Partly, and it front-loaded the rest.**

- The Phase-1 CHECK constraints are the direct F3 analog of what Codex
  found in F2 **round 10** (`audit_log.chain_seq` UNIQUE, `edges.token_hash`
  partial-unique, the FK sweep). Codex would very likely have flagged the
  missing schema-layer invariants too — the audit caught them *before* the
  first review, collapsing a probable round.
- The Phase-2 per-tenant chain-head question is the kind of subtle,
  spec-adjacent issue Codex reviewing against #22 *might* surface and might
  not; the audit surfaced it proactively and got an explicit disposition
  rather than discovering it mid-review.
- The audit also confirmed the absence of the F2 failure classes that cost
  rounds 1–6 (consume races, singleton INSERT races, in-tx rotation): F3's
  rotation is client-side persist-before-return, and its only DB write is
  an append-only INSERT, so those classes don't apply here.

Net: one likely-Codex-round avoided (schema constraints) and one design
ambiguity resolved up front. Expectation for the Codex pass: clean or one
minor finding.

---

## Codex round-1 findings (addressed)

Codex's first review found 6 findings (3×P1, 2×P2, 1×P3), all fixed:

| # | Pri | Fix | Test |
|---|-----|-----|------|
| 1 | P1 | bootstrap persists config/JWT key only after the token commit; clears the token on partial-write failure (all-or-nothing) | `TestBootstrap_ConfigPersistFails_TokenCleared` |
| 2 | P1 | token store uses `os.CreateTemp` (unique temp) instead of a fixed `.new`, so concurrent `Set()` can't collide | `TestFileTokenStore_AtomicWrite_ConcurrentSetsNoInterference` (`-race`) |
| 3 | P1 | bootstrap preserves existing Tailscale flags (`tailscale debug prefs` → re-passed on `up`) | `TestCLITailscale_Up_PreservesExistingFlags`, `...TolerantOfMissingPrefs` |
| 4 | P2 | bootstrap errors classified via sentinels (400/503/500) instead of blanket 500 | `TestBootstrapErrStatus`, `TestBootstrap_ExpiredBundle_WrapsBundleValidation` |
| 5 | P2 | runtime honors `Retry-After` on 429 instead of retrying at the base interval | `TestRuntime_HonorsRetryAfter` |
| 6 | P3 | `atomicWriteFile` surfaces directory-fsync errors instead of swallowing them | see note below |

**Finding 6 test note:** propagation is mechanically verified by code
review; a dedicated failure-injection unit test would require a mock
filesystem (directory `fsync` does not fail on a healthy Linux tmpdir, so
it can't be triggered from a normal `go test`). The happy-path token-store
tests confirm the dir-fsync success path does not regress.

The categories these 6 findings revealed (file-system concurrency,
external-CLI invocation, HTTP error classification, protocol-courtesy
backoff, generalized state-mutation error propagation, handler-level —
not just DB-level — mutation ordering) are folded into the extended
8-phase audit pattern posted to issue #22 for F4–F8.
