# MDI Runtime Data Inventory

This document lists every runtime file that MDI reads or writes during
operation.  Runtime files are **never committed to source control**.

**Related docs:** [Operator Guide](operator-guide.md) · [Production Runbook](runbooks/mdi-production-runbook.md) · [Error Recovery Matrix](error-recovery-matrix.md)

---

## Production operator reference (MDI-18B / MDI-19)

### Permission matrix (current)

Shared quota files use **group `dns-tool` and mode `660`**. Owner may be
`root`, `mdi`, or `www-data` depending on the last writer — non-root
`os.replace` cannot preserve `root` ownership.

| Path | Owner:Group | Mode | Shared? |
|---|---|---|---|
| `/var/lib/dns-tool/` | root:dns-tool | 2770 | Yes |
| `vt_usage.json` | *:dns-tool | 660 | Yes — MDI + VT Bulk |
| `vt_usage_history.jsonl` | www-data:dns-tool | **664** | Yes — metadata append; group **must** have write |
| `vt_daily_history.json` | *:dns-tool | 660 | Yes |
| `vt_usage.lock` | root:dns-tool | 660 | Yes — flock coordination |
| `mdi_latest_job.json` | mdi:mdi | 600 | **No** — MDI only |
| `vt_latest_job.json` | www-data:www-data | 600 | **No** — VT Bulk only |
| `/etc/dns-tool/secrets.env` | root:dns-tool | 640 | Secrets (never print) |

### Shared vs private

| Category | Files |
|---|---|
| **Shared** | `vt_usage.json`, `vt_usage_history.jsonl`, `vt_daily_history.json`, `vt_usage.lock` |
| **MDI private** | `mdi_latest_job.json` |
| **VT Bulk private** | `vt_latest_job.json` (MDI must never read/write) |

### Metadata-only inspection

Operators and admins may use `stat` and `ls -l` on runtime paths. **Do not**
`cat`, `tail`, `jq`, or paste file contents into tickets, chat, or docs.

### Never print (contents)

| File | Reason |
|---|---|
| `/etc/dns-tool/secrets.env` | API keys and credentials |
| `mdi_latest_job.json` | Full job snapshot with operator-submitted domains/URLs |
| `vt_latest_job.json` | VT Bulk job data (MDI does not access) |
| `vt_usage_history.jsonl` | Append-only history (metadata-only per line, but still sensitive operational data) |

### Operations that do not mutate runtime

| Operation | Runtime impact |
|---|---|
| `GET /api/mdi/dashboard` | Read-only |
| `POST /api/mdi/jobs/estimate` | Read-only (`vt_usage.json` read) |
| `POST /api/mdi/jobs/{id}/export` | No writes; in-memory download only |
| Safe GET smoke tests | No writes |

### Usage history append permissions (VTFIX-02E)

Both MDI (`mdi` user) and VT Bulk Check (`www-data`) append to
`vt_usage_history.jsonl`. Required mode: **`0664`** with group **`dns-tool`**
(preferred owner **`www-data`**). Mode **`0644`** breaks appends for both
backends even though they are in group `dns-tool`.

After any manual JSONL cleanup or replacement, run:

```bash
sudo bash scripts/fix-vt-usage-history-perms.sh
```

See [Production Runbook — JSONL permission hardening](runbooks/mdi-production-runbook.md#vt_usage_historyjsonl-permission-hardening-vtfix-02e).

---

### Usage history privacy

Records in `vt_usage_history.jsonl` are **aggregate metadata only** on new MDI
completions: counts, durations, triage bucket totals, operation type. They do
**not** contain raw domains, URLs, or per-item VT engine results. See
[Field Purpose Map](field-purpose-map.md) for field-level detail.

### Quota lock validation (MDI-21 / MDI-21A)

Controlled **sequential and light concurrent** quota-consuming production
validation passed after the VT Bulk stale-cache hotfix (MDI-21A). Shared files
must remain group `dns-tool` and mode `660`; owner may be the last writer
(`root`, `mdi`, or `www-data`). This was **not** a stress or load test. See
[Production Runbook — Quota lock validation status](runbooks/mdi-production-runbook.md#quota-lock-validation-status-mdi-21).

---


## Files in `/var/lib/dns-tool/`

This directory is `root:dns-tool` mode `2770` (MDI-18B) and is shared between the
VirusTotal Bulk Check tool (`dns-tool-backend`) and MDI (`mdi-backend`).

### `vt_usage.lock` — Cross-process quota flock (MDI-19)

| Field | Value |
|---|---|
| **Full path** | `/var/lib/dns-tool/vt_usage.lock` |
| **Format** | Empty support file; POSIX `fcntl.flock` coordination only |
| **Owner** | `root:dns-tool` |
| **Permissions** | `660` |
| **MDI uses** | `services/quota_lock.py` — shared lock for reads, exclusive for writes |
| **VT Bulk uses** | `quota_lock.py` (dns-tool backend) — same semantics |
| **Env override** | `VT_QUOTA_LOCK_FILE` (tests) |
| **Timeout** | 5 seconds → `quota_lock_timeout`; no quota file mutation on timeout |
| **Critical rule** | Do **not** hold this lock during external VT HTTP calls |

Both services must deploy locking together. Partial rollout leaves the lost-update race.

Production validation: MDI-21 rerun passed after MDI-21A (see runbook). Not a load test.

**VTFIX-02F (pending deploy):** VTFIX-02D redeploy regressed VT Bulk live-counter
coordination — daily-history v2 remained correct but `vt_usage.json` could
undercount when both tools wrote same-day. Fix restores flock read-modify-write
in VT Bulk while keeping VTFIX-02D additive daily-history writes. Coordinated
VT Bulk deploy required; MDI writer already uses flock. See runbook §7.

### `vt_usage.json` — Shared daily VT quota counter

| Field | Value |
|---|---|
| **Full path** | `/var/lib/dns-tool/vt_usage.json` |
| **Format** | JSON: `{"date_utc": "YYYY-MM-DD", "daily_lookups_used": N}` |
| **Owner** | `root:dns-tool` |
| **Permissions** | `660` (group `dns-tool`; MDI and VT Bulk read/write) |
| **MDI reads** | Yes — `vt_quota.read_usage_state()` and `GET /api/mdi/usage` |
| **MDI writes** | Yes — `quota_writer.increment_quota()` under flock (MDI-06+) |
| **Contains item data** | No — counts only |
| **Source-control** | Excluded by `.gitignore` (`/var/lib/dns-tool/`) |
| **Cleanup rule** | Resets automatically at UTC midnight (date rollover); never manually delete |
| **MDI-03 touches** | READ ONLY — `vt_quota.get_usage_summary()` |

### `vt_usage_history.jsonl` — Per-job JSONL usage history

| Field | Value |
|---|---|
| **Full path** | `/var/lib/dns-tool/vt_usage_history.jsonl` |
| **Format** | JSONL: one JSON object per line, one record per completed job |
| **Owner** | `root:dns-tool` |
| **Permissions** | `660` |
| **MDI reads** | Yes — `GET /api/mdi/dashboard` (metadata aggregates) |
| **MDI writes** | Yes — append metadata-only record per completed job (`tool_name: "mdi"`) |
| **Contains item data** | No — metadata-only counts; no domain names or URLs |
| **Source-control** | Excluded by `.gitignore` |
| **Cleanup rule** | Append-only; never truncate manually. A future maintenance ticket may archive old records. |
| **MDI-03 touches** | NOT touched |

Existing records from vt-bulk-check do not have a `tool_name` field; MDI
records will always include `"tool_name": "mdi"`.  The CSV exporter in
vt-bulk-check will encounter this field as an unknown key and silently ignore it
until a future column-addition ticket updates that exporter.

### `vt_daily_history.json` — Rolling 90-day daily usage

| Field | Value |
|---|---|
| **Full path** | `/var/lib/dns-tool/vt_daily_history.json` |
| **Format** | Unified JSON (VTFIX-02D): per-day `total_quota_units` + `tools` buckets |
| **Owner** | `root:dns-tool` |
| **Permissions** | `660` |
| **MDI reads** | Yes — dashboard quota trend (optional) |
| **MDI writes** | Yes — `quota_writer.update_daily_history()` on job completion (`tool: mdi`) |
| **VT Bulk writes** | Yes — additive `vt_bulk_check` bucket per quota increment / job completion |
| **Contains item data** | No — aggregate daily counts only |
| **Source-control** | Excluded by `.gitignore` |
| **Cleanup rule** | Pruned automatically to last 90 days on each write |
| **MDI-03 touches** | NOT touched |

**Unified per-day shape (future writes, VTFIX-02D):**

```json
{
  "YYYY-MM-DD": {
    "schema_version": 2,
    "total_quota_units": 0,
    "tools": {
      "mdi": {"quota_units": 0, "jobs": 0, "items_processed": 0},
      "vt_bulk_check": {"quota_units": 0, "jobs": 0, "items_processed": 0},
      "legacy": {"quota_units": 0, "jobs": 0, "items_processed": 0}
    }
  }
}
```

**Backward read compatibility (no production migration):**

| Legacy shape | Reader/writer behavior |
|---|---|
| Integer day value | Normalized to `tools.legacy` — **not** counted as MDI |
| `{"quota_units": N, "tool": "mdi"}` | Normalized to `tools.mdi` |
| Unified dict | Merged additively per tool; same-day writes do not overwrite other tools |

Existing production file contents are **not** rewritten or backfilled by deploy.

### `vt_latest_job.json` — VT Bulk Check job recovery snapshot

| Field | Value |
|---|---|
| **Full path** | `/var/lib/dns-tool/vt_latest_job.json` |
| **Format** | JSON: full job snapshot including normalised results |
| **Owner** | `www-data` |
| **Permissions** | `600` (restricted) |
| **MDI reads** | **NEVER** |
| **MDI writes** | **NEVER** — exclusively owned by vt-bulk-check |
| **Contains item data** | Yes — normalised item keys and VT results |
| **Source-control** | Excluded by `.gitignore` |
| **Cleanup rule** | Automatically expired after 7 days by vt-bulk-check; never manually delete |
| **MDI-03 touches** | NOT touched |

> **Hard rule:** MDI must never read or write `vt_latest_job.json`.
> MDI uses a separate `mdi_latest_job.json` for its own job recovery.

---

## Planned future files in `/var/lib/dns-tool/`

### `mdi_daily_history.json` — MDI rolling daily history *(future)*

| Field | Value |
|---|---|
| **Full path** | `/var/lib/dns-tool/mdi_daily_history.json` |
| **Format** | JSON: `{"YYYY-MM-DD": N, ...}` |
| **MDI reads** | Yes — dashboard chart |
| **MDI writes** | Yes — alongside quota increment |
| **Contains item data** | No — daily totals only |
| **Source-control** | Excluded by `.gitignore` |
| **Created in** | Future quota-increment ticket |

---

## MDI-08 runtime file access summary

### MDI-08 runtime behavior

MDI-08 introduces disk persistence for the latest completed MDI job.

| File | MDI-08 Access | Notes |
|---|---|---|
| `mdi_latest_job.json` | **NEW — READ + WRITE (atomic)** | Written after each job reaches `done` or `error` status. Read by `GET /api/mdi/jobs/latest` for recovery. |
| `vt_usage.json` | **READ ONLY** (estimate/submit checks, unchanged) | Not touched by persistence layer. |
| `vt_usage_history.jsonl` | **APPEND** (at job completion, MDI-06 behavior unchanged) | Not changed. Recovery does not add new records. |
| `vt_daily_history.json` | **READ + WRITE** (at job completion, MDI-06 unchanged) | Not changed. |
| `vt_latest_job.json` | **NEVER** | MDI hard rule, unchanged. |

### `mdi_latest_job.json` — MDI latest job recovery file *(created in MDI-08)*

| Field | Value |
|---|---|
| **Full path** | `/var/lib/dns-tool/mdi_latest_job.json` |
| **Env var override** | `MDI_LATEST_JOB_FILE` |
| **Format** | JSON: full MDI job snapshot (see below) |
| **MDI reads** | Yes — `job_persistence.read_latest_job()` → `GET /api/mdi/jobs/latest` |
| **MDI writes** | Yes — `job_persistence.write_latest_job()` after job completion. Atomic: `tmp → os.replace()` |
| **Permissions** | `600` (`mdi:mdi` after write via `os.chmod()`) |
| **Owner** | `mdi:mdi` (MDI-18B — service runs as user `mdi`) |
| **Contains item data** | **Yes** — normalized domains/URLs and per-item VT results |
| **Data sensitivity** | Operational threat-intel data, not PII. Private to MDI operator. |
| **Retention** | Overwritten by each subsequent completed/error job. No TTL. |
| **Source-control** | Excluded by `.gitignore` (`/var/lib/dns-tool/`) |
| **Cleanup** | Manual only, with operator approval |
| **Corrupt behavior** | `read_latest_job()` returns `None` → `GET /api/mdi/jobs/latest` returns 404. Backend never crashes. |
| **Missing behavior** | Same as corrupt: `None` → 404. |
| **Shared with** | Not shared. Private to MDI (`vt_latest_job.json` belongs exclusively to VT Bulk Check). |

**Why full item-level data is allowed in this file:**

This file is **not** the shared metadata-only history log (`vt_usage_history.jsonl`).
It is a private, single-slot, operator-owned recovery file. The operator submitted the
data; the operator is the only consumer of this recovery. The file is:
- git-excluded
- overwritten (not appended) on each completed job
- not queryable as a historical domain database
- not accessible to other tools

### MDI-08 write sequence in `job_processor.py`

1. Set `job.status = "done"` or `"error"`
2. Set `job.completed_at`
3. `_write_history()` — appends metadata-only record to `vt_usage_history.jsonl`
4. `_write_persistence()` — atomically writes full job to `mdi_latest_job.json`

Step 4 failure is logged and swallowed — the in-memory job remains valid for the
current session even if disk persistence fails.

### MDI-15 refresh/rescan actions

Manual refresh/scan updates the **existing job in-place** (same `job_id`).

**Per-row persistence (MDI-64):** During a bulk refresh/scan action, each
completed row outcome is written to `mdi_latest_job.json` immediately after
quota increment and in-memory row update. This uses the same atomic
`.tmp` + `os.replace()` path as batch-end persistence. If the backend restarts
mid-action, rows persisted before the restart remain completed; remaining
eligible rows can be reprocessed manually. Automatic action resume is not
implemented.

After the full action batch completes:

1. Final cleanup persist clears `action_in_progress` and ephemeral phase fields
2. One **aggregate-only** record appended to `vt_usage_history.jsonl` with
   `operation: "refresh"` or `operation: "force_scan"`

Usage history JSONL remains **batch-level** for actions — a mid-action crash may
under-count history entries even when per-row job snapshots were saved. The
advisory client-side completion summary (e.g. MDI-63 selected-pending) is
ephemeral and may be unavailable after reload.

Action batches do not create a new job. Saved `use_domain_reports` and
`stale_threshold_days` from the original job are preserved.

**Server-side action summary (MDI-65):** After a bulk refresh/scan action
completes, `last_action_summary` on the job records authoritative outcome
counts (`items_completed`, `items_still_pending`, `items_failed`,
`items_skipped`, `items_quota_blocked`, etc.). Exposed via
`GET /api/mdi/jobs/latest` and persisted in `mdi_latest_job.json`. Action
history JSONL receives additive summary fields. No partial/in-progress summary
in v1; no automatic resume. Client-derived completion summaries remain as
fallback when `last_action_summary` is absent.

**Test isolation (MDI-14A + MDI-15):** All backend tests redirect runtime paths
via `backend/tests/conftest.py` autouse fixture — live files are never touched.

### MDI-15A auto-rescan (initial job processing only)

Auto-rescan runs **only during initial job submission processing**, inline after
the first VT report and triage for each item. It does **not** run on recovered
jobs, after manual refresh/scan, or on a background schedule.

**`mdi_latest_job.json` stores:**
- Saved options: `auto_rescan_stale`, `max_auto_rescans`
- Aggregate counters: `auto_rescan_attempted_count`, `auto_rescan_completed_count`,
  `auto_rescan_failed_count`, `auto_rescan_skipped_count`,
  `auto_rescan_quota_blocked_count`
- Updated result rows and item-level `errors` (e.g. `auto_rescan_quota_blocked`,
  `vt_scan_pending`)

**`vt_usage_history.jsonl` stores (aggregate-only, on `operation: report_lookup`):**
- `auto_rescan_enabled`
- Same five auto-rescan counter fields

**Must not appear in usage history:** raw domains, URLs, engine names, VT engine
results, EPP status, registrar, nameservers, per-item live/HTTP status, full
result rows, or `item_order`.

**Test isolation:** `backend/tests/conftest.py` redirects all runtime paths to
`tmp_path`; no live quota consumed during tests.

### MDI-08 recovery flow

On `mdi-backend` restart the in-memory store is empty.  The frontend calls
`GET /api/mdi/jobs/latest` on mount:
1. Backend checks in-memory store (empty after restart).
2. Backend reads `mdi_latest_job.json`.
3. Deserializes → registers job back into in-memory store.
4. Returns `JobStatusResponse` to frontend.
5. Frontend shows results with "↩ Restored from last session" notice.

If `mdi_latest_job.json` is missing or corrupt: endpoint returns 404, frontend
shows nothing on mount (silent). This is a **recovery miss**, not runtime
corruption — quota files and history are unaffected. See
[Error Recovery Matrix — Recovery behavior](error-recovery-matrix.md#f-recovery-behavior-matrix).

**Persistence write failure:** If step 4 (`_write_persistence`) fails, the
in-memory job remains valid for the current session but will not restore after
restart. Failure is logged and swallowed; operators may see a completed job until
refresh, then no restore. Admin checks disk space and `mdi` ownership on
`/var/lib/dns-tool/`.

### MDI-08 known limitation

If `mdi-backend` restarts while a job is still **running**, that in-flight job is
lost.  `mdi_latest_job.json` retains the **previous** completed job (the in-progress
job was never written to disk).  The previous completed job will be restored instead.
This is a documented MDI-08 limitation; mid-job checkpoint writes are deferred.

### MDI-08 test isolation

All MDI-08 tests inject `tmp_path`-based paths via `MDI_LATEST_JOB_FILE` env var
and the `job_file=tmp_path/...` parameter.  The live
`/var/lib/dns-tool/mdi_latest_job.json` is **never created or modified** by any
MDI-08 test.

---

## MDI-16 export runtime behavior

`POST /api/mdi/jobs/{job_id}/export` generates CSV or JSON evidence **entirely
in memory** and returns it as a browser download attachment.

| Guarantee | Detail |
|---|---|
| Server persistence | **None** — no export directories, no files written to disk |
| Runtime mutation | **None** — `mdi_latest_job.json`, `vt_usage.json`, history files unchanged |
| Usage history | **Not appended** — exports do not call `quota_writer.append_usage_history()` |
| Quota | **Zero** — no VT/RDAP/WHOIS/DNS/live URL calls |
| Downloaded content | May contain raw domains/URLs by operator intent (CSV/JSON attachment) |

Exports read job state from the in-memory store or recovered
`mdi_latest_job.json` via the same `resolve_job` path as refresh/scan actions.

---

## MDI-17 dashboard runtime behavior

`GET /api/mdi/dashboard` reads runtime files **read-only**:

| File | Access |
|---|---|
| `vt_usage_history.jsonl` | READ — normalized JSONL with optional `source` filter (default `mdi`); skip malformed lines |
| `vt_daily_history.json` | READ — optional quota trend summary |
| `mdi_latest_job.json` | READ — Current Job aggregates only (via recovery path) |

### Dashboard source attribution (VTFIX-02C)

Query parameter `source` on `GET /api/mdi/dashboard`:

| Value | UI label | Records included |
|---|---|---|
| `mdi` (default) | MDI | `tool_name == "mdi"` only — preserves pre-02C behavior |
| `vt_bulk_check` | VT Bulk Check | `tool_name == "vt_bulk_check"` only |
| `all` | All VT Tools | MDI + VT Bulk Check + legacy/unattributed (missing `tool_name`) |

Each JSONL line is normalized at read time to aggregate-safe metadata:

- `source_tool` — `mdi`, `vt_bulk_check`, or `legacy`
- `source_label` — `MDI`, `VT Bulk Check`, or `Legacy / Unattributed`
- `timestamp`, `quota_units_consumed`, `job_id`, `status` when present

Legacy/unattributed records (no `tool_name`, including pre-02B VT Bulk lines) are
**never** counted as MDI. When `source=all`, they appear with label
`Legacy / Unattributed` and a `data_quality` note.

### Dashboard metric ownership (VTFIX-02C revision)

| Metric group | Scope by source filter |
|---|---|
| Shared operational (jobs, items processed, VT quota used, quota blocked, avg runtime, avg items/job, VT scans requested, daily usage trend) | Aggregates all records in the selected filter (`mdi`, `vt_bulk_check`, or `all`) |
| MDI triage/enrichment (flagged/clean/held %, live checks, RDAP/WHOIS, auto-rescan, triage bucket breakdown, operation/error breakdowns) | **MDI records only** when filter is `mdi` or `all`; **not applicable** when filter is `vt_bulk_check` |

When `source=all`, shared cards include MDI + VT Bulk Check + legacy/unattributed records;
MDI triage cards are labeled **MDI only** and exclude VT Bulk and legacy lines.

No runtime JSONL rewrite, backfill, or schema migration is performed by the dashboard.

| Guarantee | Detail |
|---|---|
| New history file | **None** — no `mdi_job_history.jsonl` |
| Backfill/rewrite | **None** |
| Writes | **None** — dashboard does not append usage history |
| Quota | **Zero** external calls |
| Stored content | Aggregate counts only on **new** job completion records |

Future `report_lookup` history lines may include MDI-17 aggregate fields
(`triage_bucket_counts`, `job_duration_seconds`, etc.). Older lines remain
valid; dashboard shows `data_quality` notes when fields are absent.

Dashboard must never store or display raw domains/URLs from history.

---

## MDI-07 runtime file access summary

### MDI-07 runtime behavior

MDI-07 adds `POST /api/mdi/jobs/estimate`.  This endpoint is **strictly read-only
and produces no side effects**.

| File | MDI-07 Access | Notes |
|---|---|---|
| `vt_usage.json` | **READ ONLY** | `read_remaining_quota()` reads the current daily counter to populate `quota_remaining_now`. No write. No increment. mtime is unchanged after any estimate call. |
| `vt_usage_history.jsonl` | **None** | No job is created; no history record is appended. |
| `vt_daily_history.json` | **None** | Not touched. |
| `vt_latest_job.json` | **NEVER** | MDI hard rule — unchanged. |
| `mdi_latest_job.json` | **None** | Does not exist. Job persistence deferred to MDI-08. |

### MDI-07 estimate endpoint guarantees

- `external_calls_made: false` — no VT, WHOIS, DNS, or URL Activity Scanner calls.
- `quota_consumed: false` — no quota is incremented.
- `mutated: false` — no runtime file is written.
- Uploaded file bytes: none — the estimate endpoint accepts only `raw_input` (JSON string).

### MDI-07 test isolation

All MDI-07 estimate tests that assert `quota_remaining_now` inject a `tmp_path`-based
usage file via the `VT_USAGE_FILE` environment variable.  The live
`/var/lib/dns-tool/vt_usage.json` file is **never written** by any MDI-07 test.
`test_live_quota_file_not_modified` in `test_estimate.py` asserts that the mtime
of the live file is unchanged after each estimate endpoint call.

---

## MDI-06 runtime file access summary

### MDI-06 runtime behavior

MDI-06 introduces actual runtime file **writes** for the first time.

| File | MDI-06 Access | Notes |
|---|---|---|
| `vt_usage.json` | **READ + WRITE (atomic)** | Incremented after each VT API call via `quota_writer.increment_quota()`. Atomic: `tmp → os.replace()`. |
| `vt_usage_history.jsonl` | **APPEND** | One metadata-only record appended per completed job via `quota_writer.append_usage_history()`. |
| `vt_daily_history.json` | **READ + WRITE (atomic)** | Updated per-job on completion via `quota_writer.update_daily_history()`. Failure is logged and swallowed. |
| `vt_latest_job.json` | **NEVER** | Exclusively owned by VT Bulk Check. MDI must not read or write this file. |
| `mdi_latest_job.json` | **Not yet** | Deferred. Job recovery is out of scope for MDI-06. |

### In-memory job state

- MDI-06 stores all job state in process memory only (`services/job_store.py`).
- Jobs are **not persisted to disk**. Service restart loses all in-flight and completed jobs.
- This is a **documented MDI-06 limitation**. Job recovery is out of scope.
- No dashboard history (beyond the metadata-only JSONL append).
- No `mdi_latest_job.json` is written.

### Quota write safety

- `quota_writer.increment_quota()` uses `asyncio.Lock` for in-process serialization.
- Write is atomic: content written to `{file}.tmp` then renamed with `os.replace()`.
- **MDI-19:** cross-process writes use `fcntl.flock` on `vt_usage.lock` (5s timeout).
  Both MDI and VT Bulk must deploy locking together. See [Production Runbook](runbooks/mdi-production-runbook.md).

### Usage history contract

Records appended to `vt_usage_history.jsonl` by MDI-06 are **metadata-only**:
- `tool_name = "mdi"`
- `operation = "report_lookup"`
- Counts: `items_attempted`, `items_completed`, `quota_units_consumed`, `quota_blocked_count`,
  `errors_count`, `held_skipped_count`
- `processing_options_summary` (dict with `use_domain_reports`, `stale_threshold_days`)
- `status` (`done` or `error`)
- **No raw domains, URLs, or item-level result data.**

### MDI-06 test isolation

All MDI-06 tests use `tmp_path` for quota/history files:
- `job_processor.process_job(job_id, usage_file=tmp_path/..., history_file=tmp_path/...)`
- Live `/var/lib/dns-tool/vt_usage.json` is **never modified** by any MDI-06 test.
- Test `test_live_vt_usage_file_not_modified` asserts mtime unchanged after each test run.

---

## MDI-05 runtime file access summary

| File | MDI-05 Access | Notes |
|---|---|---|
| `vt_usage.json` | **READ** | Via `GET /api/mdi/usage` only. `POST /api/mdi/jobs/upload-preview` does NOT read this file. |
| `vt_usage_history.jsonl` | None | Not touched |
| `vt_daily_history.json` | None | Not touched |
| `vt_latest_job.json` | **NEVER** | MDI must never access this file |
| `mdi_latest_job.json` | None | Does not exist yet |
| `mdi_daily_history.json` | None | Does not exist yet |

### MDI-05 upload-preview file guarantees

- **No runtime files created** by `POST /api/mdi/jobs/upload-preview`.
- **No runtime files modified** — `/var/lib/dns-tool/vt_usage.json` mtime is unchanged after any upload-preview call.
- **Uploaded file bytes are not persisted** — file content is read from the HTTP request body, parsed, and discarded. No temporary files are written.
- **No external calls made** — hold detection is purely offline string matching against the uploaded status column.
- **No quota consumed** — `quota_consumed: false` in every upload-preview response.

---

## MDI-03 runtime file access summary

| File | MDI-03 Access | Notes |
|---|---|---|
| `vt_usage.json` | **READ** | Via `GET /api/mdi/usage` → `vt_quota.get_usage_summary()` |
| `vt_usage_history.jsonl` | None | Not touched this ticket |
| `vt_daily_history.json` | None | Not touched this ticket |
| `vt_latest_job.json` | **NEVER** | MDI must never access this file |
| `mdi_latest_job.json` | None | Does not exist yet |
| `mdi_daily_history.json` | None | Does not exist yet |

---

## MDI-11 — WHOIS/RDAP Enrichment Runtime Notes

### New runtime files

MDI-11 adds **no new runtime files**. RDAP and WHOIS results are held in memory
only (per-job domain cache) and are never written to disk directly.

### `mdi_latest_job.json` — enriched fields added

After MDI-11, completed jobs stored in `mdi_latest_job.json` include all
enrichment fields that were populated during RDAP/WHOIS lookup:

```json
{
  "created_at": "1995-08-14T04:00:00+00:00",
  "age_bucket": "mature",
  "registrar": "IANA",
  "epp_status": ["clientTransferProhibited", "clientUpdateProhibited"],
  "nameservers": ["a.iana-servers.net", "b.iana-servers.net"],
  "domain_hold": {
    "has_hold": false,
    "hold_types": ["none"],
    "source": "rdap",
    "raw_statuses": ["clientTransferProhibited", "clientUpdateProhibited"]
  }
}
```

These are publicly available RDAP fields — no PII. The file remains `0600`
permissions and is excluded from git via `.gitignore`.

### `vt_usage_history.jsonl` — enrichment counts added

MDI-11 adds five new count fields to each history record. **No raw domain names,
registrar names, nameservers, or EPP status strings are ever written** to this file.

Count-only fields per record (item-level; see field-purpose map for full
semantics). Missing keys on older rows default to `0` at read time:

- `rdap_enriched_count` — aggregate ultimate enrichment successes (RDAP or WHOIS)
- `rdap_failed_count` — aggregate ultimate enrichment failures (historical name; not necessarily an RDAP HTTP failure)
- `whois_fallback_count` / `whois_fallback_attempted_count` / `whois_fallback_failed_count` — RDAP→WHOIS fallback path only
- `whois_direct_count` / `whois_direct_attempted_count` / `whois_direct_failed_count` — `.US` direct WHOIS path (OPS-01B/C)
- `hold_detected_by_enrichment_count` — items where live hold caused VT skip
- `enrichment_skipped_uploaded_hold_count` — items whose hold was already confirmed by upload

### External services used during live job processing

MDI-11 introduces two new external service dependencies for live job runs:

| Service | URL | Purpose | Failure behavior |
|---|---|---|---|
| rdap.org | `https://rdap.org/domain/{domain}` | RDAP lookups (non-`.US`) | Non-fatal; WHOIS fallback |
| WHOIS (system) | N/A (subprocess) | Fallback if RDAP fails; **primary** for `.US` (skip rdap.org) | Non-fatal; item proceeds to VT; classified `whois_*` codes |

These services are used **only during `process_job()` execution** — not during:
- `POST /api/mdi/jobs/estimate` (pure estimate, no enrichment)
- `POST /api/mdi/jobs/submit` (job creation only; enrichment happens in background task)
- `GET /api/mdi/jobs/{id}` (status polling)
- `GET /api/mdi/jobs/latest` (recovery)
- Any upload/preview endpoints

### Rate limiting and timeout behavior (MDI-11A)

**rdap.org** allows approximately 10 requests per 10 seconds (~1 req/s).
MDI enforces a conservative **1.1-second minimum gap** between consecutive RDAP
requests via `_rdap_acquire_slot()` in `domain_enrichment.py`.

- RDAP rate limiter: `_RDAP_MIN_INTERVAL_SECONDS = 1.1 s` enforced before each request
  (both initial and retry).
- RDAP timeout: 10 seconds per request.
- RDAP 429 handling:
  - If a `Retry-After` header is present and numeric, wait that many seconds (capped at 60 s).
  - If the header is absent or invalid, wait the default **5 seconds**.
  - Retry **once only**. If the retry also fails or is rate-limited, fall through to WHOIS.
- WHOIS: blocking I/O in thread executor; no explicit timeout (relies on OS).
- Per-job domain cache: duplicate registered domains enriched once per job, avoiding
  redundant RDAP calls.

> **Future consideration:** IANA bootstrap routing (`https://data.iana.org/rdap/`)
> could route queries to TLD-specific RDAP servers rather than rdap.org, which
> would eliminate the shared rate limit for large batches. This is deferred to a
> future deliverable if large-batch enrichment becomes common.

### Estimate runtime impact (MDI-11A)

`POST /api/mdi/jobs/estimate` returns separate enrichment duration fields:

| Field | Description |
|---|---|
| `estimated_enrichment_lookups` | Conservative: 1 RDAP lookup per item |
| `estimated_enrichment_duration_seconds_min` | Best case: 0 s (all items share 1 registered domain) |
| `estimated_enrichment_duration_seconds_max` | Worst case: N × 1.1 s (all unique registered domains) |
| `enrichment_note` | Informational note about RDAP throttle behavior |
| `enrichment_warning` | Non-empty when N > 100; warns about extended enrichment time |

`estimated_duration_seconds_min/max` represent the **total** (VT + enrichment):
- `total_min = VT_min + 0`
- `total_max = VT_max + (N × 1.1 s)`

**Warning threshold:** For batches larger than 100 unique domains, the estimate
includes an `enrichment_warning` describing the expected delay:
> *Example for 500 unique domains: "RDAP enrichment may add up to 9.2 minutes …"*

The per-job domain cache means real-world enrichment time is typically lower than
the worst-case estimate.

---

## MDI-12 — Live-Check Runtime Impact

### No new runtime files

MDI-12 adds no new files to `/var/lib/dns-tool/`.  The live-check results are
held in memory on `InMemoryJob.results[...].live_status` and written to
`mdi_latest_job.json` via the existing persistence path.

### `mdi_latest_job.json` changes

`MdiResultItem.live_status` is now populated for flagged/suspicious items.
Recovery (`GET /api/mdi/jobs/latest`) restores `live_status` correctly.

**Allowed `live_status` values in persisted JSON:**
`active`, `redirect`, `forbidden`, `not_found`, `gone`, `timeout`,
`dns_failure`, `connection_refused`, `blocked`, `server_error`, `unknown`,
`not_checked`.

### `vt_usage_history.jsonl` changes

Three new aggregate-count fields are appended per job record:

| Field | Description |
|---|---|
| `live_check_count` | Number of items that received a live check |
| `live_check_skipped_count` | Number of items skipped by eligibility rules |
| `live_check_error_count` | Number of items where live check returned an error |

**Privacy guarantee — must not appear in history records:**
- Submitted URLs, domains, or hostnames
- Resolved IP addresses from DNS
- Redirect chain URLs or hop counts per item
- Final resolved URLs
- `live_status` value per item
- HTTP status codes per item
- Live-check error messages per item

All three new fields are metadata-only aggregate integers.

### Live-check estimate fields

Added to `EstimateResponse` (no runtime file interaction):

| Field | Value |
|---|---|
| `estimated_live_check_count` | Always `0` — flagged count unknown before VT runs |
| `live_check_note` | Explanatory string about conditional timing |

Live-check duration is **not** added to `estimated_duration_seconds_min/max`
because the number of flagged items is not known at estimate time.

### External services contacted at runtime

Live checks contact the target URL's server directly.  MDI-12 connects only
to public internet hosts; SSRF protections block all internal/private targets.

No new third-party APIs are added.  No credentials or tokens are required for
live checks.  No results are sent to external services.

---

## MDI-15A — Auto-Rescan Estimate Fields

Added to `EstimateResponse` (no runtime file interaction when estimating):

| Field | Description |
|---|---|
| `auto_rescan_estimated_quota_min` | Always `0` when enabled |
| `auto_rescan_estimated_quota_max` | `domain_slots × 5 + url_slots × 4` (slots capped by `max_auto_rescans`) |
| `auto_rescan_domain_eligible_max` | Worst-case domain-report auto-rescan slots |
| `auto_rescan_url_eligible_max` | Worst-case URL-mode auto-rescan slots |
| `total_estimated_vt_calls_max` | Base worst-case + auto-rescan worst-case |
| `auto_rescan_estimated_duration_seconds_min` | `0` |
| `auto_rescan_estimated_duration_seconds_max` | Sequential VT gap overhead for auto-rescan max |
| `auto_rescan_note` | Conditional usage disclaimer |

Submit guard uses `total_estimated_vt_calls_max` when `auto_rescan_stale` is enabled.
