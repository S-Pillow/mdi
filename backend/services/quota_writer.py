"""
MDI shared VT quota writer.

Manages atomic read-increment-write of the shared VT usage file
(/var/lib/dns-tool/vt_usage.json) and appends metadata-only records
to the usage-history JSONL.

Design:
  - Uses asyncio.Lock for in-process serialization (per-process).
  - Uses fcntl.flock via quota_lock for cross-process serialization (MDI + VT Bulk).
  - Atomic write: write to .tmp, then os.replace() to avoid partial writes.
  - All write methods accept injected path arguments so tests can use
    tmp_path without touching live /var/lib/dns-tool/ files.
  - NEVER writes to vt_latest_job.json.

Usage history records are metadata-only:
  - No raw domains, URLs, or item-level results.
  - Fields: timestamp, tool_name, job_id, operation, items_attempted,
            items_completed, quota_units_consumed, quota_blocked_count,
            errors_count, held_skipped_count, processing_options_summary,
            status.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from services.quota_lock import QuotaLockTimeout, quota_lock

logger = logging.getLogger("mdi.quota_writer")

_QUOTA_LOCK = asyncio.Lock()

# Re-export for callers
__all__ = ["QuotaLockTimeout", "read_remaining_quota", "increment_quota",
           "append_usage_history", "update_daily_history", "build_usage_history_record",
           "DAILY_QUOTA"]

# ── Path helpers ───────────────────────────────────────────────────────────────

def _default_usage_file() -> Path:
    return Path(os.environ.get("VT_USAGE_FILE", "/var/lib/dns-tool/vt_usage.json"))

def _default_history_file() -> Path:
    return Path(os.environ.get("VT_USAGE_HISTORY_FILE", "/var/lib/dns-tool/vt_usage_history.jsonl"))

def _default_daily_file() -> Path:
    return Path(os.environ.get("VT_DAILY_HISTORY_FILE", "/var/lib/dns-tool/vt_daily_history.json"))


def _utc_date_str() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _read_json_safe(path: Path) -> Optional[Dict[str, Any]]:
    """Read JSON file; return None on missing/corrupt."""
    try:
        return json.loads(path.read_text())
    except Exception:
        return None


# ── Quota read (remaining) ─────────────────────────────────────────────────────

DAILY_QUOTA = int(os.environ.get("VT_DAILY_QUOTA", "500"))


def _read_remaining_quota_unlocked(path: Path) -> int:
    data = _read_json_safe(path)
    if data is None:
        return DAILY_QUOTA
    today = _utc_date_str()
    if data.get("date_utc") != today:
        return DAILY_QUOTA
    used = int(data.get("daily_lookups_used", 0) or 0)
    return max(0, DAILY_QUOTA - used)


def read_remaining_quota(usage_file: Optional[Path] = None) -> int:
    """
    Return the estimated remaining daily VT calls.

    Uses a shared flock for consistent cross-process reads.
    Raises QuotaLockTimeout if the lock cannot be acquired.
    """
    path = usage_file or _default_usage_file()
    with quota_lock("shared"):
        return _read_remaining_quota_unlocked(path)


# ── Quota increment ────────────────────────────────────────────────────────────

async def increment_quota(
    amount: int = 1,
    usage_file: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Atomically increment the daily VT usage counter by *amount*.

    Protected by in-process asyncio.Lock and cross-process exclusive flock.
    Uses tmp → os.replace() for atomic write.
    Raises QuotaLockTimeout if the lock cannot be acquired (no file mutation).
    """
    path = usage_file or _default_usage_file()
    async with _QUOTA_LOCK:
        with quota_lock("exclusive"):
            return _do_increment_unlocked(path, amount)


def _do_increment_unlocked(path: Path, amount: int) -> Dict[str, Any]:
    """Synchronous increment body — caller must hold exclusive flock."""
    today = _utc_date_str()
    data = _read_json_safe(path)

    if data is None or data.get("date_utc") != today:
        data = {"date_utc": today, "daily_lookups_used": 0}

    prev = int(data.get("daily_lookups_used", 0) or 0)
    new_count = prev + amount
    new_data = {"date_utc": today, "daily_lookups_used": new_count}

    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(new_data))
    os.replace(tmp, path)

    return new_data


def _do_increment(path: Path, amount: int) -> Dict[str, Any]:
    """Backward-compatible sync increment with exclusive flock (tests/helpers)."""
    with quota_lock("exclusive"):
        return _do_increment_unlocked(path, amount)


# ── Usage history append ───────────────────────────────────────────────────────

def append_usage_history(
    record: Dict[str, Any],
    history_file: Optional[Path] = None,
) -> None:
    """
    Append a metadata-only record to the JSONL usage history file.

    Uses exclusive flock. Failure is logged and swallowed (does not affect the job).
    """
    path = history_file or _default_history_file()
    try:
        with quota_lock("exclusive"):
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "a") as fh:
                fh.write(json.dumps(record) + "\n")
    except QuotaLockTimeout:
        logger.warning("Quota lock timeout appending usage history to %s", path)
    except Exception as exc:
        logger.warning("Failed to append usage history to %s: %s", path, exc)


# ── Daily history update ───────────────────────────────────────────────────────

def update_daily_history(
    quota_units: int,
    daily_file: Optional[Path] = None,
    *,
    tool: str = "mdi",
    jobs_delta: int = 1,
    items_processed: Optional[int] = None,
) -> None:
    """
    Additively update unified daily history for one tool (VTFIX-02D).

    Uses exclusive flock. Failure is logged and swallowed.
    """
    from services import daily_history

    path = daily_file or _default_daily_file()
    today = _utc_date_str()
    items_delta = int(items_processed or 0)
    try:
        with quota_lock("exclusive"):
            data = daily_history.load_history_file(path)
            daily_history.record_tool_usage(
                data,
                today,
                tool,
                quota_delta=int(quota_units),
                jobs_delta=int(jobs_delta),
                items_delta=items_delta,
            )
            daily_history.save_history_file(path, data)
    except QuotaLockTimeout:
        logger.warning("Quota lock timeout updating daily history %s", path)
    except Exception as exc:
        logger.warning("Failed to update daily history %s: %s", path, exc)


# ── Usage history record builder ───────────────────────────────────────────────

def build_usage_history_record(
    job_id: str,
    items_attempted: int,
    items_completed: int,
    quota_units_consumed: int,
    quota_blocked_count: int,
    errors_count: int,
    held_skipped_count: int,
    processing_options_summary: Dict[str, Any],
    status: str,
    *,
    quota_lock_timeout_count: int = 0,
    rdap_enriched_count: int = 0,
    rdap_failed_count: int = 0,
    whois_fallback_count: int = 0,
    whois_fallback_attempted_count: int = 0,
    whois_fallback_failed_count: int = 0,
    whois_direct_count: int = 0,
    whois_direct_attempted_count: int = 0,
    whois_direct_failed_count: int = 0,
    hold_detected_by_enrichment_count: int = 0,
    enrichment_skipped_uploaded_hold_count: int = 0,
    live_check_count: int = 0,
    live_check_skipped_count: int = 0,
    live_check_error_count: int = 0,
    operation: str = "report_lookup",
    skipped_count: int = 0,
    refresh_count: int = 0,
    scan_requested_count: int = 0,
    scan_completed_count: int = 0,
    scan_failed_count: int = 0,
    rescan_selected_count: int = 0,
    rescan_stale_count: int = 0,
    auto_rescan_enabled: bool = False,
    auto_rescan_attempted_count: int = 0,
    auto_rescan_completed_count: int = 0,
    auto_rescan_failed_count: int = 0,
    auto_rescan_skipped_count: int = 0,
    auto_rescan_quota_blocked_count: int = 0,
    job_duration_seconds: Optional[float] = None,
    triage_bucket_counts: Optional[Dict[str, int]] = None,
    flagged_count: Optional[int] = None,
    clean_count: Optional[int] = None,
    unknown_count: Optional[int] = None,
    error_item_count: Optional[int] = None,
    held_count: Optional[int] = None,
    error_code_counts: Optional[Dict[str, int]] = None,
    action_summary_scope: Optional[str] = None,
    summary_items_processed: Optional[int] = None,
    summary_items_completed: Optional[int] = None,
    summary_items_still_pending: Optional[int] = None,
    summary_items_failed: Optional[int] = None,
    summary_items_quota_blocked: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Build a metadata-only usage history record.

    MUST NOT contain raw domains, URLs, registrar names, nameservers,
    EPP status values, resolved IPs, redirect chains, or individual result rows.
    Only aggregate counts are permitted (MDI-11 enrichment and MDI-12 live-check
    counts included).
    """
    record: Dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tool_name": "mdi",
        "job_id": job_id,
        "operation": operation,
        "items_attempted": items_attempted,
        "items_completed": items_completed,
        "quota_units_consumed": quota_units_consumed,
        "quota_blocked_count": quota_blocked_count,
        "quota_lock_timeout_count": quota_lock_timeout_count,
        "errors_count": errors_count,
        "held_skipped_count": held_skipped_count,
        "processing_options_summary": processing_options_summary,
        "status": status,
        "rdap_enriched_count": rdap_enriched_count,
        "rdap_failed_count": rdap_failed_count,
        "whois_fallback_count": whois_fallback_count,
        "whois_fallback_attempted_count": whois_fallback_attempted_count,
        "whois_fallback_failed_count": whois_fallback_failed_count,
        "whois_direct_count": whois_direct_count,
        "whois_direct_attempted_count": whois_direct_attempted_count,
        "whois_direct_failed_count": whois_direct_failed_count,
        "hold_detected_by_enrichment_count": hold_detected_by_enrichment_count,
        "enrichment_skipped_uploaded_hold_count": enrichment_skipped_uploaded_hold_count,
        "live_check_count": live_check_count,
        "live_check_skipped_count": live_check_skipped_count,
        "live_check_error_count": live_check_error_count,
        "skipped_count": skipped_count,
        "refresh_count": refresh_count,
        "scan_requested_count": scan_requested_count,
        "scan_completed_count": scan_completed_count,
        "scan_failed_count": scan_failed_count,
        "rescan_selected_count": rescan_selected_count,
        "rescan_stale_count": rescan_stale_count,
        "auto_rescan_enabled": auto_rescan_enabled,
        "auto_rescan_attempted_count": auto_rescan_attempted_count,
        "auto_rescan_completed_count": auto_rescan_completed_count,
        "auto_rescan_failed_count": auto_rescan_failed_count,
        "auto_rescan_skipped_count": auto_rescan_skipped_count,
        "auto_rescan_quota_blocked_count": auto_rescan_quota_blocked_count,
    }
    if job_duration_seconds is not None:
        record["job_duration_seconds"] = job_duration_seconds
    if triage_bucket_counts is not None:
        record["triage_bucket_counts"] = triage_bucket_counts
    if flagged_count is not None:
        record["flagged_count"] = flagged_count
    if clean_count is not None:
        record["clean_count"] = clean_count
    if unknown_count is not None:
        record["unknown_count"] = unknown_count
    if error_item_count is not None:
        record["error_item_count"] = error_item_count
    if held_count is not None:
        record["held_count"] = held_count
    if error_code_counts is not None:
        record["error_code_counts"] = error_code_counts
    if action_summary_scope is not None:
        record["action_summary_scope"] = action_summary_scope
    if summary_items_processed is not None:
        record["items_processed"] = summary_items_processed
    if summary_items_completed is not None:
        record["summary_items_completed"] = summary_items_completed
    if summary_items_still_pending is not None:
        record["items_still_pending"] = summary_items_still_pending
    if summary_items_failed is not None:
        record["items_failed"] = summary_items_failed
    if summary_items_quota_blocked is not None:
        record["items_quota_blocked"] = summary_items_quota_blocked
    return record
