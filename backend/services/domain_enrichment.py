"""
MDI domain enrichment service — RDAP/WHOIS lookup before VT processing.

Populates enrichment fields for a registered domain:
  created_at, age_bucket, registrar, epp_status, nameservers, domain_hold.

Lookup strategy:
  0. .US registered domains (including locality suffixes such as *.ok.us):
     skip rdap.org (observed permanent 404s) and use WHOIS directly.
     Pace via _whois_acquire_slot (same 1.1 s gap) so bulk .US input does not
     burst WHOIS after losing the incidental RDAP limiter pacing.
  1. RDAP primary  — GET https://rdap.org/domain/{registered_domain}
     - Rate-limited: minimum 1.1 s between requests (_rdap_acquire_slot).
     - 200: parse and return.
     - 404: domain not found in RDAP registry → try WHOIS fallback.
     - 429: read Retry-After header (or default 5 s), wait, retry once only.
       If retry also 429/error → WHOIS fallback.
     - 5xx / network / timeout: try WHOIS fallback.
  2. WHOIS fallback — blocking call in thread executor (one query; no retries).
     - Failure: return partial EnrichmentResult with error; item continues to VT.

Rate-limit design (rdap.org + local WHOIS pacing):
  - rdap.org allows ~10 requests per 10 seconds (≈ 1 req/s).
  - MDI enforces a 1.1 s minimum gap between RDAP requests via _rdap_acquire_slot().
  - Direct .US WHOIS uses _whois_acquire_slot() with the same 1.1 s gap (MDI-local
    only — not a cross-application WHOIS quota).
  - Non-.US WHOIS fallback retains prior RDAP-slot pacing from the failed RDAP attempt.
  - Both acquire helpers are mockable entry points for tests.
  - The per-job domain cache (_enrich_items in job_processor) avoids repeat lookups.

Hold detection:
  epp_status strings from RDAP/WHOIS are fed through the existing
  hold_detection.detect_hold() function, which parses clientHold/serverHold.

Registered domain extraction:
  - DOMAIN inputs: hostname is already the registered domain.
  - URL inputs: tldextract extracts registered domain from the full URL.
  - IP addresses: skip enrichment, return NOT_CHECKED result.
  - IDN/unicode: each label is encoded to punycode before RDAP query.

Hard guarantees:
  - No VT calls.
  - No DNS resolution beyond what httpx does internally.
  - Enrichment failures are non-fatal: EnrichmentResult.error is set,
    the item proceeds to VT with UNKNOWN enrichment fields.
  - Raw domain names / registrar names / nameservers are NEVER written to
    usage-history JSONL or any runtime file. Only aggregate counts are logged.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx
import tldextract

from models import (
    AgeBucket,
    DomainHold,
    DomainHoldType,
    DomainStatusSource,
    InputType,
    MdiError,
)
from services.age_bucket import compute_age_bucket
from services.error_taxonomy import make_mdi_error
from services.hold_detection import detect_hold_from_epp_statuses

logger = logging.getLogger("mdi.domain_enrichment")


def _enrichment_error(code: str, message: str) -> MdiError:
    return make_mdi_error(
        code=code,
        message=message,
        source="domain_enrichment",
        retriable=True,
    )

# Timeout for individual RDAP requests (seconds)
_RDAP_TIMEOUT_SECONDS: float = 10.0

# Minimum interval between RDAP requests (rdap.org allows ~10 req/10s; 1.1 s gives headroom)
_RDAP_MIN_INTERVAL_SECONDS: float = 1.1

# Default wait on 429 when Retry-After header is absent or unparseable
_RDAP_RETRY_DELAY_DEFAULT_SECONDS: float = 5.0

# Maximum Retry-After to honour (cap to prevent indefinite blocking)
_RDAP_RETRY_AFTER_MAX_SECONDS: float = 60.0

# Module-level timestamp of last RDAP call (seconds, monotonic)
_rdap_last_call_ts: float = 0.0

# Minimum interval between direct WHOIS queries (MDI-local pacing; mirrors RDAP gap)
_WHOIS_MIN_INTERVAL_SECONDS: float = 1.1

# Module-level timestamp of last direct WHOIS call (seconds, monotonic)
_whois_last_call_ts: float = 0.0


# ── Rate limiter ──────────────────────────────────────────────────────────────

async def _rdap_acquire_slot() -> None:
    """
    Single mockable rate-limiter entry point.

    Enforces _RDAP_MIN_INTERVAL_SECONDS (1.1 s) minimum gap between RDAP
    requests to stay within rdap.org's ~10 req/10 s limit with headroom.

    Monotonic time avoids event-loop-boundary issues across asyncio.run() calls.
    Not concurrency-safe for simultaneous coroutines, but MDI enriches items
    sequentially per job — accepted MVP risk.
    """
    global _rdap_last_call_ts
    import time as _time
    now = _time.monotonic()
    gap = _RDAP_MIN_INTERVAL_SECONDS - (now - _rdap_last_call_ts)
    if gap > 0:
        await asyncio.sleep(gap)
    _rdap_last_call_ts = _time.monotonic()


async def _whois_acquire_slot() -> None:
    """
    Mockable MDI-local WHOIS pacing for direct WHOIS paths (.US).

    Enforces _WHOIS_MIN_INTERVAL_SECONDS between direct WHOIS attempts so bulk
    .US jobs do not lose the pacing previously provided by the RDAP limiter.
    Not a cross-application WHOIS quota.
    """
    global _whois_last_call_ts
    import time as _time
    now = _time.monotonic()
    gap = _WHOIS_MIN_INTERVAL_SECONDS - (now - _whois_last_call_ts)
    if gap > 0:
        await asyncio.sleep(gap)
    _whois_last_call_ts = _time.monotonic()


def _parse_retry_after(headers: Any, fallback: float) -> float:
    """
    Parse the Retry-After response header into a safe wait duration.

    Accepts a numeric seconds value only (HTTP-date format is not supported).
    Returns fallback if the header is absent, non-numeric, or out of range.
    Caps the returned value at _RDAP_RETRY_AFTER_MAX_SECONDS for safety.
    """
    raw = ""
    try:
        raw = headers.get("retry-after") or headers.get("Retry-After") or ""
    except Exception:
        return fallback
    if not raw:
        return fallback
    try:
        val = float(raw)
        if val <= 0:
            return fallback
        return min(val, _RDAP_RETRY_AFTER_MAX_SECONDS)
    except (ValueError, TypeError):
        return fallback


# ── Result dataclass ──────────────────────────────────────────────────────────

@dataclass
class EnrichmentResult:
    """
    Enrichment data for a single registered domain.

    All fields are optional — partial results are normal when RDAP/WHOIS
    returns incomplete data or when a lookup fails.
    """
    registered_domain: str
    source: DomainStatusSource = DomainStatusSource.NOT_CHECKED
    created_at: Optional[datetime] = None
    age_bucket: AgeBucket = AgeBucket.UNKNOWN
    registrar: Optional[str] = None
    epp_status: List[str] = field(default_factory=list)
    nameservers: List[str] = field(default_factory=list)
    domain_hold: DomainHold = field(
        default_factory=lambda: DomainHold(
            has_hold=False,
            hold_types=[DomainHoldType.NONE],
            source=DomainStatusSource.NOT_CHECKED,
        )
    )
    error: Optional[MdiError] = None
    # True when WHOIS ran after an RDAP attempt failed/was unavailable.
    whois_fallback_used: bool = False
    # True when WHOIS ran as the primary path (e.g. .US skip-rdap.org).
    whois_direct_used: bool = False


# ── Mockable entry points ─────────────────────────────────────────────────────

async def _rdap_request(url: str, client: httpx.AsyncClient) -> httpx.Response:
    """
    Single mockable RDAP HTTP entry point.

    All RDAP HTTP traffic flows through here so tests can patch this function
    without touching httpx globally.
    """
    return await client.get(url, timeout=_RDAP_TIMEOUT_SECONDS, follow_redirects=True)


def _clean_epp_status_token(raw: str) -> str:
    """Strip trailing HTTP(S) URL suffixes from an EPP status string (RDAP/WHOIS)."""
    return raw.split(" https://")[0].split(" http://")[0].strip()


def _coerce_epp_status_list(raw: Any) -> List[str]:
    """
    Normalize an RDAP/WHOIS status value into a cleaned list of EPP labels.

    Preserves multi-word statuses (e.g. "client hold") as single tokens.
    Drops empty entries and strips ICANN/HTTP URL suffixes.
    """
    if raw is None:
        return []
    if isinstance(raw, str):
        items: List[Any] = [raw]
    elif isinstance(raw, (list, tuple, set, frozenset)):
        items = list(raw)
    else:
        items = [raw]

    cleaned: List[str] = []
    for item in items:
        if item is None:
            continue
        text = item if isinstance(item, str) else str(item)
        token = _clean_epp_status_token(text)
        if token:
            cleaned.append(token)
    return cleaned


@dataclass(frozen=True)
class WhoisQueryResult:
    """Structured WHOIS outcome for enrichment (no raw WHOIS body)."""

    data: Optional[Dict[str, Any]] = None
    failure_kind: Optional[str] = None
    # Sanitized operator-facing detail — never includes raw WHOIS text or contacts.
    failure_detail: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.data is not None and self.failure_kind is None


_WHOIS_FAILURE_CODES = {
    "timeout": "whois_timeout",
    "rate_limited": "whois_rate_limited",
    "empty_response": "whois_empty_response",
    "parse_failed": "whois_parse_failed",
    "not_found": "whois_failed",
    "command_failed": "whois_failed",
    "unexpected": "whois_failed",
}


def _classify_whois_exception(exc: BaseException) -> tuple[str, str]:
    """Map library/CLI exceptions to (failure_kind, sanitized_detail)."""
    name = type(exc).__name__
    msg = str(exc) or name
    # Keep detail short and free of response bodies.
    detail = f"{name}: {msg}"[:180]

    lowered = f"{name} {msg}".lower()
    if "timeout" in lowered:
        return "timeout", detail
    if "quota" in lowered or "rate" in lowered or "limit" in lowered:
        return "rate_limited", detail
    if "parse" in lowered or "dateformat" in lowered or "failedparsing" in lowered:
        return "parse_failed", detail
    if "commandfailed" in lowered or "command failed" in lowered:
        return "command_failed", detail
    if "private" in lowered or "restricted" in lowered:
        return "empty_response", detail
    return "unexpected", detail


def _whois_data_is_empty(data: Dict[str, Any]) -> bool:
    """True when WHOIS returned an object/dict with no usable enrichment fields."""
    cd = data.get("creation_date")
    registrar = data.get("registrar")
    status = data.get("status") or []
    ns = data.get("name_servers") or []
    return cd is None and not registrar and not status and not ns


def _normalize_whois_query_result(raw: Any) -> WhoisQueryResult:
    """Accept WhoisQueryResult, legacy dict, or None from mocks/helpers."""
    if isinstance(raw, WhoisQueryResult):
        return raw
    if raw is None:
        return WhoisQueryResult(
            failure_kind="empty_response",
            failure_detail="WHOIS returned no domain object",
        )
    if isinstance(raw, dict):
        if _whois_data_is_empty(raw):
            return WhoisQueryResult(
                failure_kind="empty_response",
                failure_detail="WHOIS returned no usable registration fields",
            )
        return WhoisQueryResult(data=raw)
    return WhoisQueryResult(
        failure_kind="unexpected",
        failure_detail=f"Unexpected WHOIS helper return type: {type(raw).__name__}",
    )


def _whois_query_sync(domain: str) -> WhoisQueryResult:
    """
    Single mockable, blocking WHOIS entry point.

    Returns WhoisQueryResult with either normalized data keys:
      creation_date, registrar, status, name_servers
    or a classified failure_kind (no raw WHOIS body).

    Intended to be called via asyncio.run_in_executor (blocking I/O).

    Status collection prefers ``w.statuses`` (full multi-status list from
    python-whois) over singular ``w.status``, which may omit clientHold /
    serverHold when registries return multiple Domain Status lines.
    """
    try:
        import whois as whois_lib  # noqa: PLC0415

        w = whois_lib.query(domain)
        if w is None:
            logger.info(
                "WHOIS empty/not-found for %s (library returned None)",
                domain,
            )
            return WhoisQueryResult(
                failure_kind="not_found",
                failure_detail="WHOIS library returned no domain object",
            )

        # Normalize creation_date (may be datetime, list, or None)
        cd = getattr(w, "creation_date", None)
        if isinstance(cd, list):
            cd = cd[0] if cd else None

        # Prefer full statuses list; fall back to singular status.
        raw_status = getattr(w, "statuses", None)
        if not raw_status:
            raw_status = getattr(w, "status", None)
        status_list = _coerce_epp_status_list(raw_status)

        # Normalize name_servers (set, list, or None)
        ns = getattr(w, "name_servers", None) or []
        if isinstance(ns, (set, frozenset)):
            ns = list(ns)
        ns = [n.lower().rstrip(".") for n in ns if n]

        data = {
            "creation_date": cd,
            "registrar": getattr(w, "registrar", None),
            "status": status_list,
            "name_servers": ns,
        }
        if _whois_data_is_empty(data):
            logger.info(
                "WHOIS empty usable fields for %s",
                domain,
            )
            return WhoisQueryResult(
                failure_kind="empty_response",
                failure_detail="WHOIS returned no usable registration fields",
            )
        return WhoisQueryResult(data=data)
    except Exception as exc:  # noqa: BLE001
        kind, detail = _classify_whois_exception(exc)
        # Prefer INFO so production journals retain failure class without raw WHOIS.
        logger.info(
            "WHOIS query failed for %s kind=%s detail=%s",
            domain,
            kind,
            detail,
        )
        return WhoisQueryResult(failure_kind=kind, failure_detail=detail)


# ── Domain extraction ─────────────────────────────────────────────────────────

def extract_registered_domain(normalized: str, input_type: InputType) -> Optional[str]:
    """
    Extract the registered domain (eTLD+1) from a normalized input.

    Returns None for IP addresses or inputs where a registered domain
    cannot be determined — callers should skip enrichment in that case.

    - DOMAIN: normalize as-is (may already contain a subdomain; tldextract
      returns the eTLD+1 portion).
    - URL: extract hostname from URL, then apply tldextract.
    - IDN (unicode domain labels): each label is encoded to punycode (A-label)
      before the RDAP query.
    """
    if input_type == InputType.URL:
        parsed = urlparse(normalized)
        hostname = (parsed.hostname or "").lower()
    else:
        hostname = normalized.lower()

    if not hostname:
        return None

    # Reject IP addresses — no RDAP for IPs
    try:
        ipaddress.ip_address(hostname)
        return None
    except ValueError:
        pass

    extracted = tldextract.extract(hostname)
    if not extracted.domain or not extracted.suffix:
        return None

    registered = f"{extracted.domain}.{extracted.suffix}"

    # Encode IDN labels to punycode (A-label form) for RDAP compatibility
    try:
        registered = ".".join(
            label.encode("idna").decode("ascii")
            for label in registered.split(".")
        )
    except (UnicodeError, UnicodeDecodeError):
        pass  # Already ASCII or encoding not possible; use as-is

    return registered


# ── RDAP response parser ──────────────────────────────────────────────────────

def _parse_rdap_response(data: Dict[str, Any], registered_domain: str) -> EnrichmentResult:
    """
    Parse a successful RDAP JSON response into an EnrichmentResult.

    Handles multiple RDAP status field formats (list of strings, status objects).
    """
    created_at: Optional[datetime] = None
    registrar: Optional[str] = None
    epp_status: List[str] = []
    nameservers: List[str] = []

    # ── created_at from events ────────────────────────────────────────────────
    for event in data.get("events", []):
        if event.get("eventAction") == "registration":
            date_str = event.get("eventDate", "")
            if date_str:
                try:
                    # Handle both "Z" suffix and "+00:00"
                    created_at = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
                except ValueError:
                    logger.debug("Could not parse RDAP eventDate: %s", date_str)
            break

    # ── registrar from entities ───────────────────────────────────────────────
    for entity in data.get("entities", []):
        if "registrar" in entity.get("roles", []):
            vcard = entity.get("vcardArray", [None, []])
            if len(vcard) > 1 and isinstance(vcard[1], list):
                for entry in vcard[1]:
                    if (isinstance(entry, (list, tuple)) and
                            len(entry) > 3 and entry[0] == "fn"):
                        registrar = str(entry[3]) if entry[3] else None
                        break
            break

    # ── epp_status from status field ──────────────────────────────────────────
    epp_status = _coerce_epp_status_list(data.get("status", []))

    # ── nameservers ───────────────────────────────────────────────────────────
    for ns_obj in data.get("nameservers", []):
        ldh = ns_obj.get("ldhName", "")
        if ldh:
            nameservers.append(ldh.lower().rstrip("."))

    # ── age_bucket from created_at ────────────────────────────────────────────
    age_bkt = AgeBucket.UNKNOWN
    if created_at is not None:
        age_bkt = compute_age_bucket(created_at.date())

    # ── hold detection ────────────────────────────────────────────────────────
    domain_hold = detect_hold_from_epp_statuses(
        epp_status,
        source=DomainStatusSource.RDAP,
    )

    return EnrichmentResult(
        registered_domain=registered_domain,
        source=DomainStatusSource.RDAP,
        created_at=created_at,
        age_bucket=age_bkt,
        registrar=registrar,
        epp_status=epp_status,
        nameservers=nameservers,
        domain_hold=domain_hold,
        error=None,
        whois_fallback_used=False,
    )


# ── WHOIS result parser ───────────────────────────────────────────────────────

def _parse_whois_result(
    result_dict: Dict[str, Any],
    registered_domain: str,
    *,
    direct: bool = False,
) -> EnrichmentResult:
    """
    Build an EnrichmentResult from a normalized WHOIS result dict.

    result_dict keys: creation_date, registrar, status (List[str]), name_servers (List[str]).
    Set direct=True for primary WHOIS (.US); False for RDAP→WHOIS fallback.
    """
    created_at: Optional[datetime] = result_dict.get("creation_date")

    # Ensure created_at is timezone-aware
    if isinstance(created_at, datetime) and created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=timezone.utc)

    registrar: Optional[str] = result_dict.get("registrar")
    epp_status: List[str] = _coerce_epp_status_list(result_dict.get("status") or [])
    nameservers: List[str] = result_dict.get("name_servers") or []

    age_bkt = AgeBucket.UNKNOWN
    if isinstance(created_at, datetime):
        age_bkt = compute_age_bucket(created_at.date())

    domain_hold = detect_hold_from_epp_statuses(
        epp_status,
        source=DomainStatusSource.WHOIS,
    )

    return EnrichmentResult(
        registered_domain=registered_domain,
        source=DomainStatusSource.WHOIS,
        created_at=created_at,
        age_bucket=age_bkt,
        registrar=registrar,
        epp_status=epp_status,
        nameservers=nameservers,
        domain_hold=domain_hold,
        error=None,
        whois_fallback_used=not direct,
        whois_direct_used=direct,
    )


def _whois_failed_message(
    registered_domain: str,
    *,
    failure_kind: Optional[str] = None,
    failure_detail: Optional[str] = None,
) -> str:
    """Operator-facing message when RDAP and/or WHOIS fail for a registrable domain."""
    kind = failure_kind or "unexpected"
    detail = failure_detail or "upstream lookup returned no usable domain data"
    return (
        f"RDAP/WHOIS lookup failed for registrable domain {registered_domain} "
        f"(whois_{kind}); {detail}. "
        "URL path/subdomain normalization succeeded; no registrar or creation date was returned."
    )


def _should_skip_rdap_for_tld(registered_domain: str) -> bool:
    """
    True for legitimate .US registered domains, including locality second-level
    names already reduced to eTLD+1 (e.g. example.us, city.ok.us).

    Uses the public-suffix-aware suffix from tldextract so only real .US
    registrations match (not unrelated hostnames that merely contain "us").
    """
    extracted = tldextract.extract(registered_domain.lower().rstrip("."))
    suffix = (extracted.suffix or "").lower()
    return suffix == "us" or suffix.endswith(".us")


# ── WHOIS lookup (fallback or direct) ─────────────────────────────────────────

async def _whois_fallback(
    registered_domain: str,
    *,
    direct: bool = False,
) -> EnrichmentResult:
    """
    Run WHOIS lookup in a thread executor; parse result.
    Returns an error-bearing EnrichmentResult on failure.

    direct=True marks .US primary WHOIS (not an RDAP fallback) for counters.
    Always a single query — no uncontrolled retries.
    """
    try:
        loop = asyncio.get_running_loop()
        raw = await loop.run_in_executor(None, _whois_query_sync, registered_domain)
    except Exception as exc:  # noqa: BLE001
        kind, detail = _classify_whois_exception(exc)
        logger.info(
            "WHOIS executor error for %s kind=%s detail=%s",
            registered_domain,
            kind,
            detail,
        )
        raw = WhoisQueryResult(failure_kind=kind, failure_detail=detail)

    outcome = _normalize_whois_query_result(raw)
    if not outcome.ok or outcome.data is None:
        kind = outcome.failure_kind or "unexpected"
        code = _WHOIS_FAILURE_CODES.get(kind, "whois_failed")
        return EnrichmentResult(
            registered_domain=registered_domain,
            source=DomainStatusSource.UNKNOWN,
            domain_hold=DomainHold(
                has_hold=False,
                hold_types=[DomainHoldType.NONE],
                source=DomainStatusSource.NOT_CHECKED,
            ),
            error=_enrichment_error(
                code,
                _whois_failed_message(
                    registered_domain,
                    failure_kind=kind,
                    failure_detail=outcome.failure_detail,
                ),
            ),
            whois_fallback_used=not direct,
            whois_direct_used=direct,
        )

    return _parse_whois_result(outcome.data, registered_domain, direct=direct)


# ── Public API ────────────────────────────────────────────────────────────────

async def enrich_domain(registered_domain: str) -> EnrichmentResult:
    """
    Look up enrichment data for a registered domain.

    Strategy:
      0. .US domains: skip rdap.org bootstrap (observed permanent 404s) and use
         WHOIS directly — one query, no uncontrolled retries.
      1. Acquire RDAP rate-limit slot (1.1 s minimum gap via _rdap_acquire_slot).
      2. RDAP via rdap.org (primary for non-.US).
         - 200: parse and return.
         - 404: domain not in RDAP → WHOIS fallback.
         - 429: read Retry-After header (or default 5 s), wait, retry once.
           If retry still 429 or error → WHOIS fallback.
         - 5xx / timeout / network error: WHOIS fallback.
      3. WHOIS (fallback / .US primary).
         - Failure: return EnrichmentResult with error set.

    Returns:
        EnrichmentResult with all available fields populated.
        Never raises — all error paths return a result with error set.
    """
    if _should_skip_rdap_for_tld(registered_domain):
        logger.info(
            "Skipping rdap.org for .US domain %s — using WHOIS directly",
            registered_domain,
        )
        # Replace incidental RDAP pacing removed by the bypass.
        await _whois_acquire_slot()
        return await _whois_fallback(registered_domain, direct=True)

    rdap_url = f"https://rdap.org/domain/{registered_domain}"

    try:
        async with httpx.AsyncClient() as client:
            # Enforce rate limit before initial request
            await _rdap_acquire_slot()

            try:
                resp = await _rdap_request(rdap_url, client)
            except httpx.TimeoutException:
                logger.debug("RDAP timeout for %s — trying WHOIS", registered_domain)
                return await _whois_fallback(registered_domain)
            except httpx.RequestError as exc:
                logger.debug("RDAP network error for %s: %s — trying WHOIS", registered_domain, exc)
                return await _whois_fallback(registered_domain)

            if resp.status_code == 200:
                try:
                    data = resp.json()
                    return _parse_rdap_response(data, registered_domain)
                except Exception as exc:  # noqa: BLE001
                    logger.debug("RDAP parse error for %s: %s — trying WHOIS", registered_domain, exc)
                    return await _whois_fallback(registered_domain)

            elif resp.status_code == 404:
                logger.debug("RDAP 404 for %s — trying WHOIS", registered_domain)
                return await _whois_fallback(registered_domain)

            elif resp.status_code == 429:
                # Honour Retry-After when present; otherwise use default wait
                wait = _parse_retry_after(resp.headers, _RDAP_RETRY_DELAY_DEFAULT_SECONDS)
                logger.debug(
                    "RDAP 429 for %s — waiting %.1fs then retrying once",
                    registered_domain, wait,
                )
                await asyncio.sleep(wait)
                # Acquire rate-limit slot before the single retry
                await _rdap_acquire_slot()
                try:
                    resp2 = await _rdap_request(rdap_url, client)
                    if resp2.status_code == 200:
                        data = resp2.json()
                        return _parse_rdap_response(data, registered_domain)
                    logger.debug(
                        "RDAP retry returned %s for %s — trying WHOIS",
                        resp2.status_code, registered_domain,
                    )
                except Exception as exc2:  # noqa: BLE001
                    logger.debug("RDAP retry error for %s: %s — trying WHOIS", registered_domain, exc2)
                # Single retry exhausted → WHOIS fallback
                return await _whois_fallback(registered_domain)

            else:
                logger.debug(
                    "RDAP unexpected status %s for %s — trying WHOIS",
                    resp.status_code, registered_domain,
                )
                return await _whois_fallback(registered_domain)

    except Exception as exc:  # noqa: BLE001
        logger.warning("enrich_domain unexpected error for %s: %s", registered_domain, exc)
        return EnrichmentResult(
            registered_domain=registered_domain,
            source=DomainStatusSource.UNKNOWN,
            domain_hold=DomainHold(
                has_hold=False,
                hold_types=[DomainHoldType.NONE],
                source=DomainStatusSource.NOT_CHECKED,
            ),
            error=_enrichment_error(
                "enrichment_error",
                f"Unexpected enrichment error for {registered_domain}: {exc}",
            ),
        )
