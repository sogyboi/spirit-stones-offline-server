"""Pure, privacy-bounded V2 operational insight contracts.

This module intentionally owns no routes, persistence, scheduler, feedback
transport, background task, or network client.  It only projects already
sanitized, caller-provided aggregate records into stable read models.  Server
routing can opt in later after its authority and retention contracts are
reviewed.  Until then, these functions remain inert and safe to test locally.

The five models cover:

* QOL-022: fixed host-resource baseline observations;
* QOL-023: consented crash cohorts plus separate route-marker evidence;
* QOL-026: maintenance windows annotated with aggregate health/activity;
* QOL-065: k-suppressed gameplay funnel aggregates; and
* QOL-066: a descriptor for a future consented, approval-gated feedback link.

No function accepts raw player data, host identifiers, URLs, credentials,
feedback text, or arbitrary diagnostics.  Unknown or malformed source data is
reported as an explicit non-actionable boundary instead of being guessed.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
import math
import re
from typing import Any


SCHEMA_VERSION = 1
RESOURCE_CONTRACT_VERSION = "resource-observation-v1"
CRASH_ROUTE_CONTRACT_VERSION = "crash-route-telemetry-v1"
MAINTENANCE_CONTRACT_VERSION = "maintenance-window-v1"
FUNNEL_CONTRACT_VERSION = "gameplay-funnel-v1"
FEEDBACK_BRIDGE_CONTRACT_VERSION = "feedback-bridge-v1"

MAX_RESOURCE_OBSERVATIONS = 96
MAX_CRASH_COHORTS = 50
MAX_ROUTE_MARKERS = 100
MAX_MAINTENANCE_WINDOWS = 50
MAX_MAINTENANCE_SAMPLES = 512
MAX_FUNNEL_RELEASE_WINDOWS = 50
MAX_FUNNEL_STAGES = 8
MIN_PRIVACY_COHORT_SIZE = 3
MAX_COUNTER = 1_000_000_000
MAX_BYTES = 1 << 62
MAX_CPU_PERCENT = 100_000.0
MAX_APK_VERSION_CODE = 2_147_483_647
MAX_DIAGNOSTICS_RETENTION_SECONDS = 90 * 24 * 60 * 60
MAX_FRESHNESS_AGE_SECONDS = 90 * 24 * 60 * 60

_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_RESOURCE_STATUS = frozenset({"available", "unavailable", "unknown"})
_FRESHNESS_STATES = frozenset({"fresh", "stale", "unknown"})
_CLIENT_CRASH_STATES = frozenset({
    "available", "no_reports", "below_suppression_threshold", "unavailable", "unknown",
})
_ROUTE_TELEMETRY_STATES = frozenset({"available", "unavailable", "unknown"})
_CRASH_WINDOW_COVERAGE = frozenset({
    "all_retained_reports_in_window", "latest_bounded_reports_in_window",
})
_ROUTE_COVERAGE = frozenset({"allowlisted_process_markers"})
_ROUTE_RETENTION_KINDS = frozenset({"process_lifetime"})
_CRASH_EVENT_FINGERPRINT = re.compile(r"^[a-f0-9]{16}$")
_CRASH_CONTEXT_ABIS = frozenset({"armeabi-v7a", "arm64-v8a", "x86", "x86_64", "unknown"})
_CRASH_CONTEXT_MANUFACTURER_CLASSES = frozenset({
    "amazon", "asus", "emulator", "google", "honor", "huawei", "lenovo", "motorola",
    "oneplus", "oppo", "other", "samsung", "sony", "vivo", "xiaomi", "unknown",
})
_CRASH_CONTEXT_MODEL_FAMILIES = frozenset({
    "emulator", "fire", "galaxy_a", "galaxy_note", "galaxy_s", "galaxy_tab", "honor",
    "moto", "oneplus", "oppo", "other", "pixel", "poco", "redmi", "tablet", "unknown",
    "vivo", "xperia", "zenfone",
})
_CRASH_CONTEXT_MEMORY_BUCKETS = frozenset({
    512, 1024, 1536, 2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 65536,
})
_CRASH_CONTEXT_REFRESH_BUCKETS = frozenset({0, 30, 60, 90, 120, 144, 165, 240})
_CRASH_CONTEXT_BREADCRUMBS = frozenset({
    "APP_START", "BACKGROUND", "BATTLE_ACTIVE", "BATTLE_RESULT", "BATTLE_START",
    "ERROR_DIALOG", "EVENT", "FOREGROUND", "GUILD", "INVENTORY", "LOGIN", "MAIL",
    "MAIN_MENU", "QUEST_LOAD", "QUEST_SELECT", "RECOVERY", "RECEIPT_ATTEMPT", "SHOP",
    "SUMMON", "UNKNOWN",
    "clear_request_started", "clear_response_received", "clear_response_parsed",
    "result_scene_entered", "reward_presented", "stage_list_returned",
    "result_recovery_pending", "result_recovery_reconciled",
    "egl_pause_during_result", "egl_loss_during_result",
})
_CRASH_MISSION_PHASES = frozenset({
    "clear_request_started", "clear_response_received", "clear_response_parsed",
    "result_scene_entered", "reward_presented", "stage_list_returned",
})
_CRASH_CONTEXT_RECEIPT_STATES = frozenset({"pending", "attempted"})
_CRASH_CONTEXT_FIELDS = frozenset({
    "abi", "processBits", "androidApi", "androidReleaseMajor", "manufacturerClass",
    "modelFamily", "memoryClassMibBucket", "lowRam", "displayRefreshHzBucket",
    "breadcrumbs", "receiptState", "missionPhase", "missionCompleted",
})
_MAINTENANCE_KINDS = frozenset({"deploy", "restart", "maintenance"})
_MAINTENANCE_PHASES = frozenset({"planned", "in_progress", "completed", "cancelled", "unknown"})
_HEALTH_STATES = frozenset({"healthy", "degraded", "unhealthy", "unknown"})
_FUNNEL_STAGES = (
    "login_request",
    "login_completion",
    "stage_request",
    "stage_completion",
    "reward_claim_request",
    "reward_claim_completion",
)
_FUNNEL_STAGE_SET = frozenset(_FUNNEL_STAGES)
_APPROVAL_STATES = frozenset({"not_requested", "pending", "approved", "rejected", "unknown"})


def _base(kind: str, status: str, reason_code: str = "") -> dict[str, Any]:
    result: dict[str, Any] = {
        "schemaVersion": SCHEMA_VERSION,
        "kind": kind,
        "status": status,
    }
    if reason_code:
        result["reasonCode"] = reason_code
    return result


def _utc(value: Any) -> str | None:
    """Normalize an RFC3339 UTC timestamp without returning source text."""
    if not isinstance(value, str) or not value.endswith("Z") or len(value) > 40:
        return None
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _identifier(value: Any) -> str | None:
    candidate = str(value or "").strip()
    return candidate if _IDENTIFIER.fullmatch(candidate) else None


def _int_or_none(value: Any, *, maximum: int = MAX_COUNTER) -> tuple[bool, int | None]:
    if value is None:
        return True, None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > maximum:
        return False, None
    return True, value


def _number_or_none(value: Any, *, maximum: float) -> tuple[bool, float | None]:
    if value is None:
        return True, None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False, None
    number = float(value)
    if not math.isfinite(number) or number < 0.0 or number > maximum:
        return False, None
    return True, round(number, 2)


def _bounded_list(value: Any, maximum: int) -> tuple[bool, list[Any], bool]:
    """Return a bounded list and whether source rows exceeded that bound."""
    if value is None:
        return True, [], False
    if not isinstance(value, (list, tuple)):
        return False, [], False
    return True, list(value[:maximum]), len(value) > maximum


def _source(source: Any, *, contract_version: str) -> tuple[str, str, Mapping[str, Any] | None]:
    """Validate only a fixed source envelope; never forward its reason text."""
    if source is None:
        return "unavailable", "source_not_configured", None
    if not isinstance(source, Mapping):
        return "unknown", "invalid_source_shape", None
    status = source.get("status")
    if status == "unavailable":
        return "unavailable", "source_unavailable", None
    if status == "unknown":
        return "unknown", "source_unknown", None
    if status != "available":
        return "unknown", "invalid_source_status", None
    if source.get("contractVersion") != contract_version:
        return "unknown", "unsupported_contract_version", None
    return "available", "", source


def _unknown_freshness(reason_code: str, *, observed_at: str | None = None) -> dict[str, Any]:
    """Return an explicit no-freshness claim without forwarding source text."""
    return {
        "state": "unknown",
        "observedAt": observed_at,
        "maxAgeSeconds": None,
        "reasonCode": reason_code,
    }


def _freshness(value: Any, *, fallback_observed_at: str | None = None) -> dict[str, Any]:
    """Validate a caller-owned freshness attestation.

    The read model deliberately does not compare timestamps to wall clock: a
    pure projection has no authority to decide what a host considers stale.
    A source must therefore declare a bounded freshness policy.  When it
    does not, the last safe observation can still be shown while freshness is
    honestly ``unknown``.
    """
    fallback = _utc(fallback_observed_at) if fallback_observed_at is not None else None
    if value is None:
        return _unknown_freshness("freshness_not_declared", observed_at=fallback)
    if not isinstance(value, Mapping):
        return _unknown_freshness("invalid_freshness", observed_at=fallback)
    state = value.get("state")
    observed_at_value = value.get("observedAt")
    observed_at = _utc(observed_at_value) if observed_at_value is not None else fallback
    valid_age, max_age = _int_or_none(
        value.get("maxAgeSeconds"), maximum=MAX_FRESHNESS_AGE_SECONDS)
    if (state not in _FRESHNESS_STATES or not valid_age
            or (state in {"fresh", "stale"} and (not observed_at or max_age is None))):
        return _unknown_freshness("invalid_freshness", observed_at=fallback)
    return {
        "state": state,
        "observedAt": observed_at,
        "maxAgeSeconds": max_age,
    }


def _resource_row(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None
    observed_at = _utc(value.get("observedAt"))
    started_at_value = value.get("startedAt")
    started_at = _utc(started_at_value) if started_at_value is not None else None
    if not observed_at or (started_at_value is not None and not started_at):
        return None
    restart_ok, restart_count = _int_or_none(value.get("restartCount"))
    cpu_ok, cpu_percent = _number_or_none(value.get("cpuPercent"), maximum=MAX_CPU_PERCENT)
    memory_used_ok, memory_used = _int_or_none(value.get("memoryUsedBytes"), maximum=MAX_BYTES)
    memory_limit_ok, memory_limit = _int_or_none(value.get("memoryLimitBytes"), maximum=MAX_BYTES)
    disk_used_ok, disk_used = _int_or_none(value.get("diskUsedBytes"), maximum=MAX_BYTES)
    disk_total_ok, disk_total = _int_or_none(value.get("diskTotalBytes"), maximum=MAX_BYTES)
    if not all((restart_ok, cpu_ok, memory_used_ok, memory_limit_ok, disk_used_ok, disk_total_ok)):
        return None
    if all(metric is None for metric in (
            restart_count, cpu_percent, memory_used, memory_limit, disk_used, disk_total)):
        return None
    return {
        "observedAt": observed_at,
        "startedAt": started_at,
        "restartCount": restart_count,
        "cpuPercent": cpu_percent,
        "memory": {"usedBytes": memory_used, "limitBytes": memory_limit},
        "disk": {"usedBytes": disk_used, "totalBytes": disk_total},
    }


def _metric_summary(rows: list[dict[str, Any]], getter: Any) -> dict[str, float | int] | None:
    values = [getter(row) for row in rows]
    values = [value for value in values if value is not None]
    if not values:
        return None
    return {"minimum": min(values), "maximum": max(values), "latest": values[-1]}


def resource_baseline_view(source: Mapping[str, Any] | None) -> dict[str, Any]:
    """Project QOL-022 fixed, sanitized resource observations.

    Expected input envelope::

        {"status": "available", "contractVersion": "resource-observation-v1",
         "observations": [{"observedAt": "...Z", "restartCount": 0,
         "startedAt": "...Z", "cpuPercent": 0.0,
         "memoryUsedBytes": 0, "memoryLimitBytes": 0,
         "diskUsedBytes": 0, "diskTotalBytes": 0}]}

    Arbitrary container inspection, host IDs, paths, process lists, and raw
    diagnostics are outside this contract and discarded.
    """
    state, reason, envelope = _source(source, contract_version=RESOURCE_CONTRACT_VERSION)
    if state != "available":
        result = _base("resource-baseline", state, reason)
        result.update({
            "contractVersion": RESOURCE_CONTRACT_VERSION,
            "observations": [],
            "freshness": _unknown_freshness(reason),
            "boundary": {
                "externalCalls": False,
                "arbitraryDockerInspection": False,
                "hostIdentifiers": False,
                "rawDiagnostics": False,
            },
        })
        return result
    valid, raw_rows, truncated = _bounded_list(envelope.get("observations"), MAX_RESOURCE_OBSERVATIONS)
    rows = [_resource_row(row) for row in raw_rows] if valid else []
    if not valid or any(row is None for row in rows):
        result = _base("resource-baseline", "unknown", "invalid_resource_observation")
        result.update({
            "contractVersion": RESOURCE_CONTRACT_VERSION,
            "observations": [],
            "freshness": _unknown_freshness("invalid_resource_observation"),
            "boundary": {
                "externalCalls": False,
                "arbitraryDockerInspection": False,
                "hostIdentifiers": False,
                "rawDiagnostics": False,
            },
        })
        return result
    observations = sorted((row for row in rows if row is not None), key=lambda row: row["observedAt"])
    if not observations:
        result = _base("resource-baseline", "unavailable", "no_resource_observations")
        result.update({
            "contractVersion": RESOURCE_CONTRACT_VERSION,
            "observations": [],
            "freshness": _freshness(envelope.get("freshness")),
            "boundary": {
                "externalCalls": False,
                "arbitraryDockerInspection": False,
                "hostIdentifiers": False,
                "rawDiagnostics": False,
            },
        })
        return result
    first_restart = next((row["restartCount"] for row in observations if row["restartCount"] is not None), None)
    latest_restart = next((row["restartCount"] for row in reversed(observations) if row["restartCount"] is not None), None)
    restart_increase = (
        latest_restart - first_restart
        if first_restart is not None and latest_restart is not None and latest_restart >= first_restart
        else None
    )
    result = _base("resource-baseline", "available")
    result.update({
        "contractVersion": RESOURCE_CONTRACT_VERSION,
        "baseline": {
            "version": RESOURCE_CONTRACT_VERSION,
            "observationCount": len(observations),
            "observationsTruncated": truncated,
            "startUtc": observations[0]["observedAt"],
            "endUtc": observations[-1]["observedAt"],
            "restartCount": {
                "first": first_restart,
                "latest": latest_restart,
                "increase": restart_increase,
            },
            "cpuPercent": _metric_summary(observations, lambda row: row["cpuPercent"]),
            "memoryUsedBytes": _metric_summary(observations, lambda row: row["memory"]["usedBytes"]),
            "memoryLimitBytes": _metric_summary(observations, lambda row: row["memory"]["limitBytes"]),
            "diskUsedBytes": _metric_summary(observations, lambda row: row["disk"]["usedBytes"]),
            "diskTotalBytes": _metric_summary(observations, lambda row: row["disk"]["totalBytes"]),
        },
        "observations": observations,
        "freshness": _freshness(
            envelope.get("freshness"), fallback_observed_at=observations[-1]["observedAt"]),
        "boundary": {
            "externalCalls": False,
            "arbitraryDockerInspection": False,
            "hostIdentifiers": False,
            "rawDiagnostics": False,
        },
    })
    return result


def _empty_client_crash_projection(status: str, reason_code: str) -> dict[str, Any]:
    return {
        "status": status,
        "reasonCode": reason_code,
        "freshness": _unknown_freshness(reason_code),
        "reportingWindow": None,
        "retention": None,
        "suppression": {
            "minimumCohortSize": MIN_PRIVACY_COHORT_SIZE,
            "applied": False,
        },
        "cohorts": [],
    }


def _crash_reporting_window(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None
    start = _utc(value.get("startUtc"))
    end = _utc(value.get("endUtc"))
    valid_duration, duration = _int_or_none(
        value.get("durationSeconds"), maximum=MAX_DIAGNOSTICS_RETENTION_SECONDS)
    coverage = value.get("coverage")
    truncated = value.get("scanTruncated")
    if (not start or not end or end < start or not valid_duration or duration is None
            or duration < 1 or coverage not in _CRASH_WINDOW_COVERAGE or not isinstance(truncated, bool)):
        return None
    return {
        "startUtc": start,
        "endUtc": end,
        "durationSeconds": duration,
        "coverage": coverage,
        "scanTruncated": truncated,
    }


def _crash_retention(value: Any) -> dict[str, int] | None:
    if not isinstance(value, Mapping):
        return None
    valid_seconds, seconds = _int_or_none(
        value.get("maximumSeconds"), maximum=MAX_DIAGNOSTICS_RETENTION_SECONDS)
    valid_records, records = _int_or_none(value.get("storageCapRecords"))
    if (not valid_seconds or seconds is None or seconds < 1
            or not valid_records or records is None or records < 1):
        return None
    return {"maximumSeconds": seconds, "storageCapRecords": records}


def _crash_suppression(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None
    valid_minimum, minimum = _int_or_none(value.get("minimumCohortSize"))
    applied = value.get("applied")
    if (not valid_minimum or minimum is None or minimum < MIN_PRIVACY_COHORT_SIZE
            or not isinstance(applied, bool)):
        return None
    return {"minimumCohortSize": minimum, "applied": applied}


def _coarse_context_value(field: str, value: Any) -> Any | None:
    try:
        if field == "abi":
            return value if value in _CRASH_CONTEXT_ABIS else None
        if field == "processBits":
            return value if isinstance(value, int) and not isinstance(value, bool) and value in {32, 64} else None
        if field == "androidApi":
            return value if isinstance(value, int) and not isinstance(value, bool) and 14 <= value <= 100 else None
        if field == "androidReleaseMajor":
            return value if isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 100 else None
        if field == "manufacturerClass":
            return value if value in _CRASH_CONTEXT_MANUFACTURER_CLASSES else None
        if field == "modelFamily":
            return value if value in _CRASH_CONTEXT_MODEL_FAMILIES else None
        if field == "memoryClassMibBucket":
            return value if value in _CRASH_CONTEXT_MEMORY_BUCKETS else None
        if field == "lowRam":
            return value if isinstance(value, bool) else None
        if field == "displayRefreshHzBucket":
            return value if value in _CRASH_CONTEXT_REFRESH_BUCKETS else None
        if field == "breadcrumbs":
            return value if value in _CRASH_CONTEXT_BREADCRUMBS else None
        if field == "receiptState":
            return value if value in _CRASH_CONTEXT_RECEIPT_STATES else None
        if field == "missionPhase":
            return value if value in _CRASH_MISSION_PHASES else None
        if field == "missionCompleted":
            return value if isinstance(value, bool) else None
    except TypeError:
        return None
    return None


def _coarse_context(value: Any, *, minimum_size: int) -> dict[str, list[dict[str, Any]]] | None:
    """Validate only independently k-suppressed, coarse context buckets."""
    if value is None:
        return {}
    if not isinstance(value, Mapping) or set(value) - _CRASH_CONTEXT_FIELDS:
        return None
    result: dict[str, list[dict[str, Any]]] = {}
    for field, raw_rows in value.items():
        valid, rows, truncated = _bounded_list(raw_rows, 8)
        if not valid or truncated:
            return None
        projected = []
        seen = set()
        for row in rows:
            if not isinstance(row, Mapping) or set(row) != {"value", "reports"}:
                return None
            safe_value = _coarse_context_value(str(field), row.get("value"))
            valid_reports, reports = _int_or_none(row.get("reports"))
            if safe_value is None or not valid_reports or reports is None or reports < minimum_size:
                return None
            try:
                duplicate = safe_value in seen
                seen.add(safe_value)
            except TypeError:
                return None
            if duplicate:
                return None
            projected.append({"value": safe_value, "reports": reports})
        if projected:
            projected.sort(key=lambda row: (-row["reports"], str(row["value"])))
            result[str(field)] = projected
    return result


def _crash_cohort(value: Any, *, minimum_size: int) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None
    valid_version, version = _int_or_none(value.get("apkVersionCode"), maximum=MAX_APK_VERSION_CODE)
    marker = _identifier(value.get("crashMarker"))
    valid_count, count = _int_or_none(value.get("reportsWithMarker"))
    if (not valid_version or version is None or not marker
            or not valid_count or count is None or count < minimum_size):
        return None
    event_fingerprint = value.get("eventFingerprint")
    if event_fingerprint is not None and (
            not isinstance(event_fingerprint, str) or not _CRASH_EVENT_FINGERPRINT.fullmatch(event_fingerprint)):
        return None
    coarse_context = _coarse_context(value.get("coarseContext"), minimum_size=minimum_size)
    if coarse_context is None:
        return None
    result = {
        "apkVersionCode": version,
        "crashMarker": marker,
        "reportsWithMarker": count,
    }
    if event_fingerprint is not None:
        result["eventFingerprint"] = event_fingerprint
    if coarse_context:
        result["coarseContext"] = coarse_context
    return result


def _client_crash_projection(value: Any) -> tuple[str, dict[str, Any]]:
    if not isinstance(value, Mapping):
        return "invalid", _empty_client_crash_projection("unknown", "invalid_client_crash_aggregate")
    status = value.get("status")
    if status not in _CLIENT_CRASH_STATES:
        return "invalid", _empty_client_crash_projection("unknown", "invalid_client_crash_status")
    if status in {"unavailable", "unknown"}:
        return str(status), _empty_client_crash_projection(str(status), f"client_crash_{status}")

    reporting_window = _crash_reporting_window(value.get("reportingWindow"))
    retention = _crash_retention(value.get("retention"))
    suppression = _crash_suppression(value.get("suppression"))
    valid_rows, raw_rows, rows_truncated = _bounded_list(value.get("cohorts"), MAX_CRASH_COHORTS)
    if (not reporting_window or not retention or not suppression or not valid_rows or rows_truncated):
        return "invalid", _empty_client_crash_projection("unknown", "invalid_client_crash_aggregate")
    freshness = _freshness(
        value.get("freshness"), fallback_observed_at=reporting_window["endUtc"])
    if status == "available":
        cohorts = [_crash_cohort(row, minimum_size=suppression["minimumCohortSize"]) for row in raw_rows]
        if not cohorts or any(row is None for row in cohorts):
            return "invalid", _empty_client_crash_projection("unknown", "invalid_client_crash_cohort")
        projected = sorted(
            (row for row in cohorts if row is not None),
            key=lambda row: (-row["reportsWithMarker"], row["apkVersionCode"], row["crashMarker"]),
        )
        if len({
                (row["apkVersionCode"], row["crashMarker"], row.get("eventFingerprint"))
                for row in projected
        }) != len(projected):
            return "invalid", _empty_client_crash_projection("unknown", "duplicate_client_crash_cohort")
    else:
        # ``no_reports`` and ``below_suppression_threshold`` can truthfully
        # communicate the absence of visible cohorts, but must never expose
        # an under-threshold bucket or its count.
        if raw_rows:
            return "invalid", _empty_client_crash_projection("unknown", "invalid_suppressed_client_crash_cohort")
        projected = []
    return str(status), {
        "status": str(status),
        "freshness": freshness,
        "reportingWindow": reporting_window,
        "retention": retention,
        "suppression": suppression,
        "cohorts": projected,
    }


def _empty_route_projection(status: str, reason_code: str) -> dict[str, Any]:
    return {
        "status": status,
        "reasonCode": reason_code,
        "enabled": False,
        "freshness": _unknown_freshness(reason_code),
        "retentionKind": "unknown",
        "coverage": "unknown",
        "buildScope": None,
        "eventRowsTruncated": False,
        "events": [],
    }


def _route_marker(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None
    marker = _identifier(value.get("marker"))
    family_value = value.get("family")
    type_value = value.get("type")
    family = _identifier(family_value) if family_value is not None else None
    error_type = _identifier(type_value) if type_value is not None else None
    valid_count, count = _int_or_none(value.get("count"))
    if (not marker or (family_value is not None and not family)
            or (type_value is not None and not error_type)
            or not valid_count or count is None):
        return None
    return {"marker": marker, "family": family, "type": error_type, "count": count}


def _route_telemetry_projection(value: Any) -> tuple[str, dict[str, Any]]:
    if not isinstance(value, Mapping):
        return "invalid", _empty_route_projection("unknown", "invalid_route_telemetry")
    status = value.get("status")
    if status not in _ROUTE_TELEMETRY_STATES:
        return "invalid", _empty_route_projection("unknown", "invalid_route_telemetry_status")
    if status in {"unavailable", "unknown"}:
        return str(status), _empty_route_projection(str(status), f"route_telemetry_{status}")

    enabled = value.get("enabled")
    retention_kind = value.get("retentionKind")
    coverage = value.get("coverage")
    truncated = value.get("eventRowsTruncated")
    build_scope_value = value.get("buildScope")
    build_scope = _identifier(build_scope_value) if build_scope_value is not None else None
    if (not isinstance(enabled, bool) or retention_kind not in _ROUTE_RETENTION_KINDS
            or coverage not in _ROUTE_COVERAGE or not isinstance(truncated, bool)
            or (build_scope_value is not None and not build_scope)):
        return "invalid", _empty_route_projection("unknown", "invalid_route_telemetry")
    freshness = _freshness(value.get("freshness"))
    if not enabled:
        return "disabled", {
            "status": "disabled",
            "enabled": False,
            "freshness": freshness,
            "retentionKind": retention_kind,
            "coverage": coverage,
            "buildScope": build_scope,
            "eventRowsTruncated": False,
            "events": [],
        }
    valid_rows, raw_rows, rows_truncated = _bounded_list(value.get("events"), MAX_ROUTE_MARKERS)
    rows = [_route_marker(row) for row in raw_rows] if valid_rows else []
    if not valid_rows or rows_truncated or any(row is None for row in rows):
        return "invalid", _empty_route_projection("unknown", "invalid_route_marker")
    projected = sorted(
        (row for row in rows if row is not None),
        key=lambda row: (-row["count"], row["marker"], row["family"] or "", row["type"] or ""),
    )
    if len({(row["marker"], row["family"], row["type"]) for row in projected}) != len(projected):
        return "invalid", _empty_route_projection("unknown", "duplicate_route_marker")
    return "available", {
        "status": "available",
        "enabled": True,
        "freshness": freshness,
        "retentionKind": retention_kind,
        "coverage": coverage,
        "buildScope": build_scope,
        "eventRowsTruncated": bool(truncated),
        "events": projected,
    }


def _crash_route_status(client_status: str, route_status: str) -> str:
    available_sources = sum(status == "available" for status in (client_status, route_status))
    if available_sources == 2:
        return "available"
    if available_sources == 1:
        return "partial"
    if "unknown" in {client_status, route_status}:
        return "unknown"
    if client_status == "below_suppression_threshold":
        return "privacy_suppressed"
    return "unavailable"


def crash_route_telemetry_view(source: Mapping[str, Any] | None) -> dict[str, Any]:
    """Project QOL-023 client-crash and route-marker facts without raw data.

    The adapter is intentionally a pure, read-only integration hook for the
    existing ``crashRouteTelemetry`` capability and
    ``/operator/v1/crash-route-telemetry`` route.  It accepts two already
    minimized aggregate sources: consented crash cohorts (APK version code,
    fixed marker, count) and process-local allowlisted operational markers.
    It never accepts or forwards reports, endpoints, scenes, actions, peer
    details, devices, profiles, stack material, or outcome attribution.
    """
    state, reason, envelope = _source(source, contract_version=CRASH_ROUTE_CONTRACT_VERSION)
    if state != "available":
        client_status = "unavailable" if state == "unavailable" else "unknown"
        result = _base("crash-route-telemetry", state, reason)
        result.update({
            "contractVersion": CRASH_ROUTE_CONTRACT_VERSION,
            "clientCrashCohort": _empty_client_crash_projection(client_status, reason),
            "routeTelemetry": _empty_route_projection(client_status, reason),
            "freshness": {
                "clientCrashCohort": _unknown_freshness(reason),
                "routeTelemetry": _unknown_freshness(reason),
            },
            "schema": _crash_route_schema(),
            "boundary": _crash_route_boundary(),
        })
        return result

    client_status, client = _client_crash_projection(envelope.get("clientCrashCohort"))
    route_status, routes = _route_telemetry_projection(envelope.get("routeTelemetry"))
    status = _crash_route_status(client_status, route_status)
    reason_code = ""
    if "invalid" in {client_status, route_status}:
        status = "partial" if "available" in {client_status, route_status} else "unknown"
        reason_code = "invalid_crash_route_observation"
        if client_status == "invalid":
            client_status = "unknown"
        if route_status == "invalid":
            route_status = "unknown"
    result = _base("crash-route-telemetry", status, reason_code)
    result.update({
        "contractVersion": CRASH_ROUTE_CONTRACT_VERSION,
        "clientCrashCohort": client,
        "routeTelemetry": routes,
        "freshness": {
            "clientCrashCohort": client["freshness"],
            "routeTelemetry": routes["freshness"],
        },
        "schema": _crash_route_schema(),
        "boundary": _crash_route_boundary(),
        "meaning": (
            "client cohorts are consented and privacy-suppressed; route markers are separate "
            "process-local operational counters and neither source proves player outcomes"
        ),
    })
    return result


def _crash_route_schema() -> dict[str, Any]:
    return {
        "minimumClientCohortSize": MIN_PRIVACY_COHORT_SIZE,
        "clientCohortDimensions": ["apkVersionCode", "crashMarker", "eventFingerprint"],
        "coarseContextVisibleOnlyAtOrAboveCohortSize": MIN_PRIVACY_COHORT_SIZE,
        "routeMarkerDimensions": ["marker", "family", "type"],
        "routeRetentionKinds": sorted(_ROUTE_RETENTION_KINDS),
        "freshnessStates": sorted(_FRESHNESS_STATES),
    }


def _crash_route_boundary() -> dict[str, bool]:
    return {
        "externalCalls": False,
        "rawCrashReports": False,
        "rawRoutes": False,
        "endpoints": False,
        "scenesOrActions": False,
        "deviceOrIpData": False,
        "profileIdentifiers": False,
        "stackOrFaultData": False,
        "rawRotatingPseudonym": False,
        "hardwareIdentifiers": False,
        "routeOutcomeCausality": False,
    }


def _maintenance_window(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None
    window_id = _identifier(value.get("windowId"))
    kind = value.get("kind")
    phase = value.get("phase", "unknown")
    planned_start = _utc(value.get("plannedStartUtc"))
    planned_end = _utc(value.get("plannedEndUtc"))
    actual_start_value = value.get("actualStartUtc")
    actual_end_value = value.get("actualEndUtc")
    actual_start = _utc(actual_start_value) if actual_start_value is not None else None
    actual_end = _utc(actual_end_value) if actual_end_value is not None else None
    if (not window_id or kind not in _MAINTENANCE_KINDS or phase not in _MAINTENANCE_PHASES
            or not planned_start or not planned_end or planned_end < planned_start
            or (actual_start_value is not None and not actual_start)
            or (actual_end_value is not None and not actual_end)
            or (actual_start and actual_end and actual_end < actual_start)):
        return None
    return {
        "windowId": window_id,
        "kind": kind,
        "phase": phase,
        "planned": {"startUtc": planned_start, "endUtc": planned_end},
        "actual": {"startUtc": actual_start, "endUtc": actual_end},
    }


def _health_observation(value: Any) -> dict[str, str] | None:
    if not isinstance(value, Mapping):
        return None
    observed_at = _utc(value.get("observedAt"))
    state = value.get("state")
    if not observed_at or state not in _HEALTH_STATES:
        return None
    return {"observedAt": observed_at, "state": state}


def _activity_observation(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None
    observed_at = _utc(value.get("observedAt"))
    valid_count, active_profiles = _int_or_none(value.get("activeProfileCount"))
    if not observed_at or not valid_count or active_profiles is None:
        return None
    return {"observedAt": observed_at, "activeProfileCount": active_profiles}


def _window_span(window: Mapping[str, Any]) -> tuple[str, str]:
    starts = [window["planned"]["startUtc"]]
    ends = [window["planned"]["endUtc"]]
    if window["actual"]["startUtc"]:
        starts.append(window["actual"]["startUtc"])
    if window["actual"]["endUtc"]:
        ends.append(window["actual"]["endUtc"])
    return min(starts), max(ends)


def _health_summary(rows: list[dict[str, str]], start: str, end: str) -> dict[str, Any]:
    selected = [row for row in rows if start <= row["observedAt"] <= end]
    if not selected:
        return {"state": "unknown", "observationCount": 0, "counts": {}}
    counts = {state: 0 for state in sorted(_HEALTH_STATES)}
    for row in selected:
        counts[row["state"]] += 1
    return {"state": "observed", "observationCount": len(selected), "counts": counts}


def _activity_summary(rows: list[dict[str, Any]], start: str, end: str) -> dict[str, Any]:
    selected = [row for row in rows if start <= row["observedAt"] <= end]
    if not selected:
        return {"state": "unknown", "observationCount": 0, "peakActiveProfiles": None}
    if any(row["activeProfileCount"] < MIN_PRIVACY_COHORT_SIZE for row in selected):
        return {
            "state": "privacy_suppressed",
            "observationCount": len(selected),
            "peakActiveProfiles": None,
        }
    return {
        "state": "observed",
        "observationCount": len(selected),
        "peakActiveProfiles": max(row["activeProfileCount"] for row in selected),
    }


def maintenance_window_timeline(source: Mapping[str, Any] | None) -> dict[str, Any]:
    """Project QOL-026 maintenance evidence without automatic decision power.

    Input contains fixed event windows plus aggregate health/activity samples.
    The resulting timeline never emits player identifiers or turns a timer into
    shutdown, restart, deployment, or scheduling authority.
    """
    state, reason, envelope = _source(source, contract_version=MAINTENANCE_CONTRACT_VERSION)
    if state != "available":
        result = _base("maintenance-window-timeline", state, reason)
        result.update({
            "contractVersion": MAINTENANCE_CONTRACT_VERSION,
            "timeline": [],
            "freshness": _unknown_freshness(reason),
            "authority": {
                "durableMaintenanceEventAuthority": False,
                "browserTimerAuthority": False,
            },
            "decisionBoundary": {
                "automaticShutdown": False,
                "automaticRestart": False,
                "automaticDeploy": False,
                "humanApprovalRequired": True,
            },
            "boundary": {
                "externalCalls": False,
                "playerIdentifiers": False,
                "browserTimerAuthority": False,
                "schedulerAuthority": False,
            },
        })
        return result
    # A browser-derived clock is not an operational event authority.  The
    # caller must explicitly attest that windows originate from a durable
    # server-side record before any timeline is made available.
    if envelope.get("durableEventAuthority") is not True:
        result = _base("maintenance-window-timeline", "unavailable", "durable_maintenance_authority_unavailable")
        result.update({
            "contractVersion": MAINTENANCE_CONTRACT_VERSION,
            "timeline": [],
            "freshness": _unknown_freshness("durable_maintenance_authority_unavailable"),
            "authority": {
                "durableMaintenanceEventAuthority": False,
                "browserTimerAuthority": False,
            },
            "decisionBoundary": {
                "automaticShutdown": False,
                "automaticRestart": False,
                "automaticDeploy": False,
                "humanApprovalRequired": True,
            },
            "boundary": {
                "externalCalls": False,
                "playerIdentifiers": False,
                "browserTimerAuthority": False,
                "schedulerAuthority": False,
            },
        })
        return result
    windows_ok, raw_windows, windows_truncated = _bounded_list(envelope.get("windows"), MAX_MAINTENANCE_WINDOWS)
    health_ok, raw_health, health_truncated = _bounded_list(envelope.get("healthObservations"), MAX_MAINTENANCE_SAMPLES)
    activity_ok, raw_activity, activity_truncated = _bounded_list(envelope.get("activityObservations"), MAX_MAINTENANCE_SAMPLES)
    windows = [_maintenance_window(row) for row in raw_windows] if windows_ok else []
    health_rows = [_health_observation(row) for row in raw_health] if health_ok else []
    activity_rows = [_activity_observation(row) for row in raw_activity] if activity_ok else []
    if (not windows_ok or not health_ok or not activity_ok or any(row is None for row in windows)
            or any(row is None for row in health_rows) or any(row is None for row in activity_rows)):
        result = _base("maintenance-window-timeline", "unknown", "invalid_maintenance_observation")
        result.update({
            "contractVersion": MAINTENANCE_CONTRACT_VERSION,
            "timeline": [],
            "freshness": _unknown_freshness("invalid_maintenance_observation"),
            "authority": {
                "durableMaintenanceEventAuthority": True,
                "browserTimerAuthority": False,
            },
            "decisionBoundary": {
                "automaticShutdown": False,
                "automaticRestart": False,
                "automaticDeploy": False,
                "humanApprovalRequired": True,
            },
            "boundary": {
                "externalCalls": False,
                "playerIdentifiers": False,
                "browserTimerAuthority": False,
                "schedulerAuthority": False,
            },
        })
        return result
    if not windows:
        result = _base("maintenance-window-timeline", "unavailable", "no_maintenance_windows")
        result.update({
            "contractVersion": MAINTENANCE_CONTRACT_VERSION,
            "timeline": [],
            "freshness": _freshness(envelope.get("freshness")),
            "authority": {
                "durableMaintenanceEventAuthority": True,
                "browserTimerAuthority": False,
            },
            "decisionBoundary": {
                "automaticShutdown": False,
                "automaticRestart": False,
                "automaticDeploy": False,
                "humanApprovalRequired": True,
            },
            "boundary": {
                "externalCalls": False,
                "playerIdentifiers": False,
                "browserTimerAuthority": False,
                "schedulerAuthority": False,
            },
        })
        return result
    timeline = []
    for window in sorted((row for row in windows if row is not None), key=lambda row: row["planned"]["startUtc"]):
        start, end = _window_span(window)
        timeline.append({
            **window,
            "health": _health_summary([row for row in health_rows if row is not None], start, end),
            "playerActivity": _activity_summary([row for row in activity_rows if row is not None], start, end),
        })
    result = _base("maintenance-window-timeline", "available")
    result.update({
        "contractVersion": MAINTENANCE_CONTRACT_VERSION,
        "coverage": {
            "windowRowsTruncated": windows_truncated,
            "healthRowsTruncated": health_truncated,
            "activityRowsTruncated": activity_truncated,
            "activityMinimumCohortSize": MIN_PRIVACY_COHORT_SIZE,
        },
        "timeline": timeline,
        "freshness": _freshness(
            envelope.get("freshness"),
            fallback_observed_at=max(_window_span(window)[1] for window in timeline),
        ),
        "authority": {
            "durableMaintenanceEventAuthority": True,
            "browserTimerAuthority": False,
        },
        "decisionBoundary": {
            "automaticShutdown": False,
            "automaticRestart": False,
            "automaticDeploy": False,
            "humanApprovalRequired": True,
        },
        "boundary": {
            "externalCalls": False,
            "playerIdentifiers": False,
            "browserTimerAuthority": False,
            "schedulerAuthority": False,
        },
    })
    return result


def _funnel_stage(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, Mapping) or value.get("stage") not in _FUNNEL_STAGE_SET:
        return None
    observed_ok, observed = _int_or_none(value.get("observedRequestCount"))
    accepted_ok, accepted = _int_or_none(value.get("serverAcceptedCount"))
    verified_ok, verified = _int_or_none(value.get("verifiedInGameSuccessCount"))
    if not observed_ok or observed is None or not accepted_ok or not verified_ok:
        return None
    if accepted is not None and accepted > observed:
        return None
    if verified is not None and (accepted is None or verified > accepted):
        return None
    return {
        "stage": value["stage"],
        "observedRequestCount": observed,
        "serverAcceptedCount": accepted,
        "verifiedInGameSuccessCount": verified,
    }


def _suppressed_measure(value: int | None) -> dict[str, Any]:
    if value is None:
        return {"state": "not_collected", "count": None}
    if value < MIN_PRIVACY_COHORT_SIZE:
        return {"state": "privacy_suppressed", "count": None}
    return {"state": "available", "count": value}


def _funnel_release_window(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None
    release_id = _identifier(value.get("releaseId"))
    start = _utc(value.get("startUtc"))
    end = _utc(value.get("endUtc"))
    valid, raw_stages, truncated = _bounded_list(value.get("stages"), MAX_FUNNEL_STAGES)
    stages = [_funnel_stage(row) for row in raw_stages] if valid else []
    if (not release_id or not start or not end or end < start or not valid or not stages
            or any(row is None for row in stages)):
        return None
    projected_stages = []
    stage_names = set()
    for row in stages:
        assert row is not None
        if row["stage"] in stage_names:
            return None
        stage_names.add(row["stage"])
        projected_stages.append({
            "stage": row["stage"],
            "observedRequests": _suppressed_measure(row["observedRequestCount"]),
            "serverAccepted": _suppressed_measure(row["serverAcceptedCount"]),
            "verifiedInGameSuccess": _suppressed_measure(row["verifiedInGameSuccessCount"]),
        })
    projected_stages.sort(key=lambda row: _FUNNEL_STAGES.index(row["stage"]))
    visible = any(
        measure["state"] == "available"
        for row in projected_stages
        for measure in (row["observedRequests"], row["serverAccepted"], row["verifiedInGameSuccess"])
    )
    return {
        "releaseId": release_id,
        "startUtc": start,
        "endUtc": end,
        "status": "available" if visible else "privacy_suppressed",
        "stagesTruncated": truncated,
        "stages": projected_stages,
    }


def gameplay_funnel_view(source: Mapping[str, Any] | None) -> dict[str, Any]:
    """Project QOL-065 aggregate funnel facts with fixed k-suppression.

    Input counts are aggregates only.  ``observedRequests`` and
    ``serverAccepted`` are not presented as verified in-game completion; a
    caller must explicitly provide a separately collected, bounded verified
    count before that field can be shown.  Counts below three are suppressed.
    """
    state, reason, envelope = _source(source, contract_version=FUNNEL_CONTRACT_VERSION)
    if state != "available":
        result = _base("gameplay-funnel", state, reason)
        result.update({
            "contractVersion": FUNNEL_CONTRACT_VERSION,
            "schema": _funnel_schema(),
            "releaseWindows": [],
            "freshness": _unknown_freshness(reason),
            "boundary": {
                "externalCalls": False,
                "rawEvents": False,
                "profileIdentifiers": False,
                "deviceData": False,
                "verifiedInGameSuccessInferred": False,
            },
        })
        return result
    valid, raw_windows, truncated = _bounded_list(envelope.get("releaseWindows"), MAX_FUNNEL_RELEASE_WINDOWS)
    rows = [_funnel_release_window(row) for row in raw_windows] if valid else []
    if not valid or any(row is None for row in rows):
        result = _base("gameplay-funnel", "unknown", "invalid_funnel_aggregate")
        result.update({
            "contractVersion": FUNNEL_CONTRACT_VERSION,
            "schema": _funnel_schema(),
            "releaseWindows": [],
            "freshness": _unknown_freshness("invalid_funnel_aggregate"),
            "boundary": {
                "externalCalls": False,
                "rawEvents": False,
                "profileIdentifiers": False,
                "deviceData": False,
                "verifiedInGameSuccessInferred": False,
            },
        })
        return result
    release_windows = sorted((row for row in rows if row is not None), key=lambda row: (row["startUtc"], row["releaseId"]))
    if not release_windows:
        result = _base("gameplay-funnel", "unavailable", "no_funnel_aggregates")
        result.update({
            "contractVersion": FUNNEL_CONTRACT_VERSION,
            "schema": _funnel_schema(),
            "releaseWindows": [],
            "freshness": _freshness(envelope.get("freshness")),
            "boundary": {
                "externalCalls": False,
                "rawEvents": False,
                "profileIdentifiers": False,
                "deviceData": False,
                "verifiedInGameSuccessInferred": False,
            },
        })
        return result
    status = "available" if any(row["status"] == "available" for row in release_windows) else "privacy_suppressed"
    result = _base("gameplay-funnel", status)
    result.update({
        "contractVersion": FUNNEL_CONTRACT_VERSION,
        "schema": _funnel_schema(),
        "releaseWindowsTruncated": truncated,
        "releaseWindows": release_windows,
        "freshness": _freshness(
            envelope.get("freshness"), fallback_observed_at=release_windows[-1]["endUtc"]),
        "boundary": {
            "externalCalls": False,
            "rawEvents": False,
            "profileIdentifiers": False,
            "deviceData": False,
            "verifiedInGameSuccessInferred": False,
        },
    })
    return result


def _funnel_schema() -> dict[str, Any]:
    return {
        "minimumCohortSize": MIN_PRIVACY_COHORT_SIZE,
        "stages": list(_FUNNEL_STAGES),
        "evidenceFields": {
            "observedRequests": "aggregate request observation only",
            "serverAccepted": "aggregate server acknowledgement only",
            "verifiedInGameSuccess": "separately observed in-game success only; never inferred",
        },
    }


def feedback_intake_bridge_descriptor(approval: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Describe QOL-066 without creating a feedback channel or writing data.

    The only accepted input is a small approval-state object.  Even an
    ``approved`` design state remains non-actionable until a separately
    reviewed integration adds a durable case authority, explicit consent
    capture, retention policy, and transport boundary.
    """
    if approval is None:
        approval_state = "not_requested"
    elif isinstance(approval, Mapping) and approval.get("state") in _APPROVAL_STATES:
        approval_state = str(approval["state"])
    else:
        approval_state = "unknown"
    status = {
        "not_requested": "approval_required",
        "pending": "approval_pending",
        "approved": "integration_not_configured",
        "rejected": "approval_rejected",
        "unknown": "unknown",
    }[approval_state]
    result = _base("player-feedback-intake-bridge", status)
    result.update({
        "contractVersion": FEEDBACK_BRIDGE_CONTRACT_VERSION,
        "freshness": _freshness(approval.get("freshness") if isinstance(approval, Mapping) else None),
        "approval": {
            "required": True,
            "state": approval_state,
            "integrationConfigured": False,
            "submissionEnabled": False,
        },
        "consent": {
            "explicitConsentRequired": True,
            "minimumFieldClasses": ["category", "short_summary", "consent_record"],
            "credentialsAllowed": False,
            "rawGameStateAllowed": False,
        },
        "boundary": {
            "externalCalls": False,
            "externalAccountConnection": False,
            "discordScraping": False,
            "feedbackWritten": False,
            "caseCreation": False,
            "actionable": False,
        },
    })
    return result
