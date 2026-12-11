#!/usr/bin/env python3
"""Opt-in, privacy-minimized Spirit Stones crash report ingestion.

This module is deliberately independent from ``server.py``.  It can be imported
by a future router or run as a small dedicated HTTPS listener.  It accepts only
the documented allowlisted schema, never persists peer addresses, and never
accepts raw requests, responses, logs, stack traces, account identifiers, or
credentials.

The original v1 contract remains available for existing local tooling.  New
diagnostics builds use the stricter v2 rotating-pseudonym contract below:
it writes fixed coarse fields only, retains no report body or raw pseudonym,
and keeps the one-way retry key only for its bounded dedupe window.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import ssl
import threading
import time
import uuid
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Mapping


SCHEMA_VERSION = 1
INGEST_PATH = "/v1/client-diagnostics/crash"
MAX_BODY_BYTES = 16 * 1024
MAX_RECORDS = 2_000
RETENTION_SECONDS = 14 * 24 * 60 * 60
DEDUPE_SECONDS = 24 * 60 * 60
MAX_DB_BYTES = 8 * 1024 * 1024
MAX_CONCURRENT = 8
RATE_PER_SECOND = 0.2
RATE_BURST = 3.0
# The operator projection is deliberately smaller than storage.  It is a
# privacy-preserving read model, not a way to enumerate or download reports.
AGGREGATE_WINDOW_SECONDS = 7 * 24 * 60 * 60
AGGREGATE_MAX_SCAN = 2_000
AGGREGATE_MAX_COHORTS = 50
AGGREGATE_MIN_COHORT_SIZE = 3

# V2 is intentionally a separate, additive contract.  It is the only intake
# suitable for a new APK: v1 has compatibility context that the v2 protocol
# deliberately refuses.  The server route that invokes v2 is separately
# local-test gated in server.py.
ROTATING_SCHEMA_VERSION = 2
ROTATING_INGEST_PATH = "/v2/client-diagnostics/crash"
ROTATING_MAX_BODY_BYTES = 4 * 1024
ROTATING_MAX_RECORDS = 2_000
ROTATING_RETENTION_SECONDS = 14 * 24 * 60 * 60
ROTATING_DEDUPE_SECONDS = 7 * 24 * 60 * 60
ROTATING_MAX_DB_BYTES = 8 * 1024 * 1024
ROTATING_GLOBAL_RATE_PER_SECOND = 0.5
ROTATING_GLOBAL_RATE_BURST = 8.0
ROTATING_AGGREGATE_WINDOW_SECONDS = 7 * 24 * 60 * 60
ROTATING_AGGREGATE_MAX_SCAN = 2_000
ROTATING_AGGREGATE_MAX_COHORTS = 50
ROTATING_AGGREGATE_MIN_COHORT_SIZE = 3
ROTATING_MAX_BREADCRUMBS = 12
ROTATING_EVENT_FINGERPRINT_LENGTH = 16

_ROTATING_INSTALL_ID = re.compile(r"^[A-Za-z0-9_-]{22}$")
_RELEASE_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
# Android versionName is a release label, not a protocol identifier.  Build191
# is 69 characters, so retain the same conservative character set while
# allowing a bounded 96-character version label.  Other release tokens such as
# build_marker keep the original 64-character ceiling.
_VERSION_NAME_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
_ROTATING_CONSENT_POLICY_VERSIONS = frozenset({
    "client_crash_diagnostics_v2",
    "client_crash_diagnostics_v2_tester_enrollment_v1",
})
_EVENT_FINGERPRINT = re.compile(r"^[a-f0-9]{16}$")
_ROTATING_ABIS = frozenset({"armeabi-v7a", "arm64-v8a", "x86", "x86_64", "unknown"})
_ROTATING_MANUFACTURER_CLASSES = frozenset({
    "amazon", "asus", "emulator", "google", "honor", "huawei", "lenovo", "motorola",
    "oneplus", "oppo", "other", "samsung", "sony", "vivo", "xiaomi", "unknown",
})
_ROTATING_MODEL_FAMILIES = frozenset({
    "emulator", "fire", "galaxy_a", "galaxy_note", "galaxy_s", "galaxy_tab", "honor",
    "moto", "oneplus", "oppo", "other", "pixel", "poco", "redmi", "tablet", "unknown",
    "vivo", "xperia", "zenfone",
})
_ROTATING_MEMORY_BUCKETS = frozenset({
    512, 1024, 1536, 2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 65536,
})
_ROTATING_REFRESH_BUCKETS = frozenset({0, 30, 60, 90, 120, 144, 165, 240})
_ROTATING_BREADCRUMBS = frozenset({
    "APP_START", "BACKGROUND", "BATTLE_ACTIVE", "BATTLE_RESULT", "BATTLE_START",
    "ERROR_DIALOG", "EVENT", "FOREGROUND", "GUILD", "INVENTORY", "LOGIN", "MAIL",
    "MAIN_MENU", "QUEST_LOAD", "QUEST_SELECT", "RECOVERY", "RECEIPT_ATTEMPT", "SHOP",
    "SUMMON", "UNKNOWN",
    "clear_request_started", "clear_response_received", "clear_response_parsed",
    "result_scene_entered", "reward_presented", "stage_list_returned",
    "result_recovery_pending", "result_recovery_reconciled",
    "egl_pause_during_result", "egl_loss_during_result",
})
_ROTATING_RECEIPT_STATES = frozenset({"pending", "attempted"})
_ROTATING_CRASH_MARKERS = frozenset({
    "application_exit_native_crash", "application_exit_crash", "application_exit_anr",
    "uncaught_java", "mission_observation",
})
_ROTATING_TOP_KEYS = frozenset({
    "schema_version", "consent", "occurred_at", "rotating_install_id", "apk", "runtime",
    "crash", "breadcrumbs", "receipt", "mission",
})
_ROTATING_MISSION_PHASES = frozenset({
    "clear_request_started", "clear_response_received", "clear_response_parsed",
    "result_scene_entered", "reward_presented", "stage_list_returned",
})
_ROTATING_RESPONSE_TRACE = re.compile(r"^[a-f0-9]{16}$")
_ROTATING_CONTEXT_FIELDS = (
    "abi", "processBits", "androidApi", "androidReleaseMajor", "manufacturerClass",
    "modelFamily", "memoryClassMibBucket", "lowRam", "displayRefreshHzBucket",
    "breadcrumbs", "receiptState", "missionPhase", "missionCompleted",
)

_SAFE_TEXT = re.compile(r"^[A-Za-z0-9 _./:@+\-]{1,160}$")
_CORRELATION = re.compile(r"^[A-Za-z0-9._:@\-]{1,64}$")
_HEX_ADDRESS = re.compile(r"^(?:0x)?[0-9A-Fa-f]{1,16}$")
_UTC_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$")
_MARKERS = frozenset(
    {
        "SIGSEGV",
        "SIGABRT",
        "SIGBUS",
        "fatal_signal",
        "fatal_exception",
        "abort_message_present",
        "tombstone_present",
        "application_exit_native_crash",
        "application_exit_crash",
        "process_disappeared_after_action",
    }
)
_TOP_KEYS = frozenset(
    {
        "schema_version",
        "consent",
        "occurred_at",
        "last_scene",
        "last_action",
        "last_endpoint",
        "last_response_correlation_id",
        "mission_ids",
        "monster_ids",
        "card_ids",
        "apk",
        "android",
        "prior_crash_markers",
    }
)
_FORBIDDEN_KEY_PARTS = (
    "token",
    "loginkey",
    "accountkey",
    "password",
    "authorization",
    "cookie",
    "chat",
    "responsebody",
    "requestbody",
    "stacktrace",
    "androidid",
    "serial",
    "imei",
    "idfa",
    "uuid",
    "email",
)


class DiagnosticsError(ValueError):
    """A report is unsafe, malformed, or outside policy."""


class RateLimitError(DiagnosticsError):
    """The ephemeral peer bucket has no remaining capacity."""


@dataclass(frozen=True)
class IngestResult:
    correlation_id: str
    stored: bool
    duplicate: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "accepted": True,
            "correlation_id": self.correlation_id,
            "stored": self.stored,
            "duplicate": self.duplicate,
        }


def _mapping(value: Any, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise DiagnosticsError(f"{field} must be an object")
    return value


def _exact_keys(value: Mapping[str, Any], allowed: set[str] | frozenset[str], field: str) -> None:
    extra = set(value) - set(allowed)
    if extra:
        raise DiagnosticsError(f"{field} contains unsupported fields")


def _scan_forbidden_keys(value: Any) -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            compact = re.sub(r"[^a-z0-9]", "", str(key).lower())
            if any(part in compact for part in _FORBIDDEN_KEY_PARTS):
                raise DiagnosticsError("report contains a forbidden field")
            _scan_forbidden_keys(child)
    elif isinstance(value, list):
        for child in value:
            _scan_forbidden_keys(child)


def _text(value: Any, field: str, maximum: int = 160, *, optional: bool = True) -> str | None:
    if value is None and optional:
        return None
    if not isinstance(value, str) or not value or len(value) > maximum or not _SAFE_TEXT.fullmatch(value):
        raise DiagnosticsError(f"{field} is invalid")
    return value


def _id_list(value: Any, field: str) -> list[int]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > 8:
        raise DiagnosticsError(f"{field} must contain at most 8 IDs")
    result: list[int] = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, int) or not 0 <= item <= 2_147_483_647:
            raise DiagnosticsError(f"{field} contains an invalid ID")
        if item not in result:
            result.append(item)
    return result


def _timestamp(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _UTC_TIMESTAMP.fullmatch(value):
        raise DiagnosticsError(f"{field} must be a UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise DiagnosticsError(f"{field} is invalid") from exc
    now = datetime.now(timezone.utc)
    if abs((now - parsed).total_seconds()) > 31 * 24 * 60 * 60:
        raise DiagnosticsError(f"{field} is outside the accepted window")
    return value


def validate_report(value: Any) -> dict[str, Any]:
    """Return a canonical safe report, or raise ``DiagnosticsError``.

    Validation is an allowlist, not a redaction pass.  Unsafe or unknown input
    is rejected before any database write.
    """

    report = _mapping(value, "report")
    _scan_forbidden_keys(report)
    _exact_keys(report, _TOP_KEYS, "report")
    if report.get("schema_version") != SCHEMA_VERSION:
        raise DiagnosticsError("unsupported schema_version")

    consent = _mapping(report.get("consent"), "consent")
    _exact_keys(consent, {"granted", "policy_version", "granted_at"}, "consent")
    if consent.get("granted") is not True:
        raise DiagnosticsError("explicit crash telemetry consent is required")
    policy_version = _text(consent.get("policy_version"), "consent.policy_version", 64, optional=False)
    granted_at = _timestamp(consent.get("granted_at"), "consent.granted_at")

    endpoint = _text(report.get("last_endpoint"), "last_endpoint", 160)
    if endpoint is not None:
        if not endpoint.startswith("/") or "?" in endpoint or "#" in endpoint or "=" in endpoint or "&" in endpoint:
            raise DiagnosticsError("last_endpoint must be a path without query data")

    response_id = report.get("last_response_correlation_id")
    if response_id is not None and (
        not isinstance(response_id, str) or not _CORRELATION.fullmatch(response_id)
    ):
        raise DiagnosticsError("last_response_correlation_id is invalid")

    apk = _mapping(report.get("apk"), "apk")
    _exact_keys(apk, {"version_name", "version_code", "build_label"}, "apk")
    version_code = apk.get("version_code")
    if isinstance(version_code, bool) or not isinstance(version_code, int) or not 0 <= version_code <= 2_147_483_647:
        raise DiagnosticsError("apk.version_code is invalid")

    android = _mapping(report.get("android"), "android")
    _exact_keys(android, {"sdk_int", "release", "manufacturer", "model", "abi"}, "android")
    sdk_int = android.get("sdk_int")
    if isinstance(sdk_int, bool) or not isinstance(sdk_int, int) or not 14 <= sdk_int <= 100:
        raise DiagnosticsError("android.sdk_int is invalid")

    markers = report.get("prior_crash_markers")
    if not isinstance(markers, Mapping):
        raise DiagnosticsError("prior_crash_markers must be an object")
    _exact_keys(markers, {"markers", "native_signal", "fault_address"}, "prior_crash_markers")
    marker_values = markers.get("markers")
    if not isinstance(marker_values, list) or not 1 <= len(marker_values) <= 8:
        raise DiagnosticsError("prior_crash_markers.markers must contain 1 to 8 markers")
    if any(not isinstance(item, str) or item not in _MARKERS for item in marker_values):
        raise DiagnosticsError("prior_crash_markers contains an unsupported marker")
    marker_values = list(dict.fromkeys(marker_values))
    native_signal = markers.get("native_signal")
    if native_signal is not None and native_signal not in {"SIGSEGV", "SIGABRT", "SIGBUS"}:
        raise DiagnosticsError("prior_crash_markers.native_signal is invalid")
    fault_address = markers.get("fault_address")
    if fault_address is not None and (
        not isinstance(fault_address, str) or not _HEX_ADDRESS.fullmatch(fault_address)
    ):
        raise DiagnosticsError("prior_crash_markers.fault_address is invalid")

    canonical = {
        "schema_version": SCHEMA_VERSION,
        "consent": {
            "granted": True,
            "policy_version": policy_version,
            "granted_at": granted_at,
        },
        "occurred_at": _timestamp(report.get("occurred_at"), "occurred_at"),
        "last_scene": _text(report.get("last_scene"), "last_scene", 96),
        "last_action": _text(report.get("last_action"), "last_action", 96),
        "last_endpoint": endpoint,
        "last_response_correlation_id": response_id,
        "mission_ids": _id_list(report.get("mission_ids"), "mission_ids"),
        "monster_ids": _id_list(report.get("monster_ids"), "monster_ids"),
        "card_ids": _id_list(report.get("card_ids"), "card_ids"),
        "apk": {
            "version_name": _text(apk.get("version_name"), "apk.version_name", 48, optional=False),
            "version_code": version_code,
            "build_label": _text(apk.get("build_label"), "apk.build_label", 64),
        },
        "android": {
            "sdk_int": sdk_int,
            "release": _text(android.get("release"), "android.release", 32, optional=False),
            "manufacturer": _text(android.get("manufacturer"), "android.manufacturer", 48, optional=False),
            "model": _text(android.get("model"), "android.model", 64, optional=False),
            "abi": _text(android.get("abi"), "android.abi", 32, optional=False),
        },
        "prior_crash_markers": {
            "markers": marker_values,
            "native_signal": native_signal,
            "fault_address": fault_address,
        },
    }
    if not canonical["last_scene"] and not canonical["last_action"] and not endpoint:
        raise DiagnosticsError("at least one last scene, action, or endpoint is required")
    return canonical


def _rotating_token(
        value: Any, field: str, *, pattern: re.Pattern = _RELEASE_TOKEN) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise DiagnosticsError(f"{field} is invalid")
    return value


def _rotating_timestamp(value: Any, field: str) -> str:
    """Require milliseconds so a retry key cannot merge same-second crashes."""
    if not isinstance(value, str) or not re.fullmatch(
            r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3,6}Z", value):
        raise DiagnosticsError(f"{field} must be a millisecond UTC timestamp")
    return _timestamp(value, field)


def _rotating_int(value: Any, field: str, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise DiagnosticsError(f"{field} is invalid")
    return value


def _rotating_choice(value: Any, allowed: frozenset[Any], field: str) -> Any:
    try:
        valid = value in allowed
    except TypeError:
        valid = False
    if not valid:
        raise DiagnosticsError(f"{field} is invalid")
    return value


def _rotating_event_fingerprint(report: Mapping[str, Any]) -> str:
    """Derive an opaque signature from coarse event categories only.

    This intentionally excludes rotating identity, fault addresses, stack
    material, endpoint data, and all hardware/context buckets.  It identifies
    a repeated app failure shape rather than a device or a person.
    """
    apk = report["apk"]
    crash = report["crash"]
    receipt = report["receipt"]
    material = {
        "apkVersionCode": apk["version_code"],
        "buildMarker": apk["build_marker"],
        "crashMarker": crash["marker"],
        "breadcrumbs": report["breadcrumbs"],
        "receiptState": receipt["state"],
        "receiptAttempt": receipt["attempt"],
    }
    mission = report.get("mission")
    if isinstance(mission, Mapping):
        material["missionPhase"] = mission["last_phase"]
        material["missionCompleted"] = mission["completed"]
    encoded = json.dumps(material, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()[:ROTATING_EVENT_FINGERPRINT_LENGTH]


def _rotating_dedupe_key(report: Mapping[str, Any]) -> str:
    """Return a one-way retry key without persisting the rotating source ID."""
    encoded = json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def validate_rotating_report(value: Any) -> dict[str, Any]:
    """Validate the strict v2 rotating-pseudonym crash report.

    The client supplies one 22-character app-scoped random pseudonym that
    rotates at most every thirty days and is deleted immediately when the
    ordinary in-app grant or fixed out-of-band tester enrollment is revoked.
    ``consent.granted`` must be true and ``policy_version`` must name exactly
    one of those two reviewed policies. The server hashes the pseudonym only
    inside the bounded retry-key
    calculation and never writes the source value. All device
    context is a finite bucket/enum chosen by the app; raw device strings,
    identifiers, routes, logs, stacks, payloads, account data, and feedback
    text have no place in this schema.
    """
    report = _mapping(value, "report")
    _scan_forbidden_keys(report)
    _exact_keys(report, _ROTATING_TOP_KEYS, "report")
    if report.get("schema_version") != ROTATING_SCHEMA_VERSION:
        raise DiagnosticsError("unsupported schema_version")

    consent = _mapping(report.get("consent"), "consent")
    _exact_keys(consent, {"granted", "policy_version"}, "consent")
    if consent.get("granted") is not True:
        raise DiagnosticsError("an allowlisted crash telemetry consent grant is required")

    rotating_install_id = report.get("rotating_install_id")
    if not isinstance(rotating_install_id, str) or not _ROTATING_INSTALL_ID.fullmatch(rotating_install_id):
        raise DiagnosticsError("rotating_install_id is invalid")

    apk = _mapping(report.get("apk"), "apk")
    _exact_keys(apk, {"version_code", "version_name", "build_marker"}, "apk")
    runtime = _mapping(report.get("runtime"), "runtime")
    _exact_keys(runtime, {
        "abi", "process_bits", "android_api", "android_release_major", "manufacturer_class",
        "model_family", "memory_class_mib_bucket", "low_ram", "display_refresh_hz_bucket",
    }, "runtime")
    crash = _mapping(report.get("crash"), "crash")
    _exact_keys(crash, {"marker"}, "crash")
    breadcrumbs = report.get("breadcrumbs")
    if not isinstance(breadcrumbs, list) or len(breadcrumbs) > ROTATING_MAX_BREADCRUMBS:
        raise DiagnosticsError("breadcrumbs must contain at most 12 entries")
    if any(not isinstance(item, str) or item not in _ROTATING_BREADCRUMBS for item in breadcrumbs):
        raise DiagnosticsError("breadcrumbs contains an unsupported value")
    receipt = _mapping(report.get("receipt"), "receipt")
    _exact_keys(receipt, {"state", "attempt"}, "receipt")
    receipt_state = _rotating_choice(receipt.get("state"), _ROTATING_RECEIPT_STATES, "receipt.state")
    receipt_attempt = _rotating_int(receipt.get("attempt"), "receipt.attempt", minimum=0, maximum=3)
    if (receipt_state == "pending" and receipt_attempt != 0) or (
            receipt_state == "attempted" and receipt_attempt == 0):
        raise DiagnosticsError("receipt state and attempt are inconsistent")

    mission_value = report.get("mission")
    mission = None
    if mission_value is not None:
        mission_input = _mapping(mission_value, "mission")
        _exact_keys(
            mission_input,
            {"last_phase", "completed", "response_trace"},
            "mission",
        )
        if set(mission_input) != {"last_phase", "completed", "response_trace"}:
            raise DiagnosticsError("mission is incomplete")
        last_phase = _rotating_choice(
            mission_input.get("last_phase"),
            _ROTATING_MISSION_PHASES,
            "mission.last_phase",
        )
        completed = mission_input.get("completed")
        if not isinstance(completed, bool):
            raise DiagnosticsError("mission.completed is invalid")
        if completed != (last_phase == "stage_list_returned"):
            raise DiagnosticsError("mission.completed is inconsistent")
        response_trace = mission_input.get("response_trace")
        if (not isinstance(response_trace, str)
                or not _ROTATING_RESPONSE_TRACE.fullmatch(response_trace)):
            raise DiagnosticsError("mission.response_trace is invalid")
        mission = {
            "last_phase": last_phase,
            "completed": completed,
            "response_trace": response_trace,
        }
    crash_marker = _rotating_choice(
        crash.get("marker"), _ROTATING_CRASH_MARKERS, "crash.marker")
    if crash_marker == "mission_observation" and mission is None:
        raise DiagnosticsError("mission observation requires mission")

    canonical = {
        "schema_version": ROTATING_SCHEMA_VERSION,
        "consent": {
            "granted": True,
            "policy_version": _rotating_choice(
                consent.get("policy_version"),
                _ROTATING_CONSENT_POLICY_VERSIONS,
                "consent.policy_version",
            ),
        },
        "occurred_at": _rotating_timestamp(report.get("occurred_at"), "occurred_at"),
        "rotating_install_id": rotating_install_id,
        "apk": {
            "version_code": _rotating_int(apk.get("version_code"), "apk.version_code", minimum=0, maximum=2_147_483_647),
            "version_name": _rotating_token(
                apk.get("version_name"), "apk.version_name",
                pattern=_VERSION_NAME_TOKEN),
            "build_marker": _rotating_token(apk.get("build_marker"), "apk.build_marker"),
        },
        "runtime": {
            "abi": _rotating_choice(runtime.get("abi"), _ROTATING_ABIS, "runtime.abi"),
            "process_bits": _rotating_int(runtime.get("process_bits"), "runtime.process_bits", minimum=32, maximum=64),
            "android_api": _rotating_int(runtime.get("android_api"), "runtime.android_api", minimum=14, maximum=100),
            "android_release_major": _rotating_int(runtime.get("android_release_major"), "runtime.android_release_major", minimum=1, maximum=100),
            "manufacturer_class": _rotating_choice(runtime.get("manufacturer_class"), _ROTATING_MANUFACTURER_CLASSES, "runtime.manufacturer_class"),
            "model_family": _rotating_choice(runtime.get("model_family"), _ROTATING_MODEL_FAMILIES, "runtime.model_family"),
            "memory_class_mib_bucket": _rotating_choice(runtime.get("memory_class_mib_bucket"), _ROTATING_MEMORY_BUCKETS, "runtime.memory_class_mib_bucket"),
            "low_ram": runtime.get("low_ram"),
            "display_refresh_hz_bucket": _rotating_choice(runtime.get("display_refresh_hz_bucket"), _ROTATING_REFRESH_BUCKETS, "runtime.display_refresh_hz_bucket"),
        },
        "crash": {
            "marker": crash_marker,
        },
        "breadcrumbs": list(breadcrumbs),
        "receipt": {"state": receipt_state, "attempt": receipt_attempt},
    }
    if mission is not None:
        canonical["mission"] = mission
    if not isinstance(canonical["runtime"]["low_ram"], bool):
        raise DiagnosticsError("runtime.low_ram is invalid")
    if canonical["runtime"]["process_bits"] not in {32, 64}:
        raise DiagnosticsError("runtime.process_bits is invalid")
    return canonical


@dataclass(frozen=True)
class RotatingIngestResult:
    """A deliberately non-correlating acknowledgement for v2 callers."""

    stored: bool
    duplicate: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "accepted": True,
            "stored": self.stored,
            "duplicate": self.duplicate,
            "schema_version": ROTATING_SCHEMA_VERSION,
        }


class GlobalRateLimiter:
    """Bound v2 intake without keeping a peer/IP/account keyed map."""

    def __init__(
        self,
        rate: float = ROTATING_GLOBAL_RATE_PER_SECOND,
        burst: float = ROTATING_GLOBAL_RATE_BURST,
        clock=time.monotonic,
    ):
        self.rate = max(0.01, float(rate))
        self.burst = max(1.0, float(burst))
        self.clock = clock
        self._tokens = self.burst
        self._previous = self.clock()
        self._lock = threading.Lock()

    def admit(self) -> None:
        now = self.clock()
        with self._lock:
            self._tokens = min(self.burst, self._tokens + max(0.0, now - self._previous) * self.rate)
            self._previous = now
            if self._tokens < 1.0:
                raise RateLimitError("rate limited")
            self._tokens -= 1.0


class PeerRateLimiter:
    """Ephemeral token buckets keyed by socket peer; addresses are never stored."""

    def __init__(self, rate: float = RATE_PER_SECOND, burst: float = RATE_BURST, clock=time.monotonic):
        self.rate = rate
        self.burst = burst
        self.clock = clock
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def admit(self, peer: str) -> None:
        try:
            key = str(ipaddress.ip_address(peer))
        except ValueError as exc:
            raise RateLimitError("invalid peer") from exc
        now = self.clock()
        with self._lock:
            tokens, previous = self._buckets.get(key, (self.burst, now))
            tokens = min(self.burst, tokens + max(0.0, now - previous) * self.rate)
            if tokens < 1.0:
                raise RateLimitError("rate limited")
            self._buckets[key] = (tokens - 1.0, now)
            if len(self._buckets) > 4096:
                cutoff = now - 3600.0
                self._buckets = {k: v for k, v in self._buckets.items() if v[1] >= cutoff}


class DiagnosticsStore:
    """SQLite-backed report store with dedupe and bounded retention."""

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        max_records: int = MAX_RECORDS,
        retention_seconds: int = RETENTION_SECONDS,
        dedupe_seconds: int = DEDUPE_SECONDS,
        max_db_bytes: int = MAX_DB_BYTES,
        clock=time.time,
    ):
        self.path = Path(path)
        if self.path.exists() and self.path.is_symlink():
            raise DiagnosticsError("database path must not be a symlink")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.parent.is_symlink():
            raise DiagnosticsError("database directory must not be a symlink")
        self.max_records = max(1, min(int(max_records), 100_000))
        self.retention_seconds = max(3600, min(int(retention_seconds), 90 * 24 * 60 * 60))
        self.dedupe_seconds = max(60, min(int(dedupe_seconds), self.retention_seconds))
        self.max_db_bytes = max(1024 * 1024, min(int(max_db_bytes), 256 * 1024 * 1024))
        self.clock = clock
        self._lock = threading.Lock()
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=5.0)
        # Writes are serialized in-process, so DELETE journaling avoids a WAL
        # sidecar growing outside the configured database-byte budget.
        connection.execute("PRAGMA journal_mode=DELETE")
        connection.execute("PRAGMA synchronous=FULL")
        connection.execute("PRAGMA busy_timeout=5000")
        return connection

    def _initialize(self) -> None:
        with closing(self._connect()) as db, db:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS client_crash_reports (
                    id INTEGER PRIMARY KEY,
                    correlation_id TEXT NOT NULL UNIQUE,
                    fingerprint TEXT NOT NULL,
                    received_at INTEGER NOT NULL,
                    occurred_at TEXT NOT NULL,
                    apk_build TEXT,
                    last_endpoint TEXT,
                    payload_json TEXT NOT NULL
                )
                """
            )
            db.execute(
                "CREATE INDEX IF NOT EXISTS idx_client_crash_fingerprint "
                "ON client_crash_reports(fingerprint, received_at)"
            )
            db.execute(
                "CREATE INDEX IF NOT EXISTS idx_client_crash_received "
                "ON client_crash_reports(received_at)"
            )

    @staticmethod
    def _encoded(report: Mapping[str, Any]) -> bytes:
        return json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")

    def _prune(self, db: sqlite3.Connection, now: int) -> None:
        db.execute("DELETE FROM client_crash_reports WHERE received_at < ?", (now - self.retention_seconds,))
        db.execute(
            "DELETE FROM client_crash_reports WHERE id IN ("
            "SELECT id FROM client_crash_reports ORDER BY received_at DESC, id DESC LIMIT -1 OFFSET ?)",
            (self.max_records,),
        )

    def ingest(self, value: Any) -> IngestResult:
        report = validate_report(value)
        encoded = self._encoded(report)
        fingerprint = hashlib.sha256(encoded).hexdigest()
        now = int(self.clock())
        correlation_id = uuid.uuid4().hex[:20]
        with self._lock, closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            self._prune(db, now)
            duplicate = db.execute(
                "SELECT correlation_id FROM client_crash_reports "
                "WHERE fingerprint = ? AND received_at >= ? ORDER BY received_at DESC LIMIT 1",
                (fingerprint, now - self.dedupe_seconds),
            ).fetchone()
            if duplicate:
                db.commit()
                return IngestResult(str(duplicate[0]), stored=False, duplicate=True)

            page_count = int(db.execute("PRAGMA page_count").fetchone()[0])
            page_size = int(db.execute("PRAGMA page_size").fetchone()[0])
            if page_count * page_size + len(encoded) > self.max_db_bytes:
                db.rollback()
                raise DiagnosticsError("diagnostics storage cap reached")

            db.execute(
                "INSERT INTO client_crash_reports "
                "(correlation_id, fingerprint, received_at, occurred_at, apk_build, last_endpoint, payload_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    correlation_id,
                    fingerprint,
                    now,
                    report["occurred_at"],
                    report["apk"].get("build_label"),
                    report.get("last_endpoint"),
                    encoded.decode("ascii"),
                ),
            )
            self._prune(db, now)
            db.commit()
        return IngestResult(correlation_id, stored=True, duplicate=False)

    def count(self) -> int:
        with closing(self._connect()) as db:
            return int(db.execute("SELECT COUNT(*) FROM client_crash_reports").fetchone()[0])

    def aggregate_crash_cohorts(self) -> dict[str, Any]:
        """Return a bounded, k-anonymous crash projection for private ops reads.

        The persisted report payload contains deliberately minimized support
        context, but even that context must not be exposed through an operator
        dashboard.  This projection keeps only an APK *version code*, one of
        the fixed crash-marker enums, and a count.  Every visible bucket has at
        least ``AGGREGATE_MIN_COHORT_SIZE`` reports; endpoint, scene, action,
        device, correlation, fault-address, and all identifier-shaped fields
        remain inside the database.

        This function is observational: it never prunes, migrates, or writes
        the diagnostics database.  A larger-than-scan window is called out as
        bounded coverage instead of being presented as a complete census.
        """
        now = int(self.clock())
        window_seconds = min(self.retention_seconds, AGGREGATE_WINDOW_SECONDS)
        cutoff = now - window_seconds
        scan_limit = max(1, min(self.max_records, AGGREGATE_MAX_SCAN))
        with self._lock, closing(self._connect()) as db:
            total_rows = int(db.execute(
                "SELECT COUNT(*) FROM client_crash_reports WHERE received_at >= ?",
                (cutoff,),
            ).fetchone()[0])
            raw_rows = db.execute(
                "SELECT payload_json FROM client_crash_reports "
                "WHERE received_at >= ? ORDER BY received_at DESC, id DESC LIMIT ?",
                (cutoff, scan_limit),
            ).fetchall()

        counts: dict[tuple[int, str], int] = {}
        invalid_rows = False
        for (encoded,) in raw_rows:
            try:
                payload = json.loads(encoded)
                apk = payload.get("apk") if isinstance(payload, Mapping) else None
                version_code = apk.get("version_code") if isinstance(apk, Mapping) else None
                markers_root = (payload.get("prior_crash_markers")
                                if isinstance(payload, Mapping) else None)
                markers = markers_root.get("markers") if isinstance(markers_root, Mapping) else None
                if (isinstance(version_code, bool) or not isinstance(version_code, int)
                        or not 0 <= version_code <= 2_147_483_647
                        or not isinstance(markers, list)):
                    raise ValueError("invalid stored aggregate shape")
            except (TypeError, ValueError, json.JSONDecodeError):
                invalid_rows = True
                continue
            seen_markers: set[str] = set()
            for marker in markers:
                if not isinstance(marker, str) or marker in seen_markers:
                    invalid_rows = True
                    continue
                seen_markers.add(marker)
                if marker in _MARKERS:
                    key = (version_code, marker)
                    counts[key] = counts.get(key, 0) + 1
                else:
                    invalid_rows = True

        eligible = [
            (version_code, marker, count)
            for (version_code, marker), count in counts.items()
            if count >= AGGREGATE_MIN_COHORT_SIZE
        ]
        eligible.sort(key=lambda row: (-row[2], row[0], row[1]))
        visible = eligible[:AGGREGATE_MAX_COHORTS]
        scan_truncated = total_rows > len(raw_rows)
        suppression_applied = bool(len(eligible) > len(visible) or len(counts) > len(eligible))
        if not raw_rows:
            status = "no_reports"
        elif visible:
            status = "available"
        else:
            status = "below_suppression_threshold"

        def utc(epoch: int) -> str:
            return datetime.fromtimestamp(epoch, timezone.utc).isoformat(
                timespec="seconds").replace("+00:00", "Z")

        return {
            "status": status,
            "source": "explicit_consent_client_diagnostics",
            "reportingWindow": {
                "startUtc": utc(cutoff),
                "endUtc": utc(now),
                "durationSeconds": window_seconds,
                "coverage": (
                    "latest_bounded_reports_in_window" if scan_truncated
                    else "all_retained_reports_in_window"
                ),
                "scanTruncated": scan_truncated,
            },
            "retention": {
                "maximumSeconds": self.retention_seconds,
                "storageCapRecords": self.max_records,
            },
            "suppression": {
                "minimumCohortSize": AGGREGATE_MIN_COHORT_SIZE,
                "applied": suppression_applied,
                "meaning": "cohorts below the minimum are omitted without their counts",
            },
            "cohorts": [
                {
                    "apkVersionCode": version_code,
                    "crashMarker": marker,
                    "reportsWithMarker": count,
                }
                for version_code, marker, count in visible
            ],
            "invalidStoredRowsOmitted": invalid_rows,
            # Retain the older coarse contract fields for callers that only
            # need an explicit privacy assertion.
            "rawCrashReports": False,
            "deviceOrIpData": False,
            "privacy": {
                "rawReports": False,
                "endpoints": False,
                "scenesOrActions": False,
                "deviceData": False,
                "correlationIds": False,
                "faultAddresses": False,
            },
        }


class RotatingDiagnosticsStore:
    """Append-only v2 storage with bounded retry keys and coarse aggregates.

    Event rows never contain a request body, raw rotating ID, peer, account,
    route, stack, fault address, or free-text diagnostic.  The separate
    ``rotating_client_crash_dedupe`` table retains only an opaque SHA-256 retry
    key and is pruned independently from retained aggregate event rows.
    """

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        max_records: int = ROTATING_MAX_RECORDS,
        retention_seconds: int = ROTATING_RETENTION_SECONDS,
        dedupe_seconds: int = ROTATING_DEDUPE_SECONDS,
        max_db_bytes: int = ROTATING_MAX_DB_BYTES,
        clock=time.time,
    ):
        self.path = Path(path)
        if self.path.exists() and self.path.is_symlink():
            raise DiagnosticsError("database path must not be a symlink")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.parent.is_symlink():
            raise DiagnosticsError("database directory must not be a symlink")
        self.max_records = max(1, min(int(max_records), 100_000))
        self.retention_seconds = max(3600, min(int(retention_seconds), 90 * 24 * 60 * 60))
        self.dedupe_seconds = max(60, min(int(dedupe_seconds), self.retention_seconds))
        self.max_db_bytes = max(1024 * 1024, min(int(max_db_bytes), 256 * 1024 * 1024))
        self.clock = clock
        self._lock = threading.Lock()
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=5.0)
        connection.execute("PRAGMA journal_mode=DELETE")
        connection.execute("PRAGMA synchronous=FULL")
        connection.execute("PRAGMA busy_timeout=5000")
        return connection

    def _initialize(self) -> None:
        with closing(self._connect()) as db, db:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS rotating_client_crash_events (
                    id INTEGER PRIMARY KEY,
                    received_at INTEGER NOT NULL,
                    occurred_at TEXT NOT NULL,
                    apk_version_code INTEGER NOT NULL,
                    apk_version_name TEXT NOT NULL,
                    build_marker TEXT NOT NULL,
                    crash_marker TEXT NOT NULL,
                    event_fingerprint TEXT NOT NULL,
                    abi TEXT NOT NULL,
                    process_bits INTEGER NOT NULL,
                    android_api INTEGER NOT NULL,
                    android_release_major INTEGER NOT NULL,
                    manufacturer_class TEXT NOT NULL,
                    model_family TEXT NOT NULL,
                    memory_class_mib_bucket INTEGER NOT NULL,
                    low_ram INTEGER NOT NULL,
                    display_refresh_hz_bucket INTEGER NOT NULL,
                    breadcrumbs_json TEXT NOT NULL,
                    receipt_state TEXT NOT NULL,
                    receipt_attempt INTEGER NOT NULL,
                    mission_phase TEXT NOT NULL DEFAULT '',
                    mission_completed INTEGER NOT NULL DEFAULT 0,
                    mission_trace_hash TEXT NOT NULL DEFAULT ''
                )
                """
            )
            columns = {
                str(row[1]) for row in db.execute(
                    "PRAGMA table_info(rotating_client_crash_events)").fetchall()
            }
            for name, declaration in (
                ("mission_phase", "TEXT NOT NULL DEFAULT ''"),
                ("mission_completed", "INTEGER NOT NULL DEFAULT 0"),
                ("mission_trace_hash", "TEXT NOT NULL DEFAULT ''"),
            ):
                if name not in columns:
                    db.execute(
                        "ALTER TABLE rotating_client_crash_events ADD COLUMN "
                        + name + " " + declaration)
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS rotating_client_crash_dedupe (
                    dedupe_key TEXT PRIMARY KEY,
                    seen_at INTEGER NOT NULL
                )
                """
            )
            db.execute(
                "CREATE INDEX IF NOT EXISTS idx_rotating_crash_received "
                "ON rotating_client_crash_events(received_at)"
            )
            db.execute(
                "CREATE INDEX IF NOT EXISTS idx_rotating_crash_cohort "
                "ON rotating_client_crash_events(apk_version_code, crash_marker, event_fingerprint, received_at)"
            )
            db.execute(
                "CREATE INDEX IF NOT EXISTS idx_rotating_crash_dedupe_seen "
                "ON rotating_client_crash_dedupe(seen_at)"
            )

    def _prune(self, db: sqlite3.Connection, now: int) -> None:
        db.execute(
            "DELETE FROM rotating_client_crash_events WHERE received_at < ?",
            (now - self.retention_seconds,),
        )
        db.execute(
            "DELETE FROM rotating_client_crash_dedupe WHERE seen_at < ?",
            (now - self.dedupe_seconds,),
        )
        db.execute(
            "DELETE FROM rotating_client_crash_events WHERE id IN ("
            "SELECT id FROM rotating_client_crash_events "
            "ORDER BY received_at DESC, id DESC LIMIT -1 OFFSET ?)",
            (self.max_records,),
        )

    @staticmethod
    def _event_values(report: Mapping[str, Any], received_at: int) -> tuple[Any, ...]:
        apk = report["apk"]
        runtime = report["runtime"]
        crash = report["crash"]
        receipt = report["receipt"]
        mission = report.get("mission") if isinstance(report.get("mission"), Mapping) else {}
        response_trace = str(mission.get("response_trace") or "")
        trace_hash = (
            hashlib.sha256(response_trace.encode("ascii")).hexdigest()[:16]
            if response_trace else ""
        )
        breadcrumbs = json.dumps(report["breadcrumbs"], separators=(",", ":"), ensure_ascii=True)
        return (
            received_at,
            report["occurred_at"],
            apk["version_code"],
            apk["version_name"],
            apk["build_marker"],
            crash["marker"],
            _rotating_event_fingerprint(report),
            runtime["abi"],
            runtime["process_bits"],
            runtime["android_api"],
            runtime["android_release_major"],
            runtime["manufacturer_class"],
            runtime["model_family"],
            runtime["memory_class_mib_bucket"],
            1 if runtime["low_ram"] else 0,
            runtime["display_refresh_hz_bucket"],
            breadcrumbs,
            receipt["state"],
            receipt["attempt"],
            str(mission.get("last_phase") or ""),
            1 if mission.get("completed") is True else 0,
            trace_hash,
        )

    def ingest(self, value: Any) -> RotatingIngestResult:
        report = validate_rotating_report(value)
        dedupe_key = _rotating_dedupe_key(report)
        now = int(self.clock())
        values = self._event_values(report, now)
        with self._lock, closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            self._prune(db, now)
            duplicate = db.execute(
                "SELECT 1 FROM rotating_client_crash_dedupe WHERE dedupe_key = ?",
                (dedupe_key,),
            ).fetchone()
            if duplicate:
                db.commit()
                return RotatingIngestResult(stored=False, duplicate=True)

            page_count = int(db.execute("PRAGMA page_count").fetchone()[0])
            page_size = int(db.execute("PRAGMA page_size").fetchone()[0])
            # This is intentionally conservative: no incoming body is stored,
            # but a bounded estimate still prevents an unplanned file expansion.
            if page_count * page_size + 1024 > self.max_db_bytes:
                db.rollback()
                raise DiagnosticsError("diagnostics storage cap reached")
            db.execute(
                "INSERT INTO rotating_client_crash_dedupe(dedupe_key, seen_at) VALUES (?, ?)",
                (dedupe_key, now),
            )
            db.execute(
                """
                INSERT INTO rotating_client_crash_events(
                    received_at, occurred_at, apk_version_code, apk_version_name, build_marker,
                    crash_marker, event_fingerprint, abi, process_bits, android_api,
                    android_release_major, manufacturer_class, model_family,
                    memory_class_mib_bucket, low_ram, display_refresh_hz_bucket,
                    breadcrumbs_json, receipt_state, receipt_attempt,
                    mission_phase, mission_completed, mission_trace_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                values,
            )
            self._prune(db, now)
            db.commit()
        return RotatingIngestResult(stored=True, duplicate=False)

    def count(self) -> int:
        with closing(self._connect()) as db:
            return int(db.execute("SELECT COUNT(*) FROM rotating_client_crash_events").fetchone()[0])

    @staticmethod
    def _valid_event_row(row: sqlite3.Row) -> dict[str, Any] | None:
        try:
            apk_version_code = _rotating_int(row["apk_version_code"], "stored.apk_version_code", minimum=0, maximum=2_147_483_647)
            crash_marker = _rotating_choice(row["crash_marker"], _ROTATING_CRASH_MARKERS, "stored.crash_marker")
            event_fingerprint = row["event_fingerprint"]
            if not isinstance(event_fingerprint, str) or not _EVENT_FINGERPRINT.fullmatch(event_fingerprint):
                raise DiagnosticsError("stored.event_fingerprint is invalid")
            abi = _rotating_choice(row["abi"], _ROTATING_ABIS, "stored.abi")
            process_bits = _rotating_int(row["process_bits"], "stored.process_bits", minimum=32, maximum=64)
            if process_bits not in {32, 64}:
                raise DiagnosticsError("stored.process_bits is invalid")
            android_api = _rotating_int(row["android_api"], "stored.android_api", minimum=14, maximum=100)
            android_release_major = _rotating_int(row["android_release_major"], "stored.android_release_major", minimum=1, maximum=100)
            manufacturer_class = _rotating_choice(row["manufacturer_class"], _ROTATING_MANUFACTURER_CLASSES, "stored.manufacturer_class")
            model_family = _rotating_choice(row["model_family"], _ROTATING_MODEL_FAMILIES, "stored.model_family")
            memory_bucket = _rotating_choice(row["memory_class_mib_bucket"], _ROTATING_MEMORY_BUCKETS, "stored.memory_class_mib_bucket")
            low_ram_raw = row["low_ram"]
            if low_ram_raw not in {0, 1}:
                raise DiagnosticsError("stored.low_ram is invalid")
            refresh_bucket = _rotating_choice(row["display_refresh_hz_bucket"], _ROTATING_REFRESH_BUCKETS, "stored.display_refresh_hz_bucket")
            receipt_state = _rotating_choice(row["receipt_state"], _ROTATING_RECEIPT_STATES, "stored.receipt_state")
            receipt_attempt = _rotating_int(row["receipt_attempt"], "stored.receipt_attempt", minimum=0, maximum=3)
            if (receipt_state == "pending" and receipt_attempt != 0) or (
                    receipt_state == "attempted" and receipt_attempt == 0):
                raise DiagnosticsError("stored.receipt is inconsistent")
            breadcrumbs = json.loads(row["breadcrumbs_json"])
            if (not isinstance(breadcrumbs, list) or len(breadcrumbs) > ROTATING_MAX_BREADCRUMBS
                    or any(not isinstance(item, str) or item not in _ROTATING_BREADCRUMBS for item in breadcrumbs)):
                raise DiagnosticsError("stored.breadcrumbs is invalid")
            mission_phase = str(row["mission_phase"] or "")
            if mission_phase and mission_phase not in _ROTATING_MISSION_PHASES:
                raise DiagnosticsError("stored.mission_phase is invalid")
            mission_completed_raw = row["mission_completed"]
            if mission_completed_raw not in {0, 1}:
                raise DiagnosticsError("stored.mission_completed is invalid")
            if mission_phase and bool(mission_completed_raw) != (
                    mission_phase == "stage_list_returned"):
                raise DiagnosticsError("stored mission completion is inconsistent")
            mission_trace_hash = str(row["mission_trace_hash"] or "")
            if bool(mission_phase) != bool(
                    mission_trace_hash and _EVENT_FINGERPRINT.fullmatch(mission_trace_hash)):
                raise DiagnosticsError("stored mission trace hash is invalid")
        except (DiagnosticsError, TypeError, ValueError, json.JSONDecodeError):
            return None
        return {
            "apkVersionCode": apk_version_code,
            "crashMarker": crash_marker,
            "eventFingerprint": event_fingerprint,
            "context": {
                "abi": abi,
                "processBits": process_bits,
                "androidApi": android_api,
                "androidReleaseMajor": android_release_major,
                "manufacturerClass": manufacturer_class,
                "modelFamily": model_family,
                "memoryClassMibBucket": memory_bucket,
                "lowRam": bool(low_ram_raw),
                "displayRefreshHzBucket": refresh_bucket,
                "breadcrumbs": breadcrumbs,
                "receiptState": receipt_state,
                "missionPhase": mission_phase,
                "missionCompleted": bool(mission_completed_raw),
            },
        }

    def aggregate_crash_cohorts(self) -> dict[str, Any]:
        """Return only k-suppressed v2 cohorts and k-suppressed context buckets."""
        now = int(self.clock())
        window_seconds = min(self.retention_seconds, ROTATING_AGGREGATE_WINDOW_SECONDS)
        cutoff = now - window_seconds
        scan_limit = max(1, min(self.max_records, ROTATING_AGGREGATE_MAX_SCAN))
        with self._lock, closing(self._connect()) as db:
            db.row_factory = sqlite3.Row
            total_rows = int(db.execute(
                "SELECT COUNT(*) FROM rotating_client_crash_events WHERE received_at >= ?", (cutoff,)
            ).fetchone()[0])
            raw_rows = db.execute(
                """
                SELECT apk_version_code, crash_marker, event_fingerprint, abi, process_bits,
                       android_api, android_release_major, manufacturer_class, model_family,
                       memory_class_mib_bucket, low_ram, display_refresh_hz_bucket,
                       breadcrumbs_json, receipt_state, receipt_attempt
                       , mission_phase, mission_completed, mission_trace_hash
                FROM rotating_client_crash_events
                WHERE received_at >= ?
                ORDER BY received_at DESC, id DESC
                LIMIT ?
                """,
                (cutoff, scan_limit),
            ).fetchall()

        cohort_counts: dict[tuple[int, str, str], int] = {}
        context_counts: dict[tuple[int, str, str], dict[str, dict[Any, int]]] = {}
        mission_counts: dict[tuple[int, str, bool], int] = {}
        invalid_rows = False
        for raw_row in raw_rows:
            row = self._valid_event_row(raw_row)
            if row is None:
                invalid_rows = True
                continue
            key = (row["apkVersionCode"], row["crashMarker"], row["eventFingerprint"])
            cohort_counts[key] = cohort_counts.get(key, 0) + 1
            by_field = context_counts.setdefault(key, {field: {} for field in _ROTATING_CONTEXT_FIELDS})
            context = row["context"]
            if context["missionPhase"]:
                mission_key = (
                    row["apkVersionCode"], context["missionPhase"],
                    bool(context["missionCompleted"]),
                )
                mission_counts[mission_key] = mission_counts.get(mission_key, 0) + 1
            for field in _ROTATING_CONTEXT_FIELDS:
                if field in ("missionPhase", "missionCompleted") and not context["missionPhase"]:
                    continue
                values = context["breadcrumbs"] if field == "breadcrumbs" else [context[field]]
                for item in values:
                    counts = by_field[field]
                    counts[item] = counts.get(item, 0) + 1

        eligible = [
            (apk_version, marker, fingerprint, count)
            for (apk_version, marker, fingerprint), count in cohort_counts.items()
            if count >= ROTATING_AGGREGATE_MIN_COHORT_SIZE
        ]
        eligible.sort(key=lambda row: (-row[3], row[0], row[1], row[2]))
        visible = eligible[:ROTATING_AGGREGATE_MAX_COHORTS]
        context_suppressed = False
        cohorts = []
        for apk_version, marker, fingerprint, count in visible:
            key = (apk_version, marker, fingerprint)
            coarse_context: dict[str, list[dict[str, Any]]] = {}
            for field, values in context_counts.get(key, {}).items():
                visible_values = [
                    {"value": value, "reports": reports}
                    for value, reports in values.items()
                    if reports >= ROTATING_AGGREGATE_MIN_COHORT_SIZE
                ]
                if len(visible_values) < len(values):
                    context_suppressed = True
                if visible_values:
                    visible_values.sort(key=lambda row: (-row["reports"], str(row["value"])))
                    coarse_context[field] = visible_values[:8]
            cohorts.append({
                "apkVersionCode": apk_version,
                "crashMarker": marker,
                "eventFingerprint": fingerprint,
                "reportsWithMarker": count,
                "coarseContext": coarse_context,
            })

        mission_rows = [
            {
                "apkVersionCode": apk_version,
                "lastPhase": phase,
                "completed": completed,
                "reports": count,
            }
            for (apk_version, phase, completed), count in mission_counts.items()
            if count >= ROTATING_AGGREGATE_MIN_COHORT_SIZE
        ]
        mission_rows.sort(key=lambda row: (
            row["apkVersionCode"],
            list((
                "clear_request_started", "clear_response_received",
                "clear_response_parsed", "result_scene_entered",
                "reward_presented", "stage_list_returned",
            )).index(row["lastPhase"]),
        ))
        mission_suppressed = len(mission_rows) < len(mission_counts)

        scan_truncated = total_rows > len(raw_rows)
        suppression_applied = bool(
            len(cohort_counts) > len(eligible) or len(eligible) > len(visible)
            or context_suppressed or mission_suppressed
        )
        if not raw_rows:
            status = "no_reports"
        elif cohorts:
            status = "available"
        else:
            status = "below_suppression_threshold"

        def utc(epoch: int) -> str:
            return datetime.fromtimestamp(epoch, timezone.utc).isoformat(
                timespec="seconds").replace("+00:00", "Z")

        return {
            "status": status,
            # Reports may originate from ordinary in-app consent or the one
            # reviewed internal-tester enrollment policy. Keep the aggregate
            # truthful without exposing policy-level counts that could single
            # out a small tester cohort.
            "source": "reviewed_consent_rotating_pseudonym_diagnostics",
            "reportingWindow": {
                "startUtc": utc(cutoff),
                "endUtc": utc(now),
                "durationSeconds": window_seconds,
                "coverage": (
                    "latest_bounded_reports_in_window" if scan_truncated
                    else "all_retained_reports_in_window"
                ),
                "scanTruncated": scan_truncated,
            },
            "retention": {
                "maximumSeconds": self.retention_seconds,
                "storageCapRecords": self.max_records,
                "dedupeSeconds": self.dedupe_seconds,
            },
            "suppression": {
                "minimumCohortSize": ROTATING_AGGREGATE_MIN_COHORT_SIZE,
                "applied": suppression_applied,
                "meaning": "cohorts and every context bucket below the minimum are omitted",
            },
            "cohorts": cohorts,
            "missionFunnel": {
                "status": (
                    "available" if mission_rows
                    else "below_suppression_threshold" if mission_counts
                    else "no_reports"
                ),
                "rows": mission_rows,
                "responseTraces": False,
                "rotatingReportIds": False,
            },
            "invalidStoredRowsOmitted": invalid_rows,
            "rawCrashReports": False,
            "deviceOrIpData": False,
            "privacy": {
                "rawReports": False,
                "rawRotatingInstallId": False,
                "dedupeKeyOnlyForBoundedWindow": True,
                "hardwareIdentifiers": False,
                "endpoints": False,
                "scenesOrActions": False,
                "correlationIds": False,
                "faultAddresses": False,
                "stackOrLogData": False,
                "modelFamiliesOnlyKAnonymous": True,
            },
        }


class _BoundedServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, *args: Any, max_concurrent: int = MAX_CONCURRENT, **kwargs: Any):
        self._slots = threading.BoundedSemaphore(max_concurrent)
        super().__init__(*args, **kwargs)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._slots.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def make_handler(store: DiagnosticsStore, limiter: PeerRateLimiter | None = None):
    limiter = limiter or PeerRateLimiter()

    class Handler(BaseHTTPRequestHandler):
        server_version = "SpiritStonesDiagnostics/1"
        sys_version = ""

        def log_message(self, _format: str, *args: Any) -> None:
            return

        def _json(self, status: int, body: Mapping[str, Any]) -> None:
            encoded = json.dumps(body, separators=(",", ":"), ensure_ascii=True).encode("ascii")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(encoded)

        def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler contract
            if self.path != INGEST_PATH:
                self._json(404, {"accepted": False})
                return
            try:
                limiter.admit(self.client_address[0])
                if self.headers.get("Transfer-Encoding") is not None:
                    raise DiagnosticsError("transfer encoding is not accepted")
                if self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
                    raise DiagnosticsError("content type must be application/json")
                content_lengths = self.headers.get_all("Content-Length", [])
                if len(content_lengths) != 1:
                    raise DiagnosticsError("exactly one content length is required")
                raw_length = content_lengths[0]
                if not raw_length.isdigit():
                    raise DiagnosticsError("a valid content length is required")
                length = int(raw_length)
                if not 1 <= length <= MAX_BODY_BYTES:
                    raise DiagnosticsError("request body size is invalid")
                self.connection.settimeout(5.0)
                raw = self.rfile.read(length)
                if len(raw) != length:
                    raise DiagnosticsError("request body is incomplete")
                value = json.loads(raw.decode("utf-8"))
                result = store.ingest(value)
                self._json(202, result.as_dict())
            except RateLimitError:
                self._json(429, {"accepted": False})
            except (DiagnosticsError, UnicodeDecodeError, json.JSONDecodeError, TimeoutError, OSError):
                self._json(400, {"accepted": False})

    return Handler


def create_server(
    store: DiagnosticsStore,
    host: str = "127.0.0.1",
    port: int = 18444,
    *,
    certfile: str | None = None,
    keyfile: str | None = None,
) -> _BoundedServer:
    """Create the dedicated listener; non-loopback binds require TLS."""

    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError as exc:
        raise DiagnosticsError("listen host must be an IP address") from exc
    if bool(certfile) != bool(keyfile):
        raise DiagnosticsError("both TLS certificate and key are required")
    if not loopback and not certfile:
        raise DiagnosticsError("non-loopback diagnostics listeners require TLS")
    server = _BoundedServer((host, int(port)), make_handler(store))
    server.socket.settimeout(5.0)
    if certfile and keyfile:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certfile, keyfile)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    return server


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", default="server/client_diagnostics.sqlite")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18444)
    parser.add_argument("--tls-cert")
    parser.add_argument("--tls-key")
    args = parser.parse_args()
    store = DiagnosticsStore(args.database)
    server = create_server(store, args.host, args.port, certfile=args.tls_cert, keyfile=args.tls_key)
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
