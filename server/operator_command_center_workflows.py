"""Local-only durable workflow records for a future operator command center.

This module is deliberately a domain service, not an operator gateway.  It
has no listener, scheduler, process launcher, network client, game-state
adapter, or production action.  Its only side effect is an atomic JSON state
file under an explicitly supplied local root.  Every public operation requires
an explicit UTC timestamp, and the only time-driven transitions are explicitly
named ``*_test_only`` helpers so a future integration cannot accidentally turn
this planning ledger into automation.

The persisted schema stores opaque references, digests, counts, and bounded
state names only.  It intentionally never accepts or retains player IDs,
audience member lists, message copy, archive paths, credentials, or secret
material.  A real server authority must eventually provide protected inputs
and separately perform any external action.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import threading
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable


SCHEMA_VERSION = 1
STATE_FILENAME = "operator_command_center_workflows.json"
MAX_STATE_BYTES = 2 * 1024 * 1024
MAX_AUDIENCE_SEALS = 1_024
MAX_CAMPAIGN_SCHEDULES = 1_024
MAX_CONFIGURATION_CHANGES = 1_024
MAX_MAINTENANCE_WINDOWS = 1_024
MAX_RELEASE_CANDIDATES = 512
MAX_BACKUPS = 2_048
MAX_RESTORE_DRILLS = 1_024
MAX_IDEMPOTENCY_ROWS = 2_048
MAX_EVENTS = 512
MAX_REQUIRED_CHECKS = 32
MAX_TARGET_COUNT = 10_000_000
MAX_BYTE_COUNT = 1_000_000_000_000_000
IDEMPOTENCY_RETENTION_SECONDS = 30 * 24 * 60 * 60

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

_SCOPES = frozenset({"local_fixture", "staging", "production_planning"})
_DELIVERY_STATES = frozenset({"not_started", "in_progress", "complete", "partial"})
_CHECK_STATES = frozenset({"pass", "fail", "not_collected"})
_BACKUP_INTEGRITY_STATES = frozenset({"verified", "reported_unverified", "failed"})
_BACKUP_RECOVERY_STATES = frozenset({"restorable", "not_restorable", "unknown"})
_BACKUP_DATA_CLASSES = frozenset({
    "sanitized_metadata", "fixture_metadata", "production_backup_metadata",
})
_TERMINAL_DRILL_STATES = frozenset({"cleaned_up", "failed", "cleanup_overdue"})

_ROOT_FIELDS = frozenset({
    "schemaVersion", "revision", "updatedAt", "audienceSeals", "campaignSchedules",
    "configurationChanges", "maintenanceWindows", "releaseCandidates", "backups",
    "restoreDrills", "idempotency", "eventLog",
})
_COLLECTION_LIMITS = {
    "audienceSeals": MAX_AUDIENCE_SEALS,
    "campaignSchedules": MAX_CAMPAIGN_SCHEDULES,
    "configurationChanges": MAX_CONFIGURATION_CHANGES,
    "maintenanceWindows": MAX_MAINTENANCE_WINDOWS,
    "releaseCandidates": MAX_RELEASE_CANDIDATES,
    "backups": MAX_BACKUPS,
    "restoreDrills": MAX_RESTORE_DRILLS,
}
_RECORD_FIELDS = {
    "audienceSeals": frozenset({
        "id", "audienceDigest", "targetCount", "excludedCount", "basisRef", "createdAt",
        "expiresAt", "state", "revision", "expiredAt",
    }),
    "campaignSchedules": frozenset({
        "id", "audienceSealId", "noticeRef", "publishAt", "expiresAt", "state", "delivery",
        "createdAt", "updatedAt", "revision", "cancelledAt", "cancellationReason", "expiredAt",
        "blockedReason",
    }),
    "configurationChanges": frozenset({
        "id", "scope", "baselineDigest", "candidateDigest", "maintenanceWindowId", "state",
        "createdAt", "updatedAt", "revision", "outcome", "evidenceDigest", "cancelledAt",
        "cancellationReason",
    }),
    "maintenanceWindows": frozenset({
        "id", "scope", "startsAt", "endsAt", "state", "createdAt", "updatedAt", "revision",
        "cancelledAt", "cancellationReason", "completedAt",
    }),
    "releaseCandidates": frozenset({
        "id", "buildRef", "artifactDigest", "rollbackTargetRef", "requiredChecks",
        "acceptanceState", "acceptanceChecks", "rollbackState", "rollbackEvidenceDigest",
        "createdAt", "updatedAt", "revision",
    }),
    "backups": frozenset({
        "id", "backupDigest", "byteCount", "createdAt", "retentionUntil", "integrityState",
        "recoveryState", "dataClassification", "retentionState", "expiredAt", "revision",
    }),
    "restoreDrills": frozenset({
        "id", "backupId", "isolatedEnvironmentRef", "cleanupDueAt", "state",
        "restoreEvidenceDigest", "validationEvidenceDigest", "cleanupReceiptDigest", "failureCode",
        "createdAt", "updatedAt", "revision", "overdueAt",
    }),
}
_IDEMPOTENCY_FIELDS = frozenset({"operation", "requestHash", "entityType", "entityId", "recordedAt"})
_EVENT_FIELDS = frozenset({"sequence", "at", "category", "entityType", "entityId", "state"})
_DELIVERY_FIELDS = frozenset({"attempted", "delivered", "refused", "state", "lastFailureCode", "updatedAt"})


class WorkflowError(RuntimeError):
    """A stable, detail-free error for a rejected workflow request or store."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


class WorkflowStoreError(WorkflowError):
    """The local workflow ledger is unavailable or does not match its schema."""


def _identifier(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise WorkflowError(f"INVALID_{field.upper()}")
    return value


def _digest(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _DIGEST_RE.fullmatch(value):
        raise WorkflowError(f"INVALID_{field.upper()}")
    return value


def _enum(value: Any, permitted: frozenset[str], field: str) -> str:
    if value not in permitted:
        raise WorkflowError(f"INVALID_{field.upper()}")
    return str(value)


def _nonnegative_int(value: Any, field: str, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= maximum:
        raise WorkflowError(f"INVALID_{field.upper()}")
    return value


def _positive_int(value: Any, field: str, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= maximum:
        raise WorkflowError(f"INVALID_{field.upper()}")
    return value


def _utc(value: Any, field: str) -> tuple[datetime, str]:
    if not isinstance(value, str) or not _UTC_RE.fullmatch(value):
        raise WorkflowError(f"INVALID_{field.upper()}")
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise WorkflowError(f"INVALID_{field.upper()}") from exc
    normalized = parsed.strftime("%Y-%m-%dT%H:%M:%SZ")
    if normalized != value:
        raise WorkflowError(f"INVALID_{field.upper()}")
    return parsed, normalized


def _hash(value: Mapping[str, Any]) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _copy(value: Any) -> Any:
    return copy.deepcopy(value)


def _object(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise WorkflowStoreError("STORE_CORRUPT")
    return dict(value)


def _strict_fields(value: Mapping[str, Any], allowed: frozenset[str]) -> None:
    if set(value) != allowed:
        raise WorkflowStoreError("STORE_CORRUPT")


def _empty_state() -> dict[str, Any]:
    return {
        "schemaVersion": SCHEMA_VERSION,
        "revision": 0,
        "updatedAt": None,
        "audienceSeals": {},
        "campaignSchedules": {},
        "configurationChanges": {},
        "maintenanceWindows": {},
        "releaseCandidates": {},
        "backups": {},
        "restoreDrills": {},
        "idempotency": {},
        "eventLog": [],
    }


def _optional_identifier(value: Any, field: str) -> None:
    if value is not None:
        _identifier(value, field)


def _optional_digest(value: Any, field: str) -> None:
    if value is not None:
        _digest(value, field)


def _optional_utc(value: Any, field: str) -> None:
    if value is not None:
        _utc(value, field)


def _validate_persisted_record(collection: str, row: Mapping[str, Any]) -> None:
    """Reject injected/untyped state rather than preserving it on the next write."""

    _identifier(row.get("id"), "stored_id")
    _positive_int(row.get("revision"), "stored_revision", 2_000_000_000)
    if collection == "audienceSeals":
        _digest(row.get("audienceDigest"), "stored_audience_digest")
        _positive_int(row.get("targetCount"), "stored_target_count", MAX_TARGET_COUNT)
        _nonnegative_int(row.get("excludedCount"), "stored_excluded_count", MAX_TARGET_COUNT)
        _identifier(row.get("basisRef"), "stored_basis_ref")
        _utc(row.get("createdAt"), "stored_created_at")
        _utc(row.get("expiresAt"), "stored_expires_at")
        _enum(row.get("state"), frozenset({"sealed", "expired"}), "stored_audience_state")
        _optional_utc(row.get("expiredAt"), "stored_expired_at")
    elif collection == "campaignSchedules":
        _identifier(row.get("audienceSealId"), "stored_audience_seal")
        _identifier(row.get("noticeRef"), "stored_notice_ref")
        _utc(row.get("publishAt"), "stored_publish_at")
        _utc(row.get("expiresAt"), "stored_expires_at")
        _enum(row.get("state"), frozenset({"scheduled", "active", "expired", "cancelled", "blocked"}), "stored_schedule_state")
        delivery = _object(row.get("delivery"))
        _strict_fields(delivery, _DELIVERY_FIELDS)
        attempted = _nonnegative_int(delivery.get("attempted"), "stored_attempted", MAX_TARGET_COUNT)
        delivered = _nonnegative_int(delivery.get("delivered"), "stored_delivered", MAX_TARGET_COUNT)
        refused = _nonnegative_int(delivery.get("refused"), "stored_refused", MAX_TARGET_COUNT)
        if delivered + refused > attempted:
            raise WorkflowStoreError("STORE_CORRUPT")
        _enum(delivery.get("state"), _DELIVERY_STATES, "stored_delivery_state")
        _optional_identifier(delivery.get("lastFailureCode"), "stored_failure_code")
        _utc(delivery.get("updatedAt"), "stored_delivery_updated_at")
        _utc(row.get("createdAt"), "stored_created_at")
        _utc(row.get("updatedAt"), "stored_updated_at")
        _optional_utc(row.get("cancelledAt"), "stored_cancelled_at")
        _optional_identifier(row.get("cancellationReason"), "stored_cancellation_reason")
        _optional_utc(row.get("expiredAt"), "stored_expired_at")
        _optional_identifier(row.get("blockedReason"), "stored_blocked_reason")
    elif collection == "configurationChanges":
        _enum(row.get("scope"), _SCOPES, "stored_scope")
        _digest(row.get("baselineDigest"), "stored_baseline_digest")
        _digest(row.get("candidateDigest"), "stored_candidate_digest")
        _optional_identifier(row.get("maintenanceWindowId"), "stored_maintenance_window")
        _enum(row.get("state"), frozenset({"proposed", "approved_for_external_execution", "outcome_reported", "cancelled"}), "stored_configuration_state")
        if row.get("outcome") not in {None, "reported_applied", "reported_failed"}:
            raise WorkflowStoreError("STORE_CORRUPT")
        _optional_digest(row.get("evidenceDigest"), "stored_evidence_digest")
        _utc(row.get("createdAt"), "stored_created_at")
        _utc(row.get("updatedAt"), "stored_updated_at")
        _optional_utc(row.get("cancelledAt"), "stored_cancelled_at")
        _optional_identifier(row.get("cancellationReason"), "stored_cancellation_reason")
    elif collection == "maintenanceWindows":
        _enum(row.get("scope"), _SCOPES, "stored_scope")
        _utc(row.get("startsAt"), "stored_starts_at")
        _utc(row.get("endsAt"), "stored_ends_at")
        _enum(row.get("state"), frozenset({"planned", "active", "completed", "cancelled"}), "stored_window_state")
        _utc(row.get("createdAt"), "stored_created_at")
        _utc(row.get("updatedAt"), "stored_updated_at")
        _optional_utc(row.get("cancelledAt"), "stored_cancelled_at")
        _optional_identifier(row.get("cancellationReason"), "stored_cancellation_reason")
        _optional_utc(row.get("completedAt"), "stored_completed_at")
    elif collection == "releaseCandidates":
        _identifier(row.get("buildRef"), "stored_build_ref")
        _digest(row.get("artifactDigest"), "stored_artifact_digest")
        _identifier(row.get("rollbackTargetRef"), "stored_rollback_target")
        required = row.get("requiredChecks")
        if not isinstance(required, list) or not required or len(required) > MAX_REQUIRED_CHECKS:
            raise WorkflowStoreError("STORE_CORRUPT")
        normalized = [_identifier(value, "stored_required_check") for value in required]
        if len(set(normalized)) != len(normalized):
            raise WorkflowStoreError("STORE_CORRUPT")
        checks = row.get("acceptanceChecks")
        if not isinstance(checks, Mapping) or set(checks) - set(normalized):
            raise WorkflowStoreError("STORE_CORRUPT")
        for check_id, check_state in checks.items():
            _identifier(check_id, "stored_acceptance_check")
            _enum(check_state, _CHECK_STATES, "stored_check_state")
        _enum(row.get("acceptanceState"), frozenset({"pending", "incomplete", "accepted", "rejected"}), "stored_acceptance_state")
        _enum(row.get("rollbackState"), frozenset({"not_requested", "requested", "recovery_reported", "failed_reported"}), "stored_rollback_state")
        _optional_digest(row.get("rollbackEvidenceDigest"), "stored_rollback_evidence")
        _utc(row.get("createdAt"), "stored_created_at")
        _utc(row.get("updatedAt"), "stored_updated_at")
    elif collection == "backups":
        _digest(row.get("backupDigest"), "stored_backup_digest")
        _positive_int(row.get("byteCount"), "stored_byte_count", MAX_BYTE_COUNT)
        _utc(row.get("createdAt"), "stored_created_at")
        _utc(row.get("retentionUntil"), "stored_retention_until")
        _enum(row.get("integrityState"), _BACKUP_INTEGRITY_STATES, "stored_integrity_state")
        _enum(row.get("recoveryState"), _BACKUP_RECOVERY_STATES, "stored_recovery_state")
        _enum(row.get("dataClassification"), _BACKUP_DATA_CLASSES, "stored_data_classification")
        _enum(row.get("retentionState"), frozenset({"retained", "retention_expired"}), "stored_retention_state")
        _optional_utc(row.get("expiredAt"), "stored_expired_at")
    elif collection == "restoreDrills":
        _identifier(row.get("backupId"), "stored_backup_id")
        _identifier(row.get("isolatedEnvironmentRef"), "stored_isolated_environment")
        _utc(row.get("cleanupDueAt"), "stored_cleanup_due_at")
        _enum(row.get("state"), frozenset({"planned", "running", "restored", "validated", "cleaned_up", "failed", "cleanup_overdue"}), "stored_drill_state")
        _optional_digest(row.get("restoreEvidenceDigest"), "stored_restore_evidence")
        _optional_digest(row.get("validationEvidenceDigest"), "stored_validation_evidence")
        _optional_digest(row.get("cleanupReceiptDigest"), "stored_cleanup_receipt")
        _optional_identifier(row.get("failureCode"), "stored_failure_code")
        _utc(row.get("createdAt"), "stored_created_at")
        _utc(row.get("updatedAt"), "stored_updated_at")
        _optional_utc(row.get("overdueAt"), "stored_overdue_at")
    else:
        raise WorkflowStoreError("STORE_CORRUPT")


class OperatorCommandCenterWorkflows:
    """A bounded, single-process JSON ledger for local workflow rehearsal.

    ``state_root`` is intentionally explicit.  The service creates only that
    root (when absent) and one state file within it.  It is not a multi-process
    database; concurrent writers from another process are a configuration
    error for a future integration, rather than a reason to guess or merge.
    """

    def __init__(self, state_root: str | os.PathLike[str]) -> None:
        if not isinstance(state_root, (str, os.PathLike)):
            raise WorkflowError("INVALID_STATE_ROOT")
        candidate = Path(state_root).expanduser()
        if not str(candidate).strip():
            raise WorkflowError("INVALID_STATE_ROOT")
        if candidate.exists() and candidate.is_symlink():
            raise WorkflowError("UNSAFE_STATE_ROOT")
        root = candidate.resolve(strict=False)
        if root == Path(root.anchor) or root.parent == root:
            raise WorkflowError("UNSAFE_STATE_ROOT")
        if root.exists() and (not root.is_dir() or root.is_symlink()):
            raise WorkflowError("UNSAFE_STATE_ROOT")
        # Constructing a read-only workflow projection must not create a
        # directory.  The root is materialized only immediately before an
        # explicit ledger mutation is atomically written.
        self._root = root
        self._state_path = root / STATE_FILENAME
        self._lock = threading.RLock()

    def _validate_loaded_state(self, state: Mapping[str, Any]) -> dict[str, Any]:
        result = _object(state)
        _strict_fields(result, _ROOT_FIELDS)
        if result.get("schemaVersion") != SCHEMA_VERSION:
            raise WorkflowStoreError("UNSUPPORTED_SCHEMA")
        _nonnegative_int(result.get("revision"), "store_revision", 2_000_000_000)
        updated_at = result.get("updatedAt")
        if updated_at is not None:
            _utc(updated_at, "store_updated_at")
        for collection, maximum in _COLLECTION_LIMITS.items():
            rows = result.get(collection)
            if not isinstance(rows, Mapping) or len(rows) > maximum:
                raise WorkflowStoreError("STORE_CORRUPT")
            copied_rows: dict[str, Any] = {}
            for key, raw in rows.items():
                record_id = _identifier(key, "stored_id")
                row = _object(raw)
                _strict_fields(row, _RECORD_FIELDS[collection])
                if row.get("id") != record_id:
                    raise WorkflowStoreError("STORE_CORRUPT")
                if collection == "campaignSchedules":
                    delivery = _object(row.get("delivery"))
                    _strict_fields(delivery, _DELIVERY_FIELDS)
                if collection == "releaseCandidates":
                    checks = row.get("acceptanceChecks")
                    if not isinstance(checks, Mapping) or len(checks) > MAX_REQUIRED_CHECKS:
                        raise WorkflowStoreError("STORE_CORRUPT")
                    if not isinstance(row.get("requiredChecks"), list) or len(row["requiredChecks"]) > MAX_REQUIRED_CHECKS:
                        raise WorkflowStoreError("STORE_CORRUPT")
                try:
                    _validate_persisted_record(collection, row)
                except WorkflowError as exc:
                    raise WorkflowStoreError("STORE_CORRUPT") from exc
                copied_rows[record_id] = row
            result[collection] = copied_rows
        idempotency = result.get("idempotency")
        if not isinstance(idempotency, Mapping) or len(idempotency) > MAX_IDEMPOTENCY_ROWS:
            raise WorkflowStoreError("STORE_CORRUPT")
        copied_idempotency: dict[str, Any] = {}
        for key, raw in idempotency.items():
            operation_key = _identifier(key, "stored_operation")
            row = _object(raw)
            _strict_fields(row, _IDEMPOTENCY_FIELDS)
            try:
                _identifier(row.get("operation"), "stored_operation_name")
                _digest(row.get("requestHash"), "stored_request_hash")
                if row.get("entityType") not in _COLLECTION_LIMITS:
                    raise WorkflowError("INVALID_STORED_ENTITY_TYPE")
                _identifier(row.get("entityId"), "stored_entity_id")
                _utc(row.get("recordedAt"), "stored_recorded_at")
            except WorkflowError as exc:
                raise WorkflowStoreError("STORE_CORRUPT") from exc
            copied_idempotency[operation_key] = row
        result["idempotency"] = copied_idempotency
        event_log = result.get("eventLog")
        if not isinstance(event_log, list) or len(event_log) > MAX_EVENTS:
            raise WorkflowStoreError("STORE_CORRUPT")
        copied_events: list[dict[str, Any]] = []
        for raw in event_log:
            row = _object(raw)
            _strict_fields(row, _EVENT_FIELDS)
            try:
                _positive_int(row.get("sequence"), "stored_event_sequence", 2_000_000_000)
                _utc(row.get("at"), "stored_event_at")
                _identifier(row.get("category"), "stored_event_category")
                if row.get("entityType") not in _COLLECTION_LIMITS:
                    raise WorkflowError("INVALID_STORED_EVENT_ENTITY_TYPE")
                _identifier(row.get("entityId"), "stored_event_entity_id")
                _identifier(row.get("state"), "stored_event_state")
            except WorkflowError as exc:
                raise WorkflowStoreError("STORE_CORRUPT") from exc
            copied_events.append(row)
        result["eventLog"] = copied_events
        return result

    def _load(self) -> dict[str, Any]:
        if self._root.is_symlink() or self._state_path.is_symlink():
            raise WorkflowStoreError("UNSAFE_STATE_PATH")
        if not self._state_path.exists():
            return _empty_state()
        try:
            raw = self._state_path.read_bytes()
        except OSError as exc:
            raise WorkflowStoreError("STORE_UNAVAILABLE") from exc
        if not raw or len(raw) > MAX_STATE_BYTES:
            raise WorkflowStoreError("STORE_CORRUPT")
        try:
            decoded = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise WorkflowStoreError("STORE_CORRUPT") from exc
        return self._validate_loaded_state(decoded)

    def _save(self, state: Mapping[str, Any], now: str) -> None:
        if self._root.is_symlink() or self._state_path.is_symlink():
            raise WorkflowStoreError("UNSAFE_STATE_PATH")
        try:
            self._root.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise WorkflowStoreError("STORE_WRITE_FAILED") from exc
        if self._root.is_symlink() or not self._root.is_dir():
            raise WorkflowStoreError("UNSAFE_STATE_PATH")
        updated = self._validate_loaded_state(state)
        updated["revision"] = _nonnegative_int(updated["revision"], "store_revision", 2_000_000_000) + 1
        updated["updatedAt"] = now
        serialized = json.dumps(updated, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        if len(serialized) > MAX_STATE_BYTES:
            raise WorkflowStoreError("STORE_CAPACITY_EXCEEDED")
        temporary = self._root / f".{STATE_FILENAME}.{updated['revision']}.tmp"
        if temporary.exists() or temporary.is_symlink():
            raise WorkflowStoreError("PENDING_TEMPORARY_WRITE")
        descriptor: int | None = None
        try:
            flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
            descriptor = os.open(str(temporary), flags, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                descriptor = None
                handle.write(serialized)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self._state_path)
        except OSError as exc:
            if descriptor is not None:
                os.close(descriptor)
            raise WorkflowStoreError("STORE_WRITE_FAILED") from exc

    @staticmethod
    def _record(state: Mapping[str, Any], collection: str, record_id: str) -> dict[str, Any]:
        rows = state.get(collection)
        if not isinstance(rows, Mapping):
            raise WorkflowStoreError("STORE_CORRUPT")
        raw = rows.get(record_id)
        if raw is None:
            raise WorkflowError("UNKNOWN_RECORD")
        # Loaded state is normalized to plain dictionaries.  Returning that
        # owned record lets a guarded mutation update the pending atomic write;
        # callers never receive this internal object directly.
        if not isinstance(raw, dict):
            raise WorkflowStoreError("STORE_CORRUPT")
        return raw

    @staticmethod
    def _assert_revision(record: Mapping[str, Any], expected_revision: Any) -> None:
        expected = _positive_int(expected_revision, "expected_revision", 2_000_000_000)
        if record.get("revision") != expected:
            raise WorkflowError("REVISION_CONFLICT")

    @staticmethod
    def _touch(record: dict[str, Any], now: str) -> None:
        record["revision"] = _nonnegative_int(record.get("revision"), "record_revision", 2_000_000_000) + 1
        if "updatedAt" in record:
            record["updatedAt"] = now

    @staticmethod
    def _append_event(state: dict[str, Any], *, now: str, category: str, entity_type: str, entity_id: str, state_name: str) -> None:
        events = state["eventLog"]
        if not isinstance(events, list):
            raise WorkflowStoreError("STORE_CORRUPT")
        sequence = int(events[-1]["sequence"]) + 1 if events else 1
        events.append({
            "sequence": sequence,
            "at": now,
            "category": _identifier(category, "event_category"),
            "entityType": _identifier(entity_type, "event_entity_type"),
            "entityId": _identifier(entity_id, "event_entity_id"),
            "state": _identifier(state_name, "event_state"),
        })
        if len(events) > MAX_EVENTS:
            del events[:len(events) - MAX_EVENTS]

    def _idempotent_mutation(
        self,
        *,
        operation: str,
        operation_key: Any,
        logical: Mapping[str, Any],
        now: str,
        entity_type: str,
        apply: Callable[[dict[str, Any]], str],
    ) -> dict[str, Any]:
        operation_id = _identifier(operation_key, "operation_key")
        operation_name = _identifier(operation, "operation")
        entity_type = _identifier(entity_type, "entity_type")
        request_hash = _hash({"operation": operation_name, "logical": dict(logical)})
        with self._lock:
            state = self._load()
            existing = state["idempotency"].get(operation_id)
            if existing is not None:
                if (
                    existing.get("operation") != operation_name
                    or existing.get("requestHash") != request_hash
                    or existing.get("entityType") != entity_type
                ):
                    raise WorkflowError("IDEMPOTENCY_CONFLICT")
                entity_id = _identifier(existing.get("entityId"), "stored_entity")
                return {
                    "operationKey": operation_id,
                    "replayed": True,
                    "record": self._project_entity(state, entity_type, entity_id),
                }
            if len(state["idempotency"]) >= MAX_IDEMPOTENCY_ROWS:
                raise WorkflowError("IDEMPOTENCY_CAPACITY_EXCEEDED")
            entity_id = _identifier(apply(state), "entity_id")
            state["idempotency"][operation_id] = {
                "operation": operation_name,
                "requestHash": request_hash,
                "entityType": entity_type,
                "entityId": entity_id,
                "recordedAt": now,
            }
            self._save(state, now)
            return {
                "operationKey": operation_id,
                "replayed": False,
                "record": self._project_entity(state, entity_type, entity_id),
            }

    @staticmethod
    def _project_audience(record: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "sealId": record["id"],
            "state": record["state"],
            "audienceDigest": record["audienceDigest"],
            "basisRef": record["basisRef"],
            "targetCount": record["targetCount"],
            "excludedCount": record["excludedCount"],
            "createdAt": record["createdAt"],
            "expiresAt": record["expiresAt"],
            "expiredAt": record["expiredAt"],
            "revision": record["revision"],
            "memberIdentitiesExposed": False,
            "memberListRetained": False,
        }

    @staticmethod
    def _project_schedule(record: Mapping[str, Any]) -> dict[str, Any]:
        delivery = _object(record["delivery"])
        return {
            "scheduleId": record["id"],
            "state": record["state"],
            "audienceSealId": record["audienceSealId"],
            "noticeRef": record["noticeRef"],
            "window": {"publishAt": record["publishAt"], "expiresAt": record["expiresAt"]},
            "delivery": {
                "state": delivery["state"],
                "attempted": delivery["attempted"],
                "delivered": delivery["delivered"],
                "refused": delivery["refused"],
                "lastFailureCode": delivery["lastFailureCode"],
                "updatedAt": delivery["updatedAt"],
            },
            "cancelledAt": record["cancelledAt"],
            "cancellationReason": record["cancellationReason"],
            "expiredAt": record["expiredAt"],
            "blockedReason": record["blockedReason"],
            "revision": record["revision"],
            "schedulerAuthority": False,
            "deliveryAuthority": False,
        }

    @staticmethod
    def _project_configuration(record: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "changeId": record["id"],
            "scope": record["scope"],
            "baselineDigest": record["baselineDigest"],
            "candidateDigest": record["candidateDigest"],
            "maintenanceWindowId": record["maintenanceWindowId"],
            "state": record["state"],
            "outcome": record["outcome"],
            "evidenceDigest": record["evidenceDigest"],
            "cancelledAt": record["cancelledAt"],
            "cancellationReason": record["cancellationReason"],
            "createdAt": record["createdAt"],
            "updatedAt": record["updatedAt"],
            "revision": record["revision"],
            "configurationApplyAuthority": False,
        }

    @staticmethod
    def _project_window(record: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "windowId": record["id"],
            "scope": record["scope"],
            "state": record["state"],
            "startsAt": record["startsAt"],
            "endsAt": record["endsAt"],
            "cancelledAt": record["cancelledAt"],
            "cancellationReason": record["cancellationReason"],
            "completedAt": record["completedAt"],
            "revision": record["revision"],
            "automationAuthority": False,
        }

    @staticmethod
    def _project_release(record: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "candidateId": record["id"],
            "buildRef": record["buildRef"],
            "artifactDigest": record["artifactDigest"],
            "rollbackTargetRef": record["rollbackTargetRef"],
            "requiredChecks": list(record["requiredChecks"]),
            "acceptanceState": record["acceptanceState"],
            "acceptanceChecks": dict(record["acceptanceChecks"]),
            "rollbackState": record["rollbackState"],
            "rollbackEvidenceDigest": record["rollbackEvidenceDigest"],
            "createdAt": record["createdAt"],
            "updatedAt": record["updatedAt"],
            "revision": record["revision"],
            "promotionAuthority": False,
            "rollbackAuthority": False,
        }

    @staticmethod
    def _project_backup(record: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "backupId": record["id"],
            "backupDigest": record["backupDigest"],
            "byteCount": record["byteCount"],
            "createdAt": record["createdAt"],
            "retentionUntil": record["retentionUntil"],
            "integrityState": record["integrityState"],
            "recoveryState": record["recoveryState"],
            "dataClassification": record["dataClassification"],
            "retentionState": record["retentionState"],
            "expiredAt": record["expiredAt"],
            "revision": record["revision"],
            "archiveContentsExposed": False,
            "archivePathExposed": False,
        }

    @staticmethod
    def _project_drill(record: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "drillId": record["id"],
            "backupId": record["backupId"],
            "isolatedEnvironmentRef": record["isolatedEnvironmentRef"],
            "cleanupDueAt": record["cleanupDueAt"],
            "state": record["state"],
            "restoreEvidencePresent": record["restoreEvidenceDigest"] is not None,
            "validationEvidencePresent": record["validationEvidenceDigest"] is not None,
            "cleanupReceiptPresent": record["cleanupReceiptDigest"] is not None,
            "failureCode": record["failureCode"],
            "overdueAt": record["overdueAt"],
            "createdAt": record["createdAt"],
            "updatedAt": record["updatedAt"],
            "revision": record["revision"],
            "restoreAuthority": False,
            "productionTargetAllowed": False,
        }

    def _project_entity(self, state: Mapping[str, Any], entity_type: str, entity_id: str) -> dict[str, Any]:
        record = self._record(state, entity_type, entity_id)
        projectors: Mapping[str, Callable[[Mapping[str, Any]], dict[str, Any]]] = {
            "audienceSeals": self._project_audience,
            "campaignSchedules": self._project_schedule,
            "configurationChanges": self._project_configuration,
            "maintenanceWindows": self._project_window,
            "releaseCandidates": self._project_release,
            "backups": self._project_backup,
            "restoreDrills": self._project_drill,
        }
        projector = projectors.get(entity_type)
        if projector is None:
            raise WorkflowStoreError("STORE_CORRUPT")
        return projector(record)

    def seal_audience(
        self,
        *,
        operation_key: str,
        seal_id: str,
        audience_digest: str,
        target_count: int,
        excluded_count: int,
        basis_ref: str,
        expires_at: str,
        now_utc: str,
    ) -> dict[str, Any]:
        _now, now = _utc(now_utc, "now_utc")
        expires_dt, expires = _utc(expires_at, "expires_at")
        if expires_dt <= _now:
            raise WorkflowError("AUDIENCE_SEAL_NOT_FUTURE")
        seal_id = _identifier(seal_id, "seal_id")
        digest = _digest(audience_digest, "audience_digest")
        target_count = _positive_int(target_count, "target_count", MAX_TARGET_COUNT)
        excluded_count = _nonnegative_int(excluded_count, "excluded_count", MAX_TARGET_COUNT)
        basis_ref = _identifier(basis_ref, "basis_ref")
        logical = {
            "sealId": seal_id, "audienceDigest": digest, "targetCount": target_count,
            "excludedCount": excluded_count, "basisRef": basis_ref, "expiresAt": expires,
        }

        def apply(state: dict[str, Any]) -> str:
            if seal_id in state["audienceSeals"]:
                raise WorkflowError("DUPLICATE_RECORD")
            state["audienceSeals"][seal_id] = {
                "id": seal_id, "audienceDigest": digest, "targetCount": target_count,
                "excludedCount": excluded_count, "basisRef": basis_ref, "createdAt": now,
                "expiresAt": expires, "state": "sealed", "revision": 1, "expiredAt": None,
            }
            self._append_event(state, now=now, category="audience", entity_type="audienceSeals", entity_id=seal_id, state_name="sealed")
            return seal_id

        return self._idempotent_mutation(
            operation="audience.seal", operation_key=operation_key, logical=logical, now=now,
            entity_type="audienceSeals", apply=apply,
        )

    def create_campaign_schedule(
        self,
        *,
        operation_key: str,
        schedule_id: str,
        audience_seal_id: str,
        notice_ref: str,
        publish_at: str,
        expires_at: str,
        now_utc: str,
    ) -> dict[str, Any]:
        now_dt, now = _utc(now_utc, "now_utc")
        publish_dt, publish = _utc(publish_at, "publish_at")
        expires_dt, expires = _utc(expires_at, "expires_at")
        if publish_dt <= now_dt or expires_dt <= publish_dt:
            raise WorkflowError("INVALID_SCHEDULE_WINDOW")
        schedule_id = _identifier(schedule_id, "schedule_id")
        audience_seal_id = _identifier(audience_seal_id, "audience_seal_id")
        notice_ref = _identifier(notice_ref, "notice_ref")
        logical = {
            "scheduleId": schedule_id, "audienceSealId": audience_seal_id, "noticeRef": notice_ref,
            "publishAt": publish, "expiresAt": expires,
        }

        def apply(state: dict[str, Any]) -> str:
            if schedule_id in state["campaignSchedules"]:
                raise WorkflowError("DUPLICATE_RECORD")
            seal = self._record(state, "audienceSeals", audience_seal_id)
            if seal.get("state") != "sealed" or seal.get("expiresAt") < expires:
                raise WorkflowError("AUDIENCE_SEAL_NOT_ELIGIBLE")
            state["campaignSchedules"][schedule_id] = {
                "id": schedule_id, "audienceSealId": audience_seal_id, "noticeRef": notice_ref,
                "publishAt": publish, "expiresAt": expires, "state": "scheduled",
                "delivery": {
                    "attempted": 0, "delivered": 0, "refused": 0, "state": "not_started",
                    "lastFailureCode": None, "updatedAt": now,
                },
                "createdAt": now, "updatedAt": now, "revision": 1, "cancelledAt": None,
                "cancellationReason": None, "expiredAt": None, "blockedReason": None,
            }
            self._append_event(state, now=now, category="campaign", entity_type="campaignSchedules", entity_id=schedule_id, state_name="scheduled")
            return schedule_id

        return self._idempotent_mutation(
            operation="campaign.schedule", operation_key=operation_key, logical=logical, now=now,
            entity_type="campaignSchedules", apply=apply,
        )

    def record_delivery_progress(
        self,
        *,
        operation_key: str,
        schedule_id: str,
        expected_revision: int,
        attempted: int,
        delivered: int,
        refused: int,
        failure_code: str | None,
        now_utc: str,
    ) -> dict[str, Any]:
        _now, now = _utc(now_utc, "now_utc")
        schedule_id = _identifier(schedule_id, "schedule_id")
        attempted = _nonnegative_int(attempted, "attempted", MAX_TARGET_COUNT)
        delivered = _nonnegative_int(delivered, "delivered", MAX_TARGET_COUNT)
        refused = _nonnegative_int(refused, "refused", MAX_TARGET_COUNT)
        if delivered + refused > attempted:
            raise WorkflowError("INVALID_DELIVERY_COUNTS")
        if failure_code is not None:
            failure_code = _identifier(failure_code, "failure_code")
        logical = {
            "scheduleId": schedule_id, "expectedRevision": expected_revision, "attempted": attempted,
            "delivered": delivered, "refused": refused, "failureCode": failure_code,
        }

        def apply(state: dict[str, Any]) -> str:
            record = self._record(state, "campaignSchedules", schedule_id)
            self._assert_revision(record, expected_revision)
            if record.get("state") != "active":
                raise WorkflowError("SCHEDULE_NOT_ACTIVE")
            seal = self._record(state, "audienceSeals", record["audienceSealId"])
            target_count = _positive_int(seal.get("targetCount"), "stored_target_count", MAX_TARGET_COUNT)
            if attempted > target_count:
                raise WorkflowError("DELIVERY_EXCEEDS_AUDIENCE")
            delivery = _object(record.get("delivery"))
            if attempted < delivery.get("attempted") or delivered < delivery.get("delivered") or refused < delivery.get("refused"):
                raise WorkflowError("DELIVERY_NOT_MONOTONIC")
            delivery_state = "complete" if attempted == target_count and delivered + refused == target_count else "partial" if failure_code else "in_progress"
            record["delivery"] = {
                "attempted": attempted, "delivered": delivered, "refused": refused,
                "state": delivery_state, "lastFailureCode": failure_code, "updatedAt": now,
            }
            self._touch(record, now)
            self._append_event(state, now=now, category="campaign", entity_type="campaignSchedules", entity_id=schedule_id, state_name=delivery_state)
            return schedule_id

        return self._idempotent_mutation(
            operation="campaign.delivery_progress", operation_key=operation_key, logical=logical, now=now,
            entity_type="campaignSchedules", apply=apply,
        )

    def cancel_campaign_schedule(
        self,
        *,
        operation_key: str,
        schedule_id: str,
        expected_revision: int,
        reason_code: str,
        now_utc: str,
    ) -> dict[str, Any]:
        _now, now = _utc(now_utc, "now_utc")
        schedule_id = _identifier(schedule_id, "schedule_id")
        reason_code = _identifier(reason_code, "reason_code")
        logical = {"scheduleId": schedule_id, "expectedRevision": expected_revision, "reasonCode": reason_code}

        def apply(state: dict[str, Any]) -> str:
            record = self._record(state, "campaignSchedules", schedule_id)
            self._assert_revision(record, expected_revision)
            if record.get("state") not in {"scheduled", "active"}:
                raise WorkflowError("SCHEDULE_NOT_CANCELLABLE")
            record["state"] = "cancelled"
            record["cancelledAt"] = now
            record["cancellationReason"] = reason_code
            self._touch(record, now)
            self._append_event(state, now=now, category="campaign", entity_type="campaignSchedules", entity_id=schedule_id, state_name="cancelled")
            return schedule_id

        return self._idempotent_mutation(
            operation="campaign.cancel", operation_key=operation_key, logical=logical, now=now,
            entity_type="campaignSchedules", apply=apply,
        )

    def create_maintenance_window(
        self,
        *,
        operation_key: str,
        window_id: str,
        scope: str,
        starts_at: str,
        ends_at: str,
        now_utc: str,
    ) -> dict[str, Any]:
        now_dt, now = _utc(now_utc, "now_utc")
        starts_dt, starts = _utc(starts_at, "starts_at")
        ends_dt, ends = _utc(ends_at, "ends_at")
        if starts_dt <= now_dt or ends_dt <= starts_dt:
            raise WorkflowError("INVALID_MAINTENANCE_WINDOW")
        window_id = _identifier(window_id, "window_id")
        scope = _enum(scope, _SCOPES, "scope")
        logical = {"windowId": window_id, "scope": scope, "startsAt": starts, "endsAt": ends}

        def apply(state: dict[str, Any]) -> str:
            if window_id in state["maintenanceWindows"]:
                raise WorkflowError("DUPLICATE_RECORD")
            state["maintenanceWindows"][window_id] = {
                "id": window_id, "scope": scope, "startsAt": starts, "endsAt": ends, "state": "planned",
                "createdAt": now, "updatedAt": now, "revision": 1, "cancelledAt": None,
                "cancellationReason": None, "completedAt": None,
            }
            self._append_event(state, now=now, category="maintenance", entity_type="maintenanceWindows", entity_id=window_id, state_name="planned")
            return window_id

        return self._idempotent_mutation(
            operation="maintenance.create", operation_key=operation_key, logical=logical, now=now,
            entity_type="maintenanceWindows", apply=apply,
        )

    def cancel_maintenance_window(
        self,
        *,
        operation_key: str,
        window_id: str,
        expected_revision: int,
        reason_code: str,
        now_utc: str,
    ) -> dict[str, Any]:
        _now, now = _utc(now_utc, "now_utc")
        window_id = _identifier(window_id, "window_id")
        reason_code = _identifier(reason_code, "reason_code")
        logical = {"windowId": window_id, "expectedRevision": expected_revision, "reasonCode": reason_code}

        def apply(state: dict[str, Any]) -> str:
            record = self._record(state, "maintenanceWindows", window_id)
            self._assert_revision(record, expected_revision)
            if record.get("state") not in {"planned", "active"}:
                raise WorkflowError("WINDOW_NOT_CANCELLABLE")
            record["state"] = "cancelled"
            record["cancelledAt"] = now
            record["cancellationReason"] = reason_code
            self._touch(record, now)
            self._append_event(state, now=now, category="maintenance", entity_type="maintenanceWindows", entity_id=window_id, state_name="cancelled")
            return window_id

        return self._idempotent_mutation(
            operation="maintenance.cancel", operation_key=operation_key, logical=logical, now=now,
            entity_type="maintenanceWindows", apply=apply,
        )

    def create_configuration_change(
        self,
        *,
        operation_key: str,
        change_id: str,
        scope: str,
        baseline_digest: str,
        candidate_digest: str,
        maintenance_window_id: str | None,
        now_utc: str,
    ) -> dict[str, Any]:
        _now, now = _utc(now_utc, "now_utc")
        change_id = _identifier(change_id, "change_id")
        scope = _enum(scope, _SCOPES, "scope")
        baseline_digest = _digest(baseline_digest, "baseline_digest")
        candidate_digest = _digest(candidate_digest, "candidate_digest")
        if baseline_digest == candidate_digest:
            raise WorkflowError("NO_CONFIGURATION_DIFFERENCE")
        if maintenance_window_id is not None:
            maintenance_window_id = _identifier(maintenance_window_id, "maintenance_window_id")
        if scope == "production_planning" and maintenance_window_id is None:
            raise WorkflowError("MAINTENANCE_WINDOW_REQUIRED")
        logical = {
            "changeId": change_id, "scope": scope, "baselineDigest": baseline_digest,
            "candidateDigest": candidate_digest, "maintenanceWindowId": maintenance_window_id,
        }

        def apply(state: dict[str, Any]) -> str:
            if change_id in state["configurationChanges"]:
                raise WorkflowError("DUPLICATE_RECORD")
            if maintenance_window_id is not None:
                window = self._record(state, "maintenanceWindows", maintenance_window_id)
                if window.get("scope") != scope:
                    raise WorkflowError("MAINTENANCE_SCOPE_MISMATCH")
            state["configurationChanges"][change_id] = {
                "id": change_id, "scope": scope, "baselineDigest": baseline_digest,
                "candidateDigest": candidate_digest, "maintenanceWindowId": maintenance_window_id,
                "state": "proposed", "createdAt": now, "updatedAt": now, "revision": 1,
                "outcome": None, "evidenceDigest": None, "cancelledAt": None, "cancellationReason": None,
            }
            self._append_event(state, now=now, category="configuration", entity_type="configurationChanges", entity_id=change_id, state_name="proposed")
            return change_id

        return self._idempotent_mutation(
            operation="configuration.create", operation_key=operation_key, logical=logical, now=now,
            entity_type="configurationChanges", apply=apply,
        )

    def transition_configuration_change_test_only(
        self,
        *,
        operation_key: str,
        change_id: str,
        expected_revision: int,
        transition: str,
        evidence_digest: str | None,
        reason_code: str | None,
        now_utc: str,
        test_only: bool,
    ) -> dict[str, Any]:
        if test_only is not True:
            raise WorkflowError("TEST_ONLY_REQUIRED")
        _now, now = _utc(now_utc, "now_utc")
        change_id = _identifier(change_id, "change_id")
        transition = _enum(transition, frozenset({"approve", "report_applied", "report_failed", "cancel"}), "transition")
        if evidence_digest is not None:
            evidence_digest = _digest(evidence_digest, "evidence_digest")
        if reason_code is not None:
            reason_code = _identifier(reason_code, "reason_code")
        logical = {
            "changeId": change_id, "expectedRevision": expected_revision, "transition": transition,
            "evidenceDigest": evidence_digest, "reasonCode": reason_code, "testOnly": True,
        }

        def apply(state: dict[str, Any]) -> str:
            record = self._record(state, "configurationChanges", change_id)
            self._assert_revision(record, expected_revision)
            current = record.get("state")
            if transition == "approve":
                if current != "proposed":
                    raise WorkflowError("INVALID_CONFIGURATION_TRANSITION")
                window_id = record.get("maintenanceWindowId")
                if record.get("scope") == "production_planning":
                    if window_id is None or self._record(state, "maintenanceWindows", window_id).get("state") != "active":
                        raise WorkflowError("MAINTENANCE_NOT_ACTIVE")
                record["state"] = "approved_for_external_execution"
            elif transition == "cancel":
                if current not in {"proposed", "approved_for_external_execution"} or reason_code is None:
                    raise WorkflowError("INVALID_CONFIGURATION_TRANSITION")
                record["state"] = "cancelled"
                record["cancelledAt"] = now
                record["cancellationReason"] = reason_code
            else:
                if current != "approved_for_external_execution" or evidence_digest is None:
                    raise WorkflowError("INVALID_CONFIGURATION_TRANSITION")
                record["state"] = "outcome_reported"
                record["outcome"] = "reported_applied" if transition == "report_applied" else "reported_failed"
                record["evidenceDigest"] = evidence_digest
            self._touch(record, now)
            self._append_event(state, now=now, category="configuration", entity_type="configurationChanges", entity_id=change_id, state_name=record["state"])
            return change_id

        return self._idempotent_mutation(
            operation="configuration.transition_test_only", operation_key=operation_key, logical=logical, now=now,
            entity_type="configurationChanges", apply=apply,
        )

    def create_release_candidate(
        self,
        *,
        operation_key: str,
        candidate_id: str,
        build_ref: str,
        artifact_digest: str,
        rollback_target_ref: str,
        required_checks: Sequence[str],
        now_utc: str,
    ) -> dict[str, Any]:
        _now, now = _utc(now_utc, "now_utc")
        candidate_id = _identifier(candidate_id, "candidate_id")
        build_ref = _identifier(build_ref, "build_ref")
        artifact_digest = _digest(artifact_digest, "artifact_digest")
        rollback_target_ref = _identifier(rollback_target_ref, "rollback_target_ref")
        if isinstance(required_checks, (str, bytes, bytearray)) or not isinstance(required_checks, Sequence):
            raise WorkflowError("INVALID_REQUIRED_CHECKS")
        checks = [_identifier(value, "required_check") for value in required_checks]
        if not checks or len(checks) > MAX_REQUIRED_CHECKS or len(set(checks)) != len(checks):
            raise WorkflowError("INVALID_REQUIRED_CHECKS")
        logical = {
            "candidateId": candidate_id, "buildRef": build_ref, "artifactDigest": artifact_digest,
            "rollbackTargetRef": rollback_target_ref, "requiredChecks": checks,
        }

        def apply(state: dict[str, Any]) -> str:
            if candidate_id in state["releaseCandidates"]:
                raise WorkflowError("DUPLICATE_RECORD")
            state["releaseCandidates"][candidate_id] = {
                "id": candidate_id, "buildRef": build_ref, "artifactDigest": artifact_digest,
                "rollbackTargetRef": rollback_target_ref, "requiredChecks": list(checks),
                "acceptanceState": "pending", "acceptanceChecks": {}, "rollbackState": "not_requested",
                "rollbackEvidenceDigest": None, "createdAt": now, "updatedAt": now, "revision": 1,
            }
            self._append_event(state, now=now, category="release", entity_type="releaseCandidates", entity_id=candidate_id, state_name="pending")
            return candidate_id

        return self._idempotent_mutation(
            operation="release.create", operation_key=operation_key, logical=logical, now=now,
            entity_type="releaseCandidates", apply=apply,
        )

    def record_release_acceptance_test_only(
        self,
        *,
        operation_key: str,
        candidate_id: str,
        expected_revision: int,
        checks: Sequence[Mapping[str, Any]],
        now_utc: str,
        test_only: bool,
    ) -> dict[str, Any]:
        if test_only is not True:
            raise WorkflowError("TEST_ONLY_REQUIRED")
        _now, now = _utc(now_utc, "now_utc")
        candidate_id = _identifier(candidate_id, "candidate_id")
        if isinstance(checks, (str, bytes, bytearray)) or not isinstance(checks, Sequence) or len(checks) > MAX_REQUIRED_CHECKS:
            raise WorkflowError("INVALID_ACCEPTANCE_CHECKS")
        normalized: dict[str, str] = {}
        for raw in checks:
            if not isinstance(raw, Mapping):
                raise WorkflowError("INVALID_ACCEPTANCE_CHECKS")
            row = dict(raw)
            if set(row) != {"checkId", "state"}:
                raise WorkflowError("INVALID_ACCEPTANCE_CHECKS")
            check_id = _identifier(row.get("checkId"), "check_id")
            if check_id in normalized:
                raise WorkflowError("INVALID_ACCEPTANCE_CHECKS")
            normalized[check_id] = _enum(row.get("state"), _CHECK_STATES, "check_state")
        logical = {
            "candidateId": candidate_id, "expectedRevision": expected_revision,
            "checks": [{"checkId": key, "state": normalized[key]} for key in sorted(normalized)], "testOnly": True,
        }

        def apply(state: dict[str, Any]) -> str:
            record = self._record(state, "releaseCandidates", candidate_id)
            self._assert_revision(record, expected_revision)
            if record.get("acceptanceState") in {"accepted", "rejected"}:
                raise WorkflowError("ACCEPTANCE_FINAL")
            required = record.get("requiredChecks")
            if not isinstance(required, list) or set(normalized) != set(required):
                raise WorkflowError("ACCEPTANCE_CHECKSET_MISMATCH")
            if any(value == "fail" for value in normalized.values()):
                acceptance_state = "rejected"
            elif all(value == "pass" for value in normalized.values()):
                acceptance_state = "accepted"
            else:
                acceptance_state = "incomplete"
            record["acceptanceChecks"] = dict(normalized)
            record["acceptanceState"] = acceptance_state
            self._touch(record, now)
            self._append_event(state, now=now, category="release", entity_type="releaseCandidates", entity_id=candidate_id, state_name=acceptance_state)
            return candidate_id

        return self._idempotent_mutation(
            operation="release.acceptance_test_only", operation_key=operation_key, logical=logical, now=now,
            entity_type="releaseCandidates", apply=apply,
        )

    def record_release_rollback_test_only(
        self,
        *,
        operation_key: str,
        candidate_id: str,
        expected_revision: int,
        transition: str,
        evidence_digest: str | None,
        now_utc: str,
        test_only: bool,
    ) -> dict[str, Any]:
        if test_only is not True:
            raise WorkflowError("TEST_ONLY_REQUIRED")
        _now, now = _utc(now_utc, "now_utc")
        candidate_id = _identifier(candidate_id, "candidate_id")
        transition = _enum(transition, frozenset({"request", "report_recovered", "report_failed"}), "rollback_transition")
        if evidence_digest is not None:
            evidence_digest = _digest(evidence_digest, "evidence_digest")
        logical = {
            "candidateId": candidate_id, "expectedRevision": expected_revision, "transition": transition,
            "evidenceDigest": evidence_digest, "testOnly": True,
        }

        def apply(state: dict[str, Any]) -> str:
            record = self._record(state, "releaseCandidates", candidate_id)
            self._assert_revision(record, expected_revision)
            rollback_state = record.get("rollbackState")
            if transition == "request":
                if record.get("acceptanceState") != "accepted" or rollback_state != "not_requested":
                    raise WorkflowError("ROLLBACK_NOT_ELIGIBLE")
                record["rollbackState"] = "requested"
            else:
                if rollback_state != "requested" or evidence_digest is None:
                    raise WorkflowError("INVALID_ROLLBACK_TRANSITION")
                record["rollbackState"] = "recovery_reported" if transition == "report_recovered" else "failed_reported"
                record["rollbackEvidenceDigest"] = evidence_digest
            self._touch(record, now)
            self._append_event(state, now=now, category="release", entity_type="releaseCandidates", entity_id=candidate_id, state_name=record["rollbackState"])
            return candidate_id

        return self._idempotent_mutation(
            operation="release.rollback_test_only", operation_key=operation_key, logical=logical, now=now,
            entity_type="releaseCandidates", apply=apply,
        )

    def register_backup(
        self,
        *,
        operation_key: str,
        backup_id: str,
        backup_digest: str,
        byte_count: int,
        created_at: str,
        retention_until: str,
        integrity_state: str,
        recovery_state: str,
        data_classification: str,
        now_utc: str,
    ) -> dict[str, Any]:
        now_dt, now = _utc(now_utc, "now_utc")
        created_dt, created = _utc(created_at, "created_at")
        retention_dt, retention = _utc(retention_until, "retention_until")
        if created_dt > now_dt or retention_dt <= created_dt:
            raise WorkflowError("INVALID_BACKUP_RETENTION")
        backup_id = _identifier(backup_id, "backup_id")
        backup_digest = _digest(backup_digest, "backup_digest")
        byte_count = _positive_int(byte_count, "byte_count", MAX_BYTE_COUNT)
        integrity_state = _enum(integrity_state, _BACKUP_INTEGRITY_STATES, "integrity_state")
        recovery_state = _enum(recovery_state, _BACKUP_RECOVERY_STATES, "recovery_state")
        data_classification = _enum(data_classification, _BACKUP_DATA_CLASSES, "data_classification")
        logical = {
            "backupId": backup_id, "backupDigest": backup_digest, "byteCount": byte_count,
            "createdAt": created, "retentionUntil": retention, "integrityState": integrity_state,
            "recoveryState": recovery_state, "dataClassification": data_classification,
        }

        def apply(state: dict[str, Any]) -> str:
            if backup_id in state["backups"]:
                raise WorkflowError("DUPLICATE_RECORD")
            retained = retention_dt > now_dt
            state["backups"][backup_id] = {
                "id": backup_id, "backupDigest": backup_digest, "byteCount": byte_count,
                "createdAt": created, "retentionUntil": retention, "integrityState": integrity_state,
                "recoveryState": recovery_state, "dataClassification": data_classification,
                "retentionState": "retained" if retained else "retention_expired",
                "expiredAt": None if retained else now, "revision": 1,
            }
            self._append_event(state, now=now, category="backup", entity_type="backups", entity_id=backup_id, state_name=state["backups"][backup_id]["retentionState"])
            return backup_id

        return self._idempotent_mutation(
            operation="backup.register", operation_key=operation_key, logical=logical, now=now,
            entity_type="backups", apply=apply,
        )

    def start_restore_drill(
        self,
        *,
        operation_key: str,
        drill_id: str,
        backup_id: str,
        isolated_environment_ref: str,
        cleanup_due_at: str,
        now_utc: str,
    ) -> dict[str, Any]:
        now_dt, now = _utc(now_utc, "now_utc")
        cleanup_dt, cleanup = _utc(cleanup_due_at, "cleanup_due_at")
        if cleanup_dt <= now_dt:
            raise WorkflowError("INVALID_CLEANUP_DEADLINE")
        drill_id = _identifier(drill_id, "drill_id")
        backup_id = _identifier(backup_id, "backup_id")
        isolated_environment_ref = _identifier(isolated_environment_ref, "isolated_environment_ref")
        logical = {
            "drillId": drill_id, "backupId": backup_id, "isolatedEnvironmentRef": isolated_environment_ref,
            "cleanupDueAt": cleanup,
        }

        def apply(state: dict[str, Any]) -> str:
            if drill_id in state["restoreDrills"]:
                raise WorkflowError("DUPLICATE_RECORD")
            backup = self._record(state, "backups", backup_id)
            if (
                backup.get("retentionState") != "retained"
                or backup.get("retentionUntil") <= now
                or backup.get("integrityState") != "verified"
                or backup.get("recoveryState") != "restorable"
            ):
                raise WorkflowError("BACKUP_NOT_DRILL_ELIGIBLE")
            state["restoreDrills"][drill_id] = {
                "id": drill_id, "backupId": backup_id, "isolatedEnvironmentRef": isolated_environment_ref,
                "cleanupDueAt": cleanup, "state": "planned", "restoreEvidenceDigest": None,
                "validationEvidenceDigest": None, "cleanupReceiptDigest": None, "failureCode": None,
                "createdAt": now, "updatedAt": now, "revision": 1, "overdueAt": None,
            }
            self._append_event(state, now=now, category="restore", entity_type="restoreDrills", entity_id=drill_id, state_name="planned")
            return drill_id

        return self._idempotent_mutation(
            operation="restore.start", operation_key=operation_key, logical=logical, now=now,
            entity_type="restoreDrills", apply=apply,
        )

    def transition_restore_drill_test_only(
        self,
        *,
        operation_key: str,
        drill_id: str,
        expected_revision: int,
        transition: str,
        evidence_digest: str | None,
        failure_code: str | None,
        now_utc: str,
        test_only: bool,
    ) -> dict[str, Any]:
        if test_only is not True:
            raise WorkflowError("TEST_ONLY_REQUIRED")
        _now, now = _utc(now_utc, "now_utc")
        drill_id = _identifier(drill_id, "drill_id")
        transition = _enum(
            transition,
            frozenset({"start", "report_restored", "report_validated", "report_cleaned_up", "report_failed"}),
            "restore_transition",
        )
        if evidence_digest is not None:
            evidence_digest = _digest(evidence_digest, "evidence_digest")
        if failure_code is not None:
            failure_code = _identifier(failure_code, "failure_code")
        logical = {
            "drillId": drill_id, "expectedRevision": expected_revision, "transition": transition,
            "evidenceDigest": evidence_digest, "failureCode": failure_code, "testOnly": True,
        }

        def apply(state: dict[str, Any]) -> str:
            record = self._record(state, "restoreDrills", drill_id)
            self._assert_revision(record, expected_revision)
            current = record.get("state")
            if transition == "start":
                if current != "planned":
                    raise WorkflowError("INVALID_RESTORE_TRANSITION")
                record["state"] = "running"
            elif transition == "report_restored":
                if current != "running" or evidence_digest is None:
                    raise WorkflowError("INVALID_RESTORE_TRANSITION")
                record["state"] = "restored"
                record["restoreEvidenceDigest"] = evidence_digest
            elif transition == "report_validated":
                if current != "restored" or evidence_digest is None:
                    raise WorkflowError("INVALID_RESTORE_TRANSITION")
                record["state"] = "validated"
                record["validationEvidenceDigest"] = evidence_digest
            elif transition == "report_cleaned_up":
                if current != "validated" or evidence_digest is None:
                    raise WorkflowError("INVALID_RESTORE_TRANSITION")
                record["state"] = "cleaned_up"
                record["cleanupReceiptDigest"] = evidence_digest
            else:
                if current in _TERMINAL_DRILL_STATES or failure_code is None:
                    raise WorkflowError("INVALID_RESTORE_TRANSITION")
                record["state"] = "failed"
                record["failureCode"] = failure_code
            self._touch(record, now)
            self._append_event(state, now=now, category="restore", entity_type="restoreDrills", entity_id=drill_id, state_name=record["state"])
            return drill_id

        return self._idempotent_mutation(
            operation="restore.transition_test_only", operation_key=operation_key, logical=logical, now=now,
            entity_type="restoreDrills", apply=apply,
        )

    def tick_test_only(self, *, now_utc: str, test_only: bool) -> dict[str, Any]:
        """Apply deterministic local lifecycle transitions; it cannot execute work."""

        if test_only is not True:
            raise WorkflowError("TEST_ONLY_REQUIRED")
        now_dt, now = _utc(now_utc, "now_utc")
        changed: dict[str, int] = {
            "audienceExpired": 0, "schedulesActivated": 0, "schedulesExpired": 0,
            "schedulesBlocked": 0, "windowsActivated": 0, "windowsCompleted": 0,
            "backupsExpired": 0, "drillsOverdue": 0, "idempotencyPruned": 0,
        }
        with self._lock:
            state = self._load()
            for record in state["audienceSeals"].values():
                if record.get("state") == "sealed" and record.get("expiresAt") <= now:
                    record["state"] = "expired"
                    record["expiredAt"] = now
                    self._touch(record, now)
                    changed["audienceExpired"] += 1
                    self._append_event(state, now=now, category="audience", entity_type="audienceSeals", entity_id=record["id"], state_name="expired")
            for record in state["campaignSchedules"].values():
                status = record.get("state")
                if status == "scheduled":
                    seal = self._record(state, "audienceSeals", record["audienceSealId"])
                    if seal.get("state") != "sealed" or seal.get("expiresAt") <= now:
                        record["state"] = "blocked"
                        record["blockedReason"] = "audience_seal_expired"
                        self._touch(record, now)
                        changed["schedulesBlocked"] += 1
                    elif record.get("expiresAt") <= now:
                        record["state"] = "expired"
                        record["expiredAt"] = now
                        self._touch(record, now)
                        changed["schedulesExpired"] += 1
                    elif record.get("publishAt") <= now:
                        record["state"] = "active"
                        self._touch(record, now)
                        changed["schedulesActivated"] += 1
                    else:
                        continue
                    self._append_event(state, now=now, category="campaign", entity_type="campaignSchedules", entity_id=record["id"], state_name=record["state"])
                elif status == "active" and record.get("expiresAt") <= now:
                    record["state"] = "expired"
                    record["expiredAt"] = now
                    self._touch(record, now)
                    changed["schedulesExpired"] += 1
                    self._append_event(state, now=now, category="campaign", entity_type="campaignSchedules", entity_id=record["id"], state_name="expired")
            for record in state["maintenanceWindows"].values():
                status = record.get("state")
                if status == "planned" and record.get("endsAt") <= now:
                    record["state"] = "completed"
                    record["completedAt"] = now
                    self._touch(record, now)
                    changed["windowsCompleted"] += 1
                elif status == "planned" and record.get("startsAt") <= now:
                    record["state"] = "active"
                    self._touch(record, now)
                    changed["windowsActivated"] += 1
                elif status == "active" and record.get("endsAt") <= now:
                    record["state"] = "completed"
                    record["completedAt"] = now
                    self._touch(record, now)
                    changed["windowsCompleted"] += 1
                else:
                    continue
                self._append_event(state, now=now, category="maintenance", entity_type="maintenanceWindows", entity_id=record["id"], state_name=record["state"])
            for record in state["backups"].values():
                if record.get("retentionState") == "retained" and record.get("retentionUntil") <= now:
                    record["retentionState"] = "retention_expired"
                    record["expiredAt"] = now
                    self._touch(record, now)
                    changed["backupsExpired"] += 1
                    self._append_event(state, now=now, category="backup", entity_type="backups", entity_id=record["id"], state_name="retention_expired")
            for record in state["restoreDrills"].values():
                if record.get("state") not in _TERMINAL_DRILL_STATES and record.get("cleanupDueAt") <= now:
                    record["state"] = "cleanup_overdue"
                    record["overdueAt"] = now
                    self._touch(record, now)
                    changed["drillsOverdue"] += 1
                    self._append_event(state, now=now, category="restore", entity_type="restoreDrills", entity_id=record["id"], state_name="cleanup_overdue")
            cutoff = now_dt - timedelta(seconds=IDEMPOTENCY_RETENTION_SECONDS)
            for operation_key, record in list(state["idempotency"].items()):
                recorded_at, _recorded_text = _utc(record.get("recordedAt"), "stored_idempotency_time")
                if recorded_at < cutoff:
                    del state["idempotency"][operation_key]
                    changed["idempotencyPruned"] += 1
            if any(changed.values()):
                self._save(state, now)
            return {"testOnly": True, "at": now, "changed": changed, "actionAuthority": False}

    def read_projection(self, *, now_utc: str, limit: int = 100) -> dict[str, Any]:
        """Return safe record projections without triggering time transitions or I/O beyond a read."""

        _now, now = _utc(now_utc, "now_utc")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 200:
            raise WorkflowError("INVALID_LIMIT")
        with self._lock:
            state = self._load()
            def ordered(collection: str, projector: Callable[[Mapping[str, Any]], dict[str, Any]]) -> list[dict[str, Any]]:
                rows = list(state[collection].values())
                rows.sort(key=lambda row: (str(row.get("createdAt") or ""), str(row.get("id") or "")), reverse=True)
                return [projector(row) for row in rows[:limit]]
            calendar: list[dict[str, Any]] = []
            for record in state["campaignSchedules"].values():
                calendar.append({"kind": "campaign_publish", "recordId": record["id"], "at": record["publishAt"], "state": record["state"]})
            for record in state["maintenanceWindows"].values():
                calendar.append({"kind": "maintenance_start", "recordId": record["id"], "at": record["startsAt"], "state": record["state"]})
            for record in state["backups"].values():
                calendar.append({"kind": "backup_retention", "recordId": record["id"], "at": record["retentionUntil"], "state": record["retentionState"]})
            for record in state["restoreDrills"].values():
                calendar.append({"kind": "restore_cleanup_due", "recordId": record["id"], "at": record["cleanupDueAt"], "state": record["state"]})
            calendar.sort(key=lambda row: (row["at"], row["kind"], row["recordId"]))
            return {
                "schemaVersion": SCHEMA_VERSION,
                "generatedAt": now,
                "storeRevision": state["revision"],
                "authority": {
                    "readOnlyProjection": True,
                    "scheduler": False,
                    "delivery": False,
                    "configurationApply": False,
                    "promotion": False,
                    "rollback": False,
                    "backupCreateOrRestore": False,
                    "productionTransport": False,
                },
                "audienceSeals": ordered("audienceSeals", self._project_audience),
                "campaignSchedules": ordered("campaignSchedules", self._project_schedule),
                "configurationChanges": ordered("configurationChanges", self._project_configuration),
                "maintenanceWindows": ordered("maintenanceWindows", self._project_window),
                "releaseCandidates": ordered("releaseCandidates", self._project_release),
                "backups": ordered("backups", self._project_backup),
                "restoreDrills": ordered("restoreDrills", self._project_drill),
                "calendar": calendar[:limit],
                "events": [_copy(row) for row in state["eventLog"][-limit:]],
                "retention": {
                    "idempotencyMaximumSeconds": IDEMPOTENCY_RETENTION_SECONDS,
                    "idempotencyRetainedCount": len(state["idempotency"]),
                    "expiredBackupMetadataRetained": True,
                },
                "boundary": (
                    "These are local workflow records only. Test-only ticks and transitions never schedule, "
                    "send, apply, promote, roll back, create, delete, restore, or contact a server."
                ),
            }


def open_operator_command_center_workflows(
    state_root: str | os.PathLike[str],
) -> OperatorCommandCenterWorkflows:
    """Open the explicit local JSON workflow ledger for a future server integration.

    This convenience factory performs no network setup, server configuration,
    scheduler registration, or state mutation beyond the class's documented
    local-root setup.  Consumers should call ``read_projection`` for the safe
    UI model and supply explicit UTC timestamps to every write/transition.
    """

    return OperatorCommandCenterWorkflows(state_root)


__all__ = [
    "IDEMPOTENCY_RETENTION_SECONDS",
    "OperatorCommandCenterWorkflows",
    "SCHEMA_VERSION",
    "WorkflowError",
    "WorkflowStoreError",
    "open_operator_command_center_workflows",
]
