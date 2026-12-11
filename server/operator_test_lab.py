"""Pure, fixture-only evidence contracts for the Spirit Ops Test Lab.

The Test Lab is deliberately an evidence model, not a process controller.  It
never starts or stops a server, opens a socket, reads a production state file,
contacts a host, or persists a lifecycle transition.  A caller may use the
pure helpers below to compose a small record under a separately verified local
fixture root, then expose only :func:`project_test_lab` through a local-only
read route.

Every accepted record proves only that its supplied declaration is internally
consistent.  In particular, loopback-only, synthetic-data, and cleanup facts
remain *reported* until an isolated launcher independently verifies them.  The
schema intentionally has no endpoint URL, filesystem path, player identity,
credential, request body, or arbitrary text field, so it cannot become a
backdoor for a production "test mode".
"""

from __future__ import annotations

import copy
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
import hashlib
import json
import os
import re
from typing import Any


SCHEMA_VERSION = 1
MAX_EVIDENCE_BYTES = 96 * 1024
MAX_RUNS = 64
MAX_CHECKS_PER_RUN = 32

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

_ROOT_FIELDS = frozenset({
    "schemaVersion", "recordId", "observedAt", "labId", "fixtureEpoch",
    "sourceRevision", "fixtureDataDigest", "isolation", "lifecycle", "runs",
    "cleanup",
})
_ISOLATION_FIELDS = frozenset({
    "environmentClass", "dataClassification", "loopbackOnly", "productionTransport",
    "productionStateCopied", "productionSecretsCopied", "mutationsEnabled",
    "processLifecycleAuthority",
})
_LIFECYCLE_FIELDS = frozenset({
    "state", "createdAt", "activatedAt", "expiresAt", "stateChangedAt",
})
_CLEANUP_FIELDS = frozenset({"state", "requestedAt", "completedAt", "receiptSha256"})
_RUN_FIELDS = frozenset({
    "runId", "fixtureEpoch", "kind", "startedAt", "completedAt", "outcome",
    "evidenceDigest", "checks",
})
_CHECK_FIELDS = frozenset({"id", "state", "evidenceDigest"})

_ENVIRONMENT_CLASS = "isolated_disposable_fixture"
_DATA_CLASSES = frozenset({"synthetic_fixture_only", "sanitized_disposable_fixture_only"})
_LIFECYCLE_STATES = frozenset({
    "planned", "active", "evidence_collected", "cleanup_pending", "disposed", "expired",
})
_CLEANUP_STATES = frozenset({"not_requested", "pending", "reported_complete"})
_RUN_KINDS = frozenset({
    "server_contract", "control_plane_read", "browser_projection", "emulator_device",
    "recovery_fixture",
})
_RUN_OUTCOMES = frozenset({"passed", "failed", "partial"})
_CHECK_STATES = frozenset({"pass", "fail", "not_collected"})
_TRANSITIONS = frozenset({"activate", "record_evidence", "request_cleanup", "report_disposed", "mark_expired"})


class TestLabContractError(ValueError):
    """A stable, detail-free rejection from the pure fixture-only contract."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _fail(code: str) -> None:
    raise TestLabContractError(code)


def _copy(value: Any) -> Any:
    return copy.deepcopy(value)


def _object(value: Any, code: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        _fail(code)
    return dict(value)


def _exact_fields(value: Any, fields: frozenset[str], code: str) -> dict[str, Any]:
    row = _object(value, code)
    if set(row) != fields:
        _fail(code)
    return row


def _identifier(value: Any, code: str) -> str:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        _fail(code)
    return value


def _digest(value: Any, code: str) -> str:
    if not isinstance(value, str) or not _DIGEST_RE.fullmatch(value):
        _fail(code)
    return value


def _optional_digest(value: Any, code: str) -> str | None:
    if value is None:
        return None
    return _digest(value, code)


def _utc(value: Any, code: str) -> tuple[datetime, str]:
    if not isinstance(value, str) or not _UTC_RE.fullmatch(value):
        _fail(code)
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        _fail(code)
    if parsed.strftime("%Y-%m-%dT%H:%M:%SZ") != value:
        _fail(code)
    return parsed, value


def _optional_utc(value: Any, code: str) -> tuple[datetime | None, str | None]:
    if value is None:
        return None, None
    return _utc(value, code)


def _require_test_only(test_only: bool) -> None:
    if test_only is not True:
        _fail("TEST_ONLY_REQUIRED")


def _normalize_isolation(value: Any) -> dict[str, Any]:
    row = _exact_fields(value, _ISOLATION_FIELDS, "INVALID_ISOLATION")
    if row.get("environmentClass") != _ENVIRONMENT_CLASS:
        _fail("INVALID_ISOLATION")
    if row.get("dataClassification") not in _DATA_CLASSES:
        _fail("INVALID_ISOLATION")
    if row.get("loopbackOnly") is not True:
        _fail("INVALID_ISOLATION")
    for field in (
        "productionTransport", "productionStateCopied", "productionSecretsCopied",
        "mutationsEnabled", "processLifecycleAuthority",
    ):
        if row.get(field) is not False:
            _fail("INVALID_ISOLATION")
    return {
        "environmentClass": _ENVIRONMENT_CLASS,
        "dataClassification": str(row["dataClassification"]),
        "loopbackOnly": True,
        "productionTransport": False,
        "productionStateCopied": False,
        "productionSecretsCopied": False,
        "mutationsEnabled": False,
        "processLifecycleAuthority": False,
    }


def _normalize_cleanup(value: Any, *, observed_at: datetime) -> dict[str, Any]:
    row = _exact_fields(value, _CLEANUP_FIELDS, "INVALID_CLEANUP")
    state = row.get("state")
    if state not in _CLEANUP_STATES:
        _fail("INVALID_CLEANUP")
    requested_dt, requested_at = _optional_utc(row.get("requestedAt"), "INVALID_CLEANUP")
    completed_dt, completed_at = _optional_utc(row.get("completedAt"), "INVALID_CLEANUP")
    receipt = _optional_digest(row.get("receiptSha256"), "INVALID_CLEANUP")
    if state == "not_requested":
        if requested_at is not None or completed_at is not None or receipt is not None:
            _fail("INVALID_CLEANUP")
    elif state == "pending":
        if requested_at is None or completed_at is not None or receipt is not None or requested_dt > observed_at:
            _fail("INVALID_CLEANUP")
    else:
        if (requested_at is None or completed_at is None or receipt is None
                or requested_dt > completed_dt or completed_dt > observed_at):
            _fail("INVALID_CLEANUP")
    return {
        "state": state,
        "requestedAt": requested_at,
        "completedAt": completed_at,
        "receiptSha256": receipt,
    }


def _normalize_check(value: Any) -> dict[str, Any]:
    row = _exact_fields(value, _CHECK_FIELDS, "INVALID_RUN_CHECK")
    check_id = _identifier(row.get("id"), "INVALID_RUN_CHECK")
    state = row.get("state")
    if state not in _CHECK_STATES:
        _fail("INVALID_RUN_CHECK")
    digest = _optional_digest(row.get("evidenceDigest"), "INVALID_RUN_CHECK")
    if state == "pass" and digest is None:
        _fail("INVALID_RUN_CHECK")
    if state == "not_collected" and digest is not None:
        _fail("INVALID_RUN_CHECK")
    return {"id": check_id, "state": state, "evidenceDigest": digest}


def _normalize_run(value: Any, *, fixture_epoch: str, observed_at: datetime) -> dict[str, Any]:
    row = _exact_fields(value, _RUN_FIELDS, "INVALID_TEST_RUN")
    run_id = _identifier(row.get("runId"), "INVALID_TEST_RUN")
    if _identifier(row.get("fixtureEpoch"), "INVALID_TEST_RUN") != fixture_epoch:
        _fail("RUN_FIXTURE_EPOCH_MISMATCH")
    kind = row.get("kind")
    outcome = row.get("outcome")
    if kind not in _RUN_KINDS or outcome not in _RUN_OUTCOMES:
        _fail("INVALID_TEST_RUN")
    started_dt, started_at = _utc(row.get("startedAt"), "INVALID_TEST_RUN")
    completed_dt, completed_at = _utc(row.get("completedAt"), "INVALID_TEST_RUN")
    if started_dt > completed_dt or completed_dt > observed_at:
        _fail("INVALID_TEST_RUN")
    evidence_digest = _digest(row.get("evidenceDigest"), "INVALID_TEST_RUN")
    raw_checks = row.get("checks")
    if isinstance(raw_checks, (str, bytes, bytearray)) or not isinstance(raw_checks, Sequence):
        _fail("INVALID_TEST_RUN")
    if not raw_checks or len(raw_checks) > MAX_CHECKS_PER_RUN:
        _fail("INVALID_TEST_RUN")
    checks = [_normalize_check(item) for item in raw_checks]
    if len({item["id"] for item in checks}) != len(checks):
        _fail("INVALID_TEST_RUN")
    states = {item["state"] for item in checks}
    if outcome == "passed" and states != {"pass"}:
        _fail("INVALID_TEST_RUN")
    if outcome == "failed" and "fail" not in states:
        _fail("INVALID_TEST_RUN")
    return {
        "runId": run_id,
        "fixtureEpoch": fixture_epoch,
        "kind": kind,
        "startedAt": started_at,
        "completedAt": completed_at,
        "outcome": outcome,
        "evidenceDigest": evidence_digest,
        "checks": checks,
    }


def _normalize_record(value: Any) -> dict[str, Any]:
    row = _exact_fields(value, _ROOT_FIELDS, "INVALID_TEST_LAB_RECORD")
    if row.get("schemaVersion") != SCHEMA_VERSION:
        _fail("INVALID_TEST_LAB_RECORD")
    record_id = _identifier(row.get("recordId"), "INVALID_TEST_LAB_RECORD")
    observed_dt, observed_at = _utc(row.get("observedAt"), "INVALID_TEST_LAB_RECORD")
    lab_id = _identifier(row.get("labId"), "INVALID_TEST_LAB_RECORD")
    fixture_epoch = _identifier(row.get("fixtureEpoch"), "INVALID_TEST_LAB_RECORD")
    source_revision = _identifier(row.get("sourceRevision"), "INVALID_TEST_LAB_RECORD")
    fixture_data_digest = _digest(row.get("fixtureDataDigest"), "INVALID_TEST_LAB_RECORD")
    isolation = _normalize_isolation(row.get("isolation"))

    lifecycle = _exact_fields(row.get("lifecycle"), _LIFECYCLE_FIELDS, "INVALID_LIFECYCLE")
    state = lifecycle.get("state")
    if state not in _LIFECYCLE_STATES:
        _fail("INVALID_LIFECYCLE")
    created_dt, created_at = _utc(lifecycle.get("createdAt"), "INVALID_LIFECYCLE")
    activated_dt, activated_at = _optional_utc(lifecycle.get("activatedAt"), "INVALID_LIFECYCLE")
    expires_dt, expires_at = _utc(lifecycle.get("expiresAt"), "INVALID_LIFECYCLE")
    changed_dt, changed_at = _utc(lifecycle.get("stateChangedAt"), "INVALID_LIFECYCLE")
    if (expires_dt <= created_dt or changed_dt < created_dt or changed_dt > observed_dt
            or (activated_dt is not None and (activated_dt < created_dt or activated_dt > expires_dt))):
        _fail("INVALID_LIFECYCLE")

    raw_runs = row.get("runs")
    if isinstance(raw_runs, (str, bytes, bytearray)) or not isinstance(raw_runs, Sequence):
        _fail("INVALID_TEST_LAB_RECORD")
    if len(raw_runs) > MAX_RUNS:
        _fail("INVALID_TEST_LAB_RECORD")
    runs = [_normalize_run(item, fixture_epoch=fixture_epoch, observed_at=observed_dt) for item in raw_runs]
    if len({item["runId"] for item in runs}) != len(runs):
        _fail("INVALID_TEST_LAB_RECORD")
    cleanup = _normalize_cleanup(row.get("cleanup"), observed_at=observed_dt)

    if state == "planned":
        if activated_at is not None or runs or cleanup["state"] != "not_requested":
            _fail("INVALID_LIFECYCLE")
    elif state == "active":
        if activated_at is None or runs or cleanup["state"] != "not_requested":
            _fail("INVALID_LIFECYCLE")
    elif state == "evidence_collected":
        if activated_at is None or not runs or cleanup["state"] != "not_requested":
            _fail("INVALID_LIFECYCLE")
    elif state == "cleanup_pending":
        if cleanup["state"] != "pending":
            _fail("INVALID_LIFECYCLE")
    elif state == "disposed":
        if cleanup["state"] != "reported_complete":
            _fail("INVALID_LIFECYCLE")
    elif state == "expired":
        if changed_dt < expires_dt or cleanup["state"] != "not_requested":
            _fail("INVALID_LIFECYCLE")

    return {
        "schemaVersion": SCHEMA_VERSION,
        "recordId": record_id,
        "observedAt": observed_at,
        "labId": lab_id,
        "fixtureEpoch": fixture_epoch,
        "sourceRevision": source_revision,
        "fixtureDataDigest": fixture_data_digest,
        "isolation": isolation,
        "lifecycle": {
            "state": state,
            "createdAt": created_at,
            "activatedAt": activated_at,
            "expiresAt": expires_at,
            "stateChangedAt": changed_at,
        },
        "runs": runs,
        "cleanup": cleanup,
    }


def create_test_lab_record(
    *,
    record_id: str,
    lab_id: str,
    fixture_epoch: str,
    source_revision: str,
    fixture_data_digest: str,
    isolation: Mapping[str, Any],
    expires_at: str,
    now_utc: str,
    test_only: bool,
) -> dict[str, Any]:
    """Create an in-memory, explicitly fixture-only Test Lab lifecycle record.

    This helper is intentionally pure.  The returned record is not written to
    disk and cannot launch, configure, mutate, or connect to a fixture.
    """

    _require_test_only(test_only)
    _now, now = _utc(now_utc, "INVALID_NOW")
    expires_dt, expires = _utc(expires_at, "INVALID_EXPIRY")
    if expires_dt <= _now:
        _fail("INVALID_EXPIRY")
    result = {
        "schemaVersion": SCHEMA_VERSION,
        "recordId": _identifier(record_id, "INVALID_RECORD_ID"),
        "observedAt": now,
        "labId": _identifier(lab_id, "INVALID_LAB_ID"),
        "fixtureEpoch": _identifier(fixture_epoch, "INVALID_FIXTURE_EPOCH"),
        "sourceRevision": _identifier(source_revision, "INVALID_SOURCE_REVISION"),
        "fixtureDataDigest": _digest(fixture_data_digest, "INVALID_FIXTURE_DATA_DIGEST"),
        "isolation": _normalize_isolation(isolation),
        "lifecycle": {
            "state": "planned",
            "createdAt": now,
            "activatedAt": None,
            "expiresAt": expires,
            "stateChangedAt": now,
        },
        "runs": [],
        "cleanup": {
            "state": "not_requested",
            "requestedAt": None,
            "completedAt": None,
            "receiptSha256": None,
        },
    }
    return _normalize_record(result)


def advance_test_lab_lifecycle(
    record: Mapping[str, Any],
    *,
    transition: str,
    now_utc: str,
    test_only: bool,
    run: Mapping[str, Any] | None = None,
    cleanup_receipt_sha256: str | None = None,
) -> dict[str, Any]:
    """Return one pure, validated fixture-lifecycle transition.

    A future local fixture adapter may persist the returned record only after it
    independently checks its owned root and loopback process.  This function
    does neither and has no action authority even when ``test_only`` is true.
    """

    _require_test_only(test_only)
    if transition not in _TRANSITIONS:
        _fail("INVALID_TEST_LAB_TRANSITION")
    now_dt, now = _utc(now_utc, "INVALID_NOW")
    next_record = _normalize_record(record)
    lifecycle = next_record["lifecycle"]
    state = lifecycle["state"]
    expires_dt, _expires_at = _utc(lifecycle["expiresAt"], "INVALID_LIFECYCLE")

    if transition != "record_evidence" and run is not None:
        _fail("UNEXPECTED_TEST_RUN")
    if transition != "report_disposed" and cleanup_receipt_sha256 is not None:
        _fail("UNEXPECTED_CLEANUP_RECEIPT")

    if transition == "activate":
        if state != "planned" or now_dt >= expires_dt:
            _fail("INVALID_TEST_LAB_TRANSITION")
        lifecycle.update({"state": "active", "activatedAt": now, "stateChangedAt": now})
    elif transition == "record_evidence":
        if state not in {"active", "evidence_collected"} or now_dt > expires_dt or run is None:
            _fail("INVALID_TEST_LAB_TRANSITION")
        normalized_run = _normalize_run(
            run, fixture_epoch=next_record["fixtureEpoch"], observed_at=now_dt)
        if normalized_run["runId"] in {existing["runId"] for existing in next_record["runs"]}:
            _fail("DUPLICATE_TEST_RUN")
        next_record["runs"].append(normalized_run)
        lifecycle.update({"state": "evidence_collected", "stateChangedAt": now})
    elif transition == "request_cleanup":
        if state not in {"planned", "active", "evidence_collected", "expired"}:
            _fail("INVALID_TEST_LAB_TRANSITION")
        next_record["cleanup"] = {
            "state": "pending",
            "requestedAt": now,
            "completedAt": None,
            "receiptSha256": None,
        }
        lifecycle.update({"state": "cleanup_pending", "stateChangedAt": now})
    elif transition == "report_disposed":
        if state != "cleanup_pending":
            _fail("INVALID_TEST_LAB_TRANSITION")
        receipt = _digest(cleanup_receipt_sha256, "INVALID_CLEANUP_RECEIPT")
        next_record["cleanup"] = {
            "state": "reported_complete",
            "requestedAt": next_record["cleanup"]["requestedAt"],
            "completedAt": now,
            "receiptSha256": receipt,
        }
        lifecycle.update({"state": "disposed", "stateChangedAt": now})
    else:
        if state not in {"planned", "active", "evidence_collected"} or now_dt < expires_dt:
            _fail("INVALID_TEST_LAB_TRANSITION")
        lifecycle.update({"state": "expired", "stateChangedAt": now})

    next_record["observedAt"] = now
    return _normalize_record(next_record)


def load_test_lab_evidence(path: str | os.PathLike[str] | None) -> dict[str, Any]:
    """Load one bounded local Test Lab record without exposing its source path."""

    configured = str(path or "").strip()
    if not configured:
        return {"state": "not_configured", "record": None}
    try:
        if os.path.islink(configured) or not os.path.isfile(configured):
            return {"state": "unavailable", "record": None}
        with open(configured, "rb") as handle:
            raw = handle.read(MAX_EVIDENCE_BYTES + 1)
        if len(raw) > MAX_EVIDENCE_BYTES:
            return {"state": "unavailable", "record": None}
        decoded = json.loads(raw.decode("utf-8"))
        record = _normalize_record(decoded)
    except (OSError, UnicodeDecodeError, ValueError, TestLabContractError):
        return {"state": "unavailable", "record": None}
    return {
        "state": "available",
        "record": record,
        "recordId": record["recordId"],
        "observedAt": record["observedAt"],
        "digestSha256": hashlib.sha256(raw).hexdigest(),
    }


def _source_view(evidence: Mapping[str, Any]) -> dict[str, Any]:
    state = str(evidence.get("state") or "not_configured")
    digest = evidence.get("digestSha256")
    return {
        "state": state,
        "authority": "declared_fixture_test_lab_record",
        "recordId": _identifier(evidence.get("recordId"), "INVALID_SOURCE") if state == "available" else None,
        "observedAt": _utc(evidence.get("observedAt"), "INVALID_SOURCE")[1] if state == "available" else None,
        "recordDigestSha256": _digest(digest, "INVALID_SOURCE") if state == "available" else None,
        "digestMeaning": (
            "fingerprint of the supplied fixture-only record; not a signature, trust anchor, "
            "runtime isolation proof, or cleanup verification"
        ) if state == "available" else None,
    }


def _unavailable_projection(evidence: Mapping[str, Any], generated_at: str) -> dict[str, Any]:
    state = str(evidence.get("state") or "not_configured")
    return {
        "schemaVersion": SCHEMA_VERSION,
        "generatedAt": generated_at,
        "qol": {
            "QOL-062": {
                "state": state,
                "source": _source_view(evidence),
                "environment": {
                    "class": None,
                    "dataClassification": None,
                    "network": "not_available",
                    "sourcePathExposed": False,
                    "endpointExposed": False,
                },
                "isolation": {
                    "proofState": "not_available",
                    "loopbackOnly": False,
                    "productionTransport": False,
                    "mutationsEnabled": False,
                },
                "evidence": {
                    "runCount": 0,
                    "outcomes": {"passed": 0, "failed": 0, "partial": 0},
                    "runs": [],
                    "fixtureEpochBound": False,
                    "liveGameplayAcceptance": "not_provided_by_test_lab",
                    "lastCompletedAt": None,
                },
                "latestRun": None,
                "deviceOrEmulator": {
                    "state": "not_collected",
                    "category": None,
                    "outcome": None,
                    "completedAt": None,
                    "evidenceDigest": None,
                    "identityExposed": False,
                },
                "cleanup": {
                    "state": "not_available",
                    "requestedAt": None,
                    "completedAt": None,
                    "receiptSha256": None,
                },
                "authorization": {
                    "testActionAuthority": False,
                    "processLifecycleAuthority": False,
                    "productionTargetAllowed": False,
                    "productionTransport": False,
                },
                "boundary": "No Test Lab evidence record is available; no fixture or production action is exposed.",
            },
        },
        "boundary": {
            "readOnly": True,
            "processLifecycleAuthority": False,
            "networkAuthority": False,
            "fixtureMutationAuthority": False,
            "productionTargetAllowed": False,
            "sourcePaths": False,
            "credentials": False,
        },
    }


def project_test_lab(evidence: Mapping[str, Any], *, generated_at: str) -> dict[str, Any]:
    """Return the display-safe QOL-062 Test Lab projection.

    It makes no runtime claim beyond the bounded record.  A Test Lab run is
    never release acceptance, production reachability, player-login proof, or
    authority to perform a fixture action.
    """

    _generated_dt, generated = _utc(generated_at, "INVALID_GENERATED_AT")
    state = str(evidence.get("state") or "not_configured")
    if state != "available":
        return _unavailable_projection(evidence, generated)
    try:
        record = _normalize_record(evidence.get("record"))
        source = _source_view(evidence)
    except TestLabContractError:
        return _unavailable_projection({"state": "unavailable", "record": None}, generated)

    runs = list(record["runs"])
    run_summaries = []
    for item in runs:
        counts = {"pass": 0, "fail": 0, "notCollected": 0}
        for check in item["checks"]:
            if check["state"] == "pass":
                counts["pass"] += 1
            elif check["state"] == "fail":
                counts["fail"] += 1
            else:
                counts["notCollected"] += 1
        run_summaries.append({
            "runId": item["runId"],
            "kind": item["kind"],
            "outcome": item["outcome"],
            "startedAt": item["startedAt"],
            "completedAt": item["completedAt"],
            "evidenceDigest": item["evidenceDigest"],
            "checkCounts": counts,
        })
    run_summaries.sort(key=lambda item: (item["completedAt"], item["runId"]))
    outcomes = {key: sum(1 for item in runs if item["outcome"] == key) for key in _RUN_OUTCOMES}
    latest_run = _copy(run_summaries[-1]) if run_summaries else None
    device_runs = [item for item in run_summaries if item["kind"] == "emulator_device"]
    latest_device = device_runs[-1] if device_runs else None
    device_or_emulator = {
        "state": "reported" if latest_device else "not_collected",
        "category": "emulator_or_device" if latest_device else None,
        "outcome": latest_device["outcome"] if latest_device else None,
        "completedAt": latest_device["completedAt"] if latest_device else None,
        "evidenceDigest": latest_device["evidenceDigest"] if latest_device else None,
        "identityExposed": False,
    }
    lifecycle_state = record["lifecycle"]["state"]
    view_state = {
        "planned": "fixture_planned",
        "active": "fixture_active_without_evidence",
        "evidence_collected": "fixture_evidence_reported",
        "cleanup_pending": "fixture_cleanup_pending",
        "disposed": "fixture_cleanup_reported",
        "expired": "fixture_expired_cleanup_required",
    }[lifecycle_state]
    cleanup = record["cleanup"]
    return {
        "schemaVersion": SCHEMA_VERSION,
        "generatedAt": generated,
        "qol": {
            "QOL-062": {
                "state": view_state,
                "source": source,
                "lab": {
                    "labId": record["labId"],
                    "fixtureEpoch": record["fixtureEpoch"],
                    "sourceRevision": record["sourceRevision"],
                    "fixtureDataDigest": record["fixtureDataDigest"],
                    "lifecycle": _copy(record["lifecycle"]),
                },
                "environment": {
                    "class": record["isolation"]["environmentClass"],
                    "dataClassification": record["isolation"]["dataClassification"],
                    "network": "loopback_only",
                    "sourcePathExposed": False,
                    "endpointExposed": False,
                },
                "isolation": {
                    "environmentClass": record["isolation"]["environmentClass"],
                    "dataClassification": record["isolation"]["dataClassification"],
                    "loopbackOnly": True,
                    "productionTransport": False,
                    "productionStateCopied": False,
                    "productionSecretsCopied": False,
                    "mutationsEnabled": False,
                    "proofState": "declared_contract_validated_not_runtime_verified",
                },
                "evidence": {
                    "runCount": len(run_summaries),
                    "outcomes": outcomes,
                    "runs": run_summaries,
                    "fixtureEpochBound": True,
                    "liveGameplayAcceptance": "not_provided_by_test_lab",
                    "lastCompletedAt": run_summaries[-1]["completedAt"] if run_summaries else None,
                },
                "latestRun": latest_run,
                "deviceOrEmulator": device_or_emulator,
                "cleanup": _copy(cleanup),
                "authorization": {
                    "testActionAuthority": False,
                    "processLifecycleAuthority": False,
                    "productionTargetAllowed": False,
                    "productionTransport": False,
                    "fixtureMutationAuthority": False,
                },
                "boundary": (
                    "This is a read-only declaration and evidence view. It cannot start, stop, connect to, "
                    "mutate, restore, clean up, or otherwise control a fixture or production environment."
                ),
            },
        },
        "boundary": {
            "readOnly": True,
            "processLifecycleAuthority": False,
            "networkAuthority": False,
            "fixtureMutationAuthority": False,
            "productionTargetAllowed": False,
            "sourcePaths": False,
            "credentials": False,
        },
    }


__all__ = [
    "SCHEMA_VERSION",
    "MAX_EVIDENCE_BYTES",
    "TestLabContractError",
    "create_test_lab_record",
    "advance_test_lab_lifecycle",
    "load_test_lab_evidence",
    "project_test_lab",
]
