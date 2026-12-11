"""Read-only, evidence-bound release-safety projections for the operator API.

This module has no listener, state writer, scheduler, deployment command, or
network client.  The optional evidence document is deliberately a small,
strict JSON input: when it is absent or malformed, callers receive explicit
``not_configured``/``unavailable`` states rather than a conclusion inferred
from filenames, timestamps, or host-local files.

The server does not verify an evidence document's provenance, backup contents,
restore result, or audit chain.  Those facts stay explicitly *reported* by the
declared record until a separate verifier contract exists.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import time
from typing import Any, Mapping


SCHEMA_VERSION = 1
MAX_EVIDENCE_BYTES = 128 * 1024
MAX_ACCEPTANCE_CHECKS = 32
MAX_ROLLOUT_CHANNELS = 8
MAX_ROLLBACK_CRITERIA = 16
MAX_BACKUP_RECORDS = 64
MAX_RESTORE_DRILLS = 32
MAX_AUDIT_ROWS = 500

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$")
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_LOCAL_TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
_SENSITIVE_OR_PATH_RE = re.compile(
    r"(?:password|secret|token|cookie|authorization|login|accountkey|deviceid|"
    r"privatekey|[\\/])",
    re.IGNORECASE,
)
_ALLOWED_ROOT_FIELDS = frozenset({
    "schemaVersion", "recordId", "observedAt", "releaseDossier",
    "postDeployAcceptance", "rolloutChannels", "rollbackDecision",
    "backupVerification", "restoreDrills", "auditIntegrity",
})
_CHECK_STATES = frozenset(("pass", "fail", "unknown", "stale", "not_collected"))
_CHANNEL_IDS = frozenset((
    "internal_tester", "optional_public", "mandatory_public", "rollback_manifest",
))
_CHANNEL_STATES = frozenset(("declared", "active", "retired", "not_configured", "unknown"))
_BACKUP_INTEGRITY_STATES = frozenset(("verified", "failed", "not_reported", "unknown"))
_RESTORABLE_STATES = frozenset(("verified", "not_verified", "not_reported", "failed", "unknown"))
_DRILL_STATES = frozenset(("passed", "failed", "incomplete", "not_reported", "unknown"))
_CLEANUP_STATES = frozenset(("completed", "not_completed", "not_reported", "unknown"))
_AUDIT_RESULT_STATES = frozenset(("verified", "failed", "not_verified", "not_reported", "unknown"))


def _json_copy(value: Any) -> Any:
    return copy.deepcopy(value)


def _safe_identifier(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    candidate = value.strip()
    # Identifier-shaped metadata still comes from an optional external
    # evidence record.  Never let a revision/reference field become a covert
    # source-path or credential-shaped echo merely because it also matches the
    # broad identifier grammar.
    return candidate if _ID_RE.fullmatch(candidate) and not _SENSITIVE_OR_PATH_RE.search(candidate) else ""


def _safe_digest(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    candidate = value.strip().lower()
    return candidate if _DIGEST_RE.fullmatch(candidate) else None


def _safe_timestamp(value: Any) -> str | None:
    if not isinstance(value, str) or not _UTC_RE.fullmatch(value):
        return None
    try:
        parsed = time.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None
    return value if time.strftime("%Y-%m-%dT%H:%M:%SZ", parsed) == value else None


def _safe_timestamp_basis(value: Any) -> dict[str, str] | None:
    """Preserve a local audit timestamp's basis instead of relabelling it UTC."""
    if isinstance(value, Mapping):
        candidate = value.get("value")
        basis = value.get("basis")
        if basis == "utc":
            normalized = _safe_timestamp(candidate)
            return {"value": normalized, "basis": "utc"} if normalized else None
        if basis == "server_local_without_timezone" and isinstance(candidate, str):
            if _LOCAL_TIME_RE.fullmatch(candidate):
                try:
                    parsed = time.strptime(candidate, "%Y-%m-%d %H:%M:%S")
                except ValueError:
                    return None
                if time.strftime("%Y-%m-%d %H:%M:%S", parsed) == candidate:
                    return {"value": candidate, "basis": "server_local_without_timezone"}
        return None
    normalized = _safe_timestamp(value)
    return {"value": normalized, "basis": "utc"} if normalized else None


def _safe_text(value: Any, maximum: int = 160) -> str:
    if not isinstance(value, str):
        return ""
    candidate = "".join(
        character for character in value.strip()
        if ord(character) >= 32 and ord(character) != 127
    )[:max(0, int(maximum))]
    if not candidate or _SENSITIVE_OR_PATH_RE.search(candidate):
        return ""
    return candidate


def _bounded_int(value: Any, maximum: int = 1_000_000_000_000) -> int:
    if isinstance(value, bool):
        return 0
    try:
        return max(0, min(int(maximum), int(value)))
    except (TypeError, ValueError):
        return 0


def _object(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, Mapping) else {}


def _list(value: Any, maximum: int) -> list[Any]:
    return list(value[:maximum]) if isinstance(value, list) else []


def _enum(value: Any, permitted: frozenset[str], fallback: str) -> str:
    return value if isinstance(value, str) and value in permitted else fallback


def _reported_source(evidence: Mapping[str, Any]) -> dict[str, Any]:
    state = str(evidence.get("state") or "not_configured")
    result = {
        "state": state,
        "authority": "declared_release_safety_evidence_record",
        "recordId": evidence.get("recordId") or None,
        "observedAt": evidence.get("observedAt") or None,
    }
    digest = evidence.get("digestSha256")
    if isinstance(digest, str):
        result["recordDigestSha256"] = digest
        result["digestMeaning"] = (
            "fingerprint of the read-only evidence document; not a signature, "
            "trust anchor, or integrity verification"
        )
    return result


def load_evidence(path: str | os.PathLike[str] | None) -> dict[str, Any]:
    """Load one bounded evidence document without recovery or persistence.

    The returned internal record never includes its source path or parser
    detail.  This lets the server distinguish absent, malformed, and usable
    evidence without leaking host topology or untrusted input text.
    """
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
    except (OSError, UnicodeDecodeError, ValueError):
        return {"state": "unavailable", "record": None}
    if not isinstance(decoded, dict) or set(decoded) - _ALLOWED_ROOT_FIELDS:
        return {"state": "unavailable", "record": None}
    if decoded.get("schemaVersion") != SCHEMA_VERSION:
        return {"state": "unavailable", "record": None}
    record_id = _safe_identifier(decoded.get("recordId"))
    observed_at = _safe_timestamp(decoded.get("observedAt"))
    if not record_id or not observed_at:
        return {"state": "unavailable", "record": None}
    return {
        "state": "available",
        "record": _json_copy(decoded),
        "recordId": record_id,
        "observedAt": observed_at,
        "digestSha256": hashlib.sha256(raw).hexdigest(),
    }


def _release_dossier(record: Mapping[str, Any], source: Mapping[str, Any],
                     in_process: Mapping[str, Any]) -> dict[str, Any]:
    section = _object(record.get("releaseDossier"))
    artifact = _object(section.get("artifact"))
    build_id = _safe_identifier(section.get("buildId"))
    artifact_sha = _safe_digest(artifact.get("sha256"))
    artifact_bytes = _bounded_int(artifact.get("bytes"), 10_000_000_000_000)
    provenance = _safe_identifier(artifact.get("provenance")) or None
    release_notes = _safe_identifier(section.get("releaseNotesRevision")) or None
    compatibility = _object(section.get("compatibility"))
    compatibility_revision = _safe_identifier(compatibility.get("revision")) or None
    observed_at = _safe_timestamp(section.get("observedAt"))
    installed_build = _safe_identifier(in_process.get("buildId")) or "unknown"
    readiness = _object(in_process.get("readiness"))
    declared = bool(build_id or artifact_sha or provenance or release_notes)
    return {
        "state": "evidence_partial" if declared else "in_process_observed",
        "source": _reported_source(source),
        "installedServer": {
            "state": "observed", "buildId": installed_build,
            "source": "in_process_server_build_constant",
            "observedAt": in_process.get("observedAt") or None,
        },
        "declaredRelease": {
            "state": "reported" if declared else "not_reported",
            "buildId": build_id or None,
            "artifact": {
                "sha256": artifact_sha,
                "bytes": artifact_bytes or None,
                "provenance": provenance,
            },
            "releaseNotesRevision": release_notes,
            "compatibilityRevision": compatibility_revision,
            "observedAt": observed_at,
        },
        "inProcessReadiness": {
            "state": _safe_identifier(readiness.get("status")) or "unavailable",
            "ok": readiness.get("ok") is True,
            "issueCount": _bounded_int(readiness.get("issueCount"), 10_000),
        },
        "gaps": [
            "Declared artifact metadata is not independently verified by this game-process read model.",
            "No promotion, provenance, or compatibility conclusion is inferred from an absent field.",
        ],
    }


def _check_row(raw: Any) -> dict[str, Any] | None:
    row = _object(raw)
    check_id = _safe_identifier(row.get("id"))
    label = _safe_text(row.get("label"), 120)
    if not check_id or not label:
        return None
    return {
        "id": check_id,
        "label": label,
        "state": _enum(row.get("state"), _CHECK_STATES, "unknown"),
        "sourceId": _safe_identifier(row.get("sourceId")) or "declared_evidence",
        "observedAt": _safe_timestamp(row.get("observedAt")),
        "evidenceRef": _safe_identifier(row.get("evidenceRef")) or None,
    }


def _post_deploy_acceptance(record: Mapping[str, Any], source: Mapping[str, Any],
                            in_process: Mapping[str, Any]) -> dict[str, Any]:
    section = _object(record.get("postDeployAcceptance"))
    readiness = _object(in_process.get("readiness"))
    readiness_status = _safe_identifier(readiness.get("status"))
    readiness_check = {
        "id": "in_process_readiness",
        "label": "In-process runtime readiness",
        "state": (
            "pass" if readiness_status == "available" and readiness.get("ok") is True
            else "fail" if readiness_status == "available" else "unknown"
        ),
        "sourceId": "in_process_runtime_readiness",
        "observedAt": in_process.get("observedAt") or None,
        "evidenceRef": None,
    }
    reported = [
        row for row in (_check_row(value) for value in _list(
            section.get("checks"), MAX_ACCEPTANCE_CHECKS)) if row is not None
    ]
    physical = {
        "id": "physical_gameplay_device",
        "label": "Physical gameplay/device acceptance",
        "state": "not_collected",
        "sourceId": "none",
        "observedAt": None,
        "evidenceRef": None,
    }
    checks = [readiness_check, *reported, physical]
    return {
        "state": "technical_evidence_observed" if readiness_check["state"] == "pass" else "technical_evidence_partial",
        "accepted": False,
        "releaseBuildId": _safe_identifier(section.get("releaseBuildId")) or None,
        "source": _reported_source(source),
        "checks": checks,
        "gaps": [
            "This read model does not execute checks or mark a release accepted.",
            "Physical gameplay/device acceptance remains not collected unless a separate evidence authority is installed.",
        ],
        "boundary": "Technical observations are not proof of player login or in-game acceptance.",
    }


def _rollout_channel_row(raw: Any) -> dict[str, Any] | None:
    row = _object(raw)
    channel_id = row.get("id") if isinstance(row.get("id"), str) else ""
    if channel_id not in _CHANNEL_IDS:
        return None
    return {
        "id": channel_id,
        "state": _enum(row.get("state"), _CHANNEL_STATES, "unknown"),
        "aggregateCohortCount": _bounded_int(row.get("aggregateCohortCount"), 10_000_000),
        "authorizationScope": _safe_identifier(row.get("authorizationScope")) or None,
        "observedAt": _safe_timestamp(row.get("observedAt")),
    }


def _rollout_channels(record: Mapping[str, Any], source: Mapping[str, Any]) -> dict[str, Any]:
    section = _object(record.get("rolloutChannels"))
    rows = [
        row for row in (_rollout_channel_row(value) for value in _list(
            section.get("channels"), MAX_ROLLOUT_CHANNELS)) if row is not None
    ]
    return {
        "state": "declared_unverified" if rows else "not_configured",
        "source": _reported_source(source),
        "releaseBuildId": _safe_identifier(section.get("releaseBuildId")) or None,
        "guardrailRevision": _safe_identifier(section.get("guardrailRevision")) or None,
        "channels": rows,
        "authority": {
            "channelSelection": False,
            "cohortMutation": False,
            "percentageRollout": False,
            "meaning": "No rollout action is exposed; declared channel records are not live activation proof.",
        },
    }


def _rollback_criterion(raw: Any) -> dict[str, Any] | None:
    row = _check_row(raw)
    if row is None:
        return None
    return row


def _rollback_decision(record: Mapping[str, Any], source: Mapping[str, Any],
                       in_process: Mapping[str, Any]) -> dict[str, Any]:
    section = _object(record.get("rollbackDecision"))
    criteria = [
        row for row in (_rollback_criterion(value) for value in _list(
            section.get("criteria"), MAX_ROLLBACK_CRITERIA)) if row is not None
    ]
    current = _safe_identifier(section.get("currentReleaseBuildId"))
    if not current:
        current = _safe_identifier(in_process.get("buildId")) or "unknown"
    return {
        "state": "evidence_partial" if criteria or section else "not_reported",
        "source": _reported_source(source),
        "currentRelease": {
            "buildId": current,
            "state": "reported" if _safe_identifier(section.get("currentReleaseBuildId")) else "observed",
        },
        "previousRelease": {
            "buildId": _safe_identifier(section.get("previousReleaseBuildId")) or None,
            "state": "reported" if _safe_identifier(section.get("previousReleaseBuildId")) else "not_reported",
        },
        "criteria": criteria,
        "runbookRef": _safe_identifier(section.get("runbookRef")) or None,
        "decision": {
            "state": "human_review_required",
            "recommendation": None,
            "rollbackActionExposed": False,
        },
        "gaps": [
            "A previous release or declared criterion is not proof that rollback is safe.",
            "This read-only model cannot deploy, restart, restore, or roll back the server.",
        ],
    }


def _backup_row(raw: Any) -> dict[str, Any] | None:
    row = _object(raw)
    backup_id = _safe_identifier(row.get("backupId"))
    created_at = _safe_timestamp(row.get("createdAt"))
    if not backup_id or not created_at:
        return None
    integrity = _object(row.get("integrity"))
    restorable = _object(row.get("restorable"))
    retention = _object(row.get("retention"))
    return {
        "backupId": backup_id,
        "createdAt": created_at,
        "scope": _safe_identifier(row.get("scope")) or "unknown",
        "bytes": _bounded_int(row.get("bytes"), 10_000_000_000_000) or None,
        "sha256": _safe_digest(row.get("sha256")),
        "integrity": {
            "reportedState": _enum(
                integrity.get("state"), _BACKUP_INTEGRITY_STATES, "not_reported"),
            "serverVerification": "not_performed",
            "verifierRevision": _safe_identifier(integrity.get("verifierRevision")) or None,
            "verifiedAt": _safe_timestamp(integrity.get("verifiedAt")),
            "receiptRef": _safe_identifier(integrity.get("receiptRef")) or None,
        },
        "restorable": {
            "reportedState": _enum(
                restorable.get("state"), _RESTORABLE_STATES, "not_reported"),
            "serverVerification": "not_performed",
            "reasonCode": _safe_identifier(restorable.get("reasonCode")) or None,
        },
        "retention": {
            "reportedState": _enum(
                retention.get("state"), frozenset(("declared", "not_reported", "unknown")),
                "not_reported"),
            "policyRevision": _safe_identifier(retention.get("policyRevision")) or None,
        },
    }


def _backup_verification(record: Mapping[str, Any], source: Mapping[str, Any]) -> dict[str, Any]:
    section = _object(record.get("backupVerification"))
    records = [
        row for row in (_backup_row(value) for value in _list(
            section.get("records"), MAX_BACKUP_RECORDS)) if row is not None
    ]
    reported_verified = sum(
        1 for row in records if row["integrity"]["reportedState"] == "verified")
    return {
        "state": "inventory_reported" if records else "not_reported",
        "source": _reported_source(source),
        "reportedCount": _bounded_int(section.get("reportedCount"), 1_000_000),
        "records": records,
        "verificationSummary": {
            "reportedVerifiedCount": reported_verified,
            "notReportedCount": sum(
                1 for row in records
                if row["integrity"]["reportedState"] == "not_reported"),
            "serverVerification": "not_performed",
        },
        "boundary": "No backup is created, deleted, downloaded, inspected, or restored by this read model.",
    }


def _restore_drill_row(raw: Any) -> dict[str, Any] | None:
    row = _object(raw)
    drill_id = _safe_identifier(row.get("drillId"))
    backup_id = _safe_identifier(row.get("sourceBackupId"))
    observed_at = _safe_timestamp(row.get("observedAt"))
    if not drill_id or not backup_id or not observed_at:
        return None
    validation = _object(row.get("validation"))
    cleanup = _object(row.get("cleanup"))
    return {
        "drillId": drill_id,
        "sourceBackupId": backup_id,
        "state": _enum(row.get("state"), _DRILL_STATES, "not_reported"),
        "isolatedTarget": {
            "reportedState": _enum(
                _object(row.get("isolatedTarget")).get("state"),
                frozenset(("declared_isolated", "not_verified", "not_reported", "unknown")),
                "not_reported"),
            "serverVerification": "not_performed",
        },
        "validation": {
            "reportedState": _enum(
                validation.get("state"), _CHECK_STATES, "not_collected"),
            "evidenceRef": _safe_identifier(validation.get("evidenceRef")) or None,
        },
        "cleanup": {
            "reportedState": _enum(cleanup.get("state"), _CLEANUP_STATES, "not_reported"),
            "receiptRef": _safe_identifier(cleanup.get("receiptRef")) or None,
        },
        "rpoSeconds": _bounded_int(row.get("rpoSeconds"), 31_536_000) or None,
        "rtoSeconds": _bounded_int(row.get("rtoSeconds"), 31_536_000) or None,
        "observedAt": observed_at,
    }


def _restore_drills(record: Mapping[str, Any], source: Mapping[str, Any]) -> dict[str, Any]:
    rows = [
        row for row in (_restore_drill_row(value) for value in _list(
            record.get("restoreDrills"), MAX_RESTORE_DRILLS)) if row is not None
    ]
    return {
        "state": "records_reported" if rows else "not_reported",
        "source": _reported_source(source),
        "records": rows,
        "boundary": (
            "A reported isolated drill is not proof that production was restored, "
            "changed, or is safe to restore. No restore action is exposed."
        ),
    }


def _audit_integrity(record: Mapping[str, Any], source: Mapping[str, Any],
                     journal: Mapping[str, Any]) -> dict[str, Any]:
    section = _object(record.get("auditIntegrity"))
    coverage = _object(section.get("coveredSequence"))
    first = _bounded_int(coverage.get("first"), 1_000_000_000)
    last = _bounded_int(coverage.get("last"), 1_000_000_000)
    if first and last and first > last:
        first = last = 0
    integrity = {
        "state": "reported" if section else "not_reported",
        "reportedResult": _enum(section.get("state"), _AUDIT_RESULT_STATES, "not_reported"),
        "serverVerification": "not_performed",
        "verifierRevision": _safe_identifier(section.get("verifierRevision")) or None,
        "coveredSequence": {"first": first or None, "last": last or None},
        "anchorSha256": _safe_digest(_object(section.get("anchor")).get("sha256")),
        "verifiedAt": _safe_timestamp(section.get("verifiedAt")),
        "failureCode": _safe_identifier(section.get("failureCode")) or None,
    }
    return {
        "state": "metadata_observed" if journal.get("state") == "available" else "not_available",
        "source": _reported_source(source),
        "coverage": {
            "boundedRowCount": _bounded_int(journal.get("boundedRowCount"), MAX_AUDIT_ROWS),
            "scanTruncated": journal.get("scanTruncated") is True,
            "lastOperationAt": _safe_timestamp_basis(journal.get("lastOperationAt")),
            "meaning": "newest bounded append-only journal window only; completeness is not established",
        },
        "integrity": integrity,
        "gaps": [
            "The server does not recompute or verify a hash chain, signature, or anchor from this read model.",
            "Bounded journal metadata does not prove completeness, immutability, or integrity.",
        ],
        "boundary": "No audit record is edited, repaired, exported, or authenticated by this view.",
    }


def project_release_safety(
    evidence: Mapping[str, Any], *, in_process: Mapping[str, Any],
    journal: Mapping[str, Any], generated_at: str,
) -> dict[str, Any]:
    """Return the public, sanitized, non-mutating release-safety schema."""
    evidence_state = str(evidence.get("state") or "not_configured")
    raw_record = evidence.get("record") if evidence_state == "available" else None
    record = _object(raw_record)
    source = {
        "state": evidence_state,
        "recordId": _safe_identifier(evidence.get("recordId")) or None,
        "observedAt": _safe_timestamp(evidence.get("observedAt")),
        "digestSha256": _safe_digest(evidence.get("digestSha256")),
    }
    return {
        "schemaVersion": SCHEMA_VERSION,
        "generatedAt": _safe_timestamp(generated_at) or None,
        "evidenceSource": _reported_source(source),
        "qol": {
            "QOL-047": _release_dossier(record, source, in_process),
            "QOL-050": _post_deploy_acceptance(record, source, in_process),
            "QOL-051": _rollout_channels(record, source),
            "QOL-052": _rollback_decision(record, source, in_process),
            "QOL-053": _backup_verification(record, source),
            "QOL-054": _restore_drills(record, source),
            "QOL-059": _audit_integrity(record, source, journal),
        },
        "boundary": {
            "readOnly": True,
            "deploymentAuthority": False,
            "rollbackAuthority": False,
            "backupAuthority": False,
            "restoreAuthority": False,
            "auditRepairAuthority": False,
            "rawState": False,
            "sourcePaths": False,
        },
    }


__all__ = [
    "MAX_EVIDENCE_BYTES", "SCHEMA_VERSION", "load_evidence", "project_release_safety",
]
