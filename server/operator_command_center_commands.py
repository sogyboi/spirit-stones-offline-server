"""Guarded, handler-injected command kernel for the operator command center.

The module deliberately has no dependency on :mod:`server`, no listener, and
no shell, process, network, backup, deployment, or game-state calls.  It owns
only a small durable JSON command ledger.  A trusted host may inject a handler
for an allowlisted action after this kernel has sealed a plan, enforced role
and approval policy, and recorded an idempotent execution receipt.

Important boundaries:

* A handler receives a deep-copied, already-validated plan.  It is the only
  place a host can bridge a command to an external system.
* The kernel never derives authority from a request.  Roles are fixed strings,
  bootstrap roles are caller-supplied trusted configuration, and later role
  changes require two distinct authorization administrators.
* A command is written as ``executing`` before its handler starts.  If the
  process dies, retrying the same execution never invokes the handler again;
  a recovery manager must explicitly reconcile the uncertain receipt.
* Evidence and handler output are bounded and credential-shaped keys are
  rejected, so plans/receipts cannot become a secret or raw-state transport.
"""

from __future__ import annotations

import copy
import datetime as _datetime
import hashlib
import json
import os
import re
import threading
import uuid
from types import MappingProxyType
from typing import Any, Callable, Dict, Iterable, Mapping, Optional, Sequence


SCHEMA_VERSION = 1
DESCRIPTOR_REVISION = 1
MAX_STORE_BYTES = 4 * 1024 * 1024
MAX_PAYLOAD_BYTES = 16 * 1024
MAX_COMMANDS = 1_024
MAX_EXECUTIONS_PER_COMMAND = 16
MAX_ROLE_ASSIGNMENT_RECEIPTS = 512
MAX_RECOVERY_RECEIPTS_PER_COMMAND = 16
MAX_AUDIT_ROWS = 512
MAX_STRING_LENGTH = 512
MAX_PAYLOAD_DEPTH = 6
MAX_PAYLOAD_ITEMS = 96

ROLE_AUTHORIZATION_ADMIN = "authorization_admin"
ROLE_APPROVER = "approver"
ROLE_RELEASE_MANAGER = "release_manager"
ROLE_RECOVERY_MANAGER = "recovery_manager"
ROLE_CAMPAIGN_MANAGER = "campaign_manager"
ROLE_CONFIG_MANAGER = "config_manager"
ROLE_MAINTENANCE_MANAGER = "maintenance_manager"
ROLE_SUPPORT_MANAGER = "support_manager"
ROLE_VIEWER = "viewer"

KNOWN_ROLES = frozenset((
    ROLE_AUTHORIZATION_ADMIN,
    ROLE_APPROVER,
    ROLE_RELEASE_MANAGER,
    ROLE_RECOVERY_MANAGER,
    ROLE_CAMPAIGN_MANAGER,
    ROLE_CONFIG_MANAGER,
    ROLE_MAINTENANCE_MANAGER,
    ROLE_SUPPORT_MANAGER,
    ROLE_VIEWER,
))

RISK_TIERS = frozenset(("low", "medium", "high", "critical"))
COMMAND_STATES = frozenset((
    "awaiting_approval", "awaiting_confirmation", "executing", "succeeded",
    "failed", "recovery_required", "recovery_resolved",
))
EXECUTION_STATES = frozenset((
    "executing", "succeeded", "failed", "recovery_required", "recovery_resolved",
))
RECOVERY_STATES = frozenset(("not_required", "required", "unknown", "resolved"))
RECOVERY_RESOLUTIONS = frozenset((
    "external_receipt_recorded", "no_effect_confirmed", "superseded_by_new_command",
))

ROLE_ASSIGNMENT_CONFIRMATION = "ASSIGN OPERATOR ROLES"
RECOVERY_MARK_CONFIRMATION = "MARK RECOVERY REQUIRED"
RECOVERY_RESOLVE_CONFIRMATION = "RESOLVE RECOVERY"

_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
_PAYLOAD_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_SENSITIVE_KEY_RE = re.compile(
    r"(?:password|passwd|secret|token|cookie|authorization|authkey|login|"
    r"accountkey|deviceid|email|session|privatekey|credential)", re.IGNORECASE,
)

_STORE_LOCKS: Dict[str, threading.RLock] = {}
_STORE_LOCKS_GUARD = threading.Lock()


class CommandCenterError(RuntimeError):
    """Stable, secret-free command-center error."""

    def __init__(self, code: str, message: str, details: Optional[Mapping[str, Any]] = None):
        super().__init__(message)
        self.code = str(code)
        self.message = str(message)
        self.details = _safe_details(dict(details or {}))

    def as_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "details": copy.deepcopy(self.details),
        }


class CommandValidationError(CommandCenterError):
    pass


class CommandAuthorizationError(CommandCenterError):
    pass


class CommandConflictError(CommandCenterError):
    pass


class CommandSafetyError(CommandCenterError):
    pass


def _copy(value: Any) -> Any:
    return copy.deepcopy(value)


def _canonical_json(value: Any) -> bytes:
    try:
        return json.dumps(
            value, ensure_ascii=False, allow_nan=False, sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, UnicodeError, ValueError) as exc:
        raise CommandValidationError("INVALID_JSON", "value is not safe JSON") from exc


def _hash(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value)).hexdigest()


def _identifier(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _IDENTIFIER_RE.fullmatch(value.strip()):
        raise CommandValidationError(
            "INVALID_IDENTIFIER", "%s must use 1-128 safe identifier characters" % field,
        )
    return value.strip()


def _digest(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _DIGEST_RE.fullmatch(value.strip().lower()):
        raise CommandValidationError("INVALID_DIGEST", "%s must be a lowercase SHA-256 digest" % field)
    return value.strip().lower()


def _utc_timestamp(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _UTC_RE.fullmatch(value):
        raise CommandValidationError("INVALID_TIMESTAMP", "%s must be an ISO UTC timestamp" % field)
    try:
        parsed = _datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise CommandValidationError("INVALID_TIMESTAMP", "%s is not a valid timestamp" % field) from exc
    if parsed.strftime("%Y-%m-%dT%H:%M:%SZ") != value:
        raise CommandValidationError("INVALID_TIMESTAMP", "%s is not canonical UTC" % field)
    return value


def _now_utc(clock: Callable[[], float]) -> str:
    try:
        value = float(clock())
    except (TypeError, ValueError) as exc:
        raise CommandSafetyError("CLOCK_UNAVAILABLE", "command clock did not return a timestamp") from exc
    if value != value or value in (float("inf"), float("-inf")):
        raise CommandSafetyError("CLOCK_UNAVAILABLE", "command clock did not return a finite timestamp")
    return _datetime.datetime.fromtimestamp(value, tz=_datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def _require_confirmation(value: Any, expected: str) -> None:
    if not isinstance(value, str) or value != expected:
        raise CommandValidationError("CONFIRMATION_REQUIRED", "typed confirmation does not match this command")


def _payload_key(value: Any) -> str:
    if not isinstance(value, str) or not _PAYLOAD_KEY_RE.fullmatch(value):
        raise CommandValidationError("INVALID_PAYLOAD", "payload field names must be safe identifiers")
    if _SENSITIVE_KEY_RE.search(value):
        raise CommandValidationError("SENSITIVE_PAYLOAD", "credential-shaped payload fields are not accepted")
    return value


def _safe_payload(value: Any, *, depth: int = 0) -> Any:
    """Validate a deliberately small JSON-only payload without raw paths/secrets."""
    if depth > MAX_PAYLOAD_DEPTH:
        raise CommandValidationError("PAYLOAD_TOO_DEEP", "payload nesting exceeds the safe limit")
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        if abs(value) > 9_007_199_254_740_991:
            raise CommandValidationError("INVALID_NUMBER", "payload integer is outside the safe range")
        return value
    if isinstance(value, float):
        raise CommandValidationError("INVALID_NUMBER", "payload floats are not accepted")
    if isinstance(value, str):
        if not value or len(value) > MAX_STRING_LENGTH:
            raise CommandValidationError("INVALID_TEXT", "payload text is empty or too long")
        if any(ord(character) < 32 or ord(character) == 127 for character in value):
            raise CommandValidationError("INVALID_TEXT", "payload text contains control characters")
        if "\\" in value or "/" in value:
            raise CommandValidationError("RAW_PATH_FORBIDDEN", "payload text must not contain paths or endpoint URLs")
        return value
    if isinstance(value, Mapping):
        if len(value) > MAX_PAYLOAD_ITEMS:
            raise CommandValidationError("PAYLOAD_TOO_LARGE", "payload object has too many fields")
        result: Dict[str, Any] = {}
        for raw_key, raw_value in value.items():
            key = _payload_key(raw_key)
            if key in result:
                raise CommandValidationError("INVALID_PAYLOAD", "payload contains duplicate fields")
            result[key] = _safe_payload(raw_value, depth=depth + 1)
        return result
    if isinstance(value, (list, tuple)):
        if len(value) > MAX_PAYLOAD_ITEMS:
            raise CommandValidationError("PAYLOAD_TOO_LARGE", "payload list has too many values")
        return [_safe_payload(item, depth=depth + 1) for item in value]
    raise CommandValidationError("INVALID_PAYLOAD", "payload contains an unsupported value")


def _safe_details(value: Any) -> Any:
    """Best-effort error/audit projection that cannot leak credential-shaped keys."""
    try:
        return _safe_payload(value)
    except CommandCenterError:
        return {"state": "redacted_or_invalid"}


def _store_lock(path: str) -> threading.RLock:
    with _STORE_LOCKS_GUARD:
        lock = _STORE_LOCKS.get(path)
        if lock is None:
            lock = threading.RLock()
            _STORE_LOCKS[path] = lock
        return lock


def _descriptor(
    action_id: str, domain: str, risk_tier: str, required_roles: Iterable[str],
    approval_count: int, confirmation: str, allowed_payload: Iterable[str],
    required_payload: Iterable[str], *, digest_fields: Iterable[str] = (),
    timestamp_fields: Iterable[str] = (),
) -> Dict[str, Any]:
    return {
        "id": action_id,
        "domain": domain,
        "riskTier": risk_tier,
        "requiredRoles": frozenset(required_roles),
        "approvalCount": int(approval_count),
        "approvalRoles": frozenset((ROLE_APPROVER,)),
        "confirmation": confirmation,
        "allowedPayload": frozenset(allowed_payload),
        "requiredPayload": frozenset(required_payload),
        "digestFields": frozenset(digest_fields),
        "timestampFields": frozenset(timestamp_fields),
    }


_ACTION_ROWS = (
    _descriptor(
        "release.promote", "release", "critical", (ROLE_RELEASE_MANAGER,), 2,
        "PROMOTE RELEASE", ("releaseId", "artifactSha256", "manifestSha256", "reasonCode"),
        ("releaseId", "artifactSha256"), digest_fields=("artifactSha256", "manifestSha256"),
    ),
    _descriptor(
        "release.rollback", "release", "critical", (ROLE_RELEASE_MANAGER, ROLE_RECOVERY_MANAGER), 2,
        "ROLL BACK RELEASE", ("targetReleaseId", "rollbackReceiptRef", "reasonCode"),
        ("targetReleaseId", "reasonCode"),
    ),
    _descriptor(
        "backup.verify", "backup_restore", "high", (ROLE_RECOVERY_MANAGER,), 1,
        "VERIFY BACKUP", ("backupId", "verificationRef", "reasonCode"), ("backupId",),
    ),
    _descriptor(
        "backup.restore_drill", "backup_restore", "critical", (ROLE_RECOVERY_MANAGER,), 2,
        "RUN RESTORE DRILL", ("backupId", "drillId", "reasonCode"),
        ("backupId", "drillId"),
    ),
    _descriptor(
        "backup.restore", "backup_restore", "critical", (ROLE_RECOVERY_MANAGER,), 2,
        "RESTORE BACKUP", ("backupId", "restoreTargetId", "reasonCode"),
        ("backupId", "restoreTargetId", "reasonCode"),
    ),
    _descriptor(
        "campaign.publish", "campaign", "high", (ROLE_CAMPAIGN_MANAGER,), 1,
        "PUBLISH CAMPAIGN", ("campaignId", "contentRevision", "audienceHash", "reasonCode"),
        ("campaignId", "contentRevision", "audienceHash"), digest_fields=("audienceHash",),
    ),
    _descriptor(
        "campaign.cancel", "campaign", "high", (ROLE_CAMPAIGN_MANAGER,), 1,
        "CANCEL CAMPAIGN", ("campaignId", "reasonCode"), ("campaignId", "reasonCode"),
    ),
    _descriptor(
        "config.apply", "config", "high", (ROLE_CONFIG_MANAGER,), 1,
        "APPLY CONFIGURATION", ("configRevision", "configSha256", "reasonCode"),
        ("configRevision", "configSha256"), digest_fields=("configSha256",),
    ),
    _descriptor(
        "config.reload", "config", "medium", (ROLE_CONFIG_MANAGER,), 1,
        "RELOAD CONFIGURATION", ("configRevision", "reasonCode"), ("configRevision",),
    ),
    _descriptor(
        "maintenance.schedule", "maintenance", "high", (ROLE_MAINTENANCE_MANAGER,), 1,
        "SCHEDULE MAINTENANCE", ("maintenanceWindowId", "startAt", "reasonCode"),
        ("maintenanceWindowId", "startAt"), timestamp_fields=("startAt",),
    ),
    _descriptor(
        "maintenance.execute", "maintenance", "critical", (ROLE_MAINTENANCE_MANAGER,), 2,
        "EXECUTE MAINTENANCE", ("maintenanceWindowId", "reasonCode"),
        ("maintenanceWindowId", "reasonCode"),
    ),
    _descriptor(
        "support.player_export", "support", "high", (ROLE_SUPPORT_MANAGER,), 1,
        "EXPORT PLAYER DATA", ("profileId", "selectionHash", "reasonCode"),
        ("profileId", "selectionHash"), digest_fields=("selectionHash",),
    ),
    _descriptor(
        "support.player_archive", "support", "critical", (ROLE_SUPPORT_MANAGER,), 2,
        "ARCHIVE PLAYER", ("profileId", "reasonCode"), ("profileId", "reasonCode"),
    ),
    _descriptor(
        "support.account_note", "support", "low", (ROLE_SUPPORT_MANAGER,), 0,
        "RECORD SUPPORT NOTE", ("ticketId", "reasonCode"), ("ticketId", "reasonCode"),
    ),
)
ACTION_DESCRIPTORS: Mapping[str, Mapping[str, Any]] = MappingProxyType({
    row["id"]: MappingProxyType(row) for row in _ACTION_ROWS
})


def _validate_descriptors() -> None:
    if not ACTION_DESCRIPTORS:
        raise RuntimeError("command descriptor set is empty")
    for action_id, descriptor in ACTION_DESCRIPTORS.items():
        if _identifier(action_id, "action") != action_id:
            raise RuntimeError("invalid action descriptor")
        if descriptor["riskTier"] not in RISK_TIERS or descriptor["domain"] not in (
                "release", "backup_restore", "campaign", "config", "maintenance", "support"):
            raise RuntimeError("invalid command descriptor")
        if not descriptor["requiredRoles"] <= KNOWN_ROLES:
            raise RuntimeError("command descriptor has an unknown role")
        if not descriptor["approvalRoles"] <= KNOWN_ROLES or not 0 <= descriptor["approvalCount"] <= 2:
            raise RuntimeError("command descriptor has invalid approvals")
        if not isinstance(descriptor["confirmation"], str) or not descriptor["confirmation"]:
            raise RuntimeError("command descriptor requires a typed confirmation")
        if not descriptor["requiredPayload"] <= descriptor["allowedPayload"]:
            raise RuntimeError("command descriptor has invalid payload fields")
        if not descriptor["digestFields"] <= descriptor["allowedPayload"]:
            raise RuntimeError("command descriptor has invalid digest fields")
        if not descriptor["timestampFields"] <= descriptor["allowedPayload"]:
            raise RuntimeError("command descriptor has invalid timestamp fields")


_validate_descriptors()


def action_descriptors() -> list[Dict[str, Any]]:
    """Return the stable, non-authoritative command descriptor catalog."""
    rows = []
    for action_id in sorted(ACTION_DESCRIPTORS):
        descriptor = ACTION_DESCRIPTORS[action_id]
        rows.append({
            "id": action_id,
            "domain": descriptor["domain"],
            "riskTier": descriptor["riskTier"],
            "requiredRoles": sorted(descriptor["requiredRoles"]),
            "approval": {
                "requiredCount": descriptor["approvalCount"],
                "requiredRoles": sorted(descriptor["approvalRoles"]),
                "separationFromSubmitter": descriptor["approvalCount"] > 0,
            },
            "typedConfirmation": descriptor["confirmation"],
            "requiredPayloadFields": sorted(descriptor["requiredPayload"]),
            "allowedPayloadFields": sorted(descriptor["allowedPayload"]),
        })
    return rows


def _descriptor_for(action_id: Any) -> Mapping[str, Any]:
    identifier = _identifier(action_id, "action")
    descriptor = ACTION_DESCRIPTORS.get(identifier)
    if descriptor is None:
        raise CommandValidationError("UNSUPPORTED_ACTION", "command action is not allowlisted")
    return descriptor


def _validated_payload(descriptor: Mapping[str, Any], payload: Any) -> Dict[str, Any]:
    if not isinstance(payload, Mapping):
        raise CommandValidationError("INVALID_PAYLOAD", "command payload must be an object")
    # Validate keys before action-specific filtering so credential-shaped
    # input is explicitly rejected rather than merely treated as unknown.
    result = _safe_payload(dict(payload))
    if not isinstance(result, dict):
        raise CommandValidationError("INVALID_PAYLOAD", "command payload must be an object")
    raw_keys = set(result)
    allowed = set(descriptor["allowedPayload"])
    unknown = raw_keys - allowed
    if unknown:
        raise CommandValidationError("UNSUPPORTED_PAYLOAD_FIELD", "payload has fields not supported by this action")
    for field in descriptor["requiredPayload"]:
        if field not in result or result[field] in (None, ""):
            raise CommandValidationError("MISSING_PAYLOAD_FIELD", "%s is required for this action" % field)
    for field in descriptor["digestFields"]:
        if field in result:
            result[field] = _digest(result[field], field)
    for field in descriptor["timestampFields"]:
        if field in result:
            result[field] = _utc_timestamp(result[field], field)
    for field, value in result.items():
        if field in descriptor["digestFields"] or field in descriptor["timestampFields"]:
            continue
        if not isinstance(value, str):
            raise CommandValidationError("INVALID_PAYLOAD_FIELD", "%s must be a safe identifier" % field)
        result[field] = _identifier(value, field)
    encoded = _canonical_json(result)
    if len(encoded) > MAX_PAYLOAD_BYTES:
        raise CommandValidationError("PAYLOAD_TOO_LARGE", "command payload exceeds 16 KiB")
    return _copy(result)


def _normalise_roles(roles: Any, field: str = "roles") -> list[str]:
    if not isinstance(roles, (list, tuple, set)):
        raise CommandValidationError("INVALID_ROLES", "%s must be an array of known roles" % field)
    normalized = []
    for raw in roles:
        role = _identifier(raw, field)
        if role not in KNOWN_ROLES:
            raise CommandValidationError("UNKNOWN_ROLE", "%s contains an unknown role" % field)
        normalized.append(role)
    if len(normalized) != len(set(normalized)):
        raise CommandValidationError("INVALID_ROLES", "%s contains duplicate roles" % field)
    return sorted(normalized)


def _normalise_bootstrap_roles(value: Optional[Mapping[str, Sequence[str]]]) -> Dict[str, list[str]]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise CommandValidationError("INVALID_BOOTSTRAP", "bootstrap roles must be an object")
    result: Dict[str, list[str]] = {}
    for raw_operator, raw_roles in value.items():
        operator_id = _identifier(raw_operator, "bootstrap operator")
        result[operator_id] = _normalise_roles(raw_roles, "bootstrap roles")
    admin_count = sum(1 for roles in result.values() if ROLE_AUTHORIZATION_ADMIN in roles)
    if result and admin_count < 2:
        raise CommandSafetyError(
            "BOOTSTRAP_SEPARATION_REQUIRED",
            "trusted bootstrap configuration requires two authorization administrators",
        )
    return {operator_id: result[operator_id] for operator_id in sorted(result)}


def _plan_content(command: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "schemaVersion": command.get("schemaVersion"),
        "commandId": command.get("commandId"),
        "action": command.get("action"),
        "descriptorRevision": command.get("descriptorRevision"),
        "riskTier": command.get("riskTier"),
        "requiredApprovals": command.get("requiredApprovals"),
        "confirmationPhrase": command.get("confirmationPhrase"),
        "payload": command.get("payload"),
        "payloadHash": command.get("payloadHash"),
        "submittedBy": command.get("submittedBy"),
        "createdAt": command.get("createdAt"),
    }


def _public_recovery(value: Any) -> Dict[str, Any]:
    row = value if isinstance(value, Mapping) else {}
    state = row.get("state") if isinstance(row.get("state"), str) else "unknown"
    if state not in RECOVERY_STATES:
        state = "unknown"
    return {
        "state": state,
        "reasonCode": row.get("reasonCode") if isinstance(row.get("reasonCode"), str) else None,
        "updatedAt": row.get("updatedAt") if isinstance(row.get("updatedAt"), str) else None,
        "resolution": row.get("resolution") if isinstance(row.get("resolution"), str) else None,
        "receiptRef": row.get("receiptRef") if isinstance(row.get("receiptRef"), str) else None,
    }


def _public_execution(value: Mapping[str, Any], *, replayed: bool) -> Dict[str, Any]:
    failure = value.get("failure") if isinstance(value.get("failure"), Mapping) else None
    return {
        "executionId": value.get("executionId"),
        "state": value.get("state"),
        "replayed": replayed,
        "startedAt": value.get("startedAt"),
        "completedAt": value.get("completedAt"),
        "failure": {
            "code": failure.get("code"),
            "state": "reported",
        } if failure else None,
        "recovery": _public_recovery(value.get("recovery")),
        "summary": _safe_details(value.get("summary")) if isinstance(value.get("summary"), Mapping) else {},
        "receiptRef": value.get("receiptRef") if isinstance(value.get("receiptRef"), str) else None,
    }


def _public_command(command: Mapping[str, Any], *, replayed: bool = False) -> Dict[str, Any]:
    approvals = command.get("approvals") if isinstance(command.get("approvals"), Mapping) else {}
    executions = command.get("executions") if isinstance(command.get("executions"), Mapping) else {}
    latest_execution = executions.get(command.get("latestExecutionId"))
    return {
        "schemaVersion": SCHEMA_VERSION,
        "commandId": command.get("commandId"),
        "action": command.get("action"),
        "riskTier": command.get("riskTier"),
        "planHash": command.get("planHash"),
        "payloadHash": command.get("payloadHash"),
        "payload": {
            "state": "sealed",
            "fieldCount": len(command.get("payload", {})) if isinstance(command.get("payload"), Mapping) else 0,
            "rawValuesExposed": False,
        },
        "submittedBy": command.get("submittedBy"),
        "createdAt": command.get("createdAt"),
        "lastUpdatedAt": command.get("lastUpdatedAt"),
        "state": command.get("state"),
        "approval": {
            "requiredCount": command.get("requiredApprovals"),
            "receivedCount": len(approvals),
            "remainingCount": max(0, int(command.get("requiredApprovals", 0)) - len(approvals)),
            "submitterMayApprove": False,
        },
        "latestExecution": _public_execution(latest_execution, replayed=False)
        if isinstance(latest_execution, Mapping) else None,
        "recovery": _public_recovery(command.get("recovery")),
        "replayed": replayed,
    }


class CommandCenterStore:
    """Single-process durable command ledger with a deliberately narrow API.

    ``bootstrap_roles`` is trusted host configuration, not a client request.
    It is fingerprinted in the first durable state and cannot silently change
    on a later process start.  ``handlers`` is likewise trusted host code; it
    maps allowlisted action IDs to plain Python callables.
    """

    def __init__(
        self,
        path: os.PathLike[str] | str,
        *,
        bootstrap_roles: Optional[Mapping[str, Sequence[str]]] = None,
        handlers: Optional[Mapping[str, Callable[[Mapping[str, Any]], Mapping[str, Any]]]] = None,
        clock: Optional[Callable[[], float]] = None,
    ):
        self._path = os.path.abspath(os.fspath(path))
        self._bootstrap_roles = _normalise_bootstrap_roles(bootstrap_roles)
        self._bootstrap_fingerprint = _hash({
            "schemaVersion": SCHEMA_VERSION,
            "bootstrapRoles": self._bootstrap_roles,
        })
        self._handlers = self._normalise_handlers(handlers)
        self._clock = clock or (lambda: _datetime.datetime.now(_datetime.timezone.utc).timestamp())
        self._lock = _store_lock(self._path)
        with self._lock:
            self._load_locked()

    @staticmethod
    def _normalise_handlers(
        handlers: Optional[Mapping[str, Callable[[Mapping[str, Any]], Mapping[str, Any]]]],
    ) -> Dict[str, Callable[[Mapping[str, Any]], Mapping[str, Any]]]:
        if handlers is None:
            return {}
        if not isinstance(handlers, Mapping):
            raise CommandValidationError("INVALID_HANDLERS", "handlers must be an action-to-callable map")
        result = {}
        for raw_action, handler in handlers.items():
            action = _identifier(raw_action, "handler action")
            if action not in ACTION_DESCRIPTORS or not callable(handler):
                raise CommandValidationError("INVALID_HANDLER", "handler must target an allowlisted action")
            result[action] = handler
        return result

    def descriptor_catalog(self) -> list[Dict[str, Any]]:
        """Report static policy and whether this local host injected a handler."""
        rows = action_descriptors()
        for row in rows:
            row["handlerState"] = "available" if row["id"] in self._handlers else "not_configured"
        return rows

    def read_only_projection(self, *, limit: int = 100) -> Dict[str, Any]:
        """Return a bounded dashboard projection without an actor or action path.

        This is deliberately narrower than :meth:`read_command` and
        :meth:`audit_rows`: it exposes no payload values, backing path,
        operator identity, confirmation input, or handler detail.  The
        private gateway can show command progress and recovery state without
        turning a browser read into command authority.
        """
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_COMMANDS:
            raise CommandValidationError("INVALID_LIMIT", "command projection limit is outside the supported range")
        with self._lock:
            state = self._load_locked()
            commands = [
                command for command in state.get("commands", {}).values()
                if isinstance(command, Mapping)
            ]
            commands.sort(
                key=lambda command: (
                    str(command.get("lastUpdatedAt") or ""),
                    str(command.get("commandId") or ""),
                ),
                reverse=True,
            )
            state_counts = {name: 0 for name in sorted(COMMAND_STATES)}
            for command in commands:
                state_name = command.get("state")
                if state_name in state_counts:
                    state_counts[str(state_name)] += 1
            operators = [
                row for row in state.get("operators", {}).values()
                if isinstance(row, Mapping)
            ]
            role_counts = {role: 0 for role in sorted(KNOWN_ROLES)}
            active_operators = 0
            for operator in operators:
                if operator.get("status") == "active":
                    active_operators += 1
                    for role in operator.get("roles", []):
                        if role in role_counts:
                            role_counts[str(role)] += 1
            audit = [row for row in state.get("audit", []) if isinstance(row, Mapping)]
            audit_rows = [
                {
                    "at": row.get("at"),
                    "kind": row.get("kind"),
                    "commandId": row.get("commandId"),
                    "outcome": row.get("outcome"),
                    "details": _safe_details(row.get("details")) if isinstance(row.get("details"), Mapping) else {},
                    "actorIdentityExposed": False,
                }
                for row in audit[-limit:]
            ]
            return {
                "schemaVersion": SCHEMA_VERSION,
                "kind": "command-center-command-read-only-projection",
                "generatedAt": _now_utc(self._clock),
                "actionDescriptors": self.descriptor_catalog(),
                "commands": [_public_command(command) for command in commands[:limit]],
                "stateCounts": state_counts,
                "operatorCoverage": {
                    "operatorCount": len(operators),
                    "activeOperatorCount": active_operators,
                    "roleCounts": role_counts,
                    "operatorIdentitiesExposed": False,
                },
                "audit": {
                    "rows": audit_rows,
                    "droppedCount": state.get("auditDroppedCount", 0),
                    "actorIdentitiesExposed": False,
                },
                "authority": {
                    "handlerConfigured": bool(self._handlers),
                    "browserActionAuthority": False,
                    "automaticExecution": False,
                    "rawPayloadValues": False,
                    "operatorIdentities": False,
                },
            }

    def _new_state(self) -> Dict[str, Any]:
        created_at = _now_utc(self._clock)
        operators = {
            operator_id: {
                "operatorId": operator_id,
                "roles": _copy(roles),
                "status": "active" if roles else "disabled",
                "source": "trusted_bootstrap",
                "assignedAt": created_at,
                "assignedBy": [],
            }
            for operator_id, roles in self._bootstrap_roles.items()
        }
        return {
            "schemaVersion": SCHEMA_VERSION,
            "bootstrapFingerprint": self._bootstrap_fingerprint,
            "createdAt": created_at,
            "operators": operators,
            "commands": {},
            "roleAssignmentReceipts": {},
            "audit": [],
            "auditDroppedCount": 0,
        }

    def _load_locked(self) -> Dict[str, Any]:
        if os.path.lexists(self._path) and os.path.islink(self._path):
            raise CommandSafetyError("STORE_UNSAFE_PATH", "command store path must not be a symlink")
        if not os.path.exists(self._path):
            # Opening a read projection must not materialize a command
            # ledger. A newly-created in-memory state is persisted only by an
            # explicit command or role mutation.
            return self._new_state()
        if not os.path.isfile(self._path):
            raise CommandSafetyError("STORE_UNAVAILABLE", "command store is not a regular file")
        try:
            if os.path.getsize(self._path) > MAX_STORE_BYTES:
                raise CommandSafetyError("STORE_TOO_LARGE", "command store exceeds the safe size limit")
            with open(self._path, "rb") as handle:
                raw = handle.read(MAX_STORE_BYTES + 1)
            if len(raw) > MAX_STORE_BYTES:
                raise CommandSafetyError("STORE_TOO_LARGE", "command store exceeds the safe size limit")
            state = json.loads(raw.decode("utf-8"))
        except CommandCenterError:
            raise
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            raise CommandSafetyError("STORE_CORRUPT", "command store cannot be safely decoded") from exc
        self._validate_state(state)
        return state

    def _validate_state(self, state: Any) -> None:
        if not isinstance(state, Mapping):
            raise CommandSafetyError("STORE_CORRUPT", "command store root is invalid")
        expected = {
            "schemaVersion", "bootstrapFingerprint", "createdAt", "operators", "commands",
            "roleAssignmentReceipts", "audit", "auditDroppedCount",
        }
        if set(state) != expected or state.get("schemaVersion") != SCHEMA_VERSION:
            raise CommandSafetyError("STORE_SCHEMA_INVALID", "command store schema is unsupported")
        if state.get("bootstrapFingerprint") != self._bootstrap_fingerprint:
            raise CommandSafetyError(
                "STORE_BOOTSTRAP_MISMATCH",
                "trusted bootstrap configuration does not match the durable command store",
            )
        _utc_timestamp(state.get("createdAt"), "store createdAt")
        operators = state.get("operators")
        commands = state.get("commands")
        receipts = state.get("roleAssignmentReceipts")
        audit = state.get("audit")
        if not isinstance(operators, Mapping) or not isinstance(commands, Mapping):
            raise CommandSafetyError("STORE_CORRUPT", "command store maps are invalid")
        if not isinstance(receipts, Mapping) or not isinstance(audit, list):
            raise CommandSafetyError("STORE_CORRUPT", "command store receipt or audit state is invalid")
        if not isinstance(state.get("auditDroppedCount"), int) or state.get("auditDroppedCount") < 0:
            raise CommandSafetyError("STORE_CORRUPT", "command store audit count is invalid")
        if len(commands) > MAX_COMMANDS or len(receipts) > MAX_ROLE_ASSIGNMENT_RECEIPTS:
            raise CommandSafetyError("STORE_CAPACITY_INVALID", "command store exceeds its declared capacity")
        if len(audit) > MAX_AUDIT_ROWS:
            raise CommandSafetyError("STORE_CAPACITY_INVALID", "command store audit exceeds its declared capacity")
        for raw_operator, record in operators.items():
            operator_id = _identifier(raw_operator, "operatorId")
            if not isinstance(record, Mapping) or set(record) != {
                    "operatorId", "roles", "status", "source", "assignedAt", "assignedBy"}:
                raise CommandSafetyError("STORE_CORRUPT", "operator assignment record is invalid")
            if record.get("operatorId") != operator_id or record.get("status") not in ("active", "disabled"):
                raise CommandSafetyError("STORE_CORRUPT", "operator assignment record is inconsistent")
            roles = _normalise_roles(record.get("roles"), "stored roles")
            if roles != list(record.get("roles")):
                raise CommandSafetyError("STORE_CORRUPT", "stored roles are not canonical")
            if record.get("status") == "active" and not roles:
                raise CommandSafetyError("STORE_CORRUPT", "active operator has no roles")
            if record.get("status") == "disabled" and roles:
                raise CommandSafetyError("STORE_CORRUPT", "disabled operator still has roles")
            if record.get("source") not in ("trusted_bootstrap", "two_authorizer_assignment"):
                raise CommandSafetyError("STORE_CORRUPT", "operator assignment source is invalid")
            _utc_timestamp(record.get("assignedAt"), "operator assignedAt")
            assigned_by = record.get("assignedBy")
            if not isinstance(assigned_by, list) or len(assigned_by) > 2:
                raise CommandSafetyError("STORE_CORRUPT", "operator assignment authorizers are invalid")
            for authorizer in assigned_by:
                _identifier(authorizer, "assignment authorizer")
        for operator_id, roles in self._bootstrap_roles.items():
            record = operators.get(operator_id)
            if not isinstance(record, Mapping) or record.get("source") != "trusted_bootstrap":
                raise CommandSafetyError("STORE_BOOTSTRAP_MISMATCH", "trusted bootstrap operator is missing")
            if record.get("roles") != roles or record.get("status") != ("active" if roles else "disabled"):
                raise CommandSafetyError("STORE_BOOTSTRAP_MISMATCH", "trusted bootstrap roles were altered")
        for raw_command, command in commands.items():
            if _identifier(raw_command, "commandId") != raw_command:
                raise CommandSafetyError("STORE_CORRUPT", "command key is invalid")
            self._assert_command_integrity(command)
        for raw_receipt, receipt in receipts.items():
            receipt_id = _identifier(raw_receipt, "role assignment operationId")
            if not isinstance(receipt, Mapping) or receipt.get("operationId") != receipt_id:
                raise CommandSafetyError("STORE_CORRUPT", "role assignment receipt is invalid")
            _digest(receipt.get("requestHash"), "role assignment requestHash")
            result = receipt.get("result")
            if not isinstance(result, Mapping) or set(result) != {
                    "schemaVersion", "operationId", "subjectId", "roles", "status", "assignedAt", "replayed"}:
                raise CommandSafetyError("STORE_CORRUPT", "role assignment receipt result is invalid")
            if result.get("schemaVersion") != SCHEMA_VERSION or result.get("operationId") != receipt_id:
                raise CommandSafetyError("STORE_CORRUPT", "role assignment receipt result is inconsistent")
            _identifier(result.get("subjectId"), "receipt subjectId")
            _normalise_roles(result.get("roles"), "receipt roles")
            if result.get("status") not in ("active", "disabled") or result.get("replayed") is not False:
                raise CommandSafetyError("STORE_CORRUPT", "role assignment receipt result is invalid")
            _utc_timestamp(result.get("assignedAt"), "receipt assignedAt")
        for row in audit:
            if not isinstance(row, Mapping) or set(row) != {
                    "eventId", "at", "kind", "actorId", "commandId", "outcome", "details"}:
                raise CommandSafetyError("STORE_CORRUPT", "command audit row is invalid")
            _identifier(row.get("eventId"), "audit eventId")
            _utc_timestamp(row.get("at"), "audit timestamp")
            _identifier(row.get("kind"), "audit kind")
            _identifier(row.get("actorId"), "audit actorId")
            if row.get("commandId") is not None:
                _identifier(row.get("commandId"), "audit commandId")
            _identifier(row.get("outcome"), "audit outcome")
            details = _safe_payload(row.get("details"))
            if not isinstance(details, Mapping) or _canonical_json(details) != _canonical_json(row.get("details")):
                raise CommandSafetyError("STORE_CORRUPT", "command audit details are invalid")

    def _assert_command_integrity(self, command: Any) -> None:
        if not isinstance(command, Mapping):
            raise CommandSafetyError("STORE_CORRUPT", "command record is invalid")
        expected = {
            "schemaVersion", "commandId", "action", "descriptorRevision", "riskTier",
            "requiredApprovals", "confirmationPhrase", "payload", "payloadHash", "planHash",
            "submittedBy", "createdAt", "sealRequestHash", "state", "approvals", "executions",
            "recovery", "recoveryReceipts", "lastUpdatedAt", "latestExecutionId",
        }
        if set(command) != expected or command.get("schemaVersion") != SCHEMA_VERSION:
            raise CommandSafetyError("STORE_CORRUPT", "command record schema is invalid")
        command_id = _identifier(command.get("commandId"), "commandId")
        descriptor = _descriptor_for(command.get("action"))
        if command.get("descriptorRevision") != DESCRIPTOR_REVISION:
            raise CommandSafetyError("STORE_SCHEMA_INVALID", "command descriptor revision is unsupported")
        if command.get("riskTier") != descriptor["riskTier"]:
            raise CommandSafetyError("PLAN_TAMPERED", "command risk tier does not match its descriptor")
        if command.get("requiredApprovals") != descriptor["approvalCount"]:
            raise CommandSafetyError("PLAN_TAMPERED", "command approval policy does not match its descriptor")
        if command.get("confirmationPhrase") != descriptor["confirmation"]:
            raise CommandSafetyError("PLAN_TAMPERED", "command confirmation does not match its descriptor")
        payload = _validated_payload(descriptor, command.get("payload"))
        if _canonical_json(payload) != _canonical_json(command.get("payload")):
            raise CommandSafetyError("PLAN_TAMPERED", "command payload is not canonical")
        if command.get("payloadHash") != _hash(payload):
            raise CommandSafetyError("PLAN_TAMPERED", "command payload hash does not match")
        _identifier(command.get("submittedBy"), "submittedBy")
        _utc_timestamp(command.get("createdAt"), "command createdAt")
        _utc_timestamp(command.get("lastUpdatedAt"), "command lastUpdatedAt")
        _digest(command.get("sealRequestHash"), "seal request hash")
        if command.get("state") not in COMMAND_STATES:
            raise CommandSafetyError("STORE_CORRUPT", "command state is invalid")
        if command.get("planHash") != _hash(_plan_content(command)):
            raise CommandSafetyError("PLAN_TAMPERED", "sealed command plan hash does not match")
        approvals = command.get("approvals")
        executions = command.get("executions")
        recoveries = command.get("recoveryReceipts")
        if not isinstance(approvals, Mapping) or not isinstance(executions, Mapping) or not isinstance(recoveries, Mapping):
            raise CommandSafetyError("STORE_CORRUPT", "command receipt maps are invalid")
        if len(executions) > MAX_EXECUTIONS_PER_COMMAND or len(recoveries) > MAX_RECOVERY_RECEIPTS_PER_COMMAND:
            raise CommandSafetyError("STORE_CAPACITY_INVALID", "command receipt capacity is invalid")
        if len(approvals) > descriptor["approvalCount"]:
            raise CommandSafetyError("STORE_CORRUPT", "command has too many approvals")
        for raw_approver, approval in approvals.items():
            approver_id = _identifier(raw_approver, "approverId")
            if not isinstance(approval, Mapping) or set(approval) != {"approverId", "planHash", "approvedAt"}:
                raise CommandSafetyError("STORE_CORRUPT", "approval receipt is invalid")
            if approval.get("approverId") != approver_id or approval.get("planHash") != command.get("planHash"):
                raise CommandSafetyError("PLAN_TAMPERED", "approval does not bind the sealed plan")
            _utc_timestamp(approval.get("approvedAt"), "approval timestamp")
        for raw_execution, execution in executions.items():
            execution_id = _identifier(raw_execution, "executionId")
            self._assert_execution_integrity(execution, command, execution_id)
        latest = command.get("latestExecutionId")
        if latest is not None and (not isinstance(latest, str) or latest not in executions):
            raise CommandSafetyError("STORE_CORRUPT", "latest execution pointer is invalid")
        recovery = command.get("recovery")
        if not isinstance(recovery, Mapping) or set(recovery) != {
                "state", "reasonCode", "updatedAt", "resolution", "receiptRef"}:
            raise CommandSafetyError("STORE_CORRUPT", "command recovery state is invalid")
        if recovery.get("state") not in RECOVERY_STATES:
            raise CommandSafetyError("STORE_CORRUPT", "command recovery state is invalid")
        if recovery.get("reasonCode") is not None:
            _identifier(recovery.get("reasonCode"), "recovery reasonCode")
        _utc_timestamp(recovery.get("updatedAt"), "recovery updatedAt")
        if recovery.get("resolution") is not None and recovery.get("resolution") not in RECOVERY_RESOLUTIONS:
            raise CommandSafetyError("STORE_CORRUPT", "command recovery resolution is invalid")
        if recovery.get("receiptRef") is not None:
            _identifier(recovery.get("receiptRef"), "recovery receiptRef")
        latest_execution = executions.get(latest) if isinstance(latest, str) else None
        command_state = command.get("state")
        approval_count = len(approvals)
        required_approvals = descriptor["approvalCount"]
        if command_state == "awaiting_approval":
            if executions or required_approvals <= 0 or approval_count >= required_approvals:
                raise CommandSafetyError("STORE_CORRUPT", "approval-pending command lifecycle is invalid")
        elif command_state == "awaiting_confirmation":
            if executions or approval_count != required_approvals:
                raise CommandSafetyError("STORE_CORRUPT", "confirmation-pending command lifecycle is invalid")
        elif command_state == "executing":
            if not isinstance(latest_execution, Mapping) or latest_execution.get("state") != "executing":
                raise CommandSafetyError("STORE_CORRUPT", "executing command lifecycle is invalid")
        elif command_state == "succeeded":
            if (not isinstance(latest_execution, Mapping) or latest_execution.get("state") != "succeeded"
                    or recovery.get("state") != "not_required"):
                raise CommandSafetyError("STORE_CORRUPT", "successful command lifecycle is invalid")
        elif command_state == "failed":
            if (not isinstance(latest_execution, Mapping) or latest_execution.get("state") != "failed"
                    or recovery.get("state") != "not_required"):
                raise CommandSafetyError("STORE_CORRUPT", "failed command lifecycle is invalid")
        elif command_state == "recovery_required":
            latest_recovery = latest_execution.get("recovery") if isinstance(latest_execution, Mapping) else {}
            if (not isinstance(latest_execution, Mapping)
                    or latest_execution.get("state") not in ("failed", "recovery_required")
                    or not isinstance(latest_recovery, Mapping)
                    or latest_recovery.get("state") not in ("required", "unknown")
                    or recovery.get("state") not in ("required", "unknown")):
                raise CommandSafetyError("STORE_CORRUPT", "recovery-pending command lifecycle is invalid")
        elif command_state == "recovery_resolved":
            if (not isinstance(latest_execution, Mapping)
                    or latest_execution.get("state") != "recovery_resolved"
                    or recovery.get("state") != "resolved"):
                raise CommandSafetyError("STORE_CORRUPT", "resolved-recovery command lifecycle is invalid")
        for raw_recovery, receipt in recoveries.items():
            recovery_id = _identifier(raw_recovery, "recoveryId")
            if not isinstance(receipt, Mapping) or receipt.get("recoveryId") != recovery_id:
                raise CommandSafetyError("STORE_CORRUPT", "recovery receipt is invalid")
            _digest(receipt.get("requestHash"), "recovery request hash")
            _utc_timestamp(receipt.get("createdAt"), "recovery timestamp")
            result = receipt.get("result")
            if not isinstance(result, Mapping) or set(result) != {
                    "schemaVersion", "commandId", "executionId", "recoveryId", "state", "recovery", "replayed"}:
                raise CommandSafetyError("STORE_CORRUPT", "recovery receipt result is invalid")
            if (result.get("schemaVersion") != SCHEMA_VERSION
                    or result.get("commandId") != command_id
                    or result.get("recoveryId") != recovery_id
                    or result.get("state") not in ("recovery_required", "recovery_resolved")
                    or result.get("replayed") is not False):
                raise CommandSafetyError("STORE_CORRUPT", "recovery receipt result is inconsistent")
            _identifier(result.get("executionId"), "recovery receipt executionId")
            result_recovery = result.get("recovery")
            if not isinstance(result_recovery, Mapping) or set(result_recovery) != {
                    "state", "reasonCode", "updatedAt", "resolution", "receiptRef"}:
                raise CommandSafetyError("STORE_CORRUPT", "recovery receipt detail is invalid")
            if result_recovery.get("state") not in RECOVERY_STATES:
                raise CommandSafetyError("STORE_CORRUPT", "recovery receipt detail is invalid")
            if result_recovery.get("reasonCode") is not None:
                _identifier(result_recovery.get("reasonCode"), "recovery receipt reasonCode")
            _utc_timestamp(result_recovery.get("updatedAt"), "recovery receipt updatedAt")
            if (result_recovery.get("resolution") is not None
                    and result_recovery.get("resolution") not in RECOVERY_RESOLUTIONS):
                raise CommandSafetyError("STORE_CORRUPT", "recovery receipt resolution is invalid")
            if result_recovery.get("receiptRef") is not None:
                _identifier(result_recovery.get("receiptRef"), "recovery receipt reference")
        if command_id != command.get("commandId"):
            raise CommandSafetyError("STORE_CORRUPT", "command record key mismatch")

    @staticmethod
    def _assert_execution_integrity(execution: Any, command: Mapping[str, Any], execution_id: str) -> None:
        if not isinstance(execution, Mapping) or set(execution) != {
                "executionId", "requestHash", "actorId", "planHash", "confirmationHash", "state",
                "startedAt", "completedAt", "failure", "recovery", "summary", "receiptRef"}:
            raise CommandSafetyError("STORE_CORRUPT", "execution receipt is invalid")
        if execution.get("executionId") != execution_id or execution.get("planHash") != command.get("planHash"):
            raise CommandSafetyError("PLAN_TAMPERED", "execution does not bind the sealed plan")
        _digest(execution.get("requestHash"), "execution request hash")
        _identifier(execution.get("actorId"), "execution actor")
        _digest(execution.get("confirmationHash"), "confirmation hash")
        if execution.get("state") not in EXECUTION_STATES:
            raise CommandSafetyError("STORE_CORRUPT", "execution state is invalid")
        _utc_timestamp(execution.get("startedAt"), "execution startedAt")
        if execution.get("completedAt") is not None:
            _utc_timestamp(execution.get("completedAt"), "execution completedAt")
        if execution.get("failure") is not None:
            failure = execution.get("failure")
            if not isinstance(failure, Mapping) or set(failure) != {"code"}:
                raise CommandSafetyError("STORE_CORRUPT", "execution failure is invalid")
            _identifier(failure.get("code"), "failure code")
        recovery = execution.get("recovery")
        if not isinstance(recovery, Mapping) or set(recovery) != {
                "state", "reasonCode", "updatedAt", "resolution", "receiptRef"}:
            raise CommandSafetyError("STORE_CORRUPT", "execution recovery is invalid")
        if recovery.get("state") not in RECOVERY_STATES:
            raise CommandSafetyError("STORE_CORRUPT", "execution recovery state is invalid")
        if recovery.get("reasonCode") is not None:
            _identifier(recovery.get("reasonCode"), "execution recovery reasonCode")
        _utc_timestamp(recovery.get("updatedAt"), "execution recovery updatedAt")
        if recovery.get("resolution") is not None and recovery.get("resolution") not in RECOVERY_RESOLUTIONS:
            raise CommandSafetyError("STORE_CORRUPT", "execution recovery resolution is invalid")
        if recovery.get("receiptRef") is not None:
            _identifier(recovery.get("receiptRef"), "execution recovery receiptRef")
        summary = _safe_payload(execution.get("summary"))
        if not isinstance(summary, Mapping) or _canonical_json(summary) != _canonical_json(execution.get("summary")):
            raise CommandSafetyError("STORE_CORRUPT", "execution summary is invalid")
        if execution.get("receiptRef") is not None:
            _identifier(execution.get("receiptRef"), "receiptRef")
        execution_state = execution.get("state")
        failure = execution.get("failure")
        if execution_state == "executing":
            if execution.get("completedAt") is not None or failure is not None or recovery.get("state") != "unknown":
                raise CommandSafetyError("STORE_CORRUPT", "executing receipt lifecycle is invalid")
        elif execution_state == "succeeded":
            if execution.get("completedAt") is None or failure is not None or recovery.get("state") != "not_required":
                raise CommandSafetyError("STORE_CORRUPT", "successful receipt lifecycle is invalid")
        elif execution_state == "failed":
            if (execution.get("completedAt") is None or failure is None
                    or recovery.get("state") not in ("not_required", "required", "unknown")):
                raise CommandSafetyError("STORE_CORRUPT", "failed receipt lifecycle is invalid")
        elif execution_state == "recovery_required":
            if (execution.get("completedAt") is None or failure is None
                    or recovery.get("state") not in ("required", "unknown")):
                raise CommandSafetyError("STORE_CORRUPT", "recovery-pending receipt lifecycle is invalid")
        elif execution_state == "recovery_resolved":
            if execution.get("completedAt") is None or recovery.get("state") != "resolved":
                raise CommandSafetyError("STORE_CORRUPT", "resolved recovery receipt lifecycle is invalid")

    def _write_locked(self, state: Mapping[str, Any]) -> None:
        self._validate_state(state)
        raw = _canonical_json(state)
        if len(raw) > MAX_STORE_BYTES:
            raise CommandSafetyError("STORE_CAPACITY", "command store requires a deliberate archival step")
        if os.path.lexists(self._path) and os.path.islink(self._path):
            raise CommandSafetyError("STORE_UNSAFE_PATH", "command store path must not be a symlink")
        directory = os.path.dirname(self._path) or os.curdir
        temporary = "%s.%s.tmp" % (self._path, uuid.uuid4().hex)
        try:
            if os.path.lexists(directory) and os.path.islink(directory):
                raise CommandSafetyError("STORE_UNSAFE_PATH", "command store directory must not be a symlink")
            os.makedirs(directory, exist_ok=True)
            if os.path.islink(directory):
                raise CommandSafetyError("STORE_UNSAFE_PATH", "command store directory must not be a symlink")
            with open(temporary, "xb") as handle:
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self._path)
        except CommandCenterError:
            raise
        except OSError as exc:
            raise CommandSafetyError("STORE_WRITE_FAILED", "command store could not be durably written") from exc
        finally:
            try:
                if os.path.exists(temporary):
                    os.remove(temporary)
            except OSError:
                pass

    def _append_audit(
        self, state: Dict[str, Any], *, kind: str, actor_id: str, outcome: str,
        command_id: Optional[str] = None, details: Optional[Mapping[str, Any]] = None,
    ) -> None:
        at = _now_utc(self._clock)
        event_payload = {
            "at": at,
            "kind": _identifier(kind, "audit kind"),
            "actorId": _identifier(actor_id, "audit actorId"),
            "commandId": _identifier(command_id, "audit commandId") if command_id else None,
            "outcome": _identifier(outcome, "audit outcome"),
            "details": _safe_details(dict(details or {})),
        }
        event_payload["eventId"] = "cc.%s" % _hash(event_payload)[:40]
        audit = state["audit"]
        audit.append(event_payload)
        if len(audit) > MAX_AUDIT_ROWS:
            state["auditDroppedCount"] += len(audit) - MAX_AUDIT_ROWS
            del audit[:-MAX_AUDIT_ROWS]

    @staticmethod
    def _operator_roles(state: Mapping[str, Any], operator_id: str) -> set[str]:
        record = state.get("operators", {}).get(operator_id)
        if not isinstance(record, Mapping) or record.get("status") != "active":
            return set()
        roles = record.get("roles")
        return set(roles) if isinstance(roles, list) else set()

    def _require_roles(self, state: Mapping[str, Any], operator_id: str, permitted: Iterable[str]) -> set[str]:
        operator_id = _identifier(operator_id, "operatorId")
        roles = self._operator_roles(state, operator_id)
        if not roles:
            raise CommandAuthorizationError("OPERATOR_NOT_AUTHORIZED", "operator is not active in the command store")
        permitted_set = set(permitted)
        if not roles.intersection(permitted_set):
            raise CommandAuthorizationError("ROLE_REQUIRED", "operator lacks the role required for this command")
        return roles

    def assign_operator_roles(
        self, *, operation_id: str, actor_id: str, co_authorizer_id: str,
        subject_id: str, roles: Sequence[str], typed_confirmation: str,
    ) -> Dict[str, Any]:
        """Assign/revoke fixed roles using two distinct administrators.

        Bootstrap identities remain immutable here; changing them requires
        trusted host configuration plus a deliberate store migration.  A
        caller cannot change its own roles or use the target as an authorizer.
        """
        operation_id = _identifier(operation_id, "operationId")
        actor_id = _identifier(actor_id, "actorId")
        co_authorizer_id = _identifier(co_authorizer_id, "coAuthorizerId")
        subject_id = _identifier(subject_id, "subjectId")
        _require_confirmation(typed_confirmation, ROLE_ASSIGNMENT_CONFIRMATION)
        normalized_roles = _normalise_roles(roles)
        if len({actor_id, co_authorizer_id, subject_id}) != 3:
            raise CommandAuthorizationError(
                "ROLE_ASSIGNMENT_SEPARATION", "role target and authorizers must be three distinct operators")
        request = {
            "operationId": operation_id,
            "actorId": actor_id,
            "coAuthorizerId": co_authorizer_id,
            "subjectId": subject_id,
            "roles": normalized_roles,
            "confirmation": ROLE_ASSIGNMENT_CONFIRMATION,
        }
        request_hash = _hash(request)
        with self._lock:
            state = self._load_locked()
            self._require_roles(state, actor_id, (ROLE_AUTHORIZATION_ADMIN,))
            self._require_roles(state, co_authorizer_id, (ROLE_AUTHORIZATION_ADMIN,))
            if subject_id in self._bootstrap_roles:
                raise CommandSafetyError(
                    "BOOTSTRAP_ROLE_IMMUTABLE", "trusted bootstrap roles cannot be changed by a command")
            existing = state["roleAssignmentReceipts"].get(operation_id)
            if existing is not None:
                if not isinstance(existing, Mapping) or existing.get("requestHash") != request_hash:
                    raise CommandConflictError("OPERATION_CONFLICT", "role assignment id was already used differently")
                result = existing.get("result")
                if not isinstance(result, Mapping):
                    raise CommandSafetyError("STORE_CORRUPT", "role assignment receipt result is invalid")
                replay = _copy(result)
                replay["replayed"] = True
                return replay
            if len(state["roleAssignmentReceipts"]) >= MAX_ROLE_ASSIGNMENT_RECEIPTS:
                raise CommandSafetyError("RECEIPT_CAPACITY", "role assignment receipts require archival before reuse")
            assigned_at = _now_utc(self._clock)
            record = {
                "operatorId": subject_id,
                "roles": normalized_roles,
                "status": "active" if normalized_roles else "disabled",
                "source": "two_authorizer_assignment",
                "assignedAt": assigned_at,
                "assignedBy": sorted((actor_id, co_authorizer_id)),
            }
            state["operators"][subject_id] = record
            result = {
                "schemaVersion": SCHEMA_VERSION,
                "operationId": operation_id,
                "subjectId": subject_id,
                "roles": _copy(normalized_roles),
                "status": record["status"],
                "assignedAt": assigned_at,
                "replayed": False,
            }
            state["roleAssignmentReceipts"][operation_id] = {
                "operationId": operation_id,
                "requestHash": request_hash,
                "result": _copy(result),
            }
            self._append_audit(
                state, kind="role_assignment", actor_id=actor_id, outcome="applied",
                details={"operationId": operation_id, "subjectId": subject_id, "roleCount": len(normalized_roles)},
            )
            self._write_locked(state)
            return result

    def seal_plan(
        self, *, command_id: str, actor_id: str, action: str, payload: Mapping[str, Any],
    ) -> Dict[str, Any]:
        """Create or exact-replay a sealed command plan without invoking a handler."""
        command_id = _identifier(command_id, "commandId")
        actor_id = _identifier(actor_id, "actorId")
        descriptor = _descriptor_for(action)
        safe_payload = _validated_payload(descriptor, payload)
        request_hash = _hash({
            "commandId": command_id, "actorId": actor_id, "action": descriptor["id"],
            "payload": safe_payload,
        })
        with self._lock:
            state = self._load_locked()
            self._require_roles(state, actor_id, descriptor["requiredRoles"])
            existing = state["commands"].get(command_id)
            if existing is not None:
                self._assert_command_integrity(existing)
                if existing.get("sealRequestHash") != request_hash:
                    raise CommandConflictError("COMMAND_ID_CONFLICT", "command id already seals different content")
                return _public_command(existing, replayed=True)
            if len(state["commands"]) >= MAX_COMMANDS:
                raise CommandSafetyError("COMMAND_CAPACITY", "command store requires an archival step before more plans")
            created_at = _now_utc(self._clock)
            payload_hash = _hash(safe_payload)
            command: Dict[str, Any] = {
                "schemaVersion": SCHEMA_VERSION,
                "commandId": command_id,
                "action": descriptor["id"],
                "descriptorRevision": DESCRIPTOR_REVISION,
                "riskTier": descriptor["riskTier"],
                "requiredApprovals": descriptor["approvalCount"],
                "confirmationPhrase": descriptor["confirmation"],
                "payload": _copy(safe_payload),
                "payloadHash": payload_hash,
                "submittedBy": actor_id,
                "createdAt": created_at,
                "sealRequestHash": request_hash,
                "state": "awaiting_approval" if descriptor["approvalCount"] else "awaiting_confirmation",
                "approvals": {},
                "executions": {},
                "recovery": {
                    "state": "not_required", "reasonCode": None, "updatedAt": created_at,
                    "resolution": None, "receiptRef": None,
                },
                "recoveryReceipts": {},
                "lastUpdatedAt": created_at,
                "latestExecutionId": None,
            }
            command["planHash"] = _hash(_plan_content(command))
            state["commands"][command_id] = command
            self._append_audit(
                state, kind="plan_sealed", actor_id=actor_id, command_id=command_id, outcome="sealed",
                details={"action": descriptor["id"], "riskTier": descriptor["riskTier"], "planHash": command["planHash"]},
            )
            self._write_locked(state)
            return _public_command(command)

    def approve_plan(self, *, command_id: str, approver_id: str, plan_hash: str) -> Dict[str, Any]:
        """Record one distinct non-submitter approval bound to the sealed hash."""
        command_id = _identifier(command_id, "commandId")
        approver_id = _identifier(approver_id, "approverId")
        plan_hash = _digest(plan_hash, "planHash")
        with self._lock:
            state = self._load_locked()
            command = self._command(state, command_id)
            descriptor = _descriptor_for(command["action"])
            if descriptor["approvalCount"] == 0:
                raise CommandValidationError("APPROVAL_NOT_REQUIRED", "this command does not require an approval")
            self._require_roles(state, approver_id, descriptor["approvalRoles"])
            if approver_id == command["submittedBy"]:
                raise CommandAuthorizationError("SELF_APPROVAL_FORBIDDEN", "submitter cannot approve its own command")
            self._assert_plan_hash(command, plan_hash)
            if command["state"] not in ("awaiting_approval", "awaiting_confirmation"):
                raise CommandConflictError("COMMAND_NOT_APPROVABLE", "command is not awaiting approval")
            existing = command["approvals"].get(approver_id)
            if existing is not None:
                if existing.get("planHash") != plan_hash:
                    raise CommandSafetyError("PLAN_TAMPERED", "stored approval does not match the sealed plan")
                return _public_command(command, replayed=True)
            if len(command["approvals"]) >= descriptor["approvalCount"]:
                raise CommandConflictError("APPROVALS_COMPLETE", "command already has all required approvals")
            command["approvals"][approver_id] = {
                "approverId": approver_id,
                "planHash": plan_hash,
                "approvedAt": _now_utc(self._clock),
            }
            command["lastUpdatedAt"] = _now_utc(self._clock)
            if len(command["approvals"]) >= descriptor["approvalCount"]:
                command["state"] = "awaiting_confirmation"
            self._append_audit(
                state, kind="plan_approval", actor_id=approver_id, command_id=command_id,
                outcome="approved", details={"planHash": plan_hash, "approvalCount": len(command["approvals"])},
            )
            self._write_locked(state)
            return _public_command(command)

    def execute(
        self, *, command_id: str, execution_id: str, actor_id: str, plan_hash: str,
        typed_confirmation: str,
    ) -> Dict[str, Any]:
        """Durably start exactly one injected handler invocation, then record its outcome."""
        command_id = _identifier(command_id, "commandId")
        execution_id = _identifier(execution_id, "executionId")
        actor_id = _identifier(actor_id, "actorId")
        plan_hash = _digest(plan_hash, "planHash")
        with self._lock:
            state = self._load_locked()
            command = self._command(state, command_id)
            descriptor = _descriptor_for(command["action"])
            self._assert_plan_hash(command, plan_hash)
            self._require_roles(state, actor_id, descriptor["requiredRoles"])
            if actor_id != command["submittedBy"]:
                raise CommandAuthorizationError("EXECUTOR_MISMATCH", "only the original submitter may execute this command")
            _require_confirmation(typed_confirmation, descriptor["confirmation"])
            request_hash = _hash({
                "commandId": command_id, "executionId": execution_id, "actorId": actor_id,
                "planHash": plan_hash, "confirmation": descriptor["confirmation"],
            })
            existing = command["executions"].get(execution_id)
            if existing is not None:
                if existing.get("requestHash") != request_hash:
                    raise CommandConflictError("EXECUTION_ID_CONFLICT", "execution id was already used differently")
                return _public_execution(existing, replayed=True)
            if command["state"] in ("succeeded", "failed", "recovery_required", "recovery_resolved"):
                raise CommandConflictError("COMMAND_TERMINAL", "terminal command states require a new sealed command")
            if command["state"] == "executing":
                raise CommandConflictError("COMMAND_EXECUTING", "another execution is already in progress or requires recovery")
            if len(command["approvals"]) < descriptor["approvalCount"]:
                raise CommandAuthorizationError("APPROVAL_REQUIRED", "command lacks the required distinct approvals")
            if len(command["executions"]) >= MAX_EXECUTIONS_PER_COMMAND:
                raise CommandSafetyError("EXECUTION_CAPACITY", "command execution receipts require archival")
            started_at = _now_utc(self._clock)
            execution = {
                "executionId": execution_id,
                "requestHash": request_hash,
                "actorId": actor_id,
                "planHash": plan_hash,
                "confirmationHash": _hash({"confirmation": descriptor["confirmation"]}),
                "state": "executing",
                "startedAt": started_at,
                "completedAt": None,
                "failure": None,
                "recovery": {
                    "state": "unknown", "reasonCode": "handler_outcome_pending", "updatedAt": started_at,
                    "resolution": None, "receiptRef": None,
                },
                "summary": {},
                "receiptRef": None,
            }
            command["executions"][execution_id] = execution
            command["latestExecutionId"] = execution_id
            command["state"] = "executing"
            command["lastUpdatedAt"] = started_at
            self._append_audit(
                state, kind="command_execution", actor_id=actor_id, command_id=command_id,
                outcome="started", details={"executionId": execution_id, "planHash": plan_hash},
            )
            self._write_locked(state)
            handler = self._handlers.get(descriptor["id"])
            context = self._handler_context(command)

        if handler is None:
            outcome = self._failure_outcome("HANDLER_UNAVAILABLE", "not_required")
        else:
            try:
                outcome = self._normalise_handler_outcome(handler(_copy(context)))
            except Exception:
                # The handler could have produced a partial external effect
                # before it failed.  Never retry it automatically.
                outcome = self._failure_outcome("HANDLER_EXCEPTION", "unknown")
        return self._finish_execution(command_id, execution_id, actor_id, plan_hash, outcome)

    @staticmethod
    def _handler_context(command: Mapping[str, Any]) -> Dict[str, Any]:
        approvals = command.get("approvals") if isinstance(command.get("approvals"), Mapping) else {}
        return {
            "schemaVersion": SCHEMA_VERSION,
            "commandId": command["commandId"],
            "action": command["action"],
            "riskTier": command["riskTier"],
            "planHash": command["planHash"],
            "payload": _copy(command["payload"]),
            "submittedBy": command["submittedBy"],
            "approvalCount": len(approvals),
        }

    @staticmethod
    def _failure_outcome(code: str, recovery_state: str) -> Dict[str, Any]:
        return {
            "state": "failed",
            "failure": {"code": _identifier(code, "failure code")},
            "recoveryState": recovery_state,
            "summary": {},
            "receiptRef": None,
        }

    @staticmethod
    def _normalise_handler_outcome(value: Any) -> Dict[str, Any]:
        try:
            if not isinstance(value, Mapping):
                raise CommandValidationError("INVALID_HANDLER_RESULT", "handler result must be an object")
            state = value.get("state")
            if state not in ("succeeded", "failed"):
                raise CommandValidationError("INVALID_HANDLER_RESULT", "handler result state is unsupported")
            allowed = {"state", "summary", "receiptRef"}
            if state == "failed":
                allowed.update(("failureCode", "recoveryState"))
            if set(value) - allowed:
                raise CommandValidationError("INVALID_HANDLER_RESULT", "handler result contains unsupported fields")
            summary = _safe_payload(dict(value.get("summary") or {}))
            if not isinstance(summary, dict) or len(_canonical_json(summary)) > MAX_PAYLOAD_BYTES:
                raise CommandValidationError("INVALID_HANDLER_RESULT", "handler summary is invalid")
            receipt_ref = value.get("receiptRef")
            if receipt_ref is not None:
                receipt_ref = _identifier(receipt_ref, "receiptRef")
            if state == "succeeded":
                return {
                    "state": "succeeded", "failure": None, "recoveryState": "not_required",
                    "summary": summary, "receiptRef": receipt_ref,
                }
            failure_code = _identifier(value.get("failureCode") or "HANDLER_REPORTED_FAILURE", "failureCode")
            recovery_state = value.get("recoveryState")
            if recovery_state not in ("not_required", "required", "unknown"):
                raise CommandValidationError("INVALID_HANDLER_RESULT", "handler recovery state is invalid")
            return {
                "state": "failed", "failure": {"code": failure_code},
                "recoveryState": recovery_state, "summary": summary, "receiptRef": receipt_ref,
            }
        except CommandCenterError:
            return CommandCenterStore._failure_outcome("HANDLER_RESULT_INVALID", "unknown")

    def _finish_execution(
        self, command_id: str, execution_id: str, actor_id: str,
        plan_hash: str, outcome: Mapping[str, Any],
    ) -> Dict[str, Any]:
        with self._lock:
            state = self._load_locked()
            command = self._command(state, command_id)
            execution = command["executions"].get(execution_id)
            if not isinstance(execution, Mapping):
                raise CommandSafetyError("EXECUTION_LOST", "durable execution receipt is missing after handler return")
            if execution.get("state") != "executing" or execution.get("actorId") != actor_id:
                raise CommandSafetyError("EXECUTION_STATE_CHANGED", "execution state changed while handler was running")
            self._assert_plan_hash(command, plan_hash)
            completed_at = _now_utc(self._clock)
            execution["state"] = outcome["state"]
            execution["completedAt"] = completed_at
            execution["failure"] = _copy(outcome["failure"])
            recovery_state = outcome["recoveryState"]
            execution["recovery"] = {
                "state": recovery_state,
                "reasonCode": outcome["failure"]["code"] if outcome["failure"] else None,
                "updatedAt": completed_at,
                "resolution": None,
                "receiptRef": outcome.get("receiptRef"),
            }
            execution["summary"] = _copy(outcome["summary"])
            execution["receiptRef"] = outcome.get("receiptRef")
            if outcome["state"] == "succeeded":
                command["state"] = "succeeded"
                command["recovery"] = _copy(execution["recovery"])
                audit_outcome = "succeeded"
            elif recovery_state in ("required", "unknown"):
                command["state"] = "recovery_required"
                command["recovery"] = _copy(execution["recovery"])
                audit_outcome = "recovery_required"
            else:
                command["state"] = "failed"
                command["recovery"] = _copy(execution["recovery"])
                audit_outcome = "failed"
            command["lastUpdatedAt"] = completed_at
            self._append_audit(
                state, kind="command_execution", actor_id=actor_id, command_id=command_id,
                outcome=audit_outcome,
                details={"executionId": execution_id, "failureCode": execution["failure"]["code"] if execution["failure"] else None},
            )
            self._write_locked(state)
            return _public_execution(execution, replayed=False)

    def mark_recovery_required(
        self, *, command_id: str, execution_id: str, recovery_id: str, actor_id: str,
        plan_hash: str, reason_code: str, typed_confirmation: str,
    ) -> Dict[str, Any]:
        """Stop an interrupted execution from being retried; this never calls a handler."""
        command_id = _identifier(command_id, "commandId")
        execution_id = _identifier(execution_id, "executionId")
        recovery_id = _identifier(recovery_id, "recoveryId")
        actor_id = _identifier(actor_id, "actorId")
        plan_hash = _digest(plan_hash, "planHash")
        reason_code = _identifier(reason_code, "reasonCode")
        _require_confirmation(typed_confirmation, RECOVERY_MARK_CONFIRMATION)
        request_hash = _hash({
            "commandId": command_id, "executionId": execution_id, "recoveryId": recovery_id,
            "actorId": actor_id, "planHash": plan_hash, "reasonCode": reason_code,
            "confirmation": RECOVERY_MARK_CONFIRMATION,
        })
        with self._lock:
            state = self._load_locked()
            command = self._command(state, command_id)
            self._assert_plan_hash(command, plan_hash)
            self._require_roles(state, actor_id, (ROLE_RECOVERY_MANAGER,))
            execution = command["executions"].get(execution_id)
            if not isinstance(execution, Mapping):
                raise CommandValidationError("UNKNOWN_EXECUTION", "command execution does not exist")
            if actor_id == execution.get("actorId"):
                raise CommandAuthorizationError(
                    "RECOVERY_SEPARATION", "execution actor cannot declare its own execution uncertain")
            existing = command["recoveryReceipts"].get(recovery_id)
            if existing is not None:
                if existing.get("requestHash") != request_hash:
                    raise CommandConflictError("RECOVERY_ID_CONFLICT", "recovery id was already used differently")
                replay = _copy(existing["result"])
                replay["replayed"] = True
                return replay
            if execution.get("state") != "executing":
                raise CommandConflictError("RECOVERY_NOT_NEEDED", "only an interrupted executing receipt can be marked")
            if len(command["recoveryReceipts"]) >= MAX_RECOVERY_RECEIPTS_PER_COMMAND:
                raise CommandSafetyError("RECOVERY_CAPACITY", "recovery receipts require archival")
            updated_at = _now_utc(self._clock)
            recovery = {
                "state": "required", "reasonCode": reason_code, "updatedAt": updated_at,
                "resolution": None, "receiptRef": None,
            }
            execution["state"] = "recovery_required"
            execution["completedAt"] = updated_at
            execution["failure"] = {"code": "INTERRUPTED_EXECUTION"}
            execution["recovery"] = _copy(recovery)
            command["state"] = "recovery_required"
            command["recovery"] = _copy(recovery)
            command["lastUpdatedAt"] = updated_at
            result = {
                "schemaVersion": SCHEMA_VERSION,
                "commandId": command_id,
                "executionId": execution_id,
                "recoveryId": recovery_id,
                "state": "recovery_required",
                "recovery": _public_recovery(recovery),
                "replayed": False,
            }
            command["recoveryReceipts"][recovery_id] = {
                "recoveryId": recovery_id,
                "requestHash": request_hash,
                "createdAt": updated_at,
                "result": _copy(result),
            }
            self._append_audit(
                state, kind="recovery_mark", actor_id=actor_id, command_id=command_id,
                outcome="recovery_required", details={"executionId": execution_id, "reasonCode": reason_code},
            )
            self._write_locked(state)
            return result

    def resolve_recovery(
        self, *, command_id: str, execution_id: str, recovery_id: str, actor_id: str,
        co_authorizer_id: str, plan_hash: str, resolution: str, receipt_ref: Optional[str],
        typed_confirmation: str,
    ) -> Dict[str, Any]:
        """Record a two-person recovery resolution without performing recovery work."""
        command_id = _identifier(command_id, "commandId")
        execution_id = _identifier(execution_id, "executionId")
        recovery_id = _identifier(recovery_id, "recoveryId")
        actor_id = _identifier(actor_id, "actorId")
        co_authorizer_id = _identifier(co_authorizer_id, "coAuthorizerId")
        plan_hash = _digest(plan_hash, "planHash")
        if actor_id == co_authorizer_id:
            raise CommandAuthorizationError("RECOVERY_SEPARATION", "recovery resolution requires two distinct operators")
        if resolution not in RECOVERY_RESOLUTIONS:
            raise CommandValidationError("INVALID_RECOVERY_RESOLUTION", "recovery resolution is not allowlisted")
        if receipt_ref is not None:
            receipt_ref = _identifier(receipt_ref, "receiptRef")
        _require_confirmation(typed_confirmation, RECOVERY_RESOLVE_CONFIRMATION)
        request_hash = _hash({
            "commandId": command_id, "executionId": execution_id, "recoveryId": recovery_id,
            "actorId": actor_id, "coAuthorizerId": co_authorizer_id, "planHash": plan_hash,
            "resolution": resolution, "receiptRef": receipt_ref,
            "confirmation": RECOVERY_RESOLVE_CONFIRMATION,
        })
        with self._lock:
            state = self._load_locked()
            command = self._command(state, command_id)
            self._assert_plan_hash(command, plan_hash)
            self._require_roles(state, actor_id, (ROLE_RECOVERY_MANAGER,))
            self._require_roles(state, co_authorizer_id, (ROLE_AUTHORIZATION_ADMIN,))
            execution = command["executions"].get(execution_id)
            if not isinstance(execution, Mapping):
                raise CommandValidationError("UNKNOWN_EXECUTION", "command execution does not exist")
            if actor_id == execution.get("actorId") or co_authorizer_id == execution.get("actorId"):
                raise CommandAuthorizationError(
                    "RECOVERY_SEPARATION", "execution actor cannot resolve its own uncertain execution")
            existing = command["recoveryReceipts"].get(recovery_id)
            if existing is not None:
                if existing.get("requestHash") != request_hash:
                    raise CommandConflictError("RECOVERY_ID_CONFLICT", "recovery id was already used differently")
                replay = _copy(existing["result"])
                replay["replayed"] = True
                return replay
            execution_recovery = execution.get("recovery") if isinstance(execution.get("recovery"), Mapping) else {}
            if (command.get("state") != "recovery_required"
                    or execution.get("state") not in ("failed", "recovery_required")
                    or execution_recovery.get("state") not in ("required", "unknown")):
                raise CommandConflictError("RECOVERY_NOT_PENDING", "command is not awaiting recovery resolution")
            if len(command["recoveryReceipts"]) >= MAX_RECOVERY_RECEIPTS_PER_COMMAND:
                raise CommandSafetyError("RECOVERY_CAPACITY", "recovery receipts require archival")
            updated_at = _now_utc(self._clock)
            recovery = {
                "state": "resolved", "reasonCode": command["recovery"].get("reasonCode"),
                "updatedAt": updated_at, "resolution": resolution, "receiptRef": receipt_ref,
            }
            execution["state"] = "recovery_resolved"
            execution["completedAt"] = updated_at
            execution["recovery"] = _copy(recovery)
            command["state"] = "recovery_resolved"
            command["recovery"] = _copy(recovery)
            command["lastUpdatedAt"] = updated_at
            result = {
                "schemaVersion": SCHEMA_VERSION,
                "commandId": command_id,
                "executionId": execution_id,
                "recoveryId": recovery_id,
                "state": "recovery_resolved",
                "recovery": _public_recovery(recovery),
                "replayed": False,
            }
            command["recoveryReceipts"][recovery_id] = {
                "recoveryId": recovery_id,
                "requestHash": request_hash,
                "createdAt": updated_at,
                "result": _copy(result),
            }
            self._append_audit(
                state, kind="recovery_resolution", actor_id=actor_id, command_id=command_id,
                outcome="recovery_resolved",
                details={"executionId": execution_id, "resolution": resolution, "coAuthorizerId": co_authorizer_id},
            )
            self._write_locked(state)
            return result

    def read_command(self, *, actor_id: str, command_id: str) -> Dict[str, Any]:
        """Return a redacted command status to its submitter/approver or an authorization admin."""
        actor_id = _identifier(actor_id, "actorId")
        command_id = _identifier(command_id, "commandId")
        with self._lock:
            state = self._load_locked()
            command = self._command(state, command_id)
            roles = self._operator_roles(state, actor_id)
            if not roles:
                raise CommandAuthorizationError("OPERATOR_NOT_AUTHORIZED", "operator is not active in the command store")
            approvals = command.get("approvals", {})
            if actor_id != command["submittedBy"] and actor_id not in approvals and ROLE_AUTHORIZATION_ADMIN not in roles:
                raise CommandAuthorizationError("COMMAND_NOT_VISIBLE", "operator is not authorized to inspect this command")
            return _public_command(command)

    def audit_rows(self, *, actor_id: str, limit: int = 100) -> Dict[str, Any]:
        """Read the bounded local audit after authorization; no backing path is exposed."""
        actor_id = _identifier(actor_id, "actorId")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_AUDIT_ROWS:
            raise CommandValidationError("INVALID_LIMIT", "audit limit is outside the supported range")
        with self._lock:
            state = self._load_locked()
            self._require_roles(state, actor_id, (ROLE_AUTHORIZATION_ADMIN,))
            return {
                "schemaVersion": SCHEMA_VERSION,
                "state": "bounded_window",
                "rows": _copy(state["audit"][-limit:]),
                "droppedCount": state["auditDroppedCount"],
                "sourcePathExposed": False,
            }

    def _command(self, state: Mapping[str, Any], command_id: str) -> Dict[str, Any]:
        command = state.get("commands", {}).get(command_id)
        if not isinstance(command, dict):
            raise CommandValidationError("UNKNOWN_COMMAND", "command does not exist")
        self._assert_command_integrity(command)
        return command

    @staticmethod
    def _assert_plan_hash(command: Mapping[str, Any], plan_hash: str) -> None:
        if command.get("planHash") != plan_hash:
            raise CommandConflictError("PLAN_HASH_MISMATCH", "request does not match the sealed command plan")


# Clear alias for callers that prefer the product term over the storage term.
OperatorCommandCenterCommands = CommandCenterStore


def open_command_store(
    path: os.PathLike[str] | str,
    *,
    bootstrap_roles: Optional[Mapping[str, Sequence[str]]] = None,
    handlers: Optional[Mapping[str, Callable[[Mapping[str, Any]], Mapping[str, Any]]]] = None,
    clock: Optional[Callable[[], float]] = None,
) -> CommandCenterStore:
    """Open the isolated durable command ledger for trusted server integration.

    This factory performs no handler calls and does not grant a role by itself;
    it is only a concise public constructor for a host that has already loaded
    trusted bootstrap configuration and injected explicit action adapters.
    """
    return CommandCenterStore(
        path, bootstrap_roles=bootstrap_roles, handlers=handlers, clock=clock)


__all__ = [
    "ACTION_DESCRIPTORS",
    "COMMAND_STATES",
    "CommandAuthorizationError",
    "CommandCenterError",
    "CommandCenterStore",
    "CommandConflictError",
    "CommandSafetyError",
    "CommandValidationError",
    "DESCRIPTOR_REVISION",
    "KNOWN_ROLES",
    "OperatorCommandCenterCommands",
    "RECOVERY_MARK_CONFIRMATION",
    "RECOVERY_RESOLVE_CONFIRMATION",
    "ROLE_ASSIGNMENT_CONFIRMATION",
    "ROLE_APPROVER",
    "ROLE_AUTHORIZATION_ADMIN",
    "ROLE_CAMPAIGN_MANAGER",
    "ROLE_CONFIG_MANAGER",
    "ROLE_MAINTENANCE_MANAGER",
    "ROLE_RECOVERY_MANAGER",
    "ROLE_RELEASE_MANAGER",
    "ROLE_SUPPORT_MANAGER",
    "SCHEMA_VERSION",
    "action_descriptors",
    "open_command_store",
]
