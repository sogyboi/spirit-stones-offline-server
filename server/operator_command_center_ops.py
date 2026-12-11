"""Local-only, privacy-bounded command-center domain services.

This module is intentionally not a route, listener, controller, scheduler, or
feedback transport.  It stores only its own bounded JSON state and projects
safe operational evidence for a future operator surface.  It never inspects a
host, calls an external service, receives raw diagnostics, or accepts player
identity, credentials, or feedback payloads.

The service covers six narrow responsibilities:

* fixed source-observation ingestion and retention;
* immutable alert-policy evaluation with no automatic action;
* local incident lifecycle/timeline records;
* local redacted support cases and evidence snapshots;
* privacy-suppressed aggregate game signals; and
* a descriptor-only, consent/approval-gated feedback boundary.

Callers must wire any live source or transport separately.  This file is safe
to import on its own and starts no background work.
"""

from __future__ import annotations

import copy
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
import re
import threading
import time
from pathlib import Path
from typing import Any, Callable

try:
    from .safe_json_store import SafeJsonStore, StateMissingError
except ImportError:  # Direct server-directory imports remain supported.
    from safe_json_store import SafeJsonStore, StateMissingError


__all__ = [
    "CommandCenterInputError",
    "OperatorCommandCenterOps",
    "create_operator_command_center_ops",
    "redact_text",
]


SCHEMA_VERSION = 1
STATE_KIND = "spirit-stones-operator-command-center-v1"
SOURCE_OBSERVATION_CONTRACT_VERSION = "source-observation-v1"
ALERT_POLICY_VERSION = "command-center-alert-policy-v1"
INCIDENT_CONTRACT_VERSION = "incident-timeline-v1"
SUPPORT_CASE_CONTRACT_VERSION = "sanitized-support-case-v1"
GAME_SIGNAL_CONTRACT_VERSION = "privacy-safe-game-signal-v1"
FEEDBACK_DESCRIPTOR_CONTRACT_VERSION = "feedback-intake-descriptor-v1"

MAX_SOURCE_OBSERVATIONS = 500
MAX_GAME_SIGNALS = 500
MAX_INCIDENTS = 100
MAX_SUPPORT_CASES = 100
MAX_INCIDENT_EVENTS = 100
MAX_SUPPORT_NOTES = 40
MAX_EVIDENCE_REFS = 20
MAX_TEXT_LENGTH = 280
MAX_SOURCE_RETENTION_SECONDS = 90 * 24 * 60 * 60
DEFAULT_SOURCE_RETENTION_SECONDS = 30 * 24 * 60 * 60
MIN_PRIVACY_COHORT_SIZE = 3
MAX_COUNTER = 1_000_000_000
MAX_BYTES = 1 << 62

_UTC_TEXT = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_SAFE_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_SOURCE_IDS = frozenset({"public_health", "private_gateway", "release_metadata", "storage_summary"})
_SOURCE_STATES = frozenset({"available", "unavailable", "unknown", "stale"})
_INCIDENT_CATEGORIES = frozenset({"availability", "release", "storage", "gateway", "game_signal", "unknown"})
_INCIDENT_STATES = frozenset({"open", "acknowledged", "investigating", "mitigated", "resolved"})
_INCIDENT_TRANSITIONS = {
    "open": frozenset({"acknowledged", "investigating", "resolved"}),
    "acknowledged": frozenset({"investigating", "mitigated", "resolved"}),
    "investigating": frozenset({"mitigated", "resolved"}),
    "mitigated": frozenset({"investigating", "resolved"}),
    "resolved": frozenset(),
}
_SUPPORT_CATEGORIES = frozenset({"login", "reward", "inventory", "progression", "other"})
_SUPPORT_STATES = frozenset({"open", "waiting", "resolved"})
_GAME_SIGNALS = frozenset({
    "login_request", "login_completion", "stage_request", "stage_completion",
    "reward_claim_request", "reward_claim_completion",
})
_GAME_EVIDENCE = frozenset({"observed_request", "server_acknowledged", "verified_in_game_success"})
_APPROVAL_STATES = frozenset({"not_requested", "pending", "approved", "rejected", "unknown"})

class CommandCenterInputError(ValueError):
    """A caller requested a command-center operation outside its safe schema."""


def _utc_from_epoch(epoch: float | int) -> str:
    return datetime.fromtimestamp(float(epoch), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _utc_epoch(value: Any) -> int | None:
    if not isinstance(value, str) or not _UTC_TEXT.fullmatch(value):
        return None
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return int(parsed.timestamp())


def _identifier(value: Any) -> str | None:
    candidate = str(value or "").strip()
    return candidate if _SAFE_IDENTIFIER.fullmatch(candidate) else None


def _bounded_int(value: Any, *, maximum: int = MAX_COUNTER) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > maximum:
        return None
    return value


def _bounded_number(value: Any, *, maximum: float) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    if number < 0.0 or number > maximum or number != number or number in (float("inf"), float("-inf")):
        return None
    return round(number, 2)


def redact_text(value: Any, *, maximum: int = MAX_TEXT_LENGTH) -> str:
    """Return a fixed marker instead of retaining arbitrary operator prose.

    Free-form text cannot be proven free of player identity or credentials.
    The durable server-domain store therefore keeps only the fact that a
    redacted note exists; richer local notes belong in a separately approved,
    user-owned workspace rather than this operational evidence contract.
    """
    text = "".join(character for character in str(value or "") if ord(character) >= 32 and ord(character) != 127)
    if not text.strip():
        return ""
    # Retain no caller supplied characters after this point.
    return "[redacted-local-note]"


def _empty_state() -> dict[str, Any]:
    return {
        "schemaVersion": SCHEMA_VERSION,
        "kind": STATE_KIND,
        "nextIds": {"observation": 1, "incident": 1, "event": 1, "case": 1, "snapshot": 1, "signal": 1},
        "sourceObservations": [],
        "incidents": [],
        "supportCases": [],
        "gameSignals": [],
    }


def _validate_state(value: Any) -> None:
    if not isinstance(value, Mapping):
        raise ValueError("state must be an object")
    if value.get("schemaVersion") != SCHEMA_VERSION or value.get("kind") != STATE_KIND:
        raise ValueError("unknown command-center state schema")
    next_ids = value.get("nextIds")
    if not isinstance(next_ids, Mapping) or any(_bounded_int(next_ids.get(key)) is None for key in (
            "observation", "incident", "event", "case", "snapshot", "signal")):
        raise ValueError("invalid command-center counters")
    for key, maximum in (
        ("sourceObservations", MAX_SOURCE_OBSERVATIONS * 2),
        ("incidents", MAX_INCIDENTS * 2),
        ("supportCases", MAX_SUPPORT_CASES * 2),
        ("gameSignals", MAX_GAME_SIGNALS * 2),
    ):
        rows = value.get(key)
        if not isinstance(rows, list) or len(rows) > maximum or any(not isinstance(row, Mapping) for row in rows):
            raise ValueError("invalid command-center rows")


def _state_base(kind: str, status: str, reason_code: str = "") -> dict[str, Any]:
    value: dict[str, Any] = {"schemaVersion": SCHEMA_VERSION, "kind": kind, "status": status}
    if reason_code:
        value["reasonCode"] = reason_code
    return value


def _source_metrics(source_id: str, metrics: Any) -> dict[str, Any]:
    if metrics is None:
        metrics = {}
    if not isinstance(metrics, Mapping):
        raise CommandCenterInputError("source metrics are invalid")
    result: dict[str, Any] = {}
    if source_id == "public_health":
        if "healthy" in metrics:
            if not isinstance(metrics["healthy"], bool):
                raise CommandCenterInputError("source metrics are invalid")
            result["healthy"] = metrics["healthy"]
        if "latencyMs" in metrics:
            latency = _bounded_int(metrics["latencyMs"], maximum=120_000)
            if latency is None:
                raise CommandCenterInputError("source metrics are invalid")
            result["latencyMs"] = latency
        if "statusCode" in metrics:
            status_code = _bounded_int(metrics["statusCode"], maximum=599)
            if status_code is None or status_code < 100:
                raise CommandCenterInputError("source metrics are invalid")
            result["statusCode"] = status_code
    elif source_id == "private_gateway":
        if "connected" in metrics:
            if not isinstance(metrics["connected"], bool):
                raise CommandCenterInputError("source metrics are invalid")
            result["connected"] = metrics["connected"]
    elif source_id == "release_metadata":
        if "build" in metrics:
            build = _identifier(metrics["build"])
            if not build:
                raise CommandCenterInputError("source metrics are invalid")
            result["build"] = build
    elif source_id == "storage_summary":
        if "storagePercent" in metrics:
            percent = _bounded_number(metrics["storagePercent"], maximum=100.0)
            if percent is None:
                raise CommandCenterInputError("source metrics are invalid")
            result["storagePercent"] = percent
        if "totalBytes" in metrics:
            total = _bounded_int(metrics["totalBytes"], maximum=MAX_BYTES)
            if total is None:
                raise CommandCenterInputError("source metrics are invalid")
            result["totalBytes"] = total
        if "objectCount" in metrics:
            objects = _bounded_int(metrics["objectCount"])
            if objects is None:
                raise CommandCenterInputError("source metrics are invalid")
            result["objectCount"] = objects
    return result


def _project_observation(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "observationId": str(row.get("id") or ""),
        "sourceId": str(row.get("sourceId") or ""),
        "observedAt": str(row.get("observedAt") or ""),
        "state": str(row.get("state") or "unknown"),
        "metrics": copy.deepcopy(row.get("metrics") if isinstance(row.get("metrics"), Mapping) else {}),
    }


def _project_incident(row: Mapping[str, Any], *, include_timeline: bool = False) -> dict[str, Any]:
    value = {
        "incidentId": str(row.get("id") or ""),
        "category": str(row.get("category") or "unknown"),
        "state": str(row.get("state") or "unknown"),
        "summary": redact_text(row.get("summary")),
        "createdAt": str(row.get("createdAt") or ""),
        "updatedAt": str(row.get("updatedAt") or ""),
        "observationRefs": list(row.get("observationRefs") if isinstance(row.get("observationRefs"), list) else [])[:MAX_EVIDENCE_REFS],
    }
    if include_timeline:
        events = row.get("events") if isinstance(row.get("events"), list) else []
        value["timeline"] = [
            {
                "eventId": str(event.get("id") or ""),
                "at": str(event.get("at") or ""),
                "type": str(event.get("type") or ""),
                "state": str(event.get("state") or "unknown"),
                "note": redact_text(event.get("note")),
            }
            for event in events[-MAX_INCIDENT_EVENTS:] if isinstance(event, Mapping)
        ]
    return value


def _project_evidence(snapshot: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "snapshotId": str(snapshot.get("id") or ""),
        "capturedAt": str(snapshot.get("capturedAt") or ""),
        "observations": [
            _project_observation(row) for row in snapshot.get("observations", [])[:MAX_EVIDENCE_REFS]
            if isinstance(row, Mapping)
        ],
        "incidents": [
            _project_incident(row) for row in snapshot.get("incidents", [])[:MAX_EVIDENCE_REFS]
            if isinstance(row, Mapping)
        ],
        "boundary": {
            "rawDiagnostics": False,
            "credentials": False,
            "playerIdentifiers": False,
            "externalExport": False,
        },
    }


class OperatorCommandCenterOps:
    """Durable local command-center evidence with no external authority."""

    def __init__(
        self,
        state_path: str | Path,
        *,
        clock: Callable[[], float] = time.time,
        source_retention_seconds: int = DEFAULT_SOURCE_RETENTION_SECONDS,
    ) -> None:
        path = Path(state_path)
        if path.exists() and path.is_symlink():
            raise CommandCenterInputError("state path must not be a symlink")
        self._state_path = path
        self._clock = clock
        self._source_retention_seconds = max(3600, min(MAX_SOURCE_RETENTION_SECONDS, int(source_retention_seconds)))
        self._store = SafeJsonStore(str(path), validator=_validate_state)
        self._lock = threading.RLock()

    def _now(self) -> str:
        return _utc_from_epoch(self._clock())

    def _load(self) -> dict[str, Any]:
        try:
            value = self._store.load()
        except StateMissingError:
            # A missing local ledger is a valid read state.  Do not materialize
            # it as a side effect of a dashboard/gateway GET; only a bounded
            # explicit mutation below is allowed to persist the first file.
            value = _empty_state()
        return copy.deepcopy(value)

    def _next_id(self, state: dict[str, Any], kind: str, prefix: str) -> str:
        counter = int(state["nextIds"][kind])
        state["nextIds"][kind] = counter + 1
        return f"{prefix}-{counter:08d}"

    def _prune(self, state: dict[str, Any]) -> None:
        cutoff = int(self._clock()) - self._source_retention_seconds
        for key in ("sourceObservations", "gameSignals"):
            rows = state.get(key) if isinstance(state.get(key), list) else []
            retained = [
                row for row in rows if isinstance(row, Mapping)
                and (_utc_epoch(row.get("observedAt")) or -1) >= cutoff
            ]
            retained.sort(key=lambda row: str(row.get("observedAt") or ""))
            maximum = MAX_SOURCE_OBSERVATIONS if key == "sourceObservations" else MAX_GAME_SIGNALS
            state[key] = retained[-maximum:]
        incidents = [row for row in state.get("incidents", []) if isinstance(row, Mapping)]
        if len(incidents) > MAX_INCIDENTS:
            resolved = [row for row in incidents if row.get("state") == "resolved"]
            active = [row for row in incidents if row.get("state") != "resolved"]
            resolved.sort(key=lambda row: str(row.get("updatedAt") or ""), reverse=True)
            state["incidents"] = (resolved[:max(0, MAX_INCIDENTS - len(active))] + active)[-MAX_INCIDENTS:]
        cases = [row for row in state.get("supportCases", []) if isinstance(row, Mapping)]
        if len(cases) > MAX_SUPPORT_CASES:
            resolved = [row for row in cases if row.get("state") == "resolved"]
            active = [row for row in cases if row.get("state") != "resolved"]
            resolved.sort(key=lambda row: str(row.get("updatedAt") or ""), reverse=True)
            state["supportCases"] = (resolved[:max(0, MAX_SUPPORT_CASES - len(active))] + active)[-MAX_SUPPORT_CASES:]

    def _mutate(self, callback: Callable[[dict[str, Any]], Any]) -> Any:
        with self._lock:
            state = self._load()
            self._prune(state)
            result = callback(state)
            self._prune(state)
            self._store.save(state)
            return copy.deepcopy(result)

    def _read(self, callback: Callable[[dict[str, Any]], Any]) -> Any:
        with self._lock:
            state = self._load()
            # A browser/gateway read must never turn retention housekeeping
            # into a hidden state mutation.  We prune the in-memory snapshot
            # so callers see the same bounded contract they would after the
            # next deliberate write, but persistence is reserved exclusively
            # for the explicit mutation methods above.
            self._prune(state)
            result = callback(state)
            return copy.deepcopy(result)

    def ingest_source_observation(
        self,
        source_id: str,
        *,
        state: str,
        metrics: Mapping[str, Any] | None = None,
        observed_at: str | None = None,
    ) -> dict[str, Any]:
        """Persist one fixed-schema source observation; unknown fields are dropped."""
        if source_id not in _SOURCE_IDS or state not in _SOURCE_STATES:
            raise CommandCenterInputError("source observation is outside the fixed contract")
        stamp = self._now() if observed_at is None else _utc(observed_at)
        if not stamp:
            raise CommandCenterInputError("source observation timestamp is invalid")
        safe_metrics = _source_metrics(source_id, metrics)

        def operation(data: dict[str, Any]) -> dict[str, Any]:
            row = {
                "id": self._next_id(data, "observation", "obs"),
                "sourceId": source_id,
                "observedAt": stamp,
                "state": state,
                "metrics": safe_metrics if state == "available" else {},
            }
            data["sourceObservations"].append(row)
            return _project_observation(row)

        return self._mutate(operation)

    def source_observations(self, source_id: str = "", *, limit: int = 100) -> dict[str, Any]:
        """Return bounded sanitized source evidence; an unknown source is explicit."""
        if source_id and source_id not in _SOURCE_IDS:
            result = _state_base("source-observations", "unknown", "unknown_source")
            result.update({"contractVersion": SOURCE_OBSERVATION_CONTRACT_VERSION, "observations": []})
            return result
        bounded_limit = max(1, min(200, int(limit)))

        def operation(data: dict[str, Any]) -> dict[str, Any]:
            rows = [row for row in data["sourceObservations"] if not source_id or row.get("sourceId") == source_id]
            rows.sort(key=lambda row: str(row.get("observedAt") or ""), reverse=True)
            result = _state_base("source-observations", "available" if rows else "unknown", "no_observations" if not rows else "")
            result.update({
                "contractVersion": SOURCE_OBSERVATION_CONTRACT_VERSION,
                "observations": [_project_observation(row) for row in rows[:bounded_limit]],
                "retention": {
                    "maximumSeconds": self._source_retention_seconds,
                    "maximumRows": MAX_SOURCE_OBSERVATIONS,
                    "rawHostInspection": False,
                    "externalCalls": False,
                },
            })
            return result

        return self._read(operation)

    def evaluate_alert_policies(self) -> dict[str, Any]:
        """Evaluate fixed alert policies without creating an incident or action."""
        def operation(data: dict[str, Any]) -> dict[str, Any]:
            latest: dict[str, Mapping[str, Any]] = {}
            for row in sorted(data["sourceObservations"], key=lambda item: str(item.get("observedAt") or "")):
                source_id = row.get("sourceId")
                if source_id in _SOURCE_IDS:
                    latest[str(source_id)] = row
            alerts: list[dict[str, Any]] = []

            def add(policy_id: str, source_id: str, severity: str, reason_code: str, row: Mapping[str, Any]) -> None:
                alerts.append({
                    "alertId": f"{policy_id}:{source_id}",
                    "policyId": policy_id,
                    "sourceId": source_id,
                    "severity": severity,
                    "state": "open",
                    "reasonCode": reason_code,
                    "observedAt": str(row.get("observedAt") or ""),
                    "automaticAction": False,
                })

            for source_id, row in latest.items():
                if row.get("state") in {"unavailable", "stale"}:
                    add("source_unavailable", source_id, "warning", "source_not_fresh", row)
            health = latest.get("public_health")
            if health and health.get("state") == "available":
                metrics = health.get("metrics") if isinstance(health.get("metrics"), Mapping) else {}
                if metrics.get("healthy") is False:
                    add("public_health_unhealthy", "public_health", "critical", "health_not_ok", health)
            gateway = latest.get("private_gateway")
            if gateway and gateway.get("state") == "available":
                metrics = gateway.get("metrics") if isinstance(gateway.get("metrics"), Mapping) else {}
                if metrics.get("connected") is False:
                    add("private_gateway_disconnected", "private_gateway", "warning", "gateway_not_connected", gateway)
            storage = latest.get("storage_summary")
            if storage and storage.get("state") == "available":
                metrics = storage.get("metrics") if isinstance(storage.get("metrics"), Mapping) else {}
                percent = metrics.get("storagePercent")
                if isinstance(percent, (int, float)) and not isinstance(percent, bool):
                    if percent >= 95:
                        add("storage_high", "storage_summary", "critical", "storage_at_or_above_95_percent", storage)
                    elif percent >= 85:
                        add("storage_high", "storage_summary", "warning", "storage_at_or_above_85_percent", storage)
            result = _state_base("alert-policy-evaluation", "available" if latest else "unknown", "no_source_observations" if not latest else "")
            result.update({
                "policyVersion": ALERT_POLICY_VERSION,
                "alerts": sorted(alerts, key=lambda row: (row["severity"] != "critical", row["alertId"])),
                "sourceStates": {source_id: str(latest[source_id].get("state") or "unknown") for source_id in sorted(latest)},
                "boundary": {
                    "automaticIncidentCreation": False,
                    "automaticAction": False,
                    "externalNotification": False,
                },
            })
            return result

        return self._read(operation)

    def create_incident(
        self,
        category: str,
        *,
        summary: str = "",
        observation_ids: Iterable[str] = (),
    ) -> dict[str, Any]:
        """Create a local incident record; it does not execute or notify anything."""
        if category not in _INCIDENT_CATEGORIES:
            raise CommandCenterInputError("incident category is not allowed")
        summary = redact_text(summary)
        refs = [str(value) for value in observation_ids if isinstance(value, str)][:MAX_EVIDENCE_REFS]

        def operation(data: dict[str, Any]) -> dict[str, Any]:
            valid_ids = {str(row.get("id")) for row in data["sourceObservations"]}
            safe_refs = [value for value in refs if value in valid_ids]
            now = self._now()
            incident_id = self._next_id(data, "incident", "inc")
            event = {
                "id": self._next_id(data, "event", "evt"),
                "at": now,
                "type": "created",
                "state": "open",
                "note": summary,
            }
            row = {
                "id": incident_id,
                "category": category,
                "state": "open",
                "summary": summary,
                "createdAt": now,
                "updatedAt": now,
                "observationRefs": safe_refs,
                "events": [event],
            }
            data["incidents"].append(row)
            return _project_incident(row, include_timeline=True)

        return self._mutate(operation)

    def transition_incident(self, incident_id: str, next_state: str, *, note: str = "") -> dict[str, Any]:
        if not _identifier(incident_id) or next_state not in _INCIDENT_STATES:
            raise CommandCenterInputError("incident transition is invalid")
        clean_note = redact_text(note)

        def operation(data: dict[str, Any]) -> dict[str, Any]:
            row = next((item for item in data["incidents"] if item.get("id") == incident_id), None)
            if not isinstance(row, dict):
                raise CommandCenterInputError("incident is unknown")
            current = str(row.get("state") or "")
            if next_state not in _INCIDENT_TRANSITIONS.get(current, frozenset()):
                raise CommandCenterInputError("incident transition is not allowed")
            now = self._now()
            row["state"] = next_state
            row["updatedAt"] = now
            events = row.setdefault("events", [])
            events.append({
                "id": self._next_id(data, "event", "evt"),
                "at": now,
                "type": "state_changed",
                "state": next_state,
                "note": clean_note,
            })
            row["events"] = events[-MAX_INCIDENT_EVENTS:]
            return _project_incident(row, include_timeline=True)

        return self._mutate(operation)

    def incident_timeline(self, incident_id: str) -> dict[str, Any]:
        if not _identifier(incident_id):
            result = _state_base("incident-timeline", "unknown", "invalid_incident")
            result.update({"contractVersion": INCIDENT_CONTRACT_VERSION, "incident": None})
            return result

        def operation(data: dict[str, Any]) -> dict[str, Any]:
            row = next((item for item in data["incidents"] if item.get("id") == incident_id), None)
            if not isinstance(row, Mapping):
                result = _state_base("incident-timeline", "unknown", "incident_not_found")
                result.update({"contractVersion": INCIDENT_CONTRACT_VERSION, "incident": None})
                return result
            result = _state_base("incident-timeline", "available")
            result.update({
                "contractVersion": INCIDENT_CONTRACT_VERSION,
                "incident": _project_incident(row, include_timeline=True),
                "boundary": {
                    "automaticAction": False,
                    "externalNotification": False,
                    "rawDiagnostics": False,
                },
            })
            return result

        return self._read(operation)

    def _evidence_snapshot(
        self,
        data: dict[str, Any],
        *,
        observation_ids: Iterable[str],
        incident_ids: Iterable[str],
    ) -> dict[str, Any]:
        wanted_observations = {str(value) for value in observation_ids if isinstance(value, str)}
        wanted_incidents = {str(value) for value in incident_ids if isinstance(value, str)}
        observations = [
            _project_observation(row) for row in data["sourceObservations"]
            if row.get("id") in wanted_observations
        ][:MAX_EVIDENCE_REFS]
        incidents = [
            _project_incident(row) for row in data["incidents"]
            if row.get("id") in wanted_incidents
        ][:MAX_EVIDENCE_REFS]
        return {
            "id": self._next_id(data, "snapshot", "evidence"),
            "capturedAt": self._now(),
            "observations": observations,
            "incidents": incidents,
        }

    def create_support_case(
        self,
        category: str,
        *,
        summary: str = "",
        observation_ids: Iterable[str] = (),
        incident_ids: Iterable[str] = (),
    ) -> dict[str, Any]:
        """Persist a local redacted case without accepting any player identity."""
        if category not in _SUPPORT_CATEGORIES:
            raise CommandCenterInputError("support category is not allowed")
        clean_summary = redact_text(summary)

        def operation(data: dict[str, Any]) -> dict[str, Any]:
            now = self._now()
            snapshot = self._evidence_snapshot(
                data, observation_ids=observation_ids, incident_ids=incident_ids)
            row = {
                "id": self._next_id(data, "case", "case"),
                "category": category,
                "state": "open",
                "summary": clean_summary,
                "createdAt": now,
                "updatedAt": now,
                "notes": [],
                "evidence": [snapshot],
            }
            data["supportCases"].append(row)
            return self._project_support_case(row)

        return self._mutate(operation)

    def add_support_case_note(self, case_id: str, note: str, *, next_state: str | None = None) -> dict[str, Any]:
        if not _identifier(case_id) or (next_state is not None and next_state not in _SUPPORT_STATES):
            raise CommandCenterInputError("support case update is invalid")
        clean_note = redact_text(note)

        def operation(data: dict[str, Any]) -> dict[str, Any]:
            row = next((item for item in data["supportCases"] if item.get("id") == case_id), None)
            if not isinstance(row, dict):
                raise CommandCenterInputError("support case is unknown")
            now = self._now()
            notes = row.setdefault("notes", [])
            notes.append({"at": now, "text": clean_note})
            row["notes"] = notes[-MAX_SUPPORT_NOTES:]
            if next_state is not None:
                row["state"] = next_state
            row["updatedAt"] = now
            return self._project_support_case(row)

        return self._mutate(operation)

    def _project_support_case(self, row: Mapping[str, Any]) -> dict[str, Any]:
        notes = row.get("notes") if isinstance(row.get("notes"), list) else []
        evidence = row.get("evidence") if isinstance(row.get("evidence"), list) else []
        return {
            "caseId": str(row.get("id") or ""),
            "category": str(row.get("category") or "other"),
            "state": str(row.get("state") or "unknown"),
            "summary": redact_text(row.get("summary")),
            "createdAt": str(row.get("createdAt") or ""),
            "updatedAt": str(row.get("updatedAt") or ""),
            "notes": [
                {"at": str(note.get("at") or ""), "text": redact_text(note.get("text"))}
                for note in notes[-MAX_SUPPORT_NOTES:] if isinstance(note, Mapping)
            ],
            "evidence": [_project_evidence(snapshot) for snapshot in evidence[-MAX_EVIDENCE_REFS:] if isinstance(snapshot, Mapping)],
            "boundary": {
                "playerIdentifiers": False,
                "credentials": False,
                "rawGameState": False,
                "externalCaseSystem": False,
            },
        }

    def support_case(self, case_id: str) -> dict[str, Any]:
        if not _identifier(case_id):
            result = _state_base("support-case", "unknown", "invalid_case")
            result.update({"contractVersion": SUPPORT_CASE_CONTRACT_VERSION, "case": None})
            return result

        def operation(data: dict[str, Any]) -> dict[str, Any]:
            row = next((item for item in data["supportCases"] if item.get("id") == case_id), None)
            if not isinstance(row, Mapping):
                result = _state_base("support-case", "unknown", "case_not_found")
                result.update({"contractVersion": SUPPORT_CASE_CONTRACT_VERSION, "case": None})
                return result
            result = _state_base("support-case", "available")
            result.update({"contractVersion": SUPPORT_CASE_CONTRACT_VERSION, "case": self._project_support_case(row)})
            return result

        return self._read(operation)

    def ingest_game_signal(
        self,
        release_id: str,
        *,
        signal: str,
        count: int,
        evidence: str,
        window_start_utc: str,
        window_end_utc: str,
    ) -> dict[str, Any]:
        """Store a k-suppressed aggregate; no raw event/identity is retained."""
        release = _identifier(release_id)
        start = _utc(window_start_utc)
        end = _utc(window_end_utc)
        count_value = _bounded_int(count)
        if (not release or signal not in _GAME_SIGNALS or evidence not in _GAME_EVIDENCE
                or not start or not end or end < start or count_value is None):
            raise CommandCenterInputError("game signal is outside the fixed aggregate contract")

        def operation(data: dict[str, Any]) -> dict[str, Any]:
            row = {
                "id": self._next_id(data, "signal", "signal"),
                "releaseId": release,
                "signal": signal,
                "evidence": evidence,
                "observedAt": self._now(),
                "window": {"startUtc": start, "endUtc": end},
                "status": "available" if count_value >= MIN_PRIVACY_COHORT_SIZE else "privacy_suppressed",
                # Never persist a small-cell count; it cannot be recovered by
                # a future view or evidence snapshot.
                "count": count_value if count_value >= MIN_PRIVACY_COHORT_SIZE else None,
            }
            data["gameSignals"].append(row)
            return self._project_game_signal(row)

        return self._mutate(operation)

    @staticmethod
    def _project_game_signal(row: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "signalId": str(row.get("id") or ""),
            "releaseId": str(row.get("releaseId") or ""),
            "signal": str(row.get("signal") or ""),
            "evidence": str(row.get("evidence") or ""),
            "observedAt": str(row.get("observedAt") or ""),
            "window": copy.deepcopy(row.get("window") if isinstance(row.get("window"), Mapping) else {}),
            "status": str(row.get("status") or "unknown"),
            "count": row.get("count") if isinstance(row.get("count"), int) else None,
        }

    def privacy_safe_game_signals(self, *, limit: int = 100) -> dict[str, Any]:
        bounded_limit = max(1, min(200, int(limit)))

        def operation(data: dict[str, Any]) -> dict[str, Any]:
            rows = sorted(data["gameSignals"], key=lambda row: str(row.get("observedAt") or ""), reverse=True)
            projected = [self._project_game_signal(row) for row in rows[:bounded_limit]]
            if not projected:
                status = "unknown"
                reason = "no_game_signals"
            elif any(row["status"] == "available" for row in projected):
                status = "available"
                reason = ""
            else:
                status = "privacy_suppressed"
                reason = ""
            result = _state_base("privacy-safe-game-signals", status, reason)
            result.update({
                "contractVersion": GAME_SIGNAL_CONTRACT_VERSION,
                "minimumCohortSize": MIN_PRIVACY_COHORT_SIZE,
                "signals": projected,
                "boundary": {
                    "rawEvents": False,
                    "playerIdentifiers": False,
                    "deviceData": False,
                    "verifiedInGameSuccessInferred": False,
                },
            })
            return result

        return self._read(operation)

    def feedback_intake_descriptor(self, approval_state: str = "not_requested") -> dict[str, Any]:
        """Return an honest future bridge descriptor; it never accepts feedback."""
        state = approval_state if approval_state in _APPROVAL_STATES else "unknown"
        status = {
            "not_requested": "approval_required",
            "pending": "approval_pending",
            "approved": "integration_not_configured",
            "rejected": "approval_rejected",
            "unknown": "unknown",
        }[state]
        result = _state_base("feedback-intake-descriptor", status)
        result.update({
            "contractVersion": FEEDBACK_DESCRIPTOR_CONTRACT_VERSION,
            "approval": {"required": True, "state": state, "submissionEnabled": False},
            "consent": {
                "explicitConsentRequired": True,
                "allowedFieldClasses": ["category", "short_summary", "consent_record"],
                "credentialsAllowed": False,
                "playerIdentityAllowed": False,
            },
            "boundary": {
                "externalTransport": False,
                "externalAccountConnection": False,
                "discordScraping": False,
                "feedbackWritten": False,
                "caseCreation": False,
                "automaticAction": False,
            },
        })
        return result

    def read_only_projection(self, *, source_limit: int = 100, signal_limit: int = 100) -> dict[str, Any]:
        """Return one stable, redacted integration projection with no action path.

        This is the intended future ``server.py`` integration seam.  It only
        combines other local projections; it never probes a host, sends a
        message, invokes feedback transport, or changes gameplay state.
        """
        source = self.source_observations(limit=source_limit)
        alerts = self.evaluate_alert_policies()
        game_signals = self.privacy_safe_game_signals(limit=signal_limit)
        retention = self.retention_status()

        def operation(data: dict[str, Any]) -> dict[str, Any]:
            incidents = sorted(
                (row for row in data["incidents"] if isinstance(row, Mapping)),
                key=lambda row: str(row.get("updatedAt") or ""), reverse=True,
            )
            cases = sorted(
                (row for row in data["supportCases"] if isinstance(row, Mapping)),
                key=lambda row: str(row.get("updatedAt") or ""), reverse=True,
            )
            result = _state_base("command-center-read-only-projection", "available")
            result.update({
                "contracts": {
                    "sourceObservations": SOURCE_OBSERVATION_CONTRACT_VERSION,
                    "alerts": ALERT_POLICY_VERSION,
                    "incidents": INCIDENT_CONTRACT_VERSION,
                    "supportCases": SUPPORT_CASE_CONTRACT_VERSION,
                    "gameSignals": GAME_SIGNAL_CONTRACT_VERSION,
                    "feedback": FEEDBACK_DESCRIPTOR_CONTRACT_VERSION,
                },
                "sourceObservations": source,
                "alerts": alerts,
                "incidents": [_project_incident(row, include_timeline=True) for row in incidents[:MAX_INCIDENTS]],
                "supportCases": [self._project_support_case(row) for row in cases[:MAX_SUPPORT_CASES]],
                "gameSignals": game_signals,
                "feedback": self.feedback_intake_descriptor(),
                "retention": retention,
                "boundary": {
                    "externalTransport": False,
                    "hostInspection": False,
                    "rawDiagnostics": False,
                    "credentials": False,
                    "playerIdentifiers": False,
                    "automaticAction": False,
                    "feedbackWritten": False,
                },
            })
            return result

        return self._read(operation)

    def retention_status(self) -> dict[str, Any]:
        def operation(data: dict[str, Any]) -> dict[str, Any]:
            result = _state_base("command-center-retention", "available")
            result.update({
                "sourceObservations": {
                    "retained": len(data["sourceObservations"]),
                    "maximumRows": MAX_SOURCE_OBSERVATIONS,
                    "maximumSeconds": self._source_retention_seconds,
                },
                "gameSignals": {
                    "retained": len(data["gameSignals"]),
                    "maximumRows": MAX_GAME_SIGNALS,
                    "minimumCohortSize": MIN_PRIVACY_COHORT_SIZE,
                },
                "incidents": {"retained": len(data["incidents"]), "maximumRows": MAX_INCIDENTS},
                "supportCases": {"retained": len(data["supportCases"]), "maximumRows": MAX_SUPPORT_CASES},
                "boundary": {
                    "rawDiagnostics": False,
                    "credentials": False,
                    "playerIdentifiers": False,
                    "externalTransport": False,
                },
            })
            return result

        return self._read(operation)


def _utc(value: Any) -> str | None:
    epoch = _utc_epoch(value)
    return _utc_from_epoch(epoch) if epoch is not None else None


def create_operator_command_center_ops(
    state_path: str | Path,
    *,
    clock: Callable[[], float] = time.time,
    source_retention_seconds: int = DEFAULT_SOURCE_RETENTION_SECONDS,
) -> OperatorCommandCenterOps:
    """Public factory for the local-only command-center integration seam."""
    return OperatorCommandCenterOps(
        state_path,
        clock=clock,
        source_retention_seconds=source_retention_seconds,
    )
