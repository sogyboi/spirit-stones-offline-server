"""Pure, bounded read models for future Spirit Ops campaign controls.

This module deliberately has no listener, persistence, scheduler, network
client, or game-state dependency.  It accepts already-authorized server-side
facts and projects small, display-safe descriptors for preview surfaces.  A
caller must still provide durable authority and perform any future mutation in
the actual game process; none of the functions below schedule, publish, grant,
seal to disk, or clean up an environment.

The functions are designed to be integrated behind the private operator
gateway later.  Until then they are useful in an isolated fixture because all
inputs are bounded and all outputs fail closed without echoing member IDs,
notice copy, paths, credentials, or arbitrary master-data fields.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any


SCHEMA_VERSION = 1

# The profile set is never emitted by this module.  Consumers can carry the
# opaque ID and digest together, but must never accept an arbitrary pairing.
# This is a contract tag, not a claim that the unkeyed fixture digest alone is
# a production authorization mechanism.
AUDIENCE_SEAL_ALGORITHM = "sha256/canonical-profile-id-set-v1"
SNAPSHOT_DIGEST_PREFIX_LENGTH = 16

MAX_AUDIENCE_MEMBERS = 10_000
MAX_ATTACHMENTS = 8
MAX_CATALOG_ROWS = 2_000
MAX_AMOUNT = 1_000_000_000
MAX_AGGREGATE_AMOUNT = 1_000_000_000_000_000
MAX_DELIVERY_SLOTS = 64
MAX_SNAPSHOT_ID_LENGTH = 145  # 128-character audience ID, separator, and 16-character digest prefix.

# Length is enforced by _safe_id so individual bounded identifier fields can
# safely have distinct limits (for example, an opaque snapshot ID).
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/ -]{0,159}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")

_SCHEDULE_STATES = frozenset({
    "scheduled", "publishing", "published", "expired", "revoked", "cancelled", "failed",
})
_TRANSITION_KINDS = frozenset({"publish", "expire", "revoke", "none"})
_DELIVERY_STATES = frozenset({"not_started", "in_progress", "complete", "partial", "not_retained"})
_RESOURCE_KINDS = frozenset({"gold", "cash", "card", "item", "stone"})
_DISPOSABLE_DATA_CLASSES = frozenset({
    "synthetic_fixture_only", "sanitized_disposable_fixture_only",
})
_CLEANUP_STATES = frozenset({"not_started", "pending", "complete", "failed"})


class CampaignControlError(ValueError):
    """Internal validation marker.  Public projections never expose its detail."""


def _mapping(value: Any) -> Mapping[str, Any] | None:
    return value if isinstance(value, Mapping) else None


def _list(value: Any) -> list[Any] | None:
    if isinstance(value, (str, bytes, bytearray)) or not isinstance(value, Sequence):
        return None
    return list(value)


def _safe_id(value: Any, field: str, *, maximum: int = 128) -> str:
    if not isinstance(value, str) or len(value) > maximum or not _ID_RE.fullmatch(value):
        raise CampaignControlError(field)
    return value


def _safe_label(value: Any, field: str, *, maximum: int = 160) -> str:
    if not isinstance(value, str) or len(value) > maximum or not _LABEL_RE.fullmatch(value):
        raise CampaignControlError(field)
    return value


def _safe_positive_int(value: Any, field: str, *, maximum: int = MAX_AMOUNT, minimum: int = 1) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum or value > maximum:
        raise CampaignControlError(field)
    return value


def _safe_nonnegative_int(value: Any, field: str, *, maximum: int = MAX_AMOUNT) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > maximum:
        raise CampaignControlError(field)
    return value


def _timestamp(value: Any, field: str) -> datetime:
    if not isinstance(value, str) or len(value) > 48:
        raise CampaignControlError(field)
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise CampaignControlError(field) from exc
    if parsed.tzinfo is None:
        raise CampaignControlError(field)
    return parsed.astimezone(timezone.utc)


def _now(value: str | None) -> datetime:
    return _timestamp(value, "nowUtc") if value is not None else datetime.now(timezone.utc)


def _timestamp_text(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _sha256(value: Any) -> str:
    serialized = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _base(qol: str, status: str, *, generated_at: datetime) -> dict[str, Any]:
    return {
        "schemaVersion": SCHEMA_VERSION,
        "qol": qol,
        "generatedAt": _timestamp_text(generated_at),
        "status": status,
        "readOnly": True,
        "actionAuthority": False,
    }


def _unavailable(qol: str, code: str, *, generated_at: datetime, invalid: bool = False) -> dict[str, Any]:
    result = _base(qol, "invalid_failed_closed" if invalid else "not_available", generated_at=generated_at)
    result.update({
        "reasonCode": code,
        "boundary": "No action is exposed and no missing fact is inferred by this pure read model.",
    })
    return result


def _resource_key(kind: str, master_id: int | None) -> str:
    return kind if master_id is None else f"{kind}:{master_id}"


def _safe_resource_reference(value: Mapping[str, Any], field: str) -> tuple[str, int | None]:
    kind = value.get("kind")
    if kind not in _RESOURCE_KINDS:
        raise CampaignControlError(field)
    raw_master_id = value.get("masterId")
    if kind in {"gold", "cash"}:
        if raw_master_id not in (None, ""):
            raise CampaignControlError(field)
        return str(kind), None
    return str(kind), _safe_positive_int(raw_master_id, field, maximum=9_999_999)


def _snapshot_binding(value: Any, field: str) -> dict[str, Any]:
    """Validate the opaque snapshot ID/hash/count relation without member data."""

    descriptor = _mapping(value)
    if descriptor is None:
        raise CampaignControlError(field)
    snapshot_id = _safe_id(
        descriptor.get("snapshotId"), f"{field}.snapshotId", maximum=MAX_SNAPSHOT_ID_LENGTH)
    snapshot_hash = descriptor.get("snapshotSha256")
    if not isinstance(snapshot_hash, str) or not _HASH_RE.fullmatch(snapshot_hash):
        raise CampaignControlError(f"{field}.snapshotSha256")
    # `seal_audience_snapshot_preview` constructs this exact opaque ID.  The
    # suffix check prevents a caller from pairing one audience label with a
    # different hash while still avoiding any return or retention of members.
    if not snapshot_id.endswith(f":{snapshot_hash[:SNAPSHOT_DIGEST_PREFIX_LENGTH]}"):
        raise CampaignControlError(f"{field}.snapshotBinding")
    target_count = _safe_positive_int(
        descriptor.get("targetCount"), f"{field}.targetCount", maximum=MAX_AUDIENCE_MEMBERS)
    return {
        "snapshotId": snapshot_id,
        "snapshotSha256": snapshot_hash,
        "targetCount": target_count,
    }


def _sealed_audience_context(value: Any, now: datetime) -> tuple[dict[str, Any] | None, str | None]:
    descriptor = _mapping(value)
    if descriptor is None:
        return None, "sealed_audience_not_supplied"
    if descriptor.get("status") != "sealed_preview":
        return None, "sealed_audience_not_commit_eligible"
    try:
        snapshot = _snapshot_binding(descriptor, "sealedAudience")
        if descriptor.get("sealAlgorithm") != AUDIENCE_SEAL_ALGORITHM:
            raise CampaignControlError("sealAlgorithm")
        authorization = _mapping(descriptor.get("authorization"))
        if authorization is None or authorization.get("commitRequiresExactHash") is not True:
            raise CampaignControlError("authorization.commitRequiresExactHash")
        if authorization.get("recomputeAtCommit") is not False:
            raise CampaignControlError("authorization.recomputeAtCommit")
        expires_at = _timestamp(descriptor.get("expiresAt"), "expiresAt")
    except CampaignControlError:
        return None, "sealed_audience_invalid"
    if expires_at <= now:
        return None, "sealed_audience_expired"
    return {
        **snapshot,
        "expiresAt": _timestamp_text(expires_at),
    }, None


def scheduled_notice_lifecycle_view(record: Mapping[str, Any] | None, *, now_utc: str | None = None) -> dict[str, Any]:
    """Project a supplied durable schedule record without scheduling anything.

    `record` must already come from a durable scheduler owned by a future
    server implementation.  The module validates and displays the descriptor;
    it cannot prove a worker is running or cause any transition.
    """

    now = _now(now_utc)
    if record is None:
        return _unavailable("QOL-040", "durable_schedule_not_supplied", generated_at=now)
    source = _mapping(record)
    if source is None:
        return _unavailable("QOL-040", "schedule_record_invalid", generated_at=now, invalid=True)
    try:
        if source.get("durable") is not True:
            raise CampaignControlError("durable")
        schedule_id = _safe_id(source.get("scheduleId"), "scheduleId")
        revision = _safe_positive_int(source.get("revision"), "revision", maximum=1_000_000)
        lifecycle_state = source.get("state")
        if lifecycle_state not in _SCHEDULE_STATES:
            raise CampaignControlError("state")
        notice_ref = _safe_id(source.get("noticeRef"), "noticeRef")
        timezone_name = _safe_label(source.get("timezone"), "timezone", maximum=80)
        audience = _mapping(source.get("audience"))
        if audience is None:
            raise CampaignControlError("audience")
        audience_binding = _snapshot_binding(audience, "audience")

        window = _mapping(source.get("window"))
        if window is None:
            raise CampaignControlError("window")
        publish_at = _timestamp(window.get("publishAt"), "window.publishAt")
        expire_at = _timestamp(window.get("expireAt"), "window.expireAt") if window.get("expireAt") else None
        revoke_at = _timestamp(window.get("revokeAt"), "window.revokeAt") if window.get("revokeAt") else None
        if expire_at is not None and expire_at <= publish_at:
            raise CampaignControlError("window.expireAt")
        if lifecycle_state == "expired" and expire_at is None:
            raise CampaignControlError("window.expireAt")
        if lifecycle_state == "revoked" and revoke_at is None:
            raise CampaignControlError("window.revokeAt")

        transition = _mapping(source.get("nextTransition"))
        if transition is None:
            raise CampaignControlError("nextTransition")
        transition_kind = transition.get("kind")
        if transition_kind not in _TRANSITION_KINDS:
            raise CampaignControlError("nextTransition.kind")
        transition_at = None
        if transition_kind == "none":
            if transition.get("at") not in (None, ""):
                raise CampaignControlError("nextTransition.at")
        else:
            transition_at = _timestamp(transition.get("at"), "nextTransition.at")

        delivery = _mapping(source.get("delivery"))
        if delivery is None or delivery.get("state") not in _DELIVERY_STATES:
            raise CampaignControlError("delivery")
        delivery_state = str(delivery["state"])
        attempted = _safe_nonnegative_int(delivery.get("attempted", 0), "delivery.attempted", maximum=MAX_AUDIENCE_MEMBERS)
        delivered = _safe_nonnegative_int(delivery.get("delivered", 0), "delivery.delivered", maximum=MAX_AUDIENCE_MEMBERS)
        refused = _safe_nonnegative_int(delivery.get("refused", 0), "delivery.refused", maximum=MAX_AUDIENCE_MEMBERS)
        if delivered + refused > attempted or attempted > audience_binding["targetCount"]:
            raise CampaignControlError("delivery.counts")
        receipt = source.get("auditReceiptId")
        receipt_id = _safe_id(receipt, "auditReceiptId") if receipt else None
        # A terminal aggregate without an authoritative receipt would make a
        # read-only view look like proof of delivery.  It must fail closed;
        # a genuine V1 receipt remains the recovery authority.
        if delivery_state in {"complete", "partial"} and receipt_id is None:
            raise CampaignControlError("auditReceiptId")
    except CampaignControlError:
        return _unavailable("QOL-040", "schedule_record_invalid", generated_at=now, invalid=True)

    result = _base("QOL-040", "available_read_only", generated_at=now)
    result.update({
        "schedule": {
            "scheduleId": schedule_id,
            "revision": revision,
            "state": lifecycle_state,
            "noticeRef": notice_ref,
            "timezone": timezone_name,
            "window": {
                "publishAt": _timestamp_text(publish_at),
                "expireAt": _timestamp_text(expire_at) if expire_at else None,
                "revokeAt": _timestamp_text(revoke_at) if revoke_at else None,
            },
            "nextTransition": {
                "kind": transition_kind,
                "at": _timestamp_text(transition_at) if transition_at else None,
            },
        },
        "audience": {
            **audience_binding,
            "memberIdentitiesExposed": False,
        },
        "delivery": {
            "state": delivery_state,
            "attempted": attempted,
            "delivered": delivered,
            "refused": refused,
            "auditReceiptId": receipt_id,
        },
        "authority": {
            "durability": "declared_by_supplied_server_record",
            "schedulerWorkerVerified": False,
            "scheduleMutationAuthority": False,
            "existingV1CommitChainRequired": True,
            "idempotentScheduleIdRequired": True,
            "terminalDeliveryReceiptRequired": True,
        },
        "unknown": [
            "This projection cannot verify that a scheduler worker is currently running.",
            "Delivery evidence is only the explicitly supplied aggregate record.",
        ],
        "boundary": "No notice body, member list, schedule mutation, publication, expiry, or revoke action is exposed. Any future scheduler must retain the existing V1 preview, sealed-plan, typed-confirmation, and receipt chain.",
    })
    return result


def seal_audience_snapshot_preview(request: Mapping[str, Any] | None, *, now_utc: str | None = None) -> dict[str, Any]:
    """Create an in-memory deterministic audience seal, never a persisted audience.

    The input member list is used only to calculate the opaque digest and count.
    It is never returned, stored, or sent anywhere by this module.
    """

    now = _now(now_utc)
    source = _mapping(request)
    if source is None:
        return _unavailable("QOL-041", "audience_preview_not_supplied", generated_at=now)
    try:
        audience_id = _safe_id(source.get("audienceId"), "audienceId")
        rule_revision = _safe_id(source.get("ruleRevision"), "ruleRevision")
        eligibility_basis = _safe_label(source.get("eligibilityBasis"), "eligibilityBasis")
        expires_at = _timestamp(source.get("expiresAt"), "expiresAt")
        authorization = _mapping(source.get("authorization"))
        if authorization is None or authorization.get("state") != "preview_only":
            raise CampaignControlError("authorization")
        authorization_scope = _safe_label(authorization.get("scope"), "authorization.scope")
        raw_members = _list(source.get("profileIds"))
        if raw_members is None or len(raw_members) > MAX_AUDIENCE_MEMBERS:
            raise CampaignControlError("profileIds")
        members = [_safe_id(member, "profileIds") for member in raw_members]
        if len(set(members)) != len(members):
            raise CampaignControlError("profileIds")
        excluded_count = _safe_nonnegative_int(source.get("excludedCount", 0), "excludedCount", maximum=MAX_AUDIENCE_MEMBERS)
    except CampaignControlError:
        return _unavailable("QOL-041", "audience_preview_invalid", generated_at=now, invalid=True)

    snapshot_hash = _sha256({
        "algorithm": AUDIENCE_SEAL_ALGORITHM,
        "audienceId": audience_id,
        "ruleRevision": rule_revision,
        "eligibilityBasis": eligibility_basis,
        "profileIds": sorted(members),
    })
    if expires_at <= now:
        state = "expired"
    elif not members:
        state = "empty"
    else:
        state = "sealed_preview"
    result = _base("QOL-041", state, generated_at=now)
    result.update({
        "snapshotId": f"{audience_id}:{snapshot_hash[:16]}",
        "snapshotSha256": snapshot_hash,
        "sealAlgorithm": AUDIENCE_SEAL_ALGORITHM,
        "ruleRevision": rule_revision,
        "eligibilityBasis": eligibility_basis,
        "targetCount": len(members),
        "excludedCount": excluded_count,
        "expiresAt": _timestamp_text(expires_at),
        "authorization": {
            "state": "preview_only",
            "scope": authorization_scope,
            "commitRequiresExactHash": True,
            "recomputeAtCommit": False,
            "existingV1CommitChainRequired": True,
        },
        "privacy": {
            "memberIdentitiesExposed": False,
            "memberListPersisted": False,
            "crossAudienceSearch": False,
        },
        "boundary": "This is an in-memory preview seal. Persisting, selecting, or delivering to members remains server-owned future authority.",
    })
    return result


def _catalog_entry(value: Any) -> dict[str, Any]:
    row = _mapping(value)
    if row is None:
        raise CampaignControlError("catalog.entries")
    kind, master_id = _safe_resource_reference(row, "catalog.entries.reference")
    grant = _mapping(row.get("grant"))
    if grant is None:
        raise CampaignControlError("catalog.entries.grant")
    grant_eligible = grant.get("eligible") is True
    per_player_maximum = _safe_positive_int(grant.get("perPlayerMaximum"), "catalog.entries.perPlayerMaximum")
    total_maximum = _safe_positive_int(grant.get("totalMaximum"), "catalog.entries.totalMaximum", maximum=MAX_AGGREGATE_AMOUNT)
    economy_class = _safe_label(row.get("economyClass"), "catalog.entries.economyClass", maximum=80)
    slot_cost = _safe_nonnegative_int(row.get("deliverySlotCost", 0), "catalog.entries.deliverySlotCost", maximum=MAX_DELIVERY_SLOTS)
    expiry = _mapping(row.get("expiry"))
    if expiry is None:
        raise CampaignControlError("catalog.entries.expiry")
    minimum_seconds = _safe_nonnegative_int(expiry.get("minimumSeconds", 0), "catalog.entries.expiry.minimumSeconds", maximum=31_536_000)
    maximum_seconds = _safe_positive_int(expiry.get("maximumSeconds"), "catalog.entries.expiry.maximumSeconds", maximum=31_536_000)
    if maximum_seconds < minimum_seconds:
        raise CampaignControlError("catalog.entries.expiry")
    forbidden = _list(row.get("forbiddenWith", []))
    if forbidden is None or len(forbidden) > 32:
        raise CampaignControlError("catalog.entries.forbiddenWith")
    forbidden_keys = set()
    for other in forbidden:
        other_map = _mapping(other)
        if other_map is None:
            raise CampaignControlError("catalog.entries.forbiddenWith")
        other_kind, other_master_id = _safe_resource_reference(other_map, "catalog.entries.forbiddenWith")
        forbidden_keys.add(_resource_key(other_kind, other_master_id))
    return {
        "kind": kind,
        "masterId": master_id,
        "key": _resource_key(kind, master_id),
        "grantEligible": grant_eligible,
        "perPlayerMaximum": per_player_maximum,
        "totalMaximum": total_maximum,
        "economyClass": economy_class,
        "deliverySlotCost": slot_cost,
        "expiryMinimumSeconds": minimum_seconds,
        "expiryMaximumSeconds": maximum_seconds,
        "forbiddenWith": forbidden_keys,
    }


def attachment_catalog_guardrails_view(
    catalog: Mapping[str, Any] | None,
    request: Mapping[str, Any] | None,
    sealed_audience: Mapping[str, Any] | None,
    *,
    now_utc: str | None = None,
) -> dict[str, Any]:
    """Evaluate supplied attachment metadata against bounded preview guardrails.

    The result is an arithmetic preflight only.  It never chooses recipients,
    changes inventory, or creates a mail/notice campaign.
    """

    now = _now(now_utc)
    audience, audience_error = _sealed_audience_context(sealed_audience, now)
    if audience_error:
        return _unavailable("QOL-044", audience_error, generated_at=now)
    catalog_map = _mapping(catalog)
    request_map = _mapping(request)
    if catalog_map is None or request_map is None:
        return _unavailable("QOL-044", "attachment_catalog_or_request_not_supplied", generated_at=now)
    try:
        catalog_revision = _safe_id(catalog_map.get("revision"), "catalog.revision")
        raw_catalog_rows = _list(catalog_map.get("entries"))
        if raw_catalog_rows is None or len(raw_catalog_rows) > MAX_CATALOG_ROWS:
            raise CampaignControlError("catalog.entries")
        entries: dict[str, dict[str, Any]] = {}
        for raw_catalog_row in raw_catalog_rows:
            entry = _catalog_entry(raw_catalog_row)
            if entry["key"] in entries:
                raise CampaignControlError("catalog.entries")
            entries[entry["key"]] = entry
        raw_attachments = _list(request_map.get("attachments"))
        if raw_attachments is None or not raw_attachments or len(raw_attachments) > MAX_ATTACHMENTS:
            raise CampaignControlError("attachments")
        expires_at = _timestamp(request_map.get("expiresAt"), "expiresAt")
        slot_capacity = _safe_nonnegative_int(
            request_map.get("deliverySlotCapacity"), "deliverySlotCapacity", maximum=MAX_DELIVERY_SLOTS)
        requests: list[dict[str, Any]] = []
        seen_keys: set[str] = set()
        for row in raw_attachments:
            attachment = _mapping(row)
            if attachment is None:
                raise CampaignControlError("attachments")
            kind, master_id = _safe_resource_reference(attachment, "attachments.reference")
            key = _resource_key(kind, master_id)
            if key in seen_keys:
                raise CampaignControlError("attachments")
            seen_keys.add(key)
            requests.append({
                "kind": kind,
                "masterId": master_id,
                "key": key,
                "amount": _safe_positive_int(attachment.get("amount"), "attachments.amount"),
            })
    except CampaignControlError:
        return _unavailable("QOL-044", "attachment_guardrail_input_invalid", generated_at=now, invalid=True)

    expiry_seconds = int((expires_at - now).total_seconds())
    selected_keys = {row["key"] for row in requests}
    evaluations: list[dict[str, Any]] = []
    total_slots = 0
    for requested in requests:
        entry = entries.get(requested["key"])
        reasons: list[str] = []
        if entry is None:
            reasons.append("master_not_in_declared_catalog")
            evaluations.append({
                "kind": requested["kind"],
                "masterId": requested["masterId"],
                "amountPerRecipient": requested["amount"],
                "aggregateAmount": None,
                "economyClass": None,
                "grantEligible": False,
                "deliverySlotCost": None,
                "refusalReasons": reasons,
            })
            continue
        aggregate = requested["amount"] * audience["targetCount"]
        if aggregate > MAX_AGGREGATE_AMOUNT:
            reasons.append("aggregate_amount_outside_contract")
        if not entry["grantEligible"]:
            reasons.append("master_not_grant_eligible")
        if requested["amount"] > entry["perPlayerMaximum"]:
            reasons.append("per_player_cap_exceeded")
        if aggregate > entry["totalMaximum"]:
            reasons.append("total_cap_exceeded")
        if expiry_seconds <= 0:
            reasons.append("expiry_not_future")
        elif expiry_seconds < entry["expiryMinimumSeconds"]:
            reasons.append("expiry_below_catalog_minimum")
        elif expiry_seconds > entry["expiryMaximumSeconds"]:
            reasons.append("expiry_above_catalog_maximum")
        if entry["forbiddenWith"] & (selected_keys - {requested["key"]}):
            reasons.append("forbidden_combination")
        total_slots += entry["deliverySlotCost"]
        evaluations.append({
            "kind": requested["kind"],
            "masterId": requested["masterId"],
            "amountPerRecipient": requested["amount"],
            "aggregateAmount": aggregate if aggregate <= MAX_AGGREGATE_AMOUNT else None,
            "economyClass": entry["economyClass"],
            "grantEligible": entry["grantEligible"],
            "perPlayerMaximum": entry["perPlayerMaximum"],
            "totalMaximum": entry["totalMaximum"],
            "deliverySlotCost": entry["deliverySlotCost"],
            "refusalReasons": reasons,
        })
    if total_slots > slot_capacity:
        for row in evaluations:
            if row["deliverySlotCost"] is not None and "delivery_slot_capacity_exceeded" not in row["refusalReasons"]:
                row["refusalReasons"].append("delivery_slot_capacity_exceeded")

    eligible = bool(evaluations) and all(not row["refusalReasons"] for row in evaluations)
    result = _base("QOL-044", "eligible_for_guarded_preview" if eligible else "blocked", generated_at=now)
    result.update({
        "catalogRevision": catalog_revision,
        "audience": audience,
        "expiresAt": _timestamp_text(expires_at),
        "expirySeconds": max(0, expiry_seconds),
        "attachments": evaluations,
        "deliveryCapacity": {
            "perRecipientSlots": total_slots,
            "capacity": slot_capacity,
            "state": "within_capacity" if total_slots <= slot_capacity else "exceeded",
        },
        "inputSha256": _sha256({
            "catalogRevision": catalog_revision,
            "snapshotSha256": audience["snapshotSha256"],
            "expiresAt": _timestamp_text(expires_at),
            "attachments": [
                {"kind": row["kind"], "masterId": row["masterId"], "amount": row["amountPerRecipient"]}
                for row in evaluations
            ],
        }),
        "boundary": "This is a catalog/economy preflight. It does not create a campaign, reserve inventory, grant attachments, or change the sealed audience.",
    })
    return result


def campaign_impact_simulator_view(
    sealed_audience: Mapping[str, Any] | None,
    attachment_guardrails: Mapping[str, Any] | None,
    model: Mapping[str, Any] | None,
    *,
    now_utc: str | None = None,
) -> dict[str, Any]:
    """Calculate a bounded injection arithmetic preview, never an economic forecast."""

    now = _now(now_utc)
    audience, audience_error = _sealed_audience_context(sealed_audience, now)
    if audience_error:
        return _unavailable("QOL-045", audience_error, generated_at=now)
    guardrails = _mapping(attachment_guardrails)
    model_map = _mapping(model)
    if guardrails is None or model_map is None:
        return _unavailable("QOL-045", "impact_inputs_not_supplied", generated_at=now)
    if guardrails.get("status") != "eligible_for_guarded_preview":
        return _unavailable("QOL-045", "attachment_guardrails_not_eligible", generated_at=now)
    try:
        model_revision = _safe_id(model_map.get("modelRevision"), "modelRevision")
        assumptions_revision = _safe_id(model_map.get("assumptionsRevision"), "assumptionsRevision")
        population_count = _safe_positive_int(model_map.get("populationCount"), "populationCount", maximum=MAX_AUDIENCE_MEMBERS * 100)
        coverage_basis = _safe_label(model_map.get("coverageBasis"), "coverageBasis")
        if population_count < audience["targetCount"]:
            raise CampaignControlError("populationCount")
        guardrail_audience = _mapping(guardrails.get("audience"))
        if guardrail_audience is None:
            raise CampaignControlError("attachmentGuardrails.audience")
        guardrail_binding = _snapshot_binding(guardrail_audience, "attachmentGuardrails.audience")
        if guardrail_binding != {
            "snapshotId": audience["snapshotId"],
            "snapshotSha256": audience["snapshotSha256"],
            "targetCount": audience["targetCount"],
        }:
            raise CampaignControlError("attachmentGuardrails.audience")
        rows = _list(guardrails.get("attachments"))
        if rows is None or not rows or len(rows) > MAX_ATTACHMENTS:
            raise CampaignControlError("attachmentGuardrails.attachments")
        injections: list[dict[str, Any]] = []
        for raw in rows:
            row = _mapping(raw)
            if row is None or row.get("refusalReasons") not in ([], None):
                raise CampaignControlError("attachmentGuardrails.attachments")
            kind, master_id = _safe_resource_reference(row, "attachmentGuardrails.reference")
            amount = _safe_positive_int(row.get("amountPerRecipient"), "attachmentGuardrails.amount")
            aggregate = _safe_positive_int(
                row.get("aggregateAmount"), "attachmentGuardrails.aggregate", maximum=MAX_AGGREGATE_AMOUNT)
            if aggregate != amount * audience["targetCount"]:
                raise CampaignControlError("attachmentGuardrails.aggregate")
            economy_class = _safe_label(row.get("economyClass"), "attachmentGuardrails.economyClass", maximum=80)
            injections.append({
                "economyClass": economy_class,
                "kind": kind,
                "masterId": master_id,
                "perRecipient": amount,
                "aggregate": aggregate,
            })
    except CampaignControlError:
        return _unavailable("QOL-045", "impact_input_invalid", generated_at=now, invalid=True)

    result = _base("QOL-045", "arithmetic_preview_only", generated_at=now)
    result.update({
        "modelRevision": model_revision,
        "assumptionsRevision": assumptions_revision,
        "audience": audience,
        "populationCoverage": {
            "targetCount": audience["targetCount"],
            "populationCount": population_count,
            "fraction": round(audience["targetCount"] / population_count, 8),
            "basis": coverage_basis,
            "state": "declared",
        },
        "injections": injections,
        "inputSha256": _sha256({
            "modelRevision": model_revision,
            "assumptionsRevision": assumptions_revision,
            "snapshotSha256": audience["snapshotSha256"],
            "injections": injections,
        }),
        "assumptions": [
            "Every sealed target is counted once for arithmetic only; this is not delivery evidence.",
            "No consumption, market price, player wealth, retention, or behavioral response is estimated.",
            "A guarded server action would still require a fresh sealed preview and its own approval path.",
        ],
        "boundary": "This is a server-domain arithmetic warning, not a campaign action or economic forecast.",
    })
    return result


def disposable_test_mode_view(environment: Mapping[str, Any] | None, *, now_utc: str | None = None) -> dict[str, Any]:
    """Validate a declared disposable environment descriptor without contacting it."""

    now = _now(now_utc)
    source = _mapping(environment)
    if source is None:
        return _unavailable("QOL-062", "disposable_environment_not_supplied", generated_at=now)
    try:
        environment_id = _safe_id(source.get("environmentId"), "environmentId")
        if source.get("environmentClass") != "isolated_disposable":
            raise CampaignControlError("environmentClass")
        game_listener = _mapping(source.get("gameListener"))
        control_plane = _mapping(source.get("controlPlane"))
        if game_listener is None or control_plane is None:
            raise CampaignControlError("listener")
        game_host = game_listener.get("host")
        control_host = control_plane.get("host")
        if game_host not in {"127.0.0.1", "::1"} or control_host not in {"127.0.0.1", "::1"}:
            raise CampaignControlError("listener.host")
        game_port = _safe_positive_int(game_listener.get("port"), "gameListener.port", maximum=65535)
        control_port = _safe_positive_int(control_plane.get("port"), "controlPlane.port", maximum=65535)
        if source.get("productionTransport") is not False or source.get("mutationsEnabled") is not False:
            raise CampaignControlError("productionBoundary")
        data_class = source.get("dataClassification")
        if data_class not in _DISPOSABLE_DATA_CLASSES:
            raise CampaignControlError("dataClassification")
        authorization_scope = _safe_label(source.get("authorizationScope"), "authorizationScope")
        expires_at = _timestamp(source.get("expiresAt"), "expiresAt")
        proof = _mapping(source.get("isolationProof"))
        if proof is None or proof.get("loopbackOnly") is not True or proof.get("productionTransportDisabled") is not True or proof.get("fixtureOnly") is not True:
            raise CampaignControlError("isolationProof")
        cleanup = _mapping(source.get("cleanup"))
        if cleanup is None or cleanup.get("state") not in _CLEANUP_STATES:
            raise CampaignControlError("cleanup")
        cleanup_state = str(cleanup["state"])
        receipt = cleanup.get("receiptSha256")
        if cleanup_state == "complete":
            if not isinstance(receipt, str) or not _HASH_RE.fullmatch(receipt):
                raise CampaignControlError("cleanup.receiptSha256")
        elif receipt not in (None, ""):
            raise CampaignControlError("cleanup.receiptSha256")
    except CampaignControlError:
        return _unavailable("QOL-062", "disposable_environment_invalid", generated_at=now, invalid=True)

    status = "available_read_only"
    if cleanup_state == "complete":
        status = "cleaned_up"
    elif expires_at <= now:
        status = "expired"
    result = _base("QOL-062", status, generated_at=now)
    result.update({
        "environment": {
            "environmentId": environment_id,
            "class": "isolated_disposable",
            "listeners": [
                {"kind": "game", "host": "loopback", "port": game_port},
                {"kind": "control_plane", "host": "loopback", "port": control_port},
            ],
            "dataClassification": data_class,
            "expiresAt": _timestamp_text(expires_at),
        },
        "isolation": {
            "loopbackOnly": True,
            "productionTransport": False,
            "mutationsEnabled": False,
            "fixtureOnly": True,
            "proofState": "declared_contract_validated_not_runtime_verified",
        },
        "authorization": {
            "scope": authorization_scope,
            "testActionAuthority": False,
            "productionTargetAllowed": False,
        },
        "cleanup": {
            "state": cleanup_state,
            "receiptSha256": receipt if cleanup_state == "complete" else None,
        },
        "boundary": "This descriptor does not start, stop, alter, delete, or connect to any environment. Runtime isolation requires independent evidence.",
    })
    return result


def campaign_controls_read_models(
    *,
    scheduled_notice_record: Mapping[str, Any] | None = None,
    audience_request: Mapping[str, Any] | None = None,
    attachment_catalog: Mapping[str, Any] | None = None,
    attachment_request: Mapping[str, Any] | None = None,
    impact_model: Mapping[str, Any] | None = None,
    disposable_environment: Mapping[str, Any] | None = None,
    now_utc: str | None = None,
) -> dict[str, Any]:
    """Build the five independent QOL descriptors for a future private read route."""

    now = _now(now_utc)
    audience = seal_audience_snapshot_preview(audience_request, now_utc=_timestamp_text(now))
    attachments = attachment_catalog_guardrails_view(
        attachment_catalog, attachment_request, audience, now_utc=_timestamp_text(now))
    impact = campaign_impact_simulator_view(
        audience, attachments, impact_model, now_utc=_timestamp_text(now))
    return {
        "schemaVersion": SCHEMA_VERSION,
        "generatedAt": _timestamp_text(now),
        "qol": {
            "QOL-040": scheduled_notice_lifecycle_view(scheduled_notice_record, now_utc=_timestamp_text(now)),
            "QOL-041": audience,
            "QOL-044": attachments,
            "QOL-045": impact,
            "QOL-062": disposable_test_mode_view(disposable_environment, now_utc=_timestamp_text(now)),
        },
        "boundary": "All five records are pure, read-only preview descriptors. They provide no scheduling, member selection, delivery, reward, cleanup, or production authority.",
    }


__all__ = [
    "SCHEMA_VERSION",
    "AUDIENCE_SEAL_ALGORITHM",
    "CampaignControlError",
    "scheduled_notice_lifecycle_view",
    "seal_audience_snapshot_preview",
    "attachment_catalog_guardrails_view",
    "campaign_impact_simulator_view",
    "disposable_test_mode_view",
    "campaign_controls_read_models",
]
