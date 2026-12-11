"""Pure, adapter-driven operator mutations for the local Zima dashboard.

This module deliberately does not import :mod:`server`.  The running server
must construct an adapter whose methods call the already-established
progression/control-state primitives while their in-process locks are held.
Keeping the boundary explicit prevents the dashboard from editing player JSON
directly and makes every production mutation previewable, idempotent, and
auditable.

The adapter contract is intentionally small:

``list_profile_ids()``
    Return active profile identifiers that may be targeted.
``read_profile(profile_id)`` / ``mutate_profile(profile_id, mutator)``
    Read a deep-copy and execute ``mutator(state)`` inside the profile's normal
    atomic progression transaction.
``read_control_state()`` / ``mutate_control_state(mutator)``
    Do the same for the validated control-state document.
``visible_cards(state)``
    Return the native-visible owned-card projection (including virtual
    starters and legacy collision behavior).
``validate_card(card_id)`` / ``validate_item(item_id)``
    Return true only for master-backed rewards safe for the native models.
``ensure_capacity(state, card_count=0, item_count=0)``
    Reuse the server's all-or-nothing inventory preflight.
``make_card(state, card_id)`` / ``make_item(state, item_id)``
    Construct one durable, unique native instance without appending it.
``remove_cards(state, keys, restore_equipment)`` / ``remove_items(state, keys)``
    Reuse the server's exact-key removal, equipment restoration, tombstone,
    and party-cleanup semantics.  Return the removed keys.
``append_audit(event)``
    Append one sanitized event idempotently by ``eventId``.
``audit_rows(limit)``
    Return the newest sanitized audit rows without exposing the backing path.

No login/session/account keys belong in requests, plans, receipts, or audit
events.  Callers authorize the operator before invoking this module.
"""

from __future__ import annotations

import copy
import datetime as _datetime
import hashlib
import json
import os
import re
import threading
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple


SCHEMA_VERSION = 1
MAX_NOTICE_ROWS = 10
MAX_NOTICE_TITLE = 80
MAX_NOTICE_MESSAGE_BYTES = 2048
MAX_TARGETS = 10_000
MAX_GIFTS_PER_CAMPAIGN = 16
MAX_GRANT_INSTANCES = 300
MAX_OPERATION_RECEIPTS = 4096
GIFT_NATIVE_KEY_MAX = 0x7FFFFFFF
RESERVED_TEST_GIFT_KEYS = frozenset((1, 2, 3, 4, 41))
SUPPORTED_GIFT_KINDS = frozenset(
    ("card", "item", "stone", "gold", "gem", "heart", "wine", "randomBox")
)
_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$")
_SENSITIVE_KEY_RE = re.compile(
    r"(?:login|password|passwd|secret|token|cookie|authorization|authkey|"
    r"accountkey|deviceid|email|sessionkey|privatekey)",
    re.IGNORECASE,
)


class OperatorAdminError(RuntimeError):
    """Base error carrying a stable dashboard-facing code and safe details."""

    def __init__(self, code: str, message: str, details: Optional[Mapping[str, Any]] = None):
        super().__init__(message)
        self.code = str(code)
        self.message = str(message)
        self.details = sanitize_audit_value(dict(details or {}))

    def as_dict(self) -> Dict[str, Any]:
        return {"code": self.code, "message": self.message, "details": copy.deepcopy(self.details)}


class OperatorValidationError(OperatorAdminError):
    pass


class OperatorConflictError(OperatorAdminError):
    pass


class OperatorSafetyError(OperatorAdminError):
    pass


class OperatorPartialCommitError(OperatorAdminError):
    pass


def _copy(value: Any) -> Any:
    return copy.deepcopy(value)


def _canonical_json(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise OperatorValidationError("INVALID_JSON", "request is not safe JSON") from exc


def _hash(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value)).hexdigest()


def _now_text(timestamp: Optional[float] = None) -> str:
    moment = _datetime.datetime.fromtimestamp(
        float(timestamp) if timestamp is not None else _datetime.datetime.now().timestamp()
    )
    return moment.strftime("%Y-%m-%d %H:%M:%S")


def _clean_text(value: Any, field: str, maximum: int, *, multiline: bool = False) -> str:
    if not isinstance(value, str):
        raise OperatorValidationError("INVALID_TEXT", "%s must be text" % field)
    text = value.strip()
    if not text:
        raise OperatorValidationError("INVALID_TEXT", "%s is required" % field)
    if "\x00" in text or any(ord(char) < 32 and char not in ("\n", "\r", "\t") for char in text):
        raise OperatorValidationError("INVALID_TEXT", "%s contains control characters" % field)
    if not multiline and ("\n" in text or "\r" in text):
        raise OperatorValidationError("INVALID_TEXT", "%s must be one line" % field)
    if len(text) > maximum:
        raise OperatorValidationError("INVALID_TEXT", "%s is too long" % field)
    return text


def _identifier(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _IDENTIFIER_RE.fullmatch(value.strip()):
        raise OperatorValidationError(
            "INVALID_IDENTIFIER",
            "%s must use 1-128 safe identifier characters" % field,
        )
    return value.strip()


def _operation_id(prefix: str, value: str) -> str:
    candidate = "%s:%s" % (prefix, value)
    if len(candidate) <= 128:
        return candidate
    return "%s:%s" % (prefix, hashlib.sha256(value.encode("utf-8")).hexdigest()[:48])


def _positive_int(value: Any, field: str, maximum: int = 2_147_483_647) -> int:
    if isinstance(value, bool):
        parsed = 0
    elif isinstance(value, int):
        parsed = value
    elif isinstance(value, str) and re.fullmatch(r"\+?\d+", value.strip()):
        parsed = int(value.strip())
    else:
        parsed = 0
    if not 0 < parsed <= maximum:
        raise OperatorValidationError("INVALID_AMOUNT", "%s must be between 1 and %s" % (field, maximum))
    return parsed


def sanitize_audit_value(value: Any, *, _depth: int = 0) -> Any:
    """Return bounded JSON-safe audit data with credential-shaped fields removed."""
    if _depth > 5:
        return "[truncated]"
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if value == value and value not in (float("inf"), float("-inf")) else "[invalid-number]"
    if isinstance(value, str):
        cleaned = "".join(char for char in value if ord(char) >= 32 or char in ("\n", "\t"))
        return cleaned[:512]
    if isinstance(value, Mapping):
        result: Dict[str, Any] = {}
        for raw_key, raw_value in list(value.items())[:64]:
            key = str(raw_key)[:80]
            if _SENSITIVE_KEY_RE.search(key):
                result[key] = "[redacted]"
            else:
                result[key] = sanitize_audit_value(raw_value, _depth=_depth + 1)
        return result
    if isinstance(value, (list, tuple, set)):
        return [sanitize_audit_value(item, _depth=_depth + 1) for item in list(value)[:100]]
    return sanitize_audit_value(str(value), _depth=_depth + 1)


class AppendOnlyJsonlAudit:
    """Small idempotent JSONL audit sink that never rewrites existing events."""

    def __init__(self, path: os.PathLike[str] | str):
        self.path = os.path.abspath(os.fspath(path))
        self._lock = threading.RLock()

    def append(self, event: Mapping[str, Any]) -> Dict[str, Any]:
        sanitized = sanitize_audit_value(dict(event))
        event_id = _identifier(sanitized.get("eventId"), "eventId")
        sanitized["eventId"] = event_id
        raw = _canonical_json(sanitized) + b"\n"
        if len(raw) > 64 * 1024:
            raise OperatorValidationError("AUDIT_TOO_LARGE", "audit event exceeds 64 KiB")
        with self._lock:
            if os.path.exists(self.path):
                with open(self.path, "rb") as handle:
                    for line in handle:
                        try:
                            previous = json.loads(line.decode("utf-8"))
                        except (UnicodeError, ValueError):
                            raise OperatorSafetyError("AUDIT_CORRUPT", "audit log contains an invalid row")
                        if previous.get("eventId") != event_id:
                            continue
                        if _canonical_json(previous) != _canonical_json(sanitized):
                            raise OperatorConflictError("AUDIT_CONFLICT", "audit event id already has different content")
                        return _copy(previous)
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            with open(self.path, "ab") as handle:
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
        return _copy(sanitized)

    def rows(self, limit: int = 100) -> List[Dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise OperatorValidationError("INVALID_LIMIT", "audit limit must be between 1 and 1000")
        with self._lock:
            if not os.path.exists(self.path):
                return []
            decoded = []
            with open(self.path, "rb") as handle:
                for line in handle:
                    try:
                        row = json.loads(line.decode("utf-8"))
                    except (UnicodeError, ValueError) as exc:
                        raise OperatorSafetyError("AUDIT_CORRUPT", "audit log contains an invalid row") from exc
                    if not isinstance(row, dict):
                        raise OperatorSafetyError("AUDIT_CORRUPT", "audit log contains a non-object row")
                    decoded.append(sanitize_audit_value(row))
            return _copy(decoded[-limit:])


def _seal_plan(kind: str, payload: Mapping[str, Any]) -> Dict[str, Any]:
    plan = {"schemaVersion": SCHEMA_VERSION, "kind": str(kind), "payload": _copy(dict(payload))}
    plan["previewHash"] = _hash(plan)
    return plan


def _verify_plan(plan: Mapping[str, Any], expected_kind: str) -> Dict[str, Any]:
    if not isinstance(plan, Mapping):
        raise OperatorValidationError("INVALID_PLAN", "preview plan must be an object")
    candidate = _copy(dict(plan))
    preview_hash = str(candidate.pop("previewHash", ""))
    if candidate.get("schemaVersion") != SCHEMA_VERSION or candidate.get("kind") != expected_kind:
        raise OperatorValidationError("INVALID_PLAN", "preview plan type or schema is invalid")
    if not preview_hash or not hashlib.sha256(_canonical_json(candidate)).hexdigest() == preview_hash:
        raise OperatorConflictError("PREVIEW_TAMPERED", "preview hash does not match the plan")
    candidate["previewHash"] = preview_hash
    payload = candidate.get("payload")
    if not isinstance(payload, dict):
        raise OperatorValidationError("INVALID_PLAN", "preview payload must be an object")
    return candidate


def _receipt_store(state: Dict[str, Any]) -> Dict[str, Any]:
    root = state.setdefault("operatorAdmin", {})
    if not isinstance(root, dict):
        raise OperatorSafetyError("RECEIPT_STATE_INVALID", "operator receipt state is invalid")
    receipts = root.setdefault("receipts", {})
    if not isinstance(receipts, dict):
        raise OperatorSafetyError("RECEIPT_STATE_INVALID", "operator receipt map is invalid")
    return receipts


def _idempotent_mutation(
    state: Dict[str, Any], operation_id: str, request_hash: str,
    callback: Callable[[], Mapping[str, Any]], timestamp: str,
) -> Tuple[Dict[str, Any], bool]:
    receipts = _receipt_store(state)
    prior = receipts.get(operation_id)
    if prior is not None:
        if not isinstance(prior, dict) or str(prior.get("requestHash")) != request_hash:
            raise OperatorConflictError(
                "OPERATION_CONFLICT", "operation id was already used with different content",
                {"operationId": operation_id},
            )
        result = prior.get("result")
        if not isinstance(result, dict):
            raise OperatorSafetyError("RECEIPT_STATE_INVALID", "operator receipt result is invalid")
        return _copy(result), True
    if len(receipts) >= MAX_OPERATION_RECEIPTS:
        raise OperatorSafetyError(
            "RECEIPT_CAPACITY", "operator receipt capacity requires an audited archival step"
        )
    result = dict(callback())
    receipts[operation_id] = {
        "requestHash": request_hash,
        "createdAt": timestamp,
        "result": _copy(result),
    }
    return result, False


def _native_gift_seq(gift_id: str, occupied: Iterable[int]) -> int:
    used = {int(value) for value in occupied if isinstance(value, int) and 0 < value <= GIFT_NATIVE_KEY_MAX}
    used.update(RESERVED_TEST_GIFT_KEYS)
    for attempt in range(64):
        source = gift_id if attempt == 0 else "%s:%s" % (gift_id, attempt)
        key = int(hashlib.sha256(source.encode("utf-8")).hexdigest()[:8], 16) & GIFT_NATIVE_KEY_MAX
        key = key or 1
        if key not in used:
            return key
    raise OperatorSafetyError("GIFT_KEY_EXHAUSTED", "unable to allocate a Giftbox selector")


def _row_card_key(card: Mapping[str, Any]) -> str:
    return str(card.get("key") or card.get("cardKey") or "")


def _row_item_key(item: Mapping[str, Any]) -> str:
    return str(item.get("itemKey") or item.get("key") or "")


def _row_card_id(card: Mapping[str, Any]) -> int:
    try:
        return int(card.get("cardId", card.get("CARD_ID", 0)) or 0)
    except (TypeError, ValueError):
        return 0


def _row_item_id(item: Mapping[str, Any]) -> int:
    try:
        return int(item.get("itemId", item.get("ITEM_ID", 0)) or 0)
    except (TypeError, ValueError):
        return 0


def _equipped_items(card: Mapping[str, Any]) -> List[Dict[str, Any]]:
    rows = []
    for field in ("itemSlot1", "itemSlot2"):
        slot = card.get(field)
        if not isinstance(slot, Mapping) or _row_item_id(slot) <= 0:
            continue
        key = _row_item_key(slot)
        if key:
            rows.append({"key": key, "itemId": _row_item_id(slot), "slot": field})
    return rows


def _inventory_fingerprint(adapter: Any, state: Mapping[str, Any]) -> str:
    visible = adapter.visible_cards(state)
    inventory = state.get("inventory", {}) if isinstance(state, Mapping) else {}
    return _hash({
        "cards": [
            {
                "key": _row_card_key(card),
                "cardId": _row_card_id(card),
                "lock": bool(card.get("lock")),
                "trade": bool(card.get("trade") or card.get("federationTradeLock")),
                "equipment": _equipped_items(card),
            }
            for card in visible if isinstance(card, Mapping)
        ],
        "rawCardKeys": [
            _row_card_key(card) for card in inventory.get("cards", [])
            if isinstance(card, Mapping)
        ] if isinstance(inventory, Mapping) else [],
        "items": [
            {"key": _row_item_key(item), "itemId": _row_item_id(item), "cardKey": str(item.get("cardKey") or "")}
            for item in inventory.get("items", []) if isinstance(item, Mapping)
        ] if isinstance(inventory, Mapping) else [],
        "removedCardKeys": list(inventory.get("removedCardKeys", [])) if isinstance(inventory, Mapping) else [],
        "parties": state.get("parties", {}),
    })


def _mail_fingerprint(state: Mapping[str, Any]) -> str:
    mail = state.get("mail", {}) if isinstance(state, Mapping) else {}
    pending = mail.get("pendingGifts", []) if isinstance(mail, Mapping) else []
    return _hash({
        "pending": [row for row in pending if isinstance(row, Mapping)],
        "claimed": list(mail.get("claimedGiftIds", [])) if isinstance(mail, Mapping) else [],
    })


class OperatorAdminOps:
    """Preview/commit facade for authenticated local operator requests."""

    def __init__(self, adapter: Any, *, clock: Optional[Callable[[], float]] = None):
        self.adapter = adapter
        self.clock = clock or (lambda: _datetime.datetime.now().timestamp())

    def _timestamp(self) -> Tuple[float, str]:
        value = float(self.clock())
        return value, _now_text(value)

    def _targets(self, selector: Mapping[str, Any]) -> Tuple[List[str], str]:
        if not isinstance(selector, Mapping):
            raise OperatorValidationError("INVALID_TARGETS", "target selector must be an object")
        mode = str(selector.get("mode") or "").strip().lower()
        available = {_identifier(str(value), "profileId") for value in self.adapter.list_profile_ids()}
        if mode == "exact":
            targets = [_identifier(selector.get("profileId"), "profileId")]
        elif mode == "multi":
            raw = selector.get("profileIds")
            if not isinstance(raw, list):
                raise OperatorValidationError("INVALID_TARGETS", "profileIds must be an array")
            targets = [_identifier(value, "profileId") for value in raw]
        elif mode == "all":
            targets = sorted(available)
        else:
            raise OperatorValidationError("INVALID_TARGETS", "target mode must be exact, multi, or all")
        targets = sorted(set(targets))
        if not targets:
            raise OperatorValidationError("EMPTY_TARGETS", "target snapshot is empty")
        if len(targets) > MAX_TARGETS:
            raise OperatorValidationError("TOO_MANY_TARGETS", "target snapshot exceeds %s profiles" % MAX_TARGETS)
        missing = [profile_id for profile_id in targets if profile_id not in available]
        if missing:
            raise OperatorValidationError(
                "UNKNOWN_PROFILE", "one or more exact profile identifiers do not exist",
                {"missing": missing[:20], "missingCount": len(missing)},
            )
        return targets, _hash(targets)

    def _audit(
        self, *, action: str, operation_id: str, request_hash: str, actor: str,
        outcome: str, summary: Mapping[str, Any], timestamp: str,
    ) -> None:
        actor = _identifier(actor, "actor")
        event_id = "op.%s" % hashlib.sha256(
            (action + "|" + operation_id + "|" + request_hash + "|" + outcome + "|" + timestamp).encode("utf-8")
        ).hexdigest()[:40]
        self.adapter.append_audit({
            "schemaVersion": SCHEMA_VERSION,
            "eventId": event_id,
            "timestamp": timestamp,
            "actor": actor,
            "action": action,
            "operationId": operation_id,
            "requestHash": request_hash,
            "outcome": outcome,
            "summary": sanitize_audit_value(summary),
        })

    @staticmethod
    def _notice_rows(control: Mapping[str, Any]) -> List[Dict[str, Any]]:
        announcements = control.get("announcements", {}) if isinstance(control, Mapping) else {}
        rows = announcements.get("rows", []) if isinstance(announcements, Mapping) else []
        if not isinstance(rows, list):
            raise OperatorSafetyError("NOTICE_STATE_INVALID", "announcement rows are invalid")
        return [dict(row) for row in rows if isinstance(row, Mapping)]

    @staticmethod
    def _notice_msg_id(notice_id: str, rows: Sequence[Mapping[str, Any]]) -> int:
        occupied = {row.get("msgId") for row in rows if isinstance(row.get("msgId"), int)}
        for attempt in range(64):
            source = notice_id if attempt == 0 else "%s:%s" % (notice_id, attempt)
            value = int(hashlib.sha256(source.encode("utf-8")).hexdigest()[:8], 16) & GIFT_NATIVE_KEY_MAX
            value = value or 1
            same = next((row for row in rows if row.get("msgId") == value), None)
            if same is None or same.get("operatorNoticeId") == notice_id:
                return value
            if value not in occupied:
                return value
        raise OperatorSafetyError("NOTICE_ID_EXHAUSTED", "unable to allocate a Notice id")

    def preview_notice_publish(
        self, *, notice_id: str, title: str, message: str, msg_type: int = 0,
        badge_count: Optional[int] = None,
    ) -> Dict[str, Any]:
        notice_id = _identifier(notice_id, "noticeId")
        title = _clean_text(title, "title", MAX_NOTICE_TITLE)
        message = _clean_text(message, "message", MAX_NOTICE_MESSAGE_BYTES, multiline=True)
        if len(message.encode("utf-8")) > MAX_NOTICE_MESSAGE_BYTES:
            raise OperatorValidationError("INVALID_TEXT", "message exceeds 2 KiB")
        if isinstance(msg_type, bool) or not isinstance(msg_type, int):
            raise OperatorValidationError("INVALID_NOTICE_TYPE", "msgType must be an integer")
        if badge_count is not None and (
            isinstance(badge_count, bool) or not isinstance(badge_count, int) or not 0 <= badge_count <= 99
        ):
            raise OperatorValidationError("INVALID_BADGE", "badgeCount must be between 0 and 99")
        _now, timestamp = self._timestamp()
        control = self.adapter.read_control_state()
        rows = self._notice_rows(control)
        msg_id = self._notice_msg_id(notice_id, rows)
        existing = next((row for row in rows if row.get("msgId") == msg_id), None)
        row = {
            "enabled": True,
            "msgId": msg_id,
            "type": msg_type,
            "title": title,
            "msg": message,
            "date": timestamp,
            "itemList": [],
            "operatorNoticeId": notice_id,
        }
        issues = []
        if existing is None and len(rows) >= MAX_NOTICE_ROWS:
            issues.append({"code": "NOTICE_LIMIT", "message": "Notice feed already has 10 rows"})
        logical = {"noticeId": notice_id, "row": row, "badgeCount": badge_count}
        payload = {
            "ready": not issues,
            "issues": issues,
            "operationId": _operation_id("notice.publish", notice_id),
            "requestHash": _hash(logical),
            "expectedRowsHash": _hash(rows),
            "row": row,
            "badgeCount": badge_count,
            "replacesExisting": existing is not None,
        }
        return _seal_plan("notice.publish", payload)

    def commit_notice_publish(self, plan: Mapping[str, Any], *, actor: str) -> Dict[str, Any]:
        verified = _verify_plan(plan, "notice.publish")
        payload = verified["payload"]
        if not payload.get("ready"):
            raise OperatorSafetyError("PREVIEW_BLOCKED", "Notice preview contains blocking issues", {"issues": payload.get("issues", [])})
        operation_id = _identifier(payload.get("operationId"), "operationId")
        request_hash = str(payload.get("requestHash") or "")
        _now, timestamp = self._timestamp()

        def mutate(control: Dict[str, Any]) -> Dict[str, Any]:
            def apply() -> Mapping[str, Any]:
                rows = self._notice_rows(control)
                if _hash(rows) != payload.get("expectedRowsHash"):
                    raise OperatorConflictError("STATE_CHANGED", "Notice feed changed after preview")
                row = _copy(payload["row"])
                index = next((i for i, value in enumerate(rows) if value.get("msgId") == row.get("msgId")), -1)
                if index >= 0:
                    rows[index] = row
                else:
                    if len(rows) >= MAX_NOTICE_ROWS:
                        raise OperatorSafetyError("NOTICE_LIMIT", "Notice feed already has 10 rows")
                    rows.append(row)
                announcements = control.setdefault("announcements", {})
                announcements["rows"] = rows
                announcements["enabled"] = True
                announcements["revision"] = max(0, int(announcements.get("revision", 0) or 0)) + 1
                if payload.get("badgeCount") is not None:
                    announcements["badge_count"] = int(payload["badgeCount"])
                return {"msgId": row["msgId"], "revision": announcements["revision"]}

            result, replayed = _idempotent_mutation(control, operation_id, request_hash, apply, timestamp)
            result["replayed"] = replayed
            return result

        result = self.adapter.mutate_control_state(mutate)
        self._audit(
            action="notice.publish", operation_id=operation_id, request_hash=request_hash,
            actor=actor, outcome="replayed" if result.get("replayed") else "committed",
            summary={"msgId": result.get("msgId"), "title": payload["row"]["title"]},
            timestamp=timestamp,
        )
        return result

    def preview_notice_revoke(
        self, *, notice_id: Optional[str] = None, msg_id: Optional[int] = None,
    ) -> Dict[str, Any]:
        if notice_id is None and msg_id is None:
            raise OperatorValidationError("MISSING_NOTICE", "noticeId or msgId is required")
        control = self.adapter.read_control_state()
        rows = self._notice_rows(control)
        if notice_id is not None:
            notice_id = _identifier(notice_id, "noticeId")
            target = next((row for row in rows if row.get("operatorNoticeId") == notice_id), None)
            if target is None:
                derived = self._notice_msg_id(notice_id, rows)
                target = next((row for row in rows if row.get("msgId") == derived), None)
        else:
            msg_id = _positive_int(msg_id, "msgId")
            target = next((row for row in rows if row.get("msgId") == msg_id), None)
        resolved_id = int(target.get("msgId")) if target else int(msg_id or self._notice_msg_id(str(notice_id), rows))
        stable = notice_id or "msg-%s" % resolved_id
        logical = {"noticeId": notice_id, "msgId": resolved_id}
        return _seal_plan("notice.revoke", {
            "ready": True,
            "issues": [],
            "operationId": _operation_id("notice.revoke", stable),
            "requestHash": _hash(logical),
            "expectedRowsHash": _hash(rows),
            "msgId": resolved_id,
            "alreadyAbsent": target is None,
            "title": str(target.get("title") or "") if target else "",
        })

    def commit_notice_revoke(self, plan: Mapping[str, Any], *, actor: str) -> Dict[str, Any]:
        verified = _verify_plan(plan, "notice.revoke")
        payload = verified["payload"]
        operation_id = _identifier(payload.get("operationId"), "operationId")
        request_hash = str(payload.get("requestHash") or "")
        _now, timestamp = self._timestamp()

        def mutate(control: Dict[str, Any]) -> Dict[str, Any]:
            def apply() -> Mapping[str, Any]:
                rows = self._notice_rows(control)
                if _hash(rows) != payload.get("expectedRowsHash"):
                    raise OperatorConflictError("STATE_CHANGED", "Notice feed changed after preview")
                kept = [row for row in rows if row.get("msgId") != payload.get("msgId")]
                announcements = control.setdefault("announcements", {})
                announcements["rows"] = kept
                announcements["revision"] = max(0, int(announcements.get("revision", 0) or 0)) + 1
                return {
                    "msgId": payload.get("msgId"),
                    "revoked": len(kept) != len(rows),
                    "revision": announcements["revision"],
                }

            result, replayed = _idempotent_mutation(control, operation_id, request_hash, apply, timestamp)
            result["replayed"] = replayed
            return result

        result = self.adapter.mutate_control_state(mutate)
        self._audit(
            action="notice.revoke", operation_id=operation_id, request_hash=request_hash,
            actor=actor, outcome="replayed" if result.get("replayed") else "committed",
            summary={"msgId": result.get("msgId"), "revoked": result.get("revoked")},
            timestamp=timestamp,
        )
        return result

    def _normalize_gifts(
        self, campaign_id: str, gifts: Sequence[Mapping[str, Any]], timestamp: float,
        expires_days: int,
    ) -> List[Dict[str, Any]]:
        if not isinstance(gifts, list) or not 1 <= len(gifts) <= MAX_GIFTS_PER_CAMPAIGN:
            raise OperatorValidationError("INVALID_GIFTS", "gifts must contain 1-%s rows" % MAX_GIFTS_PER_CAMPAIGN)
        expires_days = _positive_int(expires_days, "expiresDays", 3650)
        created = _now_text(timestamp)
        expires_unix = int(timestamp + expires_days * 86400)
        expires = _now_text(expires_unix)
        normalized = []
        for index, raw in enumerate(gifts):
            if not isinstance(raw, Mapping):
                raise OperatorValidationError("INVALID_GIFT", "gift row must be an object")
            kind = str(raw.get("kind") or "").strip()
            if kind not in SUPPORTED_GIFT_KINDS:
                raise OperatorValidationError("INVALID_GIFT", "gift kind is unsupported", {"index": index, "kind": kind})
            amount = _positive_int(raw.get("amount", raw.get(kind, 1)), "gifts[%s].amount" % index, 1_000_000_000)
            title = _clean_text(raw.get("title", "Operator Gift"), "gifts[%s].title" % index, 80)
            message = _clean_text(raw.get("message", raw.get("msg", title)), "gifts[%s].message" % index, 512, multiline=True)
            gift: Dict[str, Any] = {
                "giftId": "opmail:%s:%s" % (campaign_id, index + 1),
                "kind": kind,
                "title": title,
                "msg": message,
                "msgType": 0,
                "amount": amount,
                "createdAt": created,
                "expiresAt": expires,
                "expiresAtUnix": expires_unix,
                "operatorCampaignId": campaign_id,
                "operatorExpiresDays": expires_days,
            }
            if kind == "card":
                card_id = _positive_int(raw.get("cardId"), "gifts[%s].cardId" % index)
                if not self.adapter.validate_card(card_id):
                    raise OperatorValidationError("INVALID_CARD", "card is not safe and master-backed", {"cardId": card_id})
                gift["cardId"] = card_id
            elif kind == "item":
                item_id = _positive_int(raw.get("itemId"), "gifts[%s].itemId" % index)
                if not self.adapter.validate_item(item_id):
                    raise OperatorValidationError("INVALID_ITEM", "item is not master-backed", {"itemId": item_id})
                gift["itemId"] = item_id
            elif kind == "stone":
                stone_id = _positive_int(raw.get("stoneId"), "gifts[%s].stoneId" % index, 12)
                validate_stone = getattr(self.adapter, "validate_stone", lambda value: 1 <= value <= 12)
                if amount != 1 or not validate_stone(stone_id):
                    raise OperatorValidationError("INVALID_STONE", "Spirit Stone gifts require one recovered stone id")
                gift["stoneId"] = stone_id
            elif kind == "gold":
                gift["gold"] = amount
            elif kind == "gem":
                gift["gem"] = amount
            normalized.append(gift)
        return normalized

    def preview_mail_campaign(
        self, *, campaign_id: str, targets: Mapping[str, Any],
        gifts: Sequence[Mapping[str, Any]], expires_days: int = 14,
    ) -> Dict[str, Any]:
        campaign_id = _identifier(campaign_id, "campaignId")
        target_ids, snapshot_hash = self._targets(targets)
        now, timestamp = self._timestamp()
        normalized = self._normalize_gifts(campaign_id, list(gifts), now, expires_days)
        deliveries = []
        issues = []
        for profile_id in target_ids:
            state = self.adapter.read_profile(profile_id)
            mail = state.get("mail", {}) if isinstance(state, Mapping) else {}
            pending = mail.get("pendingGifts", []) if isinstance(mail, Mapping) else []
            pending = [dict(row) for row in pending if isinstance(row, Mapping)]
            claimed = {str(value) for value in mail.get("claimedGiftIds", [])} if isinstance(mail, Mapping) else set()
            by_id = {str(row.get("giftId") or ""): row for row in pending}
            occupied = {
                int(row.get("seq")) for row in pending
                if isinstance(row.get("seq"), int) and 0 < row.get("seq") <= GIFT_NATIVE_KEY_MAX
            }
            planned = []
            for gift in normalized:
                candidate = _copy(gift)
                existing = by_id.get(candidate["giftId"])
                if existing is not None:
                    comparable = dict(existing)
                    expected = dict(candidate)
                    for field in ("createdAt", "expiresAt", "expiresAtUnix", "seq"):
                        comparable.pop(field, None)
                        expected.pop(field, None)
                    if comparable != expected:
                        issues.append({"code": "GIFT_ID_CONFLICT", "profileId": profile_id, "giftId": candidate["giftId"]})
                        continue
                    candidate = existing
                elif candidate["giftId"] in claimed:
                    issues.append({"code": "GIFT_ALREADY_CLAIMED", "profileId": profile_id, "giftId": candidate["giftId"]})
                    continue
                else:
                    candidate["seq"] = _native_gift_seq(candidate["giftId"], occupied)
                    occupied.add(candidate["seq"])
                planned.append(candidate)
            deliveries.append({
                "profileId": profile_id,
                "expectedMailHash": _mail_fingerprint(state),
                "gifts": planned,
            })
        logical_gifts = []
        for gift in normalized:
            stable = dict(gift)
            for field in ("createdAt", "expiresAt", "expiresAtUnix", "seq"):
                stable.pop(field, None)
            logical_gifts.append(stable)
        logical = {
            "campaignId": campaign_id,
            "targetSnapshot": target_ids,
            "targetSnapshotHash": snapshot_hash,
            "gifts": logical_gifts,
            "expiresDays": int(expires_days),
        }
        return _seal_plan("mail.campaign", {
            "ready": not issues,
            "issues": issues,
            "operationId": _operation_id("mail", campaign_id),
            "requestHash": _hash(logical),
            "campaignId": campaign_id,
            "createdAt": timestamp,
            "targetSnapshot": target_ids,
            "targetSnapshotHash": snapshot_hash,
            "deliveries": deliveries,
            "giftCountPerTarget": len(normalized),
        })

    def commit_mail_campaign(self, plan: Mapping[str, Any], *, actor: str) -> Dict[str, Any]:
        verified = _verify_plan(plan, "mail.campaign")
        payload = verified["payload"]
        if not payload.get("ready"):
            raise OperatorSafetyError("PREVIEW_BLOCKED", "mail preview contains blocking issues", {"issues": payload.get("issues", [])})
        operation_id = _identifier(payload.get("operationId"), "operationId")
        request_hash = str(payload.get("requestHash") or "")
        _now, timestamp = self._timestamp()
        applied, replayed = [], []
        try:
            for delivery in payload.get("deliveries", []):
                profile_id = _identifier(delivery.get("profileId"), "profileId")

                def mutate(state: Dict[str, Any], row: Mapping[str, Any] = delivery) -> Dict[str, Any]:
                    def apply() -> Mapping[str, Any]:
                        if _mail_fingerprint(state) != row.get("expectedMailHash"):
                            raise OperatorConflictError("STATE_CHANGED", "player mail changed after preview", {"profileId": profile_id})
                        mail = state.setdefault("mail", {})
                        pending = mail.setdefault("pendingGifts", [])
                        if not isinstance(pending, list):
                            raise OperatorSafetyError("MAIL_STATE_INVALID", "pending Giftbox state is invalid")
                        by_id = {str(value.get("giftId") or ""): value for value in pending if isinstance(value, Mapping)}
                        added = []
                        for gift in row.get("gifts", []):
                            gift_id = str(gift.get("giftId") or "")
                            existing = by_id.get(gift_id)
                            if existing is not None:
                                if dict(existing) != dict(gift):
                                    raise OperatorConflictError("GIFT_ID_CONFLICT", "Giftbox id already has different content")
                                continue
                            pending.append(_copy(gift))
                            by_id[gift_id] = pending[-1]
                            added.append(gift_id)
                        return {"profileId": profile_id, "giftIds": [gift["giftId"] for gift in row.get("gifts", [])], "added": added}

                    result, was_replay = _idempotent_mutation(state, operation_id, request_hash, apply, timestamp)
                    result["replayed"] = was_replay
                    return result

                result = self.adapter.mutate_profile(profile_id, mutate)
                (replayed if result.get("replayed") else applied).append(profile_id)
        except Exception as exc:
            self._audit(
                action="mail.campaign", operation_id=operation_id, request_hash=request_hash,
                actor=actor, outcome="partial", summary={"appliedCount": len(applied), "replayedCount": len(replayed), "errorType": type(exc).__name__},
                timestamp=timestamp,
            )
            raise OperatorPartialCommitError(
                "PARTIAL_COMMIT", "mail campaign stopped safely and may be retried",
                {"appliedCount": len(applied), "replayedCount": len(replayed), "cause": type(exc).__name__},
            ) from exc
        result = {
            "campaignId": payload.get("campaignId"),
            "targetCount": len(payload.get("targetSnapshot", [])),
            "appliedCount": len(applied),
            "replayedCount": len(replayed),
            "targetSnapshotHash": payload.get("targetSnapshotHash"),
        }
        self._audit(
            action="mail.campaign", operation_id=operation_id, request_hash=request_hash,
            actor=actor, outcome="replayed" if not applied else "committed",
            summary=result, timestamp=timestamp,
        )
        return result


    def _normalize_grants(self, grants: Sequence[Mapping[str, Any]]) -> Tuple[List[Dict[str, Any]], int, int]:
        if not isinstance(grants, list) or not grants:
            raise OperatorValidationError("INVALID_GRANTS", "grants must be a non-empty array")
        normalized = []
        card_count = item_count = 0
        for index, raw in enumerate(grants):
            if not isinstance(raw, Mapping):
                raise OperatorValidationError("INVALID_GRANT", "grant row must be an object")
            kind = str(raw.get("kind") or "").strip().lower()
            amount = _positive_int(raw.get("amount", 1), "grants[%s].amount" % index, MAX_GRANT_INSTANCES)
            if kind == "card":
                master_id = _positive_int(raw.get("cardId"), "grants[%s].cardId" % index)
                if not self.adapter.validate_card(master_id):
                    raise OperatorValidationError("INVALID_CARD", "card is not safe and master-backed", {"cardId": master_id})
                card_count += amount
                normalized.append({"kind": kind, "cardId": master_id, "amount": amount})
            elif kind == "item":
                master_id = _positive_int(raw.get("itemId"), "grants[%s].itemId" % index)
                if not self.adapter.validate_item(master_id):
                    raise OperatorValidationError("INVALID_ITEM", "item is not master-backed", {"itemId": master_id})
                item_count += amount
                normalized.append({"kind": kind, "itemId": master_id, "amount": amount})
            else:
                raise OperatorValidationError("INVALID_GRANT", "direct grants support only card and item instances")
        if card_count + item_count > MAX_GRANT_INSTANCES:
            raise OperatorValidationError("TOO_MANY_GRANTS", "one operation may add at most %s instances" % MAX_GRANT_INSTANCES)
        return normalized, card_count, item_count

    def preview_grant(
        self, *, operation_key: str, targets: Mapping[str, Any], grants: Sequence[Mapping[str, Any]],
    ) -> Dict[str, Any]:
        operation_key = _identifier(operation_key, "operationKey")
        target_ids, snapshot_hash = self._targets(targets)
        normalized, card_count, item_count = self._normalize_grants(list(grants))
        issues = []
        target_plans = []
        for profile_id in target_ids:
            state = self.adapter.read_profile(profile_id)
            try:
                self.adapter.ensure_capacity(state, card_count=card_count, item_count=item_count)
            except Exception as exc:
                issues.append({"code": "CAPACITY", "profileId": profile_id, "message": str(exc)[:160]})
            target_plans.append({"profileId": profile_id, "expectedInventoryHash": _inventory_fingerprint(self.adapter, state)})
        logical = {"operationKey": operation_key, "targetSnapshot": target_ids, "grants": normalized}
        return _seal_plan("inventory.grant", {
            "ready": not issues,
            "issues": issues,
            "operationId": _operation_id("grant", operation_key),
            "requestHash": _hash(logical),
            "targetSnapshot": target_ids,
            "targetSnapshotHash": snapshot_hash,
            "grants": normalized,
            "cardCountPerTarget": card_count,
            "itemCountPerTarget": item_count,
            "targets": target_plans,
        })

    def commit_grant(self, plan: Mapping[str, Any], *, actor: str) -> Dict[str, Any]:
        verified = _verify_plan(plan, "inventory.grant")
        payload = verified["payload"]
        if not payload.get("ready"):
            raise OperatorSafetyError("PREVIEW_BLOCKED", "grant preview contains blocking issues", {"issues": payload.get("issues", [])})
        operation_id = _identifier(payload.get("operationId"), "operationId")
        request_hash = str(payload.get("requestHash") or "")
        _now, timestamp = self._timestamp()
        applied, replayed = [], []
        try:
            for target in payload.get("targets", []):
                profile_id = _identifier(target.get("profileId"), "profileId")

                def mutate(state: Dict[str, Any], expected: Mapping[str, Any] = target) -> Dict[str, Any]:
                    def apply() -> Mapping[str, Any]:
                        if _inventory_fingerprint(self.adapter, state) != expected.get("expectedInventoryHash"):
                            raise OperatorConflictError("STATE_CHANGED", "player inventory changed after preview", {"profileId": profile_id})
                        self.adapter.ensure_capacity(
                            state,
                            card_count=int(payload.get("cardCountPerTarget", 0)),
                            item_count=int(payload.get("itemCountPerTarget", 0)),
                        )
                        inventory = state.setdefault("inventory", {})
                        cards = inventory.setdefault("cards", [])
                        items = inventory.setdefault("items", [])
                        card_keys, item_keys = [], []
                        serial = 0
                        for grant in payload.get("grants", []):
                            for _index in range(int(grant.get("amount", 0))):
                                serial += 1
                                if grant.get("kind") == "card":
                                    row = self.adapter.make_card(state, int(grant["cardId"]))
                                    row["operatorGrantId"] = operation_id
                                    row["operatorGrantIndex"] = serial
                                    cards.append(row)
                                    card_keys.append(_row_card_key(row))
                                else:
                                    row = self.adapter.make_item(state, int(grant["itemId"]))
                                    row["operatorGrantId"] = operation_id
                                    row["operatorGrantIndex"] = serial
                                    items.append(row)
                                    item_keys.append(_row_item_key(row))
                        return {"profileId": profile_id, "cardKeys": card_keys, "itemKeys": item_keys}

                    result, was_replay = _idempotent_mutation(state, operation_id, request_hash, apply, timestamp)
                    result["replayed"] = was_replay
                    return result

                result = self.adapter.mutate_profile(profile_id, mutate)
                (replayed if result.get("replayed") else applied).append(profile_id)
        except Exception as exc:
            self._audit(
                action="inventory.grant", operation_id=operation_id, request_hash=request_hash,
                actor=actor, outcome="partial", summary={"appliedCount": len(applied), "replayedCount": len(replayed), "errorType": type(exc).__name__},
                timestamp=timestamp,
            )
            raise OperatorPartialCommitError(
                "PARTIAL_COMMIT", "grant operation stopped safely and may be retried",
                {"appliedCount": len(applied), "replayedCount": len(replayed), "cause": type(exc).__name__},
            ) from exc
        result = {
            "targetCount": len(payload.get("targetSnapshot", [])),
            "appliedCount": len(applied),
            "replayedCount": len(replayed),
            "cardCountPerTarget": payload.get("cardCountPerTarget"),
            "itemCountPerTarget": payload.get("itemCountPerTarget"),
            "targetSnapshotHash": payload.get("targetSnapshotHash"),
        }
        self._audit(
            action="inventory.grant", operation_id=operation_id, request_hash=request_hash,
            actor=actor, outcome="replayed" if not applied else "committed", summary=result,
            timestamp=timestamp,
        )
        return result

    def preview_remove(
        self, *, operation_key: str, profile_id: str,
        card_keys: Optional[Sequence[str]] = None,
        item_keys: Optional[Sequence[str]] = None,
        restore_equipment: bool = False,
    ) -> Dict[str, Any]:
        operation_key = _identifier(operation_key, "operationKey")
        profile_id = _identifier(profile_id, "profileId")
        available = {_identifier(str(value), "profileId") for value in self.adapter.list_profile_ids()}
        if profile_id not in available:
            raise OperatorValidationError("UNKNOWN_PROFILE", "profile identifier does not exist")
        cards_requested = [_identifier(value, "cardKey") for value in list(card_keys or [])]
        items_requested = [_identifier(value, "itemKey") for value in list(item_keys or [])]
        if len(set(cards_requested)) != len(cards_requested) or len(set(items_requested)) != len(items_requested):
            raise OperatorValidationError("DUPLICATE_INSTANCE", "removal keys must be distinct")
        if not cards_requested and not items_requested:
            raise OperatorValidationError("EMPTY_REMOVAL", "at least one exact instance key is required")
        if type(restore_equipment) is not bool:
            raise OperatorValidationError("INVALID_OPTION", "restoreEquipment must be a boolean")
        state = self.adapter.read_profile(profile_id)
        visible = [card for card in self.adapter.visible_cards(state) if isinstance(card, Mapping)]
        cards_by_key = {_row_card_key(card): card for card in visible if _row_card_key(card)}
        inventory = state.get("inventory", {}) if isinstance(state, Mapping) else {}
        raw_cards = [card for card in inventory.get("cards", []) if isinstance(card, Mapping)] if isinstance(inventory, Mapping) else []
        raw_items = [item for item in inventory.get("items", []) if isinstance(item, Mapping)] if isinstance(inventory, Mapping) else []
        issues = []
        card_rows = []
        equipment_to_restore = []
        for key in cards_requested:
            card = cards_by_key.get(key)
            if card is None:
                issues.append({"code": "CARD_NOT_FOUND", "key": key})
                continue
            raw_count = sum(1 for row in raw_cards if _row_card_key(row) == key)
            if raw_count > 1:
                issues.append({"code": "AMBIGUOUS_CARD_KEY", "key": key, "rawCount": raw_count})
            if bool(card.get("lock")):
                issues.append({"code": "CARD_LOCKED", "key": key})
            if bool(card.get("trade") or card.get("federationTradeLock")):
                issues.append({"code": "CARD_TRADE_RESERVED", "key": key})
            equipped = _equipped_items(card)
            if equipped and not restore_equipment:
                issues.append({"code": "CARD_HAS_EQUIPMENT", "key": key, "equipmentCount": len(equipped)})
            equipment_to_restore.extend(equipped)
            card_rows.append({"key": key, "cardId": _row_card_id(card), "equipment": equipped})
        minimum_cards = int(getattr(self.adapter, "minimum_card_count", lambda: 4)())
        if len(visible) - len(card_rows) < minimum_cards:
            issues.append({"code": "MINIMUM_CARDS", "minimum": minimum_cards, "remaining": len(visible) - len(card_rows)})
        if restore_equipment and equipment_to_restore:
            try:
                self.adapter.ensure_capacity(state, item_count=len(equipment_to_restore))
            except Exception as exc:
                issues.append({"code": "EQUIPMENT_CAPACITY", "message": str(exc)[:160]})
        equipped_by_key = {
            item["key"]: card_key
            for card_key, card in cards_by_key.items()
            for item in _equipped_items(card)
        }
        item_rows = []
        for key in items_requested:
            matches = [row for row in raw_items if _row_item_key(row) == key]
            if len(matches) > 1:
                issues.append({"code": "AMBIGUOUS_ITEM_KEY", "key": key, "rawCount": len(matches)})
            elif not matches:
                if key in equipped_by_key:
                    issues.append({"code": "ITEM_EQUIPPED", "key": key, "cardKey": equipped_by_key[key]})
                else:
                    issues.append({"code": "ITEM_NOT_FOUND", "key": key})
            else:
                row = matches[0]
                if str(row.get("cardKey") or ""):
                    issues.append({"code": "ITEM_EQUIPPED", "key": key, "cardKey": str(row.get("cardKey"))})
                item_rows.append({"key": key, "itemId": _row_item_id(row)})
        restored_keys = {row["key"] for row in equipment_to_restore}
        overlap = sorted(restored_keys.intersection(items_requested))
        if overlap:
            issues.append({"code": "REMOVAL_RESTORE_OVERLAP", "keys": overlap})
        logical = {
            "operationKey": operation_key,
            "profileId": profile_id,
            "cardKeys": cards_requested,
            "itemKeys": items_requested,
            "restoreEquipment": restore_equipment,
        }
        return _seal_plan("inventory.remove", {
            "ready": not issues,
            "issues": issues,
            "operationId": _operation_id("remove", operation_key),
            "requestHash": _hash(logical),
            "profileId": profile_id,
            "expectedInventoryHash": _inventory_fingerprint(self.adapter, state),
            "cardKeys": cards_requested,
            "itemKeys": items_requested,
            "cards": card_rows,
            "items": item_rows,
            "restoreEquipment": restore_equipment,
            "restoredEquipmentCount": len(equipment_to_restore),
            "minimumCards": minimum_cards,
        })

    def commit_remove(self, plan: Mapping[str, Any], *, actor: str) -> Dict[str, Any]:
        verified = _verify_plan(plan, "inventory.remove")
        payload = verified["payload"]
        if not payload.get("ready"):
            raise OperatorSafetyError("PREVIEW_BLOCKED", "removal preview contains blocking issues", {"issues": payload.get("issues", [])})
        operation_id = _identifier(payload.get("operationId"), "operationId")
        request_hash = str(payload.get("requestHash") or "")
        profile_id = _identifier(payload.get("profileId"), "profileId")
        _now, timestamp = self._timestamp()

        def mutate(state: Dict[str, Any]) -> Dict[str, Any]:
            def apply() -> Mapping[str, Any]:
                if _inventory_fingerprint(self.adapter, state) != payload.get("expectedInventoryHash"):
                    raise OperatorConflictError("STATE_CHANGED", "player inventory changed after preview", {"profileId": profile_id})
                visible = [card for card in self.adapter.visible_cards(state) if isinstance(card, Mapping)]
                if len(visible) - len(payload.get("cardKeys", [])) < int(payload.get("minimumCards", 4)):
                    raise OperatorSafetyError("MINIMUM_CARDS", "removal would violate the minimum-card invariant")
                if payload.get("restoredEquipmentCount"):
                    self.adapter.ensure_capacity(state, item_count=int(payload["restoredEquipmentCount"]))
                removed_cards = self.adapter.remove_cards(
                    state, list(payload.get("cardKeys", [])), bool(payload.get("restoreEquipment"))
                ) if payload.get("cardKeys") else []
                removed_items = self.adapter.remove_items(
                    state, list(payload.get("itemKeys", []))
                ) if payload.get("itemKeys") else []
                if len(removed_cards) != len(payload.get("cardKeys", [])) or len(removed_items) != len(payload.get("itemKeys", [])):
                    raise OperatorSafetyError("INCOMPLETE_REMOVAL", "exact-instance removal was incomplete")
                return {
                    "profileId": profile_id,
                    "removedCardKeys": list(removed_cards),
                    "removedItemKeys": list(removed_items),
                    "restoredEquipmentCount": int(payload.get("restoredEquipmentCount", 0)),
                }

            result, replayed = _idempotent_mutation(state, operation_id, request_hash, apply, timestamp)
            result["replayed"] = replayed
            return result

        result = self.adapter.mutate_profile(profile_id, mutate)
        self._audit(
            action="inventory.remove", operation_id=operation_id, request_hash=request_hash,
            actor=actor, outcome="replayed" if result.get("replayed") else "committed",
            summary={
                "profileId": profile_id,
                "cardCount": len(result.get("removedCardKeys", [])),
                "itemCount": len(result.get("removedItemKeys", [])),
                "restoredEquipmentCount": result.get("restoredEquipmentCount", 0),
            },
            timestamp=timestamp,
        )
        return result


_CONFIGURED_OPS: Optional[OperatorAdminOps] = None
_CONFIGURED_OPS_LOCK = threading.RLock()


def configure_operator_admin(adapter: Any, *, clock: Optional[Callable[[], float]] = None) -> OperatorAdminOps:
    """Install the authenticated in-process adapter used by gateway wrappers.

    Importing this module has no side effects. ``server.py`` should configure
    the adapter once during process startup, after its state stores and locks
    are ready. Reconfiguration is explicit so focused tests stay isolated.
    """
    global _CONFIGURED_OPS
    service = OperatorAdminOps(adapter, clock=clock)
    with _CONFIGURED_OPS_LOCK:
        _CONFIGURED_OPS = service
    return service


def _configured_ops() -> OperatorAdminOps:
    with _CONFIGURED_OPS_LOCK:
        if _CONFIGURED_OPS is None:
            raise OperatorSafetyError("OPERATOR_NOT_CONFIGURED", "operator administration is not configured")
        return _CONFIGURED_OPS


def _has_sensitive_key(value: Any) -> bool:
    if isinstance(value, Mapping):
        return any(
            _SENSITIVE_KEY_RE.search(str(key)) or _has_sensitive_key(nested)
            for key, nested in value.items()
        )
    if isinstance(value, (list, tuple)):
        return any(_has_sensitive_key(row) for row in value)
    return False


def _request_object(body: Any) -> Dict[str, Any]:
    if isinstance(body, Mapping):
        value = dict(body)
        if len(_canonical_json(value)) > 256 * 1024:
            raise OperatorValidationError("REQUEST_TOO_LARGE", "operator request exceeds 256 KiB")
    else:
        if isinstance(body, bytes):
            raw = body
        elif isinstance(body, str):
            raw = body.encode("utf-8")
        else:
            raise OperatorValidationError("INVALID_REQUEST", "operator request body must be JSON or an object")
        if len(raw) > 256 * 1024:
            raise OperatorValidationError("REQUEST_TOO_LARGE", "operator request exceeds 256 KiB")
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeError, ValueError) as exc:
            raise OperatorValidationError("INVALID_REQUEST", "operator request is not UTF-8 JSON") from exc
        if not isinstance(value, dict):
            raise OperatorValidationError("INVALID_REQUEST", "operator request root must be an object")
    if _has_sensitive_key(value):
        raise OperatorValidationError("SENSITIVE_FIELD", "credentials are not accepted by operator actions")
    return value


def validate_operator_request_body(body: Any) -> Dict[str, Any]:
    """Public bounded, credential-key rejecting request normalizer."""
    return _request_object(body)


def _strict_fields(value: Mapping[str, Any], allowed: Iterable[str]) -> None:
    permitted = set(allowed)
    unknown = sorted(str(key) for key in value if key not in permitted)
    if unknown:
        raise OperatorValidationError("UNKNOWN_FIELD", "operator request contains unknown fields", {"fields": unknown[:20]})


def _request_action(value: Mapping[str, Any], method: Optional[str] = None) -> str:
    raw = value.get("action") or method or ""
    action = str(raw).strip().lower().replace("-", "_").replace(".", "_")
    if action in ("post", "put", "patch"):
        action = str(value.get("action") or "").strip().lower().replace("-", "_").replace(".", "_")
    return action


def operator_notice_request(method: str, body: Any) -> Dict[str, Any]:
    """Gateway for preview_publish, commit_publish, preview_revoke, and commit_revoke."""
    value = _request_object(body)
    action = _request_action(value, method)
    ops = _configured_ops()
    if action == "preview_publish":
        _strict_fields(value, ("action", "noticeId", "title", "message", "msgType", "badgeCount"))
        return ops.preview_notice_publish(
            notice_id=value.get("noticeId"), title=value.get("title"), message=value.get("message"),
            msg_type=value.get("msgType", 0), badge_count=value.get("badgeCount"),
        )
    if action == "commit_publish":
        _strict_fields(value, ("action", "plan", "actor"))
        return ops.commit_notice_publish(value.get("plan"), actor=value.get("actor"))
    if action == "preview_revoke":
        _strict_fields(value, ("action", "noticeId", "msgId"))
        return ops.preview_notice_revoke(notice_id=value.get("noticeId"), msg_id=value.get("msgId"))
    if action == "commit_revoke":
        _strict_fields(value, ("action", "plan", "actor"))
        return ops.commit_notice_revoke(value.get("plan"), actor=value.get("actor"))
    raise OperatorValidationError("UNKNOWN_ACTION", "unsupported Notice operator action")


def operator_mail_request(body: Any) -> Dict[str, Any]:
    """Gateway for preview and commit Giftbox campaigns."""
    value = _request_object(body)
    action = _request_action(value)
    ops = _configured_ops()
    if action == "preview":
        _strict_fields(value, ("action", "campaignId", "targets", "gifts", "expiresDays"))
        return ops.preview_mail_campaign(
            campaign_id=value.get("campaignId"), targets=value.get("targets"), gifts=value.get("gifts"),
            expires_days=value.get("expiresDays", 14),
        )
    if action == "commit":
        _strict_fields(value, ("action", "plan", "actor"))
        return ops.commit_mail_campaign(value.get("plan"), actor=value.get("actor"))
    raise OperatorValidationError("UNKNOWN_ACTION", "unsupported mail operator action")


def operator_inventory_request(body: Any) -> Dict[str, Any]:
    """Gateway for grant/remove preview and commit operations."""
    value = _request_object(body)
    action = _request_action(value)
    ops = _configured_ops()
    if action == "grant_preview":
        _strict_fields(value, ("action", "operationKey", "targets", "grants"))
        return ops.preview_grant(
            operation_key=value.get("operationKey"), targets=value.get("targets"), grants=value.get("grants"),
        )
    if action == "grant_commit":
        _strict_fields(value, ("action", "plan", "actor"))
        return ops.commit_grant(value.get("plan"), actor=value.get("actor"))
    if action == "remove_preview":
        _strict_fields(value, ("action", "operationKey", "profileId", "cardKeys", "itemKeys", "restoreEquipment"))
        return ops.preview_remove(
            operation_key=value.get("operationKey"), profile_id=value.get("profileId"),
            card_keys=value.get("cardKeys"), item_keys=value.get("itemKeys"),
            restore_equipment=value.get("restoreEquipment", False),
        )
    if action == "remove_commit":
        _strict_fields(value, ("action", "plan", "actor"))
        return ops.commit_remove(value.get("plan"), actor=value.get("actor"))
    raise OperatorValidationError("UNKNOWN_ACTION", "unsupported inventory operator action")


def operator_audit_rows(limit: int = 100) -> List[Dict[str, Any]]:
    """Return at most ``limit`` sanitized audit rows in append order."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
        raise OperatorValidationError("INVALID_LIMIT", "audit limit must be between 1 and 1000")
    adapter = _configured_ops().adapter
    reader = getattr(adapter, "audit_rows", None)
    if callable(reader):
        rows = reader(limit)
    else:
        sink = getattr(adapter, "audit", None)
        rows_method = getattr(sink, "rows", None)
        if not callable(rows_method):
            raise OperatorSafetyError("AUDIT_NOT_CONFIGURED", "operator audit reader is not configured")
        rows = rows_method(limit)
    if not isinstance(rows, list):
        raise OperatorSafetyError("AUDIT_STATE_INVALID", "operator audit reader returned an invalid result")
    return [sanitize_audit_value(row) for row in rows[-limit:] if isinstance(row, Mapping)]


__all__ = [
    "AppendOnlyJsonlAudit",
    "configure_operator_admin",
    "OperatorAdminError",
    "OperatorAdminOps",
    "OperatorConflictError",
    "OperatorPartialCommitError",
    "OperatorSafetyError",
    "OperatorValidationError",
    "operator_audit_rows",
    "operator_inventory_request",
    "operator_mail_request",
    "operator_notice_request",
    "validate_operator_request_body",
    "sanitize_audit_value",
]
