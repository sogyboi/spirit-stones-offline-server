"""In-process, opt-in player inspection primitives for an operator dashboard.

This module deliberately owns no routes, listeners, background threads, or
global service instance.  Importing it is inert.  ``server.py`` may construct
``OperatorPlayerOps`` with its existing locks and persistence callbacks when
the private operator transport is ready.

The selected-player export is evidence only.  It binds sanitized summaries to
the exact social-profile and progression generations observed while building
the manifest, but shared social, guild, and Trade state are not captured as one
transaction.  It is therefore explicitly not a partial-restore artifact.
"""

from __future__ import annotations

import calendar
import copy
import hashlib
import json
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterable

try:
    from .safe_json_store import SafeJsonStore
except ImportError:  # ``server.py`` is also loaded directly from its directory.
    from safe_json_store import SafeJsonStore


ACTIVITY_SCHEMA_VERSION = 1
DEFAULT_PRESENCE_TTL_SECONDS = 300
DEFAULT_STALE_AFTER_SECONDS = 30 * 24 * 60 * 60
MAX_SEARCH_LIMIT = 200
MAX_QUERY_LENGTH = 128
MAX_PROFILE_ID_LENGTH = 128
PROFILE_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

EXPORT_KIND = "spirit-stones-selected-player-export-manifest"
EXPORT_SCHEMA_VERSION = 1
EXPORT_RESTORE_WARNING = (
    "Evidence export only. Shared social, guild, and Trade state are not an "
    "atomic per-player snapshot; partial restore is unsupported."
)

SENSITIVE_PROFILE_KEYS = frozenset({
    "accountKeyHash",
    "loginKey",
    "pushToken",
    "pushUuid",
})
ACCOUNT_SUMMARY_FIELDS = (
    "level",
    "exp",
    "nextExp",
    "gold",
    "gem",
    "stamina",
    "maxStamina",
    "heart",
    "maxHeart",
    "friendPoint",
    "battleGauge",
    "maxBattleGauge",
    "hellGauge",
    "maxHellGauge",
    "battlePoint",
    "battleWin",
    "battleLose",
    "guildId",
    "guildName",
)


def _canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _sha256_json(value: Any) -> str:
    return hashlib.sha256(_canonical_json_bytes(value)).hexdigest()


def _utc_text(epoch: float | int | None = None) -> str:
    value = time.time() if epoch is None else float(epoch)
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(value))


def _parse_utc_text(value: Any) -> int | None:
    if not isinstance(value, str) or len(value) != 20 or not value.endswith("Z"):
        return None
    try:
        parsed = time.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None
    if time.strftime("%Y-%m-%dT%H:%M:%SZ", parsed) != value:
        return None
    return calendar.timegm(parsed)


def _bounded_text(value: Any, limit: int) -> str:
    return "".join(
        character for character in str(value or "").strip()
        if ord(character) >= 32 and ord(character) != 127
    )[:limit]


def _profile_id(value: Any) -> str:
    profile_id = str(value or "").strip()
    if not PROFILE_ID_PATTERN.fullmatch(profile_id):
        raise ValueError("profileId must use 1-128 letters, digits, dot, dash, or underscore")
    return profile_id


def _nonnegative_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return default


def initialize_new_profile_activity(profile: dict, *, created_epoch: float | int | None = None) -> bool:
    """Mark a newly allocated profile with complete, known activity history.

    Call this on the new profile row before the surrounding social-state write.
    Existing metadata is never overwritten, making allocation retries harmless.
    """
    if not isinstance(profile, dict):
        raise TypeError("profile must be an object")
    if _nonnegative_int(profile.get("operatorActivitySchemaVersion"), 0) >= ACTIVITY_SCHEMA_VERSION:
        return False
    profile.update({
        "operatorActivitySchemaVersion": ACTIVITY_SCHEMA_VERSION,
        "createdAt": _utc_text(created_epoch),
        "lastLoginAt": "",
        "loginCount": 0,
        "loginHistoryComplete": True,
    })
    return True


def migrate_profile_activity(profile: dict) -> bool:
    """Normalize activity fields without inventing history for legacy rows.

    The old ``loginTime`` value is intentionally ignored: historical profiles
    often contain a fixed 2026-01-01 placeholder.  A migrated legacy zero is a
    lower bound, not proof that the player never logged in.
    """
    if not isinstance(profile, dict):
        raise TypeError("profile must be an object")
    before = copy.deepcopy({
        key: profile.get(key)
        for key in (
            "operatorActivitySchemaVersion", "createdAt", "lastLoginAt",
            "loginCount", "loginHistoryComplete",
        )
    })
    legacy = _nonnegative_int(profile.get("operatorActivitySchemaVersion"), 0) < ACTIVITY_SCHEMA_VERSION
    created_at = profile.get("createdAt")
    last_login_at = profile.get("lastLoginAt")
    created_valid = _parse_utc_text(created_at) is not None
    login_valid = not last_login_at or _parse_utc_text(last_login_at) is not None
    profile["operatorActivitySchemaVersion"] = ACTIVITY_SCHEMA_VERSION
    profile["createdAt"] = str(created_at) if created_valid else ""
    profile["lastLoginAt"] = str(last_login_at) if last_login_at and login_valid else ""
    profile["loginCount"] = _nonnegative_int(profile.get("loginCount"), 0)
    if legacy or not created_valid:
        profile["loginHistoryComplete"] = False
    else:
        profile["loginHistoryComplete"] = bool(profile.get("loginHistoryComplete", False))
    after = {
        key: profile.get(key)
        for key in before
    }
    return before != after


def record_profile_login_activity(profile: dict, *, login_epoch: float | int | None = None) -> bool:
    """Persist one authenticated account_login observation on a profile row."""
    migrate_profile_activity(profile)
    profile["lastLoginAt"] = _utc_text(login_epoch)
    profile["loginCount"] = _nonnegative_int(profile.get("loginCount"), 0) + 1
    return True


def protected_profile_reason(profile_id: str, profile: dict,
                             *, extra_protected_ids: Iterable[str] = ()) -> str:
    if profile_id in {str(value) for value in extra_protected_ids}:
        return "operator_protected"
    if profile_id in ("main", "alt"):
        return "built_in_profile"
    if bool(profile.get("withdrawn", False)):
        return "withdrawn_profile"
    for key in ("seededProfile", "protectedProfile", "admin", "isAdmin", "operator"):
        if bool(profile.get(key, False)):
            return key
    return ""


def classify_stale_profile(profile_id: str, profile: dict, *, now_epoch: float | int,
                           stale_after_seconds: int = DEFAULT_STALE_AFTER_SECONDS,
                           recently_active: bool = False,
                           extra_protected_ids: Iterable[str] = ()) -> dict:
    """Classify a never-login cleanup candidate without guessing legacy history."""
    reason = protected_profile_reason(
        profile_id, profile, extra_protected_ids=extra_protected_ids)
    if reason:
        return {"classification": "protected", "reason": reason, "staleCandidate": False}
    if recently_active:
        return {
            "classification": "not_stale",
            "reason": "recent_authenticated_activity",
            "staleCandidate": False,
        }
    login_count = _nonnegative_int(profile.get("loginCount"), 0)
    if login_count > 0:
        return {"classification": "not_stale", "reason": "logged_in", "staleCandidate": False}
    created_epoch = _parse_utc_text(profile.get("createdAt"))
    if (not bool(profile.get("loginHistoryComplete", False))
            or created_epoch is None
            or _nonnegative_int(profile.get("operatorActivitySchemaVersion"), 0)
            < ACTIVITY_SCHEMA_VERSION):
        return {
            "classification": "unknown",
            "reason": "legacy_or_incomplete_activity_history",
            "staleCandidate": False,
        }
    age_seconds = max(0, int(float(now_epoch) - created_epoch))
    if age_seconds < max(1, int(stale_after_seconds)):
        return {
            "classification": "not_stale",
            "reason": "retention_window",
            "staleCandidate": False,
            "ageSeconds": age_seconds,
        }
    return {
        "classification": "eligible",
        "reason": "complete_history_zero_logins_past_retention",
        "staleCandidate": True,
        "ageSeconds": age_seconds,
    }


class RecentAuthenticatedPresence:
    """Process-local recent-activity projection; never consults activePlayer."""

    def __init__(self, ttl_seconds: int = DEFAULT_PRESENCE_TTL_SECONDS,
                 *, clock: Callable[[], float] = time.time):
        self.ttl_seconds = max(15, min(3600, int(ttl_seconds)))
        self._clock = clock
        self._lock = threading.Lock()
        self._last_seen: dict[str, float] = {}

    def mark(self, profile_id: str, *, at_epoch: float | int | None = None) -> dict:
        profile_id = _profile_id(profile_id)
        observed = float(self._clock() if at_epoch is None else at_epoch)
        with self._lock:
            self._last_seen[profile_id] = observed
        return self.get(profile_id, now_epoch=observed)

    def _prune_unlocked(self, now_epoch: float) -> None:
        oldest = now_epoch - self.ttl_seconds
        expired = [profile_id for profile_id, seen in self._last_seen.items() if seen < oldest]
        for profile_id in expired:
            self._last_seen.pop(profile_id, None)

    def get(self, profile_id: str, *, now_epoch: float | int | None = None) -> dict:
        profile_id = _profile_id(profile_id)
        observed = float(self._clock() if now_epoch is None else now_epoch)
        with self._lock:
            self._prune_unlocked(observed)
            last_seen = self._last_seen.get(profile_id)
        return {
            "recentlyActive": last_seen is not None,
            "lastActivityAt": _utc_text(last_seen) if last_seen is not None else "",
            "expiresAfterSeconds": self.ttl_seconds,
            "basis": "recent_authenticated_request",
        }

    def snapshot(self, *, now_epoch: float | int | None = None) -> dict[str, dict]:
        observed = float(self._clock() if now_epoch is None else now_epoch)
        with self._lock:
            self._prune_unlocked(observed)
            rows = dict(self._last_seen)
        return {
            profile_id: {
                "recentlyActive": True,
                "lastActivityAt": _utc_text(last_seen),
                "expiresAfterSeconds": self.ttl_seconds,
                "basis": "recent_authenticated_request",
            }
            for profile_id, last_seen in rows.items()
        }


def _inventory_summary(progress: dict | None) -> dict:
    inventory = progress.get("inventory", {}) if isinstance(progress, dict) else {}
    cards = inventory.get("cards", []) if isinstance(inventory, dict) else []
    items = inventory.get("items", []) if isinstance(inventory, dict) else []
    stones = inventory.get("stones", []) if isinstance(inventory, dict) else []
    return {
        "storedCardRows": len([row for row in cards if isinstance(row, dict)]),
        "storedItemRows": len([row for row in items if isinstance(row, dict)]),
        "storedStoneRows": len([row for row in stones if isinstance(row, dict)]),
        "removedCardKeyCount": len([
            key for key in inventory.get("removedCardKeys", []) if key
        ]) if isinstance(inventory, dict) else 0,
    }


def _mail_summary(progress: dict | None) -> dict:
    mail = progress.get("mail", {}) if isinstance(progress, dict) else {}
    pending = mail.get("pendingGifts", []) if isinstance(mail, dict) else []
    claimed = mail.get("claimedGiftIds", []) if isinstance(mail, dict) else []
    return {
        "pendingGiftRows": len([row for row in pending if isinstance(row, dict)]),
        "claimedGiftIdCount": len([value for value in claimed if value]),
    }


def _account_summary(progress: dict | None) -> dict:
    account = progress.get("account", {}) if isinstance(progress, dict) else {}
    if not isinstance(account, dict):
        return {}
    return {
        key: copy.deepcopy(account[key])
        for key in ACCOUNT_SUMMARY_FIELDS
        if key in account and isinstance(account[key], (str, int, float, bool))
    }


def _profile_revision(profile: dict, progress: dict | None) -> str:
    return _sha256_json({
        "socialProfileSha256": _sha256_json(profile),
        "progressionSha256": _sha256_json(progress) if progress is not None else "",
    })


def sanitized_player_summary(profile_id: str, profile: dict, progress: dict | None, *,
                             presence: dict, now_epoch: float | int,
                             stale_after_seconds: int = DEFAULT_STALE_AFTER_SECONDS,
                             extra_protected_ids: Iterable[str] = ()) -> dict:
    """Return an explicit allowlist projection; sensitive values never pass through."""
    profile_id = _profile_id(profile_id)
    safe_profile = dict(profile) if isinstance(profile, dict) else {}
    if any(key in SENSITIVE_PROFILE_KEYS for key in safe_profile):
        # The allowlist below is authoritative; this branch documents that the
        # source commonly contains credentials and they were intentionally not
        # copied into the result.
        pass
    login_count = _nonnegative_int(safe_profile.get("loginCount"), 0)
    history_complete = bool(safe_profile.get("loginHistoryComplete", False))
    stale = classify_stale_profile(
        profile_id,
        safe_profile,
        now_epoch=now_epoch,
        stale_after_seconds=stale_after_seconds,
        recently_active=bool(presence.get("recentlyActive", False)),
        extra_protected_ids=extra_protected_ids,
    )
    return {
        "profileId": profile_id,
        "nick": _bounded_text(safe_profile.get("nick"), 80),
        "frCode": _bounded_text(safe_profile.get("frCode"), 80),
        "profileClass": _bounded_text(safe_profile.get("profileClass"), 32),
        "rankingEligible": bool(safe_profile.get("rankingEligible", False)),
        "withdrawn": bool(safe_profile.get("withdrawn", False)),
        "createdAt": str(safe_profile.get("createdAt") or "")
        if _parse_utc_text(safe_profile.get("createdAt")) is not None else "",
        "lastLoginAt": str(safe_profile.get("lastLoginAt") or "")
        if _parse_utc_text(safe_profile.get("lastLoginAt")) is not None else "",
        "loginCount": login_count,
        "loginCountComplete": history_complete,
        "legacyActivityUnknown": not history_complete,
        "presence": copy.deepcopy(presence),
        "stale": stale,
        "account": _account_summary(progress),
        "inventory": _inventory_summary(progress),
        "mail": _mail_summary(progress),
        "progressionPresent": progress is not None,
        "profileRevision": _profile_revision(safe_profile, progress),
    }


def _validate_social_state(value: Any) -> bool:
    if not isinstance(value, dict) or not isinstance(value.get("profiles"), dict):
        raise ValueError("social state requires a profiles object")
    return True


class OperatorPlayerOps:
    """Dependency-injected player operations for the live server process.

    Callers must supply the same lock objects and unlocked persistence helpers
    used by ``server.py``.  This keeps metadata writes in the server process and
    prevents a dashboard process from racing its process-local locks.
    """

    def __init__(self, *, social_lock: Any,
                 load_social_state_unlocked: Callable[[], dict],
                 save_social_state_unlocked: Callable[[dict], Any],
                 progression_lock: Any,
                 load_progress_state_unlocked: Callable[[str], dict],
                 progression_path_for_profile: Callable[[str], str | os.PathLike[str]] | None = None,
                 presence_ttl_seconds: int = DEFAULT_PRESENCE_TTL_SECONDS,
                 stale_after_seconds: int = DEFAULT_STALE_AFTER_SECONDS,
                 clock: Callable[[], float] = time.time,
                 extra_protected_ids: Iterable[str] = ()):
        for name, value in (
            ("social_lock", social_lock),
            ("progression_lock", progression_lock),
        ):
            if not hasattr(value, "__enter__") or not hasattr(value, "__exit__"):
                raise TypeError(f"{name} must be a context-manager lock")
        for name, value in (
            ("load_social_state_unlocked", load_social_state_unlocked),
            ("save_social_state_unlocked", save_social_state_unlocked),
            ("load_progress_state_unlocked", load_progress_state_unlocked),
        ):
            if not callable(value):
                raise TypeError(f"{name} must be callable")
        self._social_lock = social_lock
        self._load_social_state_unlocked = load_social_state_unlocked
        self._save_social_state_unlocked = save_social_state_unlocked
        self._progression_lock = progression_lock
        self._load_progress_state_unlocked = load_progress_state_unlocked
        self._progression_path_for_profile = progression_path_for_profile
        self._clock = clock
        self._stale_after_seconds = max(1, int(stale_after_seconds))
        self._extra_protected_ids = frozenset(str(value) for value in extra_protected_ids)
        self.presence = RecentAuthenticatedPresence(
            presence_ttl_seconds, clock=clock)

    def mark_authenticated_activity(self, profile_id: str, *, at_epoch: float | int | None = None) -> dict:
        """Mark activity only after the caller has authenticated the request."""
        return self.presence.mark(profile_id, at_epoch=at_epoch)

    def migrate_activity_metadata(self) -> dict:
        """Persist unknown-safe metadata on existing profiles when explicitly called."""
        migrated = []
        with self._social_lock:
            state = self._load_social_state_unlocked()
            profiles = state.get("profiles", {})
            if not isinstance(profiles, dict):
                raise ValueError("social state requires a profiles object")
            for profile_id, profile in profiles.items():
                if isinstance(profile, dict) and migrate_profile_activity(profile):
                    migrated.append(str(profile_id))
            if migrated:
                self._save_social_state_unlocked(state)
        return {"migratedProfileIds": sorted(migrated), "count": len(migrated)}

    def record_profile_created(self, profile_id: str, *, created_epoch: float | int | None = None) -> dict:
        """Persist complete activity metadata for an already-created profile row."""
        profile_id = _profile_id(profile_id)
        with self._social_lock:
            state = self._load_social_state_unlocked()
            profile = state.get("profiles", {}).get(profile_id)
            if not isinstance(profile, dict):
                raise KeyError(f"unknown profileId: {profile_id}")
            changed = initialize_new_profile_activity(profile, created_epoch=created_epoch)
            if changed:
                self._save_social_state_unlocked(state)
        return {"profileId": profile_id, "created": changed}

    def record_profile_login(self, profile_id: str, *, login_epoch: float | int | None = None) -> dict:
        """Persist an authenticated account_login event and mark recent presence."""
        profile_id = _profile_id(profile_id)
        observed = float(self._clock() if login_epoch is None else login_epoch)
        with self._social_lock:
            state = self._load_social_state_unlocked()
            profile = state.get("profiles", {}).get(profile_id)
            if not isinstance(profile, dict):
                raise KeyError(f"unknown profileId: {profile_id}")
            record_profile_login_activity(profile, login_epoch=observed)
            self._save_social_state_unlocked(state)
            result = {
                "profileId": profile_id,
                "lastLoginAt": profile["lastLoginAt"],
                "loginCount": profile["loginCount"],
                "loginCountComplete": bool(profile["loginHistoryComplete"]),
            }
        self.presence.mark(profile_id, at_epoch=observed)
        return result

    def _social_profiles_snapshot(self) -> dict[str, dict]:
        with self._social_lock:
            state = self._load_social_state_unlocked()
            profiles = state.get("profiles", {})
            if not isinstance(profiles, dict):
                raise ValueError("social state requires a profiles object")
            return {
                str(profile_id): copy.deepcopy(profile)
                for profile_id, profile in profiles.items()
                if isinstance(profile, dict)
            }

    def _progression_snapshot(self, profile_id: str) -> dict | None:
        if self._progression_path_for_profile is not None:
            path = Path(self._progression_path_for_profile(profile_id))
            if not path.is_file() and not Path(str(path) + ".bak").is_file():
                return None
        with self._progression_lock:
            return copy.deepcopy(self._load_progress_state_unlocked(profile_id))

    def search_players(self, query: str = "", *, limit: int = 50, offset: int = 0,
                       now_epoch: float | int | None = None) -> dict:
        """Search safe identifiers and return only an allowlisted projection."""
        query = _bounded_text(query, MAX_QUERY_LENGTH).casefold()
        limit = max(1, min(MAX_SEARCH_LIMIT, int(limit)))
        offset = max(0, int(offset))
        observed = float(self._clock() if now_epoch is None else now_epoch)
        profiles = self._social_profiles_snapshot()
        matched = []
        for profile_id, profile in profiles.items():
            haystack = "\n".join((
                profile_id,
                str(profile.get("nick") or ""),
                str(profile.get("frCode") or ""),
            )).casefold()
            if not query or query in haystack:
                matched.append((profile_id, profile))
        matched.sort(key=lambda row: (
            str(row[1].get("nick") or "").casefold(), row[0].casefold()))
        page = matched[offset:offset + limit]
        items = []
        for profile_id, profile in page:
            progress = self._progression_snapshot(profile_id)
            items.append(sanitized_player_summary(
                profile_id,
                profile,
                progress,
                presence=self.presence.get(profile_id, now_epoch=observed),
                now_epoch=observed,
                stale_after_seconds=self._stale_after_seconds,
                extra_protected_ids=self._extra_protected_ids,
            ))
        next_offset = offset + len(items)
        return {
            "query": query,
            "items": items,
            "total": len(matched),
            "offset": offset,
            "nextOffset": next_offset if next_offset < len(matched) else None,
            "generatedAt": _utc_text(observed),
            "presenceTtlSeconds": self.presence.ttl_seconds,
            "presenceMeaning": "recent authenticated request, not exact socket presence",
        }

    def build_selected_player_export_manifest(self, profile_ids: Iterable[str], *,
                                              created_epoch: float | int | None = None) -> dict:
        """Build a sanitized, hash-bound evidence manifest for exact selections."""
        selected = sorted({_profile_id(value) for value in profile_ids})
        if not selected:
            raise ValueError("at least one profileId is required")
        observed = float(self._clock() if created_epoch is None else created_epoch)
        profiles = self._social_profiles_snapshot()
        unknown = [profile_id for profile_id in selected if profile_id not in profiles]
        if unknown:
            raise KeyError("unknown profileId(s): " + ", ".join(unknown))
        rows = []
        for profile_id in selected:
            profile = profiles[profile_id]
            progress = self._progression_snapshot(profile_id)
            social_hash = _sha256_json(profile)
            progress_hash = _sha256_json(progress) if progress is not None else ""
            summary = sanitized_player_summary(
                profile_id,
                profile,
                progress,
                presence=self.presence.get(profile_id, now_epoch=observed),
                now_epoch=observed,
                stale_after_seconds=self._stale_after_seconds,
                extra_protected_ids=self._extra_protected_ids,
            )
            rows.append({
                "profileId": profile_id,
                "socialProfileSha256": social_hash,
                "progressionSha256": progress_hash,
                "profileRevision": _profile_revision(profile, progress),
                "progressionPresent": progress is not None,
                "summary": summary,
            })
        selection_hash = _sha256_json([
            {
                "profileId": row["profileId"],
                "socialProfileSha256": row["socialProfileSha256"],
                "progressionSha256": row["progressionSha256"],
            }
            for row in rows
        ])
        manifest = {
            "kind": EXPORT_KIND,
            "schemaVersion": EXPORT_SCHEMA_VERSION,
            "createdAt": _utc_text(observed),
            "selectedProfileIds": selected,
            "selectionSha256": selection_hash,
            "profiles": rows,
            "containsSecrets": False,
            "snapshotConsistency": "per-store hash-bound observations; not cross-store atomic",
            "restoreContract": {
                "partialRestoreSupported": False,
                "fullStateBackupRequiredForRestore": True,
                "warning": EXPORT_RESTORE_WARNING,
            },
        }
        manifest["manifestSha256"] = _sha256_json(manifest)
        validate_selected_player_export_manifest(manifest)
        return manifest

    def write_selected_player_export_manifest(self, path: str | os.PathLike[str],
                                              profile_ids: Iterable[str], *,
                                              created_epoch: float | int | None = None) -> dict:
        """Atomically persist a validated manifest and previous-good backup."""
        manifest = self.build_selected_player_export_manifest(
            profile_ids, created_epoch=created_epoch)
        SafeJsonStore(
            path, validator=validate_selected_player_export_manifest).save(manifest)
        return copy.deepcopy(manifest)


def validate_selected_player_export_manifest(value: Any) -> bool:
    if not isinstance(value, dict):
        raise ValueError("export manifest must be an object")
    if value.get("kind") != EXPORT_KIND or value.get("schemaVersion") != EXPORT_SCHEMA_VERSION:
        raise ValueError("unsupported selected-player export manifest")
    selected = value.get("selectedProfileIds")
    rows = value.get("profiles")
    if (not isinstance(selected, list) or not selected
            or selected != sorted(set(selected))
            or not isinstance(rows, list)
            or [row.get("profileId") for row in rows if isinstance(row, dict)] != selected):
        raise ValueError("export selection and profile rows do not match")
    restore = value.get("restoreContract")
    if (not isinstance(restore, dict)
            or restore.get("partialRestoreSupported") is not False
            or restore.get("fullStateBackupRequiredForRestore") is not True
            or restore.get("warning") != EXPORT_RESTORE_WARNING):
        raise ValueError("export must remain explicitly non-restorable")
    if value.get("containsSecrets") is not False:
        raise ValueError("selected-player export must be secret-free")
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("export profile row must be an object")
        for key in ("socialProfileSha256", "profileRevision"):
            if not re.fullmatch(r"[0-9a-f]{64}", str(row.get(key) or "")):
                raise ValueError(f"invalid {key}")
        progress_hash = str(row.get("progressionSha256") or "")
        if progress_hash and not re.fullmatch(r"[0-9a-f]{64}", progress_hash):
            raise ValueError("invalid progressionSha256")
        summary_text = json.dumps(row.get("summary", {}), sort_keys=True)
        if any(key in summary_text for key in SENSITIVE_PROFILE_KEYS):
            raise ValueError("sensitive profile key leaked into export summary")
    expected_selection_hash = _sha256_json([
        {
            "profileId": row["profileId"],
            "socialProfileSha256": row["socialProfileSha256"],
            "progressionSha256": row["progressionSha256"],
        }
        for row in rows
    ])
    if value.get("selectionSha256") != expected_selection_hash:
        raise ValueError("selectionSha256 does not match profile source hashes")
    unsigned = copy.deepcopy(value)
    observed_hash = str(unsigned.pop("manifestSha256", ""))
    if not re.fullmatch(r"[0-9a-f]{64}", observed_hash):
        raise ValueError("invalid manifestSha256")
    if observed_hash != _sha256_json(unsigned):
        raise ValueError("manifestSha256 does not match manifest contents")
    return True


__all__ = [
    "ACTIVITY_SCHEMA_VERSION",
    "DEFAULT_PRESENCE_TTL_SECONDS",
    "DEFAULT_STALE_AFTER_SECONDS",
    "EXPORT_RESTORE_WARNING",
    "OperatorPlayerOps",
    "RecentAuthenticatedPresence",
    "classify_stale_profile",
    "initialize_new_profile_activity",
    "migrate_profile_activity",
    "record_profile_login_activity",
    "sanitized_player_summary",
    "validate_selected_player_export_manifest",
]
