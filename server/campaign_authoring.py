from __future__ import annotations

"""Validated hot-reload overlay for the production campaign manifest.

The module does not import ``campaign_lands`` and does not mutate server state.
Callers supply the existing stage as ``base_stage``; this avoids circular
imports and preserves the artifact-backed Land 1 encounter verbatim.
"""

import copy
import json
import threading
from pathlib import Path
from typing import Any

import campaign_rescue

MANIFEST_PATH = Path(__file__).resolve().parent / "campaign_data" / "lands_1_3.production.json"
GAME_DATA_PATH = Path(__file__).resolve().parent / "game_data"
PAYLOAD_ROOT = Path(__file__).resolve().parents[1]
# Desktop/staged servers package the normalized game-data files.  The Android
# legacy bundle keeps the same masters in the original-client and tmp-assets
# locations, so authoring validation must resolve either complete source set
# rather than making a valid phone payload fail on the first campaign lookup.
CARD_CONTRACT_SOURCES = (
    (
        GAME_DATA_PATH / "card.json",
        GAME_DATA_PATH / "card_atk.json",
        GAME_DATA_PATH / "card_hp.json",
    ),
    (
        PAYLOAD_ROOT / "SP files" / "SpiritStones" / "spiritstones"
        / "com.gamevil.spiritstones.global.free" / "files" / "card.json",
        PAYLOAD_ROOT / "tmp_assets" / "assets" / "card_atk.json",
        PAYLOAD_ROOT / "tmp_assets" / "assets" / "card_hp.json",
    ),
)
MONSTER_CONTRACT_SOURCES = (
    GAME_DATA_PATH / "monster.json",
    PAYLOAD_ROOT / "SP files" / "SpiritStones" / "spiritstones"
    / "com.gamevil.spiritstones.global.free" / "files" / "monster.json",
)
CONFIDENCE_VALUES = {
    "confirmed_native", "confirmed_external", "high_best_fit", "medium_best_fit", "low_guess",
}
# All forty makeSpecialBlock configurations have exact ARM creation proof.
# Admission is a capability boundary, not a claim of Android campaign parity.
NATIVE_BLOCK_TYPES = frozenset(range(1, 41))
# The legacy authoring name ``wave`` selects the native field suffix. Suffix2
# participates in refill (with RAIL_SPACE), not a guaranteed second-wave spawn.
NATIVE_OBSTACLE_SLOTS = {1: 3, 2: 1}


def valid_native_cell(row: int, column: int) -> bool:
    """The native board is seven staggered columns, with 32 playable cells."""
    return 1 <= column <= 7 and 1 <= row <= (5 if column % 2 else 4)
# Native ``isOnlySourceCard`` / ``isOnlyInvolveCard`` rows are valid card
# inventory material, but never valid normal campaign-card rewards.
NONCOMBAT_CARD_TYPES = {5, 6, 8, 9, 11, 12}

_LOCK = threading.RLock()
_SIGNATURE: tuple[int, int] | None = None
_DATA: dict[str, Any] | None = None
_INDEX: dict[tuple[int, int, int, int], dict[str, Any]] = {}
_STATUS: dict[str, Any] = {"loaded": False, "last_error": None}
_CARD_CONTRACT_SIGNATURE: tuple[tuple[str, int, int], ...] | None = None
_AWARDABLE_CARD_IDS: frozenset[int] = frozenset()
_MONSTER_CONTRACT_SIGNATURE: tuple[str, int, int] | None = None
_KNOWN_MONSTER_IDS: frozenset[int] = frozenset()


def _integer(value: Any, label: str, minimum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{label} must be an integer")
    if minimum is not None and value < minimum:
        raise ValueError(f"{label} must be >= {minimum}")
    return value


def _awardable_campaign_card_ids() -> frozenset[int]:
    """Return card IDs with complete local combat-table joins.

    Campaign authoring may contain a ``random_card`` reward.  The runtime has
    a final award-time redirect for legacy saves, but a new hot-edit should be
    rejected before it can point at one of the 108 zero-stat placeholder rows.
    This check is intentionally master-only: client art availability remains
    guarded at the award boundary, where the APK asset set is authoritative.
    """
    global _CARD_CONTRACT_SIGNATURE, _AWARDABLE_CARD_IDS
    paths = next(
        (candidate for candidate in CARD_CONTRACT_SOURCES if all(path.is_file() for path in candidate)),
        CARD_CONTRACT_SOURCES[0],
    )
    try:
        signature = tuple(
            (str(path), path.stat().st_mtime_ns, path.stat().st_size) for path in paths
        )
    except OSError as exc:
        raise ValueError(f"campaign card contract source is unavailable: {exc}") from exc
    if signature == _CARD_CONTRACT_SIGNATURE:
        return _AWARDABLE_CARD_IDS
    try:
        cards = json.loads(paths[0].read_text(encoding="utf-8-sig")).get("CARDS", [])
        atk_rows = json.loads(paths[1].read_text(encoding="utf-8-sig")).get("CARD_ATK", [])
        hp_rows = json.loads(paths[2].read_text(encoding="utf-8-sig")).get("CARD_HP", [])
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"campaign card contract source is unreadable: {exc}") from exc
    if not all(isinstance(rows, list) for rows in (cards, atk_rows, hp_rows)):
        raise ValueError("campaign card contract masters have an invalid root shape")
    atk_keys = {
        _integer(row.get("KEY"), "card_atk.KEY", 1)
        for row in atk_rows if isinstance(row, dict) and _integer(row.get("1"), "card_atk.1", 0) > 0
    }
    hp_keys = {
        _integer(row.get("KEY"), "card_hp.KEY", 1)
        for row in hp_rows if isinstance(row, dict) and _integer(row.get("1"), "card_hp.1", 0) > 0
    }
    awardable: set[int] = set()
    # Rescue-only aliases retain original resident stats without repurposing
    # the existing material IDs. They are not random reward candidates.
    for row in cards:
        if not isinstance(row, dict):
            continue
        card_id = _integer(row.get("CARD_ID"), "card.CARD_ID", 1)
        c_type = _integer(row.get("C_TYPE"), "card.C_TYPE", 0)
        atk_key = _integer(row.get("ATK"), "card.ATK", 0)
        hp_key = _integer(row.get("HP"), "card.HP", 0)
        if c_type not in NONCOMBAT_CARD_TYPES and atk_key in atk_keys and hp_key in hp_keys:
            awardable.add(card_id)
    _CARD_CONTRACT_SIGNATURE = signature
    _AWARDABLE_CARD_IDS = frozenset(awardable)
    return _AWARDABLE_CARD_IDS


def _known_campaign_monster_ids() -> frozenset[int]:
    """Return the exact MonsterModel identities accepted by the stock APK."""
    global _MONSTER_CONTRACT_SIGNATURE, _KNOWN_MONSTER_IDS
    path = next(
        (candidate for candidate in MONSTER_CONTRACT_SOURCES if candidate.is_file()),
        MONSTER_CONTRACT_SOURCES[0],
    )
    try:
        stat = path.stat()
        signature = (str(path), stat.st_mtime_ns, stat.st_size)
    except OSError as exc:
        raise ValueError(f"campaign monster contract source is unavailable: {exc}") from exc
    if signature == _MONSTER_CONTRACT_SIGNATURE:
        return _KNOWN_MONSTER_IDS
    try:
        rows = json.loads(path.read_text(encoding="utf-8-sig")).get("MONSTER", [])
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"campaign monster contract source is unreadable: {exc}") from exc
    if not isinstance(rows, list):
        raise ValueError("campaign monster contract master has an invalid root shape")
    monster_ids = {
        _integer(row.get("MONSTER_ID"), "monster.MONSTER_ID", 1)
        for row in rows if isinstance(row, dict)
    }
    if not monster_ids:
        raise ValueError("campaign monster contract master is empty")
    _MONSTER_CONTRACT_SIGNATURE = signature
    _KNOWN_MONSTER_IDS = frozenset(monster_ids)
    return _KNOWN_MONSTER_IDS


def _validate_card_reward_rows(rewards: list[Any], stage_key: tuple[int, int, int, int], scope: str) -> None:
    """Reject malformed or unrewardable authored ``random_card`` rows."""
    awardable = _awardable_campaign_card_ids()
    for reward_index, reward in enumerate(rewards):
        if not isinstance(reward, dict):
            raise ValueError(f"{stage_key} {scope} reward {reward_index} must be an object")
        if reward.get("grant_kind") != "random_card":
            continue
        references: list[int] = []
        if "fixed_card_id" in reward:
            references.append(_integer(
                reward.get("fixed_card_id"),
                f"{stage_key} {scope} reward {reward_index}.fixed_card_id", 1,
            ))
        if "stage_family_anchor_ids" in reward:
            anchors = reward.get("stage_family_anchor_ids")
            if not isinstance(anchors, list) or not anchors:
                raise ValueError(
                    f"{stage_key} {scope} reward {reward_index} has invalid stage_family_anchor_ids")
            references.extend(
                _integer(
                    value,
                    f"{stage_key} {scope} reward {reward_index}.stage_family_anchor_ids",
                    1,
                )
                for value in anchors
            )
        if not references:
            raise ValueError(
                f"{stage_key} {scope} reward {reward_index} must declare a fixed or anchored card")
        invalid = sorted(set(references) - awardable)
        if invalid:
            raise ValueError(
                f"{stage_key} {scope} reward {reward_index} references unrewardable card IDs: {invalid}")


def _validate_and_index(data: Any) -> tuple[dict[tuple[int, int, int, int], dict[str, Any]], dict[str, int]]:
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise ValueError("campaign manifest must be a schema_version=1 object")
    known_monster_ids = _known_campaign_monster_ids()
    index: dict[tuple[int, int, int, int], dict[str, Any]] = {}
    ids: set[int] = set()
    native_ids: set[int] = set()
    replay_keys: set[str] = set()
    location_count = dungeon_count = stage_count = 0
    expected_locations = {1: 13, 2: 13, 3: 5}
    lands = data.get("lands")
    if not isinstance(lands, list) or len(lands) != 3:
        raise ValueError("campaign manifest must contain exactly three lands")
    for land_row in lands:
        land = _integer(land_row.get("land"), "land", 1)
        locations = land_row.get("locations")
        if land not in expected_locations or not isinstance(locations, list) or len(locations) != expected_locations[land]:
            raise ValueError(f"land {land} location shape is invalid")
        location_count += len(locations)
        for location_row in locations:
            location = _integer(location_row.get("location"), f"land {land} location", 1)
            dungeons = location_row.get("dungeons")
            if not isinstance(dungeons, list) or len(dungeons) != 6:
                raise ValueError(f"land {land} location {location} must have six dungeons")
            dungeon_count += len(dungeons)
            for dungeon_row in dungeons:
                dungeon = _integer(dungeon_row.get("dungeon"), "dungeon", 1)
                stages = dungeon_row.get("stages")
                if not isinstance(stages, list) or len(stages) != 6:
                    raise ValueError(f"land {land} location {location} dungeon {dungeon} must have six stages")
                for stage_row in stages:
                    stage = _integer(stage_row.get("stage"), "stage", 1)
                    key = (land, location, dungeon, stage)
                    if key in index:
                        raise ValueError(f"duplicate stage coordinate {key}")
                    stage_id = _integer(stage_row.get("stage_id"), f"{key}.stage_id", 1)
                    if stage_id in ids:
                        raise ValueError(f"duplicate stage_id {stage_id}")
                    ids.add(stage_id)
                    native_stage_id = _integer(stage_row.get("native_stage_id"), f"{key}.native_stage_id", 1)
                    expected_native_id = (0 if land == 1 else 468 if land == 2 else 936) + (location - 1) * 36 + (dungeon - 1) * 6 + stage
                    if native_stage_id != expected_native_id or native_stage_id in native_ids:
                        raise ValueError(f"{key} has invalid or duplicate native_stage_id {native_stage_id}")
                    native_ids.add(native_stage_id)
                    if (dungeon == 6 and stage == 6) != (native_stage_id % 36 == 0):
                        raise ValueError(f"{key} native location-final arithmetic is invalid")
                    background = stage_row.get("background")
                    if not isinstance(background, dict) or not 1 <= _integer(background.get("id"), f"{key}.background.id") <= 32:
                        raise ValueError(f"{key} has invalid background")
                    if background.get("confidence") not in CONFIDENCE_VALUES:
                        raise ValueError(f"{key} has invalid background confidence")
                    encounter = stage_row.get("encounter")
                    if not isinstance(encounter, dict) or encounter.get("mode") not in {"inherit_artifact", "explicit"}:
                        raise ValueError(f"{key} has invalid encounter mode")
                    if encounter.get("confidence") not in CONFIDENCE_VALUES:
                        raise ValueError(f"{key} has invalid encounter confidence")
                    if land == 1 and encounter["mode"] != "inherit_artifact":
                        raise ValueError(f"{key} must preserve its Land 1 artifact encounter")
                    if encounter["mode"] == "explicit":
                        waves = encounter.get("waves")
                        if not isinstance(waves, list) or not waves or len(waves) > 5:
                            raise ValueError(f"{key} must contain one to five waves")
                        monster_stats = encounter.get("monster_stats")
                        if not isinstance(monster_stats, dict) or not monster_stats:
                            raise ValueError(f"{key} has invalid monster_stats")
                        try:
                            stat_monster_ids = {
                                int(raw_id) for raw_id in monster_stats
                                if str(int(raw_id)) == str(raw_id)
                            }
                        except (TypeError, ValueError) as exc:
                            raise ValueError(f"{key} has invalid monster_stats identity") from exc
                        if len(stat_monster_ids) != len(monster_stats):
                            raise ValueError(f"{key} has invalid monster_stats identity")
                        boss_id = _integer(
                            encounter.get("boss_id"), f"{key}.encounter.boss", 0)
                        authored_monster_ids = set(stat_monster_ids)
                        if boss_id:
                            authored_monster_ids.add(boss_id)
                        for wave in waves:
                            if not isinstance(wave, list) or not wave or len(wave) > 4 or any(not isinstance(mid, int) or mid <= 0 for mid in wave):
                                raise ValueError(f"{key} has an invalid encounter wave")
                            authored_monster_ids.update(wave)
                        unknown_monsters = sorted(
                            authored_monster_ids - known_monster_ids)
                        if unknown_monsters:
                            raise ValueError(
                                f"{key} references unknown monster IDs: {unknown_monsters}")
                    economy = stage_row.get("economy")
                    first_clear = economy.get("first_clear") if isinstance(economy, dict) else None
                    if not isinstance(first_clear, dict) or first_clear.get("mode") not in {"inherit_artifact", "replace"}:
                        raise ValueError(f"{key} has invalid first-clear policy")
                    replay_key = first_clear.get("replay_key")
                    if not isinstance(replay_key, str) or not replay_key or replay_key in replay_keys:
                        raise ValueError(f"{key} has invalid or duplicate first-clear replay key")
                    replay_keys.add(replay_key)
                    rewards = first_clear.get("rewards")
                    if not isinstance(rewards, list) or not rewards:
                        raise ValueError(f"{key} must declare at least one first-clear reward")
                    _validate_card_reward_rows(rewards, key, "first-clear")
                    repeat_clear = economy.get("repeat_clear")
                    if repeat_clear is not None:
                        if (not isinstance(repeat_clear, dict)
                                or repeat_clear.get("mode") not in {"inherit_artifact", "replace"}
                                or not isinstance(repeat_clear.get("rewards"), list)):
                            raise ValueError(f"{key} has invalid repeat-clear policy")
                        _validate_card_reward_rows(
                            repeat_clear["rewards"], key, "repeat-clear",
                        )
                    objective = stage_row.get("objective")
                    if not isinstance(objective, dict):
                        raise ValueError(f"{key} has an invalid native mission objective")
                    native_mission_type = objective.get("native_mission_type")
                    if stage == 6 and native_mission_type != 4:
                        raise ValueError(f"{key} must use the native boss objective")
                    if stage != 6 and native_mission_type not in (0, 2, 3):
                        raise ValueError(f"{key} has an unsupported production mission objective")
                    if native_mission_type == 2:
                        if objective.get("stage_type") != 2 or objective.get("kind") != "rescue":
                            raise ValueError(f"{key} has an invalid rescue discriminator")
                        resident_ids = (objective.get("mission_info") or {}).get("rescue_card_ids")
                        resident_templates = campaign_rescue.template_rows()
                        resident_contract = {row["CARD_ID"]: row for row in resident_templates}
                        if (not isinstance(resident_ids, list) or len(resident_ids) != 4
                                or len(set(resident_ids)) != 4
                                or any(_integer(value, f"{key}.rescue.card", 1) not in resident_contract for value in resident_ids)):
                            raise ValueError(f"{key} rescue must declare four distinct playable resident cards")
                        classes = {resident_contract[card_id]["CLASS"] for card_id in resident_ids}
                        if classes != {1, 2, 3, 4}:
                            raise ValueError(f"{key} rescue residents must span all four native classes")
                    elif native_mission_type == 3:
                        if objective.get("stage_type") != 3 or objective.get("kind") != "door":
                            raise ValueError(f"{key} has an invalid Door mission discriminator")
                        mission_info = objective.get("mission_info") or {}
                        targets = mission_info.get("targets")
                        if not isinstance(targets, list) or not 1 <= len(targets) <= 4:
                            raise ValueError(f"{key} Door mission must have one to four active targets")
                        target_types = [target.get("type") for target in targets]
                        # Goal 13 matches Chain gimmicks, independently of color
                        # (ScenePuzzle::isMatchBlock / getMatchBlockSprite).
                        if len(set(target_types)) != len(target_types) or any(target_type not in (1, 2, 3, 4, 13) for target_type in target_types) or any(_integer(target.get("count"), f"{key}.door.count", 1) <= 0 for target in targets):
                            raise ValueError(f"{key} Door mission targets are invalid")
                        _integer(objective.get("turn_limit"), f"{key}.door.turn_limit", 1)
                    elif objective.get("stage_type") != (4 if stage == 6 else 0):
                        raise ValueError(
                            f"{key} {'boss' if stage == 6 else 'normal'} objective has the wrong stage_type")
                    if stage == 6:
                        boss = objective.get("boss")
                        if not isinstance(boss, dict) or _integer(boss.get("monster_id"), f"{key}.boss", 1) != _integer(encounter.get("boss_id"), f"{key}.encounter.boss", 1):
                            raise ValueError(f"{key} boss objective and encounter do not agree")
                        objectives = boss.get("damage_objectives")
                        if not isinstance(objectives, list) or len(objectives) != 4:
                            raise ValueError(f"{key} boss must have four native damage objectives")
                    block_slots = {wave: 0 for wave in NATIVE_OBSTACLE_SLOTS}
                    wave_cells: dict[int, set[tuple[int, int]]] = {wave: set() for wave in block_slots}
                    for block in stage_row.get("special_blocks") or []:
                        if not isinstance(block, dict):
                            raise ValueError(f"{key} has an invalid special block")
                        wave = _integer(block.get("wave"), f"{key}.block.wave", 1)
                        if wave not in NATIVE_OBSTACLE_SLOTS:
                            raise ValueError(f"{key} targets an unsupported native obstacle wave")
                        block_slots[wave] += 1
                        cells = block.get("cells")
                        count = _integer(block.get("count"), f"{key}.block.count", 1)
                        if not isinstance(cells, list) or len(cells) != count or count > 3:
                            raise ValueError(f"{key} special-block cell count does not match count")
                        seen_cells: set[tuple[int, int]] = set()
                        for cell in cells:
                            if not isinstance(cell, dict):
                                raise ValueError(f"{key} has an invalid special-block cell")
                            coordinate = (
                                _integer(cell.get("row"), f"{key}.block.cell.row", 1),
                                _integer(cell.get("column"), f"{key}.block.cell.column", 1),
                            )
                            if not valid_native_cell(*coordinate) or coordinate in seen_cells or coordinate in wave_cells[wave]:
                                raise ValueError(f"{key} has an unsafe or duplicate special-block cell {coordinate}")
                            seen_cells.add(coordinate)
                            wave_cells[wave].add(coordinate)
                        native_type = block.get("native_type")
                        if block.get("native_emission") and native_type not in NATIVE_BLOCK_TYPES:
                            raise ValueError(f"{key} attempts unsafe native block emission: {native_type}")
                        if native_type is None and block.get("native_emission"):
                            raise ValueError(f"{key} emits an unknown native block")
                    if any(block_slots[wave] > limit for wave, limit in NATIVE_OBSTACLE_SLOTS.items()):
                        raise ValueError(f"{key} exceeds proven native obstacle slots: {block_slots}")
                    unlock = stage_row.get("unlock")
                    if not isinstance(unlock, dict) or bool(unlock.get("is_location_clear")) != (dungeon == 6 and stage == 6):
                        raise ValueError(f"{key} has invalid location-clear metadata")
                    story = stage_row.get("story")
                    expected_location_clear = dungeon == 6 and stage == 6
                    expected_trigger_confidence = "confirmed_native" if expected_location_clear else "not_applicable"
                    if not isinstance(story, dict) or story.get("trigger_confidence") != expected_trigger_confidence:
                        raise ValueError(f"{key} has invalid Princess trigger confidence")
                    if bool(story.get("eligible_for_native_result_mode_4")) != expected_location_clear:
                        raise ValueError(f"{key} has invalid native result-mode eligibility")
                    if story.get("native_result_mode") != (4 if expected_location_clear else None):
                        raise ValueError(f"{key} has invalid native result mode")
                    stone_id = story.get("spirit_stone_id")
                    if stone_id is not None:
                        _integer(stone_id, f"{key}.story.spirit_stone_id", 1)
                        if story.get("milestone_confidence") != "confirmed_native":
                            raise ValueError(f"{key} has an unconfirmed Spirit Stone milestone")
                        if story.get("milestone_source") != "SceneResult::cbOK native_stage_id_div_36":
                            raise ValueError(f"{key} has no native Spirit Stone milestone source")
                    index[key] = stage_row
                    stage_count += 1
    counts = {"lands": 3, "locations": location_count, "dungeons": dungeon_count, "stages": stage_count}
    if counts != {"lands": 3, "locations": 31, "dungeons": 186, "stages": 1116}:
        raise ValueError(f"campaign dimensions are invalid: {counts}")
    if data.get("dimensions") != counts:
        raise ValueError("declared campaign dimensions do not match content")
    return index, counts


def _signature() -> tuple[int, int]:
    stat = MANIFEST_PATH.stat()
    return stat.st_mtime_ns, stat.st_size


def reload(*, strict: bool = True) -> dict[str, Any]:
    """Reload atomically. Invalid hot edits retain the last known-good data."""
    global _DATA, _INDEX, _SIGNATURE, _STATUS
    with _LOCK:
        try:
            raw = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
            index, counts = _validate_and_index(raw)
            _DATA, _INDEX, _SIGNATURE = raw, index, _signature()
            _STATUS = {"loaded": True, "last_error": None, "counts": counts, "manifest": str(MANIFEST_PATH)}
        except Exception as exc:
            _STATUS = {**_STATUS, "last_error": str(exc), "manifest": str(MANIFEST_PATH)}
            if strict or _DATA is None:
                raise
        return copy.deepcopy(_STATUS)


def _ensure_loaded() -> None:
    with _LOCK:
        if _DATA is None:
            reload(strict=True)
            return
        try:
            changed = _signature() != _SIGNATURE
        except OSError as exc:
            _STATUS["last_error"] = str(exc)
            return
        if changed:
            reload(strict=False)


def stage_config(land: int, location: int, dungeon: int, stage: int) -> dict[str, Any] | None:
    _ensure_loaded()
    with _LOCK:
        row = _INDEX.get((int(land), int(location), int(dungeon), int(stage)))
        return copy.deepcopy(row) if row else None


def resolve_stage(base_stage: dict[str, Any] | None, land: int, location: int, dungeon: int, stage: int) -> dict[str, Any] | None:
    """Apply an authored record while respecting explicit inheritance modes."""
    authored = stage_config(land, location, dungeon, stage)
    if authored is None or base_stage is None:
        return copy.deepcopy(base_stage) if base_stage is not None else None
    result = copy.deepcopy(base_stage)
    encounter = authored["encounter"]
    if encounter["mode"] == "explicit":
        result["waves"] = copy.deepcopy(encounter["waves"])
        result["monster_stats"] = {int(key): copy.deepcopy(value) for key, value in encounter["monster_stats"].items()}
        result["boss_id"] = encounter["boss_id"]
        result["boss_name"] = encounter.get("boss_name", "")
        result["is_boss_stage"] = bool(authored["stage"] == 6 and encounter["boss_id"])
    background = authored["background"]
    if background["mode"] == "replace":
        result["background_id"] = background["id"]
        result["background_path"] = f"res://ref/sprites/puzzle_bg_{background['id']}.png"
    else:
        result["candidate_background_id"] = background["id"]
        result["candidate_background_path"] = f"res://ref/sprites/puzzle_bg_{background['id']}.png"
    economy = authored["economy"]
    if economy["mode"] == "replace":
        result.update({key: economy[key] for key in ("stamina", "gold", "exp")})
    first_clear = economy["first_clear"]
    if first_clear["mode"] == "replace":
        result["clear_bonus_rows"] = copy.deepcopy(first_clear["rewards"])
    result["first_clear"] = copy.deepcopy(first_clear)
    repeat_clear = economy.get("repeat_clear")
    if isinstance(repeat_clear, dict) and repeat_clear.get("mode") == "replace":
        result["repeat_clear_rows"] = copy.deepcopy(repeat_clear.get("rewards") or [])
    authored_blocks = copy.deepcopy(authored["special_blocks"])
    for block in authored_blocks:
        # Keep the established server/remake contract while the manifest uses
        # the shorter author-facing name.
        block.setdefault("canonical_registry_id", block.get("registry_id"))
    result.update({
        "stage_key": f"land{land}_loc{location}_dun{dungeon}_stage{stage}",
        "mission": copy.deepcopy(authored["objective"]),
        "special_blocks": {
            "records": authored_blocks,
            "safe_for_native_emission": bool(authored_blocks) and all(block.get("native_emission") for block in authored_blocks),
        },
        "story": copy.deepcopy(authored["story"]),
        "unlock": copy.deepcopy(authored["unlock"]),
        "balance": copy.deepcopy(authored.get("balance_policy") or result.get("balance") or {}),
        "reconstruction": copy.deepcopy(authored.get("reconstruction") or {}),
        "authoring": {
            # This data is returned to the client.  Keep its identifier stable
            # without exposing the host filesystem path used by the server.
            "manifest": "campaign-authoring-manifest-v1",
            "schema_version": 1,
            "encounter_confidence": encounter["confidence"],
            "background_confidence": background["confidence"],
            "provenance": copy.deepcopy(authored["provenance"]),
        },
    })
    return result


def native_obstacles(land: int, location: int, dungeon: int, stage: int) -> list[dict[str, Any]]:
    authored = stage_config(land, location, dungeon, stage)
    if not authored:
        return []
    blocks = [block for block in authored["special_blocks"] if block.get("native_emission")]
    if len(blocks) != len(authored["special_blocks"]):
        return []
    by_wave: dict[int, list[dict[str, int]]] = {}
    for block in blocks:
        packed_position = int("".join(
            f"{int(cell['column'])}{int(cell['row'])}" for cell in block["cells"]
        ))
        by_wave.setdefault(int(block["wave"]), []).append({
            "native_type": int(block["native_type"]),
            "count": int(block["count"]),
            "position": packed_position,
        })
    return [{"wave": wave, "slots": slots} for wave, slots in sorted(by_wave.items())]


def status() -> dict[str, Any]:
    _ensure_loaded()
    with _LOCK:
        return copy.deepcopy(_STATUS)
