from __future__ import annotations

import json
import os
import random
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
ARTIFACT_PATH = (
    ROOT_DIR
    / "artifacts"
    / "og_first_continent_mission_reconstruction_20260709"
    / "brikeaz_first_continent_missions.json"
)

BRIKEAZ_LAND = 1
EXPECTED_LOCATION_COUNT = 13
EXPECTED_MISSION_COUNT = 78
EXPECTED_STAGE_COUNT = 468
MAX_WAVES = 5
MAX_ENEMIES_PER_WAVE = 4
DEFAULT_BACKGROUND_ID = 1

# The APK proves the reward renderer and the per-stage reward-preview handoff,
# but the historical server-owned probability table is not present in the
# binary.  Desktop staging therefore uses one deliberately conservative,
# versioned reconstruction: every story stage advertises four candidates and
# grants at most one repeatable candidate.  Base Gold/EXP are separate.
STORY_REWARD_POLICY_ID = "staging_story_four_candidate_v2"
STORY_REWARD_DROP_CHANCE = 0.70
STORY_REWARD_TIERS = ("common", "uncommon", "rare", "very_rare")
STORY_REWARD_WEIGHTS = (62.0, 28.0, 8.0, 2.0)

# The retired service owned the stage-to-card pools, so this is deliberately
# labelled reconstruction rather than recovered OG data.  The former
# [1, 2, 3, 4] fallback was not four different cards: it was Infantry's four
# evolution rungs.  These IDs are instead four grade-1, INVO=1 family roots
# with no fusion parents, one for each combat class.  Full art/stat validity is
# enforced by the server-side reward selector and its focused smoke test.
STORY_FALLBACK_CARD_POLICY_ID = "staging_distinct_base_families_v1"
STORY_FALLBACK_BASE_CARD_IDS = (1, 13, 17, 21)
STORY_FALLBACK_CARD_NOTE = (
    "Reconstructed early-story fallback: four distinct grade-1 base families "
    "covering the four combat classes; historical stage pools remain "
    "unrecovered server-owned data."
)

_CAMPAIGN: dict[str, Any] | None = None
_STAGE_INDEX: dict[tuple[int, int, int, int], dict[str, Any]] = {}
_STAGE_ID_INDEX: dict[int, dict[str, Any]] = {}
_QUEST_LIST: list[list[list[dict[str, Any]]]] | None = None
_VALIDATION: dict[str, Any] | None = None


def int_value(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def brikeaz_stage_id(location: int, dungeon: int, stage: int) -> int:
    return 1000 + int(location) * 100 + (int(dungeon) - 1) * 10 + int(stage)


def background_id_from_path(path: str | None) -> int:
    if not path:
        return DEFAULT_BACKGROUND_ID
    name = os.path.basename(str(path))
    if name.startswith("puzzle_bg_") and name.endswith(".png"):
        value = int_value(name.removeprefix("puzzle_bg_").removesuffix(".png"), DEFAULT_BACKGROUND_ID)
        return value if value > 0 else DEFAULT_BACKGROUND_ID
    return DEFAULT_BACKGROUND_ID


def _load_raw_campaign() -> dict[str, Any]:
    with ARTIFACT_PATH.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"Brikeaz artifact is not an object: {ARTIFACT_PATH}")
    return data


def _normalize_enemy(enemy: dict[str, Any], is_boss_stage: bool, boss_id: int) -> tuple[int, dict[str, Any]]:
    monster_id = int_value(enemy.get("monster_id"), 0)
    hp = max(1, int_value(enemy.get("hp"), 1))
    atk = max(1, int_value(enemy.get("damage"), 800))
    turns = int_value(enemy.get("turns"), 0)
    stats = {
        "monsterId": monster_id,
        "name": str(enemy.get("name") or f"Monster {monster_id}"),
        "level": 1,
        "size": 3 if is_boss_stage and monster_id == boss_id else 1,
        "aType": 6,
        "atk": atk,
        "hp": hp,
        "turn": turns if turns > 0 else 2,
        "weak": 0,
    }
    return monster_id, stats


def _normalize_waves(stage: dict[str, Any]) -> tuple[list[list[int]], dict[int, dict[str, Any]]]:
    is_boss_stage = bool(stage.get("is_boss_stage"))
    boss_id = int_value(stage.get("boss_id"), 0)
    waves: list[list[int]] = []
    monster_stats: dict[int, dict[str, Any]] = {}
    for wave in stage.get("waves", []) or []:
        ids: list[int] = []
        for enemy in wave.get("enemies", []) or []:
            if not isinstance(enemy, dict):
                continue
            monster_id, stats = _normalize_enemy(enemy, is_boss_stage, boss_id)
            if monster_id <= 0:
                continue
            ids.append(monster_id)
            existing = monster_stats.get(monster_id)
            if existing:
                existing["hp"] = max(int_value(existing.get("hp"), 1), int_value(stats.get("hp"), 1))
                existing["atk"] = max(int_value(existing.get("atk"), 1), int_value(stats.get("atk"), 1))
                existing["turn"] = max(1, min(int_value(existing.get("turn"), 2), int_value(stats.get("turn"), 2)))
                existing["size"] = max(int_value(existing.get("size"), 1), int_value(stats.get("size"), 1))
            else:
                monster_stats[monster_id] = stats
        waves.append(ids)
    if not waves:
        waves = [[1]]
    return waves, monster_stats


def _gold_exp(stage: dict[str, Any]) -> tuple[int, int]:
    rewards = stage.get("rewards") if isinstance(stage.get("rewards"), dict) else {}
    reward = stage.get("reward") if isinstance(stage.get("reward"), dict) else {}
    gold = int_value(rewards.get("gold_repeat"), int_value(reward.get("value"), 100))
    exp = int_value(rewards.get("exp_repeat"), max(10, gold // 10))
    return max(0, gold), max(0, exp)


def _reward_preview(stage: dict[str, Any], gold: int) -> dict[str, int]:
    reward = stage.get("reward") if isinstance(stage.get("reward"), dict) else {}
    reward_type = int_value(reward.get("type"), int_value(reward.get("preview_type_id"), 3))
    value = int_value(reward.get("value"), gold if reward_type == 3 else int_value(reward.get("amount"), 0))
    return {"type": reward_type, "value": value}


def _copy_row(row: dict[str, Any]) -> dict[str, Any]:
    return json.loads(json.dumps(row))


def _story_reward_candidates(
    location_number: int,
    dungeon_number: int,
    stage_number: int,
    source_rows: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Build the four visible story-drop candidates for desktop staging.

    Native code proves that QuestInfo carries one reward preview, while the
    exact historical pool remained server-owned.  These rows are consequently
    marked best-fit/non-authoritative and must not be presented as recovered
    OG odds.
    """
    card = next(
        (_copy_row(row) for row in source_rows
         if isinstance(row, dict) and row.get("grant_kind") == "random_card"),
        None,
    )
    if card is None:
        card = {
            "grant_kind": "random_card",
            "reward_type": "random_card",
            "stage_family_anchor_ids": list(STORY_FALLBACK_BASE_CARD_IDS),
            "amount": 1,
            "label": "Possible Card Drop",
            "card_pool_policy_id": STORY_FALLBACK_CARD_POLICY_ID,
            "reconstruction_note": STORY_FALLBACK_CARD_NOTE,
            "server_authoritative": False,
            "best_fit": True,
        }
    card["reward_type"] = "random_card"

    equipment = next(
        (_copy_row(row) for row in source_rows
         if isinstance(row, dict) and row.get("grant_kind") == "random_equipment"),
        None,
    )
    if equipment is None:
        equipment = {
            "grant_kind": "random_equipment",
            "reward_type": "random_equipment",
            "class_id": ((location_number + dungeon_number + stage_number - 3) % 4) + 1,
            "min_grade": 1,
            "max_grade": min(4, 1 + max(0, location_number - 1) // 4),
            "amount": 1,
            "label": "Equipment Drop",
        }
    equipment["reward_type"] = "random_equipment"

    # Each six-stage dungeon exposes Random Boxes on stages 3 and 6, while the
    # other stages keep Wine in the support slot.  Gold Tickets remain the
    # deliberately rare fourth candidate everywhere, so both resources are
    # obtainable without flooding a new profile.
    support_is_box = stage_number in (3, 6)
    support = {
        "grant_kind": "profile_counter",
        "profile_key": "randomBox" if support_is_box else "wine",
        "reward_type": "randomBox" if support_is_box else "wine",
        "preview_type_id": 8 if support_is_box else 6,
        "label": "Random Box" if support_is_box else "Wine",
        "amount": 1,
    }
    ticket = {
        "grant_kind": "profile_counter",
        "profile_key": "goldTicket",
        "reward_type": "goldTicket",
        "preview_type_id": 16,
        "label": "Gold Ticket",
        "amount": 1,
    }

    candidates = [card, equipment, support, ticket]
    for row, tier, weight in zip(candidates, STORY_REWARD_TIERS, STORY_REWARD_WEIGHTS):
        row.update({
            "rarity_tier": tier,
            "weight": weight,
            "reward_policy_id": STORY_REWARD_POLICY_ID,
            "server_authoritative": False,
            "best_fit": True,
        })
    return candidates


def _balanced_clear_bonus_rows(stage_number: int, is_boss_stage: bool) -> list[dict[str, Any]]:
    """Keep early first-clear bonuses useful without paying Gems every stage."""
    if not is_boss_stage:
        return []
    return [{
        "source": "clear_bonus",
        "grant_kind": "profile_counter",
        "profile_key": "gems",
        "reward_type": "gem",
        "preview_type_id": 5,
        "label": "Boss Clear Gem",
        "amount": 1,
        "reward_policy_id": STORY_REWARD_POLICY_ID,
        "server_authoritative": False,
        "best_fit": True,
    }]


def _normalize_stage(location: dict[str, Any], mission: dict[str, Any], stage: dict[str, Any]) -> dict[str, Any]:
    location_number = int_value(location.get("location_number"), 1)
    dungeon_number = int_value(mission.get("dungeon_number"), 1)
    stage_number = int_value(stage.get("stage_number"), 1)
    waves, monster_stats = _normalize_waves(stage)
    gold, exp = _gold_exp(stage)
    stage_id = brikeaz_stage_id(location_number, dungeon_number, stage_number)
    is_boss_stage = bool(stage.get("is_boss_stage"))
    boss_id = int_value(stage.get("boss_id"), 0) if is_boss_stage else 0
    source_reward_rows = [
        _copy_row(row) for row in (stage.get("reward_rows") or [])
        if isinstance(row, dict)
    ]
    reward_candidates = _story_reward_candidates(
        location_number, dungeon_number, stage_number, source_reward_rows,
    )
    return {
        "land": BRIKEAZ_LAND,
        "location": location_number,
        "dungeon": dungeon_number,
        "stage": stage_number,
        "stageId": stage_id,
        "artifact_stage_id": str(stage.get("stage_id") or ""),
        "location_name": str(location.get("location_name") or ""),
        "mission_name": str(mission.get("mission_name") or ""),
        "stage_name": str(stage.get("stage_name") or ""),
        "encounter_source": str(stage.get("encounter_source") or ""),
        "encounter_balance_source": str(stage.get("encounter_balance_source") or ""),
        "stamina": max(1, int_value(stage.get("stamina_cost"), 1)),
        "gold": gold,
        "exp": exp,
        "is_boss_stage": is_boss_stage,
        "boss_id": boss_id,
        "background_id": background_id_from_path(stage.get("background_path")),
        "background_path": str(stage.get("background_path") or ""),
        "waves": waves,
        "monster_stats": monster_stats,
        "reward_preview": _reward_preview(stage, gold),
        # Preserve authored reconstruction rows for diagnostics, but execute
        # the bounded four-candidate policy below.
        "source_reward_rows": source_reward_rows,
        "reward_rows": reward_candidates,
        "reward_candidates": reward_candidates,
        "reward_drop_chance": STORY_REWARD_DROP_CHANCE,
        "reward_policy_id": STORY_REWARD_POLICY_ID,
        "clear_bonus_rows": _balanced_clear_bonus_rows(stage_number, is_boss_stage),
        "perfect_bonus_rows": list(stage.get("perfect_bonus_rows") or []),
        "raw": stage,
    }


def _build_indexes() -> None:
    global _CAMPAIGN, _QUEST_LIST, _VALIDATION
    global _STAGE_INDEX, _STAGE_ID_INDEX

    data = _load_raw_campaign()
    stage_index: dict[tuple[int, int, int, int], dict[str, Any]] = {}
    stage_id_index: dict[int, dict[str, Any]] = {}
    quest_list: list[list[list[dict[str, Any]]]] = []
    errors: list[str] = []
    encounter_sources: dict[str, int] = {}
    background_ids: dict[int, int] = {}
    stage_count = 0
    mission_count = 0

    for location in data.get("locations", []) or []:
        location_number = int_value(location.get("location_number"), len(quest_list) + 1)
        location_rows: list[list[dict[str, Any]]] = []
        for mission in location.get("missions", []) or []:
            mission_count += 1
            dungeon_number = int_value(mission.get("dungeon_number"), len(location_rows) + 1)
            stage_rows: list[dict[str, Any]] = []
            for raw_stage in mission.get("stages", []) or []:
                stage = _normalize_stage(location, mission, raw_stage)
                stage_count += 1
                key = (BRIKEAZ_LAND, location_number, dungeon_number, stage["stage"])
                if key in stage_index:
                    errors.append(f"duplicate stage key {key}")
                if stage["stageId"] in stage_id_index:
                    errors.append(f"duplicate stageId {stage['stageId']}")
                if len(stage["waves"]) > MAX_WAVES:
                    errors.append(f"{stage['artifact_stage_id']} has {len(stage['waves'])} waves")
                for index, wave in enumerate(stage["waves"], start=1):
                    if len(wave) > MAX_ENEMIES_PER_WAVE:
                        errors.append(f"{stage['artifact_stage_id']} wave {index} has {len(wave)} enemies")
                stage_index[key] = stage
                stage_id_index[stage["stageId"]] = stage
                encounter_sources[stage["encounter_source"]] = encounter_sources.get(stage["encounter_source"], 0) + 1
                background_ids[stage["background_id"]] = background_ids.get(stage["background_id"], 0) + 1
                stage_rows.append(quest_entry_for_stage(stage))
            location_rows.append(stage_rows)
        quest_list.append(location_rows)

    if len(quest_list) != EXPECTED_LOCATION_COUNT:
        errors.append(f"expected {EXPECTED_LOCATION_COUNT} locations, got {len(quest_list)}")
    if mission_count != EXPECTED_MISSION_COUNT:
        errors.append(f"expected {EXPECTED_MISSION_COUNT} missions, got {mission_count}")
    if stage_count != EXPECTED_STAGE_COUNT:
        errors.append(f"expected {EXPECTED_STAGE_COUNT} stages, got {stage_count}")
    if errors:
        raise ValueError("Brikeaz artifact validation failed: " + "; ".join(errors[:12]))

    _CAMPAIGN = data
    _STAGE_INDEX = stage_index
    _STAGE_ID_INDEX = stage_id_index
    _QUEST_LIST = quest_list
    _VALIDATION = {
        "artifact": str(ARTIFACT_PATH),
        "locations": len(quest_list),
        "missions": mission_count,
        "stages": stage_count,
        "encounter_sources": encounter_sources,
        "background_ids": background_ids,
        "stage_ids_unique": len(stage_id_index) == stage_count,
        "max_waves": max(len(stage["waves"]) for stage in stage_index.values()),
        "max_enemies_per_wave": max(len(wave) for stage in stage_index.values() for wave in stage["waves"]),
    }


def ensure_loaded() -> None:
    if _CAMPAIGN is None:
        _build_indexes()


def quest_entry_for_stage(stage: dict[str, Any]) -> dict[str, Any]:
    return {
        "LAND": BRIKEAZ_LAND,
        "LOCATION": stage["location"],
        "DUNGEON": stage["dungeon"],
        "STAGE": stage["stage"],
        "STAGE_ID": stage["stageId"],
        "STAMINA": stage["stamina"],
        "CLASS": 0,
        "TYPE": 2,
        "NUM": 6,
        # Native SceneQuest renders one route light for type 1 and two for
        # type 0. OG stage lists use one light on stages 1-4 and two on stage
        # 5; the boss row is also type 0 but is not part of the route sum.
        "STAGE_TYPE": 1 if stage["stage"] <= 4 else 0,
        "BOSS_ID": stage["boss_id"] if stage["is_boss_stage"] else 0,
        "clear": 1,
        "HARD_TYPE": 0,
        "HARD_NUM": 0,
        "LIMIT_LV": 1,
    }


def quest_list_land1() -> list[list[list[dict[str, Any]]]]:
    ensure_loaded()
    return json.loads(json.dumps(_QUEST_LIST))


def stage_for_context(world: int, location: int, dungeon: int, stage: int, stage_id: int | None = None) -> dict[str, Any] | None:
    ensure_loaded()
    if int_value(world, 1) != BRIKEAZ_LAND:
        return None
    key = (BRIKEAZ_LAND, int_value(location, 1), int_value(dungeon, 1), int_value(stage, 1))
    result = _STAGE_INDEX.get(key)
    if result:
        return result
    if stage_id:
        return _STAGE_ID_INDEX.get(int_value(stage_id, 0))
    return None


def campaign_status() -> dict[str, Any]:
    ensure_loaded()
    first = _STAGE_INDEX[(1, 1, 1, 1)]
    last = _STAGE_INDEX[(1, 13, 6, 6)]
    return {
        "source": "brikeaz_artifact",
        "enabled_land": 1,
        "artifact": str(ARTIFACT_PATH),
        "validation": json.loads(json.dumps(_VALIDATION)),
        "first_stage": stage_summary(first),
        "last_stage": stage_summary(last),
    }


def stage_summary(stage: dict[str, Any]) -> dict[str, Any]:
    return {
        "land": stage["land"],
        "location": stage["location"],
        "dungeon": stage["dungeon"],
        "stage": stage["stage"],
        "stageId": stage["stageId"],
        "artifact_stage_id": stage["artifact_stage_id"],
        "location_name": stage["location_name"],
        "mission_name": stage["mission_name"],
        "stage_name": stage["stage_name"],
        "encounter_source": stage["encounter_source"],
        "boss": bool(stage["is_boss_stage"]),
        "boss_id": stage["boss_id"],
        "waves": len(stage["waves"]),
        "monsters": sorted(stage["monster_stats"].keys()),
        "gold": stage["gold"],
        "exp": stage["exp"],
        "stamina": stage["stamina"],
        "background_id": stage["background_id"],
    }


def selected_stage_from_state(state: dict[str, Any]) -> dict[str, Any] | None:
    campaign = state.get("campaign", {}) if isinstance(state, dict) else {}
    return stage_for_context(
        BRIKEAZ_LAND,
        int_value(campaign.get("selected_location"), 1),
        int_value(campaign.get("selected_dungeon"), 1),
        int_value(campaign.get("selected_stage"), 1),
    )


def choose_weighted(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not rows:
        return []
    total = sum(float(row.get("weight", 0) or 0) for row in rows)
    if total <= 0:
        return list(rows[0].get("reward_rows") or [])
    pick = random.random() * total
    running = 0.0
    for row in rows:
        running += float(row.get("weight", 0) or 0)
        if pick <= running:
            return list(row.get("reward_rows") or [])
    return list(rows[-1].get("reward_rows") or [])


def selected_reward_rows(stage: dict[str, Any], *, first_clear: bool = False, perfect_clear: bool = False, force_all: bool = False) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    candidates = [
        row for row in stage.get("reward_candidates", [])
        if isinstance(row, dict)
    ]
    if candidates:
        if force_all:
            rows.extend(_copy_row(row) for row in candidates)
        else:
            chance = max(0.0, min(1.0, float(
                stage.get("reward_drop_chance", STORY_REWARD_DROP_CHANCE) or 0
            )))
            if random.random() <= chance:
                total = sum(max(0.0, float(row.get("weight", 0) or 0)) for row in candidates)
                if total > 0:
                    pick = random.random() * total
                    running = 0.0
                    for row in candidates:
                        running += max(0.0, float(row.get("weight", 0) or 0))
                        if pick <= running:
                            rows.append(_copy_row(row))
                            break
        if first_clear:
            rows.extend([row for row in stage.get("clear_bonus_rows", []) if isinstance(row, dict)])
        if perfect_clear:
            rows.extend([row for row in stage.get("perfect_bonus_rows", []) if isinstance(row, dict)])
        return rows

    for row in stage.get("reward_rows", []):
        if not isinstance(row, dict):
            continue
        if row.get("grant_kind") == "weighted_reward":
            chance = float(row.get("drop_chance", 0) or 0)
            if force_all or random.random() <= chance:
                rows.extend(choose_weighted(list(row.get("reward_entries") or [])))
            continue
        chance = row.get("card_drop_chance")
        if chance is not None and not force_all and random.random() > float(chance or 0):
            continue
        rows.append(row)
    if first_clear:
        rows.extend([row for row in stage.get("clear_bonus_rows", []) if isinstance(row, dict)])
    if perfect_clear:
        rows.extend([row for row in stage.get("perfect_bonus_rows", []) if isinstance(row, dict)])
    return rows


def reward_status_for_stage(stage: dict[str, Any]) -> dict[str, Any]:
    rows = selected_reward_rows(stage, first_clear=True, perfect_clear=True, force_all=True)
    kinds: dict[str, int] = {}
    for row in rows:
        key = str(row.get("grant_kind") or row.get("reward_type") or "unknown")
        kinds[key] = kinds.get(key, 0) + 1
    return {
        "stage": stage_summary(stage),
        "reward_preview": dict(stage.get("reward_preview") or {}),
        "reward_row_kinds": kinds,
        "reward_policy_id": stage.get("reward_policy_id", "legacy"),
        "reward_drop_chance": stage.get("reward_drop_chance"),
        "reward_candidates": list(stage.get("reward_candidates") or []),
        "reward_rows": rows,
    }
