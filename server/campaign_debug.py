"""Read-only visible campaign selection for the account-admitted Content Lab.

The module never unlocks stages or writes saves. The server owns authentication,
the practice nonce, and rendering a frozen attack response under its player lock.
"""
from __future__ import annotations

import copy
from functools import lru_cache

import campaign_lands


def visible_stages():
    """Yield native-visible rows; Trials displays authored boss 6 as entry 4."""
    for world, meta in sorted(campaign_lands.LANDS.items()):
        for location, (location_name, dungeons) in enumerate(meta["locations"], 1):
            for dungeon, dungeon_name in enumerate(dungeons, 1):
                content_stages = (1, 2, 3, 6) if world == 3 else range(1, 7)
                for display, content_stage in enumerate(content_stages, 1):
                    yield world, location, dungeon, display, content_stage, meta["name"], location_name, dungeon_name


def context_for_row(world, location, dungeon, display, content_stage):
    native = (936 + (location - 1) * 24 + (dungeon - 1) * 4 + display
              if world == 3 else campaign_lands.native_stage_id(world, location, dungeon, content_stage))
    return {"world": world, "location": location, "dungeon": dungeon,
            "stage": display, "contentStage": content_stage,
            "stageId": campaign_lands.stage_id(world, location, dungeon, content_stage),
            "nativeStageId": native}


@lru_cache(maxsize=1)
def _visible_neighbors():
    ids = [campaign_lands.stage_id(row[0], row[1], row[2], row[4]) for row in visible_stages()]
    return {value: (ids[i - 1] if i else 0, ids[i + 1] if i + 1 < len(ids) else 0)
            for i, value in enumerate(ids)}


def stage_entry(source):
    world, location, dungeon, display, content_stage, world_name, location_name, dungeon_name = source
    stage = campaign_lands.stage_for_context(world, location, dungeon, content_stage)
    if not isinstance(stage, dict):
        raise ValueError("Campaign stage resources are unavailable.")
    mission_type = int((stage.get("mission") or {}).get("native_mission_type", 0))
    context = context_for_row(world, location, dungeon, display, content_stage)
    previous_id, next_id = _visible_neighbors()[context["stageId"]]
    return {**context, "id": context["stageId"], "worldName": world_name,
            "locationName": location_name, "dungeonName": dungeon_name,
            "name": f"{dungeon_name} / {'Boss' if content_stage == 6 else 'Stage ' + str(display)}",
            "missionType": mission_type, "waveCount": 1 if mission_type == 3 else len(stage.get("waves") or []),
            "isBoss": content_stage == 6, "backgroundId": int(stage.get("background_id", 0)),
            "previousStageId": previous_id, "nextStageId": next_id,
            "staminaCost": int(stage.get("stamina", 0)), "practiceStaminaCost": 0,
            "context": context}


def summary():
    return {"available": True, "total": sum(1 for _ in visible_stages()),
            "worlds": [{"id": world, "name": meta["name"],
                        "locations": [{"id": i, "name": row[0]} for i, row in enumerate(meta["locations"], 1)]}
                       for world, meta in sorted(campaign_lands.LANDS.items())]}


def catalog(*, world=0, location=0, dungeon=0, offset=0, limit=1056):
    if (any(type(x) is not int for x in (world, location, dungeon, offset, limit))
            or world not in (0, 1, 2, 3) or not 0 <= location <= 13
            or not 0 <= dungeon <= 6 or offset < 0 or not 1 <= limit <= 1056):
        raise ValueError("Invalid campaign catalog filter.")
    candidates = [row for row in visible_stages()
                  if (not world or row[0] == world) and (not location or row[1] == location)
                  and (not dungeon or row[2] == dungeon)]
    return {"schemaVersion": 1, "available": True, "kind": "campaign", "total": len(candidates),
            "offset": offset, "limit": limit,
            "stages": [stage_entry(row) for row in candidates[offset:offset + limit]]}


def selection(content_id):
    if type(content_id) is not int:
        raise ValueError("Choose a visible campaign stage.")
    source = next((row for row in visible_stages()
                   if campaign_lands.stage_id(row[0], row[1], row[2], row[4]) == content_id), None)
    if source is None:
        raise ValueError("Choose a visible campaign stage; hidden Trials entries are not selectable.")
    return stage_entry(source)


def slice_response(response, wave):
    """Start a disposable battle at a selected authored round, without clears."""
    result = copy.deepcopy(response)
    quest = result.get("questInfo", {})
    scenes = quest.get("SCENE", 0)
    if type(wave) is not int or type(scenes) is not int or not 1 <= wave <= scenes <= 5:
        raise ValueError("Choose a round present in this campaign stage.")
    if quest.get("MISSION_TYPE") == 3 and wave != 1:
        raise ValueError("Door missions have one round.")
    original = copy.deepcopy(quest)
    quest["SCENE"] = scenes - wave + 1
    for dst in range(1, 6):
        src = dst + wave - 1
        for slot in range(1, 5):
            quest[f"{dst}_{slot}"] = original.get(f"{src}_{slot}", 0) if src <= scenes else 0
        for slot in range(1, 4):
            for field in ("TYPE", "NUM", "POS"):
                key = f"O{slot}_{field}_{dst}"
                # Preserve the recovered sparse obstacle field contract.
                if key in original or f"O{slot}_{field}_{src}" in original:
                    quest[key] = original.get(f"O{slot}_{field}_{src}", 0) if src <= scenes else 0
    active_ids = {quest[f"{w}_{s}"] for w in range(1, 6) for s in range(1, 5)}
    quest["monster"] = [row for row in quest.get("monster", []) if row.get("monsterId") in active_ids]
    result["obstacle"] = {k: v for k, v in quest.items() if k.startswith(("O1_", "O2_", "O3_"))}
    return result
