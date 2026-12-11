from __future__ import annotations

"""Offline, deterministic campaign reconstruction; never run on a request path.

The reviewed production manifest is the runtime authority. This module writes
explicit decisions into that manifest, preserving Land 1 encounter/economy
inheritance and separating observed fields from designed additions.
"""

import copy
import hashlib
import json
import random
from pathlib import Path
from typing import Any

VERSION = "campaign-reconstruction-20260905-v1"
SEED = 20260905
DATA_ROOT = Path(__file__).resolve().parent / "campaign_data"
SPEC_PATH = DATA_ROOT / "reconstruction_20260905.json"
CELL_ORDER = (32, 53, 22, 63, 41, 14, 74, 35, 55)
BLOCK_NAMES = {
    1: "Chain", 2: "Double Chain", 3: "Triple Chain", 4: "Devil (3 turns)",
    5: "Devil (5 turns)", 6: "Holy Water (3 turns)", 7: "Holy Water (5 turns)",
    8: "Ivy", 9: "Ice", 10: "Iron", 11: "Devil's Potion", 12: "Hammer",
    13: "Black Hole (5 turns)", 14: "Black Hole (7 turns)", 15: "Cracked Skull",
    16: "Bubble", 17: "Changing Eye", 18: "Shield", 19: "Paint Brush",
    20: "Ignition", 21: "Double Effect", 22: "Bone", 23: "Wood",
    24: "Attack Boost", 25: "Movable Skill", 26: "Pipe", 27: "Red Rage",
    28: "Blue Rage", 29: "Green Rage", 30: "Yellow Rage", 31: "Smokescreen",
    32: "Combo Door", 33: "Enemy Rage", 34: "Revolving Cannon",
    35: "Gold Weight (3 turns)", 36: "Gold Weight (5 turns)",
    37: "Gold Weight", 38: "Silver Weight", 39: "Ghost (3 turns)", 40: "Ghost",
}

# Six explicit dungeon lessons per region. Numbers are native configurations;
# a tuple is (configuration, count). They are intentionally short recipes,
# with recovery tools alongside later hazards. Video evidence overrides them.
CURRICULA = {
    (1, 1): [[(23, 1)], [(23, 2)], [(8, 1)], [(8, 2)], [(1, 1)], [(1, 1), (23, 1)]],
    (1, 2): [[(1, 2)], [(23, 2)], [(10, 1)], [(1, 2), (12, 1)], [(18, 1)], [(10, 1), (12, 1)]],
    (1, 3): [[(10, 1)], [(25, 1)], [(1, 2)], [(19, 1)], [(23, 2), (12, 1)], [(21, 1)]],
    (1, 4): [[(8, 1)], [(8, 2)], [(22, 1)], [(22, 2)], [(1, 2), (12, 1)], [(8, 1), (19, 1)]],
    (1, 5): [[(9, 1)], [(9, 2)], [(9, 2), (12, 1)], [(16, 1)], [(2, 1)], [(9, 2), (21, 1)]],
    (1, 6): [[(20, 1)], [(5, 1)], [(7, 1)], [(5, 1), (7, 1)], [(15, 1)], [(20, 1), (18, 1)]],
    (1, 7): [[(8, 2)], [(22, 2)], [(15, 1), (6, 1)], [(21, 1)], [(16, 2)], [(8, 2), (19, 1)]],
    (1, 8): [[(35, 1)], [(36, 1)], [(37, 1)], [(25, 1)], [(35, 1), (12, 1)], [(36, 1), (26, 1)]],
    (1, 9): [[(16, 2)], [(26, 1)], [(19, 1)], [(6, 1)], [(38, 1)], [(26, 1), (16, 1)]],
    (1, 10): [[(17, 1)], [(18, 1)], [(19, 1)], [(32, 1)], [(17, 1), (21, 1)], [(32, 1), (19, 1)]],
    (1, 11): [[(29, 1)], [(8, 2)], [(22, 2)], [(24, 1)], [(29, 1), (19, 1)], [(8, 2), (21, 1)]],
    (1, 12): [[(4, 1)], [(27, 1)], [(28, 1)], [(30, 1)], [(33, 1), (21, 1)], [(2, 1), (24, 1)]],
    (1, 13): [[(20, 1)], [(27, 1)], [(31, 1)], [(3, 1), (12, 1)], [(11, 1), (7, 1)], [(39, 1), (21, 1)]],
    (2, 1): [[(34, 1)], [(23, 2)], [(34, 1), (1, 1)], [(16, 1), (26, 1)], [(34, 1), (12, 1)], [(34, 1), (1, 2)]],
    (2, 2): [[(1, 2)], [(39, 1)], [(22, 2)], [(31, 1)], [(15, 1), (6, 1)], [(40, 1), (12, 1)]],
    (2, 3): [[(8, 2)], [(23, 2)], [(21, 1)], [(17, 1)], [(8, 2), (29, 1)], [(8, 1), (23, 2)]],
    (2, 4): [[(23, 2)], [(25, 1)], [(1, 2)], [(18, 1)], [(23, 2), (25, 1)], [(2, 2), (12, 1)]],
    (2, 5): [[(10, 1), (12, 1)], [(26, 1)], [(26, 1)], [(34, 1)], [(20, 1), (18, 1)], [(34, 1), (26, 1), (10, 1)]],
    (2, 6): [[(8, 2)], [(6, 1)], [(17, 1)], [(30, 1)], [(8, 1), (18, 1)], [(11, 1), (7, 1)]],
    (2, 7): [[(39, 1)], [(2, 1)], [(13, 1)], [(40, 1), (18, 1)], [(14, 1), (25, 1)], [(33, 1), (21, 1)]],
    (2, 8): [[(24, 1)], [(27, 1)], [(28, 1)], [(29, 1)], [(30, 1)], [(2, 2), (18, 1)]],
    (2, 9): [[(26, 1)], [(22, 2)], [(8, 2)], [(22, 2)], [(15, 1), (6, 1)], [(2, 2), (12, 1)]],
    (2, 10): [[(34, 1), (1, 2)], [(5, 1)], [(11, 1)], [(23, 3)], [(32, 1), (22, 2)], [(20, 1), (10, 1)]],
    (2, 11): [[(11, 1), (7, 1)], [(15, 1), (6, 1)], [(29, 1)], [(17, 1)], [(33, 1), (18, 1)], [(20, 1), (21, 1)]],
    (2, 12): [[(35, 1)], [(36, 1)], [(25, 1), (38, 1)], [(13, 1), (18, 1)], [(14, 1), (25, 1)], [(37, 1), (38, 1), (12, 1)]],
    (2, 13): [[(34, 1), (1, 2)], [(8, 2), (29, 1)], [(26, 1), (10, 1), (12, 1)], [(40, 1), (7, 1)], [(32, 1), (21, 1)], [(38, 1), (25, 1)]],
    (3, 1): [[(2, 2), (12, 1)], [(34, 1), (23, 2)], [(22, 2), (6, 1)], [(32, 1), (21, 1)], [(26, 1), (10, 1)], [(40, 1), (18, 1)]],
    (3, 2): [[(9, 2)], [(9, 2), (12, 1)], [(16, 2), (28, 1)], [(9, 2), (18, 1)], [(2, 2), (6, 1)], [(9, 3), (25, 1)]],
    (3, 3): [[(20, 1), (18, 1)], [(22, 2), (6, 1)], [(27, 1), (21, 1)], [(4, 1), (7, 1)], [(3, 1), (12, 1)], [(20, 1), (31, 1), (24, 1)]],
    (3, 4): [[(35, 1), (25, 1)], [(36, 1), (12, 1)], [(37, 1), (38, 1)], [(13, 1), (18, 1)], [(26, 1), (19, 1)], [(14, 1), (25, 1), (21, 1)]],
    (3, 5): [[(8, 2), (29, 1)], [(2, 2), (12, 1)], [(9, 2), (28, 1)], [(17, 1), (30, 1)], [(32, 1), (21, 1)], [(33, 1), (24, 1), (18, 1)]],
}

KNOWN_DOORS = {(2, 9, 1, 5), (2, 9, 4, 5), (2, 9, 6, 5)}
KNOWN_RESCUES = {(2, 10, 1, 5)}
PRESERVED_LESSONS = {(1, 2, 1, 2), (1, 4, 2, 3), (1, 5, 3, 3),
                     (1, 8, 4, 4), (2, 3, 3, 3), (2, 5, 3, 3), (2, 9, 4, 2)}


def iter_stages(data: dict[str, Any]):
    for land in data["lands"]:
        for location in land["locations"]:
            for dungeon in location["dungeons"]:
                for stage in dungeon["stages"]:
                    yield (land["land"], location["location"], dungeon["dungeon"], stage["stage"]), stage


def is_visible(key: tuple[int, int, int, int]) -> bool:
    return key[0] != 3 or key[3] in (1, 2, 3, 6)


def native_current_id(key: tuple[int, int, int, int]) -> int:
    land, location, dungeon, stage = key
    if land == 3:
        if not is_visible(key):
            raise ValueError("Trials content stages 4 and 5 have no native selector ID")
        return 936 + (location - 1) * 24 + (dungeon - 1) * 4 + (4 if stage == 6 else stage)
    return (468 if land == 2 else 0) + (location - 1) * 36 + (dungeon - 1) * 6 + stage


def recipe(records, *, confidence="low_guess", wave=1, positions=None):
    """Split counts at three cells per O slot; never overflow native fields."""
    result, cursor = [], 0
    cells = list(positions or CELL_ORDER)
    for native_type, count in records:
        while count:
            chunk = min(count, 3)
            wires = cells[cursor:cursor + chunk]
            if len(wires) != chunk:
                raise ValueError("recipe has more cells than supplied positions")
            result.append({
                "registry_id": f"native_config_{native_type:02d}", "wave": wave,
                "native_type": native_type, "count": chunk,
                "cells": [{"column": cell // 10, "row": cell % 10} for cell in wires],
                "confidence": confidence, "mapping_confidence": "confirmed_native",
                "native_emission": True,
            })
            count -= chunk
            cursor += chunk
    if len(result) > (3 if wave == 1 else 1):
        raise ValueError(f"recipe exceeds native wave {wave} slot capacity")
    return result


def _note(row, **values):
    row.setdefault("reconstruction", {}).update(values)
    if VERSION not in row["provenance"]:
        row["provenance"].append(VERSION)


def _monster_stats(mid, master, existing=None):
    native = master[mid]
    # Native master values are build-bound; footage confirms HP/countdowns for
    # the bound observed rows, but does not independently recover every ATK.
    row = copy.deepcopy(existing or {})
    row.update(monsterId=mid, name=native["NAME_EN"], level=native["LV"],
               size=native["SIZE"], aType=native["A_TYPE"], atk=native["ATK"],
               hp=native["HP"], turn=native["TURN"], weak=native["WEAK"])
    return row


def _apply_observation(row, observation, master):
    encounter = row["encounter"]
    waves = copy.deepcopy(encounter["waves"])
    count = observation["wave_count"]
    boss = encounter["boss_id"]
    if "waves" in observation:
        waves = copy.deepcopy(observation["waves"])
    else:
        ordinary = waves[:-1] if boss else waves
        desired = count - (1 if boss else 0)
        while len(ordinary) < desired:
            ordinary.append(copy.deepcopy(ordinary[len(ordinary) % len(waves)]))
        waves = ordinary[:desired] + ([waves[-1]] if boss else [])
        if observation.get("first_wave"):
            waves[0] = observation["first_wave"]
        if observation.get("last_wave"):
            waves[-1] = observation["last_wave"]
    encounter["waves"] = waves
    confirmed = set(observation.get("first_wave", [])) | set(observation.get("last_wave", []))
    if "waves" in observation:
        confirmed.update(mid for wave in waves for mid in wave)
    stats = encounter["monster_stats"]
    for mid in {mid for wave in waves for mid in wave}:
        if mid in confirmed:
            stats[str(mid)] = _monster_stats(mid, master, stats.get(str(mid)))
        elif str(mid) not in stats:
            stats[str(mid)] = _monster_stats(mid, master)
    encounter["monster_stats"] = {str(mid): stats[str(mid)] for mid in sorted({mid for wave in waves for mid in wave})}
    if observation.get("boss_hp") and boss:
        stats[str(boss)] = _monster_stats(boss, master)
        stats[str(boss)]["hp"] = observation["boss_hp"]
        encounter["monster_stats"][str(boss)] = stats[str(boss)]
        hp = observation["boss_hp"]
        row["objective"]["boss"]["hp"] = hp
        row["objective"]["boss"]["damage_objectives"] = [
            {"damage_type": tier, "amount": round(hp * tier / 4)} for tier in range(1, 5)]
    if observation.get("background"):
        row["background"].update(id=observation["background"], confidence="confirmed_external")
    if "recipe" in observation:
        row["special_blocks"] = recipe(observation["recipe"], confidence=observation.get("recipe_confidence", "confirmed_external"),
                                       positions=observation.get("positions"))
        for block in row["special_blocks"]:
            block["position_confidence"] = "confirmed_external" if observation.get("positions") else "low_guess"
    row["economy"]["stamina"] = observation.get("stamina", 40)
    # EXP differs across video eras; preserve existing base EXP, record samples.
    if observation.get("clear_gold") is not None:
        row["economy"]["gold"] = observation["clear_gold"]
    _note(row, video=copy.deepcopy(observation),
          encounter_evidence="Only the listed first/final waves, wave count and HP are footage-bound; intervening waves remain reconstruction.",
          observed_native_stat_ids=sorted(confirmed),
          recipe_evidence="Stable opening board; original O fields versus native initialization is unresolved.")


def reconstruct(data: dict[str, Any], *, spec=None, master=None) -> dict[str, Any]:
    """Return a complete authored copy. Reapplying the same version is a no-op."""
    result = copy.deepcopy(data)
    if result.get("reconstruction", {}).get("version") == VERSION:
        return result
    spec = spec or json.loads(SPEC_PATH.read_text(encoding="utf-8"))
    master = master or {row["MONSTER_ID"]: row for row in json.loads(
        (DATA_ROOT.parent / "game_data" / "monster.json").read_text(encoding="utf-8-sig"))["MONSTER"]}
    index = dict(iter_stages(result))
    old_wire = {}
    for key, row in index.items():
        old_wire[key] = copy.deepcopy(row["special_blocks"])
        # Existing data called the column 'row'. Swap labels, preserve every
        # previous packed decimal cell before any intentionally changed recipe.
        if result.get("editing_policy", {}).get("native_coordinate_format") != "column_row":
            for block in row["special_blocks"]:
                for cell in block["cells"]:
                    cell["row"], cell["column"] = cell["column"], cell["row"]
        _note(row, visible=is_visible(key), current_native_stage_id=native_current_id(key) if is_visible(key) else None)

    # The four-wave video fixture was Kitchen S1, not the S5 rescue route.
    s1, s5 = index[(2, 10, 1, 1)], index[(2, 10, 1, 5)]
    if s5["encounter"]["confidence"] == "confirmed_external":
        s1["encounter"] = copy.deepcopy(s5["encounter"])
        normal_economy = copy.deepcopy(index[(2, 10, 1, 4)]["economy"])
        s1["economy"] = copy.deepcopy(s5["economy"])
        s1["economy"]["first_clear"]["replay_key"] = f"quest_stage:{s1['stage_id']}"
        s5["economy"] = normal_economy
        s5["economy"]["first_clear"]["replay_key"] = f"quest_stage:{s5['stage_id']}"
        s5["encounter"] = copy.deepcopy(index[(2, 10, 1, 4)]["encounter"])
        for policy in (s1["economy"]["first_clear"], s1["economy"].get("repeat_clear", {})):
            for reward in policy.get("rewards", []):
                reward["source"] = "video_white_island_kitchen_stage1"
    _note(s1, binding_correction="CSg19ytMStw 03:50 is STAGE 1 / 1/4; old Stage 5 reference corrected.")

    # Remove the former local Combo Door placeholder on an ordinary Sewer S4.
    index[(2, 9, 4, 4)]["objective"] = copy.deepcopy(index[(2, 9, 4, 3)]["objective"])

    for key, row in index.items():
        if key not in PRESERVED_LESSONS:
            row["special_blocks"] = []
        land, location, dungeon, stage = key
        if land == 2:
            bg = 30 if location == 11 else 31 if location == 12 else 27 if location == 9 and dungeon <= 5 else None
            if location == 7 and dungeon in (4, 5):
                bg = 31 if dungeon == 4 else 25
            if location == 10 and dungeon == 5:
                bg = 7
            if bg:
                row["background"].update(id=bg, confidence="high_best_fit")
                _note(row, background_evidence="Original atlas visual best fit; historical stage assignment not recovered.")

    # Every region has six visible teaching placements. Retain the established
    # reviewed placements, then integrate mixtures after a single-block lesson.
    curriculum_rows = []
    for (land, location), dungeon_recipes in CURRICULA.items():
        for dungeon, lesson in enumerate(dungeon_recipes, 1):
            existing = sorted(key for key in PRESERVED_LESSONS if key[:3] == (land, location, dungeon))
            stage = existing[0][3] if existing else (2 + (dungeon % 2) if land == 3 else 2 + (dungeon - 1) // 2)
            key = (land, location, dungeon, stage)
            row = index[key]
            if key not in PRESERVED_LESSONS:
                row["special_blocks"] = recipe(lesson)
            lesson_types = list(dict.fromkeys(block["native_type"] for block in row["special_blocks"]))
            _note(row, lesson={"title": " / ".join(BLOCK_NAMES[t] for t in lesson_types),
                              "native_types": lesson_types, "confidence": "designed",
                              "region": location, "dungeon": dungeon})
            curriculum_rows.append({"key": list(key), "native_stage_id": native_current_id(key), "recipe": lesson})

    # Recall dungeons keep their chosen boss, with ordinary enemies from the
    # matching family. Upgraded bosses no longer recur as incidental trash.
    recall_pools = {
        (2, 13): [[211, 212, 213, 214], [232, 233, 234, 238, 239], [253, 254, 255, 256, 260],
                  [280, 281, 282, 283, 287], [313, 314, 315, 320, 321], [339, 340, 341, 342, 346]],
        (3, 1): [[211, 213, 214, 219], [243, 244, 245, 249], [266, 269, 274, 275, 276],
                 [291, 295, 296, 300, 302], [327, 328, 329, 330, 335], [339, 340, 341, 342, 346]],
    }
    for (land, location), pools in recall_pools.items():
        for dungeon, pool in enumerate(pools, 1):
            for stage in range(1, 7):
                row = index[(land, location, dungeon, stage)]
                encounter = row["encounter"]
                for wave_index, wave in enumerate(encounter["waves"]):
                    if stage == 6 and wave_index == len(encounter["waves"]) - 1:
                        encounter["waves"][wave_index] = [encounter["boss_id"]]
                    else:
                        encounter["waves"][wave_index] = [pool[(stage + wave_index + slot) % len(pool)] for slot in range(len(wave))]
                template = next(iter(encounter["monster_stats"].values()))
                encounter["monster_stats"] = {
                    str(mid): (copy.deepcopy(encounter["monster_stats"].get(str(mid))) or {
                        **copy.deepcopy(template), "monsterId": mid, "name": master[mid]["NAME_EN"],
                        "size": master[mid]["SIZE"], "turn": master[mid]["TURN"]})
                    for mid in sorted({mid for wave in encounter["waves"] for mid in wave})}
                _note(row, recall_pool=pool, recall_evidence="Designed family recall; exact OG ordinary-wave roster unavailable.")

    observations = {tuple(map(int, key.split(":"))): value for key, value in spec["observations"].items()}
    for key, observation in observations.items():
        _apply_observation(index[key], observation, master)

    for key in KNOWN_RESCUES:
        index[key]["objective"] = {
            "kind": "rescue", "stage_type": 2, "native_mission_type": 2,
            "turn_limit": None, "mission_info": {"rescue_card_ids": [725, 726, 727, 728]},
            "boss": None, "confidence": "confirmed_external",
            "resident_variant_confidence": "medium_best_fit",
        }
        _note(index[key], rescue={"kind": "rescue", "candidate_native_mission_type": 2,
              "party_rule": "leader_and_three_residents", "resident_visuals": ["Spotted Dog", "Worn Toy Soldier", "Striped Cat"],
              "observed_party_hp": 14418, "contract_status": "confirmed_native_GR_card_ids_leader_class_excluded",
              "resident_card_ids": [725, 726, 727, 728], "original_card_ids": [605, 608, 611, 614], "variant_confidence": "medium_best_fit",
              "evidence": "2wCJLMYCjfU 01:52-02:14", "protect_from_door_replacement": True})

    visible = [(key, row) for key, row in index.items() if is_visible(key)]
    ordinals = {key: number for number, (key, _row) in enumerate(visible, 1)}
    rng = random.Random(SEED)
    chosen = set(KNOWN_DOORS)
    # One fixed choice per twenty visible levels. Verified special missions and
    # observed fight routes stay intact; known close OG Doors take precedence.
    for offset in range(0, len(visible), 20):
        window = visible[offset:offset + 20]
        if any(key in KNOWN_DOORS for key, row in window):
            continue
        eligible = [key for key, row in window if key[3] != 6 and key not in KNOWN_RESCUES
                    and key not in observations and key not in PRESERVED_LESSONS
                    and all(abs(ordinals[key] - ordinals[other]) >= 10 for other in chosen)]
        # Prefer an ordinary fight without a teaching recipe, preserving lesson
        # availability; only fall back to a lesson when that window has no other.
        plain = [key for key in eligible if not index[key]["special_blocks"]]
        if plain or eligible:
            chosen.add(rng.choice(plain or eligible))
    door_rows = []
    for key in sorted(chosen, key=ordinals.get):
        row, ordinal = index[key], ordinals[key]
        if key in KNOWN_DOORS:
            config = spec["known_doors"][":".join(map(str, key))]
            turns, targets = config["turns"], copy.deepcopy(config["targets"])
            row["special_blocks"] = recipe(config["recipe"], confidence=config.get("recipe_confidence", "confirmed_external"))
            for block in row["special_blocks"]:
                block["position_confidence"] = "low_guess"
            confidence = "confirmed_external"
            note = copy.deepcopy(config)
        else:
            colors = 1 if ordinal <= 40 else 2 if ordinal <= 120 else 3 if ordinal <= 250 else 4
            count = 4 if ordinal <= 120 else 5 if ordinal <= 468 else min(9, 5 + (ordinal - 468) // 145)
            turns = 8 if ordinal <= 468 else 9
            targets = [{"type": t, "count": count} for t in range(1, colors + 1)]
            hazard = [] if ordinal <= 120 else [(23, 1)] if ordinal <= 250 else [(1, 1)] if ordinal <= 468 else [(1, 2)] if ordinal <= 760 else [(2, 1), (23, 2)]
            row["special_blocks"] = recipe(hazard) if hazard else []
            confidence = "low_guess"
            note = {"source": "user_authorized_designed_cadence", "seed": SEED,
                    "target_total": colors * count, "turns": turns}
        row["objective"] = {"kind": "door", "stage_type": 3, "native_mission_type": 3,
                            "turn_limit": turns, "mission_info": {"targets": targets},
                            "boss": None, "confidence": confidence}
        _note(row, door={**note, "visible_ordinal": ordinal, "replaces_ordinary_fight": True,
                        "encounter_retained_for_rollback": True})
        door_rows.append({"key": list(key), "native_stage_id": native_current_id(key),
                          "visible_ordinal": ordinal, "turns": turns, "targets": targets,
                          "evidence": confidence})
    # Observed mission recipes can replace a proposed lesson. Keep the exposed
    # curriculum index/title synchronized with what the stage actually emits.
    for lesson in curriculum_rows:
        row = index[tuple(lesson["key"])]
        totals = {}
        for block in row["special_blocks"]:
            totals[block["native_type"]] = totals.get(block["native_type"], 0) + block["count"]
        lesson["recipe"] = [[native_type, count] for native_type, count in totals.items()]
        row["reconstruction"]["lesson"].update(
            title=" / ".join(BLOCK_NAMES[native_type] for native_type in totals),
            native_types=list(totals),
            confidence="video_guided" if "video" in row["reconstruction"] else "designed",
        )
    result["reconstruction"] = {
        "version": VERSION, "seed": SEED, "runtime_randomization": False,
        "coordinate_system": "column_1_7_row_1_5_odd_1_4_even_wire_column_then_row",
        "visible_stage_count": len(visible), "door_spacing_target": 20,
        "doors": door_rows, "curricula": curriculum_rows,
        "native_capability": {"types": list(BLOCK_NAMES), "names": BLOCK_NAMES,
                              "evidence": "content_blocks_20260905 exact ARM; Android acceptance pending"},
        "spec_sha256": hashlib.sha256(json.dumps(spec, sort_keys=True).encode()).hexdigest(),
        "preserved_land1_encounters": True, "preserved_land1_economy": True,
        "uncertainty": ["unseen waves remain reconstruction", "ambiguous visual special subtypes are not emitted",
                        "rescue base resident variants are a best fit", "Door target progression is designed, not recovered OG cadence"],
    }
    result["editing_policy"]["native_blocks"] = "Forty verified configurations; three initial slots. Legacy wave2 suffix is a refill channel requiring RAIL_SPACE, not a second-wave spawn; no reconstructed refill timing is emitted. Later blocks may arise from monsters. Android proof remains separate."
    result["editing_policy"]["native_coordinate_format"] = "column_row"
    result["editing_policy"]["land2"] = "Preserve field-scoped video evidence; remaining themed encounters and added Door cadence are reconstruction."
    # Normalize tuple recipes and numeric lookup keys to their serialized
    # representation so a read/write/rebuild comparison is truly identical.
    return json.loads(json.dumps(result))
