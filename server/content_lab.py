"""Account-admitted, zero-economy puzzle practice contracts.

Call under the existing per-player lock. No imports from server.py, I/O,
credentials, real-card edits or reward functions occur here. The router MUST
intercept before normal quest/account-mutation dispatch. Unknown/stale session
tokens fail closed. Expiry never silently converts practice into a real quest.
"""
from __future__ import annotations

import copy
import secrets

MIN_CLIENT_BUILD = 210
SESSION_SECONDS = 30 * 60
SCHEMA_VERSION = 1
PRACTICE_CONTEXT = {"world": 1, "location": 1, "dungeon": 1, "stage": 1, "stageId": 1101}

# native config, player-facing name, instruction-level runtime/overlay mapping,
# initial count, concise test rule. These are config IDs, not runtime block IDs.
_BLOCK_ROWS = (
    (1, "Chain: one lock", 0, 1, 1, "Connect or hit with a skill to remove the lock."),
    (2, "Chain: two locks", 0, 1, 2, "Remove both locks before the block can clear."),
    (3, "Chain: three locks", 0, 1, 3, "Remove all three locks before the block can clear."),
    (4, "Devil: three turns", 10, 0, 3, "Drop the Devil before its counter expires."),
    (5, "Devil: five turns", 10, 0, 5, "Drop the Devil before its counter expires."),
    (6, "Holy Water: three turns", 9, 0, 3, "Drop it in time to damage the enemies."),
    (7, "Holy Water: five turns", 9, 0, 5, "Drop it in time to damage the enemies."),
    (8, "Ivy", 0, 2, 0, "Remove spreading Ivy with a skill."),
    (9, "Ice", 0, 3, 0, "Break the ice with a skill to expose the Super Skill Block."),
    (10, "Iron", 11, 0, 0, "A fixed obstacle that cannot be connected or destroyed."),
    (11, "Devil's Potion", 13, 0, 0, "Remove it with a skill; dropping it heals the enemies."),
    (12, "Hammer", 14, 0, 0, "Tap it, then choose nearby matching blocks."),
    (13, "Black Hole: five", 12, 0, 5, "Tap it, then connect five blocks regardless of color."),
    (14, "Black Hole: seven", 12, 0, 7, "Tap it, then connect seven blocks regardless of color."),
    (15, "Cracked Skull", 15, 0, 3, "Remove it with a skill before its counter expires."),
    (16, "Bubble", 16, 0, 0, "Pop nearby blocks to remove it."),
    (17, "Changing Eye", 0, 4, 0, "Watch its change at each turn."),
    (18, "Shield", 19, 0, 5, "Drop it to protect the party."),
    (19, "Paint Brush", 18, 0, 0, "Choose a color to change the board."),
    (20, "Ignition", 17, 0, 0, "Connect it to ignite nearby blocks."),
    (21, "Double Effect", 0, 6, 0, "Clear normal blocks within its marked region."),
    (22, "Bone", 0, 5, 0, "Stop spreading bones before five combine into a three-turn Cracked Skull."),
    (23, "Wood", 20, 0, 0, "A fixed obstacle removed with a skill."),
    (24, "Attack Boost", 21, 0, 0, "Use a skill to clear it and boost attack."),
    (25, "Movable Skill", 0, 8, 0, "Swap it with a normal block to line up a skill."),
    (26, "Color Pipe", 0, 7, 0, "Watch the color conversion each turn."),
    (27, "Red Rage", 22, 0, 0, "Clear matching-color blocks together with this fixed multiplier."),
    (28, "Blue Rage", 23, 0, 0, "Clear matching-color blocks together with this fixed multiplier."),
    (29, "Green Rage", 24, 0, 0, "Clear matching-color blocks together with this fixed multiplier."),
    (30, "Yellow Rage", 25, 0, 0, "Clear matching-color blocks together with this fixed multiplier."),
    (31, "Smokescreen", 26, 0, 0, "Hit it with a skill to stop enemies one turn from attacking."),
    (32, "Combo Door", 0, 10, 0, "Open with one skill; hit again before that combo ends."),
    (33, "Enemy Rage", 27, 0, 0, "The first skill hit powers up the enemies. Hit it again to disable it. The power-up ends when no active Enemy Rage Blocks remain."),
    (34, "Revolving Cannon", 28, 0, 0, "It fires chains each turn; drop it to remove it."),
    (35, "Gold Weight: three turns", 29, 0, 3, "Drop it, or wait for its three-turn counter to expire."),
    (36, "Gold Weight: five turns", 29, 0, 5, "Drop it, or wait for its five-turn counter to expire."),
    (37, "Gold Weight: permanent", 29, 0, -1, "Drop it; this version has no expiry."),
    (38, "Silver Weight", 30, 0, -1, "Drop it; this version has no expiry."),
    (39, "Ghost: three turns", 31, 0, 3, "Test skill resistance and its three-turn expiry."),
    (40, "Ghost: permanent", 31, 0, -1, "Test skill resistance; this version has no expiry."),
)
BLOCKS = tuple({"id": i, "name": name, "runtime": runtime, "overlay": overlay,
                "count": count, "description": desc, "gameplayVerified": False}
               for i, name, runtime, overlay, count, desc in _BLOCK_ROWS)
SKILLS = (
    {"id": 31, "name": "Joint Attack", "description": "The party attacks together."},
    {"id": 32, "name": "Painter", "description": "Create up to two Paint Brush blocks."},
    {"id": 33, "name": "Sleep", "description": "Put one target enemy to sleep."},
    {"id": 34, "name": "Time Bomb", "description": "Set an attack bomb with a two-turn delay."},
)


class LabRejected(ValueError):
    pass


def admitted(profile, *, enabled, build):
    return (enabled is True and type(build) is int and build >= MIN_CLIENT_BUILD
            and isinstance(profile, dict) and profile.get("profileClass") == "qa")


def catalog(profile, *, enabled, build, state=None):
    allowed = admitted(profile, enabled=enabled, build=build)
    result = {"schemaVersion": 1, "kind": "contentLab", "available": allowed,
            "description": "Practice uses temporary battle effects. No stamina, rewards or collection changes.",
            "blocks": copy.deepcopy(BLOCKS) if allowed else [],
            "skills": copy.deepcopy(SKILLS) if allowed else [],
            "sessionSeconds": SESSION_SECONDS}
    current = session(state)
    if allowed and current:
        result["session"] = public_session(current)["session"]
    return result


def session(state):
    modes = state.get("modes", {}) if isinstance(state, dict) else {}
    row = modes.get("contentLab") if isinstance(modes, dict) else None
    return row if isinstance(row, dict) and row.get("schemaVersion") == 1 else None


def start(state, profile, kind, content_id, *, enabled, build, now,
          campaign_entry=None, campaign_response=None, wave=1):
    if not admitted(profile, enabled=enabled, build=build):
        raise LabRejected("Practice is available only to server-approved testers on this build.")
    if type(content_id) is not int or kind not in ("block", "skill", "campaign"):
        raise LabRejected("Choose a known practice entry.")
    rows = BLOCKS if kind == "block" else SKILLS
    selected = (campaign_entry if kind == "campaign"
                else next((row for row in rows if row["id"] == content_id), None))
    if selected is None:
        raise LabRejected("Unknown practice entry.")
    if kind == "campaign":
        if (not isinstance(selected, dict) or selected.get("id") != content_id
                or not isinstance(selected.get("context"), dict)
                or not isinstance(campaign_response, dict)
                or not isinstance(campaign_response.get("questInfo"), dict)):
            raise LabRejected("Campaign practice resources are unavailable.")
        quest = campaign_response["questInfo"]
        if (type(wave) is not int or not 1 <= wave <= selected.get("waveCount", 0)
                or not isinstance(quest.get("monster"), list)
                or (not quest["monster"] and quest.get("MISSION_TYPE") != 3)):
            raise LabRejected("Campaign practice round is unavailable.")
    if state.get("quest", {}).get("activeAttempt"):
        raise LabRejected("Finish or abandon your current quest before starting practice.")
    old = session(state)
    if old and old.get("state") in ("armed", "active"):
        raise LabRejected("Stop the current practice before choosing another entry.")
    row = {"schemaVersion": 1, "sessionId": secrets.token_hex(16), "kind": kind,
           "contentId": content_id, "name": selected["name"], "state": "armed",
           "createdAt": int(now), "expiresAt": int(now) + SESSION_SECONDS,
           "context": dict(PRACTICE_CONTEXT)}
    # Synthetic test observations/checkpoints persist across practice sessions
    # only inside modes.contentLab. They never become campaign clear counters.
    if old and isinstance(old.get("testProgress"), dict):
        row["testProgress"] = copy.deepcopy(old["testProgress"])
    if kind == "campaign":
        row.update({"context": copy.deepcopy(selected["context"]),
                    "selectedStage": copy.deepcopy(selected),
                    "entryContext": dict(PRACTICE_CONTEXT), "wave": wave,
                    "waveCount": selected["waveCount"],
                    "previousStageId": selected.get("previousStageId", 0),
                    "nextStageId": selected.get("nextStageId", 0),
                    "campaignResponse": copy.deepcopy(campaign_response)})
        _zero_campaign_rewards(row["campaignResponse"])
    state.setdefault("modes", {})["contentLab"] = row
    return public_session(row)


def public_session(row):
    public = {key: copy.deepcopy(value) for key, value in row.items()
              if key not in ("attackResponse", "campaignResponse")}
    return {"schemaVersion": 1, "kind": "contentLab", "available": True,
            "session": public, "practice": True, "rewards": False,
            "instruction": ("Launch the selected campaign practice. Its outcomes affect only this test session."
                            if row.get("kind") == "campaign" else
                            "Return to the game and enter the first Windy Forest quest. Stop practice before playing normally.")}


def _bound(state, token, now, *, allow_closed=False):
    row = session(state)
    if (not row or not isinstance(token, str) or len(token) != 32
            or not secrets.compare_digest(row.get("sessionId", ""), token)):
        raise LabRejected("Practice session is no longer valid. Stop practice and return to the main menu.")
    if not allow_closed and (row.get("state") not in ("armed", "active") or int(now) >= row["expiresAt"]):
        raise LabRejected("Practice has ended. Return to the main menu and stop practice.")
    return row


def stop(state, token, *, now):
    row = _bound(state, token, now, allow_closed=True)
    row.update({"state": "closed", "closedAt": int(now)})
    row.pop("attackResponse", None)
    row.pop("campaignResponse", None)
    return public_session(row)


def intercept_kind(state, endpoint, token, *, now):
    """Return None only when ordinary routing is safe; raise to reject otherwise.

    The host attaches the session token to all quest lifecycle requests. The
    router must also invoke this for stamina wine/items during an active lab.
    A stale token is never allowed to fall through to normal economic routes.
    """
    row = session(state)
    active = row and row.get("state") in ("armed", "active")
    if not token and not active:
        return None
    endpoint = str(endpoint).rsplit("/", 1)[-1]
    if not endpoint.startswith(("quest_", "questnew_", "stamina_")):
        return None
    bound = _bound(state, token, now, allow_closed=True)
    if endpoint in ("quest_fail", "questnew_fail", "quest_clear", "questnew_clear"):
        return "finish"
    _bound(state, token, now)
    if endpoint in ("quest_attack", "questnew_attack"):
        return "attack"
    if endpoint in ("quest_continuequest", "questnew_continuequest"):
        raise LabRejected("Restart practice from the main menu; practice never spends Gems.")
    raise LabRejected("This action is unavailable during practice. Stop practice from Game Tools first.")


def attack_payload(state, token, base_response, *, now):
    """Overlay a non-mutating first-quest payload, retaining native model shape."""
    row = _bound(state, token, now)
    if row.get("state") == "active" and isinstance(row.get("attackResponse"), dict):
        return copy.deepcopy(row["attackResponse"])
    if row["kind"] == "campaign":
        frozen = row.get("campaignResponse")
        if not isinstance(frozen, dict):
            raise LabRejected("The selected campaign snapshot is unavailable. Start a new practice session.")
        result = copy.deepcopy(frozen)
        marker = {"schemaVersion": 1, "sessionId": row["sessionId"], "kind": "campaign",
                  "contentId": row["contentId"], "expiresAt": row["expiresAt"], "noRewards": True,
                  "temporaryUnitSkill": 0, "context": copy.deepcopy(row["context"]),
                  "originalWaveOffset": row["wave"] - 1, "originalWaveCount": row["waveCount"]}
        result["contentLab"] = marker
        result["questInfo"]["contentLab"] = copy.deepcopy(marker)
        row.update({"state": "active", "attackResponse": copy.deepcopy(result)})
        return result
    result = copy.deepcopy(base_response)
    quest = result.get("questInfo")
    if not isinstance(quest, dict) or not isinstance(quest.get("monster"), list) or not quest["monster"]:
        raise LabRejected("Practice encounter resources are unavailable.")
    quest.update({"STAGE_TYPE": 0, "MISSION_TYPE": 0, "SCENE": 1, "B1": 1,
                  "STAGE_ID": 1101, "stage_id": 1101, "STAGE": 1, "stage": 1,
                  "MISSION_INFO": {}, "GET_GOLD": 0, "reward": {"type": 0, "value": 0}})
    for key in list(quest):
        if key.startswith(("O1_", "O2_", "O3_")):
            quest[key] = 0
    # The base first-stage contract contains APK-proven monster 1. Keeping its
    # fields avoids manufacturing model relationships or a boss art namespace.
    enemy = next((copy.deepcopy(enemy) for enemy in quest["monster"] if enemy.get("monsterId") == 1), None)
    if enemy is None:
        raise LabRejected("Practice requires the verified first-stage monster.")
    enemy.update({"hp": 1000000, "atk": 1, "turn": 3,
                  "o1Type": 0, "o1Num": 0, "o1Pos": 0,
                  "o2Type": 0, "o2Num": 0, "o2Pos": 0,
                  "o3Type": 0, "o3Num": 0, "o3Pos": 0})
    quest["monster"] = [enemy]
    for wave in range(1, 6):
        for slot in range(1, 5):
            quest[f"{wave}_{slot}"] = 1 if wave == slot == 1 else 0
    if row["kind"] == "block":
        config = row["contentId"]
        quest.update({"O1_TYPE_1": config, "O1_NUM_1": 1, "O1_POS_1": 32})
        enemy.update({"o1Type": config, "o1Num": 1, "o1Pos": 32})
    marker = {"schemaVersion": 1, "sessionId": row["sessionId"], "kind": row["kind"],
              "contentId": row["contentId"], "expiresAt": row["expiresAt"],
              "noRewards": True, "temporaryUnitSkill": row["contentId"] if row["kind"] == "skill" else 36}
    result["contentLab"] = marker
    quest["contentLab"] = copy.deepcopy(marker)
    result["obstacle"] = {key: value for key, value in quest.items() if key.startswith(("O1_", "O2_", "O3_"))}
    row.update({"state": "active", "attackResponse": copy.deepcopy(result)})
    return result


def _zero_campaign_rewards(response):
    quest = response["questInfo"]
    quest.update({"GET_GOLD": 0, "reward": {"type": 0, "value": 0}})
    # Do not advertise grants even if the ordinary callback grows new previews.
    for key in ("reward", "gainedReward", "rewardTable"):
        response.pop(key, None)
    for key in ("gainedGold", "gainedExp"):
        if key in response:
            response[key] = 0


def validate_attack_context(row, context):
    allowed = [PRACTICE_CONTEXT]
    if row.get("kind") == "campaign":
        allowed.append(row["context"])
    if not any(all(context.get(key) == candidate.get(key)
                   for key in ("world", "location", "dungeon", "stage", "stageId"))
               for candidate in allowed):
        raise LabRejected("Launch the selected practice stage from Game Tools.")


def test_progress(state, token, operation, *, now):
    # Reading/restoring synthetic observations remains useful after a battle
    # closes. It still requires the exact stored nonce and router QA gates.
    row = _bound(state, token, now, allow_closed=True)
    if row.get("kind") != "campaign":
        raise LabRejected("Campaign practice is required for test checkpoints.")
    progress = row.setdefault("testProgress", {"stages": {}, "checkpoint": None})
    if operation == "checkpoint":
        progress["checkpoint"] = copy.deepcopy(progress.get("stages", {}))
    elif operation == "restore":
        if not isinstance(progress.get("checkpoint"), dict):
            raise LabRejected("Create a test checkpoint first.")
        progress["stages"] = copy.deepcopy(progress["checkpoint"])
    elif operation == "reset":
        progress["stages"] = {}
    elif operation != "status":
        raise LabRejected("Unknown test progress action.")
    return {"schemaVersion": 1, "kind": "campaign", "practice": True, "noRewards": True,
            "sessionId": token, "testProgress": copy.deepcopy(progress)}


def finish_payload(state, token, user_info, *, now, outcome="unknown"):
    row = _bound(state, token, now, allow_closed=True)
    if row.get("kind") == "campaign" and row.get("state") == "active":
        progress = row.setdefault("testProgress", {"stages": {}, "checkpoint": None})
        record = progress.setdefault("stages", {}).setdefault(str(row["contentId"]),
                    {"wins": 0, "losses": 0, "lastOutcome": "unknown"})
        if outcome in ("win", "lose"):
            record["wins" if outcome == "win" else "losses"] += 1
        record.update({"lastOutcome": outcome, "startWave": row["wave"], "lastAt": int(now)})
    row.update({"state": "closed", "closedAt": int(now)})
    row.pop("attackResponse", None)
    row.pop("campaignResponse", None)
    reward = {"card": [], "item": [], "stone": [], "gold": 0, "exp": 0}
    context = row["context"]
    native_id = context.get("nativeStageId", context["stageId"])
    result = {**context, "stageId": native_id, "STAGE_ID": native_id, "levelUp": False,
              "reward": reward, "gainedReward": copy.deepcopy(reward), "gainedGold": 0, "gainedExp": 0,
              "accountInfo": copy.deepcopy(user_info), "userInfo": copy.deepcopy(user_info),
              "nextDungeon": [], "stone": {"list": []}, "allClear": False, "localClear": 0,
              "mission": 0, "clear": 0, "contentLab": {"sessionId": token, "closed": True, "noRewards": True},
              "monsterDiscovery": {"monsterIds": [], "newMonsterIds": [], "goldAwarded": 0}}
    for key in ("level", "exp", "nextExp", "stamina", "maxStamina", "battleGauge", "maxBattleGauge", "cash", "gem", "money"):
        result[key] = user_info.get(key, 0)
    return result
