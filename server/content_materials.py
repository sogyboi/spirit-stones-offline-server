"""Explicit remake policy for the twelve restored EXP-material illustrations.

The archived605-616 rows have no recovered EXP/sale payout. These values were
chosen for the remake, at the user's direction, using existing material ratios.
The archive itself remains immutable. Client and server use this same overlay.
"""
from __future__ import annotations

import copy
import hashlib
import json
from collections.abc import Mapping, Sequence
from typing import Any

POLICY_VERSION = "restored-exp-materials-v1"
RESTORED_CARD_IDS = frozenset(range(605, 617))
ORIGINAL_TARGET_ROWS_SHA256 = "42f08da12a85154b9ccd9e05c6fcea858f0fe699c273a2af08310d77ba119a92"
STAGE_EXP = (18, 36, 54)
GOLD_PER_EXP_ENHANCE = 120
GOLD_PER_EXP_SALE = 144


def canonical_hash(rows: Sequence[Mapping[str, Any]]) -> str:
    targets = sorted((dict(r) for r in rows if int(r.get("CARD_ID", 0)) in RESTORED_CARD_IDS),
                     key=lambda row: int(row["CARD_ID"]))
    raw = json.dumps(targets, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def profile(card_id: int) -> dict[str, Any]:
    if card_id not in RESTORED_CARD_IDS:
        raise ValueError(f"not a restored material card: {card_id}")
    stage = (card_id - 605) % 3 + 1
    exp = STAGE_EXP[stage - 1]
    return {"card_id": card_id, "stage": stage, "exp": exp,
            "enhance_gold": exp * GOLD_PER_EXP_ENHANCE,
            "sale_gold": exp * GOLD_PER_EXP_SALE,
            "policy": POLICY_VERSION, "provenance": "explicit-remake-policy",
            "balance_anchor": "stage3 matches Smile of Princess54EXP; stages1/2 are one/two thirds",
            "grant_enabled_by_policy": False}


def restored_row(row: Mapping[str, Any]) -> dict[str, Any]:
    result = dict(row)
    material = profile(int(row["CARD_ID"]))
    # Match the native event-EXP source-only contract (type6/class5).
    result.update(C_TYPE=6, CLASS=5, ATK=0, HP=0, FORCE=0, MAX_LV=0,
                  A_TYPE=0, SK=0, SK_TURN=0, B_SK=0, S_TYPE=0,
                  C_PROBA=0, D_PROBA=0, EX_LVUP=0, EX_LVUP_01=0, EX_LVUP_02=0,
                  INVO=0, INVO_LIMIT=0, INV_PRICE=0, INV_1A=0, INV_1B=0,
                  EX_INGRE=material["exp"], ENH_PRICE=material["enhance_gold"],
                  PRICE=material["sale_gold"])
    description = (f"EXP material. Use as an Enhance ingredient to give {material['exp']} EXP "
                   f"for {material['enhance_gold']:,} Gold. Cannot join a party or evolve. "
                   "Restored for this remake.")
    # Original descriptions for these rows are all empty. English fallback is
    # explicit across locales; it does not claim recovered translations.
    for key in tuple(result):
        if key.startswith("DSC_"):
            result[key] = description
    return result


def apply_to_rows(rows: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Defensive, hash-bound, idempotent overlay; reject partial/unknown masters."""
    ids = [int(r.get("CARD_ID", 0)) for r in rows]
    if len(ids) != len(set(ids)) or not RESTORED_CARD_IDS.issubset(ids):
        raise ValueError("restored material overlay requires unique rows for all twelve cards")
    targets = [r for r in rows if int(r["CARD_ID"]) in RESTORED_CARD_IDS]
    if canonical_hash(targets) != ORIGINAL_TARGET_ROWS_SHA256:
        # An already-applied row must exactly equal the policy projection.
        # The original fixed identity/name fields are pinned separately below.
        if any(dict(r) != restored_row(r) for r in targets):
            raise ValueError("restored material source rows drifted or were only partially patched")
        if canonical_hash(targets) != RESTORED_TARGET_ROWS_SHA256:
            raise ValueError("restored material identity/description fields drifted")
    return [restored_row(r) if int(r["CARD_ID"]) in RESTORED_CARD_IDS else copy.deepcopy(dict(r)) for r in rows]


def applied(rows: Sequence[Mapping[str, Any]]) -> bool:
    return canonical_hash(rows) == RESTORED_TARGET_ROWS_SHA256


def normalize_owned_card(card: dict[str, Any]) -> dict[str, Any]:
    """Use after a master-backed owned-card projection, preserving instance data.

    Prevent legacy max(1,...) stat/cost fallbacks, inherited QA bonuses and old
    stored exIngre aliases from turning the materials into combat/Fever units.
    Keys, locks, reservations and equipped-item ownership are left intact.
    """
    card_id = int(card.get("cardId", card.get("CARD_ID", 0)) or 0)
    if card_id not in RESTORED_CARD_IDS:
        return card
    material = profile(card_id)
    for key in ("cardId", "CARD_ID", "cardid", "id"):
        card[key] = card_id
    for key in ("CLASS", "class", "itemClass"):
        card[key] = 5
    card["C_TYPE"] = 6
    for key in ("atk", "ATK", "attack", "hp", "HP", "cost", "FORCE", "force", "def",
                "atkInherited", "hpInherited", "offlineAtkBonus", "offlineHpBonus",
                "skill", "SK", "sk_turn", "SK_TURN", "s_type", "S_TYPE", "a_type", "A_TYPE",
                "b_skill", "B_SK", "b_skill_type", "b_skill_para", "b_skill_pos",
                "C_PROBA", "D_PROBA", "exp", "fusionExp", "fusionexp"):
        card[key] = 0
    for key in ("level", "lv", "maxLevel", "maxLv", "neededExp", "neededexp"):
        card[key] = 1
    for key in ("exIngre", "EX_INGRE"):
        card[key] = material["exp"]
    for key in ("ENH_PRICE", "enhPrice", "inhPrice"):
        card[key] = material["enhance_gold"]
    for key in ("PRICE", "price", "saleGold"):
        card[key] = material["sale_gold"]
    for key in ("INV_PRICE", "INVO", "INVO_LIMIT", "INV_1A", "INV_1B"):
        card[key] = 0
    return card


# Calculated from the preserved twelve full rows with restored_row applied.
# Updating policy values requires a deliberate new version and new digest.
RESTORED_TARGET_ROWS_SHA256 = "f3586210ba0b233e5eafb8647b90d084579192c6b54e42d5ce1eee747e899494"
