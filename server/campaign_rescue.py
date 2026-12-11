"""Private resident templates shared by candidate server and APK overlays.

Original IDs 605-616 retain their explicit EXP-material policy. Four new IDs
exist only so native rescue missions can construct temporary class-specific
residents. They are not collectible cards and have no acquisition weights.
"""
from __future__ import annotations

import copy
import hashlib
import json
from functools import lru_cache
from pathlib import Path

POLICY_VERSION = "private-resident-templates-v1"
SOURCE_CARD_IDS = {725: 605, 726: 608, 727: 611, 728: 614}
PRIVATE_CARD_IDS = frozenset(SOURCE_CARD_IDS)
TEMPLATES_SHA256 = "49e77289f41b4e95c3f2fa42108f8b699f15fe2b693ea2f823ac6319d1b9ec98"
TEMPLATES_PATH = Path(__file__).resolve().parent / "game_data" / "rescue_card_templates.json"


@lru_cache(maxsize=1)
def _templates():
    raw = TEMPLATES_PATH.read_bytes()
    if hashlib.sha256(raw).hexdigest() != TEMPLATES_SHA256:
        raise ValueError("Private rescue template source changed.")
    data = json.loads(raw.decode("utf-8"))
    rows = data.get("cards", [])
    if (data.get("policy") != POLICY_VERSION
            or {row.get("CARD_ID") for row in rows} != PRIVATE_CARD_IDS
            or len(rows) != 4 or {row.get("CLASS") for row in rows} != {1, 2, 3, 4}
            or any(row.get("C_TYPE") != 1 or row.get("C_PROBA") != 0 or row.get("D_PROBA") != 0
                   or row.get("ATK", 0) <= 0 or row.get("HP", 0) <= 0 for row in rows)):
        raise ValueError("Invalid private rescue card templates.")
    return rows


def template_rows():
    return copy.deepcopy(_templates())


def apply_to_rows(rows):
    """Append exact private aliases once; never rewrite original material IDs."""
    result = copy.deepcopy(list(rows))
    by_id = {row["CARD_ID"]: row for row in result}
    if len(by_id) != len(result):
        raise ValueError("Card master contains duplicate IDs.")
    for row in template_rows():
        card_id = row["CARD_ID"]
        if card_id in by_id:
            if by_id[card_id] != row:
                raise ValueError("Private rescue card ID is already used by another row.")
        else:
            result.append(row)
    return result
