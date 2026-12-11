"""Provisional balance and access policy for the reconstructed campaign.

This module is data-only and is consumed through ``campaign_lands.py``.  It
keeps reconstructed values explicit and testable without changing the APK
wire contract while campaign authoring is in flight.

Only the existence and behaviour of ``LIMIT_LV`` are native-confirmed.  The
numeric levels and all Lands 2/3 combat curves remain reconstruction values.
"""

from __future__ import annotations

from typing import Any


POLICY_VERSION = 2

# The remake uses these continent bases.  They are useful continuity anchors,
# not recovered OG values.  Trials rises by region because the original Trials
# map explicitly says every region has a level requirement.
LAND_LEVEL_BASE = {1: 1, 2: 29, 3: 57}


def land1_experience_floor(location: int, dungeon: int, stage: int) -> int:
    """Return the recovered minimum EXP progression for Brikeaz stages.

    426 of the 468 artifact-backed rows follow this progression exactly.  The
    remaining 42 rows are one contiguous import collapse: all of Location 2
    and Dungeon 1 of Location 3 contain values between 3 and 5.  Applying the
    formula as a floor repairs only those collapsed rows while retaining every
    artifact value that is already at or above the recovered progression.
    """
    location = max(1, int(location))
    dungeon = max(1, int(dungeon))
    stage = max(1, int(stage))
    return 64 + 9 * (location - 1) + 11 * (dungeon - 1) + 12 * (stage - 1)


def recommended_region_level(land: int, location: int) -> int:
    """Return a provisional region gate for authoring/UI metadata only.

    The offline APK profile stays open and testable: this recommendation must
    not be copied into ``LIMIT_LV`` until the user explicitly enables gates.
    """
    land = int(land)
    location = max(1, int(location))
    base = LAND_LEVEL_BASE.get(land, 1)
    return base + (location - 1) * 2


def required_player_level(land: int, location: int, dungeon: int = 1, stage: int = 1) -> int:
    """Compatibility name for candidate metadata; dungeon/stage are ignored."""
    del dungeon, stage
    return recommended_region_level(land, location)


def trials_region_requirements() -> dict[int, int]:
    """Return the five visible Trials region gates (57, 59, 61, 63, 65)."""
    return {location: recommended_region_level(3, location) for location in range(1, 6)}


def explicit_stage_ordinal(land: int, location: int, dungeon: int, stage: int) -> int:
    """Zero-based ordinal across reconstructed Lands 2 and 3."""
    local = (int(location) - 1) * 36 + (int(dungeon) - 1) * 6 + (int(stage) - 1)
    return local if int(land) == 2 else 468 + local


def target_balance(land: int, location: int, dungeon: int, stage: int, *, is_boss: bool = False) -> dict[str, Any]:
    """Return a smooth, inspectable target instead of a hidden difficulty guess.

    Land 2 bridges from the recovered Land 1 tail.  Land 3 continues from Land
    2 rather than resetting its power index.  A boss has four times normal HP
    but only 15 percent more ATK, avoiding unavoidable one-turn damage spikes.
    """
    ordinal = explicit_stage_ordinal(land, location, dungeon, stage)
    if ordinal < 468:
        progress = ordinal / 467.0
        regular_hp = round(6500 + 9500 * progress)
        attack = round(950 + 950 * progress)
        stamina = 16 + ordinal // 94
        gold = round(600 + 900 * progress)
        experience = round(290 + 510 * progress)
    else:
        progress = (ordinal - 468) / 179.0
        regular_hp = round(16500 + 7500 * progress)
        attack = round(1950 + 550 * progress)
        stamina = 22 + (ordinal - 468) // 60
        gold = round(1550 + 550 * progress)
        experience = round(830 + 370 * progress)
    return {
        "hp": regular_hp * (4 if is_boss else 1),
        "atk": round(attack * (1.15 if is_boss else 1.0)),
        "turn": 2,
        "stamina": stamina,
        "gold": gold,
        "exp": experience,
        "confidence": "low_guess",
        "formula_version": POLICY_VERSION,
    }
