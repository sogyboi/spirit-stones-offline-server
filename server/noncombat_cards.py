"""Native-informed policy for Spirit Stones non-combat card rows.

The original client stores EXP cards, fuse materials, orbs, and Growth cards
in the normal card inventory.  Their screen eligibility is nevertheless quite
different from a combat card.  This module keeps those rules independent from
``server.py`` so request handlers can adopt them without duplicating fragile
``C_TYPE`` checks.

Evidence labels are intentionally part of the public API.  ``native-proven``
means the rule is visible in the current APK's ``libgame.so``; ``master-proven``
means it is stated by the embedded ``card.json``; and ``reconstructed-policy``
is a conservative server rule where the original backend data is unavailable.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

import content_materials


POLICY_VERSION = 1

NATIVE_PROVEN = "native-proven"
MASTER_PROVEN = "master-proven"
NATIVE_CONSISTENT = "native-consistent"
RECONSTRUCTED_POLICY = "reconstructed-policy"

SOURCE_ONLY_TYPES = frozenset({5, 6, 8, 9})
GROWTH_TYPES = frozenset({11, 12})
NONCOMBAT_TYPES = SOURCE_ONLY_TYPES | GROWTH_TYPES

ROLE_BY_TYPE = {
    5: "princess_exp",
    6: "event_exp",
    8: "fuse_material",
    9: "premium_fuse_material",
    11: "sr_growth",
    12: "ur_growth",
}

# Exact rows in the current APK-embedded card.json.  This is an audit fixture,
# not a claim that a later recovered client could never add another row.
EXPECTED_CARD_IDS_BY_TYPE = {
    5: frozenset({329, 330}),
    6: frozenset({331, 388, 418, 455, 490, 588}),
    8: frozenset({507, 508, 509, 510, 511, 617, 618, 620, 621, 623, 624, 626, 627}),
    9: frozenset({512, 513, 514, 515, 619, 622, 625, 628}),
    11: frozenset({667, 668, 669}),
    12: frozenset({670, 671, 672}),
}
EXPECTED_NONCOMBAT_CARD_IDS = frozenset().union(*EXPECTED_CARD_IDS_BY_TYPE.values())

# card.json describes both steps explicitly.  The premium-orb -> premium-card
# recipe is not present in recovered backend data, so it is deliberately absent.
ORB_RECIPES = {
    (617, 617, 617, 617): 618,
    (618, 618, 618, 618): 619,
    (620, 620, 620, 620): 621,
    (621, 621, 621, 621): 622,
    (623, 623, 623, 623): 624,
    (624, 624, 624, 624): 625,
    (626, 626, 626, 626): 627,
    (627, 627, 627, 627): 628,
}

DECISION_PROVENANCE = {
    "inventory_kind": NATIVE_PROVEN,
    "party_eligible": NATIVE_PROVEN,
    "enhance_target_eligible": NATIVE_PROVEN,
    "enhance_material_eligible": NATIVE_PROVEN,
    "basic_evolve_ingredient_eligible": NATIVE_PROVEN,
    "beyond_eligible": NATIVE_PROVEN,
    "old_composition_eligible": NATIVE_PROVEN,
    "growth_compatible": NATIVE_PROVEN,
    "growth_result_id": RECONSTRUCTED_POLICY,
    "normal_summon_eligible": RECONSTRUCTED_POLICY,
    "trade_eligible": RECONSTRUCTED_POLICY,
    "sale_eligible": NATIVE_CONSISTENT,
    "sale_gold": MASTER_PROVEN,
    "material_exp": MASTER_PROVEN,
    "orb_recipe_for_inputs": MASTER_PROVEN,
    "display_metadata": NATIVE_PROVEN,
}


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return int(default)


def _recipe_key(card_ids: Iterable[Any]) -> tuple[int, ...]:
    return tuple(sorted(_int(card_id, -1) for card_id in card_ids))


class NonCombatCardPolicy:
    """Read-only policy projected from the recovered card master."""

    def __init__(self, card_rows: Iterable[Mapping[str, Any]], asset_root: Any = None) -> None:
        self._rows: dict[int, dict[str, Any]] = {}
        for source in card_rows:
            row = dict(source)
            card_id = _int(row.get("CARD_ID"), -1)
            if card_id < 0:
                raise ValueError("card row has no valid CARD_ID")
            if card_id in self._rows:
                raise ValueError(f"duplicate CARD_ID {card_id}")
            self._rows[card_id] = row
        self.asset_root = Path(asset_root) if asset_root is not None else None

    def row(self, card_id: Any) -> dict[str, Any]:
        """Return a defensive copy of one master row."""
        resolved = _int(card_id, -1)
        if resolved not in self._rows:
            raise KeyError(f"unknown CARD_ID {card_id!r}")
        return dict(self._rows[resolved])

    def c_type(self, card_id: Any) -> int:
        return _int(self._row(card_id).get("C_TYPE"), -1)

    def is_noncombat(self, card_id: Any) -> bool:
        return self.c_type(card_id) in NONCOMBAT_TYPES

    def is_source_only(self, card_id: Any) -> bool:
        return self.c_type(card_id) in SOURCE_ONLY_TYPES

    def is_growth(self, card_id: Any) -> bool:
        return self.c_type(card_id) in GROWTH_TYPES

    def role_for(self, card_id: Any) -> str | None:
        if _int(card_id, -1) in content_materials.RESTORED_CARD_IDS and self.c_type(card_id) == 6:
            return "restored_exp"
        return ROLE_BY_TYPE.get(self.c_type(card_id))

    def noncombat_card_ids(self) -> frozenset[int]:
        """Installed policy IDs; original audit constants stay archive-bound."""
        return frozenset(card_id for card_id in self._rows if self.is_noncombat(card_id))

    def inventory_kind(self, card_id: Any) -> str:
        self._row(card_id)
        return "card"

    def party_eligible(self, card_id: Any) -> bool:
        return not self.is_noncombat(card_id)

    def normal_summon_eligible(self, card_id: Any) -> bool:
        """Conservative backend rule; event/reward grants may bypass it."""
        return not self.is_noncombat(card_id)

    def trade_eligible(self, card_id: Any) -> bool:
        """Conservative anti-laundering rule for any future mutable trade."""
        return not self.is_noncombat(card_id)

    def sale_eligible(self, card_id: Any) -> bool:
        """Type-level eligibility only; callers must still enforce locks/use."""
        self._row(card_id)
        return True

    def enhance_target_eligible(self, card_id: Any) -> bool:
        return not self.is_noncombat(card_id)

    def enhance_material_eligible(self, card_id: Any) -> bool:
        # Native picker type 2 permits both source-only and Growth rows in the
        # material position.  Lock/reservation checks remain caller concerns.
        self._row(card_id)
        return True

    def beyond_eligible(self, card_id: Any) -> bool:
        return not self.is_noncombat(card_id)

    def old_composition_eligible(self, card_id: Any) -> bool:
        # SceneComposition has prices only for ordinary C_TYPE 1, 2, and 3.
        return self.c_type(card_id) in {1, 2, 3}

    def basic_evolve_ingredient_eligible(self, card_id: Any, other_card_id: Any = None) -> bool:
        """Model the native basic-evolve picker, including Growth ordering.

        A Growth row cannot be the first/only choice.  Once an ordinary card is
        selected it can occupy either submitted slot, provided the grade/type
        compatibility gate succeeds.
        """
        if self.is_source_only(card_id):
            return False
        if not self.is_growth(card_id):
            return True
        if other_card_id is None:
            return False
        return self.growth_compatible(card_id, other_card_id)

    def growth_compatible(self, first_card_id: Any, second_card_id: Any) -> bool:
        split = self._growth_pair(first_card_id, second_card_id)
        if split is None:
            return False
        target, growth = split
        target_type = _int(target.get("C_TYPE"), -1)
        growth_type = _int(growth.get("C_TYPE"), -1)
        if _int(target.get("GRADE"), -1) != _int(growth.get("GRADE"), -2):
            return False
        if growth_type == 11:
            return target_type == 4
        if growth_type == 12:
            return target_type in {7, 10}
        return False

    def growth_result_id(self, first_card_id: Any, second_card_id: Any) -> int | None:
        """Reconstruct the next normal-card rung for a valid Growth pair.

        The compatibility gate is native-proven.  The original backend's
        involve-result table is missing, so result selection is reconstructed
        from the embedded result row (INV_1A/INV_1B) and contiguous family.
        """
        if not self.growth_compatible(first_card_id, second_card_id):
            return None
        target, _growth = self._growth_pair(first_card_id, second_card_id)  # type: ignore[misc]
        target_id = _int(target.get("CARD_ID"), -1)
        next_invo = _int(target.get("INVO"), 0) + 1
        if next_invo > _int(target.get("INVO_LIMIT"), 0):
            return None

        candidates = [
            row
            for row in self._rows.values()
            if _int(row.get("C_TYPE"), -1) == _int(target.get("C_TYPE"), -2)
            and _int(row.get("CLASS"), -1) == _int(target.get("CLASS"), -2)
            and _int(row.get("GRADE"), -1) == _int(target.get("GRADE"), -2)
            and _int(row.get("INVO"), -1) == next_invo
        ]
        linked = [
            row
            for row in candidates
            if _int(row.get("INV_1A"), -1) == target_id
            and _int(row.get("INV_1B"), -1) == target_id
        ]
        if len(linked) == 1:
            return _int(linked[0].get("CARD_ID"), -1)

        contiguous = [row for row in candidates if _int(row.get("CARD_ID"), -2) == target_id + 1]
        if len(contiguous) == 1:
            return _int(contiguous[0].get("CARD_ID"), -1)
        return None

    def basic_evolve_gold(self, first_card_id: Any, second_card_id: Any) -> int | None:
        if not self.growth_compatible(first_card_id, second_card_id):
            return None
        return _int(self._row(first_card_id).get("INV_PRICE")) + _int(
            self._row(second_card_id).get("INV_PRICE")
        )

    def material_exp(self, card_id: Any) -> int:
        return max(0, _int(self._row(card_id).get("EX_INGRE")))

    def sale_gold(self, card_id: Any) -> int:
        return max(0, _int(self._row(card_id).get("PRICE")))

    def orb_recipe_for_inputs(self, card_ids: Sequence[Any]) -> int | None:
        return ORB_RECIPES.get(_recipe_key(card_ids))

    def orb_recipe_rows(self) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for ingredients, result_id in sorted(ORB_RECIPES.items()):
            source_id = ingredients[0]
            # The recovered text proves ingredients/results but not the old
            # backend's Gold fee.  ENH_PRICE of the result matches the current
            # offline fusion-table convention and is explicitly marked as a
            # reconstruction rather than native evidence.
            cost_gold = max(0, _int(self._row(result_id).get("ENH_PRICE")))
            rows.append(
                {
                    "recipeKey": 900_000 + source_id,
                    "recipeName": f"noncombat-orb-{source_id}",
                    "inputCardIds": list(ingredients),
                    "resultCardId": result_id,
                    "provenance": MASTER_PROVEN,
                    "costGold": cost_gold,
                    "costProvenance": RECONSTRUCTED_POLICY,
                }
            )
        return rows

    def display_metadata(self, card_id: Any) -> dict[str, Any]:
        row = self._row(card_id)
        resolved = _int(row.get("CARD_ID"), -1)
        full_name = f"card_{resolved:03d}.jpg"
        thumb_name = f"card_t_{resolved:03d}.jpg"
        monster_name = f"monster_{resolved:03d}.png"
        value: dict[str, Any] = {
            "cardId": resolved,
            "name": str(row.get("NAME_EN") or ""),
            "description": str(row.get("DSC_EN") or ""),
            "fullArt": full_name,
            "thumbnail": thumb_name,
            "monsterArt": monster_name,
            "nativeFallbackCardId": 329,
            "provenance": NATIVE_PROVEN,
        }
        if self.asset_root is not None:
            value.update(
                {
                    "fullArtExists": (self.asset_root / full_name).is_file(),
                    "thumbnailExists": (self.asset_root / thumb_name).is_file(),
                    "monsterArtExists": (self.asset_root / monster_name).is_file(),
                }
            )
        return value

    def inventory_projection(self, card_id: Any) -> dict[str, Any]:
        row = self._row(card_id)
        resolved = _int(row.get("CARD_ID"), -1)
        display = self.display_metadata(resolved)
        return {
            "cardId": resolved,
            "inventoryKind": "card",
            "cardType": _int(row.get("C_TYPE"), -1),
            "role": self.role_for(resolved),
            "name": display["name"],
            "description": display["description"],
            "class": _int(row.get("CLASS"), 0),
            "grade": _int(row.get("GRADE"), 0),
            "attack": _int(row.get("ATK"), 0),
            "hp": _int(row.get("HP"), 0),
            "force": _int(row.get("FORCE"), 0),
            "maxLevel": _int(row.get("MAX_LV"), 0),
            "materialExp": self.material_exp(resolved),
            "saleGold": self.sale_gold(resolved),
            "fullArt": display["fullArt"],
            "thumbnail": display["thumbnail"],
        }

    def audit_current_embedded_master(self) -> list[str]:
        """Audit the original master or the complete hash-bound remake overlay."""
        findings: list[str] = []
        observed: dict[int, set[int]] = {card_type: set() for card_type in NONCOMBAT_TYPES}
        for card_id, row in self._rows.items():
            card_type = _int(row.get("C_TYPE"), -1)
            if card_type in observed:
                observed[card_type].add(card_id)
                if _int(row.get("CLASS"), -1) != 5:
                    findings.append(f"CARD_ID {card_id}: non-combat CLASS is not 5")
                if any(_int(row.get(field), 0) != 0 for field in ("ATK", "HP", "FORCE")):
                    findings.append(f"CARD_ID {card_id}: non-combat combat stats are not zero")
        expected_by_type = dict(EXPECTED_CARD_IDS_BY_TYPE)
        if content_materials.applied(list(self._rows.values())):
            expected_by_type[6] = expected_by_type[6] | content_materials.RESTORED_CARD_IDS
        for card_type, expected in expected_by_type.items():
            missing = sorted(expected - observed[card_type])
            extra = sorted(observed[card_type] - expected)
            if missing:
                findings.append(f"C_TYPE {card_type}: missing {missing}")
            if extra:
                findings.append(f"C_TYPE {card_type}: unexpected {extra}")
        return findings

    def provenance_for(self, decision: str) -> str:
        if decision not in DECISION_PROVENANCE:
            raise KeyError(f"unknown policy decision {decision!r}")
        return DECISION_PROVENANCE[decision]

    def _row(self, card_id: Any) -> dict[str, Any]:
        resolved = _int(card_id, -1)
        if resolved not in self._rows:
            raise KeyError(f"unknown CARD_ID {card_id!r}")
        return self._rows[resolved]

    def _growth_pair(
        self, first_card_id: Any, second_card_id: Any
    ) -> tuple[dict[str, Any], dict[str, Any]] | None:
        first = self._row(first_card_id)
        second = self._row(second_card_id)
        first_growth = _int(first.get("C_TYPE"), -1) in GROWTH_TYPES
        second_growth = _int(second.get("C_TYPE"), -1) in GROWTH_TYPES
        if first_growth == second_growth:
            return None
        return (second, first) if first_growth else (first, second)


def card_type_counts(policy: NonCombatCardPolicy) -> dict[int, int]:
    """Small reporting helper for the current master audit."""
    counts = Counter()
    for card_id in policy.noncombat_card_ids():
        try:
            counts[policy.c_type(card_id)] += 1
        except KeyError:
            continue
    return dict(sorted(counts.items()))
