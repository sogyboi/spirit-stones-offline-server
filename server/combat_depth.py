"""Opt-in combat-depth policies backed by recovered Spirit Stones masters.

This module deliberately has no dependency on ``server.py``.  Importing it has
no side effects and every behavior-changing projection is disabled by default,
so a parent can integrate one response surface at a time.

Recovered rows are never rewritten.  Derived output carries a ``status`` and
``provenance`` marker; unresolved native joins fail closed.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
import copy
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Iterable, Mapping, Sequence


SET_EFFECT_MODES = ("quest", "battle", "hellgate", "hellboss", "guild")
SET_CARD_FIELDS = ("C10", "C11", "C20", "C21", "C30", "C31", "C40", "C41")
SET_CATEGORY_MODES = {1: "hellboss", 2: "hellgate", 3: "quest", 4: "battle", 5: "guild"}
SET_EFFECT_FIELDS = ("key", "category", "type", "grade", "parameter", "cards")
BATTLE_SKILL_FIELDS = (
    "key", "type", "ap_type", "bsk_turn", "con", "para", "para_2",
    "pos", "over", "loop",
)
STAR_STONE_COLORS = ("red", "blue", "green", "yellow")

# Native D_PROBA matching is proved by BeyondRecord.  Numeric costs are from
# the surviving Transforming page and are therefore external recovery, not an
# APK-owned table.
BEYOND_COST_BY_D_PROBA = {
    2: 5, 3: 2, 4: 5, 5: 2, 6: 8, 7: 4,
    8: 8, 9: 4, 10: 8, 11: 4, 12: 28, 13: 20,
}

DEVIL_BASE_ROSTER = (10001, 10003, 10005, 10007)
DEVIL_PLUS_ROSTER = (10002, 10004, 10006, 10008)
ACTIVE_APK_DEVIL_COMPLETION_FLOOR = 12


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _bounded(value: Any, low: int, high: int) -> int:
    return max(low, min(high, _int(value, low)))


def effective_equipment_stats(master: Mapping[str, Any], card_class: int) -> dict[str, int]:
    """Match native createCard: every non-neutral wrong class contributes half."""
    item_class = _int(master.get("CLASS"))
    divisor = 2 if item_class != 0 and item_class != _int(card_class) else 1
    return {name: max(0, _int(master.get(name.upper()))) // divisor for name in ("atk", "hp")}


def _load_rows(path: Path, root: str) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    rows = data.get(root) if isinstance(data, dict) else None
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError(f"{path} must contain an object array at {root}")
    return rows


def _load_object(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain an object")
    return data


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@dataclass(frozen=True)
class CombatDepthPolicy:
    """Feature gates and hard limits for behavior-changing projections."""

    enabled: bool = False
    set_effects_enabled: bool = False
    set_membership_strategy: str = "disabled"
    battle_skills_enabled: bool = False
    equipment_stats_enabled: bool = False
    recovered_beyond_costs_enabled: bool = False
    reconstructed_composition_costs_enabled: bool = False
    devil_balance_enabled: bool = False
    # Enables the video/tester-derived 2-5-wave course shape while retaining
    # the active APK's twelve-floor completion limit.
    devil_reconstructed_course_enabled: bool = False
    # Research-only: APK227 has an unconditional floor == 12 all-clear check.
    # Never enable this historical 12/16/20 profile on default staging.
    devil_historical_course_enabled: bool = False
    devil_estimated_loot_enabled: bool = False
    max_percent: int = 100
    max_equipment_atk: int = 10_000
    max_equipment_def: int = 10_000
    max_equipment_hp: int = 1_000_000
    max_gold_cost: int = 10_000_000
    max_devil_atk: int = 250_000
    max_devil_hp: int = 5_000_000
    max_devil_floor_gold: int = 100_000
    composition_gold_costs: tuple[int, ...] = (
        500, 1_000, 1_500, 2_000, 2_500, 3_000, 4_000,
    )

    def active(self, feature: str) -> bool:
        return bool(self.enabled and getattr(self, feature, False))


@dataclass
class CombatDepthCatalog:
    """Validated view over recovered combat/equipment master data."""

    set_rows: list[dict[str, Any]]
    legacy_skill_rows: list[dict[str, Any]]
    new_skill_rows: list[dict[str, Any]]
    item_rows: list[dict[str, Any]]
    item_stat_rows: list[dict[str, Any]]
    card_rows: list[dict[str, Any]]
    devil_rows: list[dict[str, Any]]
    normal_monster_rows: list[dict[str, Any]]
    sources: dict[str, dict[str, str]] = field(default_factory=dict)
    devil_course_profile: dict[str, Any] = field(default_factory=dict)
    set_rules: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self._sets = {_int(row.get("KEY")): row for row in self.set_rows}
        self._legacy_skills = {
            _int(row.get("KEY")): row for row in self.legacy_skill_rows
        }
        self._new_skills: dict[int, dict[str, Any]] = {}
        for index, row in enumerate(self.new_skill_rows, start=1):
            match = re.fullmatch(r"BA_SK_(\d+)", str(row.get("NAME", "")))
            if match:
                self._new_skills[int(match.group(1))] = row
            else:
                self._new_skills[-index] = row
        self._items = {_int(row.get("ITEM_ID")): row for row in self.item_rows}
        self._cards = {_int(row.get("CARD_ID")): row for row in self.card_rows}
        self._devils = {_int(row.get("MONSTER_ID")): row for row in self.devil_rows}
        self._normal_monsters = {
            _int(row.get("MONSTER_ID")): row for row in self.normal_monster_rows
        }
        self._item_stats = {
            _int(row.get("STAT ID")): row for row in self.item_stat_rows
        }
        self._set_text = self.set_rules.get("sets", {})
        self._set_family = {}
        for family in self.set_rules.get("families", []):
            keys = family.get("orderedSetKeys", [])
            if len(keys) < 2 or len(set(keys)) != len(keys):
                raise ValueError("invalid reviewed set family")
            categories = {_int(self._sets.get(key, {}).get("CAG")) for key in keys}
            if len(categories) != 1 or 0 in categories:
                raise ValueError("set family must share one known mode")
            for tier, key in enumerate(keys):
                if key in self._set_family:
                    raise ValueError("set appears in more than one family")
                self._set_family[key] = (str(family["id"]), tier)

    @classmethod
    def from_repo(cls, repo_root: str | Path | None = None) -> "CombatDepthCatalog":
        root = Path(repo_root).resolve() if repo_root else Path(__file__).resolve().parents[1]
        game_data = root / "server" / "game_data"
        original = (
            root / "SP files" / "SpiritStones" / "spiritstones"
            / "com.gamevil.spiritstones.global.free" / "files"
        )
        paths = {
            "setitem": game_data / "setitem.json",
            "battle_skill": game_data / "battle_skill.json",
            "battle_skill_new": game_data / "battle_skill_new.json",
            "item": game_data / "item.json",
            "item_stat": (
                game_data / "item_stat.json"
                if (game_data / "item_stat.json").is_file()
                else original / "item_stat.json"
            ),
            "card": game_data / "card.json",
            "devil_monster": game_data / "devil_monster.json",
            "normal_monster": game_data / "monster.json",
        }
        devil_course_path = game_data / "devil_castle_2014_video.json"
        set_rules_path = game_data / "set_build_rules.json"
        set_rules = _load_object(set_rules_path)
        if (set_rules.get("schemaVersion") != 1
                or set_rules.get("setMasterSha256") != _sha256(paths["setitem"])):
            raise ValueError("reviewed set rules do not match the set master")
        roots = {
            "setitem": "CARD_SET", "battle_skill": "BATTLE_SKILL",
            "battle_skill_new": "BATTLE_SKILL", "item": "ITEMS",
            "item_stat": "ITEM_STAT", "card": "CARDS",
            "devil_monster": "DEVIL_MONSTER", "normal_monster": "MONSTER",
        }
        loaded = {name: _load_rows(path, roots[name]) for name, path in paths.items()}
        devil_course_profile = (
            _load_object(devil_course_path) if devil_course_path.is_file() else {}
        )
        sources = {
            name: {
                "path": str(path), "sha256": _sha256(path),
                "status": "recovered_exact",
            }
            for name, path in paths.items()
        }
        sources["set_build_rules"] = {
            "path": str(set_rules_path), "sha256": _sha256(set_rules_path),
            "status": "native_ui_groups_with_reviewed_remake_family_policy",
        }
        if devil_course_path.is_file():
            sources["devil_castle_2014_video"] = {
                "path": str(devil_course_path),
                "sha256": _sha256(devil_course_path),
                "status": "historical_disabled_mixed_evidence_reconstruction",
            }
        return cls(
            loaded["setitem"], loaded["battle_skill"],
            loaded["battle_skill_new"], loaded["item"],
            loaded["item_stat"], loaded["card"], loaded["devil_monster"],
            loaded["normal_monster"],
            sources, devil_course_profile, set_rules,
        )

    def health_report(self) -> dict[str, Any]:
        issues: list[dict[str, Any]] = []
        expected = {
            "setitem": (self.set_rows, 100),
            "battle_skill": (self.legacy_skill_rows, 40),
            "battle_skill_new": (self.new_skill_rows, 81),
            "item": (self.item_rows, 139),
            "item_stat": (self.item_stat_rows, 30),
            "card": (self.card_rows, 724),
            "devil_monster": (self.devil_rows, 8),
            "normal_monster": (self.normal_monster_rows, 385),
        }
        for name, (rows, minimum) in expected.items():
            if len(rows) < minimum:
                issues.append({"table": name, "issue": "row_count", "minimum": minimum})
        unresolved_set_skills = sorted({
            _int(row.get("SK_ID")) for row in self.set_rows
            if _int(row.get("SK_ID")) not in self._new_skills
        })
        if unresolved_set_skills:
            issues.append({
                "table": "setitem", "issue": "unresolved_battle_skill_join",
                "skillIds": unresolved_set_skills,
            })
        malformed_new = sorted(key for key in self._new_skills if key <= 0)
        if malformed_new:
            issues.append({
                "table": "battle_skill_new", "issue": "uninferable_key",
                "rowMarkers": malformed_new,
            })
        course_modes = self.devil_course_profile.get("modes", {})
        expected_floor_counts = {"0": 12, "1": 16, "2": 20}
        invalid_course: list[str] = []
        if self.devil_course_profile:
            if _int(self.devil_course_profile.get("schemaVersion")) != 1:
                invalid_course.append("schema_version")
            native_contract = self.devil_course_profile.get("activeApkContract", {})
            if (
                not isinstance(native_contract, Mapping)
                or _int(native_contract.get("completionFloor")) != ACTIVE_APK_DEVIL_COMPLETION_FLOOR
                or bool(native_contract.get("difficultyBranch"))
                or native_contract.get("sceneArrayMeaning") != "waves_for_current_floor"
                or _int(native_contract.get("maxWaves")) != 6
                or _int(native_contract.get("maxEnemiesPerWave")) != 4
            ):
                invalid_course.append("active_apk_contract")
            rules = self.devil_course_profile.get("encounterRules", {})
            min_waves = _bounded(rules.get("minWaves"), 1, 5)
            max_waves = _bounded(rules.get("maxWaves"), min_waves, 6)
            for mode_key, expected_floor_count in expected_floor_counts.items():
                row = course_modes.get(mode_key, {}) if isinstance(course_modes, Mapping) else {}
                wave_counts = row.get("waveCounts", []) if isinstance(row, Mapping) else []
                if _int(row.get("floorCount")) != expected_floor_count:
                    invalid_course.append(f"mode_{mode_key}_floor_count")
                if len(wave_counts) != expected_floor_count or any(
                    not min_waves <= _int(value) <= max_waves for value in wave_counts
                ):
                    invalid_course.append(f"mode_{mode_key}_wave_counts")
                support = row.get("supportRoster", []) if isinstance(row, Mapping) else []
                bosses = row.get("bossRoster", []) if isinstance(row, Mapping) else []
                if not support or any(
                        _int(monster_id) not in self._normal_monsters
                        for monster_id in support):
                    invalid_course.append(f"mode_{mode_key}_supportRoster")
                if not bosses or any(
                        _int(monster_id) not in self._devils
                        for monster_id in bosses):
                    invalid_course.append(f"mode_{mode_key}_bossRoster")
                if {_int(value) for value in support} & {_int(value) for value in bosses}:
                    invalid_course.append(f"mode_{mode_key}_roster_overlap")
        else:
            issues.append({
                "table": "devil_castle_2014_video",
                "issue": "optional_profile_missing",
            })
        if invalid_course:
            issues.append({
                "table": "devil_castle_2014_video",
                "issue": "malformed_devil_course_profile",
                "details": sorted(set(invalid_course)),
            })
        # ``ok`` is a release/readiness signal.  Keep the narrower
        # ``structurallyValid`` field for consumers that only need to know
        # whether JSON tables are well-formed.  In particular, a 100-row set
        # master with dangling SK_ID references must not look healthy enough
        # to enable BattleSkills simply because its row count is correct.
        structural_issues = {
            "row_count", "uninferable_key", "malformed_devil_course_profile",
        }
        blocking_issues = structural_issues | {"unresolved_battle_skill_join"}
        structural_valid = not any(
            issue["issue"] in structural_issues for issue in issues
        )
        release_ready = not any(
            issue["issue"] in blocking_issues for issue in issues
        )
        return {
            "ok": release_ready,
            "structurallyValid": structural_valid,
            "releaseReady": release_ready,
            "status": "ready" if release_ready else "blocked_unresolved_master_data",
            "counts": {name: len(rows) for name, (rows, _) in expected.items()},
            "issues": issues,
            "sources": copy.deepcopy(self.sources),
            "devilCourse": {
                "profileId": self.devil_course_profile.get("profileId", ""),
                "activeApkFloorCounts": {"0": 12, "1": 12, "2": 12},
                "historicalDisabledFloorCounts": {
                    key: _int(course_modes.get(key, {}).get("floorCount"))
                    for key in expected_floor_counts
                } if isinstance(course_modes, Mapping) else {},
                "nativeContract": copy.deepcopy(
                    self.devil_course_profile.get("activeApkContract", {})
                ),
            },
            # This is intentionally informational rather than a generic
            # master-data health failure.  The tables are complete as files,
            # but cannot safely be synthesized into the HTTP BattleSkill
            # object without an original server-side source for every field.
            "battleSkillCapability": self.battle_skill_capability_report(),
        }

    def battle_skill_capability_report(self) -> dict[str, Any]:
        """Return the evidence-bound activation status for PvP BattleSkills.

        ``BattleSkill::parse`` consumes a ten-integer HTTP object.  The two
        APK-owned masters are useful display/metadata sources, but are not an
        original server response.  In particular, neither one contains
        ``ap_type``, ``over``, or ``loop``.  Keep this calculation data-driven
        so a future recovery cannot accidentally turn an absent column into a
        zero-valued game rule.
        """

        card_skill_ids = sorted({
            _int(row.get("B_SK")) for row in self.card_rows
            if _int(row.get("B_SK")) > 0
        })
        legacy_and_new = [
            skill_id for skill_id in card_skill_ids
            if skill_id in self._legacy_skills and skill_id in self._new_skills
        ]
        new_only = [
            skill_id for skill_id in card_skill_ids
            if skill_id not in self._legacy_skills and skill_id in self._new_skills
        ]
        missing_new = [
            skill_id for skill_id in card_skill_ids
            if skill_id not in self._new_skills
        ]
        # The older table's PARA/POS values disagree with the newer table for
        # every shared recovered ID.  That means even the seven columns which
        # exist across the two sources cannot be claimed as an exact joined
        # native row.
        shared_value_conflicts = [
            skill_id for skill_id in legacy_and_new
            if any(
                str(self._legacy_skills[skill_id].get(name))
                != str(self._new_skills[skill_id].get(name))
                for name in ("PARA", "POS")
            )
        ]
        card_rows_with_skill = sum(
            1 for row in self.card_rows if _int(row.get("B_SK")) > 0
        )
        return {
            "status": "fail_closed_unproven_native_contract",
            "active": False,
            "nativeContract": {
                "parser": "BattleSkill::parse @ 0x37dd0c (current ARMv7 IDB)",
                "fields": list(BATTLE_SKILL_FIELDS),
            },
            "activationReadiness": {
                "fullyProvenCardSkillCount": 0,
                "cardReferencedSkillCount": len(card_skill_ids),
                "percent": 0,
            },
            "cardJoin": {
                "source": "card.json:CARDS[].B_SK",
                "nativeLoader": "TCG::GameData::loadBaseCardData @ 0x20e1b4",
                "cardRowsWithBattleSkill": card_rows_with_skill,
                "distinctSkillIds": len(card_skill_ids),
                "missingNewSkillIds": missing_new,
                "legacyAndNewCandidateCount": len(legacy_and_new),
                "newOnlyCandidateCount": len(new_only),
            },
            "sourceCoverage": {
                "legacyAndNew": {
                    "candidateCount": len(legacy_and_new),
                    "sourceFields": {
                        "key": "battle_skill.json:KEY",
                        "type": "battle_skill.json:TYPE",
                        "bsk_turn": "battle_skill_new.json:BSK_TURN",
                        "con": "battle_skill_new.json:CON",
                        "para": "battle_skill_new.json:PARA",
                        "para_2": "battle_skill_new.json:PARA_2",
                        "pos": "battle_skill_new.json:POS",
                    },
                    "missingNativeFields": ["ap_type", "over", "loop"],
                    "conflictingJoinedFields": ["para", "pos"],
                    "conflictingCandidateCount": len(shared_value_conflicts),
                },
                "newOnly": {
                    "candidateCount": len(new_only),
                    "sourceFields": {
                        "bsk_turn": "battle_skill_new.json:BSK_TURN",
                        "con": "battle_skill_new.json:CON",
                        "para": "battle_skill_new.json:PARA",
                        "para_2": "battle_skill_new.json:PARA_2",
                        "pos": "battle_skill_new.json:POS",
                    },
                    "missingNativeFields": [
                        "key", "type", "ap_type", "over", "loop",
                    ],
                },
            },
            "blockers": [
                "No exact source for ap_type, over, or loop.",
                "The legacy and newer master PARA/POS values conflict for every shared card-referenced candidate.",
                "No captured original-server battleSkills object closes the response contract.",
            ],
        }

    @staticmethod
    def empty_set_effect_model() -> dict[str, list[dict[str, Any]]]:
        return {mode: [] for mode in SET_EFFECT_MODES}

    def inspect_set(self, set_key: int) -> dict[str, Any]:
        row = self._sets.get(_int(set_key))
        if not row:
            return {"setKey": _int(set_key), "status": "missing", "active": False}
        card_ids = [_int(row.get(name)) for name in SET_CARD_FIELDS if _int(row.get(name)) > 0]
        groups = [list(dict.fromkeys(_int(row.get(f"C{index}{variant}"))
                                    for variant in (0, 1) if _int(row.get(f"C{index}{variant}")) > 0))
                  for index in range(1, 5) if _int(row.get(f"C{index}0")) > 0]
        missing_cards = [card_id for card_id in card_ids if card_id not in self._cards]
        skill_id = _int(row.get("SK_ID"))
        effect_type = _int(row.get("TYPE"))
        issues = []
        if missing_cards:
            issues.append("missing_card_master")
        if effect_type not in range(1, 13):
            issues.append("unsupported_effect_type")
        if _int(row.get("CAG")) not in SET_CATEGORY_MODES:
            issues.append("unsupported_mode_category")
        if not groups or sum(len(group) for group in groups) != len(card_ids):
            issues.append("invalid_alternative_group")
        # Direct IDA shows ``SetEffect::parse`` consumes only key, category,
        # type, grade, parameter, and cards.  SK_ID is part of the recovered
        # CARD_SET master but is not emitted in the SetEffect wire object, so
        # a missing battle-skill row cannot make this exact set-effect payload
        # unsafe.  Preserve it as a separate, fail-closed BattleSkill gap;
        # never synthesize skill 82-84 or enable BattleSkills from this fact.
        unresolved_skill_reference = skill_id not in self._new_skills
        skill_reference = {
            "skillId": skill_id,
            "status": (
                "unresolved_not_emitted_to_set_effect"
                if unresolved_skill_reference
                else "recovered_new_skill_row"
            ),
            "setEffectParserRequiresSkill": False,
            "battleSkillEnabled": False,
        }
        if issues:
            status = "inactive_unresolved"
        elif unresolved_skill_reference:
            status = "set_effect_exact_battle_skill_reference_unresolved"
        else:
            status = "recovered_exact"
        return {
            "setKey": _int(row.get("KEY")),
            "status": status,
            "active": False,
            "sourceRow": copy.deepcopy(row),
            "cardIds": card_ids,
            "cardGroups": groups,
            "mode": SET_CATEGORY_MODES.get(_int(row.get("CAG")), ""),
            "name": self._set_text.get(str(set_key), {}).get("name", f"Set {set_key}"),
            "description": self._set_text.get(str(set_key), {}).get("description", "").replace("%d", str(_int(row.get("PARA")))).replace("%%", "%"),
            "skillId": skill_id,
            "battleSkillReference": skill_reference,
            "effect": self._set_effect_semantics(row),
            "issues": issues,
            "provenance": {
                "master": "setitem.json:CARD_SET",
                "effectSemantics": "native CardSet_SetEffect switch at 0x2c83f8",
                "effectParser": (
                    "SetEffect::parse @ 0x389bfc consumes "
                    + ", ".join(SET_EFFECT_FIELDS)
                    + "; it does not consume SK_ID"
                ),
                "membership": "native SetInfo UI: OR within Cn0/Cn1, AND across nonempty groups",
                "activation": "remake grouped_v1 follows recovered UI; explicit reviewed family precedence",
            },
        }

    @staticmethod
    def _set_effect_semantics(row: Mapping[str, Any]) -> dict[str, Any]:
        effect_type = _int(row.get("TYPE"))
        parameter = _int(row.get("PARA"))
        semantics: dict[int, dict[str, Any]] = {
            1: {"operation": "increase_atk_percent", "target": "class_filtered_party"},
            2: {"operation": "increase_atk_percent", "target": "class_filtered_party"},
            3: {"operation": "increase_atk_percent", "target": "all_party"},
            4: {"operation": "increase_atk_percent", "target": "all_party", "duration": "temporary"},
            5: {"operation": "persistent_flag_parameter", "target": "native_flag"},
            6: {"operation": "increase_atk_and_party_hp_percent", "target": "all_party"},
            7: {"operation": "increase_party_hp_percent", "target": "all_party"},
            8: {"operation": "increase_party_hp_percent", "target": "ap_type_filtered_party"},
            9: {"operation": "increase_party_hp_percent", "target": "ap_type_filtered_party"},
            10: {"operation": "persistent_flag_parameter", "target": "native_flag"},
            11: {"operation": "reduce_enemy_atk_and_hp_percent", "target": "all_enemies"},
            12: {"operation": "reduce_enemy_atk_percent", "target": "all_enemies"},
        }
        result = copy.deepcopy(semantics.get(effect_type, {"operation": "unsupported"}))
        result.update({"type": effect_type, "parameter": parameter})
        if effect_type in (1, 2):
            result["classFilterCode"] = {1: 3, 2: 4}[effect_type]
        if effect_type in (8, 9):
            result["apTypeFilterCode"] = {8: 1, 9: 2}[effect_type]
        return result

    def set_effects_for_party(
        self,
        mode: str,
        card_ids: Iterable[int],
        policy: CombatDepthPolicy | None = None,
    ) -> dict[str, Any]:
        policy = policy or CombatDepthPolicy()
        if mode not in SET_EFFECT_MODES:
            raise ValueError(f"unknown set-effect mode: {mode}")
        shell = self.empty_set_effect_model()
        if not policy.active("set_effects_enabled"):
            return {"setEffect": shell, "status": "disabled_default", "evaluated": []}
        if policy.set_membership_strategy != "grouped_v1":
            return {
                "setEffect": shell, "status": "blocked_unresolved_membership",
                "evaluated": [],
            }
        if self.set_rules.get("rulesVersion") != "native-groups-mode-family-v1":
            return {"setEffect": shell, "status": "blocked_missing_reviewed_rules", "evaluated": []}
        owned = Counter(_int(card_id) for card_id in card_ids if _int(card_id) > 0)
        evaluated = []
        for set_key in sorted(self._sets):
            record = self.inspect_set(set_key)
            available = owned.copy()
            selected, missing = [], []
            for group in record["cardGroups"]:
                match = next((key for key in group if available[key] > 0), None)
                if match is None:
                    missing.append(group)
                else:
                    selected.append(match)
                    available[match] -= 1
            record.update({"membershipStatus": "native_grouped_alternatives",
                           "selectedCardIds": selected, "missingGroups": missing})
            if record["mode"] != mode:
                record["activationStatus"] = "other_mode"
            elif missing:
                record["activationStatus"] = "missing_cards"
            elif record["issues"]:
                record["activationStatus"] = "blocked_native_unsafe"
            else:
                record["activationStatus"] = "eligible"
            evaluated.append(record)

        highest = {}
        for record in evaluated:
            if record["activationStatus"] != "eligible":
                continue
            family, tier = self._set_family.get(record["setKey"], (str(record["setKey"]), 0))
            if family not in highest or tier > highest[family][0]:
                highest[family] = (tier, record["setKey"])
        for record in evaluated:
            if record["activationStatus"] != "eligible":
                continue
            family, tier = self._set_family.get(record["setKey"], (str(record["setKey"]), 0))
            winner = highest[family][1]
            if winner != record["setKey"]:
                record.update({"activationStatus": "higher_family_tier", "replacedBy": winner})
                continue
            raw_parameter = _int(record["effect"]["parameter"])
            runtime_parameter = max(0, min(policy.max_percent, raw_parameter))
            native = {
                "key": record["setKey"],
                "category": _int(record["sourceRow"].get("CAG")),
                "type": _int(record["sourceRow"].get("TYPE")),
                "grade": _int(record["sourceRow"].get("GR")),
                "parameter": runtime_parameter,
                "cards": [{"id": card_id} for card_id in record["selectedCardIds"]],
            }
            record.update({
                "active": True,
                "activationStatus": (
                    "active_grouped_battle_skill_reference_unresolved"
                    if record["battleSkillReference"]["status"]
                    == "unresolved_not_emitted_to_set_effect"
                    else "active_grouped"
                ),
                "runtimeParameter": runtime_parameter,
                "capApplied": runtime_parameter != raw_parameter,
                "native": native,
            })
            shell[mode].append(native)
        return {
            "setEffect": shell,
            "status": "enabled_grouped_v1",
            "evaluated": evaluated,
        }

    def inspect_battle_skill(self, skill_id: int) -> dict[str, Any]:
        skill_id = _int(skill_id)
        legacy = self._legacy_skills.get(skill_id)
        newer = self._new_skills.get(skill_id)
        missing = []
        if not newer:
            missing.append("new_skill_row")
        # Legacy numeric IDs do not preserve newer effect families: newer 19
        # is class ATK (native type 6), whereas legacy row 19 is type 5.
        # Require an explicit effect mapping even when a legacy row exists.
        missing.append("type")
        missing.extend(("ap_type", "over", "loop"))
        return {
            "skillId": skill_id,
            "status": "incomplete_native_join",
            "active": False,
            "legacySource": copy.deepcopy(legacy),
            "newSource": copy.deepcopy(newer),
            "missingNativeFields": sorted(set(missing)),
            "provenance": {
                "legacy": "battle_skill.json:BATTLE_SKILL",
                "new": "battle_skill_new.json:BATTLE_SKILL; key inferred from exact BA_SK_N name/order",
                "nativeContract": list(BATTLE_SKILL_FIELDS),
            },
        }

    def compile_battle_skill(
        self,
        skill_id: int,
        overrides: Mapping[str, Any] | None = None,
        policy: CombatDepthPolicy | None = None,
    ) -> dict[str, Any]:
        """Build a ten-field row only when explicit overrides close every gap."""

        policy = policy or CombatDepthPolicy()
        inspected = self.inspect_battle_skill(skill_id)
        legacy = inspected["legacySource"] or {}
        newer = inspected["newSource"] or {}
        values: dict[str, Any] = {
            "key": _int(skill_id),
            "type": None,
            "ap_type": None,
            "bsk_turn": newer.get("BSK_TURN"),
            "con": newer.get("CON"),
            "para": newer.get("PARA"),
            "para_2": newer.get("PARA_2"),
            "pos": newer.get("POS"),
            "over": None,
            "loop": None,
        }
        for name, value in (overrides or {}).items():
            if name not in BATTLE_SKILL_FIELDS:
                raise ValueError(f"unknown BattleSkill field override: {name}")
            values[name] = value
        missing = [name for name in BATTLE_SKILL_FIELDS if values.get(name) is None]
        if missing:
            inspected["missingNativeFields"] = missing
            return inspected
        native = {name: _int(values[name]) for name in BATTLE_SKILL_FIELDS}
        valid = (
            native["key"] > 0 and 0 <= native["type"] <= 100
            and 0 <= native["ap_type"] <= 100
            and 0 <= native["bsk_turn"] <= 10_000
            and 0 <= native["con"] <= 10_000
            and 0 <= native["para"] <= 1_000_000
            and 0 <= native["para_2"] <= 1_000_000
            and 0 <= native["pos"] <= 1_000_000
            and native["over"] in (0, 1) and native["loop"] in (0, 1)
        )
        if not valid:
            inspected.update({"status": "blocked_native_unsafe", "validation": "out_of_range"})
            return inspected
        if not policy.active("battle_skills_enabled"):
            inspected.update({
                "status": "complete_but_disabled", "nativeCandidate": native,
                "missingNativeFields": [],
            })
            return inspected
        inspected.update({
            "status": "active_configured_join", "active": True,
            "native": native, "missingNativeFields": [],
            "joinProvenance": "explicit parent overrides plus recovered named fields",
        })
        return inspected

    def battle_skills_for_cards(
        self,
        cards: Iterable[Mapping[str, Any] | int],
        overrides_by_skill: Mapping[int, Mapping[str, Any]] | None = None,
        policy: CombatDepthPolicy | None = None,
    ) -> dict[str, Any]:
        skill_ids = set()
        for card in cards:
            if isinstance(card, Mapping):
                skill_id = _int(card.get("b_skill", card.get("B_SK", 0)))
                if not skill_id:
                    card_id = _int(card.get("cardId", card.get("CARD_ID", 0)))
                    skill_id = _int(self._cards.get(card_id, {}).get("B_SK"))
            else:
                skill_id = _int(self._cards.get(_int(card), {}).get("B_SK"))
            if skill_id > 0:
                skill_ids.add(skill_id)
        records = [
            self.compile_battle_skill(
                skill_id, (overrides_by_skill or {}).get(skill_id), policy,
            )
            for skill_id in sorted(skill_ids)
        ]
        return {
            "battleSkills": [row["native"] for row in records if row.get("active")],
            "records": records,
            "status": "active" if any(row.get("active") for row in records) else "disabled_or_unresolved",
        }

    def equipment_detail(self, item: Mapping[str, Any] | int) -> dict[str, Any]:
        item_id = _int(item.get("itemId", item.get("ITEM_ID", 0))) if isinstance(item, Mapping) else _int(item)
        master = self._items.get(item_id)
        if not master:
            return {"itemId": item_id, "status": "missing", "active": False}
        stats = {
            "atk": _int(master.get("ATK")),
            "def": _int(master.get("DEF")),
            "hp": _int(master.get("HP")),
            "etc": _int(master.get("ETC")),
            "price": _int(master.get("PRICE")),
        }
        candidates = []
        for stat_name, prefix in (("atk", 1000), ("def", 2000), ("hp", 3000)):
            value = stats[stat_name]
            matching = [
                copy.deepcopy(row) for row in self.item_stat_rows
                if _int(row.get(stat_name.upper())) == value and value > 0
            ]
            candidates.extend({
                "stat": stat_name, "value": value,
                "candidateStatId": _int(row.get("STAT ID")),
                "expectedFamily": prefix,
                "status": "candidate_only_unproven_join",
            } for row in matching)
        return {
            "itemId": item_id, "status": "recovered_item_master_exact",
            "active": False, "name": master.get("NAME_EN", ""),
            "grade": _int(master.get("GRADE")),
            "class": _int(master.get("CLASS")),
            "stats": stats, "sourceRow": copy.deepcopy(master),
            "itemStatCandidates": candidates,
            "provenance": {
                "stats": "item.json:ITEMS",
                "candidateTable": "item_stat.json:ITEM_STAT",
                "candidateJoin": "unproven; never applied automatically",
            },
        }

    def equipment_totals(
        self,
        items: Iterable[Mapping[str, Any] | int],
        policy: CombatDepthPolicy | None = None,
    ) -> dict[str, Any]:
        policy = policy or CombatDepthPolicy()
        details = [self.equipment_detail(item) for item in items]
        raw = {name: sum(_int(row.get("stats", {}).get(name)) for row in details) for name in ("atk", "def", "hp")}
        if not policy.active("equipment_stats_enabled"):
            return {
                "status": "disabled_default", "active": False,
                "totals": {"atk": 0, "def": 0, "hp": 0},
                "descriptiveTotals": raw, "items": details,
            }
        totals = {
            "atk": min(policy.max_equipment_atk, max(0, raw["atk"])),
            "def": min(policy.max_equipment_def, max(0, raw["def"])),
            "hp": min(policy.max_equipment_hp, max(0, raw["hp"])),
        }
        return {
            "status": "active_recovered_item_master", "active": True,
            "totals": totals, "rawTotals": raw,
            "capApplied": totals != raw, "items": details,
        }

    def _card_master(self, card: Mapping[str, Any] | int) -> dict[str, Any]:
        if isinstance(card, Mapping):
            card_id = _int(card.get("cardId", card.get("CARD_ID", 0)))
            return self._cards.get(card_id, dict(card))
        return self._cards.get(_int(card), {})

    def quote_fusion_cost(
        self,
        action: str,
        cards: Sequence[Mapping[str, Any] | int],
        policy: CombatDepthPolicy | None = None,
        mix_point_table: Sequence[Mapping[str, Any]] | None = None,
    ) -> dict[str, Any]:
        policy = policy or CombatDepthPolicy()
        action_key = str(action).strip().lower().replace("-", "_")
        masters = [self._card_master(card) for card in cards]
        if not masters or any(not row for row in masters):
            return {"action": action_key, "status": "blocked_missing_card_master", "debitReady": False}
        if action_key in {"enhance", "fusion_card"}:
            cost = sum(max(0, _int(row.get("ENH_PRICE"))) for row in masters)
            return self._gold_quote(action_key, cost, policy, "native_audited_exact", True)
        if action_key in {"evolve", "fusion_evolve"}:
            if len(masters) != 2:
                return {"action": action_key, "status": "blocked_requires_two_cards", "debitReady": False}
            cost = sum(max(0, _int(row.get("INV_PRICE"))) for row in masters)
            return self._gold_quote(action_key, cost, policy, "native_audited_exact", True)
        if action_key in {"beyond", "transform", "fusion_superevolve", "fusion_super_evolve"}:
            if len(masters) != 2:
                return {"action": action_key, "status": "blocked_requires_two_cards", "debitReady": False}
            buckets = {_int(row.get("D_PROBA")) for row in masters}
            if len(buckets) != 1 or next(iter(buckets)) not in BEYOND_COST_BY_D_PROBA:
                return {"action": action_key, "status": "blocked_incompatible_d_proba", "debitReady": False}
            bucket = next(iter(buckets))
            each = BEYOND_COST_BY_D_PROBA[bucket]
            return {
                "action": action_key,
                "status": "recovered_external_cost" if policy.active("recovered_beyond_costs_enabled") else "recovered_external_cost_disabled",
                "debitReady": policy.active("recovered_beyond_costs_enabled"),
                "currency": "star_stones", "dProba": bucket,
                "cost": {color: each for color in STAR_STONE_COLORS},
                "provenance": {
                    "eligibility": "native BeyondRecord D_PROBA comparison",
                    "amount": "surviving Spirit Stones Transforming page",
                },
            }
        if action_key in {"composition", "fusion_mixcards"}:
            if len(masters) != 2:
                return {"action": action_key, "status": "blocked_requires_two_cards", "debitReady": False}
            indices = [self._composition_index(row) for row in masters]
            if any(index is None for index in indices):
                return {"action": action_key, "status": "blocked_native_index_out_of_range", "debitReady": False}
            if mix_point_table is not None:
                costs = self._composition_cost_row(mix_point_table)
                if costs is None:
                    return {"action": action_key, "status": "blocked_malformed_mix_point_table", "debitReady": False}
                cost = sum(costs[index] for index in indices if index is not None)
                return self._gold_quote(action_key, cost, policy, "parent_supplied_table", True)
            if not policy.active("reconstructed_composition_costs_enabled"):
                return {
                    "action": action_key, "status": "blocked_missing_mix_point_table",
                    "debitReady": False, "indices": indices,
                    "provenance": "native index formula exact; historical numeric table unrecovered",
                }
            if len(policy.composition_gold_costs) != 7:
                return {"action": action_key, "status": "blocked_malformed_policy", "debitReady": False}
            cost = sum(max(0, _int(policy.composition_gold_costs[index])) for index in indices if index is not None)
            quote = self._gold_quote(action_key, cost, policy, "reconstructed_estimate", True)
            quote["indices"] = indices
            return quote
        raise ValueError(f"unknown fusion action: {action}")

    @staticmethod
    def _composition_index(row: Mapping[str, Any]) -> int | None:
        c_type, invo = _int(row.get("C_TYPE")), _int(row.get("INVO"))
        index = invo - 1 if c_type == 1 else invo + 3 if c_type == 2 else invo + 4 if c_type == 3 else -1
        return index if 0 <= index <= 6 else None

    @staticmethod
    def _composition_cost_row(table: Sequence[Mapping[str, Any]]) -> list[int] | None:
        columns = ("n", "np", "npp", "nppp", "hn", "r", "rp")
        if len(table) != 3 or not all(isinstance(row, Mapping) for row in table):
            return None
        row = table[2]
        if any(name not in row or _int(row[name], -1) < 0 for name in columns):
            return None
        return [_int(row[name]) for name in columns]

    @staticmethod
    def _gold_quote(
        action: str, cost: int, policy: CombatDepthPolicy,
        provenance: str, debit_ready: bool,
    ) -> dict[str, Any]:
        raw = max(0, _int(cost))
        capped = min(max(0, policy.max_gold_cost), raw)
        return {
            "action": action, "status": provenance,
            "debitReady": bool(debit_ready), "currency": "gold",
            "cost": capped, "rawCost": raw, "capApplied": capped != raw,
            "provenance": provenance,
        }

    def _devil_mode_profile(self, mode: int) -> dict[str, Any]:
        modes = self.devil_course_profile.get("modes", {})
        row = modes.get(str(_bounded(mode, 0, 2)), {}) if isinstance(modes, Mapping) else {}
        return dict(row) if isinstance(row, Mapping) else {}

    def devil_floor_count(
        self,
        mode: int,
        policy: CombatDepthPolicy | None = None,
    ) -> int:
        """Return APK227's 12-floor limit unless research mode is explicit."""

        policy = policy or CombatDepthPolicy()
        if policy.active("devil_historical_course_enabled"):
            count = _int(self._devil_mode_profile(mode).get("floorCount"))
            if count in (12, 16, 20):
                return count
        return ACTIVE_APK_DEVIL_COMPLETION_FLOOR

    def _devil_exact(self, monster_id: int) -> dict[str, int] | None:
        source = self._devils.get(_int(monster_id)) or self._normal_monsters.get(
            _int(monster_id))
        if not source:
            return None
        return {
            "monsterId": _int(monster_id), "atk": _int(source.get("ATK")),
            "hp": _int(source.get("HP")), "turn": _int(source.get("TURN")),
            "weak": _int(source.get("WEAK")), "aType": _int(source.get("A_TYPE")),
            "o1Type": _int(source.get("O1_TYPE")), "o1Num": _int(source.get("O1_NUM")),
            "o1Pos": _int(source.get("O1_POS")),
        }

    def _devil_waves(
        self,
        mode: int,
        floor: int,
        profile: Mapping[str, Any],
    ) -> list[dict[str, Any]]:
        wave_counts = profile.get("waveCounts", [])
        wave_count = _bounded(
            wave_counts[floor - 1] if floor <= len(wave_counts) else 2,
            2, 6,
        )
        support = tuple(
            _int(monster_id) for monster_id in profile.get("supportRoster", [])
            if _int(monster_id) in self._normal_monsters
        ) or (1, 2, 3, 4)
        bosses = tuple(
            _int(monster_id) for monster_id in profile.get("bossRoster", [])
            if _int(monster_id) in self._devils
        ) or DEVIL_PLUS_ROSTER
        rules = self.devil_course_profile.get("encounterRules", {})
        multi_every = max(1, _int(rules.get("multiEnemyEvery"), 3))
        max_enemies = _bounded(rules.get("maxEnemiesPerWave"), 1, 4)
        waves: list[dict[str, Any]] = []
        for wave in range(1, wave_count + 1):
            is_boss = wave == wave_count
            if is_boss:
                enemy = [bosses[(floor - 1) % len(bosses)]]
            else:
                first_index = (floor + wave - 2) % len(support)
                enemy = [support[first_index]]
                if max_enemies > 1 and (floor + wave) % multi_every == 0:
                    for offset in range(1, max_enemies):
                        enemy.append(support[(first_index + offset) % len(support)])
            waves.append({
                "wave": wave,
                "enemy": enemy,
                "boss": is_boss,
                "status": "reconstructed_client_owned_roster",
            })
        return waves

    def _devil_chest_policy(
        self,
        floor: int,
        floor_count: int,
        policy: CombatDepthPolicy,
    ) -> dict[str, Any]:
        loot = self.devil_course_profile.get("lootPolicy", {})
        final_floor = floor == floor_count
        quality_band = min(4, 1 + ((floor - 1) * 4 // max(1, floor_count)))
        chest = {
            "eligible": bool(loot.get("perFloorChestReported", False)),
            "guaranteed": bool(final_floor and loot.get("finalFloorChestGuaranteed", False)),
            "qualityBand": quality_band,
            "chanceKnown": False,
            "status": "disabled_unvalidated_probability",
            "observedValues": {},
            "reportedCategories": [],
        }
        if policy.active("devil_estimated_loot_enabled"):
            chest.update({
                "status": "enabled_observed_values_only_probability_unresolved",
                "observedValues": copy.deepcopy(loot.get("observedValues", {})),
                "reportedCategories": list(loot.get("reportedUnvalidatedCategories", [])),
            })
        return chest

    def devil_course_plan(
        self,
        mode: int,
        policy: CombatDepthPolicy | None = None,
    ) -> list[dict[str, Any]]:
        """Build a complete active course without exposing out-of-range floors."""

        policy = policy or CombatDepthPolicy()
        return [
            self.devil_floor_plan(mode, floor, policy)
            for floor in range(1, self.devil_floor_count(mode, policy) + 1)
        ]

    def devil_floor_plan(
        self,
        mode: int,
        floor: int,
        policy: CombatDepthPolicy | None = None,
    ) -> dict[str, Any]:
        policy = policy or CombatDepthPolicy()
        mode = _bounded(mode, 0, 2)
        course_active = (
            policy.active("devil_reconstructed_course_enabled")
            or policy.active("devil_historical_course_enabled")
        )
        floor_count = self.devil_floor_count(mode, policy)
        floor = _bounded(floor, 1, floor_count)
        profile = self._devil_mode_profile(mode) if course_active else {}
        waves = self._devil_waves(mode, floor, profile) if course_active else []
        if waves:
            monster_id = waves[-1]["enemy"][0]
        else:
            if mode == 0:
                roster = DEVIL_BASE_ROSTER
            elif mode == 1:
                roster = DEVIL_BASE_ROSTER if floor <= 4 else DEVIL_PLUS_ROSTER
            else:
                roster = DEVIL_PLUS_ROSTER
            monster_id = roster[(floor - 1) % len(roster)]
        exact = self._devil_exact(monster_id)
        if not exact:
            return {
                "mode": mode, "floor": floor, "floorCount": floor_count,
                "status": "blocked_missing_monster", "active": False,
            }
        common = {
            "mode": mode,
            "floor": floor,
            "floorCount": floor_count,
            "waveCount": len(waves) if waves else 1,
            "waves": waves,
            "chest": self._devil_chest_policy(floor, floor_count, policy),
        }
        completion_reward = (
            copy.deepcopy(profile.get("finalCompletionReward", {}))
            if course_active and floor == floor_count else {}
        )
        if not policy.active("devil_balance_enabled"):
            return {
                **common,
                "status": "disabled_default", "active": False, "monster": exact,
                "reward": {"gold": 100 * (mode + 1), "exp": 10},
                "completionReward": completion_reward,
                "continueGem": 5,
                "provenance": {
                    "monster": "devil_monster.json recovered exact",
                    "courseShape": (
                        "2014 video/tester reconstruction; enabled independently"
                        if course_active else "legacy twelve-floor single-wave default"
                    ),
                    "orderRewardsScaling": "reconstructed and not applied",
                },
            }
        atk_steps = (0.020, 0.030, 0.040)
        hp_steps = (0.035, 0.045, 0.055)
        atk_scale = 1.0 + (floor - 1) * atk_steps[mode]
        hp_scale = 1.0 + (floor - 1) * hp_steps[mode]
        monster = dict(exact)
        monster["atk"] = min(policy.max_devil_atk, max(1, round(exact["atk"] * atk_scale)))
        monster["hp"] = min(policy.max_devil_hp, max(1, round(exact["hp"] * hp_scale)))
        floor_band = 1 + (floor - 1) // 4
        gold = min(policy.max_devil_floor_gold, 100 * (mode + 1) * floor_band)
        exp = min(1_000, 10 * (mode + 1) * floor_band)
        continue_gem = min(25, 5 + mode * 2 + (floor - 1) // 4)
        return {
            **common,
            "status": "active_reconstructed_balance", "active": True,
            "monster": monster, "sourceMonster": exact,
            "scaling": {"atk": atk_scale, "hp": hp_scale},
            "reward": {"gold": gold, "exp": exp},
            "completionReward": completion_reward,
            "continueGem": continue_gem,
            "provenance": {
                "monsterStatsAndBehavior": "devil_monster.json recovered exact",
                "rosterOrder": (
                    "video/tester course shape with conservative recovered Devil roster"
                    if course_active else "conservative four-pair twelve-floor reconstruction"
                ),
                "waveTopology": (
                    "partially video-observed and conservatively interpolated"
                    if course_active else "legacy single-wave projection"
                ),
                "scalingRewardsContinue": "configurable local estimate with hard caps",
            },
        }


def build_devil_reward_payload(
    gold: int = 0,
    cards: Sequence[Mapping[str, Any]] | None = None,
    items: Sequence[Mapping[str, Any]] | None = None,
    stones: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Serialize rewards without the native-crashing empty ``card`` array."""

    payload: dict[str, Any] = {
        "item": [dict(row) for row in (items or ())],
        "stone": [dict(row) for row in (stones or ())],
        "gold": max(0, _int(gold)),
    }
    card_rows = [dict(row) for row in (cards or ())]
    if card_rows:
        payload["card"] = card_rows
    return payload


def load_default_catalog(
    repo_root: str | Path | None = None, *, allow_missing: bool = False
) -> CombatDepthCatalog:
    """Load the master catalog or an empty catalog for an explicit local preview."""

    try:
        return CombatDepthCatalog.from_repo(repo_root)
    except FileNotFoundError:
        if not allow_missing:
            raise
        return CombatDepthCatalog(
            set_rows=[], legacy_skill_rows=[], new_skill_rows=[], item_rows=[],
            item_stat_rows=[], card_rows=[], devil_rows=[], normal_monster_rows=[],
        )


__all__ = [
    "ACTIVE_APK_DEVIL_COMPLETION_FLOOR", "BATTLE_SKILL_FIELDS",
    "BEYOND_COST_BY_D_PROBA", "CombatDepthCatalog", "CombatDepthPolicy",
    "SET_EFFECT_MODES", "build_devil_reward_payload", "load_default_catalog",
]
