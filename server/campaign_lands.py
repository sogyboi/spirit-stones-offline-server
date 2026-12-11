"""Confidence-labelled Lands 1-3 campaign reconstruction.

This module is deliberately independent from ``server.py``.  It preserves the
artifact-backed Brikeaz encounters and supplies the missing full Lysis and
Trials shapes.  Inferred data is always labelled; callers must not present it
as recovered OG server truth.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import brikeaz_campaign
import campaign_authoring
import campaign_balance_policy


STAGES_PER_DUNGEON = 6
DUNGEONS_PER_LOCATION = 6

CONFIRMED_NATIVE = "confirmed_native"
CONFIRMED_EXTERNAL = "confirmed_external"
HIGH_BEST_FIT = "high_best_fit"
MEDIUM_BEST_FIT = "medium_best_fit"
LOW_GUESS = "low_guess"

OG_EVIDENCE_PATH = (
    Path(__file__).resolve().parent.parent
    / "artifacts" / "campaign_production_reconstruction_20260710" / "campaign_dungeon_evidence.json"
)
CAMPAIGN_EVIDENCE_PROVENANCE = (
    "campaign-boss-evidence-v1",
    "og-monster-master-v1",
)
_BOSS_EVIDENCE: dict[tuple[int, int, int], dict[str, Any]] | None = None


def _boss_evidence(land: int, location: int, dungeon: int) -> dict[str, Any]:
    global _BOSS_EVIDENCE
    if _BOSS_EVIDENCE is None:
        rows: dict[tuple[int, int, int], dict[str, Any]] = {}
        try:
            data = json.loads(OG_EVIDENCE_PATH.read_text(encoding="utf-8"))
            rows = {
                (int(row["land"]), int(row["location"]), int(row["dungeon"])): row
                for row in data.get("dungeons", []) if isinstance(row, dict)
            }
        except (OSError, ValueError, TypeError, KeyError):
            # Campaign play remains available if the audit artifact is omitted;
            # the fallback is explicitly low-confidence rather than upgraded.
            rows = {}
        _BOSS_EVIDENCE = rows
    row = _BOSS_EVIDENCE.get((land, location, dungeon), {})
    source_confidence = str(row.get("boss_confidence") or "unknown")
    confidence = {
        CONFIRMED_EXTERNAL: CONFIRMED_EXTERNAL,
        HIGH_BEST_FIT: HIGH_BEST_FIT,
        MEDIUM_BEST_FIT: MEDIUM_BEST_FIT,
    }.get(source_confidence, LOW_GUESS)
    return {
        "confidence": confidence,
        "source_label": source_confidence,
        "selection_evidence": str(row.get("boss_selection_evidence") or "No per-dungeon OG boss evidence row loaded."),
        # Keep a stable, player-safe provenance label in the callback instead
        # of exposing workstation paths or internal evidence filenames.
        "provenance": list(CAMPAIGN_EVIDENCE_PROVENANCE),
    }


LANDS: dict[int, dict[str, Any]] = {
    1: {
        "id": "land1", "name": "Brikeaz Continent", "confidence": CONFIRMED_EXTERNAL,
        "locations": [
            ("Normal Forest", ["Windy Forest", "Echoing Cave", "Windy Plain", "Forest of Silence", "Deep in Echoing Cave", "End of Echoing Cave"]),
            ("Rebels' Base", ["Ruins of the War", "Rebels' Camp", "Shadow Forest", "Rebels' Castle", "Deep Underground Prison", "Rebels' Final Camp"]),
            ("Human City", ["Golden Plain", "Warriors' Graveyard", "Deep in Warriors' Graveyard", "Underground Slave Prison", "Knight Castle", "Deep in Knight Castle"]),
            ("Central Mountain", ["Ancient Shrine Site", "Ancient Abbey", "Ancient City Remains", "Pilgrim's Red Cliff", "Pilgrim's Cave", "End of Pilgrim's Cave"]),
            ("Frozen Land", ["Cold Ice Wall", "Ice Castle", "Iceberg of Despair", "Sharp Ice Cave", "High on Iceberg of Despair", "End of Ice Castle"]),
            ("Volcanic Island", ["Everlasting Volcano", "Fire Cave", "Crystal Cave", "Fiery Underground Prison", "Melted Historic Site", "Deep in Historic Site"]),
            ("Jungle Island", ["Beast Cave", "Jungle Forest of Chaos", "Beast Graveyard", "Historic Site of Time", "Spirit Forest", "Deep in Jungle Forest of Chaos"]),
            ("Desert", ["Sand Mirage", "End of Sand Mirage", "Dried Oasis", "White Salt Forest", "Red Desert", "Sand Castle"]),
            ("Underwater City", ["Underwater Cave", "Poseidon Castle", "Coral Forest", "Deep in Poseidon Castle", "Endless Blue Hole", "Deep in Underwater Cave"]),
            ("Elf City", ["Elf Site", "Lermian Castle", "Inside Lermian Castle", "Shrine of War Gods", "Ancient Arena", "End of Elf Site"]),
            ("Elf Forest", ["Firefly Cave", "Spirit Cave", "Transparent Pond", "Inside Spirit Cave", "Mountain of Enlightenment", "Hidden Elf Site"]),
            ("Orc City", ["Taran Castle", "Inside Taran Castle", "Unnamed Shrine", "Horse Plain", "Gladiator Arena", "End of Horse Plain"]),
            ("Volcanic Zone", ["Labyrinth", "Remains of Volcano", "Magma Cave", "Burning Volcano", "Inside Magma Cave", "End of Labyrinth"]),
        ],
    },
    2: {
        "id": "land2", "name": "Lysis Continent", "confidence": LOW_GUESS,
        "locations": [
            ("Silent Harbor", ["Wharf #1", "Storage", "Pirates' Den", "Fish Market", "Wharf #2", "Pirates' Hideout"]),
            ("Empty City", ["Town Entrance", "Empty Square", "Spire", "Slum", "Dark Street", "Crumbled City"]),
            ("Echo Forest", ["Forest Road", "Forest Maze", "Trap", "Illusion Forest", "Snare", "Forest Queen"]),
            ("Endless Bridge", ["Dancing Bridge", "Raid 1", "Inevitable Fight", "Cloud Bridge", "Raid 2", "Endless Bridge"]),
            ("Steel Graveyard", ["Iron Wall", "Iron Cutter", "Iron Horse's Grave", "Gear", "Infinite Sword Border", "Ultimate Weapon"]),
            ("Quiet Forest", ["Shadow Forest", "Quiet Lake", "Loud Soul", "Bloody Forest", "Quiet Shrine", "Crumbled Border"]),
            ("Black Pier", ["Dragon Falls", "Stone Bridge", "Fallen Angel", "Black Rain", "Scapegoat", "Sanctuary"]),
            ("Resistance", ["Futile Resistance", "Loser", "Rally", "Counterattack", "The Lead", "Small Hope"]),
            ("Sewer", ["Infiltrate", "Black Blood", "Root of Pollution", "Labyrinth", "Exit", "Inside the Castle"]),
            ("White Island", ["Kitchen", "Diner", "Center Garden", "Grand Ballroom", "Center Isle", "Palace"]),
            ("Dragon Breath", ["Dragon's Nostril", "Dragon's Nasal Cavity", "Dragon's Bronchus", "Dragon's Airway", "Dragon's Lung 1", "Dragon's Lung 2"]),
            ("The Cliff of Icarus", ["Cliff of Desire", "Crack", "Crumble", "Fall", "Awakening", "Piece of Icarus"]),
            ("Volcanic Zone", ["Labyrinth", "Remains of Volcano", "Magma Cave", "Burning Volcano", "Inside Magma Cave", "End of Labyrinth"]),
        ],
    },
    3: {
        "id": "land3", "name": "Land of Trials", "confidence": LOW_GUESS,
        "locations": [
            ("Central Base", ["Land of Trials", "Assembly of Heroes", "Central Square", "Desolate Plains 1", "Desolate Plains 2", "Bridge of Trials"]),
            ("Land of Ice", ["Wintry Bridge", "Frozen Land", "Clear Lake", "Spike Canyon", "Deep in Spike Canyon", "Great Iceberg"]),
            ("Land of Lava", ["Simmering Land", "Volcanic Explosion", "Dangerous Crater", "Deep Red Land", "Lava Lake", "Overflowing Land"]),
            ("Land of Heat", ["Glaring Sun", "Simmering Heat", "Oasis of Hallucinations", "Sand Swamp", "Underground Desert Cave", "Deep in the Underground Desert Cave"]),
            ("Land of Miracles", ["Fresh Air", "Green Forest", "Red Roof Castle", "White Citadel", "Castle Hall", "Final Test"]),
        ],
    },
}


PROFILES: dict[str, dict[str, Any]] = {
    # The two-family six-dungeon order follows the contiguous native monster
    # families: A, A+, A++, B, B+, B++.  Exact Lysis location membership is a
    # high best fit from the original monster table and location sequence.
    "pirate": {"pool": [211, 212, 213, 214, 215, 219], "elite": [216, 217], "boss_sequence": [216, 217, 218, 220, 221, 222], "boss_confidence": HIGH_BEST_FIT},
    "ruined": {"pool": [223, 224, 228], "elite": [225, 226], "boss_sequence": [225, 226, 227, 229, 230, 231], "boss_confidence": HIGH_BEST_FIT},
    "insect": {"pool": [232, 233, 234, 238, 239], "elite": [235, 236], "boss_sequence": [235, 236, 237, 240, 241, 242], "boss_confidence": HIGH_BEST_FIT},
    "bridge": {"pool": [243, 244, 245, 249], "elite": [246, 247], "boss_sequence": [246, 247, 248, 250, 251, 252], "boss_confidence": HIGH_BEST_FIT},
    "machine": {"pool": [253, 254, 255, 256, 260, 261, 262], "elite": [257, 258], "boss_sequence": [257, 258, 259, 263, 264, 265], "boss_confidence": HIGH_BEST_FIT},
    "shrine": {"pool": [266, 267, 268, 269, 270, 274, 275, 276], "elite": [271, 272], "boss_sequence": [271, 272, 273, 277, 278, 279], "boss_confidence": HIGH_BEST_FIT},
    "black_pier": {"pool": [280, 281, 282, 283, 287, 300, 301], "elite": [284, 285], "boss_sequence": [284, 285, 286, 288, 289, 290], "boss_confidence": HIGH_BEST_FIT},
    "resistance": {"pool": [291, 295, 296, 302], "elite": [292, 293], "boss_sequence": [292, 293, 294, 297, 298, 299], "boss_confidence": HIGH_BEST_FIT},
    "sewer": {"pool": [303, 304, 305, 309, 313, 314, 315, 316], "elite": [306, 307], "boss_sequence": [306, 307, 308, 310, 311, 312], "boss_confidence": HIGH_BEST_FIT},
    "angel": {"pool": [313, 314, 315, 316, 320, 321], "elite": [317, 318], "boss_sequence": [317, 318, 319, 322, 323, 324], "boss_confidence": HIGH_BEST_FIT},
    "dragon": {"pool": [325, 326, 327, 328, 329, 330, 331, 335], "elite": [332, 333], "boss_sequence": [332, 333, 334, 336, 337, 338], "boss_confidence": HIGH_BEST_FIT},
    "cliff": {"pool": [339, 340, 341, 342, 346], "elite": [343, 344], "boss_sequence": [343, 344, 345, 347, 348, 349], "boss_confidence": HIGH_BEST_FIT},
    # The original table contains all 24 prior Lysis bosses at +++ in IDs
    # 350-373.  These six placements are a progressive playable sample only;
    # the exact six-dungeon selection was not recovered.
    "lysis_gauntlet": {"pool": [211, 212, 213, 214], "elite": [211, 213, 214],
                      "recall_pools": [[211, 212, 213, 214], [232, 233, 234, 238, 239], [253, 254, 255, 256, 260], [280, 281, 282, 283, 287], [313, 314, 315, 320, 321], [339, 340, 341, 342, 346]],
                      "boss_sequence": [350, 355, 359, 363, 369, 373], "boss_confidence": LOW_GUESS},
    # Central Base has no unique post-373 family.  Keep a clearly provisional
    # cross-region trial selection rather than reusing an unrelated old family.
    "trial": {"pool": [211, 213, 214, 219], "elite": [211, 214, 219],
              "recall_pools": [[211, 213, 214, 219], [243, 244, 245, 249], [266, 269, 274, 275, 276], [291, 295, 296, 300, 302], [327, 328, 329, 330, 335], [339, 340, 341, 342, 346]],
              "boss_sequence": [351, 357, 361, 365, 371, 373], "boss_confidence": LOW_GUESS},
    # Trials regions have one native three-variant family.  The repeated
    # base/base, +/+, ++/++ distribution is a medium-confidence playable fit.
    "ice": {"pool": [63, 64, 65, 66, 67, 72, 73, 74], "elite": [374, 375], "boss_sequence": [374, 374, 375, 375, 376, 376], "boss_confidence": MEDIUM_BEST_FIT},
    "lava": {"pool": [78, 80, 81, 88, 89, 90], "elite": [377, 378], "boss_sequence": [377, 377, 378, 378, 379, 379], "boss_confidence": MEDIUM_BEST_FIT},
    "heat": {"pool": [104, 105, 106, 108, 115, 179, 181], "elite": [380, 381], "boss_sequence": [380, 380, 381, 381, 382, 382], "boss_confidence": MEDIUM_BEST_FIT},
    "miracle": {"pool": [130, 131, 132, 133, 144, 145, 146, 147, 148], "elite": [383, 384], "boss_sequence": [383, 383, 384, 384, 385, 385], "boss_confidence": MEDIUM_BEST_FIT},
}

PROFILE_BY_LOCATION = {
    2: ["pirate", "ruined", "insect", "bridge", "machine", "shrine", "black_pier", "resistance", "sewer", "angel", "dragon", "cliff", "lysis_gauntlet"],
    3: ["trial", "ice", "lava", "heat", "miracle"],
}

BOSS_FAMILIES = {
    216: ("Jack the Pirate", 3), 220: ("Elaine", 3), 225: ("Balrog", 3), 229: ("Kronos", 3),
    235: ("Rafflesia", 3), 240: ("Queen Bee Miel", 3), 246: ("Mayahuel", 3), 250: ("Quetzalcoatl", 3),
    257: ("Android Sara", 3), 263: ("Gigasteam", 3), 271: ("Shaman Aoyi", 3), 277: ("Shironeko", 3),
    284: ("Seraphim", 3), 288: ("Lucifer", 3), 292: ("Valkyrie", 3), 297: ("Terracotta Warrior Rebel", 3),
    306: ("Butcher Zane", 3), 310: ("Red-horned Jared", 3), 317: ("Artemis", 3), 322: ("Merdin", 3),
    332: ("Furtur", 3), 336: ("Asmodeus", 3), 343: ("Bellerophon", 3), 347: ("Boreas", 3),
    374: ("Queen Marilla", 3), 377: ("Kalitan", 3), 380: ("Lizardman Nychus", 3), 383: ("Mikael", 3),
}
BOSS_NAMES_BY_ID = {
    base_id + index: name + ("+" * index)
    for base_id, (name, count) in BOSS_FAMILIES.items()
    for index in range(count)
}
BOSS_NAMES_BY_ID.update({
    350: "Jack the Pirate+++", 351: "Elaine+++", 352: "Balrog+++", 353: "Kronos+++",
    354: "Rafflesia+++", 355: "Queen Bee Miel+++", 356: "Mayahuel+++", 357: "Quetzalcoatl+++",
    358: "Android Sara+++", 359: "Gigasteam+++", 360: "Shaman Aoyi+++", 361: "Shironeko+++",
    362: "Seraphim+++", 363: "Lucifer+++", 364: "Valkyrie+++", 365: "Terracotta Warrior Rebel+++",
    366: "Butcher Zane+++", 367: "Red-horned Jared+++", 368: "Artemis+++", 369: "Merdin+++",
    370: "Furtur+++", 371: "Asmodeus+++", 372: "Bellerophon+++", 373: "Boreas+++",
})

LAND1_GENERATED_BOSS_SEQUENCES = {
    1: [6, 7, 8, 11, 12, 13], 2: [25, 27, 28, 30, 31, 32],
    3: [38, 39, 40, 44, 45, 46], 4: [51, 52, 53, 58, 59, 60],
    5: [68, 69, 70, 75, 76, 77], 6: [82, 83, 84, 85, 86, 87],
    7: [96, 97, 98, 99, 100, 101], 8: [109, 110, 111, 112, 113, 114],
    9: [122, 123, 124, 125, 126, 127], 10: [135, 136, 137, 138, 139, 140],
    11: [150, 151, 152, 153, 154, 155], 12: [162, 163, 164, 165, 166, 167],
    13: [172, 173, 174, 175, 176, 177],
}
LAND1_BOSS_NAMES = {
    6: "Wolfman", 7: "Wolfman+", 8: "Wolfman++", 11: "Half Human", 12: "Half Human+", 13: "Half Human++",
    25: "Rebel General", 27: "Hobgoblin+", 28: "Hobgoblin++", 30: "Ogre", 31: "Ogre+", 32: "Ogre++",
    38: "Dullahan", 39: "Dullahan+", 40: "Dullahan++", 44: "Lich King", 45: "Lich King+", 46: "Lich King++",
    51: "Cyclops", 52: "Cyclops+", 53: "Cyclops++", 58: "Giant", 59: "Giant+", 60: "Giant++",
    68: "Ice Golem", 69: "Ice Golem+", 70: "Ice Golem++", 75: "Ice Dragon", 76: "Ice Dragon+", 77: "Ice Dragon++",
    82: "Super Hydra", 83: "Super Hydra+", 84: "Super Hydra++", 85: "Manticore", 86: "Manticore+", 87: "Manticore++",
    96: "Ogre King", 97: "Ogre King+", 98: "Ogre King++", 99: "Tyrannosaurus", 100: "Tyrannosaurus+", 101: "Tyrannosaurus++",
    109: "Succubus Queen", 110: "Succubus Queen+", 111: "Succubus Queen++", 112: "Centaurus", 113: "Centaurus+", 114: "Centaurus++",
    122: "Sea Dragon", 123: "Sea Dragon+", 124: "Sea Dragon++", 125: "Kraken", 126: "Kraken+", 127: "Kraken++",
    135: "Elf Hero", 136: "Elf Hero+", 137: "Elf Hero++", 138: "Titan", 139: "Titan+", 140: "Titan++",
    150: "Phoenix", 151: "Phoenix+", 152: "Phoenix++", 153: "Lycanscope", 154: "Lycanscope+", 155: "Lycanscope++",
    162: "Two-Headed Ogre", 163: "Two-Headed Ogre+", 164: "Two-Headed Ogre++", 165: "Orc Lord", 166: "Orc Lord+", 167: "Orc Lord++",
    172: "Death Knight", 173: "Death Knight+", 174: "Death Knight++", 175: "Kras", 176: "Kras+", 177: "Kras++",
}

# Per-dungeon OG-art best fits.  Visual identity is confirmed from original
# assets, but the assignment remains an inference until a capture proves it.
BACKGROUND_BY_LOCATION: dict[int, list[list[int]]] = {
    1: [
        [1, 2, 3, 1, 2, 2], [4, 4, 1, 7, 5, 4], [3, 6, 6, 5, 7, 7],
        [8, 8, 8, 14, 2, 2], [9, 17, 9, 17, 9, 17], [14, 18, 2, 18, 14, 18],
        [2, 1, 6, 8, 1, 1], [10, 10, 10, 10, 10, 10], [12, 13, 11, 13, 11, 12],
        [8, 28, 28, 29, 29, 8], [1, 2, 15, 2, 8, 8], [28, 28, 24, 3, 29, 3],
        [14, 14, 18, 14, 18, 18],
    ],
    2: [
        [19]*6, [20]*6, [1, 1, 8, 1, 1, 1], [21]*6, [23]*6, [24]*6,
        [25, 21, 25, 31, 25, 28], [4, 4, 29, 4, 7, 4], [27, 27, 27, 27, 27, 5],
        [28, 28, 28, 28, 7, 28], [30]*6, [31]*6, [14, 14, 18, 14, 18, 18],
    ],
    3: [[29]*6, [9, 9, 17, 17, 17, 9], [14, 14, 18, 18, 14, 18], [10]*6, [1, 1, 28, 28, 32, 32]],
}


# Canonical ID -> safe translation boundary.  ``native_type=None`` means the
# local remake identity is useful evidence but must not be sent to the APK.
SPECIAL_BLOCKS = {
    "stage_lock_chain": {"native_type": 1, "remake_type": 1, "confidence": CONFIRMED_NATIVE},
    "stage_ivy": {"native_type": 8, "remake_type": 8, "confidence": CONFIRMED_NATIVE},
    "stage_ice_enhanced": {"native_type": 9, "remake_type": 9, "confidence": CONFIRMED_NATIVE},
    # Live IDA ScenePuzzle::makeSpecialBlock mapping:
    # 17=openEyeBlock, 22=boneBlock, 25=shiftBlock.
    "stage_bone": {"native_type": 22, "remake_type": 22, "confidence": MEDIUM_BEST_FIT,
                   "mapping_confidence": CONFIRMED_NATIVE},
    "stage_shift_moveable": {"native_type": 25, "remake_type": 25, "confidence": MEDIUM_BEST_FIT,
                             "mapping_confidence": CONFIRMED_NATIVE},
    "stage_x2_damage": {"native_type": 21, "remake_type": 21, "confidence": CONFIRMED_NATIVE},
    "stage_pipe": {"native_type": 26, "remake_type": 26, "confidence": CONFIRMED_NATIVE},
    "stage_eye_local": {"native_type": None, "remake_type": 17, "confidence": LOW_GUESS},
    "stage_door_local": {"native_type": None, "remake_type": 32, "confidence": LOW_GUESS},
}

# Preserve the original reviewed records verbatim.  In particular, Land 1 is
# evidence-backed and must not be filled by the provisional progression rules
# used for Lands 2-3.
REVIEWED_SPECIAL_STAGE_ASSIGNMENTS = {
    (1, 2, 1, 2): [("stage_lock_chain", [(1, 5), (2, 4)])],
    (1, 4, 2, 3): [("stage_ivy", [(2, 4), (3, 5)])],
    (1, 5, 3, 3): [("stage_ice_enhanced", [(3, 3), (4, 4)])],
    (1, 8, 4, 4): [("stage_shift_moveable", [(4, 3)])],
    (2, 3, 3, 3): [("stage_x2_damage", [(3, 2)])],
    (2, 5, 3, 3): [("stage_pipe", [(3, 3)])],
    (2, 9, 4, 2): [("stage_bone", [(4, 2), (5, 3)])],
    (3, 1, 1, 2): [("stage_lock_chain", [(1, 5), (2, 4)])],
    (3, 2, 1, 3): [("stage_ice_enhanced", [(3, 3), (4, 4)])],
    (3, 3, 2, 3): [("stage_bone", [(4, 2), (5, 3)])],
}


# One mechanic per dungeon gives the full campaign regular board variety
# without turning every stage into an obstacle stage.  Families are selected
# by region theme, while difficulty is introduced on stages 2, 3, then 4 as a
# location's dungeon sequence advances.  Land 1 additions are explicitly
# provisional; its four reviewed placements remain authoritative and unchanged.
# All new cells are interior so gravity cannot hide a mechanic at an edge.
SPECIAL_BLOCK_CELLS = {
    "stage_lock_chain": [(2, 2), (3, 3)],
    "stage_ivy": [(2, 4), (3, 4)],
    "stage_ice_enhanced": [(3, 2), (4, 3)],
    "stage_bone": [(4, 2), (5, 3)],
    "stage_shift_moveable": [(3, 3)],
    "stage_x2_damage": [(3, 2)],
    "stage_pipe": [(3, 3)],
}

SPECIAL_BLOCK_PROGRESSION_BY_LOCATION = {
    1: {
        1: ("stage_ivy", "stage_lock_chain", "stage_ivy", "stage_shift_moveable", "stage_x2_damage", "stage_bone"),
        2: ("stage_lock_chain", "stage_bone", "stage_shift_moveable", "stage_x2_damage", "stage_pipe", "stage_lock_chain"),
        3: ("stage_lock_chain", "stage_bone", "stage_pipe", "stage_shift_moveable", "stage_x2_damage", "stage_ivy"),
        4: ("stage_ivy", "stage_ivy", "stage_bone", "stage_shift_moveable", "stage_x2_damage", "stage_pipe"),
        5: ("stage_ice_enhanced", "stage_ice_enhanced", "stage_ice_enhanced", "stage_lock_chain", "stage_shift_moveable", "stage_ice_enhanced"),
        6: ("stage_bone", "stage_x2_damage", "stage_shift_moveable", "stage_pipe", "stage_lock_chain", "stage_bone"),
        7: ("stage_ivy", "stage_bone", "stage_lock_chain", "stage_shift_moveable", "stage_x2_damage", "stage_ivy"),
        8: ("stage_shift_moveable", "stage_x2_damage", "stage_bone", "stage_shift_moveable", "stage_lock_chain", "stage_shift_moveable"),
        9: ("stage_pipe", "stage_pipe", "stage_ivy", "stage_lock_chain", "stage_shift_moveable", "stage_x2_damage"),
        10: ("stage_lock_chain", "stage_ivy", "stage_x2_damage", "stage_shift_moveable", "stage_pipe", "stage_bone"),
        11: ("stage_ivy", "stage_lock_chain", "stage_bone", "stage_shift_moveable", "stage_x2_damage", "stage_ivy"),
        12: ("stage_lock_chain", "stage_bone", "stage_x2_damage", "stage_shift_moveable", "stage_pipe", "stage_lock_chain"),
        13: ("stage_bone", "stage_x2_damage", "stage_shift_moveable", "stage_pipe", "stage_lock_chain", "stage_bone"),
    },
    2: {
        1: ("stage_pipe", "stage_shift_moveable", "stage_x2_damage", "stage_bone", "stage_pipe", "stage_x2_damage"),
        2: ("stage_lock_chain", "stage_bone", "stage_ivy", "stage_shift_moveable", "stage_x2_damage", "stage_lock_chain"),
        3: ("stage_ivy", "stage_lock_chain", "stage_x2_damage", "stage_ivy", "stage_bone", "stage_lock_chain"),
        4: ("stage_shift_moveable", "stage_x2_damage", "stage_lock_chain", "stage_x2_damage", "stage_shift_moveable", "stage_lock_chain"),
        5: ("stage_pipe", "stage_bone", "stage_pipe", "stage_shift_moveable", "stage_x2_damage", "stage_lock_chain"),
        6: ("stage_ivy", "stage_bone", "stage_lock_chain", "stage_x2_damage", "stage_ivy", "stage_x2_damage"),
        7: ("stage_pipe", "stage_lock_chain", "stage_x2_damage", "stage_bone", "stage_lock_chain", "stage_shift_moveable"),
        8: ("stage_x2_damage", "stage_lock_chain", "stage_shift_moveable", "stage_x2_damage", "stage_x2_damage", "stage_bone"),
        9: ("stage_pipe", "stage_bone", "stage_ivy", "stage_bone", "stage_pipe", "stage_lock_chain"),
        10: ("stage_x2_damage", "stage_lock_chain", "stage_shift_moveable", "stage_lock_chain", "stage_ivy", "stage_pipe"),
        11: ("stage_x2_damage", "stage_pipe", "stage_bone", "stage_x2_damage", "stage_lock_chain", "stage_x2_damage"),
        12: ("stage_shift_moveable", "stage_lock_chain", "stage_x2_damage", "stage_bone", "stage_lock_chain", "stage_shift_moveable"),
        13: ("stage_x2_damage", "stage_bone", "stage_x2_damage", "stage_x2_damage", "stage_lock_chain", "stage_pipe"),
    },
    3: {
        1: ("stage_lock_chain", "stage_x2_damage", "stage_bone", "stage_shift_moveable", "stage_lock_chain", "stage_x2_damage"),
        2: ("stage_ice_enhanced", "stage_ice_enhanced", "stage_lock_chain", "stage_ice_enhanced", "stage_shift_moveable", "stage_ice_enhanced"),
        3: ("stage_x2_damage", "stage_bone", "stage_x2_damage", "stage_x2_damage", "stage_bone", "stage_lock_chain"),
        4: ("stage_x2_damage", "stage_lock_chain", "stage_shift_moveable", "stage_lock_chain", "stage_pipe", "stage_x2_damage"),
        5: ("stage_ivy", "stage_lock_chain", "stage_ice_enhanced", "stage_x2_damage", "stage_lock_chain", "stage_ivy"),
    },
}


def _special_stage_assignments() -> dict[tuple[int, int, int, int], list[tuple[str, list[tuple[int, int]]]]]:
    result = copy.deepcopy(REVIEWED_SPECIAL_STAGE_ASSIGNMENTS)
    reviewed_native_dungeons = {
        key[:3]
        for key, assignments in result.items()
        if any(SPECIAL_BLOCKS[registry_id]["native_type"] is not None for registry_id, _cells in assignments)
    }
    for land, locations in SPECIAL_BLOCK_PROGRESSION_BY_LOCATION.items():
        for location, dungeon_families in locations.items():
            for dungeon, registry_id in enumerate(dungeon_families, 1):
                if (land, location, dungeon) in reviewed_native_dungeons:
                    continue
                stage = 2 + (dungeon - 1) // 2
                key = (land, location, dungeon, stage)
                if key in result:
                    raise ValueError(f"special-block progression collides with reviewed stage {key}")
                result[key] = [(registry_id, copy.deepcopy(SPECIAL_BLOCK_CELLS[registry_id]))]
    return result


SPECIAL_STAGE_ASSIGNMENTS = _special_stage_assignments()

# SceneResult's native Princess/Spirit-Stone flow derives the awarded Stone
# directly from the sequential transport stage: 36 -> 1, 72 -> 2, ...,
# 432 -> 12.  Those are the first twelve Brikeaz location finales.  The
# previous sparse remake-authored mapping caused the right reward system to
# fire at the wrong locations and produced no client-visible Stone on the
# actual native milestones.
STONE_MILESTONES = {
    (1, location): location
    for location in range(1, 13)
}

# The production manifest freezes the full designed dispersion. These three
# historical routes are bound to map/selector/launch footage, all on Stage 5.
DOOR_MISSION_STAGES = {(2, 9, 1, 5), (2, 9, 4, 5), (2, 9, 6, 5)}
DOOR_MISSION_STAGE = (2, 9, 1, 5)  # Compatibility for older tooling.


def _mission_metadata(land: int, location: int, dungeon: int, stage: int) -> dict[str, Any]:
    if (land, location, dungeon, stage) in DOOR_MISSION_STAGES:
        return {
            "stage_type": 3,
            "native_mission_type": 3,
            "mission_kind": "door",
            "turn_limit": 5 if dungeon == 1 else 7,
            "targets": [{"type": block_type, "count": 5 if dungeon == 1 else 8 if dungeon == 4 else 7} for block_type in ((13, 2, 3, 4) if dungeon == 6 else (1, 2, 3, 4))],
            "confidence": CONFIRMED_EXTERNAL,
            "contract_confidence": CONFIRMED_NATIVE,
        }
    return {
        "stage_type": 0,
        "native_mission_type": 0,
        "mission_kind": "boss" if stage == 6 else "normal",
        "confidence": LOW_GUESS,
    }


def stage_id(land: int, location: int, dungeon: int, stage: int) -> int:
    """Collision-free reconstruction ID; Brikeaz keeps its existing IDs."""
    if land == 1:
        return brikeaz_campaign.brikeaz_stage_id(location, dungeon, stage)
    return land * 100000 + location * 1000 + dungeon * 10 + stage


def native_stage_id(land: int, location: int, dungeon: int, stage: int) -> int:
    """Sequential OG client transport ID; every location final is divisible by 36."""
    offsets = {1: 0, 2: 13 * 36, 3: 26 * 36}
    if land not in offsets or not 1 <= location <= len(LANDS[land]["locations"]):
        raise ValueError(f"invalid campaign coordinate {(land, location, dungeon, stage)}")
    if not 1 <= dungeon <= 6 or not 1 <= stage <= 6:
        raise ValueError(f"invalid campaign coordinate {(land, location, dungeon, stage)}")
    return offsets[land] + (location - 1) * 36 + (dungeon - 1) * 6 + stage


def context_for_native_stage_id(value: int) -> dict[str, int] | None:
    value = int(value)
    if not 1 <= value <= 1116:
        return None
    if value <= 468:
        land, local = 1, value - 1
    elif value <= 936:
        land, local = 2, value - 469
    else:
        land, local = 3, value - 937
    location, remainder = divmod(local, 36)
    dungeon, stage = divmod(remainder, 6)
    return {"world": land, "location": location + 1, "dungeon": dungeon + 1, "stage": stage + 1}


def _boss_for(profile: dict[str, Any], dungeon: int) -> int:
    return int(profile["boss_sequence"][max(0, min(DUNGEONS_PER_LOCATION - 1, dungeon - 1))])


def _monster_name(monster_id: int, boss_id: int = 0) -> str:
    if boss_id and monster_id == boss_id and boss_id in BOSS_NAMES_BY_ID:
        return BOSS_NAMES_BY_ID[boss_id]
    if boss_id and monster_id == boss_id and boss_id in LAND1_BOSS_NAMES:
        return LAND1_BOSS_NAMES[boss_id]
    return f"Monster {monster_id}"


def _correct_land1_generated_boss(result: dict[str, Any], location: int, dungeon: int, stage: int) -> None:
    """Correct only artifact rows explicitly labelled as generated holes."""
    if stage != STAGES_PER_DUNGEON or result.get("encounter_source") != "generated_campaign_not_og_confirmed":
        return
    boss_id = LAND1_GENERATED_BOSS_SEQUENCES[location][dungeon - 1]
    previous_boss = int(result.get("boss_id") or 0)
    result["boss_id"] = boss_id
    result["is_boss_stage"] = True
    result["boss_name"] = LAND1_BOSS_NAMES[boss_id]
    waves = result.get("waves") or []
    replaced = False
    if previous_boss:
        for wave in reversed(waves):
            for index in range(len(wave) - 1, -1, -1):
                if int(wave[index]) == previous_boss:
                    wave[index] = boss_id
                    replaced = True
                    break
            if replaced:
                break
    if not replaced:
        waves.append([boss_id])
    stats = result.setdefault("monster_stats", {})
    prior_stats = stats.pop(previous_boss, None) if previous_boss != boss_id else stats.get(boss_id)
    boss_stats = copy.deepcopy(prior_stats or {
        "level": 1, "size": 3, "aType": 6, "atk": 800, "hp": 5000, "turn": 2, "weak": 0,
    })
    boss_stats.update({"monsterId": boss_id, "name": LAND1_BOSS_NAMES[boss_id], "size": 3})
    stats[boss_id] = boss_stats
    evidence = _boss_evidence(1, location, dungeon)
    result["boss_assignment_confidence"] = evidence["confidence"]
    result["boss_evidence_label"] = evidence["source_label"]
    result["boss_selection_evidence"] = evidence["selection_evidence"]
    result["boss_assignment_provenance"] = evidence["provenance"]


def _waves(profile: dict[str, list[int]], location: int, dungeon: int, stage: int) -> list[list[int]]:
    pool = profile["recall_pools"][dungeon - 1] if "recall_pools" in profile else profile["pool"]
    seed = location * 31 + dungeon * 11 + stage * 5
    count = 2 + min(2, stage // 2)
    waves: list[list[int]] = []
    for wave in range(count):
        size = 2 + ((stage + wave) % 2)
        waves.append([pool[(seed + wave * 3 + slot) % len(pool)] for slot in range(size)])
    if stage == STAGES_PER_DUNGEON:
        waves.append([_boss_for(profile, dungeon)])
    elif stage in (3, 5) and "recall_pools" not in profile:
        waves[-1][-1] = profile["elite"][(location + dungeon + stage) % len(profile["elite"])]
    return waves


def _special_metadata(land: int, location: int, dungeon: int, stage: int) -> dict[str, Any]:
    records = []
    native_slots = []
    for canonical_id, cells in SPECIAL_STAGE_ASSIGNMENTS.get((land, location, dungeon, stage), []):
        translation = SPECIAL_BLOCKS[canonical_id]
        packed_position = int("".join(f"{row}{column}" for row, column in cells))
        row = {
            "canonical_registry_id": canonical_id,
            **translation,
            # The four reviewed Land 1 rows retain their registry confidence;
            # additional Land 1 distribution is playable reconstruction, not
            # a claim about the missing OG quest payload.
            "confidence": (
                translation["confidence"]
                if (land, location, dungeon, stage) in REVIEWED_SPECIAL_STAGE_ASSIGNMENTS
                else LOW_GUESS
            ),
            "count": len(cells),
            # Legacy tuple labels were transposed. Keep wire cells unchanged.
            "cells": [{"row": column, "column": row} for row, column in cells],
            "position": packed_position,
        }
        records.append(row)
        if translation["native_type"] is not None:
            native_slots.append({"native_type": translation["native_type"], "count": len(cells), "position": packed_position})
    return {
        "records": records,
        "native_obstacles_by_wave": [{"wave": 1, "slots": native_slots}] if native_slots else [],
        "safe_for_native_emission": bool(records) and len(native_slots) == len(records),
        "translation_notes": "Canonical IDs are authoritative; local and native numbers are intentionally separate.",
    }


def _story_metadata(land: int, location: int, dungeon: int, stage: int) -> dict[str, Any]:
    is_location_clear = dungeon == DUNGEONS_PER_LOCATION and stage == STAGES_PER_DUNGEON
    stone = STONE_MILESTONES.get((land, location)) if is_location_clear else None
    return {
        "trigger": "location_clear" if is_location_clear else "none",
        "eligible_for_native_result_mode_4": is_location_clear,
        "native_result_mode": 4 if is_location_clear else None,
        "speaker": "Kiara" if is_location_clear else None,
        "localization_keys": ["RESULT.PRINCESS_TALK_1", "RESULT.PRINCESS_TALK_2"] if is_location_clear else [],
        "location_reward_type_candidates": [5, 6, 7, 8] if is_location_clear else [],
        "reward_then_prompt_order": ["princess_talk_1", "princess_talk_2", "location_reward", "spirit_stone_prompt"] if is_location_clear else [],
        "spirit_stone_id": stone,
        "sequence_confidence": CONFIRMED_NATIVE if is_location_clear else "not_applicable",
        "milestone_confidence": CONFIRMED_NATIVE if stone else "not_applicable",
        "trigger_confidence": CONFIRMED_NATIVE if is_location_clear else "not_applicable",
        "milestone_source": "SceneResult::cbOK native_stage_id_div_36" if stone else None,
        "notes": "Native mode 4 is first-clear location-final flow; transport stages 36 through 432 award Spirit Stones 1 through 12.",
    }


def _generated_stage(land: int, location: int, dungeon: int, stage: int) -> dict[str, Any]:
    land_row = LANDS[land]
    location_name, dungeons = land_row["locations"][location - 1]
    dungeon_name = dungeons[dungeon - 1]
    profile_name = PROFILE_BY_LOCATION[land][location - 1]
    profile = PROFILES[profile_name]
    waves = _waves(profile, location, dungeon, stage)
    boss_id = _boss_for(profile, dungeon) if stage == 6 else 0
    boss_evidence = _boss_evidence(land, location, dungeon)
    power_index = (location - 1) * 36 + (dungeon - 1) * 6 + stage
    stage_balance = campaign_balance_policy.target_balance(
        land, location, dungeon, stage, is_boss=False,
    )
    boss_balance = campaign_balance_policy.target_balance(
        land, location, dungeon, stage, is_boss=True,
    )
    monster_stats = {
        monster_id: {
            "monsterId": monster_id, "name": _monster_name(monster_id, boss_id), "level": max(1, power_index // 8),
            "size": 3 if monster_id == boss_id else 1, "aType": 6,
            "atk": (boss_balance if monster_id == boss_id else stage_balance)["atk"],
            "hp": (boss_balance if monster_id == boss_id else stage_balance)["hp"],
            "turn": stage_balance["turn"], "weak": 0,
        }
        for wave in waves for monster_id in wave
    }
    return {
        "land": land, "land_id": land_row["id"], "location": location, "dungeon": dungeon, "stage": stage,
        "stageId": stage_id(land, location, dungeon, stage),
        "stage_key": f"land{land}_loc{location}_dun{dungeon}_stage{stage}",
        "location_name": location_name, "mission_name": dungeon_name,
        "stage_name": f"{dungeon_name} - Stage {stage}", "is_boss_stage": stage == 6, "boss_id": boss_id,
        "boss_name": _monster_name(boss_id, boss_id) if boss_id else "",
        "stamina": stage_balance["stamina"], "gold": stage_balance["gold"],
        "exp": stage_balance["exp"], "background_id": BACKGROUND_BY_LOCATION[land][location - 1][dungeon - 1],
        "background_path": f"res://ref/sprites/puzzle_bg_{BACKGROUND_BY_LOCATION[land][location - 1][dungeon - 1]}.png",
        "background_confidence": HIGH_BEST_FIT, "encounter_source": "themed_best_fit_not_og_confirmed",
        "encounter_confidence": MEDIUM_BEST_FIT if land == 2 else LOW_GUESS,
        "boss_assignment_confidence": boss_evidence["confidence"],
        "boss_evidence_label": boss_evidence["source_label"],
        "boss_selection_evidence": boss_evidence["selection_evidence"],
        "boss_assignment_provenance": boss_evidence["provenance"],
        "profile": profile_name, "waves": waves, "monster_stats": monster_stats,
        "balance": {
            "source": "campaign_balance_policy.target_balance",
            "formula_version": stage_balance["formula_version"],
            "confidence": stage_balance["confidence"],
            "required_level_candidate": campaign_balance_policy.recommended_region_level(land, location),
            "required_level_enforced": False,
        },
        "mission": _mission_metadata(land, location, dungeon, stage),
        "special_blocks": _special_metadata(land, location, dungeon, stage),
        "story": _story_metadata(land, location, dungeon, stage),
        "provenance": [
            "campaign-reconstruction-audit-v1",
            "campaign-name-catalog-v1",
            "og-background-asset-inventory-v1",
        ],
    }


def base_stage_for_context(land: int, location: int, dungeon: int, stage: int) -> dict[str, Any] | None:
    """Return source reconstruction before applying the editable manifest."""
    if land not in LANDS or not (1 <= location <= len(LANDS[land]["locations"])):
        return None
    if not (1 <= dungeon <= DUNGEONS_PER_LOCATION and 1 <= stage <= STAGES_PER_DUNGEON):
        return None
    if land == 1:
        base = brikeaz_campaign.stage_for_context(1, location, dungeon, stage)
        if base is None:
            return None
        result = copy.deepcopy(base)
        artifact_exp = int(result.get("exp", 0))
        experience_floor = campaign_balance_policy.land1_experience_floor(
            location, dungeon, stage,
        )
        if artifact_exp < experience_floor:
            result["exp"] = experience_floor
            result["experience_correction"] = {
                "artifact_exp": artifact_exp,
                "corrected_exp": experience_floor,
                "confidence": HIGH_BEST_FIT,
                "source": "campaign_balance_policy.land1_experience_floor",
            }
        candidate_bg = BACKGROUND_BY_LOCATION[1][location - 1][dungeon - 1]
        result.update({
            "land_id": "land1", "stage_key": f"land1_loc{location}_dun{dungeon}_stage{stage}",
            "candidate_background_id": candidate_bg,
            "candidate_background_path": f"res://ref/sprites/puzzle_bg_{candidate_bg}.png",
            "background_confidence": HIGH_BEST_FIT,
            "encounter_confidence": CONFIRMED_EXTERNAL if result.get("encounter_source") != "generated_campaign_not_og_confirmed" else LOW_GUESS,
            "special_blocks": _special_metadata(1, location, dungeon, stage),
            "story": _story_metadata(1, location, dungeon, stage),
            "provenance": ["brikeaz-mission-evidence-v1", "campaign-land1-audit-v1"],
        })
        _correct_land1_generated_boss(result, location, dungeon, stage)
        if stage == STAGES_PER_DUNGEON and "boss_assignment_confidence" not in result:
            evidence = _boss_evidence(1, location, dungeon)
            result.update({
                "boss_assignment_confidence": evidence["confidence"],
                "boss_evidence_label": evidence["source_label"],
                "boss_selection_evidence": evidence["selection_evidence"],
                "boss_assignment_provenance": evidence["provenance"],
            })
        return result
    return _generated_stage(land, location, dungeon, stage)


def stage_for_context(land: int, location: int, dungeon: int, stage: int) -> dict[str, Any] | None:
    return campaign_authoring.resolve_stage(
        base_stage_for_context(land, location, dungeon, stage), land, location, dungeon, stage,
    )


def quest_entry_for_stage(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "LAND": row["land"], "LOCATION": row["location"], "DUNGEON": row["dungeon"], "STAGE": row["stage"],
        "STAGE_ID": row["stageId"], "STAMINA": row["stamina"], "CLASS": 0, "TYPE": 2, "NUM": 6,
        "STAGE_TYPE": 4 if row["is_boss_stage"] else (1 if row["stage"] <= 4 else 0),
        "BOSS_ID": row["boss_id"] if row["is_boss_stage"] else 0,
        # Keep reconstructed lands immediately playable for existing offline
        # profiles. Candidate level gates remain inspectable stage metadata.
        "clear": 1, "HARD_TYPE": 0, "HARD_NUM": 0, "LIMIT_LV": 1,
    }


def quest_list(land: int) -> list[list[list[dict[str, Any]]]]:
    if land == 1:
        return brikeaz_campaign.quest_list_land1()
    if land not in LANDS:
        return []
    return [
        [[quest_entry_for_stage(stage_for_context(land, loc, dun, stage)) for stage in range(1, 7)] for dun in range(1, 7)]
        for loc in range(1, len(LANDS[land]["locations"]) + 1)
    ]


def native_obstacles(land: int, location: int, dungeon: int, stage: int) -> list[dict[str, int]]:
    """Return only proven-safe native obstacle triplets for questInfo fields."""
    return campaign_authoring.native_obstacles(land, location, dungeon, stage)


def validation_report() -> dict[str, Any]:
    errors = []
    counts = {}
    ids = set()
    for land, meta in LANDS.items():
        rows = quest_list(land)
        stages = sum(len(dungeon) for location in rows for dungeon in location)
        counts[land] = {"locations": len(rows), "dungeons": sum(len(location) for location in rows), "stages": stages}
        for location_number, location in enumerate(rows, 1):
            if len(location) != 6:
                errors.append(f"land {land} location {location_number} does not have 6 dungeons")
            for dungeon in location:
                if len(dungeon) != 6:
                    errors.append(f"land {land} dungeon does not have 6 stages")
                for entry in dungeon:
                    if entry["STAGE_ID"] in ids:
                        errors.append(f"duplicate stage id {entry['STAGE_ID']}")
                    ids.add(entry["STAGE_ID"])
        if len(rows) != len(meta["locations"]):
            errors.append(f"land {land} location count mismatch")
    for key, assignments in SPECIAL_STAGE_ASSIGNMENTS.items():
        for canonical_id, cells in assignments:
            valid_cells = (
                isinstance(cells, list)
                and 1 <= len(cells) <= 3
                and len(set(cells)) == len(cells)
                and all(1 <= row <= 6 and 1 <= column <= 5 for row, column in cells)
            )
            if canonical_id not in SPECIAL_BLOCKS or not valid_cells:
                errors.append(f"bad special block assignment {key}: {canonical_id}@{cells}")
    return {"ok": not errors, "errors": errors, "counts": counts, "unique_stage_ids": len(ids), "expected_stage_ids": 1116}


def authoring_status() -> dict[str, Any]:
    """Expose the active hot-edit manifest and last-known-good state."""
    return campaign_authoring.status()
