"""Translate authored puzzle_bg asset numbers to the native B1 frame code.

ScenePuzzle::initField (0x2cc6c0), modes 0/7, selects map.sdt frame B1+2.
Three duplicate frames for assets 11/12/13 sit between assets 16 and 17.
Door mode 6 selects its map background separately and does not consume B1.
"""

MAP_SDT_SHA256 = "cb2c1741a48833e09f15c9ab5f9d434402bc827254747a4ee1a25541cbb6c7f1"
GUEST_SHA256 = "656c94219c7b400e059435539489b1144fc026d82549f22ccfad8b5d6772699d"

# Canonical codes: the duplicate B1 values 17/18/19 also select assets 11/12/13.
ASSET_TO_WIRE = {
    1: 1, 2: 2, 3: 3, 4: 4, 5: 5, 6: 6, 7: 7, 8: 8,
    9: 9, 10: 10, 11: 11, 12: 12, 13: 13, 14: 14, 15: 15, 16: 16,
    17: 20, 18: 21, 19: 22, 20: 23, 21: 24, 22: 25, 23: 26, 24: 27,
    25: 28, 26: 29, 27: 30, 28: 31, 29: 32, 30: 33, 31: 34, 32: 35,
}


def wire_code(asset_id):
    """Require a known authored asset; raw legacy wire values bypass this API."""
    if type(asset_id) is not int or asset_id not in ASSET_TO_WIRE:
        raise ValueError("Campaign background asset has no verified native frame.")
    return ASSET_TO_WIRE[asset_id]
