"""Versioned remake guild-creature policy, independent of saves and networking.

Art IDs and class resistances are recovered from the preserved 2.2.6 native
client. The numerical species ratios are deliberate remake rules: the original
server curves are absent. Training remains shared by the guild's collection,
matching the existing save model; changing species never discards paid levels.
"""
from copy import deepcopy

POLICY_VERSION = 1
REGULAR_IDS = frozenset(range(1, 9))
MIMIC_ID = 100

# id: name, later localization source, ATK percentage, HP percentage, turns,
# attacking class resisted. Native Unit::getDamage halves these class hits.
SPECIES = {
    1: ('Georg', 1, 100, 100, 3, 0),
    2: ('Anvorok', 2, 100, 100, 3, 1),
    3: ('Harvon', 3, 100, 150, 3, 0),
    4: ('Voldius', 4, 100, 100, 2, 0),
    5: ('Rodwick', 5, 150, 100, 3, 0),
    6: ('Torio', 7, 100, 100, 3, 3),
    7: ('Catare', 8, 100, 100, 3, 2),
    8: ('Grandi', 9, 100, 100, 3, 4),
}
CLASS_NAMES = {1: 'Warriors', 2: 'Mages', 3: 'Archers', 4: 'Thieves'}


def _integer(value, default=0):
    try:
        return int(value) if not isinstance(value, bool) else default
    except (TypeError, ValueError, OverflowError):
        return default


def valid_id(value):
    """Reject an unknown purchase/selection rather than silently buying ID 8."""
    result = _integer(value)
    if result not in REGULAR_IDS:
        raise ValueError('unknown guild creature')
    return result


def description(mon_id):
    mon_id = valid_id(mon_id)
    _, _, _, _, _, resistance = SPECIES[mon_id]
    if resistance:
        return f'Takes half damage from {CLASS_NAMES[resistance]}.'
    return {
        1: 'A balanced guild defender. Attacks every 3 turns.',
        3: 'Has 50% more HP than a balanced defender of the same level.',
        4: 'Attacks every 2 turns instead of every 3 turns.',
        5: 'Has 50% more ATK than a balanced defender of the same level.',
    }[mon_id]


def row(mon_id=1, level=1):
    mon_id = valid_id(mon_id)
    level = max(1, _integer(level, 1))
    name, text_id, attack_ratio, hp_ratio, turn, resistance = SPECIES[mon_id]
    return {
        'guildmonId': mon_id, 'level': level, 'size': 1,
        'atk': (100 + (level - 1) * 20) * attack_ratio // 100,
        'hp': str((1000 + (level - 1) * 250) * hp_ratio // 100),
        'turn': turn, 'name': name, 'description': description(mon_id),
        'resistedClass': resistance, 'resistancePercent': 50 if resistance else 0,
        'sprite': f'guildmon{mon_id}.png', 'sourceLocalizationId': text_id,
        'policyVersion': POLICY_VERSION,
    }


def defender(guild):
    """Safe projection of the owned active creature from a trusted guild save."""
    guild = guild if isinstance(guild, dict) else {}
    mon = guild.get('guildmon')
    mon = mon if isinstance(mon, dict) else {}
    owned = {_integer(value) for value in mon.get('owned', [1])}
    active = _integer(mon.get('activeId'), 1)
    if active not in owned or active not in REGULAR_IDS:
        active = min(owned & REGULAR_IDS, default=1)
    creature = row(active, mon.get('level', 1))
    creature.update({
        'guildKey': str(guild.get('key') or ''),
        'guildName': str(guild.get('name') or 'Guild'),
        'guildLevel': max(1, _integer(guild.get('level'), 1)),
        'badge': max(0, _integer(guild.get('badge'), 0)),
    })
    return creature


def rival(version=1, legacy=False):
    """Shared PvE rival, not a claim of real opponent-guild matchmaking.

    A migrated open encounter retains Georg and its prior 50 ATK. Newly opened
    versions cycle eight distinct creatures, with version 1 retaining Georg.
    """
    mon_id = 1 if legacy else ((_integer(version, 1) - 1) % 8) + 1
    creature = row(mon_id, 1)
    creature.update({'guildKey': 'rival', 'guildName': 'Rival Guild',
                     'guildLevel': 1, 'badge': 0,
                     'opponentKind': 'cooperative-rival'})
    if legacy:
        creature['atk'] = 50
        creature['legacyRound'] = True
    return creature


def attack_projection(creature, max_hp, hp):
    """Snapshot only. Damage, remaining HP and receipts stay server-owned."""
    creature = creature if isinstance(creature, dict) else rival(legacy=True)
    mon_id = _integer(creature.get('guildmonId'), 1)
    if mon_id not in REGULAR_IDS:
        mon_id = 1
    canonical = row(mon_id, creature.get('level', 1))
    maximum = max(1, _integer(max_hp, 1))
    return {
        'guildmonId': mon_id, 'size': 1, 'a_type': 0,
        'atk': max(1, _integer(creature.get('atk'), canonical['atk'])),
        'maxHp': str(maximum), 'hp': str(max(0, min(maximum, _integer(hp)))),
        'turn': max(1, min(9, _integer(creature.get('turn'), canonical['turn']))),
        'chestAtk': 0, 'chestTurn': 3,
    }


def public_rules(creature=None):
    result = {
        'policyVersion': POLICY_VERSION,
        'training': 'Creature levels and feeding progress are shared by your guild collection.',
        'defense': 'Your selected creature represents your guild. Existing rival rounds keep their starting creature.',
        'battle': 'Guild Battle is a cooperative rival encounter shared by guild members.',
        'mimic': 'The Guild Mimic is the separate treasure phase, not a purchasable defender.',
        'balanceSource': 'Remake species ratios; original art and class resistances.',
    }
    if creature:
        result['opponent'] = deepcopy(creature)
    return result
