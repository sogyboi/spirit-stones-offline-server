"""Durable Guild donation progression, separate from legacy Guild treasury.

The retired service's level curve was not recovered. This completes the
existing advertised local curve (1,000 * current level; maximum level 30).
Native GuildInfo/GuildDonation fields receive *within-level* progress.
"""
from __future__ import annotations

POLICY = 'local-linear1000-cap30-v1'
MAX_LEVEL = 30
SCHEMA = 1


def nonnegative(value):
    try:
        return max(0, int(value))
    except (TypeError, ValueError, OverflowError):
        return 0


def level_cost(level):
    return max(1, int(level)) * 1000


def level_floor(level):
    level = max(1, int(level))
    return 1000 * level * (level - 1) // 2


def normalize(guild):
    """Idempotently migrate paid legacy progress without spending treasury.

    Legacy gp is monotonically credited by donations; treasury may already
    have paid for monsters, and member donation rows disappear when members
    leave. Thus neither current members nor current treasury alone can recover
    the full amount. Preserve an existing higher level as an earned floor.
    """
    old_level = max(1, nonnegative(guild.get('level', 1)))
    progress = guild.get('donationProgression')
    if progress is None:
        points = nonnegative(guild.get('gp'))
        treasury = nonnegative(guild.get('guildGold'))
        progress = {
            'schemaVersion': SCHEMA,
            'policy': POLICY,
            'totalGold': max(points, treasury, level_floor(old_level)),
            'migration': {
                'level': old_level, 'guildGold': treasury, 'gp': points,
                'method': 'max-legacy-gp-treasury-earned-level-floor',
            },
        }
        guild['donationProgression'] = progress
    if (not isinstance(progress, dict) or progress.get('schemaVersion') != SCHEMA
            or progress.get('policy') != POLICY):
        raise ValueError('unsupported guild donation progression')
    total = progress.get('totalGold')
    if isinstance(total, bool) or not isinstance(total, int) or total < 0:
        raise ValueError('invalid guild donation progression total')
    # Preserve legacy/manual earned levels; never demote or replay their cost.
    total = max(total, level_floor(old_level))
    level = old_level
    while level < MAX_LEVEL and total >= level_floor(level + 1):
        level += 1
    progress['totalGold'] = total
    guild['level'] = level
    progress['levelGold'] = max(0, total - level_floor(level))
    return progress


def add_donation(guild, gold):
    progress = normalize(guild)
    if guild['level'] >= MAX_LEVEL:
        raise ValueError('guild is already at maximum level')
    if isinstance(gold, bool) or not isinstance(gold, int) or gold <= 0:
        raise ValueError('invalid guild donation amount')
    before = guild['level']
    progress['totalGold'] += gold
    normalize(guild)
    return {'fromLevel': before, 'toLevel': guild['level'],
            'levelsGained': guild['level'] - before}


def view(guild):
    progress = normalize(guild)
    level = guild['level']
    maximum = max(MAX_LEVEL, level)
    required = level_cost(level)
    # The native renderer directly divides gold by maxGold without clamping.
    # At the cap, render a full finite bar and retain all paid surplus durably.
    current = required if level >= MAX_LEVEL else progress['levelGold']
    assert 0 <= current <= required
    return {'guildGold': current, 'nextLevelGold': required,
            'guildLevel': level, 'maxLevel': maximum,
            'guildLevelUp': {'gold': current, 'maxGold': required},
            'guildProgressionRules': {'policy': POLICY, 'maximumLevel': MAX_LEVEL,
                                     'curve': '1000 * current level',
                                     'source': 'existing-local-policy'}}
