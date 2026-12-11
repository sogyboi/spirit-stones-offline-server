"""Small local-remake Raid catalog and per-player encounter projections.

The shared reducer owns damage/closure. Catalog rows contain only immutable
encounter policy; player sessions and reward receipts stay in atomic saves.
"""
import copy


CONTRACT = 'local-raid-directory-v1'
CATALOG_FIELDS = (
    'key', 'bossId', 'level', 'maxHp', 'rewardGold', 'rewardFriendPoint',
    'discovererNick', 'discovererProfileId', 'monsterName', 'atk', 'size',
    'aType', 'turn', 'weak', 'stamina', 'grade', 'sharedEpoch',
    'discoveredAt', 'openedAtUnix', 'closesAtUnix', 'sourceStageId',
    'rewardPolicy',
)


def catalog_snapshot(raid, owner, opened, closes):
    """Never copy another player's session, request identity or claim flags."""
    row = {key: copy.deepcopy(raid[key]) for key in CATALOG_FIELDS if key in raid}
    if not str(row.get('key', '')).startswith('quest-raid-'):
        raise ValueError('only committed quest discoveries enter the directory')
    row.update(discovererProfileId=str(owner), openedAtUnix=int(opened),
               closesAtUnix=int(closes), rulesVersion=CONTRACT)
    return row


def participant_projection(catalog):
    raid = copy.deepcopy(catalog)
    raid.update(hp=int(raid['maxHp']), lastSeq=0, clear=False,
                damageLog=[], sessionActive=False, rewardGranted=False,
                rewardGrantedEpoch=0, sharedRegistrationPending=False)
    return raid


def current_raid(state):
    modes = state.setdefault('modes', {})
    own = modes.setdefault('raid', {})
    selected = str(modes.get('raidSelectedKey') or '')
    if not selected or selected == str(own.get('key') or ''):
        return own
    visited = modes.setdefault('raidVisits', {}).get(selected)
    if not isinstance(visited, dict):
        raise ValueError('selected raid session is unavailable')
    return visited


def archive_own_raid(state):
    """Retain a replaced discovery for later settlement and safe history."""
    modes = state.setdefault('modes', {})
    own = modes.get('raid')
    if isinstance(own, dict) and own.get('key'):
        modes.setdefault('raidVisits', {})[str(own['key'])] = copy.deepcopy(own)


def all_player_raids(state):
    modes = state.setdefault('modes', {})
    rows = dict(modes.setdefault('raidVisits', {}))
    own = modes.setdefault('raid', {})
    if own.get('key'):
        rows[str(own['key'])] = own
    return [row for row in rows.values() if isinstance(row, dict)]


def world_boss_lifecycle(shared):
    remaining = max(0, int(shared.get('remaining', 0)))
    closed = str(shared.get('state') or '') != 'open' or remaining == 0
    return {
        'phase': ('defeated' if bool(shared.get('cleared')) or remaining == 0
                  else 'waiting' if closed else 'active'),
        # SceneHellGate::ncbReload re-fetches forever when this is 0 and HP=0.
        'restart': int(closed),
        'canAttack': not closed,
        'nextRoundAtUnix': int(shared.get('closes_at', 0)),
        'epoch': int(shared.get('epoch', 0)),
    }
