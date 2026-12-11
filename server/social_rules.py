"""Friend capacity, its stamina bonus, and guild creation policy.

These helpers change only caller-owned dictionaries. Accepted local friends
must be mutual; pending requests, duplicates and withdrawn profiles add no cap.
"""
import json
import os
import threading

# Shared by local JSON and federation SQLite friend writers in this authority.
FRIENDSHIP_LOCK = threading.RLock()

FRIEND_LIMIT = 50
STAMINA_PER_FRIEND = 5
GUILD_CREATE_MIN_LEVEL = 10
GUILD_CREATE_GOLD = 100000


def integer(value, default=0):
    try:
        return int(value)
    except (ValueError, TypeError):
        return default


def mutual_friend_ids(social, profile_id):
    profile_id = str(profile_id)
    profiles = social.get('profiles', {})
    if profile_id not in profiles or profiles[profile_id].get('withdrawn'):
        return set()
    friends = social.get('friends', {})
    return {str(other) for other in friends.get(profile_id, [])
            if str(other) != profile_id and str(other) in profiles
            and not profiles[str(other)].get('withdrawn')
            and profile_id in friends.get(str(other), [])}


def accepted_count(social, profile_id, remote_accepted=None):
    remote = remote_accepted if isinstance(remote_accepted, dict) else social.get('federationFriends', {}).get(str(profile_id), {})
    remote_ids = {str(key) for key, row in remote.items() if isinstance(row, dict)} if isinstance(remote, dict) else set()
    return len(mutual_friend_ids(social, profile_id)) + len(remote_ids)


def require_capacity(count):
    if integer(count) >= FRIEND_LIMIT:
        raise ValueError('Friend list is full (maximum 50)')


def require_pair_capacity(social, left, right, left_count=None, right_count=None):
    # An accepted retry consumes no new slot, even for a legacy over-cap pair.
    if str(right) in mutual_friend_ids(social, left):
        return
    require_capacity(accepted_count(social, left) if left_count is None else left_count)
    require_capacity(accepted_count(social, right) if right_count is None else right_count)


def apply_stamina_capacity(account, base_cap, friend_count, now):
    """Preserve earned current stamina when only the friendship count changes.

    Retain existing base-curve migration behavior, but never treat the friend
    capacity delta as a refill. Reset a previously full gauge's clock before
    opening capacity so time spent at the old cap cannot become free stamina.
    """
    base_cap = max(1, integer(base_cap, 30))
    count = max(0, min(FRIEND_LIMIT, integer(friend_count)))
    bonus = count * STAMINA_PER_FRIEND
    old_cap = max(1, integer(account.get('maxStamina'), base_cap))
    old_current = max(0, integer(account.get('stamina'), old_cap))
    old_bonus = max(0, min(FRIEND_LIMIT * STAMINA_PER_FRIEND,
                           integer(account.get('friendStaminaBonus'))))
    new_cap = base_cap + bonus
    # The old normalizer preserved spent points when rebasing level curves.
    base_delta = base_cap - max(1, old_cap - old_bonus)
    current = max(0, min(new_cap, old_current + base_delta))
    if old_current >= old_cap and current < new_cap and bonus > old_bonus:
        account['lastStaminaTime'] = str(now)
    account.update(maxStamina=new_cap, stamina=current, maxFriend=FRIEND_LIMIT,
                   friendStaminaBonus=bonus, acceptedFriendCount=count)


def charge_guild_creation(account):
    if integer(account.get('level'), 1) < GUILD_CREATE_MIN_LEVEL:
        raise ValueError('Guild creation requires level 10')
    gold = integer(account.get('gold', account.get('money')), 0)
    if gold < GUILD_CREATE_GOLD:
        raise ValueError('Guild creation requires 100000 gold')
    account['gold'] = account['money'] = gold - GUILD_CREATE_GOLD
    return account['gold']


def local_mutual_count_from_environment(profile_id):
    """Read the configured local social snapshot without acquiring game locks.

    Federation's SQLite write transaction and the HTTP social writer must not
    acquire each other's locks. Atomic JSON replacement gives a complete old
    or new snapshot; malformed configured state rejects rather than grants a
    capacity bypass. No configured JSON authority means no local JSON friends.
    """
    path = os.environ.get('SPIRIT_STONES_SOCIAL_STATE_PATH') or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), 'social_state.json')
    try:
        with open(path, 'r', encoding='utf-8') as stream:
            social = json.load(stream)
    except FileNotFoundError:
        return 0
    if not isinstance(social, dict):
        raise ValueError('Local social state is unavailable')
    return len(mutual_friend_ids(social, profile_id))
