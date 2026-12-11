"""Membership invariants for the locked local Guild authority."""
from copy import deepcopy

VOLUNTARY_LEAVE_COOLDOWN_SECONDS = 3 * 86400


def pending_key(state, profile_id):
    """Native role 3 needs a current application, never actual membership."""
    profile_id = str(profile_id)
    if state.get('memberships', {}).get(profile_id):
        return ''
    key = str(state.get('pendingRequests', {}).get(profile_id) or '')
    guild = state.get('guilds', {}).get(key, {})
    return key if profile_id in guild.get('applicants', []) else ''


def require_join_available(state, profile_id, now):
    record = state.get('guildJoinCooldowns', {}).get(str(profile_id), {})
    if int(record.get('untilUnix', 0)) > int(now):
        raise ValueError('Guild joining is unavailable for 3 days after voluntary withdrawal')


def record_voluntary_leave(state, profile_id, guild_key, now):
    state.setdefault('guildJoinCooldowns', {})[str(profile_id)] = {
        'leftGuildKey': str(guild_key), 'leftAtUnix': int(now),
        'untilUnix': int(now) + VOLUNTARY_LEAVE_COOLDOWN_SECONDS,
        'reason': 'voluntary_withdrawal',
        'source': 'APK233 GUILD.WITHDRAWAL_CONFIRM; SceneGuildInformation::cbWithdrawalDialog 0x25c1fc',
        'creationGate': 'local extension preventing creation from bypassing the joining prohibition'}


def clear_pending(state, profile_id):
    profile_id = str(profile_id)
    state.setdefault('pendingRequests', {}).pop(profile_id, None)
    for guild in state.get('guilds', {}).values():
        for field in ('applicants', 'invitations'):
            guild[field] = [pid for pid in guild.get(field, []) if str(pid) != profile_id]


def admit(state, guild_key, profile_id, joined_at, role='member'):
    profile_id, guild_key = str(profile_id), str(guild_key)
    clear_pending(state, profile_id)
    generations = state.setdefault('membershipGenerations', {})
    generation = max(0, int(generations.get(profile_id, 0))) + 1
    generations[profile_id] = generation
    member = {'role': role, 'joinDate': joined_at, 'donation': 0,
              'contribution': 0, 'attendedDate': '', 'claimedContributionRewards': [],
              'membershipGeneration': generation}
    state['guilds'][guild_key]['members'][profile_id] = member
    state['memberships'][profile_id] = guild_key
    return member


def normalize(state):
    """Retain generations after departure, so rejoining cannot revive a session."""
    generations = state.setdefault('membershipGenerations', {})
    if not isinstance(generations, dict):
        raise ValueError('invalid Guild membership generation ledger')
    memberships = state['memberships']
    pending = state['pendingRequests']
    for key, guild in state['guilds'].items():
        master = str(guild.get('masterProfileId') or '')
        for profile_id, member in guild['members'].items():
            generation = max(1, int(member.get('membershipGeneration', generations.get(profile_id, 1))))
            member['membershipGeneration'] = generation
            generations[profile_id] = max(generation, int(generations.get(profile_id, 0)))
            if profile_id != master and member.get('role') == 'master':
                member['role'] = 'member'
        guild['applicants'] = [pid for pid in guild['applicants']
                               if pid not in memberships and str(pending.get(pid, '')) == key]
        guild['invitations'] = [pid for pid in guild['invitations'] if pid not in memberships]
    state['pendingRequests'] = {pid: str(key) for pid, key in pending.items()
        if pid not in memberships and str(key) in state['guilds']
        and pid in state['guilds'][str(key)]['applicants']}


def disband(state, guild_key, profile_id, now):
    """Remove discovery/membership while retaining the old calendar and evidence."""
    guild_key = str(guild_key)
    guild = state['guilds'][guild_key]
    archive = deepcopy(guild)
    archive.update(disbandedAt=now, disbandedBy=str(profile_id))
    state.setdefault('disbandedGuilds', {})[guild_key] = archive
    for pid in guild['members']:
        state['memberships'].pop(pid, None)
    state['pendingRequests'] = {pid: key for pid, key in state['pendingRequests'].items()
                               if str(key) != guild_key}
    del state['guilds'][guild_key]


# Exact current-guest HttpRequest::Guild inventory plus existing read aliases.
ROUTES = frozenset((
    'guild_attack',
    'guild_attackend',
    'guild_attend',
    'guild_battlefield',
    'guild_buyfeed',
    'guild_buyguildmon',
    'guild_changebadge',
    'guild_changecomment',
    'guild_changeguildmon',
    'guild_changejointype',
    'guild_changelanguage',
    'guild_changemaster',
    'guild_changenotice',
    'guild_create',
    'guild_declinejoin',
    'guild_donate',
    'guild_feedguildmon',
    'guild_feedpricelist',
    'guild_forceoutmember',
    'guild_get',
    'guild_getapplicants',
    'guild_getcontributionlist',
    'guild_getcontributionrank',
    'guild_getcontributionreward',
    'guild_getdonatetags',
    'guild_getguildlist',
    'guild_getguildlistbycreatedate',
    'guild_getguildlistbylevel',
    'guild_getguildlistbyname',
    'guild_getguildlistbysuggestion',
    'guild_getguildmonlist',
    'guild_getguildranks',
    'guild_getguildwithmembers',
    'guild_getinfomationwithmember',
    'guild_getmembers',
    'guild_getnowdamageranks',
    'guild_getprevdamageranks',
    'guild_getrewardtables',
    'guild_guildnamecheck',
    'guild_invite',
    'guild_joinmember',
    'guild_outmember',
    'guild_requestjoin',
    'guild_requestjoincancel',
    'guild_turn',
    'guild_turnchest',
))
