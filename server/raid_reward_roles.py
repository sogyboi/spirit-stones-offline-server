"""Filmed ordinary Raid Heart roles, bound to a newly-created local encounter.

Finder +10 stacks with one damage/participation prize (40/30/20/10).
The 5% rank gate comes from filmed help. Equal damage uses the shared reducer's
stable player-ID ordering, an explicit local policy rather than recovered odds.
Existing encounters without this profile keep their already-promised rewards.
"""

PROFILE = 'filmed_finder_damage_participant_v1'
LEGACY = 'legacy_flat_completion_v1'
TIE_POLICY = 'damage_desc_player_id_asc_local_v1'


def entitlement(raid, evidence, profile_id):
    if raid.get('rewardPolicy') != PROFILE:
        return None
    closed = evidence.get('state') == 'closed' and bool(evidence.get('cleared'))
    participant = closed and bool(evidence.get('eligible'))
    finder = closed and str(raid.get('discovererProfileId') or '') == str(profile_id)
    damage = max(0, int(evidence.get('contribution') or 0))
    rank = max(0, int(evidence.get('rank') or 0))
    target = max(1, int(raid.get('maxHp') or 1))
    rank_eligible = participant and damage * 100 >= target * 5
    roles = []
    if finder:
        roles.append({'role': 'finder', 'hearts': 10})
    if participant:
        if rank_eligible and 1 <= rank <= 3:
            roles.append({'role': 'damage_rank', 'rank': rank,
                          'hearts': {1: 40, 2: 30, 3: 20}[rank]})
        else:
            roles.append({'role': 'participant', 'hearts': 10})
    return {'profile': PROFILE, 'eligible': bool(roles), 'roles': roles,
            'friendPoint': sum(row['hearts'] for row in roles),
            'rank': rank, 'damage': damage, 'rankEligible': rank_eligible,
            'minimumRankDamagePercent': 5, 'tiePolicy': TIE_POLICY,
            'goldEligible': participant}
