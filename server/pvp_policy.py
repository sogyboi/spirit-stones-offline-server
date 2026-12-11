"""Explicit same-server asynchronous PvP policy; no unrecovered OG skill rows.

The legacy client reports only its final outcome. Session checks provide
accounting integrity, not server verification of puzzle moves.
"""
import hashlib
import json

RULE_VERSION = 'saved-defense-formation-v1'
HISTORY_LIMIT = 100
# Explicit remake default, surfaced by the native-free Battle rules screen.
FORMATION_ENABLED = True


def formation_projection(rows, classes, enabled=None):
    """One bounded passive applied to both saved teams, with no native skill join.

    Four matching classes: +5% ATK. Four different classes: +5% HP. Missing or
    invalid classes, fewer than four cards, and all other formations get none.
    Integer floor is intentional; repeated projection must not be performed on
    an already frozen snapshot.
    """
    projected = [dict(row) for row in rows]
    if not (FORMATION_ENABLED if enabled is None else enabled):
        return projected
    if len(projected) != 4 or len(classes) != 4 or any(value not in (1, 2, 3, 4) for value in classes):
        return projected
    unique = len(set(classes))
    stat = 'atk' if unique == 1 else ('hp' if unique == 4 else '')
    if stat:
        for row in projected:
            row[stat] = max(1, int(row[stat]) * 105 // 100)
    return projected


def candidate_profile(profile):
    """Metadata-only prefilter; enrollment must still be checked in saved state."""
    if not isinstance(profile, dict) or profile.get('withdrawn') or not profile.get('frCode'):
        return False
    cohort = str(profile.get('profileClass') or '')
    if cohort == 'tester' and profile.get('rankingEligible') is True:
        return True
    return bool(cohort in ('unclassified', 'local', 'tester')
                and str(profile.get('accountKeyHash') or '')
                and (str(profile.get('profileId') or '') not in ('main', 'alt')
                     or cohort == 'tester'))


def eligible(profile, state):
    if not candidate_profile(profile) or not isinstance(state, dict):
        return False
    battle = state.get('modes', {}).get('battle', {})
    cohort = str(profile.get('profileClass') or '')
    if (profile.get('withdrawn') or not profile.get('frCode')
            or cohort == 'qa' or battle.get('defenseEnrolled', True) is not True):
        return False
    if cohort == 'tester' and profile.get('rankingEligible') is True:
        return True
    # Self-enrollment is independent of global-ranking/operator cohorts.
    # Require a real registered installation identity and explicit opt-in;
    # do not admit the canned solo-mode main/alt projections by default.
    return bool(battle.get('defenseEnrolled') is True
                and cohort in ('unclassified', 'local', 'tester')
                and str(profile.get('accountKeyHash') or '')
                and (str(profile.get('profileId') or '') not in ('main', 'alt')
                     or cohort == 'tester'))


def grade(points):
    return min(5, max(0, int(points)) // 500 + 1)


def choose(caller, candidates, recent=()):
    """Avoid immediate rematches, then prefer similar rating, force and level.

    Candidates are already authorized enrolled owned-party snapshots. Stable
    hashing rotates equivalent candidates after each completed match without
    depending on profile names or consuming gameplay random numbers.
    """
    last = str(recent[-1]) if recent else ''
    def order(row):
        return (row['profileId'] == last,
                abs(row['points'] - caller['points']),
                abs(row['force'] - caller['force']),
                abs(row['level'] - caller['level']),
                hashlib.sha256((str(caller['profileId']) + '\0'
                                + str(len(recent)) + '\0' + row['profileId']).encode()).hexdigest())
    return min(candidates, key=order)['profileId'] if candidates else ''


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def session_integrity(session):
    fields = ('matchId', 'rulesVersion', 'practice', 'targetProfileId',
              'targetFingerprint', 'targetCards', 'targetStones', 'myCards',
              'myStones')
    value = {key: session.get(key) for key in fields}
    # Preserve old session digests while binding every QA skill decision/row.
    if 'skillSnapshot' in session:
        value['skillSnapshot'] = session['skillSnapshot']
    return digest(value)


def strict_result(params):
    values = [str(v) for key in ('win', 'goanftlfgdj_win') for v in params.get(key, [])]
    if len(values) != 1 or values[0] not in ('1', '2'):
        raise ValueError('Battle outcome must be exactly one win=1 or win=2')
    return int(values[0])


def rule_description(*, skills_enabled=False):
    return {'version': RULE_VERSION, 'mode': 'asynchronous-saved-defense',
            'activeSkills': bool(skills_enabled), 'automaticBattleSkills': bool(skills_enabled), 'passiveFormationBonus': FORMATION_ENABLED,
            'description': ('Owned teams, equipment and stones. Four cards of one class get +5% ATK; '
                            'four different classes get +5% HP. Other teams receive no formation bonus. ' +
                            ('74 automatic Battle Skills are enabled; seven incompatible skills remain guarded. ' if skills_enabled
                             else 'Special Battle Skills are disabled. ') +
                            'Practice does not spend Battle Gauge or change rank.'),
            'ownedEquipmentAndStones': True,
            'outcomeAuthority': 'client-reported-session-validated',
            'winPoints': 20, 'lossPoints': -5, 'practicePoints': 0}
