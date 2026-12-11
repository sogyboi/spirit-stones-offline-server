"""Local guild calendar; saved legacy encounters and remote schedules stay intact.

Video L1-B01-01/02/03 establishes 3 preparation / 2 battle / 2 rest days,
five members, three starting attempts and six-hour recovery. The existing
three-attempt cap is also enforced by the APK232/233 native UI.
"""
from copy import deepcopy

POLICY = 'local-video-3-2-2-v1'
DAY = 86400
PREPARATION_SECONDS = 3 * DAY
BATTLE_SECONDS = 2 * DAY
REST_SECONDS = 2 * DAY
PERIOD_SECONDS = PREPARATION_SECONDS + BATTLE_SECONDS + REST_SECONDS
MIN_MEMBERS = 5
INITIAL_ATTEMPTS = 3
RECOVERY_SECONDS = 6 * 3600
LOCAL_ATTEMPT_CAP = 3


def phase(row, now):
    if row.get('schedulePolicy') != POLICY:
        return 'legacy' if now < int(row['closesAt']) else 'rest'
    if now < int(row['battleStartsAt']):
        return 'preparation'
    if now < int(row['closesAt']):
        return 'battle'
    return 'rest'


def project(guild, battle, now, snapshot, rival, advance=False, round_version=None):
    """Mutate only the caller's locked guild snapshot; caller owns persistence.

    Keep the first pre-migration schedule and growth image for recovery. A saved
    old round finishes on its original deadline; that deadline anchors the new
    calendar. Skipped weeks create no invented encounters or reward epochs.
    Explicit historic lookups never advance or reset current growth.
    """
    now = int(now)
    rounds = guild.setdefault('battleCreatureRounds', {})
    schedule = guild.setdefault('battleSchedule', {})
    if not isinstance(rounds, dict) or not isinstance(schedule, dict):
        raise ValueError('invalid saved guild battle schedule')
    current = max(1, int(schedule.get('version', battle.get('warVersion', 1))))
    if schedule.get('policy') != POLICY:
        previous = deepcopy(schedule)
        old = rounds.get(str(current))
        persisted = snapshot(current)
        if not isinstance(old, dict) and persisted is not None:
            old = {'version': current, 'creature': rival(current, legacy=True),
                   'target': int(persisted['target']),
                   'openedAt': int(persisted['opened_at']),
                   'closesAt': int(persisted['closes_at'])}
            rounds[str(current)] = old
        anchor = int(old['closesAt']) if isinstance(old, dict) else now
        first = current + 1 if isinstance(old, dict) else current
        schedule.update({'policy': POLICY, 'version': current,
                         'anchorAt': anchor, 'firstManagedVersion': first,
                         'periodSeconds': PERIOD_SECONDS})
        guild.setdefault('battleScheduleMigration', {
            'policy': POLICY, 'migratedAt': now, 'previousSchedule': previous,
            'previousGuildmon': deepcopy(guild.get('guildmon', {})),
            'legacyVersion': current if isinstance(old, dict) else None,
            'legacyClosesAt': anchor if isinstance(old, dict) else None,
            'rule': 'preserve-old-round-until-deadline-then-fixed-weekly-calendar',
        })
    first = int(schedule['firstManagedVersion'])
    anchor = int(schedule['anchorAt'])
    desired = max(current, first + max(0, (now - anchor) // PERIOD_SECONDS)) if now >= anchor else current
    version = desired if advance else max(1, int(round_version or battle.get('warVersion', current)))
    # An unvisited profile's stale default must not resurrect a missing epoch.
    if round_version is None and not advance and str(version) not in rounds:
        version = desired
    selected = rounds.get(str(version))
    if not isinstance(selected, dict):
        existing = snapshot(version)
        if version < first:
            if existing is None:
                raise ValueError('historic guild round is unavailable')
            selected = {'version': version, 'creature': rival(version, legacy=True),
                        'target': int(existing['target']),
                        'openedAt': int(existing['opened_at']),
                        'closesAt': int(existing['closes_at'])}
        else:
            started = anchor + (version - first) * PERIOD_SECONDS
            creature = rival(version)
            selected = {'version': version, 'creature': creature,
                        'target': int(existing['target']) if existing else int(creature['hp']) * 4,
                        'schedulePolicy': POLICY, 'openedAt': started,
                        'battleStartsAt': started + PREPARATION_SECONDS,
                        'closesAt': started + PREPARATION_SECONDS + BATTLE_SECONDS,
                        'cycleEndsAt': started + PERIOD_SECONDS}
        rounds[str(version)] = selected
    if advance or not schedule.get('growthVersion'):
        schedule['version'] = max(current, version)
        if version >= first and version == desired and int(schedule.get('growthVersion', 0)) != version:
            mon = guild.setdefault('guildmon', {})
            history = guild.setdefault('guildmonGrowthHistory', {})
            history.setdefault(str(version), {
                'resetAt': now, 'cycleStartedAt': int(selected['openedAt']),
                'previous': {key: deepcopy(mon.get(key)) for key in ('level', 'exp', 'maxExp')},
            })
            mon.update({'level': 1, 'exp': 0, 'maxExp': 100})
            schedule['growthVersion'] = version
    result = deepcopy(selected)
    result['guildKey'] = str(guild['key'])
    result['phase'] = phase(selected, now)
    result['memberCount'] = len(guild.get('members', {}))
    result['eligible'] = result['memberCount'] >= MIN_MEMBERS
    return result


def public_rules(row):
    return {'policy': row.get('schedulePolicy', 'preserved-legacy-round'),
            'phase': row['phase'], 'minimumMembers': MIN_MEMBERS,
            'memberCount': row.get('memberCount', 0), 'eligible': bool(row.get('eligible')),
            'preparationDays': 3, 'battleDays': 2, 'restDays': 2,
            'initialAttempts': INITIAL_ATTEMPTS,
            'recoverySeconds': RECOVERY_SECONDS, 'attemptCap': LOCAL_ATTEMPT_CAP,
            'attemptCapPolicy': 'native-APK232-233-UI-cap-three',
            'statePolicy': 'native-preparation2-active3; authored-rest1-inactive',
            'nextCycleAtUnix': row.get('cycleEndsAt', row['closesAt'])}
