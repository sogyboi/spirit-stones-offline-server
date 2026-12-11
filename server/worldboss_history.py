"""Durable World Boss period results and independently receipted rank awards.

The HTTP reward success renderer remains shielded. This module grants only
resolved rewards and emits a wrapper-only text model for pending entitlements.
"""
from copy import deepcopy
import hashlib
import json
import re
import worldboss_reward_policy as policy
from federation_domains import global_player_id

class API:
    def __init__(self, namespace): self.__dict__['_n'] = namespace
    def __getattr__(self, key): return self._n[key]

def configured(a):
    value = a.control_state().get('worldboss_rewards', {}).get('profile', policy.PROFILE)
    policy.description(value)  # Unknown identifiers do not silently fall back.
    return value

def bind(a, boss, rotated=False):
    if rotated or not boss.get('rewardPolicy'):
        # Existing live periods keep their legacy economy. The selected event
        # starts with a new period; it never retroactively changes an entitlement.
        chosen = configured(a) if rotated or not boss.get('sharedEpoch') else policy.LEGACY
        boss['rewardPolicy'] = policy.description(chosen)
    return boss['rewardPolicy']['id']

def shared_policy(namespace, authority, shared, previous):
    """Freeze one policy/pool for every local participant in an authority epoch."""
    a = API(namespace)
    def operation():
        db = authority.store.db
        db.execute('''CREATE TABLE IF NOT EXISTS worldboss_reward_policies (
            entity_id TEXT NOT NULL, epoch INTEGER NOT NULL, policy_json TEXT NOT NULL,
            PRIMARY KEY(entity_id,epoch))''')
        row = db.execute('SELECT policy_json FROM worldboss_reward_policies WHERE entity_id=? AND epoch=?',
                         (str(shared['entity_id']),int(shared['epoch']))).fetchone()
        if row: return json.loads(row[0])
        # An already-existing round with no policy record is the migration
        # boundary. Preserve its old economy for all joining participants.
        prior_policy = db.execute('SELECT MAX(epoch) FROM worldboss_reward_policies WHERE entity_id=?',
                                  (str(shared['entity_id']),)).fetchone()[0]
        legacy = previous and int(previous['epoch']) == int(shared['epoch']) and prior_policy is None
        chosen = policy.LEGACY if legacy else configured(a)
        value = policy.freeze(chosen,a.OG_CARD_BY_ID,a.card_has_complete_combat_contract)
        db.execute('INSERT INTO worldboss_reward_policies VALUES (?,?,?)',
                   (str(shared['entity_id']),int(shared['epoch']),json.dumps(value,sort_keys=True)))
        return value
    return authority._transaction(operation)

def key(boss):
    return '%s:%s:%s:%s' % (boss.get('tableId', 6), boss.get('version', 1),
                            boss.get('sharedEntity', ''), boss.get('sharedEpoch', 0))

def selectors(a, text):
    params = a.request_params(text)
    output = {}
    for target, aliases in [('version', ('xnelakstp_bossversion', 'bossversion')),
                            ('tableId', ('xnelakstp_boss_tableid', 'boss_tableid', 'bosstableid'))]:
        values = [v for k, vals in params.items() if str(k).lower() in aliases for v in vals]
        if values:
            if len(values) != 1 or not re.fullmatch(r'[0-9]+', str(values[0])) or int(values[0]) < 1:
                raise ValueError('World Boss period selector is invalid')
            output[target] = int(values[0])
    return output

def ranked(a, boss, state=None):
    authority = a.shared_authority()
    sources = authority.ranking(str(boss['sharedEntity']), 'world_boss', int(boss['sharedEpoch']))['rows']
    profiles = a.guild_profiles()
    player = a.current_profile_id()
    player_key = global_player_id(authority.home_id, player)
    results = []
    for metric in ('amount', 'secondary_amount'):
        # Stable ordinal tie-break is a named reconstruction policy, not vendor parity.
        ordered = sorted(sources, key=lambda r: (-int(r.get(metric, 0)), str(r.get('friend_code') or r.get('player_id'))))
        rows = []
        for rank, raw in enumerate(ordered, 1):
            profile_id = str(raw.get('profile_id') or '')
            meta = profiles.get(profile_id, {})
            leader = a.STARTER_CARD_IDS[0]
            level = meta.get('level', 1)
            is_mine = str(raw.get('player_id')) == player_key
            if state is not None and is_mine:
                leader = a.battle_leader_card_id(state)
                level = state.get('account', {}).get('level', 1)
            row = a.ranking_info_row(str(raw.get('nick') or meta.get('nick') or profile_id),
                str(raw.get('friend_code') or meta.get('frCode') or profile_id), leader,
                max(1, int(level)), rank, max(0, int(raw.get(metric, 0))))
            row['_player'] = is_mine
            rows.append(row)
        results.append(rows)
    return results

def snapshot(a, boss, state=None):
    """Called only inside the caller's durable profile transaction."""
    identity = key(boss)
    saved = boss.setdefault('periodSnapshots', {})
    if identity in saved:
        return saved[identity]
    authority = a.shared_authority()
    # The same locked metadata reader backs the authority's public receipt and
    # ranking APIs. It also returns retained terminal HP after epoch rotation.
    with authority.lock:
        receipt = authority.reward_receipt(str(boss['sharedEntity']), 'world_boss', int(boss['sharedEpoch']),
                                          a.current_profile_id(), require_cleared=False)
        terminal = authority._shared_pve_round(str(boss['sharedEntity']), 'world_boss', int(boss['sharedEpoch']))
    if receipt['state'] != 'closed':
        return None
    profile = bind(a, boss)
    damage, blocks = ranked(a, boss, state)
    mine = [next((r for r in rows if r.get('_player')), {}) for rows in (damage, blocks)]
    ranks = {'damageRank': int(mine[0].get('ranking', 0)), 'blockRank': int(mine[1].get('ranking', 0)),
             'damageScore': max(0, int(receipt.get('contribution', 0))),
             'blockScore': max(0, int(receipt.get('secondaryContribution', 0))), 'totalUsers': len(damage)}
    # The receipt's exact spelling is checked by route fixtures. Scores from
    # frozen ranked rows are also authoritative and cover damage-only peers.
    for i, field in enumerate(('damageScore', 'blockScore')):
        ranks[field] = max(0, int(mine[i].get('rp', ranks[field])))
    result = {'ranking': deepcopy(ranks), 'time': {'day': 0, 'hour': 0, 'minute': 0},
              'worldbossuserpoint': {'maxpoint': max(1, int(terminal['target'])),
                                     'userpoint': ranks['damageScore']}, 'reward_type': 3,
              'finalrank': {**ranks,
                  'finaldamagetable': a.worldboss_reward_node(0, 1, max(1, ranks['damageRank']), 0),
                  'finalblocktable': a.worldboss_reward_node(1, 1, max(1, ranks['blockRank']), 0)},
              'attendance_reward': [], 'WorldBossCurrentHp': str(max(0, int(terminal['remaining']))),
              'seq': int(boss.get('seq', 0))}
    awards = [policy.entitlement(profile, cat, ranks[r], len(damage), ranks[s], int(boss.get('rewardGold', 1500)), boss['rewardPolicy'])
              for cat, r, s in [('damage', 'damageRank', 'damageScore'), ('blocks', 'blockRank', 'blockScore')]]
    for award in awards: policy.choose(award,boss['rewardPolicy'])
    if not receipt.get('eligible'):
        for award in awards: award.update(status='no_reward', pending=['No authority-attested eligible contribution.'])
    if profile == policy.LEGACY and int(boss.get('rewardClaimedVersion', 0)) == int(boss.get('version', 1)):
        awards[0].update(status='claimed', granted=[{'kind': 'gold', 'amount': int(boss.get('rewardGold', 1500))}])
    frozen = {'key': identity, 'entity': boss['sharedEntity'], 'epoch': int(boss['sharedEpoch']),
              'version': int(boss.get('version', 1)), 'tableId': int(boss.get('tableId', 6)),
              'bossNode': a.worldboss_node(boss), 'beginTime': str(boss.get('beginTime', '')),
              'endTime': str(boss.get('endTime', '')), 'policy': deepcopy(boss['rewardPolicy']),
              'damageRows': damage, 'blockRows': blocks, 'result': result, 'awards': awards,
              'eligible': bool(receipt.get('eligible')), 'final': True, 'capturedAt': a.now_text(),
              'tiePolicy': 'score_desc_friend_code_ordinal', 'rewardRevision': 1}
    # Claim receipts change independently of the frozen result. The hash binds
    # only immutable period/ranking/policy fields, never the mutable ledger.
    frozen['snapshotHash'] = hashlib.sha256(json.dumps(
        {k: v for k, v in frozen.items() if k != 'awards'}, sort_keys=True).encode()).hexdigest()
    saved[identity] = frozen
    return frozen

def archive(namespace, boss):
    """The old authority retains closed rows after rotation. No active substitution."""
    a = API(namespace)
    if boss.get('sharedEntity') and boss.get('sharedEpoch'):
        try:
            snapshot(a, boss)
        except ValueError:
            # Legacy records may lack old authority rows. Explicitly unavailable,
            # never reconstructed from the new period's ranks or scores.
            boss.setdefault('unavailablePeriods', {})[key(boss)] = 'Historical authority result unavailable'

def prepare(a, state):
    boss = state.setdefault('modes', {}).setdefault('worldBoss', {})
    bind(a, boss)
    _authority, _entity, shared = a.worldboss_shared_context(boss)
    a.sync_worldboss_shared_epoch(boss, shared)
    if shared['state'] == 'closed': snapshot(a, boss, state)
    return boss, shared

def select(a, boss, requested):
    if requested.get('tableId') and not requested.get('version'):
        if int(boss.get('tableId',6)) == requested['tableId'] and int(boss.get('version',1)) > 1:
            raise a.WorldBossPeriodUnavailableError('Results for the selected World Boss period are unavailable without its version')
        versions = {int(s.get('version',0)) for s in boss.get('periodSnapshots',{}).values()
                    if int(s.get('tableId',0)) == requested['tableId']}
        if int(boss.get('tableId',6)) == requested['tableId']: versions.add(int(boss.get('version',1)))
        if len(versions) > 1:
            raise a.WorldBossPeriodUnavailableError('Results for the selected World Boss period are unavailable without its version')
    if all(int(boss.get(k, 6 if k == 'tableId' else 1)) == v for k, v in requested.items()):
        return boss.get('periodSnapshots', {}).get(key(boss))
    # A version is required if the same table is reused. Never pick an arbitrary
    # historical period, and never replace an unavailable selection with current.
    matches = [s for s in boss.get('periodSnapshots', {}).values()
               if requested and all(int(s.get(k, 0)) == v for k, v in requested.items())]
    if not matches and requested.get('version'):
        # Upgrade one explicitly selected pre-repair legacy record only when
        # its original entity identifies the table and authority retains it.
        # Missing evidence stays unavailable; current ranks are never reused.
        candidates = []
        for old in boss.get('previousPeriods', {}).values():
            table_match = re.search(r'(?:^|:)world-boss:([0-9]+):v1$', str(old.get('entity', '')))
            if int(old.get('version', 0)) != requested['version'] or not table_match: continue
            table = int(table_match[1])
            if requested.get('tableId', table) != table: continue
            candidates.append((old, table))
        if len(candidates) == 1:
            old, table = candidates[0]
            previous = dict(boss, sharedEntity=old['entity'], sharedEpoch=old['epoch'],
                version=old['version'], tableId=table, rewardGold=old.get('rewardGold',1500),
                beginTime=old.get('beginTime',''), endTime=old.get('endTime',''),
                rewardClaimedVersion=old['version'] if old.get('claimed') else 0,
                rewardPolicy=policy.description(policy.LEGACY))
            previous['periodSnapshots'] = boss.setdefault('periodSnapshots', {})
            try:
                recovered = snapshot(a, previous)
                if recovered: matches = [recovered]
            except ValueError as exc:
                if str(exc) != 'shared PvE epoch is unavailable': raise
    if len(matches) != 1:
        raise a.WorldBossPeriodUnavailableError('Results for the selected World Boss period are unavailable')
    return matches[0]

def get_result(namespace, text):
    a = API(namespace); requested = selectors(a, text)
    def operation(state):
        boss, shared = prepare(a, state)
        frozen = select(a, boss, requested)
        if frozen:
            result = deepcopy(frozen['result'])
            result['period'] = period(frozen)
            return result
        result = a.worldboss_result_payload(boss, include_final=True, state=state)
        result.update(WorldBossCurrentHp=str(boss.get('hp', 0)), seq=int(boss.get('seq', 0)), period=period(boss))
        return result
    return a.mutate_progress_state(operation)

def ranking(namespace, text, mine=False):
    a = API(namespace); requested = selectors(a, text); params = a.request_params(text)
    rank_type = a.param_int(params, 'xnelakstp_rankjong', a.param_int(params, 'rankjong', 0))
    if rank_type not in (0, 1): raise ValueError('World Boss ranking type is invalid')
    def operation(state):
        boss, _shared = prepare(a, state); frozen = select(a, boss, requested)
        rows = deepcopy(frozen['blockRows' if rank_type else 'damageRows']) if frozen else a.worldboss_rank_rows(boss, rank_type, state)
        if mine:
            index = next((i for i, r in enumerate(rows) if r.get('_player')), -1)
            count = min(100, max(1, a.param_int(params, 'xnelakstp_listcount', a.param_int(params, 'listcount', 10))))
            rows = rows[max(0, index-count//2):max(0, index-count//2)+count] if index >= 0 else []
        else:
            low = max(1, a.param_int(params, 'xnelakstp_rank_min', a.param_int(params, 'rank_min', 1)))
            high = min(low+99, max(low, a.param_int(params, 'xnelakstp_rank_max', a.param_int(params, 'rank_max', low+19))))
            rows = rows[low-1:high]
        return {'ranklist': [{k: v for k,v in row.items() if k != '_player'} for row in rows],
                's_attack': a.worldboss_special_attack(boss),
                'worldbossFreeattack': max(0, int(boss.get('storedSpecialAttacks', 1)))}
    return a.mutate_progress_state(operation)

def period(frozen):
    return {'begin': frozen.get('beginTime', ''), 'end': frozen.get('endTime', ''),
            'version': int(frozen.get('version', 1)), 'tableId': int(frozen.get('tableId', 6)), 'registered': True}

def grant_part(a, state, award):
    if award['status'] in ('no_reward', 'pending_rule', 'claimed'): return []
    effects = []
    amount = int(award.get('award', {}).get('gems', 0))
    gold = int(award.get('award', {}).get('gold', 0))
    account = state.setdefault('account', {})
    if not award.get('currencyClaimed'):
        if amount:
            account['gem'] = account['cash'] = int(account.get('gem', account.get('cash', 0))) + amount
            effects.append({'kind': 'gems', 'amount': amount})
        if gold:
            account['gold'] = account['money'] = int(account.get('gold', account.get('money', 0))) + gold
            effects.append({'kind': 'gold', 'amount': gold})
        award['currencyClaimed'] = True
    prize = award.get('award', {}).get('prize')
    pending = []
    if prize and not award.get('prizeClaimed'):
        error = policy.validate_prize(prize, a.OG_CARD_BY_ID, a.OG_ITEM_BY_ID, a.OG_CARD_ATK_BY_KEY, a.OG_CARD_HP_BY_KEY)
        if error:
            pending.append(error)
        else:
            try:
                inventory = state.setdefault('inventory', {})
                if prize['kind'] == 'card':
                    a.ensure_inventory_capacity(state, card_count=1)
                    instance = a.make_persistent_owned_card(state, prize['id'], key_prefix='worldboss-card', level=1)
                    inventory.setdefault('cards', []).append(instance)
                else:
                    a.ensure_inventory_capacity(state, item_count=1)
                    items = inventory.setdefault('items', [])
                    instance = a.reward_item_from_row({'item_id': prize['id'], 'amount': 1, 'label': prize['label']}, items, state=state)
                    if int(instance.get('itemId', 0)) != prize['id']:
                        raise ValueError('Reward master mapping changed')
                    items.append(instance)
                effects.append({'kind': prize['kind'], 'id': prize['id'], 'amount': 1, 'label': prize['label']})
                award['prizeClaimed'] = True
            except ValueError as exc:
                pending.append(str(exc)[:160])
    award.setdefault('granted', []).extend(effects)
    award['pending'] = pending
    award['status'] = 'pending' if pending else 'claimed'
    return effects

def grant(a, state, award):
    if award['status'] == 'no_reward': return []
    effects = grant_part(a,state,award)
    extra = award.get('additional')
    if extra:
        more = grant_part(a,state,extra)
        effects.extend(more)
        award.setdefault('granted',[]).extend(more)
        if extra['status'] == 'pending':
            award['status'] = 'pending'
            award.setdefault('pending',[]).extend(extra.get('pending',[]))
    return effects

def claim(namespace, text):
    a = API(namespace); requested = selectors(a, text)
    def operation(state):
        boss, shared = prepare(a, state)
        frozen = select(a, boss, requested)
        profile = bind(a, boss)
        if frozen is None and profile == policy.LEGACY and boss.get('session', {}).get('finalized'):
            # Preserve the earlier reconstruction's earned1500gold behavior for
            # existing open periods; historical profile ranks require a closed period.
            receipt = a.shared_authority().reward_receipt(boss['sharedEntity'], 'world_boss', boss['sharedEpoch'], a.current_profile_id(), require_cleared=False)
            if receipt.get('eligible'):
                version = int(boss.get('version', 1))
                award = boss.setdefault('legacyRewardClaims', {}).setdefault(key(boss),
                    policy.entitlement(policy.LEGACY, 'damage', 1, 1, 1, int(boss.get('rewardGold', 1500))))
                if int(boss.get('rewardClaimedVersion', 0)) == version: award['status'] = 'claimed'
                effects = grant(a, state, award)
                boss['rewardClaimedVersion'] = version
                boss['rewardClaimedAt'] = a.now_text()
                # Retain the earlier no-sequence receipt display on delivery
                # retries. The ledger, not the response, controls accounting.
                cache = boss.setdefault('legacyRewardResponses', {})
                identity = key(boss)
                if identity not in cache:
                    cache[identity] = presentation(a, state, boss, [deepcopy(award)], effects, boss['rewardPolicy'], False)
                response = deepcopy(cache[identity])
                response['userInfo'] = a.user_info_from_state(state)
                return response
        if frozen is None:
            return presentation(a, state, boss, [], [], boss['rewardPolicy'], False, 'waiting')
        effects = []
        for award in frozen['awards']: effects.extend(grant(a, state, award))
        frozen['lastClaimAt'] = a.now_text()
        return presentation(a, state, frozen, frozen['awards'], effects, frozen['policy'], True)
    # Exact-once entitlement flags survive retries without reqseq and restarts.
    return a.mutate_progress_state_idempotent('worldboss_getrewardlist', text, operation)

def presentation(a, state, selected, awards, effects, profile, final, status=None):
    status = status or ('pending' if any(r['status'].startswith('pending') for r in awards)
                        else 'claimed' if any(r['status'] == 'claimed' for r in awards) else 'no_reward')
    model = {'format': 1, 'kind': 'world_boss', 'title': 'World Boss Reward History',
             'periodBegin': selected.get('beginTime', ''), 'periodEnd': selected.get('endTime', ''),
             'periodVersion': int(selected.get('version', 1)), 'tableId': int(selected.get('tableId', 6)),
             'settlementStatus': status, 'final': final, 'profile': policy.public(profile),
             'categories': deepcopy(awards), 'newGrants': deepcopy(effects),
             'grantedGold': sum(e.get('amount', 0) for e in effects if e['kind'] == 'gold'),
             'grantedGems': sum(e.get('amount', 0) for e in effects if e['kind'] == 'gems'),
             'grantedHearts': 0, 'rows': []}
    return {'list': [], 'rewardList': [], 'worldBossHistory': model, 'period': period(selected),
            'settlementStatus': status, 'gainedReward': {'gold': model['grantedGold'], 'gem': model['grantedGems']},
            'userInfo': a.user_info_from_state(state)}

def listing(namespace, builder):
    a = API(namespace)
    def operation(state):
        boss, _shared = prepare(a, state)
        output = builder(state)
        old = [s for s in boss.get('periodSnapshots', {}).values() if s['key'] != key(boss)]
        if old:
            latest = max(old, key=lambda s: (s['version'], s['epoch']))
            output['worldbossprevlist'] = deepcopy(latest['bossNode'])
        output['rewardPolicy'] = policy.public(boss['rewardPolicy'])
        return output
    return a.mutate_progress_state(operation)
