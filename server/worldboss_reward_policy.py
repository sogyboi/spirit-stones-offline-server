"""One filmed event table with explicit user-authorized local settlement rules."""
from copy import deepcopy
import hashlib
import json
import secrets

PROFILE = 'video-miyu-celti-137-local-v2'
LEGACY = 'legacy-gold-v1'
EVIDENCE = {'videoId': 'ir8FWWA075c', 'seconds': [810, 840],
            'finding': 'L2-B01-30', 'era': 'Pre-returning-player Chapter7/8 UI; exact APK/date unknown'}
# IDs are checked against multilingual master identity and independently filmed
# stats/class/grade, not selected by a name search at claim time.
CARD_BINDINGS = {
    484: {'NAME_DE': 'Miyu der Hölle', 'GRADE': 8, 'CLASS': 4, 'INVO': 1,
          'SK': 21, 'SK_TURN': 3, 'ATK': 135, 'HP': 145},
    456: {'NAME_DE': 'Celti', 'GRADE': 8, 'CLASS': 1, 'INVO': 1},
    331: {'NAME_DE': 'Segen der Prinzessin', 'CLASS': 5, 'INVO': 1},
}
ITEM_BINDINGS = {
    86: ('Prometheus Ring', 0, 1000), 88: ('Yanartaş Schwert', 35, 0),
    87: ('Methanes Halskette', 0, 850), 78: ('Blutschulterplatte', 0, 700),
    70: ('Himmlischer Schild', 0, 600), 51: ('Delight Zauberschwert', 20, 0),
    47: ('Höllen-Schwert', 18, 0), 4: ('Tolles Schwert', 10, 0),
    3: ('Langschwert', 5, 0), 2: ('Kurzschwert', 3, 0),
    77: ('Blutsäbel', 30, 0),
}

def item(identity):
    return {'kind': 'item', 'id': identity, 'label': ITEM_BINDINGS[identity][0]}

def card(identity):
    return {'kind': 'card', 'id': identity, 'label': CARD_BINDINGS[identity]['NAME_DE']}

def unknown(label):
    return {'kind': 'unresolved', 'label': label,
            'reason': 'Filmed alternatives do not specify selection odds or the eligible card pool.'}

LIMITS = [('rank', 1), ('rank', 10), ('rank', 30), ('rank', 50), ('rank', 200),
          ('percent', 5), ('percent', 10), ('percent', 20), ('percent', 50), ('percent', 100)]
DAMAGE = [(500, card(484)), (100, card(484)), (60, unknown('Celti or Miyu of Hell')),
          (40, unknown('UR 8-star or Miyu of Hell')), (20, unknown('SR 7-star or Miyu of Hell')),
          (20, unknown('SR 6-star or UR 8-star')), (10, unknown('SR 5-star or UR 8-star')),
          (6, unknown('R or SR 7-star')), (4, unknown('HN or SR 6-star')), (2, card(331))]
BLOCKS = list(zip([250, 80, 60, 40, 20, 20, 10, 6, 4, 2],
                  [item(i) for i in [86, 88, 87, 78, 70, 51, 47, 4, 3, 2]]))
EXACT_RANKS = (500, 1000, 5000, 10000)

def description(profile):
    if profile == LEGACY:
        return {'id': LEGACY, 'label': 'Existing local gold policy', 'complete': False,
                'limits': ['Legacy reconstruction; not a filmed event table.']}
    if profile != PROFILE:
        raise ValueError('Unknown World Boss reward profile')
    rows = []
    for category, awards in [('damage', DAMAGE), ('blocks', BLOCKS)]:
        for (kind, upper), (gems, prize) in zip(LIMITS, awards):
            rows.append({'category': category, 'selector': kind, 'upper': upper,
                         'gems': gems, 'prize': deepcopy(prize)})
        for rank in EXACT_RANKS:
            rows.append({'category': category, 'selector': 'exact', 'rank': rank,
                         'gems': 60, 'prize': card(456) if category == 'damage' else item(77)})
    return {'id': PROFILE, 'label': 'Miyu / Celti event with authorized local reward rules',
            'evidence': deepcopy(EVIDENCE), 'complete': False, 'visibleTableComplete': True,
            'settlementRulesComplete': True, 'originalRulesRecovered': False,
            'localRule': 'Equal choice between shown alternatives; uniform within each eligible pool excluding any named opposite alternative; exact-rank rewards add to normal rewards.',
            'limits': ['Historical card odds/pools and exact-rank stacking are not recovered; these choices use the user-authorized local rule.',
                       'Ordinal tie-break and integer percentile comparisons are explicit local policy.'],
            'rows': rows}

POOL_CRITERIA = {'UR 8-star': (7,8), 'SR 7-star': (4,7), 'SR 6-star': (4,6),
                 'SR 5-star': (4,5), 'R': (3,None), 'HN': (2,None)}
ALTERNATIVES = {
    'Celti or Miyu of Hell': (456,484), 'UR 8-star or Miyu of Hell': ('UR 8-star',484),
    'SR 7-star or Miyu of Hell': ('SR 7-star',484), 'SR 6-star or UR 8-star': ('SR 6-star','UR 8-star'),
    'SR 5-star or UR 8-star': ('SR 5-star','UR 8-star'), 'R or SR 7-star': ('R','SR 7-star'),
    'HN or SR 6-star': ('HN','SR 6-star')}

def freeze(profile, cards, is_safe):
    result = description(profile)
    if profile == LEGACY: return result
    pools = {}
    for label,(rarity,grade) in POOL_CRITERIA.items():
        pools[label] = [{'kind':'card', 'id':int(identity), 'label':str(row.get('NAME_EN','Card')),
            'masterBinding': {k:row.get(k) for k in ('NAME_EN','C_TYPE','GRADE','CLASS','INVO','ATK','HP','SK','SK_TURN','MAX_LV')}}
            for identity,row in sorted(cards.items())
            if row.get('C_TYPE')==rarity and (grade is None or row.get('GRADE')==grade)
            and row.get('INVO')==1 and row.get('CLASS') in (1,2,3,4) and is_safe(identity)]
    result['poolCriteria'] = 'Current master; specified C_TYPE/optional GRADE; CLASS1-4, INVO1; complete combat/art contract; excludes materials, evolved cards and private/placeholder IDs.'
    result['pools'] = pools
    result['poolHash'] = hashlib.sha256(json.dumps(pools,sort_keys=True).encode()).hexdigest()
    return result

def public(profile):
    value = {k:deepcopy(v) for k,v in profile.items() if k != 'pools'}
    value['poolCounts'] = {k:len(v) for k,v in profile.get('pools',{}).items()}
    return value

def choose(award, frozen_profile, draw=secrets.randbelow):
    """Run only while creating an immutable entitlement, before any grant."""
    prize = award.get('award',{}).get('prize',{})
    if prize.get('kind') == 'unresolved':
        branches = ALTERNATIVES.get(prize.get('label'), ())
        if len(branches) != 2: return
        index = draw(2)
        selected = branches[index]
        award['choice'] = {'branch':index,'alternatives':list(branches),'rule':'equal_branch_then_uniform_pool'}
        if isinstance(selected,int): resolved = card(selected)
        else:
            excluded = [value for value in branches if isinstance(value,int)]
            pool = [p for p in frozen_profile.get('pools',{}).get(selected,[]) if p['id'] not in excluded]
            award['choice']['pool'] = selected
            identities = [p['id'] for p in pool]
            award['choice'].update(poolIds=identities,poolCount=len(pool),excludedNamedIds=excluded,
                poolHash=hashlib.sha256(json.dumps(identities).encode()).hexdigest())
            if not pool:
                prize['reason'] = 'No eligible cards in the frozen event pool; entitlement retained.'
                return
            resolved = deepcopy(pool[draw(len(pool))])
        award['award']['prize'] = resolved

def entitlement(profile, category, rank, users, score, legacy_gold=1500, frozen_profile=None):
    if profile not in (PROFILE, LEGACY) or category not in ('damage', 'blocks'):
        raise ValueError('Unknown World Boss reward selection')
    result = {'category': category, 'rank': rank, 'score': score, 'totalUsers': users,
              'profile': profile, 'granted': [], 'pending': [], 'status': 'no_reward'}
    if score <= 0 or rank <= 0 or users <= 0:
        return result
    if profile == LEGACY:
        result['award'] = {'gold': max(0, legacy_gold) if category == 'damage' else 0}
        result['status'] = 'eligible' if category == 'damage' else 'no_reward'
        return result
    awards = DAMAGE if category == 'damage' else BLOCKS
    selected = next((i for i, (kind, upper) in enumerate(LIMITS)
                     if (rank <= upper if kind == 'rank' else rank * 100 <= users * upper)), None)
    if selected is None:
        raise ValueError('Invalid World Boss rank population')
    gems, prize = awards[selected]
    if frozen_profile is not None:
        rows = frozen_profile.get('rows',[])
        row = next(r for r in rows if r['category']==category and r['selector']==LIMITS[selected][0] and r.get('upper')==LIMITS[selected][1])
        gems, prize = row['gems'], row['prize']
    result['award'] = {'gems': gems, 'prize': deepcopy(prize)}
    result['tier'] = {'type': LIMITS[selected][0], 'upper': LIMITS[selected][1]}
    result['status'] = 'eligible'
    if rank in EXACT_RANKS:
        result['exactRankAward'] = {'gems': 60, 'prize': card(456) if category == 'damage' else item(77)}
        if frozen_profile is not None:
            row = next(r for r in frozen_profile['rows'] if r['category']==category and r['selector']=='exact' and r['rank']==rank)
            result['exactRankAward'] = {'gems':row['gems'],'prize':deepcopy(row['prize'])}
        result['additional'] = {'award':deepcopy(result['exactRankAward']), 'status':'eligible', 'granted':[], 'pending':[]}
    return result

def validate_prize(prize, cards, items, atk_tables=None, hp_tables=None):
    kind, identity = prize.get('kind'), prize.get('id')
    if kind == 'unresolved':
        return prize['reason']
    if kind == 'card':
        expected = prize.get('masterBinding') or CARD_BINDINGS.get(identity)
        row = cards.get(identity, {})
        if not expected or any(row.get(k) != v for k, v in expected.items()):
            return 'Card master identity differs from the reviewed binding.'
        if identity == 484 and atk_tables is not None and hp_tables is not None:
            if int(atk_tables.get(135, {}).get('1', 0)) != 300 or int(hp_tables.get(145, {}).get('1', 0)) != 4515:
                return 'Miyu filmed300ATK/4515HP binding differs.'
    elif kind == 'item':
        expected = ITEM_BINDINGS.get(identity)
        row = items.get(identity, {})
        if not expected or (row.get('NAME_DE'), row.get('ATK'), row.get('HP')) != expected:
            return 'Equipment master identity/stat differs from the filmed binding.'
    else:
        return 'Unresolved reward identity.'
    return ''
