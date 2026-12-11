"""Three authored, QA-practice-only BattleSkill adaptations.

OG metadata supplies magnitude/chance. Native code supplies effect behavior.
Phase and roll scheduling are explicit remake rules, not recovered server data.
The stock client uses the same one-based index for response and display tables.
"""
import copy
import hashlib
import hmac
import json
import secrets
import battle_skill_normal

REVISION = 'qa-versus-skills-1-19-73-v1'
MASTER_SHA256 = 'c24e0d7221faa150732f422596662a9bbfbe0e3f1fe249b4f9819e0f06bf033f'
FIELDS = ('key', 'type', 'ap_type', 'bsk_turn', 'con', 'para', 'para_2', 'pos', 'over', 'loop')
# No old/new numeric-key TYPE join: these mappings are independently supported.
SPECS = {
    1: dict(name='Extreme Rage 1', type=1, ap_type=1, bsk_turn=0, para=5, pos=50,
            explanation='50% chance once at battle opening: party ATK +5%.'),
    19: dict(name='Angry Invitation 1', type=6, ap_type=1, bsk_turn=0, para=8, pos=100,
             explanation='Once at battle opening: same-class party members gain 8% ATK.'),
    73: dict(name='Proof of Protection 2', type=28, ap_type=4, bsk_turn=5, para=50, pos=50,
             explanation='50% chance once on native turn 5: reduce incoming damage by 50% for that turn.'),
}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def vector():
    """Keep all 81 display slots, but only the three supported effects exist."""
    rows = []
    for skill_id in range(1, 82):
        row = dict.fromkeys(FIELDS, 0)
        row['key'] = skill_id
        if skill_id in SPECS:
            row.update({key: value for key, value in SPECS[skill_id].items() if key in FIELDS})
        rows.append(row)
    return rows


def admitted(enabled, profile, practice, target_profile_id):
    # Neither a request field, account name, friend code, nor tester enrollment
    # can grant this capability. Only server-managed QA metadata can admit it.
    return bool(enabled and isinstance(profile, dict) and profile.get('profileClass') == 'qa'
                and not profile.get('withdrawn') and practice is True
                and target_profile_id and not str(target_profile_id).startswith('federation:'))


def make_snapshot(my_cards, enemy_cards, card_master, newer_rows, master_sha256,
                  *, enabled, profile, practice, target_profile_id, normal_enabled=False):
    if not admitted(enabled, profile, practice, target_profile_id):
        return battle_skill_normal.make_snapshot(
            my_cards, enemy_cards, card_master, newer_rows, master_sha256,
            enabled=normal_enabled, profile=profile, practice=practice, target_profile_id=target_profile_id)
    if master_sha256 != MASTER_SHA256 or len(newer_rows) != 81:
        raise ValueError('QA BattleSkill metadata revision is not supported')
    for skill_id, spec in SPECS.items():
        row = newer_rows[skill_id - 1]
        expected = {'NAME': 'BA_SK_' + str(skill_id), 'PARA': spec['para'],
                    'POS': spec['pos'], 'BSK_TURN': spec['bsk_turn'], 'CON': 0, 'PARA_2': 0}
        if any(row.get(key) != value for key, value in expected.items()):
            raise ValueError('QA BattleSkill metadata contents changed')
    seed = secrets.token_bytes(32)
    sides = {}
    for side, cards in (('mine', my_cards), ('enemy', enemy_cards)):
        selections = []
        for card in cards:
            card_id = int(card['cardId'])
            skill_id = int(card_master.get(card_id, {}).get('B_SK', 0))
            if skill_id not in SPECS:
                skill_id = 0
            # One stable roll per side and skill, shared by duplicate copies.
            # Rejection sampling avoids modulo bias in the recovered chances.
            counter = 0
            roll = 0
            if skill_id:
                while True:
                    raw = hmac.new(seed, f'{side}:{skill_id}:{counter}'.encode(), hashlib.sha256).digest()
                    number = int.from_bytes(raw[:4], 'big')
                    if number < (2**32 // 100) * 100:
                        roll = number % 100
                        break
                    counter += 1
            selections.append({'cardId': card_id, 'skillId': skill_id, 'roll': roll,
                               'selector': skill_id if skill_id and roll < SPECS[skill_id]['pos'] else 0})
        sides[side] = selections
    native = vector()
    return {'revision': REVISION, 'masterSha256': MASTER_SHA256, 'vectorHash': digest(native),
            'vector': native, 'sides': sides, 'practiceOnly': True,
            'rollPolicy': 'once-per-match-side-skill; frozen before Ready response',
            'stackPolicy': 'native over=0 strongest same type; existing formation applies before skills'}


def project(snapshot, my_cards, enemy_cards, *, practice):
    """Validate the saved closed catalog, then restore both native selectors."""
    if isinstance(snapshot, dict) and snapshot.get('revision') == battle_skill_normal.REVISION:
        return battle_skill_normal.project(snapshot, my_cards, enemy_cards, practice=practice)
    mine, enemy = copy.deepcopy(my_cards), copy.deepcopy(enemy_cards)
    if snapshot is None:
        for card in mine + enemy:
            card['battleSkill'] = 0
        return mine, enemy, []
    if not practice or not isinstance(snapshot, dict) or snapshot.get('revision') != REVISION:
        raise ValueError('BattleSkill snapshot is not a supported practice revision')
    native = snapshot.get('vector')
    if (snapshot.get('practiceOnly') is not True or snapshot.get('masterSha256') != MASTER_SHA256
            or native != vector() or snapshot.get('vectorHash') != digest(native)):
        raise ValueError('BattleSkill snapshot catalog failed validation')
    for side, cards in (('mine', mine), ('enemy', enemy)):
        selections = snapshot.get('sides', {}).get(side)
        if not isinstance(selections, list) or len(cards) != len(selections) or not 1 <= len(cards) <= 4:
            raise ValueError('BattleSkill snapshot team shape changed')
        for card, entry in zip(cards, selections):
            if not isinstance(entry, dict) or entry.get('cardId') != card.get('cardId'):
                raise ValueError('BattleSkill snapshot card order changed')
            skill_id, roll, selector = (entry.get(key) for key in ('skillId', 'roll', 'selector'))
            if (type(skill_id) is not int or skill_id not in (0, *SPECS)
                    or type(roll) is not int or not 0 <= roll < 100 or type(selector) is not int):
                raise ValueError('BattleSkill snapshot decision is invalid')
            expected = skill_id if skill_id and roll < SPECS[skill_id]['pos'] else 0
            if selector != expected:
                raise ValueError('BattleSkill snapshot roll does not match selector')
            card['battleSkill'] = selector
    return mine, enemy, copy.deepcopy(native)


def description(snapshot=None, *, normal_enabled=False):
    if ((snapshot or {}).get('revision') == battle_skill_normal.REVISION
            or (snapshot is None and normal_enabled)):
        return battle_skill_normal.description(snapshot)
    return {'revision': REVISION, 'enabledForThisMatch': bool(snapshot), 'scope': 'QA practice only',
            'authoredRules': True, 'skills': [{'id': key, 'name': row['name'], 'description': row['explanation']}
                                           for key, row in SPECS.items()],
            'rules': ('One chance roll per side and skill is saved at Ready and never rerolled by retries. '
                      'Duplicate same-type skills use native strongest-only behavior. '
                      'Existing formation bonuses apply first. Ranked and regular tester matches are unchanged.')}


def active_skill_explanation(master):
    """Describe existing puzzle skills from the actual card SK / SK_TURN."""
    raw = int(master.get('SK', 0))
    family = 2 if 2 <= raw <= 8 else (13 if 13 <= raw <= 20 else raw)
    names = {0: ('No active skill', 'Basic attacker'), 2: ('Attack', 'Damage'),
             9: ('Heal', 'Recovery'), 10: ('Shuffle board', 'Board control'),
             11: ('Create skill block', 'Block support'), 12: ('Sort board', 'Board control'),
             13: ('Single-target attack', 'Damage'), 21: ('Create super skill block', 'Block support'),
             22: ('Boosted attack', 'Damage'), 23: ('Boosted single-target attack', 'Damage'),
             24: ('Boosted heal', 'Recovery'), 25: ('Boosted shuffle', 'Board control'),
             26: ('Create hammer block', 'Block support'), 27: ('Remove ivy', 'Obstacle removal'),
             28: ('Remove skull', 'Obstacle removal'), 31: ('Chain attack', 'Damage'),
             32: ('Create paint block', 'Board control'), 33: ('Sleep one target', 'Control'),
             34: ('Time bomb', 'Delayed damage'), 36: ('Create skill block', 'Block support'),
             37: ('Create skill block', 'Block support'), 38: ('Create skill block', 'Block support'),
             39: ('Create skill block', 'Block support'), 40: ('Create super skill block', 'Block support')}
    name, role = names.get(family, ('Color change', 'Board control'))
    return {'skillId': raw, 'name': name, 'role': role,
            'cooldownTurns': max(0, int(master.get('SK_TURN', 0))),
            'description': 'Existing active puzzle skill; separate from automatic versus BattleSkills.'}
