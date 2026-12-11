"""Closed automatic PvP adaptations for the current 81-row display master.

Effect identities come from current localized descriptions and APK232 native
handlers, never an old/new numeric ID join. Phase, non-stacking and chance
scheduling are explicit remake policy: the original server rows are unavailable.
Seven incompatible native handlers remain guarded, with a reason per selector.
"""
import copy
import hashlib
import hmac
import json
from pathlib import Path
import secrets

REVISION = 'normal-versus-74-of-81-v1'
MASTER_SHA256 = 'c24e0d7221faa150732f422596662a9bbfbe0e3f1fe249b4f9819e0f06bf033f'
FIELDS = ('key', 'type', 'ap_type', 'bsk_turn', 'con', 'para', 'para_2', 'pos', 'over', 'loop')
CATALOG_PATH = Path(__file__).parent / 'game_data' / 'battle_skill_normal_catalog.json'
try:
    ROWS = json.loads(CATALOG_PATH.read_text(encoding='utf-8'))
except FileNotFoundError:
    ROWS = []

SUPPORTED = {row['id']: row for row in ROWS if row['status'] == 'supported'}
GUARDED = {row['id']: row['guard'] for row in ROWS if row['status'] == 'guarded'}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def vector():
    # The native accessors do not bounds-check the one-based selector. Never
    # compact this array or emit an unsupported/out-of-range card selector.
    return [dict(row['native']) if row['id'] in SUPPORTED else
            dict(dict.fromkeys(FIELDS, 0), key=row['id']) for row in ROWS]


def _roll(seed, side, skill_id):
    counter = 0
    while True:
        number = int.from_bytes(hmac.new(seed, f'{side}:{skill_id}:{counter}'.encode(), hashlib.sha256).digest()[:4], 'big')
        if number < (2**32 // 100) * 100:
            return number % 100
        counter += 1


def make_snapshot(my_cards, enemy_cards, card_master, newer_rows, master_sha256,
                  *, enabled, profile, practice, target_profile_id):
    if not (ROWS and enabled and isinstance(profile, dict) and not profile.get('withdrawn')
            and target_profile_id and not str(target_profile_id).startswith('federation:')):
        return None
    if (master_sha256 != MASTER_SHA256 or len(newer_rows) != 81
            or newer_rows != [row['metadata'] for row in ROWS]):
        raise ValueError('Automatic BattleSkill metadata revision changed')
    if any(not 1 <= len(cards) <= 4 for cards in (my_cards, enemy_cards)):
        raise ValueError('Automatic BattleSkill team shape is unsupported')
    seed = secrets.token_bytes(32)
    sides = {}
    for side, cards in (('mine', my_cards), ('enemy', enemy_cards)):
        choices = []
        for card in cards:
            card_id = card['cardId']
            if type(card_id) is not int or card_id <= 0 or card_id not in card_master:
                raise ValueError('Automatic BattleSkill card is not canonical')
            raw = card_master[card_id].get('B_SK', 0)
            skill_id = raw if type(raw) is int and raw in SUPPORTED else 0
            roll = _roll(seed, side, skill_id) if skill_id else 0
            selector = skill_id if skill_id and roll < SUPPORTED[skill_id]['native']['pos'] else 0
            choices.append({'cardId': card_id, 'skillId': skill_id, 'roll': roll, 'selector': selector})
        sides[side] = choices
    native = vector()
    return {'revision': REVISION, 'masterSha256': MASTER_SHA256, 'vectorHash': digest(native),
            'vector': native, 'sides': sides, 'practiceOnly': False, 'practice': bool(practice),
            'rollPolicy': 'one saved chance per match, side and skill; repeated heals share that decision',
            'stackPolicy': 'native over=0 strongest same type, first slot wins ties; formation precedes skills'}


def project(snapshot, my_cards, enemy_cards, *, practice):
    mine, enemy = copy.deepcopy(my_cards), copy.deepcopy(enemy_cards)
    native = snapshot.get('vector')
    if (snapshot.get('revision') != REVISION or snapshot.get('practiceOnly') is not False
            or type(snapshot.get('practice')) is not bool or snapshot['practice'] != bool(practice)
            or snapshot.get('masterSha256') != MASTER_SHA256 or native != vector()
            or snapshot.get('vectorHash') != digest(native)):
        raise ValueError('Automatic BattleSkill snapshot catalog failed validation')
    for side, cards in (('mine', mine), ('enemy', enemy)):
        choices = snapshot.get('sides', {}).get(side)
        if not isinstance(choices, list) or not 1 <= len(cards) <= 4 or len(cards) != len(choices):
            raise ValueError('Automatic BattleSkill snapshot team shape changed')
        duplicate_rolls = {}
        for card, choice in zip(cards, choices):
            if not isinstance(choice, dict) or choice.get('cardId') != card.get('cardId'):
                raise ValueError('Automatic BattleSkill snapshot card order changed')
            skill_id, roll, selector = (choice.get(key) for key in ('skillId', 'roll', 'selector'))
            if (type(skill_id) is not int or skill_id not in (0, *SUPPORTED)
                    or type(roll) is not int or not 0 <= roll < 100 or type(selector) is not int):
                raise ValueError('Automatic BattleSkill snapshot decision is invalid')
            expected = skill_id if skill_id and roll < SUPPORTED[skill_id]['native']['pos'] else 0
            if selector != expected or (skill_id == 0 and roll != 0):
                raise ValueError('Automatic BattleSkill snapshot decision changed')
            if skill_id in duplicate_rolls and duplicate_rolls[skill_id] != roll:
                raise ValueError('Automatic BattleSkill duplicate roll changed')
            duplicate_rolls[skill_id] = roll
            card['battleSkill'] = selector
    return mine, enemy, copy.deepcopy(native)


def skill_description(skill_id):
    if skill_id not in SUPPORTED:
        return {'id': skill_id, 'supported': False, 'prototypeSupported': False,
                'name': ROWS[skill_id - 1]['name'] if 1 <= skill_id <= 81 else 'None',
                'description': GUARDED.get(skill_id, 'No supported automatic versus skill.')}
    row = SUPPORTED[skill_id]
    native = row['native']
    magnitude = native['para']
    effects = {1: f'Party ATK +{magnitude}%.', 2: f'Party HP +{magnitude}%.',
               3: f'Party ATK +{magnitude}%; enemy ATK -{magnitude}%.',
               4: f'Heal for {magnitude}% of the caster card HP.',
               5: f'Heal for {magnitude}% of inflicted damage.',
               6: f'Same-class allies ATK +{magnitude}%.',
               7: f'Same-class allies HP +{magnitude}%.',
               8: f'Party ATK +{magnitude}%.', 9: f'Heal {magnitude}% of party maximum HP.',
               19: 'Remove enemy skill blocks.', 22: 'Create three ivy obstacles on the enemy board.',
               23: 'Create three tree obstacles on the enemy board.',
               25: f'Enemy ATK -{magnitude}%.', 26: f'Enemy HP -{magnitude}%.',
               27: 'Ignore incoming damage for one turn.', 28: f'Reduce incoming damage by {magnitude}% for one turn.',
               29: f'Set attack damage to {magnitude} for one turn.', 30: 'Survive fatal damage with 1 HP.',
               31: 'Steal enemy skill blocks and restore them on your next turn.',
               32: f"Arm a {magnitude}% HP bomb with a {native['para_2']}-turn delay."}
    block_names = {10: 'sword', 11: 'arrow', 12: 'bomb', 13: 'potion',
                   14: 'super sword', 15: 'super arrow', 16: 'super bomb', 17: 'super potion'}
    effect = effects.get(native['type'], f"Create {magnitude} {block_names.get(native['type'], 'skill')} block(s).")
    timing = ('at battle opening' if native['ap_type'] == 1 else
              ('when your HP is at or below 25%' if native['con'] else
               f"on native turn {native['bsk_turn']}"))
    repeat = 'Repeats every seven native turns if the saved chance passes.' if native['loop'] else 'Once per match.'
    return {'id': skill_id, 'supported': True, 'prototypeSupported': True, 'name': row['name'],
            'description': f"{effect} {native['pos']}% saved match chance {timing}. {repeat}",
            'originalTooltip': row['originalTooltip'], 'native': dict(native), 'authoredScheduling': True}


def description(snapshot=None):
    return {'revision': REVISION, 'enabledForThisMatch': bool(snapshot),
            'scope': 'same-server normal and practice PvP', 'authoredRules': True,
            'supportedCount': len(SUPPORTED), 'catalogCount': len(ROWS),
            'guardedSkills': [{'id': key, 'reason': value} for key, value in GUARDED.items()],
            'rules': ('74 automatic skills are supported. Seven incompatible skills remain unavailable. '
                      'One chance decision per side and skill is saved at Ready; retries never reroll. '
                      'Gods Blessing repeats every seven native turns using its saved chance. '
                      'Other skills activate once. Strongest same-type skill wins; ties use party order. '
                      'Existing formation bonuses apply first. Original server scheduling was not recovered.')}
