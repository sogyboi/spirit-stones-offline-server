"""Read-only Fuse explanations; caller supplies authenticated, normalized state.

No response exposes login keys, source instance keys or raw mutation receipts.
The original recipe fee is unknown; cost_gold describes the current server.
"""
from collections import Counter

ROUTE = '/tmxhswmm11/tmxhsfusion/fusion_getpreview'


def integer(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def text(value, limit=96):
    return ''.join(ch for ch in str(value or '') if ord(ch) >= 32 and ord(ch) != 127)[:limit]


def build_payload(state, recipes, card_master, owned_cards):
    """Build display counts only. Never select ingredients or authorize a mutation."""
    def name(card_id):
        master = card_master.get(card_id, {})
        return text(master.get('NAME_EN') or master.get('NAME') or ('Card %d' % card_id))

    # Last effective row wins, matching native/server key indexing. Each unique
    # instance contributes once, including four-of-a-kind recipes.
    unique = {str(card.get('cardKey') or card.get('key')): card
              for card in owned_cards if isinstance(card, dict)
              and (card.get('cardKey') or card.get('key'))}
    owned, usable, locked, reserved = (Counter() for _ in range(4))
    for card in unique.values():
        card_id = integer(card.get('cardId', card.get('CARD_ID')))
        if card_id not in card_master:
            continue
        owned[card_id] += 1
        is_locked = bool(integer(card.get('lock')) or integer(card.get('locked')))
        is_reserved = bool(card.get('trade') or card.get('federationTradeLock'))
        if is_locked:
            locked[card_id] += 1
        if is_reserved:
            reserved[card_id] += 1
        if not is_locked and not is_reserved:
            usable[card_id] += 1
    gold = max(0, integer(state.get('account', {}).get('gold')))
    result = []
    for recipe in recipes[:240]:
        required = Counter(integer(recipe.get('c%d' % i)) for i in range(1, 5))
        result_id = integer(recipe.get('result', recipe.get('result_card')))
        if result_id not in card_master or any(cid not in card_master for cid in required):
            continue
        ingredients = [{'cardId': cid, 'name': name(cid), 'required': count,
                        'owned': owned[cid], 'usable': usable[cid],
                        'locked': locked[cid], 'reserved': reserved[cid],
                        'missing': max(0, count - usable[cid])}
                       for cid, count in required.items()]
        cost = max(0, integer(recipe.get('cost_gold')))
        complete = all(row['missing'] == 0 for row in ingredients)
        result.append({'recipeKey': integer(recipe.get('key')), 'resultCardId': result_id,
                       'resultName': name(result_id), 'ingredients': ingredients,
                       'provenance': text(recipe.get('provenance'), 160),
                       'costGold': cost, 'ingredientsReady': complete,
                       'goldReady': gold >= cost, 'ready': complete and gold >= cost})

    last = None
    # Bounded durable replay receipts retain Fuse even after another fusion
    # action replaces lastAction. Never publish the receipt itself.
    for entry in reversed(state.get('requestLedger', [])[-128:]):
        if not isinstance(entry, dict) or entry.get('endpoint') != 'fusion_makenewmix':
            continue
        response = entry.get('response', {})
        if not isinstance(response, dict):
            continue
        card = response.get('result_card', {})
        if not isinstance(card, dict):
            continue
        card_id = integer(card.get('cardId'))
        if card_id in card_master:
            last = {'cardId': card_id, 'name': name(card_id),
                    'completedAt': text(entry.get('createdAt'), 40)}
            break
    if last is None:
        action = state.get('fusion', {}).get('lastAction', {})
        if isinstance(action, dict) and action.get('type') == 'makeNewMix':
            card_id = integer(action.get('resultCardId'))
            if card_id in card_master:
                last = {'cardId': card_id, 'name': name(card_id), 'completedAt': ''}
    return {'schemaVersion': 1, 'kind': 'fuseGuide', 'gold': gold,
            'recipes': result, 'lastCompleted': last,
            'notes': [
                'Fuse consumes four distinct owned cards. Ingredient order does not matter.',
                'Locked cards and cards reserved for trade cannot be used.',
                'Equipment returns to inventory; enough free equipment space is required.',
                'Consumed cards leave their parties. Collection discoveries remain.',
                'Costs shown are the current server rules. Use the game Fuse screen to confirm a recipe.',
                'Aquarius, Pisces, Libra and Scorpio use balanced replacement recipes; their original recipes are unrecovered.',
                'The last result is retained recent Fuse history, not a complete permanent history.',
            ]}
