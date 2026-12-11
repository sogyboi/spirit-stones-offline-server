"""Read-only player build explanations. No authentication, IO or save writes.

The protected dispatcher must supply the authenticated player's normalized
owned cards. Values here never replace CardModel or native combat values.
"""
from __future__ import annotations

import copy
from typing import Any, Mapping

from combat_depth import SET_EFFECT_MODES, effective_equipment_stats
import pvp_policy

ROUTE = '/tmxhswmm11/tmxhsparty/party_getbuildpreview'
MODE_NAMES = {'quest': 'Quest', 'hellboss': 'Hell Boss', 'hellgate': 'Hellgate',
              'battle': 'Battle', 'guild': 'Guild'}
STONE_NAMES = ('Power', 'Wisdom', 'Mind', 'Agility', 'Fury', 'Wind', 'Composure',
               'Chaos', 'Life', 'Sacrifice', 'Bravery', 'Peace')
STONE_EFFECTS = ('Warrior attack +5%', 'Mage attack +5%', 'Archer attack +5%',
                 'Thief attack +5%', 'Warrior attack +10%', 'Mage attack +10%',
                 'Archer attack +10%', 'Thief attack +10%', 'Healing +5%',
                 'Healing +10%', 'All attack +5%', 'All attack +10%')


def integer(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def text(value, limit=96):
    return ''.join(ch for ch in str(value or '') if ord(ch) >= 32 and ord(ch) != 127)[:limit]


def card_key(card):
    return str(card.get('cardKey') or card.get('key') or '')


def item_key(item):
    return str(item.get('itemKey') or item.get('key') or '')


def selected_cards(state, owned_cards, mode):
    """Mirror actual slot boundary: Battle first four slots, not first four nonempty."""
    if mode not in SET_EFFECT_MODES:
        raise ValueError('Unknown party mode')
    kind = 'quest' if mode == 'hellboss' else mode
    limit = 4 if kind in ('quest', 'battle') else 8
    index = {card_key(card): card for card in owned_cards if isinstance(card, Mapping) and card_key(card)}
    cards, seen = [], set()
    for key in list(state.get('parties', {}).get(kind, []))[:limit]:
        key = str(key)
        if key in index and key not in seen:
            cards.append(copy.deepcopy(index[key]))
            seen.add(key)
    return cards


def _item(catalog, item, card_class=None):
    item_id = integer(item.get('itemId', item.get('ITEM_ID', item.get('id'))))
    detail = catalog.equipment_detail(item_id)
    if detail.get('status') != 'recovered_item_master_exact':
        return None
    master = detail['sourceRow']
    raw = {name: max(0, integer(master.get(name.upper()))) for name in ('atk', 'hp')}
    effective = raw if card_class is None else effective_equipment_stats(master, card_class)
    reduced = card_class is not None and integer(master.get('CLASS')) not in (0, card_class)
    return {'key': text(item_key(item)), 'id': item_id, 'name': text(master.get('NAME_EN')),
            'class': integer(master.get('CLASS')), 'grade': integer(master.get('GRADE')),
            'atk': raw['atk'], 'hp': raw['hp'], 'effectiveAtk': effective['atk'],
            'effectiveHp': effective['hp'], 'classReduced': reduced}


def _card(catalog, card):
    card_id = integer(card.get('cardId', card.get('CARD_ID')))
    master = catalog._cards.get(card_id, {})
    class_id = integer(master.get('CLASS', card.get('CLASS')))
    atk, hp = max(0, integer(card.get('atk'))), max(0, integer(card.get('hp')))
    inherited_atk = max(0, integer(card.get('atkInherited')))
    inherited_hp = max(0, integer(card.get('hpInherited')))
    equipment = []
    for slot in (1, 2):
        item = card.get(f'itemSlot{slot}')
        detail = _item(catalog, item, class_id) if isinstance(item, Mapping) else None
        if detail:
            detail['slot'] = slot
            equipment.append(detail)
    gear_atk = sum(item['effectiveAtk'] for item in equipment)
    gear_hp = sum(item['effectiveHp'] for item in equipment)
    return {'key': text(card_key(card)), 'id': card_id, 'name': text(master.get('NAME_EN', 'Card')),
            'level': max(1, integer(card.get('level', card.get('lv')), 1)), 'class': class_id,
            'baseAtk': max(0, atk - inherited_atk), 'baseHp': max(0, hp - inherited_hp),
            'inheritedAtk': inherited_atk, 'inheritedHp': inherited_hp,
            'equipmentAtk': gear_atk, 'equipmentHp': gear_hp, 'equipment': equipment,
            'atkBeforeCombatEffects': atk + gear_atk, 'hpBeforeCombatEffects': hp + gear_hp}


def _party(catalog, cards, mode):
    rows = [_card(catalog, card) for card in cards]
    before = [{'atk': row['atkBeforeCombatEffects'], 'hp': row['hpBeforeCombatEffects']} for row in rows]
    after = pvp_policy.formation_projection(before, [row['class'] for row in rows]) if mode == 'battle' else before
    for row, initial, final in zip(rows, before, after):
        row['formationAtk'] = final['atk'] - initial['atk']
        row['formationHp'] = final['hp'] - initial['hp']
        row['atkBeforeCombatEffects'], row['hpBeforeCombatEffects'] = final['atk'], final['hp']
    return rows


def build_payload(state, catalog, policy, owned_cards, mode='quest',
                  candidate_card_key='', candidate_item_key='', candidate_slot=0):
    """Describe current build and an optional reversible equip preview only."""
    cards = selected_cards(state, owned_cards, mode)
    rows = _party(catalog, cards, mode)
    available_items, items_by_key = [], {}
    equipped_keys = {item_key(card.get(f'itemSlot{slot}', {})) for card in owned_cards
                     if isinstance(card, Mapping) for slot in (1, 2)
                     if isinstance(card.get(f'itemSlot{slot}', {}), Mapping)}
    for item in state.get('inventory', {}).get('items', []):
        if not isinstance(item, Mapping) or not item_key(item) or item_key(item) in equipped_keys or item.get('cardKey'):
            continue
        items_by_key[item_key(item)] = item
        detail = _item(catalog, item)
        if detail and len(available_items) < 80:
            available_items.append(detail)
    evaluation = catalog.set_effects_for_party(mode, [row['id'] for row in rows], policy)
    groups = {'active': [], 'missing': [], 'otherMode': [], 'tierSuppressed': []}
    for record in evaluation['evaluated']:
        missing = [[{'id': key, 'name': text(catalog._cards.get(key, {}).get('NAME_EN', f'Card {key}'))}
                    for key in group] for group in record.get('missingGroups', [])]
        shown = {'id': record['setKey'], 'name': text(record['name']), 'mode': record['mode'],
                 'description': text(record['description'], 200), 'missingGroups': missing,
                 'status': record['activationStatus'], 'replacedBy': record.get('replacedBy', 0)}
        status = record['activationStatus']
        if record.get('active'):
            groups['active'].append(shown)
        elif status == 'higher_family_tier':
            groups['tierSuppressed'].append(shown)
        elif status == 'other_mode' and record.get('selectedCardIds'):
            groups['otherMode'].append(shown)
        elif status == 'missing_cards':
            groups['missing'].append(shown)
    slots = list(state.get('equipment', {}).get('stoneSlots', []))[:4]
    owned_stones = {integer(stone.get('stoneId', stone.get('STONE_ID', stone.get('id'))))
                    for stone in state.get('inventory', {}).get('stones', []) if isinstance(stone, Mapping)}
    stones = [{'id': i, 'name': STONE_NAMES[i-1] + ' Stone', 'effect': STONE_EFFECTS[i-1],
               'owned': i in owned_stones, 'slots': [n+1 for n, value in enumerate(slots) if integer(value) == i]}
              for i in range(1, 13)]
    output = {'schemaVersion': 1, 'rulesVersion': 'native-groups-mode-family-v1',
              'mode': mode, 'modeName': MODE_NAMES[mode], 'cards': rows,
              'totals': {'atk': sum(row['atkBeforeCombatEffects'] for row in rows),
                         'hp': sum(row['hpBeforeCombatEffects'] for row in rows)},
              'totalsLabel': 'Before combat set and Spirit Stone effects',
              'sets': groups, 'stones': stones, 'availableItems': available_items,
              'itemListTruncated': len(items_by_key) > len(available_items),
              'notes': ['Matching and neutral equipment give full ATK/HP; every other class gives half, rounded down.',
                        'Each set group needs one listed alternative. Higher completed tiers replace lower tiers only within the same named family.',
                        'Spirit Stones apply during attacks and healing. Healing Stones do not increase maximum HP.',
                        'Previewing changes nothing. Equip or remove items through the normal game screen.']}
    requested = bool(candidate_card_key or candidate_item_key or candidate_slot)
    if requested:
        if candidate_slot not in (1, 2) or not candidate_card_key or not candidate_item_key:
            raise ValueError('Choose a party card, an owned item and equipment slot 1 or 2')
        selected = next((card for card in cards if card_key(card) == candidate_card_key), None)
        item = items_by_key.get(candidate_item_key)
        if selected is None or item is None or _item(catalog, item) is None:
            raise ValueError('The selected card or unequipped item is no longer available')
        proposed = copy.deepcopy(cards)
        for card in proposed:
            if card_key(card) == candidate_card_key:
                card[f'itemSlot{candidate_slot}'] = copy.deepcopy(item)
        proposed_rows = _party(catalog, proposed, mode)
        before = next(row for row in rows if row['key'] == candidate_card_key)
        after = next(row for row in proposed_rows if row['key'] == candidate_card_key)
        output['comparison'] = {'cardName': before['name'], 'itemName': _item(catalog, item)['name'],
                                'slot': candidate_slot, 'beforeAtk': before['atkBeforeCombatEffects'],
                                'beforeHp': before['hpBeforeCombatEffects'], 'afterAtk': after['atkBeforeCombatEffects'],
                                'afterHp': after['hpBeforeCombatEffects'],
                                'deltaAtk': after['atkBeforeCombatEffects'] - before['atkBeforeCombatEffects'],
                                'deltaHp': after['hpBeforeCombatEffects'] - before['hpBeforeCombatEffects']}
    return output
