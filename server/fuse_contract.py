"""Native four-card Fuse response validation, before committing inventory changes.

The original FuseModel treats optional c1..c4 as integers, while its default
callback removes card1..card4 as instance-key strings. Those are different
fields. Never place instance keys in the optional integer fields.
"""
from collections import Counter


def validate_result(payload, recipe, source_keys, master_ids, expected_catalog=None):
    if not isinstance(payload, dict):
        raise ValueError('Fuse result must be an object')
    result = payload.get('result_card')
    if not isinstance(result, dict):
        raise ValueError('Fuse result is missing its card model')
    card_id = result.get('cardId')
    if type(card_id) is not int or card_id not in master_ids or card_id != recipe['result']:
        raise ValueError('Fuse result card is not in the selected recipe')
    result_key = result.get('cardKey', result.get('key'))
    if not isinstance(result_key, str) or not result_key or result_key in source_keys:
        raise ValueError('Fuse result needs a new owned card key')
    if len(source_keys) != 4 or len(set(source_keys)) != 4:
        raise ValueError('Fuse needs four distinct owned cards')
    returned = [payload.get('card%d' % i) for i in range(1, 5)]
    if any(not isinstance(key, str) or not key for key in returned) or Counter(returned) != Counter(source_keys):
        raise ValueError('Fuse consumed-card response is incomplete')
    for i in range(1, 5):
        field = 'c%d' % i
        if field in payload and type(payload[field]) is not int:
            raise ValueError('Fuse optional native integer field has the wrong type')
    if type(payload.get('key')) is not int or payload['key'] != recipe['key']:
        raise ValueError('Fuse result recipe key is inconsistent')
    for field in ('money', 'gold'):
        if type(payload.get(field)) is not int or payload[field] < 0:
            raise ValueError('Fuse result balance is invalid')
    if payload['money'] != payload['gold']:
        raise ValueError('Fuse result balances disagree')
    if not isinstance(payload.get('userInfo'), dict):
        raise ValueError('Fuse result account snapshot is missing')
    if payload['userInfo'].get('gold') != payload['gold']:
        raise ValueError('Fuse result account balance disagrees')
    catalog = payload.get('info')
    if not isinstance(catalog, list) or not catalog:
        raise ValueError('Fuse result catalog is missing')
    if expected_catalog is not None and catalog != expected_catalog:
        raise ValueError('Fuse result must preserve the complete catalog')
    for row in catalog:
        if not isinstance(row, dict):
            raise ValueError('Fuse catalog row must be an object')
        if any(type(row.get(field)) is not int or row[field] not in master_ids
               for field in ('c1', 'c2', 'c3', 'c4', 'result')):
            raise ValueError('Fuse catalog contains an invalid native card reference')
    return payload
