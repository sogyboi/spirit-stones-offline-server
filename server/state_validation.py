"""Versioned persistence contracts. Unknown fields survive forward-compatible reads.

Version zero is the legacy unversioned layout. Its canonical decimal strings
are accepted for counters and migrated without changing their value. Invalid
balances, inventory containers and replay receipts are never silently reset.
"""
import copy
import hashlib
import json
import re
import account_ownership

VERSION_KEY = 'persistenceSchemaVersion'
CURRENT_VERSION = 1
MONEY = ('gold', 'money', 'gem', 'cash', 'friendPoint', 'battleCoin',
         'battleWine', 'hellCoin', 'heart', 'devilTicket')


def require(condition, field):
    if not condition:
        # Field paths only, never account values or credentials.
        raise ValueError('Invalid saved-state field: ' + field)


def integer(value, field, legacy=False, minimum=0):
    if legacy and isinstance(value, str) and re.fullmatch(r'0|[1-9][0-9]{0,18}', value):
        value = int(value)
    require(type(value) is int and minimum <= value <= 9223372036854775807, field)
    return value


def root(value):
    require(isinstance(value, dict), 'root')
    version = value.get(VERSION_KEY, 0)
    require(type(version) is int and 0 <= version <= CURRENT_VERSION, VERSION_KEY)
    return version == 0


def containers(value, names, kind, prefix=''):
    for name in names:
        if name in value:
            require(isinstance(value[name], kind), prefix + name)


def legacy_item_collision_is_unreferenced(inventory, key):
    rows = [row for row in inventory.get('items', []) if isinstance(row, dict)
            and str(row.get('key', row.get('itemKey', ''))) == key]
    if any(row.get('cardKey') for row in rows):
        return False
    def references(value):
        if isinstance(value, dict):
            if any(str(value.get(field, '')) == key for field in ('itemKey', 'key')):
                return True
            return any(references(v) for v in value.values())
        return isinstance(value, list) and any(references(v) for v in value)
    return not references(inventory.get('cards', []))


def validate_progress(value):
    legacy = root(value)
    if not legacy:
        require(all(k in value for k in ('account', 'inventory', 'requestLedger', 'requestLedgerHighWater')), 'required progress fields')
    containers(value, ('account', 'inventory', 'parties', 'quest', 'economy', 'mail',
                       'collection', 'missions', 'modes', 'equipment', 'clientState', 'tutorial'), dict)
    account = value.get('account', {})
    for name in MONEY:
        if name in account:
            integer(account[name], 'account.' + name, legacy)
    inv = value.get('inventory', {})
    containers(inv, ('cards', 'items', 'stones', 'removedCardKeys'), list, 'inventory.')
    for group in ('cards', 'items', 'stones'):
        keys = set()
        for row in inv.get(group, []):
            require(isinstance(row, dict), 'inventory.' + group + '[]')
            key = row.get('key', row.get('cardKey' if group == 'cards' else 'itemKey'))
            if key is not None:
                require(isinstance(key, (str, int)) and not isinstance(key, bool), 'inventory.' + group + '.key')
                key = str(key)
                require(bool(key), 'inventory.' + group + '.key')
                require(key not in keys or (legacy and group == 'items'
                        and legacy_item_collision_is_unreferenced(inv, key)),
                        'inventory.' + group + '.duplicateKey')
                keys.add(key)
            for field in ('count', 'num', 'amount', 'exp', 'fusionExp'):
                if field in row:
                    integer(row[field], 'inventory.' + group + '.' + field, legacy)
    mail = value.get('mail', {})
    containers(mail, ('claimedGiftIds', 'pendingGifts'), list, 'mail.')
    for row in mail.get('pendingGifts', []):
        require(isinstance(row, dict), 'mail.pendingGifts[]')
    quest = value.get('quest', {})
    containers(quest, ('activeAttempt', 'lastClearAttempt', 'stageClearCounts'), dict, 'quest.')
    containers(quest, ('clearedStageIds', 'firstClearReplayKeys'), list, 'quest.')
    containers(value, ('requestLedger',), list)
    seqs = set()
    highest = 0
    for row in value.get('requestLedger', []):
        require(isinstance(row, dict), 'requestLedger[]')
        seq = integer(row.get('reqseq'), 'requestLedger.reqseq', legacy, minimum=1)
        require(seq not in seqs, 'requestLedger.duplicateSequence')
        seqs.add(seq)
        highest = max(highest, seq)
        require(isinstance(row.get('endpoint'), str) and bool(row['endpoint']), 'requestLedger.endpoint')
        require(isinstance(row.get('requestHash'), str) and bool(re.fullmatch('[a-f0-9]{64}', row['requestHash'])), 'requestLedger.requestHash')
        require('response' in row and isinstance(row['response'], (dict, list)), 'requestLedger.response')
    if 'requestLedgerHighWater' in value:
        high = integer(value['requestLedgerHighWater'], 'requestLedgerHighWater', legacy)
        require(legacy or high >= highest, 'requestLedgerHighWater.regression')
    return True


def validate_social(value):
    root(value)
    containers(value, ('profiles', 'accountKeyIndex', 'loginKeyIndex', 'frCodeIndex',
                       'friends', 'incoming', 'outgoing', 'tombstones',
                       'revokedLoginKeyHashes', 'withdrawnAccountKeyHashes'), dict)
    profiles = value.get('profiles', {})
    identities = {}
    for key, profile in profiles.items():
        require(isinstance(profile, dict), 'profiles[]')
        if 'profileId' in profile:
            require(profile['profileId'] == key, 'profiles.profileId')
        for field in ('loginKey', 'accountKeyHash', 'frCode'):
            if field in profile:
                require(isinstance(profile[field], str), 'profiles.' + field)
                raw = profile[field]
                if raw and not profile.get('withdrawn', False):
                    require((field, raw) not in identities, 'profiles.duplicateIdentity')
                    identities[(field, raw)] = key
    for index in ('accountKeyIndex', 'loginKeyIndex', 'frCodeIndex'):
        for profile_id in value.get(index, {}).values():
            require(isinstance(profile_id, str) and profile_id in profiles, index + '.profileId')
    account_ownership.validate(value)
    for field in ('friends', 'incoming', 'outgoing'):
        for ids in value.get(field, {}).values():
            require(isinstance(ids, list) and all(isinstance(x, str) for x in ids), field + '[]')
    return True


def validate_guild(value):
    legacy = root(value)
    containers(value, ('guilds', 'memberships', 'pendingRequests', 'pendingTransactions'), dict)
    for guild in value.get('guilds', {}).values():
        require(isinstance(guild, dict), 'guilds[]')
        containers(guild, ('members', 'guildmon'), dict, 'guilds.')
        containers(guild, ('applicants', 'invitations'), list, 'guilds.')
        for field in ('guildGold', 'gp'):
            if field in guild:
                integer(guild[field], 'guilds.' + field, legacy)
        for member in guild.get('members', {}).values():
            require(isinstance(member, dict), 'guilds.members[]')
    return True


def migrate(value, kind):
    validator = {'progress': validate_progress, 'social': validate_social, 'guild': validate_guild}[kind]
    validator(value)
    if value.get(VERSION_KEY, 0) == CURRENT_VERSION:
        return value
    result = copy.deepcopy(value)
    if kind == 'progress':
        inventory = result.get('inventory', {})
        reserved = {str(row.get('key', row.get('itemKey', ''))) for row in inventory.get('items', [])}
        seen = set()
        repaired = False
        for row in inventory.get('items', []):
            key = str(row.get('key', row.get('itemKey', '')))
            if key and key in seen:
                # Validation already proved no card refers to this ambiguous
                # old key. Preserve every item, its stats and its quantity.
                suffix = hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()[:12]
                index = 1
                replacement = key[:64] + '-m1-' + suffix
                while replacement in reserved:
                    index += 1
                    replacement = key[:64] + '-m1-' + suffix + '-' + str(index)
                row['key'] = row['itemKey'] = replacement
                reserved.add(replacement)
                repaired = True
            seen.add(key)
        if repaired:
            result['persistenceMigrations'] = ['v1:unique_unreferenced_item_keys']
        account = result.get('account', {})
        for field in MONEY:
            if field in account:
                account[field] = integer(account[field], 'account.' + field, True)
        for group in ('cards', 'items', 'stones'):
            for row in result.get('inventory', {}).get(group, []):
                for field in ('count', 'num', 'amount', 'exp', 'fusionExp'):
                    if field in row:
                        row[field] = integer(row[field], 'inventory.' + field, True)
        for row in result.get('requestLedger', []):
            row['reqseq'] = integer(row['reqseq'], 'requestLedger.reqseq', True, 1)
    # The existing normalizer fills missing legacy fields before stamping v1.
    return result


def stamp(value, kind):
    value[VERSION_KEY] = CURRENT_VERSION
    {'progress': validate_progress, 'social': validate_social, 'guild': validate_guild}[kind](value)
    return value
