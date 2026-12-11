"""Single-device ownership protocol. All persistent mutations share social-state commit.

No I/O or player progression mutation here. Call dispatch under the server's
ownership writer barrier and social lock; save its working state atomically.
"""
import hashlib
import hmac
import re
import secrets
import threading
import time
from contextlib import contextmanager

PREFIX = '/v2/account-ownership/'
PUBLIC = frozenset({'transfer-request', 'transfer-redeem', 'recover', 'discard-pending', 'exchange-check'})
PRIVATE = frozenset({'status', 'kit-prepare', 'kit-confirm', 'transfer-create',
                     'transfer-approve', 'transfer-cancel'})
PREVIEWS = frozenset({'build-preview', 'fuse-preview'})
ROUTES = frozenset(PREFIX + name for name in PUBLIC | PRIVATE | PREVIEWS)
DENIED = 'Account recovery could not be completed. Check the details and retry.'
TTL = 600
MAX_HISTORY = 128
MAX_CANCELLED_TARGETS = 128  # Per verified owner/current credential generation.


class OwnershipError(PermissionError):
    def __init__(self, message=DENIED):
        super().__init__(message)


def digest(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def secret(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_-]{32,128}', value):
        raise OwnershipError()
    return value


def device(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_-]{32,128}', value):
        raise OwnershipError()
    return value


def registry(state):
    value = state.setdefault('accountOwnership', {
        'version': 1, 'sequence': 0, 'revokedInstalls': {}, 'transfers': {}, 'kits': {},
        'cancelledTargets': {}})
    if (not isinstance(value, dict) or value.get('version') != 1
            or type(value.get('sequence')) is not int or value['sequence'] < 0
            or any(not isinstance(value.get(key), dict)
                   for key in ('revokedInstalls', 'transfers', 'kits'))):
        raise OwnershipError('Account ownership state requires operator review.')
    # Existing valid ownership registries migrate without weakening revocation.
    cancelled = value.setdefault('cancelledTargets', {})
    if not isinstance(cancelled, dict):
        raise OwnershipError('Account ownership state requires operator review.')
    return value


def validate(state):
    """Forward-compatible fields, strict ownership references and security counters."""
    profiles = state.get('profiles', {})
    for profile_id, profile in profiles.items():
        if isinstance(profile, dict):
            generation(state, profile_id)
            if 'ownershipReceipt' in profile and not re.fullmatch(r'[0-9a-f]{32}', str(profile['ownershipReceipt'])):
                raise OwnershipError('Account ownership state requires operator review.')
    if 'accountOwnership' not in state:
        return
    root = registry(state)
    cancelled_counts = {}
    for key, row in root['cancelledTargets'].items():
        if (not re.fullmatch(r'[0-9a-f]{64}', str(key))
                or not isinstance(row, dict) or row.get('profile') not in profiles
                or type(row.get('generation')) is not int
                or row['generation'] != generation(state, row['profile'])
                or type(row.get('created')) is not int or row['created'] < 0
                or key in state.get('accountKeyIndex', {})):
            raise OwnershipError('Account ownership state requires operator review.')
        owner_generation = (row['profile'], row['generation'])
        cancelled_counts[owner_generation] = cancelled_counts.get(owner_generation, 0) + 1
        if cancelled_counts[owner_generation] > MAX_CANCELLED_TARGETS:
            raise OwnershipError('Account ownership state requires operator review.')
    for key, profile_id in root['revokedInstalls'].items():
        if not re.fullmatch(r'[0-9a-f]{64}', str(key)) or profile_id not in profiles:
            raise OwnershipError('Account ownership state requires operator review.')
        if key in state.get('accountKeyIndex', {}):
            raise OwnershipError('A revoked device is still indexed as active.')
    for collection in ('kits', 'transfers'):
        for key, row in root[collection].items():
            if (not re.fullmatch(r'[0-9a-f]{64}', str(key)) or not isinstance(row, dict)
                    or row.get('profile') not in profiles
                    or type(row.get('generation')) is not int or row['generation'] < 0
                    or type(row.get('created')) is not int or row['created'] < 0):
                raise OwnershipError('Account ownership state requires operator review.')
            for flag in ('active', 'approved', 'disabled', 'completed'):
                if flag in row and type(row[flag]) is not bool:
                    raise OwnershipError('Account ownership state requires operator review.')
            if 'expires' in row and (type(row['expires']) is not int or row['expires'] < 0):
                raise OwnershipError('Account ownership state requires operator review.')
            if 'target' in row and not re.fullmatch(r'[0-9a-f]{64}', str(row['target'])):
                raise OwnershipError('Account ownership state requires operator review.')
            if row.get('completed') and (not row.get('target')
                    or type(row.get('activatedGeneration')) is not int
                    or row['activatedGeneration'] != row['generation'] + 1
                    or not re.fullmatch(r'[0-9a-f]{32}', str(row.get('receipt', '')))):
                raise OwnershipError('Account ownership state requires operator review.')


def generation(state, profile_id):
    row = state.get('profiles', {}).get(profile_id, {})
    value = row.get('credentialGeneration', 0)
    if type(value) is not int or value < 0:
        raise OwnershipError()
    return value


def assert_generation(state, profile_id, expected):
    profile = state.get('profiles', {}).get(profile_id)
    if (not isinstance(profile, dict) or profile.get('withdrawn')
            or generation(state, profile_id) != expected):
        raise OwnershipError('This device was signed out. Open Account and recovery.')


def assert_install_not_revoked(state, key_hash):
    root = state.get('accountOwnership', {})
    if (key_hash in root.get('revokedInstalls', {})
            or key_hash in root.get('cancelledTargets', {})):
        raise OwnershipError('This device was signed out. Open Account and recovery.')


def authenticate_owner(state, profile_id, proof):
    profile = state.get('profiles', {}).get(profile_id)
    key_hash = digest(device(proof))
    assert_install_not_revoked(state, key_hash)
    if (not isinstance(profile, dict) or profile.get('withdrawn')
            or not hmac.compare_digest(str(profile.get('accountKeyHash') or ''), key_hash)
            or state.get('accountKeyIndex', {}).get(key_hash) != profile_id):
        raise OwnershipError()
    return profile


def _receipt(profile, row):
    return {'completed': True, 'receipt': row['receipt'],
            'friendCode': str(profile.get('frCode') or ''),
            'nickname': str(profile.get('nick') or ''), 'restartRequired': True}


def _activate(state, root, row, new_hash, now):
    # A successful local cancellation authorizes deleting this target secret.
    # It must permanently win over any request that arrives after that commit.
    if new_hash in root['cancelledTargets']:
        raise OwnershipError()
    profile_id = row['profile']
    profile = state['profiles'].get(profile_id)
    if row.get('completed'):
        if row.get('target') != new_hash:
            raise OwnershipError()
        assert_generation(state, profile_id, row['activatedGeneration'])
        if state['accountKeyIndex'].get(new_hash) != profile_id:
            raise OwnershipError()
        return _receipt(profile, row)
    assert_generation(state, profile_id, row['generation'])
    assert_install_not_revoked(state, new_hash)
    if new_hash in state['accountKeyIndex']:
        raise OwnershipError()  # No account merge, alias or cloned credential.
    if sum(1 for p in root['revokedInstalls'].values() if p == profile_id) >= MAX_HISTORY:
        raise OwnershipError('Device history is full. Contact the server operator.')
    old_hash = str(profile.get('accountKeyHash') or '')
    old_login = str(profile.get('loginKey') or '')
    if not old_hash or not old_login:
        raise OwnershipError()
    root['revokedInstalls'][old_hash] = profile_id
    state['accountKeyIndex'].pop(old_hash, None)
    for value, owner in list(state['loginKeyIndex'].items()):
        if owner == profile_id:
            state.setdefault('revokedLoginKeyHashes', {})[digest(value)] = {
                'profileId': profile_id, 'reason': 'device-replaced', 'time': int(now)}
            state['loginKeyIndex'].pop(value, None)
    profile['accountKeyHash'] = new_hash
    profile['credentialGeneration'] = generation(state, profile_id) + 1
    profile['loginKey'] = 'ss_' + secrets.token_urlsafe(32)
    state['accountKeyIndex'][new_hash] = profile_id
    state['loginKeyIndex'][profile['loginKey']] = profile_id
    row.update(completed=True, target=new_hash, completedAt=int(now),
               activatedGeneration=profile['credentialGeneration'], receipt=secrets.token_hex(16))
    profile['ownershipReceipt'] = row['receipt']
    # Other pending offers and recovery kits must not survive an ownership change.
    for collection in ('transfers', 'kits'):
        for other in root[collection].values():
            if other is not row and other.get('profile') == profile_id:
                other['disabled'] = True
    # Old-generation exchanges are permanently rejected by the generation gate.
    # Their cancellation records can now be retired without permitting replay.
    root['cancelledTargets'] = {key: value for key, value in root['cancelledTargets'].items()
                                if value['profile'] != profile_id}
    root['sequence'] += 1
    return _receipt(profile, row)


def dispatch(state, operation, body, profile_id='', now=None):
    now = time.time() if now is None else now
    if operation not in PUBLIC | PRIVATE or not isinstance(body, dict):
        raise OwnershipError()
    permitted = {'proof', 'token', 'target', 'requestId', 'kit', 'offer'}
    if any(key not in permitted for key in body) or any(not isinstance(v, str) for v in body.values()):
        raise OwnershipError()
    root = registry(state)
    profile = None
    if operation in PRIVATE:
        profile = authenticate_owner(state, profile_id, body.get('proof', ''))
    if operation in ('exchange-check', 'discard-pending'):
        if ('kit' in body) == ('token' in body):
            raise OwnershipError()
        collection = 'kits' if 'kit' in body else 'transfers'
        exchange_key = digest(secret(body.get('kit' if collection == 'kits' else 'token', '')))
        exchange = root[collection].get(exchange_key)
        if not exchange:
            raise OwnershipError()
        if operation == 'exchange-check':
            if (exchange.get('disabled') or exchange.get('completed')
                    or (collection == 'kits' and not exchange.get('active'))
                    or (collection == 'transfers' and exchange.get('expires', 0) <= now)):
                raise OwnershipError()
            assert_generation(state, exchange['profile'], exchange['generation'])
            return {'valid': True}
    if operation == 'discard-pending':
        target = digest(device(body.get('target', '')))
        owner = state.get('accountKeyIndex', {}).get(target)
        if owner:
            profile = state['profiles'][owner]
            if (owner != exchange['profile'] or profile.get('withdrawn')
                    or not profile.get('ownershipReceipt')):
                raise OwnershipError()
            return _receipt(profile, {'receipt': profile['ownershipReceipt']})
        if generation(state, exchange['profile']) != exchange['generation']:
            # This already-consumed generation cannot accept a delayed request.
            return {'discarded': True}
        if exchange.get('target') and exchange['target'] != target:
            # A different target permanently won this exchange's immutable bind.
            # The losing phone can discard its unused key without changing it.
            return {'discarded': True}
        if target in root['cancelledTargets']:
            if root['cancelledTargets'][target]['profile'] != exchange['profile']:
                raise OwnershipError()
            return {'discarded': True}
        if sum(1 for value in root['cancelledTargets'].values()
               if value['profile'] == exchange['profile']) >= MAX_CANCELLED_TARGETS:
            # Never forget a tombstone. On capacity failure the client keeps its
            # encrypted pending credential and cannot accidentally orphan it.
            raise OwnershipError('Pending cancellation is unavailable. Keep this installation and contact the server operator.')
        root['cancelledTargets'][target] = {'profile': exchange['profile'],
                                           'generation': exchange['generation'], 'created': int(now)}
        for row in root['transfers'].values():
            if row.get('target') == target and not row.get('completed') and not row.get('disabled'):
                row['disabled'] = True
        root['sequence'] += 1
        return {'discarded': True}
    if operation == 'status':
        offers = [dict(offer=key, expires=row['expires'], requestId=row.get('requestId', ''),
                       phrase=row.get('phrase', ''), approved=bool(row.get('approved')))
                  for key, row in root['transfers'].items()
                  if row.get('profile') == profile_id and not row.get('disabled')
                  and not row.get('completed') and row.get('expires', 0) > now
                  and row.get('generation') == generation(state, profile_id)]
        ready = any(row.get('profile') == profile_id and row.get('active')
                    and not row.get('disabled') and not row.get('completed')
                    and row.get('generation') == generation(state, profile_id)
                    for row in root['kits'].values())
        return {'friendCode': str(profile.get('frCode') or ''),
                'nickname': str(profile.get('nick') or ''), 'recoveryKitSaved': ready,
                'offers': offers, 'singleDevice': True}
    if operation in ('kit-prepare', 'transfer-create'):
        collection = 'kits' if operation == 'kit-prepare' else 'transfers'
        value = secret(body.get('kit' if collection == 'kits' else 'token', ''))
        key = digest(value)
        existing = root[collection].get(key)
        if existing:
            if (existing.get('profile') != profile_id or existing.get('disabled')
                    or existing.get('generation') != generation(state, profile_id)):
                raise OwnershipError()
            return {'prepared': True, 'offer': key, 'expires': existing.get('expires', 0)}
        owned = [k for k, row in root[collection].items() if row.get('profile') == profile_id]
        if len(owned) >= MAX_HISTORY:
            # Used/expired proofs remain denied after pruning; completed receipt replay
            # is retained for the newest active generation.
            removable = [k for k in owned if root[collection][k].get('disabled')
                         or root[collection][k].get('expires', now + 1) <= now]
            if not removable:
                raise OwnershipError('Recovery history is full. Contact the server operator.')
            del root[collection][removable[0]]
        root[collection][key] = {'profile': profile_id, 'generation': generation(state, profile_id),
                                 'created': int(now), 'expires': int(now) + TTL,
                                 'active': False, 'completed': False}
        return {'prepared': True, 'offer': key, 'expires': int(now) + TTL}
    if operation == 'kit-confirm':
        key = digest(secret(body.get('kit', '')))
        row = root['kits'].get(key, {})
        if (row.get('profile') != profile_id or row.get('disabled') or row.get('completed')
                or row.get('generation') != generation(state, profile_id)
                or (not row.get('active') and row.get('expires', 0) <= now)):
            raise OwnershipError()
        if not row.get('active'):
            for other in root['kits'].values():
                if other is not row and other.get('profile') == profile_id:
                    other['disabled'] = True
            row['active'] = True
            row.pop('expires', None)  # Offline recovery kit has a separate lifetime.
            root['sequence'] += 1
        return {'recoveryKitSaved': True}
    if operation in ('transfer-approve', 'transfer-cancel'):
        row = root['transfers'].get(body.get('offer', ''), {})
        if (row.get('profile') != profile_id or row.get('disabled') or row.get('completed')
                or row.get('expires', 0) <= now
                or row.get('generation') != generation(state, profile_id)):
            raise OwnershipError()
        if operation == 'transfer-cancel':
            row['disabled'] = True
            root['sequence'] += 1
            return {'cancelled': True}
        if not row.get('requestId') or not hmac.compare_digest(row['requestId'], body.get('requestId', '')):
            raise OwnershipError()
        if not row.get('approved'):
            row['approved'] = True
            root['sequence'] += 1
        return {'approved': True}
    key = digest(secret(body.get('kit' if operation == 'recover' else 'token', '')))
    collection = 'kits' if operation == 'recover' else 'transfers'
    row = root[collection].get(key, {})
    target = digest(device(body.get('target', '')))
    if not row or row.get('disabled'):
        raise OwnershipError()
    if row.get('completed'):
        return _activate(state, root, row, target, now)
    assert_generation(state, row['profile'], row['generation'])
    if operation == 'recover':
        if not row.get('active'):
            raise OwnershipError()
        return _activate(state, root, row, target, now)
    if row.get('expires', 0) <= now:
        raise OwnershipError()
    if operation == 'transfer-request':
        assert_install_not_revoked(state, target)
        if target in state['accountKeyIndex'] or (row.get('target') and row['target'] != target):
            raise OwnershipError()
        row.setdefault('target', target)
        row.setdefault('requestId', secrets.token_hex(16))
        row.setdefault('phrase', '-'.join(secrets.choice(('amber', 'birch', 'cloud', 'dawn',
                              'elm', 'fern', 'gold', 'hill', 'iris', 'jade', 'kite', 'lake',
                              'moon', 'north', 'oak', 'pine')) for _ in range(6)))
        return {'waitingForApproval': not bool(row.get('approved')), 'phrase': row['phrase']}
    if not row.get('approved') or row.get('target') != target:
        raise OwnershipError()
    return _activate(state, root, row, target, now)


class RequestBarrier:
    """Parallel gameplay readers, exclusive ownership commits; reentrant reads."""
    def __init__(self):
        self.condition = threading.Condition()
        self.readers = 0
        self.writer = False
        self.waiting = 0
        self.local = threading.local()

    @contextmanager
    def read(self):
        depth = getattr(self.local, 'depth', 0)
        if not depth:
            with self.condition:
                while self.writer or self.waiting:
                    self.condition.wait()
                self.readers += 1
        self.local.depth = depth + 1
        try:
            yield
        finally:
            self.local.depth -= 1
            if not depth:
                with self.condition:
                    self.readers -= 1
                    self.condition.notify_all()

    @contextmanager
    def write(self):
        if getattr(self.local, 'depth', 0):
            raise RuntimeError('Ownership lock upgrade refused')
        with self.condition:
            self.waiting += 1
            try:
                while self.writer or self.readers:
                    self.condition.wait()
                self.writer = True
            finally:
                self.waiting -= 1
        try:
            yield
        finally:
            with self.condition:
                self.writer = False
                self.condition.notify_all()


class RateLimiter:
    def __init__(self):
        self.lock = threading.Lock()
        self.windows = {}

    def admit(self, peer, now=None):
        now = time.monotonic() if now is None else now
        with self.lock:
            self.windows = {key: row for key, row in self.windows.items() if now - row[0] < 60}
            key = digest(str(peer))
            if key not in self.windows and len(self.windows) >= 4096:
                raise OwnershipError('Account recovery is busy. Please retry in a minute.')
            for name, maximum in (('global', 240), (key, 60)):
                row = self.windows.setdefault(name, [now, 0])
                if row[1] >= maximum or len(self.windows) > 4096:
                    raise OwnershipError('Account recovery is busy. Please retry in a minute.')
            self.windows['global'][1] += 1
            self.windows[key][1] += 1


def restore_preflight(state, trusted_minimum):
    """Compare restored state with an independently retained security watermark."""
    actual = registry(state)['sequence']
    if type(trusted_minimum) is not int or trusted_minimum < 0 or actual < trusted_minimum:
        raise OwnershipError('Ownership backup is older than the security watermark. Restore a current backup.')
    return {'ok': True, 'securitySequence': actual}
