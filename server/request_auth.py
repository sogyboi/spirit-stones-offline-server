"""Canonical routing and production account authorization; no state or I/O."""
import re
import account_ownership
from urllib.parse import urlsplit

IDENTITY_ENDPOINTS = frozenset({'account_add', 'account_login'})
BOOTSTRAP_PATHS = frozenset({
    '/tmxhswmm11/tmxhsaccount/account_getaddr',
    '/get_versiondocu', '/getfilesize',
    '/tmxhswmm11/tmxhsresource/get_versiondocu',
    '/tmxhswmm11/tmxhsresource/getfilesize',
    '/tmxhswmm11/tmxhssecure/gorxkawl',
})
ADMIN_ENDPOINTS = frozenset({
    'debug_build', 'debug_campaign', 'debug_control_state', 'debug_observability',
})


def canonical_path(target):
    """A query can carry parameters, never select an endpoint or auth policy."""
    if not isinstance(target, str) or not target.startswith('/'):
        raise PermissionError('Invalid request path')
    parsed = urlsplit(target)
    path = parsed.path.lower().rstrip('/') or '/'
    invalid_segments = path != '/' and any(
        part in ('.', '..', '') for part in path.split('/')[1:])
    if (parsed.scheme or parsed.netloc or parsed.fragment or '%' in path
            or not re.fullmatch(r'/[a-z0-9_./-]*', path) or invalid_segments):
        raise PermissionError('Invalid request path')
    return path


def endpoint(path):
    return canonical_path(path).rsplit('/', 1)[-1]


def independent_route(path):
    """Routes whose own handler enforces capability/intake rules, or bootstrap."""
    path = canonical_path(path)
    return (path == '/healthz' or path in BOOTSTRAP_PATHS
            or path in account_ownership.ROUTES
            or path.startswith('/operator/v1/')
            or path == '/v2/client-diagnostics/crash'
            or endpoint(path) in ADMIN_ENDPOINTS)


def require_authenticated(path, authenticated, strict):
    if strict and not independent_route(path) and not authenticated:
        raise PermissionError('Login required')


def credential(params, name):
    values = params.get(name.lower(), [])
    if len(values) > 1:
        raise PermissionError('Ambiguous login identity')
    return str(values[0]) if values else ''
