"""Bounded process aggregates; no route, account, device or request content."""
import threading

MARKERS = frozenset({'ADMISSION_REJECTED', 'REQUEST_TRANSPORT_REJECTED',
    'REQSEQ_REPLAY', 'REQSEQ_CONFLICT', 'QUEST_STAMINA_REJECT',
    'REQUEST_VALIDATION', 'REQUEST_EXCEPTION', 'ROUTE_FALLBACK', 'ROUTE_UNSUPPORTED'})
FAMILIES = frozenset({'quest', 'raid', 'worldboss', 'guild', 'battle', 'account',
    'social', 'gift', 'board', 'event', 'emblem', 'stone', 'fusion', 'ranking',
    'stamina', 'card', 'party', 'medal', 'hellgate', 'devil', 'resource',
    'transport', 'network', 'quest_legacy', 'battle_legacy', 'other'})
TYPES = frozenset({'ValueError', 'KeyError', 'IndexError', 'RuntimeError',
    'TypeError', 'PermissionError', 'OSError', 'TimeoutError', 'ConnectionResetError',
    'conflict', 'replay', 'insufficient_stamina', 'rate_limit', 'capacity', 'other'})


class RouteObservations:
    def __init__(self, enabled=True, limit=100):
        self.enabled = bool(enabled)
        self.limit = min(100, max(1, int(limit)))
        self._lock = threading.Lock()
        self._counts = {}
        self._truncated = False

    def note(self, marker, family='', error_type=''):
        if not self.enabled or marker not in MARKERS:
            return
        key = (marker, family if family in FAMILIES else 'other',
               error_type if error_type in TYPES else 'other')
        with self._lock:
            if key not in self._counts and len(self._counts) >= self.limit:
                self._truncated = True
                return
            self._counts[key] = min(1_000_000_000, self._counts.get(key, 0) + 1)

    def snapshot(self):
        with self._lock:
            return {'enabled': self.enabled, 'eventRowsTruncated': self._truncated,
                    'events': [{'marker': key[0], 'family': key[1], 'type': key[2], 'count': count}
                               for key, count in sorted(self._counts.items())]}
