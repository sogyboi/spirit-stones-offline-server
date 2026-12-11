"""Bounded process-lifetime request timings; no bodies or player identities."""
from collections import deque
import threading
import time


class RequestMetrics:
    def __init__(self):
        self._lock = threading.Lock()
        self._routes = {}
        self._last_health_log = 0.0
        self._health_since_log = 0

    def record(self, route, outcome, duration_ms, response_bytes, trace_id='', phases=None):
        route = '/operator/v1' if route.startswith('/operator/v1/') else route
        with self._lock:
            if route not in self._routes and len(self._routes) >= 128:
                route = '/other'
            row = self._routes.setdefault(route, {'count': 0, 'errors': 0, 'totalMs': 0.0,
                                                  'maxMs': 0.0, 'bytes': 0, 'recentMs': deque(maxlen=128)})
            row['count'] += 1
            row['errors'] += int(outcome != 'sent')
            row['totalMs'] += duration_ms
            row['maxMs'] = max(row['maxMs'], duration_ms)
            row['bytes'] += response_bytes
            row['recentMs'].append(duration_ms)
            if route == '/healthz' and outcome == 'sent':
                self._health_since_log += 1
                now = time.monotonic()
                if now - self._last_health_log < 60:
                    return None
                self._last_health_log = now
                count = self._health_since_log
                self._health_since_log = 0
                return 'HEALTH_SUMMARY successfulSinceLast=%d durationMs=%.2f' % (count, duration_ms)
        phase_text = ' '.join('%sMs=%.2f' % (key, value) for key, value in sorted((phases or {}).items()))
        return ('REQUEST_TIMING route=%s outcome=%s durationMs=%.2f responseBytes=%d trace=%s %s'
                % (route, outcome, duration_ms, response_bytes, trace_id, phase_text)).rstrip()

    def snapshot(self):
        with self._lock:
            rows = []
            for route, row in self._routes.items():
                recent = sorted(row['recentMs'])
                rows.append({'operation': route.rsplit('/', 1)[-1] or 'unknown', 'count': row['count'], 'errors': row['errors'],
                             'meanMs': round(row['totalMs'] / row['count'], 2),
                             'maxMs': round(row['maxMs'], 2), 'responseBytes': row['bytes'],
                             'recentP95Ms': round(recent[min(len(recent)-1, int(len(recent) * .95))], 2)})
            return {'scope': 'current process; p95 from last 128 requests per route',
                    'rows': sorted(rows, key=lambda r: r['operation']), 'routeLimit': 129}
