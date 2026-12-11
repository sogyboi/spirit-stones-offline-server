"""Fail closed on pending Guild/profile commits without taking Guild locks."""
from contextlib import contextmanager
import json
import os
import threading

_local = threading.local()


@contextmanager
def committing():
    before = getattr(_local, 'committing', False)
    _local.committing = True
    try:
        yield
    finally:
        _local.committing = before


def pending(path, profile_id):
    if getattr(_local, 'committing', False):
        return False
    try:
        with open(path, 'r', encoding='utf-8') as handle:
            state = json.load(handle)
    except FileNotFoundError:
        # A missing primary with a durable backup is not a fresh authority.
        # The guarded caller must let SafeJsonStore recover it under Guild's
        # lock before an ordinary progression write can proceed.
        if os.path.exists(str(path) + '.bak'):
            return True
        # Failed recovery quarantines both active copies. Keep recognizing
        # that initialized authority on later requests and process restarts.
        directory = os.path.dirname(os.path.abspath(path))
        name = os.path.basename(path)
        try:
            return any(row.startswith((name + '.corrupt.', name + '.bak.corrupt.'))
                       for row in os.listdir(directory))
        except FileNotFoundError:
            return False
        except OSError:
            return True
    except (OSError, ValueError):
        # The profile guard must release its stripe, then let SafeJsonStore
        # validate/recover the backup under Guild -> exclusive progression.
        return True
    if not isinstance(state, dict):
        return True
    rows = state.get('pendingTransactions', {})
    if not isinstance(rows, dict):
        return True
    return any(isinstance(row, dict) and str(row.get('profileId') or 'main') == str(profile_id)
               for row in rows.values())


def require_settled(path, profile_id):
    if pending(path, profile_id):
        raise ValueError('Pending Guild transaction requires recovery before account changes')
