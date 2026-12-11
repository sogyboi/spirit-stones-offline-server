"""Crash-resilient JSON state storage.

This module is intentionally independent from ``server.py`` so callers can
adopt it one state file at a time.  It provides:

* application-supplied validation before a value is accepted;
* a validated ``.bak`` last-known-good copy;
* file fsync, same-directory atomic replacement, and parent-directory sync;
* quarantine of malformed or schema-invalid files; and
* fail-closed reads/writes when an initialized store has no valid copy.

The parent-directory fsync is best effort by default on platforms (notably
Windows and some Android filesystems) which reject directory handles.  A
production runtime can set ``SPIRIT_STONES_REQUIRE_PARENT_FSYNC=1`` (or pass
``require_parent_fsync=True``) to fail closed unless every published rename is
followed by a successful parent-directory fsync.
"""

from __future__ import absolute_import

import datetime
import json
import os
import threading
import uuid


class SafeJsonStoreError(RuntimeError):
    """Base class for safe-store failures."""


class StateValidationError(SafeJsonStoreError):
    """A JSON value did not pass serialization or application validation."""


class StateUnavailableError(SafeJsonStoreError):
    """An initialized store has no valid primary or backup copy."""


class StateMissingError(StateUnavailableError):
    """A store has never been initialized."""


class StateIOError(SafeJsonStoreError):
    """The store could not safely inspect or mutate its files."""


_LOCKS_GUARD = threading.Lock()
_LOCKS = {}
_REQUIRE_PARENT_FSYNC_ENV = "SPIRIT_STONES_REQUIRE_PARENT_FSYNC"


def _path_lock(path):
    key = os.path.normcase(os.path.abspath(path))
    with _LOCKS_GUARD:
        lock = _LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _LOCKS[key] = lock
        return lock


def _utc_stamp():
    return datetime.datetime.utcnow().strftime("%Y%m%dT%H%M%S%fZ")


def _required_parent_fsync_from_environment():
    raw = str(os.environ.get(_REQUIRE_PARENT_FSYNC_ENV) or "").strip()
    if raw in ("", "0"):
        return False
    if raw == "1":
        return True
    raise ValueError("%s must be 0 or 1" % _REQUIRE_PARENT_FSYNC_ENV)


class SafeJsonStore(object):
    """Own one primary JSON file and its last-known-good backup.

    ``validator`` receives the decoded value.  It may return ``False`` to
    reject it, or raise an exception with a useful schema error.  ``None`` and
    all other return values accept the value.

    ``phase_hook`` is an optional test/observability callback accepting
    ``(phase_name, primary_path)``.  Production callers should normally omit
    it.  The focused smoke uses it to model abrupt power loss after each
    durability boundary.
    """

    def __init__(self, path, validator=None, backup_path=None,
                 quarantine_dir=None, phase_hook=None,
                 require_parent_fsync=None):
        self.path = os.path.abspath(os.fspath(path))
        self.backup_path = os.path.abspath(
            os.fspath(backup_path) if backup_path is not None else self.path + ".bak"
        )
        self.quarantine_dir = os.path.abspath(
            os.fspath(quarantine_dir) if quarantine_dir is not None
            else os.path.dirname(self.path)
        )
        self.validator = validator
        self.phase_hook = phase_hook
        if require_parent_fsync is None:
            require_parent_fsync = _required_parent_fsync_from_environment()
        elif not isinstance(require_parent_fsync, bool):
            raise ValueError("require_parent_fsync must be a bool or None")
        self.require_parent_fsync = require_parent_fsync
        self._lock = _path_lock(self.path)

        if self.path == self.backup_path:
            raise ValueError("primary and backup paths must be different")

    def _phase(self, name):
        if self.phase_hook is not None:
            self.phase_hook(name, self.path)

    def _validate(self, value, source):
        if self.validator is None:
            return
        try:
            accepted = self.validator(value)
        except Exception as exc:
            raise StateValidationError(
                "%s failed validation: %s" % (source, exc)
            ) from exc
        if accepted is False:
            raise StateValidationError("%s failed validation" % source)

    def _encode(self, value):
        self._validate(value, "value")
        try:
            text = json.dumps(
                value,
                ensure_ascii=False,
                allow_nan=False,
                indent=2,
                sort_keys=True,
            ) + "\n"
            return text.encode("utf-8")
        except (TypeError, ValueError, UnicodeError) as exc:
            raise StateValidationError("value is not safe JSON: %s" % exc) from exc

    def _decode(self, raw, source):
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeError, ValueError) as exc:
            raise StateValidationError(
                "%s is not valid UTF-8 JSON: %s" % (source, exc)
            ) from exc
        self._validate(value, source)
        return value

    def _inspect(self, path):
        """Return ``(status, value, raw, error)`` for one candidate."""
        try:
            with open(path, "rb") as handle:
                raw = handle.read()
        except FileNotFoundError:
            return "missing", None, None, None
        except OSError as exc:
            raise StateIOError("cannot read %s: %s" % (path, exc)) from exc

        try:
            value = self._decode(raw, path)
        except StateValidationError as exc:
            return "invalid", None, raw, exc
        return "valid", value, raw, None

    def _sync_parent(self, path):
        """Request directory durability where the host filesystem permits it."""
        parent = os.path.dirname(os.path.abspath(path)) or os.curdir
        descriptor = None
        try:
            descriptor = os.open(parent, os.O_RDONLY)
            os.fsync(descriptor)
            return True
        except OSError:
            # Windows, Android, and a few mounted filesystems reject directory
            # fsync.  Atomic replacement and file fsync still protect against
            # partial JSON; POSIX deployments receive the full guarantee.
            return False
        finally:
            if descriptor is not None:
                os.close(descriptor)

    def _write_temp(self, destination, raw, phase):
        parent = os.path.dirname(os.path.abspath(destination)) or os.curdir
        os.makedirs(parent, exist_ok=True)
        temp_path = os.path.join(
            parent,
            ".%s.%s.tmp" % (os.path.basename(destination), uuid.uuid4().hex),
        )
        try:
            with open(temp_path, "xb") as handle:
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
        except Exception:
            try:
                os.unlink(temp_path)
            except OSError:
                pass
            raise
        self._phase(phase)
        return temp_path

    def _replace_temp(self, temp_path, destination, replace_phase, sync_phase):
        os.replace(temp_path, destination)
        self._phase(replace_phase)
        if sync_phase.endswith("_synced"):
            sync_event = sync_phase[:-len("_synced")] + "_sync"
        else:
            sync_event = sync_phase + "_sync"
        self._phase(sync_event + "_attempted")
        try:
            parent_synced = bool(self._sync_parent(destination))
        except Exception as exc:
            self._phase(sync_event + "_failed")
            if self.require_parent_fsync:
                raise StateIOError(
                    "required parent-directory fsync failed for %s: %s" % (
                        destination, exc)
                ) from exc
            # Preserve the former best-effort behavior for local development,
            # but do not emit a success phase for an unverified sync.
            return False
        if parent_synced:
            self._phase(sync_event + "_succeeded")
            # Compatibility phase: older power-loss smokes use this boundary.
            # It now fires only when the directory sync genuinely succeeded.
            self._phase(sync_phase)
            return True
        self._phase(sync_event + "_failed")
        if self.require_parent_fsync:
            raise StateIOError(
                "required parent-directory fsync was not supported for %s" % (
                    destination,
                )
            )
        return False

    def _quarantine(self, path):
        if not os.path.exists(path):
            return None
        os.makedirs(self.quarantine_dir, exist_ok=True)
        name = "%s.corrupt.%s.%s" % (
            os.path.basename(path), _utc_stamp(), uuid.uuid4().hex,
        )
        destination = os.path.join(self.quarantine_dir, name)
        try:
            os.replace(path, destination)
            self._sync_parent(path)
        except OSError as exc:
            raise StateIOError(
                "cannot quarantine invalid state %s: %s" % (path, exc)
            ) from exc
        self._phase("quarantined")
        return destination

    def _has_quarantine_evidence(self):
        """Return whether this store has evidence of an earlier bad generation.

        Quarantine moves invalid inputs out of the active paths.  Without this
        check, the next process could mistake those empty paths for a virgin
        store and silently initialize a fresh account.  Evidence therefore
        remains a durable fail-closed marker until an operator explicitly
        restores state or removes the quarantined files.
        """
        try:
            names = os.listdir(self.quarantine_dir)
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise StateIOError(
                "cannot inspect quarantine directory %s: %s" % (
                    self.quarantine_dir, exc
                )
            ) from exc
        prefixes = (
            os.path.basename(self.path) + ".corrupt.",
            os.path.basename(self.backup_path) + ".corrupt.",
        )
        return any(name.startswith(prefixes) for name in names)

    def load(self):
        """Load validated state, recovering the primary from backup if needed.

        No default is accepted deliberately.  If neither copy can be trusted,
        an exception is raised and invalid files are retained in quarantine.
        """
        with self._lock:
            primary_status, primary_value, _, primary_error = self._inspect(self.path)
            if primary_status == "valid":
                return primary_value
            if primary_status == "invalid":
                self._quarantine(self.path)

            backup_status, backup_value, backup_raw, backup_error = self._inspect(
                self.backup_path
            )
            if backup_status == "valid":
                temp_path = None
                try:
                    temp_path = self._write_temp(
                        self.path, backup_raw, "recovery_temp_fsynced"
                    )
                    self._replace_temp(
                        temp_path,
                        self.path,
                        "recovery_primary_replaced",
                        "recovery_parent_synced",
                    )
                    temp_path = None
                except Exception as exc:
                    if temp_path is not None:
                        try:
                            os.unlink(temp_path)
                        except OSError:
                            pass
                    if isinstance(exc, SafeJsonStoreError):
                        raise
                    raise StateIOError("cannot recover primary state: %s" % exc) from exc
                return backup_value

            if backup_status == "invalid":
                self._quarantine(self.backup_path)

            details = []
            if primary_error is not None:
                details.append("primary: %s" % primary_error)
            if backup_error is not None:
                details.append("backup: %s" % backup_error)
            if (primary_status == "missing" and backup_status == "missing"
                    and not self._has_quarantine_evidence()):
                raise StateMissingError("state has not been initialized: %s" % self.path)
            raise StateUnavailableError(
                "no valid state copy for %s%s" % (
                    self.path,
                    " (" + "; ".join(details) + ")" if details else "",
                )
            )

    def save(self, value):
        """Durably save validated JSON while retaining the previous good state.

        A brand-new store may be initialized.  Once either state path exists,
        however, save refuses to proceed unless at least one existing copy is
        valid.  This prevents a caller from turning a failed load into a silent
        account reset.
        """
        raw = self._encode(value)
        with self._lock:
            primary_status, _, primary_raw, primary_error = self._inspect(self.path)
            backup_status, _, _, backup_error = self._inspect(self.backup_path)
            was_initialized = (
                primary_status != "missing"
                or backup_status != "missing"
                or self._has_quarantine_evidence()
            )

            if primary_status == "invalid":
                self._quarantine(self.path)
            if backup_status == "invalid":
                self._quarantine(self.backup_path)

            if was_initialized and primary_status != "valid" and backup_status != "valid":
                details = []
                if primary_error is not None:
                    details.append("primary: %s" % primary_error)
                if backup_error is not None:
                    details.append("backup: %s" % backup_error)
                raise StateUnavailableError(
                    "refusing to overwrite store without a valid existing copy%s" % (
                        " (" + "; ".join(details) + ")" if details else ""
                    )
                )

            primary_temp = None
            backup_temp = None
            try:
                primary_temp = self._write_temp(
                    self.path, raw, "new_temp_fsynced"
                )

                if primary_status == "valid":
                    # Snapshot the previous primary before publishing the new
                    # value.  This is the actual last-known-good generation.
                    backup_temp = self._write_temp(
                        self.backup_path, primary_raw, "backup_temp_fsynced"
                    )
                    self._replace_temp(
                        backup_temp,
                        self.backup_path,
                        "backup_replaced",
                        "backup_parent_synced",
                    )
                    backup_temp = None
                elif not was_initialized:
                    # Give the first generation a recoverable twin.  Prepare it
                    # before publishing primary so ordinary I/O failure cannot
                    # leave a knowingly under-protected successful save.
                    backup_temp = self._write_temp(
                        self.backup_path, raw, "initial_backup_temp_fsynced"
                    )

                self._replace_temp(
                    primary_temp,
                    self.path,
                    "primary_replaced",
                    "primary_parent_synced",
                )
                primary_temp = None

                if backup_temp is not None:
                    self._replace_temp(
                        backup_temp,
                        self.backup_path,
                        "initial_backup_replaced",
                        "initial_backup_parent_synced",
                    )
                    backup_temp = None
            except Exception as exc:
                for temp_path in (primary_temp, backup_temp):
                    if temp_path is not None:
                        try:
                            os.unlink(temp_path)
                        except OSError:
                            pass
                if isinstance(exc, SafeJsonStoreError):
                    raise
                raise StateIOError("cannot save state: %s" % exc) from exc

        return value


def load_json_safely(path, validator=None, backup_path=None,
                     quarantine_dir=None, require_parent_fsync=None):
    """Functional convenience wrapper around :class:`SafeJsonStore`."""
    return SafeJsonStore(
        path,
        validator=validator,
        backup_path=backup_path,
        quarantine_dir=quarantine_dir,
        require_parent_fsync=require_parent_fsync,
    ).load()


def save_json_safely(path, value, validator=None, backup_path=None,
                     quarantine_dir=None, require_parent_fsync=None):
    """Functional convenience wrapper around :class:`SafeJsonStore`."""
    return SafeJsonStore(
        path,
        validator=validator,
        backup_path=backup_path,
        quarantine_dir=quarantine_dir,
        require_parent_fsync=require_parent_fsync,
    ).save(value)
