"""Durable, transport-neutral federation state.

This module opens no sockets and owns no signing keys. A future Android layer
signs ``signing_bytes(event)`` with Keystore and supplies/verifies signatures.
"""
import hashlib
import json
import sqlite3
import time
import uuid


SCHEMA_VERSION = 1
MODES = frozenset(("private_offline", "offline_queue", "friends_only", "connected"))


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def event_hash(origin, destination, kind, entity_id, entity_version, payload):
    body = {"destination": destination, "entityId": entity_id, "entityVersion": int(entity_version),
            "kind": kind, "origin": origin, "payload": payload}
    return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


def signing_bytes(event):
    fields = {key: event[key] for key in (
        "event_id", "event_hash", "origin", "destination", "kind", "entity_id", "entity_version", "created_at", "expires_at"
    )}
    return canonical_json(fields).encode("utf-8")


class FederationStore:
    def __init__(self, path, clock=time.time):
        self.path = path
        self.clock = clock
        self.db = sqlite3.connect(path, timeout=30, isolation_level=None, check_same_thread=False)
        try:
            self.db.row_factory = sqlite3.Row
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA foreign_keys=ON")
            self.db.execute("PRAGMA busy_timeout=30000")
            self._migrate()
        except Exception:
            self.db.close()
            raise

    def close(self):
        self.db.close()

    def _migrate(self):
        version = self.db.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise RuntimeError("federation database is newer than this server")
        if version == 0:
            with self.db:
                self.db.executescript("""
                CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS peers(
                  peer_id TEXT PRIMARY KEY, display_name TEXT NOT NULL DEFAULT '', public_key BLOB,
                  key_algorithm TEXT, state TEXT NOT NULL DEFAULT 'approved', capabilities TEXT NOT NULL DEFAULT '{}',
                  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
                  CHECK(state IN ('pending','approved','blocked','revoked'))
                );
                CREATE TABLE IF NOT EXISTS events(
                  event_id TEXT PRIMARY KEY, direction TEXT NOT NULL, event_hash TEXT NOT NULL,
                  origin TEXT NOT NULL, destination TEXT NOT NULL, kind TEXT NOT NULL,
                  entity_id TEXT NOT NULL, entity_version INTEGER NOT NULL, payload TEXT NOT NULL,
                  created_at INTEGER NOT NULL, expires_at INTEGER, signature BLOB, signature_algorithm TEXT,
                  state TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at INTEGER,
                  acknowledged_at INTEGER, dead_reason TEXT, tombstoned_at INTEGER,
                  CHECK(direction IN ('inbox','outbox')),
                  CHECK(state IN ('pending','delivered','acknowledged','dead','tombstone')),
                  UNIQUE(direction,event_hash)
                );
                CREATE INDEX IF NOT EXISTS events_due ON events(direction,state,next_attempt_at);
                CREATE TABLE IF NOT EXISTS authorities(
                  entity_id TEXT PRIMARY KEY, authority_server_id TEXT NOT NULL,
                  entity_version INTEGER NOT NULL, event_id TEXT NOT NULL, event_hash TEXT NOT NULL,
                  updated_at INTEGER NOT NULL
                );
                """)
                self.db.execute("INSERT OR IGNORE INTO settings VALUES('connection_mode','private_offline')")
                self.db.execute("PRAGMA user_version=1")
        self.db.execute("""CREATE TRIGGER IF NOT EXISTS immutable_event_identity
          BEFORE UPDATE OF event_id,event_hash ON events BEGIN
            SELECT RAISE(ABORT,'event identity is immutable');
          END""")
        self.db.execute("CREATE INDEX IF NOT EXISTS events_due_destination ON events(direction,destination,state,next_attempt_at)")

    def integrity_check(self):
        result = self.db.execute("PRAGMA integrity_check").fetchone()[0]
        if result != "ok":
            raise RuntimeError("federation database integrity check failed: " + result)
        return True

    def set_mode(self, mode):
        if mode not in MODES:
            raise ValueError("invalid connection mode")
        self.db.execute("INSERT INTO settings(key,value) VALUES('connection_mode',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (mode,))

    def mode(self):
        row = self.db.execute("SELECT value FROM settings WHERE key='connection_mode'").fetchone()
        return row[0] if row else "private_offline"

    def upsert_peer(self, peer_id, display_name="", public_key=None, key_algorithm=None, state="approved", capabilities=None):
        now = int(self.clock())
        self.db.execute("""INSERT INTO peers VALUES(?,?,?,?,?,?,?,?)
          ON CONFLICT(peer_id) DO UPDATE SET display_name=excluded.display_name, public_key=excluded.public_key,
          key_algorithm=excluded.key_algorithm,state=excluded.state,capabilities=excluded.capabilities,updated_at=excluded.updated_at""",
          (peer_id, display_name, public_key, key_algorithm, state, canonical_json(capabilities or {}), now, now))

    def _make_event(self, origin, destination, kind, entity_id, entity_version, payload, event_id=None,
                    created_at=None, expires_at=None, signature=None, signature_algorithm=None):
        created_at = int(self.clock()) if created_at is None else int(created_at)
        digest = event_hash(origin, destination, kind, entity_id, entity_version, payload)
        return {"event_id": event_id or str(uuid.uuid4()), "event_hash": digest, "origin": origin,
                "destination": destination, "kind": kind, "entity_id": entity_id,
                "entity_version": int(entity_version), "payload": canonical_json(payload),
                "created_at": created_at, "expires_at": expires_at, "signature": signature,
                "signature_algorithm": signature_algorithm}

    def enqueue_outbox(self, *args, queue_while_private=True, **kwargs):
        if self.mode() == "private_offline" and not queue_while_private:
            return None
        event = self._make_event(*args, **kwargs)
        self._insert_event("outbox", event)
        return event

    def ingest_inbox(self, event):
        payload = event.get("payload")
        if isinstance(payload, str):
            payload = json.loads(payload)
        expected = event_hash(event["origin"], event["destination"], event["kind"],
                              event["entity_id"], event["entity_version"], payload)
        if expected != event["event_hash"]:
            raise ValueError("event hash mismatch")
        normalized = dict(event, payload=canonical_json(payload))
        try:
            self._insert_event("inbox", normalized)
            return True
        except sqlite3.IntegrityError:
            row = self.db.execute("SELECT event_hash FROM events WHERE event_id=?", (event["event_id"],)).fetchone()
            if row and row[0] != expected:
                raise ValueError("event ID collision with different content")
            return False

    def _insert_event(self, direction, event):
        now = int(self.clock())
        self.db.execute("""INSERT INTO events(event_id,direction,event_hash,origin,destination,kind,entity_id,
          entity_version,payload,created_at,expires_at,signature,signature_algorithm,state,next_attempt_at)
          VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,'pending',?)""",
          (event["event_id"], direction, event["event_hash"], event["origin"], event["destination"],
           event["kind"], event["entity_id"], event["entity_version"], event["payload"],
           event["created_at"], event.get("expires_at"), event.get("signature"),
           event.get("signature_algorithm"), now))

    def due_outbox(self, limit=100):
        if self.mode() == "private_offline":
            return []
        now = int(self.clock())
        return [dict(row) for row in self.db.execute("""SELECT * FROM events WHERE direction='outbox'
          AND state='pending' AND COALESCE(next_attempt_at,0)<=? AND (expires_at IS NULL OR expires_at>?)
          ORDER BY created_at,event_id LIMIT ?""", (now, now, int(limit)))]
    def due_outbox_for(self, destination, limit=100):
        """Destination-first selection prevents one peer's backlog starving another."""
        if self.mode() == "private_offline":
            return []
        now = int(self.clock())
        return [dict(row) for row in self.db.execute("""SELECT * FROM events WHERE direction='outbox'
          AND destination=? AND state='pending' AND COALESCE(next_attempt_at,0)<=?
          AND (expires_at IS NULL OR expires_at>?) ORDER BY created_at,event_id LIMIT ?""",
          (str(destination), now, now, int(limit)))]
    def prune_expired_outbox(self):
        now=int(self.clock())
        return self.db.execute("UPDATE events SET state='dead',dead_reason='expired' WHERE direction='outbox' AND state='pending' AND expires_at IS NOT NULL AND expires_at<=?",(now,)).rowcount

    def mark_retry(self, event_id, delay_seconds, max_attempts=8, reason="retry limit"):
        with self.db:
            row = self.db.execute("SELECT attempts FROM events WHERE event_id=?", (event_id,)).fetchone()
            if not row:
                raise KeyError(event_id)
            attempts = row[0] + 1
            if attempts >= max_attempts:
                self.db.execute("UPDATE events SET attempts=?,state='dead',dead_reason=? WHERE event_id=?", (attempts, reason, event_id))
            else:
                self.db.execute("UPDATE events SET attempts=?,next_attempt_at=? WHERE event_id=?", (attempts, int(self.clock()) + int(delay_seconds), event_id))

    def acknowledge(self, event_id):
        self.db.execute("UPDATE events SET state='acknowledged',acknowledged_at=? WHERE event_id=? AND state!='tombstone'", (int(self.clock()), event_id))

    def tombstone(self, event_id):
        self.db.execute("UPDATE events SET state='tombstone',payload='{}',signature=NULL,tombstoned_at=? WHERE event_id=?", (int(self.clock()), event_id))

    def apply_authority(self, entity_id, authority_server_id, entity_version, event_id, digest):
        """Accept only a strictly newer entity version; duplicates are harmless."""
        now = int(self.clock())
        with self.db:
            row = self.db.execute("SELECT entity_version,event_hash FROM authorities WHERE entity_id=?", (entity_id,)).fetchone()
            if row:
                if int(entity_version) < row[0]:
                    return False
                if int(entity_version) == row[0]:
                    if digest != row[1]:
                        raise ValueError("conflicting event at the same entity version")
                    return False
            self.db.execute("""INSERT INTO authorities VALUES(?,?,?,?,?,?) ON CONFLICT(entity_id) DO UPDATE SET
              authority_server_id=excluded.authority_server_id,entity_version=excluded.entity_version,
              event_id=excluded.event_id,event_hash=excluded.event_hash,updated_at=excluded.updated_at""",
              (entity_id, authority_server_id, int(entity_version), event_id, digest, now))
            return True
