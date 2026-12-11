"""Bounded ZimaBoard-style rendezvous and durable relay core.

The service is intentionally *not* a game authority.  It performs exact
friend-code lookup and stores opaque, sender-signed peer frames until the
recipient home acknowledges them.  Home servers keep all card, Gem, reward,
friendship, Battle, Guild, and trade authority.

This transport-neutral core opens no sockets.  A small HTTPS/WebSocket wrapper
can map register/lookup/enqueue/poll/ack onto it.  Phones and emulators make
outbound connections to that wrapper, avoiding inbound phone/router ports.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import sqlite3
import time

from federation_friend_codes import (
    PROFILE_CLASSES,
    _identity,
    normalize_friend_code,
    validate_friend_card,
)
from federation_identity import signed_envelope, unb64, verify
from federation_store import canonical_json


REGISTER_TYPE = "spirit-stones-rendezvous-register-v1"
RELAY_TYPE = "spirit-stones-rendezvous-relay-v1"
POLL_TYPE = "spirit-stones-rendezvous-poll-v1"
ACK_TYPE = "spirit-stones-rendezvous-ack-v1"
HEARTBEAT_TYPE = "spirit-stones-rendezvous-heartbeat-v1"
MAX_RELAY_FRAME = 64 * 1024
MAX_RELAY_TTL = 7 * 86400
MAX_CARDS_PER_HOME = 32
MAX_RECIPIENT_QUEUE = 5000
MAX_PAIR_QUEUE = 1000
_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{8,200}$")


def signed_rendezvous_request(body, signer):
    return signed_envelope(body, signer)


class RendezvousCore:
    def __init__(self, path, clock=time.time):
        self.path, self.clock = path, clock
        self.db = sqlite3.connect(path, timeout=30, isolation_level=None, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA busy_timeout=30000")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS rendezvous_homes(
          home_server TEXT NOT NULL, profile_class TEXT NOT NULL, public_key BLOB NOT NULL,
          key_algorithm TEXT NOT NULL, identity_fingerprint TEXT NOT NULL,
          registered_at INTEGER NOT NULL, last_seen INTEGER NOT NULL,
          PRIMARY KEY(home_server,profile_class)
        );
        CREATE TABLE IF NOT EXISTS rendezvous_cards(
          profile_class TEXT NOT NULL, friend_code TEXT NOT NULL, player_id TEXT NOT NULL,
          home_server TEXT NOT NULL, identity_fingerprint TEXT NOT NULL, version INTEGER NOT NULL,
          expires_at INTEGER NOT NULL, envelope TEXT NOT NULL,
          PRIMARY KEY(profile_class,friend_code), UNIQUE(profile_class,player_id)
        );
        CREATE INDEX IF NOT EXISTS rendezvous_cards_expiry ON rendezvous_cards(profile_class,expires_at);
        CREATE TABLE IF NOT EXISTS rendezvous_frames(
          message_id TEXT PRIMARY KEY, profile_class TEXT NOT NULL, sender_home TEXT NOT NULL,
          recipient_home TEXT NOT NULL, frame_hash TEXT NOT NULL, opaque_frame BLOB NOT NULL,
          created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, delivered_at INTEGER,
          acknowledged_at INTEGER
        );
        CREATE INDEX IF NOT EXISTS rendezvous_frames_recipient ON rendezvous_frames(
          profile_class,recipient_home,acknowledged_at,expires_at,created_at,message_id
        );
        CREATE TABLE IF NOT EXISTS rendezvous_nonces(
          home_server TEXT NOT NULL, nonce TEXT NOT NULL, body_hash TEXT NOT NULL,
          seen_at INTEGER NOT NULL, PRIMARY KEY(home_server,nonce)
        );
        """)

    def close(self):
        self.db.close()

    def _lifetime(self, body, maximum=600):
        issued, expires, now = body.get("issuedAt"), body.get("expiresAt"), int(self.clock())
        if (not isinstance(issued, int) or not isinstance(expires, int) or issued > now + 300
                or expires <= now or expires <= issued or expires - issued > maximum):
            raise ValueError("invalid rendezvous request lifetime")
        nonce = body.get("nonce", "")
        if not isinstance(nonce, str) or not _ID_RE.fullmatch(nonce):
            raise ValueError("invalid rendezvous nonce")
        return now

    def _signature(self, envelope, identity):
        if not isinstance(envelope, dict) or not isinstance(envelope.get("body"), dict):
            raise ValueError("invalid signed rendezvous request")
        signature = envelope.get("signature", {})
        if signature.get("algorithm") != identity.algorithm:
            raise PermissionError("rendezvous signature algorithm mismatch")
        try:
            raw = unb64(signature.get("value", ""))
        except Exception as exc:
            raise PermissionError("invalid rendezvous signature") from exc
        if not verify(identity.public_key, canonical_json(envelope["body"]).encode(), raw, identity.algorithm):
            raise PermissionError("invalid rendezvous signature")

    def _nonce(self, home, body, now):
        digest = hashlib.sha256(canonical_json(body).encode()).hexdigest()
        self.db.execute("DELETE FROM rendezvous_nonces WHERE seen_at<?", (now - 900,))
        row = self.db.execute(
            "SELECT body_hash FROM rendezvous_nonces WHERE home_server=? AND nonce=?", (home, body["nonce"])
        ).fetchone()
        if row:
            if row[0] != digest:
                raise PermissionError("rendezvous nonce replay body mismatch")
            return True
        self.db.execute("INSERT INTO rendezvous_nonces VALUES(?,?,?,?)", (home, body["nonce"], digest, now))
        return False

    def _known_request(self, envelope, request_type):
        body = envelope.get("body", {}) if isinstance(envelope, dict) else {}
        if body.get("type") != request_type or body.get("protocolVersion") != 1:
            raise ValueError("unsupported rendezvous request")
        profile_class = body.get("profileClass")
        home = body.get("homeServer")
        if profile_class not in PROFILE_CLASSES or not isinstance(home, str) or not home:
            raise ValueError("invalid rendezvous home namespace")
        row = self.db.execute(
            "SELECT public_key,key_algorithm,identity_fingerprint FROM rendezvous_homes "
            "WHERE home_server=? AND profile_class=?", (home, profile_class)
        ).fetchone()
        if not row:
            raise PermissionError("unregistered rendezvous home")
        from federation_identity import InstallIdentity
        identity = InstallIdentity(home, bytes(row[0]), row[1])
        if identity.fingerprint != row[2]:
            raise PermissionError("corrupt rendezvous identity binding")
        self._signature(envelope, identity)
        now = self._lifetime(body)
        retry = self._nonce(home, body, now)
        self.db.execute(
            "UPDATE rendezvous_homes SET last_seen=? WHERE home_server=? AND profile_class=?",
            (now, home, profile_class),
        )
        return body, identity, retry, now

    def register(self, envelope):
        body = envelope.get("body", {}) if isinstance(envelope, dict) else {}
        if body.get("type") != REGISTER_TYPE or body.get("protocolVersion") != 1:
            raise ValueError("unsupported rendezvous registration")
        profile_class = body.get("profileClass")
        if profile_class not in PROFILE_CLASSES:
            raise ValueError("invalid rendezvous profile class")
        identity = _identity(body.get("identity"))
        if body.get("homeServer") != identity.install_id:
            raise PermissionError("registration home/identity mismatch")
        self._signature(envelope, identity)
        now = self._lifetime(body)
        retry = self._nonce(identity.install_id, body, now)
        cards = body.get("friendCards")
        if not isinstance(cards, list) or not 1 <= len(cards) <= MAX_CARDS_PER_HOME:
            raise ValueError("registration requires 1-32 signed friend cards")
        verified = []
        for card in cards:
            card_body, card_identity = validate_friend_card(card, profile_class, self.clock)
            if card_body["homeServer"] != identity.install_id or card_identity.fingerprint != identity.fingerprint:
                raise PermissionError("registration contains another home's friend card")
            verified.append((card, card_body))
        existing = self.db.execute(
            "SELECT public_key,key_algorithm,identity_fingerprint FROM rendezvous_homes "
            "WHERE home_server=? AND profile_class=?", (identity.install_id, profile_class)
        ).fetchone()
        if existing and (bytes(existing[0]) != identity.public_key or existing[1] != identity.algorithm
                         or existing[2] != identity.fingerprint):
            raise PermissionError("rendezvous identity rotation requires explicit administration")
        self.db.execute("SAVEPOINT rendezvous_register")
        try:
            self.db.execute(
                "INSERT INTO rendezvous_homes VALUES(?,?,?,?,?,?,?) "
                "ON CONFLICT(home_server,profile_class) DO UPDATE SET last_seen=excluded.last_seen",
                (identity.install_id, profile_class, identity.public_key, identity.algorithm,
                 identity.fingerprint, now, now),
            )
            for card, card_body in verified:
                code = card_body["friendCode"]
                collision = self.db.execute(
                    "SELECT player_id,identity_fingerprint,version,envelope FROM rendezvous_cards "
                    "WHERE profile_class=? AND friend_code=?", (profile_class, code)
                ).fetchone()
                encoded = canonical_json(card)
                if collision and (collision[0] != card_body["playerId"] or collision[1] != identity.fingerprint):
                    raise PermissionError("rendezvous friend-code collision")
                if collision and card_body["version"] < collision[2]:
                    continue
                if collision and card_body["version"] == collision[2] and encoded != collision[3]:
                    raise ValueError("same-version rendezvous friend-card conflict")
                self.db.execute(
                    "INSERT INTO rendezvous_cards VALUES(?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(profile_class,friend_code) DO UPDATE SET player_id=excluded.player_id,"
                    "home_server=excluded.home_server,identity_fingerprint=excluded.identity_fingerprint,"
                    "version=excluded.version,expires_at=excluded.expires_at,envelope=excluded.envelope",
                    (profile_class, code, card_body["playerId"], identity.install_id, identity.fingerprint,
                     card_body["version"], card_body["expiresAt"], encoded),
                )
            self.db.execute("RELEASE rendezvous_register")
        except Exception:
            self.db.execute("ROLLBACK TO rendezvous_register")
            self.db.execute("RELEASE rendezvous_register")
            raise
        return {"registered": not retry, "homeServer": identity.install_id,
                "profileClass": profile_class, "friendCards": len(verified)}

    def lookup(self, friend_code, profile_class="canonical"):
        if profile_class not in PROFILE_CLASSES:
            raise ValueError("invalid rendezvous profile class")
        code = normalize_friend_code(friend_code)
        row = self.db.execute(
            "SELECT envelope FROM rendezvous_cards WHERE profile_class=? AND friend_code=? AND expires_at>?",
            (profile_class, code, int(self.clock())),
        ).fetchone()
        if not row:
            raise KeyError(code)
        card = json.loads(row[0])
        validate_friend_card(card, profile_class, self.clock)
        return card

    def enqueue(self, envelope):
        body, identity, retry, now = self._known_request(envelope, RELAY_TYPE)
        expected = {"type", "protocolVersion", "profileClass", "homeServer", "recipientHome",
                    "messageId", "opaqueFrame", "frameHash", "frameExpiresAt", "issuedAt", "expiresAt", "nonce"}
        if set(body) != expected:
            raise ValueError("relay request contains unsupported fields")
        recipient = body["recipientHome"]
        if not isinstance(recipient, str) or not recipient or recipient == identity.install_id:
            raise ValueError("invalid relay recipient")
        message_id = body["messageId"]
        if not isinstance(message_id, str) or not _ID_RE.fullmatch(message_id):
            raise ValueError("invalid relay message ID")
        try:
            frame = base64.urlsafe_b64decode(body["opaqueFrame"] + "=" * ((4 - len(body["opaqueFrame"]) % 4) % 4))
        except Exception as exc:
            raise ValueError("invalid opaque relay frame") from exc
        if not 1 <= len(frame) <= MAX_RELAY_FRAME:
            raise ValueError("relay frame exceeds limit")
        digest = hashlib.sha256(frame).hexdigest()
        if body["frameHash"] != digest:
            raise ValueError("relay frame hash mismatch")
        frame_expires = body["frameExpiresAt"]
        if (not isinstance(frame_expires, int) or frame_expires <= now
                or frame_expires - body["issuedAt"] > MAX_RELAY_TTL):
            raise ValueError("relay frame TTL exceeds offline queue limit")
        target = self.db.execute(
            "SELECT 1 FROM rendezvous_homes WHERE home_server=? AND profile_class=?",
            (recipient, body["profileClass"]),
        ).fetchone()
        if not target:
            raise PermissionError("recipient is not registered in this namespace")
        existing = self.db.execute(
            "SELECT sender_home,recipient_home,profile_class,frame_hash FROM rendezvous_frames WHERE message_id=?",
            (message_id,),
        ).fetchone()
        if existing:
            if tuple(existing) != (identity.install_id, recipient, body["profileClass"], digest):
                raise PermissionError("relay message ID collision")
            return {"queued": False, "duplicate": True, "messageId": message_id}
        recipient_count = self.db.execute(
            "SELECT count(*) FROM rendezvous_frames WHERE recipient_home=? AND profile_class=? "
            "AND acknowledged_at IS NULL AND expires_at>?", (recipient, body["profileClass"], now)
        ).fetchone()[0]
        pair_count = self.db.execute(
            "SELECT count(*) FROM rendezvous_frames WHERE sender_home=? AND recipient_home=? AND profile_class=? "
            "AND acknowledged_at IS NULL AND expires_at>?",
            (identity.install_id, recipient, body["profileClass"], now),
        ).fetchone()[0]
        if recipient_count >= MAX_RECIPIENT_QUEUE or pair_count >= MAX_PAIR_QUEUE:
            raise RuntimeError("rendezvous offline queue quota exceeded")
        self.db.execute(
            "INSERT INTO rendezvous_frames VALUES(?,?,?,?,?,?,?,?,NULL,NULL)",
            (message_id, body["profileClass"], identity.install_id, recipient, digest, frame,
             body["issuedAt"], frame_expires),
        )
        return {"queued": True, "duplicate": retry, "messageId": message_id}

    def poll(self, envelope):
        body, _, _, now = self._known_request(envelope, POLL_TYPE)
        expected = {"type", "protocolVersion", "profileClass", "homeServer", "limit",
                    "issuedAt", "expiresAt", "nonce"}
        if set(body) != expected:
            raise ValueError("poll request contains unsupported fields")
        limit = int(body["limit"])
        if not 1 <= limit <= 100:
            raise ValueError("invalid relay poll limit")
        rows = self.db.execute(
            "SELECT message_id,sender_home,frame_hash,opaque_frame,created_at,expires_at FROM rendezvous_frames "
            "WHERE profile_class=? AND recipient_home=? AND acknowledged_at IS NULL AND expires_at>? "
            "ORDER BY created_at,message_id LIMIT ?",
            (body["profileClass"], body["homeServer"], now, limit),
        ).fetchall()
        ids = [row[0] for row in rows]
        if ids:
            self.db.executemany(
                "UPDATE rendezvous_frames SET delivered_at=? WHERE message_id=? AND delivered_at IS NULL",
                [(now, message_id) for message_id in ids],
            )
        return [{"messageId": row[0], "senderHome": row[1], "frameHash": row[2],
                 "opaqueFrame": base64.urlsafe_b64encode(bytes(row[3])).decode().rstrip("="),
                 "createdAt": row[4], "expiresAt": row[5]} for row in rows]

    def acknowledge(self, envelope):
        body, _, _, now = self._known_request(envelope, ACK_TYPE)
        expected = {"type", "protocolVersion", "profileClass", "homeServer", "messageIds",
                    "issuedAt", "expiresAt", "nonce"}
        if set(body) != expected or not isinstance(body["messageIds"], list) or len(body["messageIds"]) > 100:
            raise ValueError("invalid relay acknowledgement")
        if len(body["messageIds"]) != len(set(body["messageIds"])):
            raise ValueError("duplicate relay acknowledgement IDs")
        changed = 0
        for message_id in body["messageIds"]:
            row = self.db.execute(
                "SELECT recipient_home,profile_class,delivered_at,acknowledged_at FROM rendezvous_frames WHERE message_id=?",
                (message_id,),
            ).fetchone()
            if not row or row[0] != body["homeServer"] or row[1] != body["profileClass"] or row[2] is None:
                raise PermissionError("relay frame was not delivered to this home")
            if row[3] is None:
                self.db.execute("UPDATE rendezvous_frames SET acknowledged_at=? WHERE message_id=?", (now, message_id))
                changed += 1
        return {"acknowledged": changed}

    def prune(self):
        now = int(self.clock())
        cards = self.db.execute("DELETE FROM rendezvous_cards WHERE expires_at<=?", (now,)).rowcount
        frames = self.db.execute(
            "DELETE FROM rendezvous_frames WHERE expires_at<=? OR (acknowledged_at IS NOT NULL AND acknowledged_at<?)",
            (now, now - 86400),
        ).rowcount
        nonces = self.db.execute("DELETE FROM rendezvous_nonces WHERE seen_at<?", (now - 900,)).rowcount
        return {"cards": cards, "frames": frames, "nonces": nonces}
