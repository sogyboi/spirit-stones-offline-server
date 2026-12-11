"""Durable authority-first reducers for federated shared systems.

Transport must authenticate peers. This module additionally requires a verified
signature callback before accepting a foreign envelope and never accepts reward
amounts from peers.
"""
import hashlib
import json
import re
import time
import uuid

from federation_store import canonical_json, event_hash, signing_bytes
from federation_domains import split_player_id


PROTOCOL_VERSION = 1
MIN_TTL = 30
MAX_TTL = 7 * 86400
MAX_PAYLOAD = 16 * 1024
ALGORITHMS = frozenset(("Ed25519", "ECDSA_P256_SHA256"))
ENCOUNTER_TYPES = frozenset(("world_boss", "raid", "hellgate"))
MAX_WORLD_BOSS_BLOCK_COUNT = 1_000_000_000
KINDS = frozenset((
    "guild.create", "guild.member.join", "guild.member.leave",
    "guild_battle.open", "guild_battle.contribution",
    "guild_battle.contribution.accepted", "guild_battle.close",
    "encounter.open", "encounter.contribution",
    "encounter.contribution.accepted", "encounter.close",
))
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _text(value, name, maximum=160):
    if not isinstance(value, str) or not value or len(value.encode("utf-8")) > maximum:
        raise ValueError(f"{name} must be 1-{maximum} UTF-8 bytes")
    return value


def _integer(value, name, minimum=0, maximum=2_147_483_647):
    if not isinstance(value, int) or isinstance(value, bool) or not minimum <= value <= maximum:
        raise ValueError(f"invalid {name}")
    return value


def canonical_contribution_id(entity_id, epoch, player_id, nonce):
    body = {"entity": _text(entity_id, "entity"), "epoch": _integer(epoch, "epoch", 1),
            "player": _text(player_id, "player"), "nonce": _text(nonce, "nonce", 120)}
    return "contrib1." + hashlib.sha256(canonical_json(body).encode()).hexdigest()


def world_boss_block_count(value):
    """Validate the optional signed World Boss secondary score."""
    return _integer(value, "World Boss blockCount", 0,
                    MAX_WORLD_BOSS_BLOCK_COUNT)


class SharedSystemsEngine:
    """One SQLite-backed reducer; callers provide only signature-verified events."""

    def __init__(self, store, server_id, clock=time.time):
        self.store, self.server_id, self.clock = store, server_id, clock
        self._schema()

    def _schema(self):
        self.store.db.executescript("""
        CREATE TABLE IF NOT EXISTS shared_processed(event_id TEXT PRIMARY KEY,processed_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS shared_guilds(guild_id TEXT PRIMARY KEY,authority TEXT NOT NULL,epoch INTEGER NOT NULL,name TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('active','closed')));
        CREATE TABLE IF NOT EXISTS shared_guild_members(guild_id TEXT NOT NULL,player_id TEXT NOT NULL,player_home TEXT NOT NULL,epoch INTEGER NOT NULL,state TEXT NOT NULL CHECK(state IN ('active','left')),PRIMARY KEY(guild_id,player_id));
        CREATE TABLE IF NOT EXISTS shared_rounds(entity_id TEXT PRIMARY KEY,system_type TEXT NOT NULL,authority TEXT NOT NULL,guild_id TEXT,epoch INTEGER NOT NULL,state TEXT NOT NULL CHECK(state IN ('open','closed')),target INTEGER NOT NULL,opened_at INTEGER NOT NULL,closes_at INTEGER NOT NULL,final_total INTEGER,final_outcome TEXT);
        CREATE TABLE IF NOT EXISTS shared_contributions(contribution_id TEXT PRIMARY KEY,entity_id TEXT NOT NULL,epoch INTEGER NOT NULL,player_id TEXT NOT NULL,player_home TEXT NOT NULL,amount INTEGER NOT NULL,created_at INTEGER NOT NULL,UNIQUE(entity_id,epoch,player_id,contribution_id));
        CREATE INDEX IF NOT EXISTS shared_contribution_round ON shared_contributions(entity_id,epoch);
        CREATE TABLE IF NOT EXISTS shared_contribution_blocks(
          contribution_id TEXT PRIMARY KEY,
          block_count INTEGER NOT NULL CHECK(block_count BETWEEN 0 AND 1000000000)
        );
        CREATE TABLE IF NOT EXISTS shared_projection_queue(
          sequence INTEGER PRIMARY KEY AUTOINCREMENT,
          event_id TEXT NOT NULL UNIQUE,
          event_hash TEXT NOT NULL,
          envelope TEXT NOT NULL,
          accepted_at INTEGER NOT NULL
        );
        CREATE TRIGGER IF NOT EXISTS immutable_shared_projection_queue
          BEFORE UPDATE OF event_id,event_hash,envelope ON shared_projection_queue
          BEGIN
            SELECT RAISE(ABORT,'shared projection identity is immutable');
          END;
        CREATE TRIGGER IF NOT EXISTS immutable_shared_projection_acceptance
          BEFORE UPDATE OF accepted_at ON shared_projection_queue
          BEGIN
            SELECT RAISE(ABORT,'shared projection acceptance is immutable');
          END;
        CREATE TRIGGER IF NOT EXISTS immutable_shared_projection_deletion
          BEFORE DELETE ON shared_projection_queue
          BEGIN
            SELECT RAISE(ABORT,'shared projection acceptance is immutable');
          END;
        """)
        self.store.db.execute("""
            INSERT OR IGNORE INTO settings(key,value)
            VALUES('shared_projection_source_id',?)
        """, ("shared-source1." + uuid.uuid4().hex,))
        for row in self.store.db.execute("""
            SELECT e.*,p.processed_at
              FROM shared_processed p
              JOIN events e ON e.event_id=p.event_id
             WHERE e.kind IN (%s)
             ORDER BY p.rowid
        """ % ",".join("?" for _ in KINDS), tuple(sorted(KINDS))):
            self._queue_projection(dict(row), accepted_at=int(row["processed_at"]))

    def _queue_projection(self, event, accepted_at=None):
        signature = event.get("signature")
        if isinstance(signature, memoryview):
            signature = signature.tobytes()
        if not isinstance(signature, (bytes, bytearray)):
            return False
        algorithm = event.get("signature_algorithm")
        if algorithm not in ALGORITHMS:
            return False
        payload = event.get("payload")
        if not isinstance(payload, dict):
            payload = json.loads(payload)
        envelope = {
            key: event[key] for key in (
                "event_id", "event_hash", "origin", "destination", "kind",
                "entity_id", "entity_version", "created_at", "expires_at",
            )
        }
        envelope.update({
            "payload": payload,
            "signature": bytes(signature).hex(),
            "signature_algorithm": algorithm,
        })
        cursor = self.store.db.execute("""
            INSERT OR IGNORE INTO shared_projection_queue(
              event_id,event_hash,envelope,accepted_at
            ) VALUES(?,?,?,?)
        """, (
            str(event["event_id"]), str(event["event_hash"]),
            canonical_json(envelope),
            int(self.clock()) if accepted_at is None else int(accepted_at),
        ))
        return int(cursor.rowcount or 0) > 0

    def receive_verified(self, event, verify_signature):
        """Verify cryptographic envelope, TTL/hash, then reduce atomically."""
        self._validate_envelope(event)
        if event["destination"] != self.server_id:
            raise PermissionError("shared event routed to wrong destination")
        if not callable(verify_signature) or not verify_signature(signing_bytes(event), event["signature"], event["signature_algorithm"], event["origin"]):
            raise PermissionError("shared-system signature verification failed")
        self.store.db.execute("SAVEPOINT shared_receive")
        try:
            inserted = self.store.ingest_inbox(event)
            if not inserted:
                self.store.db.execute("RELEASE shared_receive")
                return False
            result = self._reduce(event)
            self.store.db.execute("RELEASE shared_receive")
            return result
        except Exception:
            self.store.db.execute("ROLLBACK TO shared_receive")
            self.store.db.execute("RELEASE shared_receive")
            raise

    def apply_local(self, event):
        if event.get("origin") != self.server_id:
            raise PermissionError("cannot locally apply foreign shared event")
        self._validate_envelope(event, require_signature=False)
        return self._reduce(event)

    def receive_projected(self, event, attest_processed, accepted_at=None):
        """Replay one event already accepted by an authenticated source store.

        Projection keeps the federation transport database separate from the
        OG route/reward database. The caller must attest that this exact event
        ID/hash is present in the source reducer's ``shared_processed`` table.
        Historical accepted events may be expired when a cold-start catch-up
        runs, but every other envelope and reducer invariant still applies.
        """
        self._validate_envelope(
            event, allow_expired=True, validation_time=accepted_at)
        if event["origin"] != self.server_id and event["destination"] != self.server_id:
            raise PermissionError("projected shared event is unrelated to this home")
        if (not callable(attest_processed)
                or attest_processed(event["event_id"], event["event_hash"]) is not True):
            raise PermissionError("shared projection source attestation failed")
        self.store.db.execute("SAVEPOINT shared_projection")
        try:
            if event["origin"] != self.server_id:
                self.store.ingest_inbox(event)
            result = self._reduce(event)
            self.store.db.execute("RELEASE shared_projection")
            return result
        except Exception:
            self.store.db.execute("ROLLBACK TO shared_projection")
            self.store.db.execute("RELEASE shared_projection")
            raise

    def _validate_envelope(self, event, require_signature=True,
                           allow_expired=False, validation_time=None):
        now = (
            int(self.clock()) if validation_time is None
            else int(validation_time)
        )
        required = ("event_id", "event_hash", "origin", "destination", "kind", "entity_id",
                    "entity_version", "created_at", "expires_at", "payload")
        for key in required:
            if key not in event:
                raise ValueError(f"missing envelope {key}")
        if event["kind"] not in KINDS:
            raise ValueError("unsupported shared event kind")
        created, expires = int(event["created_at"]), int(event["expires_at"])
        if (created > now + 300
                or (not allow_expired and expires <= now)
                or not MIN_TTL <= expires - created <= MAX_TTL):
            raise ValueError("invalid shared event lifetime")
        payload = event["payload"] if isinstance(event["payload"], dict) else json.loads(event["payload"])
        if len(canonical_json(payload).encode()) > MAX_PAYLOAD:
            raise ValueError("shared payload too large")
        expected = event_hash(event["origin"], event["destination"], event["kind"], event["entity_id"], event["entity_version"], payload)
        if not _HEX64.fullmatch(str(event["event_hash"])) or expected != event["event_hash"]:
            raise ValueError("shared event hash mismatch")
        if require_signature:
            if event.get("signature_algorithm") not in ALGORITHMS or not isinstance(event.get("signature"), bytes) or not 32 <= len(event["signature"]) <= 144:
                raise ValueError("missing or invalid shared event signature")
        self._validate_payload(event["kind"], payload)
        if event["kind"].endswith(".open") and (payload["openedAt"] != created or payload["closesAt"] > expires):
            raise ValueError("round window must fit signed envelope")

    def _validate_payload(self, kind, p):
        if p.get("protocolVersion") != PROTOCOL_VERSION:
            raise ValueError("incompatible shared protocol")
        forbidden = {"reward", "rewards", "gold", "gems", "currency", "items", "loot"}
        if forbidden.intersection(p):
            raise ValueError("shared event may not supply rewards")
        keysets = {
            "guild.create": {"protocolVersion", "guildId", "authority", "epoch", "name"},
            "guild.member.join": {"protocolVersion", "guildId", "authority", "epoch", "playerId", "playerHome"},
            "guild.member.leave": {"protocolVersion", "guildId", "authority", "epoch", "playerId", "playerHome"},
            "guild_battle.open": {"protocolVersion", "battleId", "guildId", "authority", "epoch", "target", "openedAt", "closesAt"},
            "guild_battle.contribution": {"protocolVersion", "battleId", "guildId", "authority", "epoch", "contributionId", "playerId", "playerHome", "nonce", "amount", "createdAt"},
            "guild_battle.contribution.accepted": {"protocolVersion", "battleId", "guildId", "authority", "epoch", "contributionId", "playerId", "playerHome", "nonce", "amount", "contributedAt", "sourceEventId", "sourceEventHash", "acceptedAt"},
            "guild_battle.close": {"protocolVersion", "battleId", "guildId", "authority", "epoch", "finalTotal", "outcome"},
            "encounter.open": {"protocolVersion", "encounterId", "encounterType", "authority", "epoch", "target", "openedAt", "closesAt"},
            "encounter.contribution": {"protocolVersion", "encounterId", "encounterType", "authority", "epoch", "contributionId", "playerId", "playerHome", "nonce", "amount", "createdAt"},
            "encounter.contribution.accepted": {"protocolVersion", "encounterId", "encounterType", "authority", "epoch", "contributionId", "playerId", "playerHome", "nonce", "amount", "contributedAt", "sourceEventId", "sourceEventHash", "acceptedAt"},
            "encounter.close": {"protocolVersion", "encounterId", "encounterType", "authority", "epoch", "finalTotal", "outcome"},
        }
        optional = set()
        if (kind in ("encounter.contribution", "encounter.contribution.accepted")
                and p.get("encounterType") == "world_boss"):
            optional.add("blockCount")
            world_boss_block_count(p.get("blockCount", 0))
        if set(p) - optional != keysets[kind]:
            raise ValueError("shared payload contains missing or unsupported fields")
        for key in ("authority",): _text(p[key], key)
        _integer(p["epoch"], "epoch", 1)
        if kind.startswith("guild"):
            _text(p["guildId"], "guildId")
        if kind == "guild.create":
            _text(p["name"], "name", 80)
        if ".member." in kind:
            _text(p["playerId"], "playerId"); _text(p["playerHome"], "playerHome")
            if split_player_id(p["playerId"])[0] != p["playerHome"]: raise PermissionError("guild member home mismatch")
        if kind.startswith("guild_battle"):
            _text(p["battleId"], "battleId")
        if kind.startswith("encounter"):
            _text(p["encounterId"], "encounterId")
            if p["encounterType"] not in ENCOUNTER_TYPES: raise ValueError("invalid encounter type")
        if kind.endswith(".open"):
            _integer(p["target"], "target", 1); _integer(p["openedAt"], "openedAt"); _integer(p["closesAt"], "closesAt")
            if p["closesAt"] <= p["openedAt"] or p["closesAt"] - p["openedAt"] > MAX_TTL: raise ValueError("invalid round window")
        if kind.endswith(".contribution"):
            for key in ("contributionId", "playerId", "playerHome", "nonce"): _text(p[key], key)
            if split_player_id(p["playerId"])[0] != p["playerHome"]: raise PermissionError("contributor home mismatch")
            _integer(p["amount"], "amount", 1, 1_000_000_000); _integer(p["createdAt"], "createdAt")
        if kind in (
                "guild_battle.contribution.accepted",
                "encounter.contribution.accepted"):
            for key in ("contributionId", "playerId", "playerHome", "nonce", "sourceEventId"): _text(p[key], key)
            if split_player_id(p["playerId"])[0] != p["playerHome"]: raise PermissionError("accepted contributor home mismatch")
            if not _HEX64.fullmatch(str(p["sourceEventHash"])): raise ValueError("invalid accepted source event hash")
            _integer(p["amount"], "amount", 1, 1_000_000_000)
            _integer(p["contributedAt"], "contributedAt")
            _integer(p["acceptedAt"], "acceptedAt")
        if kind.endswith(".close"):
            _integer(p["finalTotal"], "finalTotal");
            if p["outcome"] not in ("cleared", "failed"): raise ValueError("invalid outcome")

    def _reduce(self, event):
        db, kind = self.store.db, event["kind"]
        if db.execute("SELECT 1 FROM shared_processed WHERE event_id=?", (event["event_id"],)).fetchone(): return False
        p = event["payload"] if isinstance(event["payload"], dict) else json.loads(event["payload"])
        if event["origin"] != p["authority"] and not kind.endswith(".contribution"):
            raise PermissionError("only entity authority may author lifecycle or membership")
        expected_entity = p["guildId"] if kind.startswith("guild.") else (p["battleId"] if kind.startswith("guild_battle") else p["encounterId"])
        if event["entity_id"] != expected_entity:
            raise ValueError("shared entity ID mismatch")
        if int(event["entity_version"]) != int(p["epoch"]):
            raise ValueError("shared entity version must equal epoch")
        if kind == "guild.create": self._guild_create(p)
        elif kind.startswith("guild.member."): self._guild_member(kind, p)
        elif kind.endswith(".open"): self._round_open(kind, p)
        elif kind.endswith(".contribution"): self._contribution(kind, event, p)
        elif kind in (
                "guild_battle.contribution.accepted",
                "encounter.contribution.accepted"):
            self._accepted_contribution(kind, event, p)
        elif kind.endswith(".close"): self._round_close(kind, p, event)
        db.execute("INSERT INTO shared_processed VALUES(?,?)", (event["event_id"], int(self.clock())))
        self._queue_projection(event)
        return True

    def _guild_create(self, p):
        row = self.store.db.execute("SELECT authority,epoch,name FROM shared_guilds WHERE guild_id=?", (p["guildId"],)).fetchone()
        if row:
            if tuple(row) != (p["authority"], p["epoch"], p["name"]): raise ValueError("guild identity conflict")
            return
        if p["epoch"] != 1: raise ValueError("guild begins at epoch 1")
        self.store.db.execute("INSERT INTO shared_guilds VALUES(?,?,?,?,'active')", (p["guildId"], p["authority"], 1, p["name"]))

    def _guild_member(self, kind, p):
        guild = self.store.db.execute("SELECT authority,epoch,state FROM shared_guilds WHERE guild_id=?", (p["guildId"],)).fetchone()
        if not guild or guild[0] != p["authority"] or guild[2] != "active": raise ValueError("invalid guild membership authority")
        row = self.store.db.execute("SELECT player_home,epoch,state FROM shared_guild_members WHERE guild_id=? AND player_id=?", (p["guildId"], p["playerId"])).fetchone()
        state = "active" if kind.endswith("join") else "left"
        if row and tuple(row) == (p["playerHome"], p["epoch"], state) and guild[1] == p["epoch"]:
            return
        if p["epoch"] != guild[1] + 1: raise ValueError("guild membership must use the next authority epoch")
        if row and p["epoch"] <= row[1]: raise ValueError("stale or conflicting guild membership")
        self.store.db.execute("INSERT INTO shared_guild_members VALUES(?,?,?,?,?) ON CONFLICT(guild_id,player_id) DO UPDATE SET player_home=excluded.player_home,epoch=excluded.epoch,state=excluded.state", (p["guildId"], p["playerId"], p["playerHome"], p["epoch"], state))
        self.store.db.execute("UPDATE shared_guilds SET epoch=? WHERE guild_id=?", (p["epoch"], p["guildId"]))

    def _round_open(self, kind, p):
        entity = p.get("battleId", p.get("encounterId")); system = "guild_battle" if kind.startswith("guild_battle") else p["encounterType"]
        if kind.startswith("guild_battle"):
            guild = self.store.db.execute("SELECT authority,state FROM shared_guilds WHERE guild_id=?", (p["guildId"],)).fetchone()
            if not guild or tuple(guild) != (p["authority"], "active"): raise PermissionError("guild authority mismatch")
        row = self.store.db.execute("SELECT system_type,authority,guild_id,epoch,state,target,opened_at,closes_at FROM shared_rounds WHERE entity_id=?", (entity,)).fetchone()
        if row:
            expected=(system,p["authority"],p.get("guildId"),p["epoch"],"open",p["target"],p["openedAt"],p["closesAt"])
            if tuple(row)==expected:return
            if row[1] != p["authority"] or p["epoch"] <= row[3]: raise ValueError("stale or conflicting round epoch")
            if row[4] != "closed": raise ValueError("previous round is still open")
        self.store.db.execute("INSERT INTO shared_rounds VALUES(?,?,?,?,?,'open',?,?,?,NULL,NULL) ON CONFLICT(entity_id) DO UPDATE SET system_type=excluded.system_type,authority=excluded.authority,guild_id=excluded.guild_id,epoch=excluded.epoch,state='open',target=excluded.target,opened_at=excluded.opened_at,closes_at=excluded.closes_at,final_total=NULL,final_outcome=NULL", (entity, system, p["authority"], p.get("guildId"), p["epoch"], p["target"], p["openedAt"], p["closesAt"]))

    def _contribution(self, kind, event, p):
        entity = p.get("battleId", p.get("encounterId")); row = self.store.db.execute("SELECT system_type,authority,guild_id,epoch,state,opened_at,closes_at FROM shared_rounds WHERE entity_id=?", (entity,)).fetchone()
        expected_system = "guild_battle" if kind.startswith("guild_battle") else p["encounterType"]
        if not row or row[0] != expected_system or row[1] != p["authority"] or row[3] != p["epoch"] or row[4] != "open": raise ValueError("contribution round mismatch")
        if not row[5] <= p["createdAt"] <= row[6] or p["createdAt"] != int(event["created_at"]): raise ValueError("contribution outside round window")
        if event["origin"] != p["playerHome"]: raise PermissionError("contribution must originate from player home")
        if p["contributionId"] != canonical_contribution_id(entity, p["epoch"], p["playerId"], p["nonce"]): raise ValueError("non-canonical contribution ID")
        if event["entity_id"] != entity: raise ValueError("contribution entity mismatch")
        if kind.startswith("guild_battle"):
            member = self.store.db.execute("SELECT player_home,state FROM shared_guild_members WHERE guild_id=? AND player_id=?", (p["guildId"], p["playerId"])).fetchone()
            if not member or tuple(member) != (p["playerHome"], "active"): raise PermissionError("guild contribution requires active membership")
        existing = self.store.db.execute("SELECT entity_id,epoch,player_id,player_home,amount,created_at FROM shared_contributions WHERE contribution_id=?", (p["contributionId"],)).fetchone()
        values = (entity, p["epoch"], p["playerId"], p["playerHome"], p["amount"], p["createdAt"])
        if existing:
            if tuple(existing) != values: raise ValueError("contribution ID collision")
            self._record_contribution_blocks(p, existing=True)
            return
        self.store.db.execute("INSERT INTO shared_contributions VALUES(?,?,?,?,?,?,?)", (p["contributionId"], *values))
        self._record_contribution_blocks(p)

    def _record_contribution_blocks(self, p, existing=False):
        if p.get("encounterType") != "world_boss":
            return
        count = world_boss_block_count(p.get("blockCount", 0))
        row = self.store.db.execute(
            "SELECT block_count FROM shared_contribution_blocks "
            "WHERE contribution_id=?", (p["contributionId"],)).fetchone()
        # Pre-extension damage-only contributions have an implicit zero. A
        # later envelope cannot reuse their canonical ID to add a score.
        if row is not None or existing:
            if (int(row[0]) if row is not None else 0) != count:
                raise ValueError("contribution ID collision: World Boss blocks")
            return
        self.store.db.execute(
            "INSERT INTO shared_contribution_blocks VALUES(?,?)",
            (p["contributionId"], count))

    def _accepted_contribution(self, kind, event, p):
        """Apply one authority-signed disposition without trusting peer rewards.

        The fact carries only the exact contribution the authority already
        authenticated and reduced.  It cannot alter economy and it cannot add
        damage to a closed snapshot that omitted the contribution.
        """
        is_guild_battle = kind.startswith("guild_battle")
        entity = p["battleId"] if is_guild_battle else p["encounterId"]
        system_type = (
            "guild_battle" if is_guild_battle else p["encounterType"])
        row = self.store.db.execute(
            "SELECT system_type,authority,guild_id,epoch,state,opened_at,closes_at "
            "FROM shared_rounds WHERE entity_id=?", (entity,)).fetchone()
        if (not row or row[0] != system_type
                or row[1] != p["authority"] or row[3] != p["epoch"]):
            raise ValueError("accepted contribution round mismatch")
        if is_guild_battle and row[2] != p["guildId"]:
            raise ValueError("accepted Guild Battle guild mismatch")
        if event["origin"] != p["authority"]:
            raise PermissionError("accepted contribution must be signed by authority")
        if event["created_at"] != p["acceptedAt"]:
            raise ValueError("accepted contribution timestamp mismatch")
        if (not row[5] <= p["contributedAt"] <= row[6]
                or p["contributedAt"] > p["acceptedAt"]):
            raise ValueError("accepted contribution outside round window")
        expected = canonical_contribution_id(
            entity, p["epoch"], p["playerId"], p["nonce"])
        if p["contributionId"] != expected:
            raise ValueError("non-canonical accepted contribution ID")
        existing = self.store.db.execute(
            "SELECT entity_id,epoch,player_id,player_home,amount,created_at "
            "FROM shared_contributions WHERE contribution_id=?",
            (p["contributionId"],)).fetchone()
        values = (
            entity, p["epoch"], p["playerId"], p["playerHome"],
            p["amount"], p["contributedAt"],
        )
        if existing:
            if tuple(existing) != values:
                raise ValueError("accepted contribution ID collision")
            self._record_contribution_blocks(p, existing=True)
            return
        if row[4] != "open":
            raise ValueError("accepted contribution cannot change a closed round")
        if is_guild_battle:
            member = self.store.db.execute(
                "SELECT player_home,state FROM shared_guild_members "
                "WHERE guild_id=? AND player_id=?",
                (p["guildId"], p["playerId"]),
            ).fetchone()
            if not member or tuple(member) != (p["playerHome"], "active"):
                raise PermissionError(
                    "accepted Guild Battle contribution requires active membership")
        self.store.db.execute(
            "INSERT INTO shared_contributions VALUES(?,?,?,?,?,?,?)",
            (p["contributionId"], *values))
        self._record_contribution_blocks(p)

    def _round_close(self, kind, p, event):
        entity = p.get("battleId", p.get("encounterId")); row = self.store.db.execute("SELECT system_type,authority,guild_id,epoch,state,target,final_total,final_outcome FROM shared_rounds WHERE entity_id=?", (entity,)).fetchone()
        expected_system = "guild_battle" if kind.startswith("guild_battle") else p["encounterType"]
        if row and row[0] == expected_system and row[1] == p["authority"] and row[3] == p["epoch"] and row[4] == "closed" and row[6] == p["finalTotal"] and row[7] == p["outcome"]:return
        if not row or row[0] != expected_system or row[1] != p["authority"] or row[3] != p["epoch"] or row[4] != "open": raise ValueError("close round mismatch")
        total = self.store.db.execute("SELECT COALESCE(SUM(amount),0) FROM shared_contributions WHERE entity_id=? AND epoch=?", (entity, p["epoch"])).fetchone()[0]
        outcome = "cleared" if total >= row[5] else "failed"
        if p["finalTotal"] != total or p["outcome"] != outcome: raise ValueError("authority close does not match durable contributions")
        closes_at = self.store.db.execute("SELECT closes_at FROM shared_rounds WHERE entity_id=?", (entity,)).fetchone()[0]
        if outcome == "failed" and int(event["created_at"]) < closes_at: raise ValueError("failed round cannot close before deadline")
        self.store.db.execute("UPDATE shared_rounds SET state='closed',final_total=?,final_outcome=? WHERE entity_id=?", (total, outcome, entity))

    def round_snapshot(self, entity_id):
        row = self.store.db.execute("SELECT * FROM shared_rounds WHERE entity_id=?", (entity_id,)).fetchone()
        if not row: return None
        result = dict(row)
        result["contributionTotal"] = self.store.db.execute("SELECT COALESCE(SUM(amount),0) FROM shared_contributions WHERE entity_id=? AND epoch=?", (entity_id, row["epoch"])).fetchone()[0]
        return result
