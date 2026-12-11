"""Fail-closed federated Guild lifecycle and economy reducer.

This module is transport-neutral and intentionally does not grant or debit a
profile.  Player-home code must first commit the policy-derived debit under the
same ``operationId`` and then author the signed donation/feed event.  Reward
claims return a deterministic policy receipt for the route-local reward ledger.
No event accepts currency or reward quantities from a peer.
"""
from __future__ import annotations

import datetime as _datetime
import hashlib
import json
import os
import re
import sqlite3
import time

from federation_domains import split_player_id
from federation_store import canonical_json, event_hash, signing_bytes


PROTOCOL_VERSION = 1
MIN_TTL_SECONDS = 30
MAX_TTL_SECONDS = 7 * 86400
MAX_PAYLOAD_BYTES = 16 * 1024
ALGORITHMS = frozenset(("Ed25519", "ECDSA_P256_SHA256"))

KINDS = frozenset((
    "guild.application.submit", "guild.application.cancel", "guild.application.decide",
    "guild.invitation.issue", "guild.invitation.respond", "guild.invitation.finalize",
    "guild.master.transfer", "guild.settings.update", "guild.donation.record",
    "guild.feed.purchase", "guild.monster.purchase", "guild.monster.activate",
    "guild.monster.feed", "guild.attendance.record", "guild.reward.claim",
))

AUTHORITY_KINDS = frozenset((
    "guild.application.decide", "guild.invitation.issue", "guild.invitation.finalize",
    "guild.master.transfer", "guild.settings.update", "guild.monster.purchase",
    "guild.monster.activate", "guild.monster.feed",
))

COMMON_KEYS = frozenset((
    "protocolVersion", "operationId", "nonce", "guildId", "authority",
    "actorPlayerId", "actorHome", "occurredAt",
))

EXTRA_KEYS = {
    "guild.application.submit": {"applicationId", "expiresAt"},
    "guild.application.cancel": {"applicationId"},
    "guild.application.decide": {"applicationId", "decision", "expectedRevision"},
    "guild.invitation.issue": {"invitationId", "targetPlayerId", "targetHome", "expiresAt"},
    "guild.invitation.respond": {"invitationId", "response"},
    "guild.invitation.finalize": {"invitationId", "expectedRevision"},
    "guild.master.transfer": {"targetPlayerId", "expectedRevision"},
    "guild.settings.update": {"changes", "expectedRevision"},
    "guild.donation.record": {"tier", "debitReceiptId"},
    "guild.feed.purchase": {"feedType", "debitReceiptId"},
    "guild.monster.purchase": {"monsterId", "expectedRevision"},
    "guild.monster.activate": {"monsterId", "expectedRevision"},
    "guild.monster.feed": {"feedType", "quantity", "expectedRevision"},
    "guild.attendance.record": {"day"},
    "guild.reward.claim": {"rewardKey", "scope"},
}

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_OPERATION_ID = re.compile(r"^fgop1\.[0-9a-f]{64}$")
_EVENT_ID = re.compile(r"^fgevent1\.[0-9a-f]{64}$")
_LANGUAGE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,15}$")


def _text(value, name, maximum=160, allow_empty=False):
    if not isinstance(value, str):
        raise ValueError(f"{name} must be text")
    size = len(value.encode("utf-8"))
    if (not allow_empty and not value) or size > maximum:
        lower = 0 if allow_empty else 1
        raise ValueError(f"{name} must be {lower}-{maximum} UTF-8 bytes")
    return value


def _integer(value, name, minimum=0, maximum=2_147_483_647):
    if not isinstance(value, int) or isinstance(value, bool) or not minimum <= value <= maximum:
        raise ValueError(f"invalid {name}")
    return value


def _utc_day(timestamp):
    return _datetime.datetime.fromtimestamp(int(timestamp), _datetime.timezone.utc).date().isoformat()


def canonical_operation_id(guild_id, kind, actor_player_id, nonce):
    body = {
        "actor": _text(actor_player_id, "actorPlayerId"),
        "guild": _text(guild_id, "guildId"),
        "kind": _text(kind, "kind"),
        "nonce": _text(nonce, "nonce", 120),
    }
    return "fgop1." + hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


def canonical_event_id(destination, kind, guild_id, operation_id):
    body = {"destination": destination, "guild": guild_id, "kind": kind, "operation": operation_id}
    return "fgevent1." + hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


def load_policy(path=None):
    path = path or os.path.join(os.path.dirname(os.path.abspath(__file__)), "federation_guild_policy.json")
    with open(path, "r", encoding="utf-8") as handle:
        policy = json.load(handle)
    required = {"policyId", "policySource", "limits", "donationTiers", "feedPurchases",
                "feedEffects", "monsterPurchaseCosts", "monsterExperience", "rewards"}
    if set(policy) != required:
        raise ValueError("federation Guild policy has missing or unsupported sections")
    _text(policy["policyId"], "policyId", 120)
    limits = policy["limits"]
    for key in ("maxMembers", "maxPendingApplications", "maxPendingInvitations",
                "applicationLifetimeSeconds", "invitationLifetimeSeconds",
                "donationsPerMemberPerUtcDay", "feedPurchasesPerMemberPerUtcDay",
                "maxFeedInventoryPerType", "maxGuildGold", "maxContributionPerMember",
                "maxMonsterLevel", "maxBadge", "maxCommentUtf8Bytes", "maxNoticeUtf8Bytes"):
        _integer(limits.get(key), key, 1)
    if not policy["donationTiers"] or not policy["feedPurchases"] or not policy["rewards"]:
        raise ValueError("federation Guild policy tables may not be empty")
    return policy


class FederationGuildEngine:
    """SQLite-backed reducer for signed cross-server Guild operations."""

    def __init__(self, store, server_id, policy_path=None, clock=time.time):
        self.store = store
        self.server_id = _text(str(server_id), "serverId")
        self.clock = clock
        self.policy = load_policy(policy_path)
        self.policy_hash = hashlib.sha256(canonical_json(self.policy).encode("utf-8")).hexdigest()
        self._schema()

    def _schema(self):
        self.store.db.executescript("""
        CREATE TABLE IF NOT EXISTS fg_guilds(
          guild_id TEXT PRIMARY KEY, authority TEXT NOT NULL, epoch INTEGER NOT NULL,
          name TEXT NOT NULL, master_player_id TEXT NOT NULL, state TEXT NOT NULL,
          state_revision INTEGER NOT NULL, join_type INTEGER NOT NULL, language TEXT NOT NULL,
          badge INTEGER NOT NULL, comment TEXT NOT NULL, notice TEXT NOT NULL,
          guild_gold INTEGER NOT NULL, contribution_total INTEGER NOT NULL,
          active_monster_id INTEGER NOT NULL, created_at INTEGER NOT NULL,
          CHECK(state IN ('active','closed'))
        );
        CREATE TABLE IF NOT EXISTS fg_members(
          guild_id TEXT NOT NULL, player_id TEXT NOT NULL, player_home TEXT NOT NULL,
          role TEXT NOT NULL, joined_at INTEGER NOT NULL, contribution INTEGER NOT NULL DEFAULT 0,
          donation_total INTEGER NOT NULL DEFAULT 0, last_attendance_day TEXT,
          PRIMARY KEY(guild_id,player_id), CHECK(role IN ('master','member'))
        );
        CREATE TABLE IF NOT EXISTS fg_applications(
          application_id TEXT PRIMARY KEY, guild_id TEXT NOT NULL, applicant_player_id TEXT NOT NULL,
          applicant_home TEXT NOT NULL, state TEXT NOT NULL, created_at INTEGER NOT NULL,
          expires_at INTEGER NOT NULL, decided_at INTEGER,
          CHECK(state IN ('pending','accepted','declined','cancelled'))
        );
        CREATE INDEX IF NOT EXISTS fg_application_guild ON fg_applications(guild_id,state,created_at);
        CREATE TABLE IF NOT EXISTS fg_invitations(
          invitation_id TEXT PRIMARY KEY, guild_id TEXT NOT NULL, target_player_id TEXT NOT NULL,
          target_home TEXT NOT NULL, state TEXT NOT NULL, created_at INTEGER NOT NULL,
          expires_at INTEGER NOT NULL, responded_at INTEGER, finalized_at INTEGER,
          CHECK(state IN ('pending','accepted','declined','expired','finalized'))
        );
        CREATE INDEX IF NOT EXISTS fg_invitation_guild ON fg_invitations(guild_id,state,created_at);
        CREATE TABLE IF NOT EXISTS fg_feed_inventory(
          guild_id TEXT NOT NULL, feed_type TEXT NOT NULL, quantity INTEGER NOT NULL,
          PRIMARY KEY(guild_id,feed_type)
        );
        CREATE TABLE IF NOT EXISTS fg_monsters(
          guild_id TEXT NOT NULL, monster_id INTEGER NOT NULL, owned INTEGER NOT NULL,
          level INTEGER NOT NULL, exp INTEGER NOT NULL, PRIMARY KEY(guild_id,monster_id)
        );
        CREATE TABLE IF NOT EXISTS fg_daily_counters(
          guild_id TEXT NOT NULL, player_id TEXT NOT NULL, day TEXT NOT NULL,
          donation_count INTEGER NOT NULL DEFAULT 0, feed_purchase_count INTEGER NOT NULL DEFAULT 0,
          PRIMARY KEY(guild_id,player_id,day)
        );
        CREATE TABLE IF NOT EXISTS fg_economy_receipts(
          debit_receipt_id TEXT PRIMARY KEY, operation_id TEXT NOT NULL UNIQUE,
          guild_id TEXT NOT NULL, player_id TEXT NOT NULL, kind TEXT NOT NULL,
          selector TEXT NOT NULL, quote_hash TEXT NOT NULL, recorded_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS fg_reward_claims(
          claim_id TEXT PRIMARY KEY, operation_id TEXT NOT NULL UNIQUE, guild_id TEXT NOT NULL,
          player_id TEXT NOT NULL, player_home TEXT NOT NULL, reward_key TEXT NOT NULL,
          reward_scope TEXT NOT NULL, policy_id TEXT NOT NULL, policy_hash TEXT NOT NULL,
          reward_json TEXT NOT NULL, claimed_at INTEGER NOT NULL,
          UNIQUE(guild_id,player_id,reward_key,reward_scope)
        );
        CREATE TABLE IF NOT EXISTS fg_operations(
          operation_id TEXT PRIMARY KEY, kind TEXT NOT NULL, payload_hash TEXT NOT NULL,
          event_id TEXT NOT NULL, processed_at INTEGER NOT NULL
        );
        """)

    def bootstrap_guild(self, guild_id, authority, epoch, name, master_player_id,
                        created_at=None, join_type=0, language="en", badge=0,
                        comment="", notice=""):
        """Seed this lane from the existing shared Guild authority exactly once."""
        guild_id = _text(str(guild_id), "guildId")
        authority = _text(str(authority), "authority")
        name = _text(str(name), "name", 80)
        master_player_id = _text(str(master_player_id), "masterPlayerId")
        master_home, _ = split_player_id(master_player_id)
        if master_home != authority:
            raise PermissionError("initial Guild master must belong to the authority home")
        epoch = _integer(epoch, "epoch", 1)
        created_at = int(self.clock()) if created_at is None else _integer(created_at, "createdAt")
        settings = self._validated_settings({"joinType": join_type, "language": language,
                                             "badge": badge, "comment": comment, "notice": notice})
        self.store.db.execute("SAVEPOINT fg_bootstrap")
        try:
            row = self.store.db.execute("SELECT authority,epoch,name,master_player_id FROM fg_guilds WHERE guild_id=?", (guild_id,)).fetchone()
            identity = (authority, epoch, name, master_player_id)
            if row:
                if tuple(row) != identity:
                    raise ValueError("federation Guild bootstrap identity conflict")
                self.store.db.execute("RELEASE fg_bootstrap")
                return False
            self.store.db.execute(
                "INSERT INTO fg_guilds VALUES(?,?,?,?,?,'active',1,?,?,?,?,?,0,0,1,?)",
                (guild_id, authority, epoch, name, master_player_id, settings["joinType"],
                 settings["language"], settings["badge"], settings["comment"], settings["notice"], created_at),
            )
            self.store.db.execute("INSERT INTO fg_members VALUES(?,?,?,?,?,0,0,NULL)",
                                  (guild_id, master_player_id, master_home, "master", created_at))
            for feed_type in sorted(self.policy["feedEffects"]):
                self.store.db.execute("INSERT INTO fg_feed_inventory VALUES(?,?,0)", (guild_id, feed_type))
            self.store.db.execute("INSERT INTO fg_monsters VALUES(?,1,1,1,0)", (guild_id,))
            self.store.db.execute("RELEASE fg_bootstrap")
            return True
        except Exception:
            self.store.db.execute("ROLLBACK TO fg_bootstrap")
            self.store.db.execute("RELEASE fg_bootstrap")
            raise

    def economic_quote(self, kind, selector):
        if kind == "guild.donation.record":
            row = self.policy["donationTiers"].get(str(selector))
        elif kind == "guild.feed.purchase":
            row = self.policy["feedPurchases"].get(str(selector))
        else:
            raise ValueError("unsupported Guild economy quote kind")
        if not isinstance(row, dict):
            raise ValueError("unknown Guild economy policy selector")
        return {"policyId": self.policy["policyId"], "policyHash": self.policy_hash,
                "kind": kind, "selector": str(selector), **row}

    def author_event(self, destination, kind, guild_id, actor_player_id, nonce, fields, signer,
                     ttl_seconds=86400, created_at=None):
        """Build and sign one destination-specific event; this does not enqueue it."""
        if kind not in KINDS:
            raise ValueError("unsupported federation Guild event kind")
        if not MIN_TTL_SECONDS <= int(ttl_seconds) <= MAX_TTL_SECONDS:
            raise ValueError("invalid federation Guild event TTL")
        guild = self._guild(guild_id)
        actor_home, _ = split_player_id(actor_player_id)
        now = int(self.clock()) if created_at is None else int(created_at)
        operation_id = canonical_operation_id(str(guild_id), kind, str(actor_player_id), str(nonce))
        payload = {
            "protocolVersion": PROTOCOL_VERSION, "operationId": operation_id,
            "nonce": str(nonce), "guildId": str(guild_id), "authority": guild["authority"],
            "actorPlayerId": str(actor_player_id), "actorHome": actor_home, "occurredAt": now,
            **dict(fields),
        }
        self._validate_payload(kind, payload)
        event_id = canonical_event_id(str(destination), kind, str(guild_id), operation_id)
        digest = event_hash(actor_home if kind not in AUTHORITY_KINDS else guild["authority"],
                            str(destination), kind, str(guild_id), int(guild["epoch"]), payload)
        event = {
            "event_id": event_id, "event_hash": digest,
            "origin": actor_home if kind not in AUTHORITY_KINDS else guild["authority"],
            "destination": str(destination), "kind": kind, "entity_id": str(guild_id),
            "entity_version": int(guild["epoch"]), "payload": payload,
            "created_at": now, "expires_at": now + int(ttl_seconds),
            "signature_algorithm": getattr(signer, "algorithm", None),
        }
        if event["signature_algorithm"] not in ALGORITHMS or not callable(getattr(signer, "sign", None)):
            raise ValueError("unsupported federation Guild signer")
        event["signature"] = bytes(signer.sign(signing_bytes(event)))
        self._validate_envelope(event)
        return event

    def receive_verified(self, event, verify_signature):
        """Verify, ingest, and reduce an event atomically; exact retries return False."""
        self._validate_envelope(event)
        if event["destination"] != self.server_id:
            raise PermissionError("federation Guild event routed to wrong destination")
        if not callable(verify_signature) or not verify_signature(
                signing_bytes(event), event["signature"], event["signature_algorithm"], event["origin"]):
            raise PermissionError("federation Guild signature verification failed")
        self.store.db.execute("SAVEPOINT fg_receive")
        try:
            if not self.store.ingest_inbox(event):
                self.store.db.execute("RELEASE fg_receive")
                return False
            result = self._reduce(event)
            self.store.db.execute("RELEASE fg_receive")
            return result
        except Exception:
            self.store.db.execute("ROLLBACK TO fg_receive")
            self.store.db.execute("RELEASE fg_receive")
            raise

    def enqueue_authored(self, event):
        """Queue a locally authored signed event for the existing transport."""
        self._validate_envelope(event)
        if event["origin"] != self.server_id:
            raise PermissionError("only the event origin may enqueue a federation Guild event")
        normalized = dict(event, payload=canonical_json(event["payload"]))
        try:
            self.store._insert_event("outbox", normalized)
            return True
        except sqlite3.IntegrityError:
            row = self.store.db.execute(
                "SELECT event_hash FROM events WHERE direction='outbox' AND event_id=?",
                (event["event_id"],),
            ).fetchone()
            if row and row[0] == event["event_hash"]:
                return False
            raise ValueError("federation Guild outbox event collision")

    def _validate_envelope(self, event):
        required = {"event_id", "event_hash", "origin", "destination", "kind", "entity_id",
                    "entity_version", "payload", "created_at", "expires_at", "signature_algorithm", "signature"}
        if set(event) != required:
            raise ValueError("federation Guild envelope contains missing or unsupported fields")
        if event["kind"] not in KINDS or not _EVENT_ID.fullmatch(str(event["event_id"])):
            raise ValueError("invalid federation Guild event identity")
        now = int(self.clock())
        created = _integer(event["created_at"], "createdAt")
        expires = _integer(event["expires_at"], "expiresAt")
        if created > now + 300 or expires <= now or not MIN_TTL_SECONDS <= expires - created <= MAX_TTL_SECONDS:
            raise ValueError("invalid federation Guild event lifetime")
        payload = event["payload"] if isinstance(event["payload"], dict) else json.loads(event["payload"])
        if len(canonical_json(payload).encode("utf-8")) > MAX_PAYLOAD_BYTES:
            raise ValueError("federation Guild payload too large")
        self._validate_payload(event["kind"], payload)
        if payload["occurredAt"] != created or payload["guildId"] != event["entity_id"]:
            raise ValueError("federation Guild envelope/payload mismatch")
        expected_origin = payload["authority"] if event["kind"] in AUTHORITY_KINDS else payload["actorHome"]
        if event["origin"] != expected_origin:
            raise PermissionError("federation Guild event origin is not authorized for its kind")
        if event["entity_version"] < 1:
            raise ValueError("invalid federation Guild entity version")
        expected_hash = event_hash(event["origin"], event["destination"], event["kind"],
                                   event["entity_id"], event["entity_version"], payload)
        if not _HEX64.fullmatch(str(event["event_hash"])) or event["event_hash"] != expected_hash:
            raise ValueError("federation Guild event hash mismatch")
        if event["event_id"] != canonical_event_id(event["destination"], event["kind"],
                                                    event["entity_id"], payload["operationId"]):
            raise ValueError("non-canonical federation Guild event ID")
        if event["signature_algorithm"] not in ALGORITHMS or not isinstance(event["signature"], bytes) \
                or not 32 <= len(event["signature"]) <= 144:
            raise ValueError("missing or invalid federation Guild signature")

    def _validate_payload(self, kind, payload):
        if not isinstance(payload, dict) or set(payload) != COMMON_KEYS | EXTRA_KEYS[kind]:
            raise ValueError("federation Guild payload contains missing or unsupported fields")
        if payload["protocolVersion"] != PROTOCOL_VERSION:
            raise ValueError("incompatible federation Guild protocol")
        for key in ("guildId", "authority", "actorPlayerId", "actorHome", "nonce"):
            _text(payload[key], key, 120 if key == "nonce" else 160)
        _integer(payload["occurredAt"], "occurredAt")
        if split_player_id(payload["actorPlayerId"])[0] != payload["actorHome"]:
            raise PermissionError("federation Guild actor home mismatch")
        expected_op = canonical_operation_id(payload["guildId"], kind, payload["actorPlayerId"], payload["nonce"])
        if not _OPERATION_ID.fullmatch(payload["operationId"]) or payload["operationId"] != expected_op:
            raise ValueError("non-canonical federation Guild operation ID")
        if kind == "guild.application.submit":
            self._id_and_expiry(payload, "applicationId")
        elif kind == "guild.application.cancel":
            _text(payload["applicationId"], "applicationId")
        elif kind == "guild.application.decide":
            _text(payload["applicationId"], "applicationId")
            if payload["decision"] not in ("accept", "decline"): raise ValueError("invalid application decision")
            _integer(payload["expectedRevision"], "expectedRevision", 1)
        elif kind == "guild.invitation.issue":
            self._id_and_expiry(payload, "invitationId")
            for key in ("targetPlayerId", "targetHome"): _text(payload[key], key)
            if split_player_id(payload["targetPlayerId"])[0] != payload["targetHome"]:
                raise PermissionError("Guild invitation target home mismatch")
        elif kind == "guild.invitation.respond":
            _text(payload["invitationId"], "invitationId")
            if payload["response"] not in ("accept", "decline"): raise ValueError("invalid invitation response")
        elif kind == "guild.invitation.finalize":
            _text(payload["invitationId"], "invitationId"); _integer(payload["expectedRevision"], "expectedRevision", 1)
        elif kind == "guild.master.transfer":
            _text(payload["targetPlayerId"], "targetPlayerId"); _integer(payload["expectedRevision"], "expectedRevision", 1)
        elif kind == "guild.settings.update":
            _integer(payload["expectedRevision"], "expectedRevision", 1); self._validated_settings(payload["changes"], partial=True)
        elif kind == "guild.donation.record":
            if payload["tier"] not in self.policy["donationTiers"]: raise ValueError("unknown Guild donation tier")
            _text(payload["debitReceiptId"], "debitReceiptId", 200)
        elif kind == "guild.feed.purchase":
            if payload["feedType"] not in self.policy["feedPurchases"]: raise ValueError("unknown Guild feed purchase")
            _text(payload["debitReceiptId"], "debitReceiptId", 200)
        elif kind in ("guild.monster.purchase", "guild.monster.activate"):
            self._monster_id(payload["monsterId"]); _integer(payload["expectedRevision"], "expectedRevision", 1)
        elif kind == "guild.monster.feed":
            if payload["feedType"] not in self.policy["feedEffects"]: raise ValueError("unknown Guild feed type")
            _integer(payload["quantity"], "quantity", 1, 100); _integer(payload["expectedRevision"], "expectedRevision", 1)
        elif kind == "guild.attendance.record":
            if payload["day"] != _utc_day(payload["occurredAt"]): raise ValueError("Guild attendance day must match signed UTC event day")
        elif kind == "guild.reward.claim":
            if payload["rewardKey"] not in self.policy["rewards"]: raise ValueError("unknown Guild reward key")
            _text(payload["scope"], "scope", 40)

    def _id_and_expiry(self, payload, id_key):
        _text(payload[id_key], id_key)
        expires = _integer(payload["expiresAt"], "expiresAt")
        limit_key = "applicationLifetimeSeconds" if id_key == "applicationId" else "invitationLifetimeSeconds"
        if not payload["occurredAt"] < expires <= payload["occurredAt"] + self.policy["limits"][limit_key]:
            raise ValueError(f"invalid {id_key} lifetime")

    def _validated_settings(self, changes, partial=False):
        allowed = {"joinType", "language", "badge", "comment", "notice"}
        if not isinstance(changes, dict) or not changes or not set(changes).issubset(allowed):
            raise ValueError("invalid Guild settings change")
        if not partial and set(changes) != allowed:
            raise ValueError("complete Guild settings are required")
        result = dict(changes)
        limits = self.policy["limits"]
        if "joinType" in result: _integer(result["joinType"], "joinType", 0, 2)
        if "language" in result and not isinstance(result["language"], str) or \
                ("language" in result and not _LANGUAGE.fullmatch(result["language"])):
            raise ValueError("invalid Guild language")
        if "badge" in result: _integer(result["badge"], "badge", 0, limits["maxBadge"])
        if "comment" in result: _text(result["comment"], "comment", limits["maxCommentUtf8Bytes"], allow_empty=True)
        if "notice" in result: _text(result["notice"], "notice", limits["maxNoticeUtf8Bytes"], allow_empty=True)
        return result

    def _monster_id(self, value):
        monster_id = _integer(value, "monsterId", 1)
        if str(monster_id) not in self.policy["monsterPurchaseCosts"]:
            raise ValueError("unsupported Guild monster ID")
        return monster_id

    def _guild(self, guild_id):
        row = self.store.db.execute("SELECT * FROM fg_guilds WHERE guild_id=?", (str(guild_id),)).fetchone()
        if not row or row["state"] != "active":
            raise ValueError("unknown or inactive federation Guild")
        return row

    def _member(self, guild_id, player_id, required=True):
        row = self.store.db.execute("SELECT * FROM fg_members WHERE guild_id=? AND player_id=?", (guild_id, player_id)).fetchone()
        if required and not row:
            raise PermissionError("active Guild membership required")
        return row

    def _require_authority_actor(self, guild, payload):
        if payload["authority"] != guild["authority"]:
            raise PermissionError("federation Guild authority mismatch")
        actor = self._member(guild["guild_id"], payload["actorPlayerId"])
        if actor["role"] != "master" or payload["actorPlayerId"] != guild["master_player_id"]:
            raise PermissionError("Guild master authority required")
        if payload["actorHome"] != guild["authority"]:
            raise PermissionError("Guild master must be hosted by the authority server")

    def _expected_revision(self, guild, payload):
        if payload["expectedRevision"] != guild["state_revision"]:
            raise ValueError("stale federation Guild state revision")

    def _reduce(self, event):
        payload = event["payload"] if isinstance(event["payload"], dict) else json.loads(event["payload"])
        guild = self._guild(payload["guildId"])
        if payload["authority"] != guild["authority"] or int(event["entity_version"]) != guild["epoch"]:
            raise PermissionError("federation Guild authority epoch mismatch")
        payload_hash = hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()
        prior = self.store.db.execute("SELECT kind,payload_hash FROM fg_operations WHERE operation_id=?", (payload["operationId"],)).fetchone()
        if prior:
            if tuple(prior) != (event["kind"], payload_hash):
                raise ValueError("federation Guild operation ID collision")
            return False
        method = getattr(self, "_apply_" + event["kind"].replace("guild.", "").replace(".", "_"))
        result = method(guild, payload)
        self.store.db.execute("INSERT INTO fg_operations VALUES(?,?,?,?,?)",
                              (payload["operationId"], event["kind"], payload_hash,
                               event["event_id"], int(self.clock())))
        return result if result is not None else True

    def _apply_application_submit(self, guild, p):
        if self._member(guild["guild_id"], p["actorPlayerId"], required=False):
            raise ValueError("Guild member cannot apply")
        count = self.store.db.execute("SELECT COUNT(*) FROM fg_applications WHERE guild_id=? AND state='pending'", (guild["guild_id"],)).fetchone()[0]
        if count >= self.policy["limits"]["maxPendingApplications"]:
            raise ValueError("Guild pending application cap reached")
        self.store.db.execute("INSERT INTO fg_applications VALUES(?,?,?,?, 'pending',?,?,NULL)",
                              (p["applicationId"], guild["guild_id"], p["actorPlayerId"], p["actorHome"], p["occurredAt"], p["expiresAt"]))

    def _apply_application_cancel(self, guild, p):
        row = self.store.db.execute("SELECT applicant_player_id,state FROM fg_applications WHERE application_id=? AND guild_id=?",
                                    (p["applicationId"], guild["guild_id"])).fetchone()
        if not row or row[0] != p["actorPlayerId"] or row[1] != "pending":
            raise ValueError("application is not cancellable")
        self.store.db.execute("UPDATE fg_applications SET state='cancelled',decided_at=? WHERE application_id=?", (p["occurredAt"], p["applicationId"]))

    def _apply_application_decide(self, guild, p):
        self._require_authority_actor(guild, p); self._expected_revision(guild, p)
        row = self.store.db.execute("SELECT applicant_player_id,applicant_home,state,expires_at FROM fg_applications WHERE application_id=? AND guild_id=?",
                                    (p["applicationId"], guild["guild_id"])).fetchone()
        if not row or row[2] != "pending" or row[3] < p["occurredAt"]:
            raise ValueError("application is not decidable")
        state = "accepted" if p["decision"] == "accept" else "declined"
        if state == "accepted": self._add_member(guild, row[0], row[1], p["occurredAt"])
        self.store.db.execute("UPDATE fg_applications SET state=?,decided_at=? WHERE application_id=?", (state, p["occurredAt"], p["applicationId"]))
        self._bump_revision(guild)

    def _apply_invitation_issue(self, guild, p):
        self._require_authority_actor(guild, p)
        if self._member(guild["guild_id"], p["targetPlayerId"], required=False): raise ValueError("target is already a Guild member")
        count = self.store.db.execute("SELECT COUNT(*) FROM fg_invitations WHERE guild_id=? AND state IN ('pending','accepted')", (guild["guild_id"],)).fetchone()[0]
        if count >= self.policy["limits"]["maxPendingInvitations"]: raise ValueError("Guild pending invitation cap reached")
        self.store.db.execute("INSERT INTO fg_invitations VALUES(?,?,?,?, 'pending',?,?,NULL,NULL)",
                              (p["invitationId"], guild["guild_id"], p["targetPlayerId"], p["targetHome"], p["occurredAt"], p["expiresAt"]))

    def _apply_invitation_respond(self, guild, p):
        row = self.store.db.execute("SELECT target_player_id,target_home,state,expires_at FROM fg_invitations WHERE invitation_id=? AND guild_id=?",
                                    (p["invitationId"], guild["guild_id"])).fetchone()
        if not row or tuple(row[:2]) != (p["actorPlayerId"], p["actorHome"]) or row[2] != "pending" or row[3] < p["occurredAt"]:
            raise ValueError("invitation is not respondable")
        state = "accepted" if p["response"] == "accept" else "declined"
        self.store.db.execute("UPDATE fg_invitations SET state=?,responded_at=? WHERE invitation_id=?", (state, p["occurredAt"], p["invitationId"]))

    def _apply_invitation_finalize(self, guild, p):
        self._require_authority_actor(guild, p); self._expected_revision(guild, p)
        row = self.store.db.execute("SELECT target_player_id,target_home,state,expires_at FROM fg_invitations WHERE invitation_id=? AND guild_id=?",
                                    (p["invitationId"], guild["guild_id"])).fetchone()
        if not row or row[2] != "accepted" or row[3] < p["occurredAt"]: raise ValueError("invitation is not finalizable")
        self._add_member(guild, row[0], row[1], p["occurredAt"])
        self.store.db.execute("UPDATE fg_invitations SET state='finalized',finalized_at=? WHERE invitation_id=?", (p["occurredAt"], p["invitationId"]))
        self._bump_revision(guild)

    def _add_member(self, guild, player_id, player_home, joined_at):
        count = self.store.db.execute("SELECT COUNT(*) FROM fg_members WHERE guild_id=?", (guild["guild_id"],)).fetchone()[0]
        if count >= self.policy["limits"]["maxMembers"]: raise ValueError("Guild member cap reached")
        if self._member(guild["guild_id"], player_id, required=False): raise ValueError("player is already a Guild member")
        self.store.db.execute("INSERT INTO fg_members VALUES(?,?,?,?,?,0,0,NULL)",
                              (guild["guild_id"], player_id, player_home, "member", joined_at))

    def _apply_master_transfer(self, guild, p):
        self._require_authority_actor(guild, p); self._expected_revision(guild, p)
        target = self._member(guild["guild_id"], p["targetPlayerId"])
        if target["player_home"] != guild["authority"]:
            raise PermissionError("master transfer requires a target hosted by Guild authority")
        if target["player_id"] == guild["master_player_id"]: raise ValueError("target is already Guild master")
        self.store.db.execute("UPDATE fg_members SET role='member' WHERE guild_id=? AND player_id=?", (guild["guild_id"], guild["master_player_id"]))
        self.store.db.execute("UPDATE fg_members SET role='master' WHERE guild_id=? AND player_id=?", (guild["guild_id"], target["player_id"]))
        self.store.db.execute("UPDATE fg_guilds SET master_player_id=? WHERE guild_id=?", (target["player_id"], guild["guild_id"]))
        self._bump_revision(guild)

    def _apply_settings_update(self, guild, p):
        self._require_authority_actor(guild, p); self._expected_revision(guild, p)
        changes = self._validated_settings(p["changes"], partial=True)
        columns = {"joinType": "join_type", "language": "language", "badge": "badge", "comment": "comment", "notice": "notice"}
        assignments = ",".join(columns[key] + "=?" for key in sorted(changes))
        values = [changes[key] for key in sorted(changes)] + [guild["guild_id"]]
        self.store.db.execute(f"UPDATE fg_guilds SET {assignments} WHERE guild_id=?", values)
        self._bump_revision(guild)

    def _daily_counter(self, guild_id, player_id, day):
        self.store.db.execute("INSERT OR IGNORE INTO fg_daily_counters VALUES(?,?,?,0,0)", (guild_id, player_id, day))
        return self.store.db.execute("SELECT * FROM fg_daily_counters WHERE guild_id=? AND player_id=? AND day=?", (guild_id, player_id, day)).fetchone()

    def _record_economy_receipt(self, guild, p, kind, selector):
        quote = self.economic_quote(kind, selector)
        quote_hash = hashlib.sha256(canonical_json(quote).encode("utf-8")).hexdigest()
        row = self.store.db.execute("SELECT operation_id,quote_hash FROM fg_economy_receipts WHERE debit_receipt_id=?", (p["debitReceiptId"],)).fetchone()
        if row and tuple(row) != (p["operationId"], quote_hash): raise ValueError("Guild debit receipt collision")
        if row: return quote
        self.store.db.execute("INSERT INTO fg_economy_receipts VALUES(?,?,?,?,?,?,?,?)",
                              (p["debitReceiptId"], p["operationId"], guild["guild_id"], p["actorPlayerId"], kind, str(selector), quote_hash, p["occurredAt"]))
        return quote

    def _apply_donation_record(self, guild, p):
        member = self._member(guild["guild_id"], p["actorPlayerId"])
        day = _utc_day(p["occurredAt"]); counter = self._daily_counter(guild["guild_id"], member["player_id"], day)
        if counter["donation_count"] >= self.policy["limits"]["donationsPerMemberPerUtcDay"]: raise ValueError("daily Guild donation cap reached")
        quote = self._record_economy_receipt(guild, p, "guild.donation.record", p["tier"])
        new_gold = guild["guild_gold"] + quote["guildGold"]
        new_contribution = member["contribution"] + quote["contribution"]
        if new_gold > self.policy["limits"]["maxGuildGold"] or new_contribution > self.policy["limits"]["maxContributionPerMember"]:
            raise ValueError("Guild donation would exceed policy cap")
        self.store.db.execute("UPDATE fg_guilds SET guild_gold=?,contribution_total=contribution_total+? WHERE guild_id=?", (new_gold, quote["contribution"], guild["guild_id"]))
        self.store.db.execute("UPDATE fg_members SET contribution=?,donation_total=donation_total+? WHERE guild_id=? AND player_id=?", (new_contribution, quote["guildGold"], guild["guild_id"], member["player_id"]))
        self.store.db.execute("UPDATE fg_daily_counters SET donation_count=donation_count+1 WHERE guild_id=? AND player_id=? AND day=?", (guild["guild_id"], member["player_id"], day))
        return {"applied": True, "quote": quote}

    def _apply_feed_purchase(self, guild, p):
        member = self._member(guild["guild_id"], p["actorPlayerId"])
        day = _utc_day(p["occurredAt"]); counter = self._daily_counter(guild["guild_id"], member["player_id"], day)
        if counter["feed_purchase_count"] >= self.policy["limits"]["feedPurchasesPerMemberPerUtcDay"]: raise ValueError("daily Guild feed purchase cap reached")
        quote = self._record_economy_receipt(guild, p, "guild.feed.purchase", p["feedType"])
        current = self.store.db.execute("SELECT quantity FROM fg_feed_inventory WHERE guild_id=? AND feed_type=?", (guild["guild_id"], p["feedType"])).fetchone()[0]
        if current + quote["quantity"] > self.policy["limits"]["maxFeedInventoryPerType"]: raise ValueError("Guild feed inventory cap reached")
        self.store.db.execute("UPDATE fg_feed_inventory SET quantity=quantity+? WHERE guild_id=? AND feed_type=?", (quote["quantity"], guild["guild_id"], p["feedType"]))
        self.store.db.execute("UPDATE fg_daily_counters SET feed_purchase_count=feed_purchase_count+1 WHERE guild_id=? AND player_id=? AND day=?", (guild["guild_id"], member["player_id"], day))
        return {"applied": True, "quote": quote}

    def _apply_monster_purchase(self, guild, p):
        self._require_authority_actor(guild, p); self._expected_revision(guild, p)
        monster_id = self._monster_id(p["monsterId"]); cost = self.policy["monsterPurchaseCosts"][str(monster_id)]
        row = self.store.db.execute("SELECT owned FROM fg_monsters WHERE guild_id=? AND monster_id=?", (guild["guild_id"], monster_id)).fetchone()
        if row and row[0]: raise ValueError("Guild monster is already owned")
        if guild["guild_gold"] < cost: raise ValueError("not enough authoritative Guild gold")
        self.store.db.execute("INSERT INTO fg_monsters VALUES(?,?,1,1,0) ON CONFLICT(guild_id,monster_id) DO UPDATE SET owned=1", (guild["guild_id"], monster_id))
        self.store.db.execute("UPDATE fg_guilds SET guild_gold=guild_gold-? WHERE guild_id=?", (cost, guild["guild_id"]))
        self._bump_revision(guild)

    def _apply_monster_activate(self, guild, p):
        self._require_authority_actor(guild, p); self._expected_revision(guild, p)
        row = self.store.db.execute("SELECT owned FROM fg_monsters WHERE guild_id=? AND monster_id=?", (guild["guild_id"], p["monsterId"])).fetchone()
        if not row or not row[0]: raise ValueError("Guild monster is not owned")
        self.store.db.execute("UPDATE fg_guilds SET active_monster_id=? WHERE guild_id=?", (p["monsterId"], guild["guild_id"]))
        self._bump_revision(guild)

    def _apply_monster_feed(self, guild, p):
        self._require_authority_actor(guild, p); self._expected_revision(guild, p)
        inventory = self.store.db.execute("SELECT quantity FROM fg_feed_inventory WHERE guild_id=? AND feed_type=?", (guild["guild_id"], p["feedType"])).fetchone()[0]
        if inventory < p["quantity"]: raise ValueError("not enough authoritative Guild feed")
        monster = self.store.db.execute("SELECT level,exp FROM fg_monsters WHERE guild_id=? AND monster_id=?", (guild["guild_id"], guild["active_monster_id"])).fetchone()
        level, exp = int(monster[0]), int(monster[1]) + self.policy["feedEffects"][p["feedType"]]["exp"] * p["quantity"]
        maximum = self.policy["limits"]["maxMonsterLevel"]
        curve = self.policy["monsterExperience"]
        while level < maximum:
            needed = curve["baseExpToNextLevel"] + curve["additionalExpPerLevel"] * (level - 1)
            if exp < needed: break
            exp -= needed; level += 1
        if level >= maximum: exp = 0
        self.store.db.execute("UPDATE fg_feed_inventory SET quantity=quantity-? WHERE guild_id=? AND feed_type=?", (p["quantity"], guild["guild_id"], p["feedType"]))
        self.store.db.execute("UPDATE fg_monsters SET level=?,exp=? WHERE guild_id=? AND monster_id=?", (level, exp, guild["guild_id"], guild["active_monster_id"]))
        self._bump_revision(guild)
        return {"applied": True, "monsterId": guild["active_monster_id"], "level": level, "exp": exp}

    def _apply_attendance_record(self, guild, p):
        member = self._member(guild["guild_id"], p["actorPlayerId"])
        if member["last_attendance_day"] == p["day"]: raise ValueError("Guild attendance already recorded for UTC day")
        if member["last_attendance_day"] and member["last_attendance_day"] > p["day"]: raise ValueError("stale Guild attendance day")
        self.store.db.execute("UPDATE fg_members SET last_attendance_day=? WHERE guild_id=? AND player_id=?", (p["day"], guild["guild_id"], member["player_id"]))

    def _apply_reward_claim(self, guild, p):
        member = self._member(guild["guild_id"], p["actorPlayerId"])
        definition = self.policy["rewards"][p["rewardKey"]]
        eligibility = definition["eligibility"]
        if eligibility == "attendance_day":
            if p["scope"] != member["last_attendance_day"] or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", p["scope"]):
                raise ValueError("Guild attendance reward is not eligible for scope")
        elif eligibility == "contribution_threshold":
            if p["scope"] != "lifetime" or member["contribution"] < int(definition["threshold"]):
                raise ValueError("Guild contribution reward threshold not met")
        else:
            raise ValueError("unsupported Guild reward eligibility policy")
        reward_json = canonical_json(definition["reward"])
        claim_id = "fgclaim1." + hashlib.sha256(canonical_json({
            "guild": guild["guild_id"], "player": member["player_id"],
            "reward": p["rewardKey"], "scope": p["scope"], "policy": self.policy_hash,
        }).encode("utf-8")).hexdigest()
        try:
            self.store.db.execute("INSERT INTO fg_reward_claims VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                                  (claim_id, p["operationId"], guild["guild_id"], member["player_id"],
                                   member["player_home"], p["rewardKey"], p["scope"], self.policy["policyId"],
                                   self.policy_hash, reward_json, p["occurredAt"]))
        except Exception as exc:
            if "UNIQUE constraint failed" in str(exc): raise ValueError("Guild reward already claimed") from exc
            raise
        return self.claim_receipt(claim_id)

    def _bump_revision(self, guild):
        self.store.db.execute("UPDATE fg_guilds SET state_revision=state_revision+1 WHERE guild_id=?", (guild["guild_id"],))

    def claim_receipt(self, claim_id):
        row = self.store.db.execute("SELECT * FROM fg_reward_claims WHERE claim_id=?", (str(claim_id),)).fetchone()
        if not row: return None
        return {"claimId": row["claim_id"], "operationId": row["operation_id"],
                "guildId": row["guild_id"], "playerId": row["player_id"],
                "rewardKey": row["reward_key"], "scope": row["reward_scope"],
                "policyId": row["policy_id"], "policyHash": row["policy_hash"],
                "reward": json.loads(row["reward_json"]), "claimedAt": row["claimed_at"]}

    def snapshot(self, guild_id):
        guild = dict(self._guild(guild_id))
        guild["members"] = [dict(row) for row in self.store.db.execute(
            "SELECT * FROM fg_members WHERE guild_id=? ORDER BY role DESC,player_id", (str(guild_id),))]
        guild["applications"] = [dict(row) for row in self.store.db.execute(
            "SELECT * FROM fg_applications WHERE guild_id=? ORDER BY created_at,application_id", (str(guild_id),))]
        guild["invitations"] = [dict(row) for row in self.store.db.execute(
            "SELECT * FROM fg_invitations WHERE guild_id=? ORDER BY created_at,invitation_id", (str(guild_id),))]
        guild["feedInventory"] = {row["feed_type"]: row["quantity"] for row in self.store.db.execute(
            "SELECT * FROM fg_feed_inventory WHERE guild_id=?", (str(guild_id),))}
        guild["monsters"] = [dict(row) for row in self.store.db.execute(
            "SELECT * FROM fg_monsters WHERE guild_id=? ORDER BY monster_id", (str(guild_id),))]
        guild["policyId"] = self.policy["policyId"]
        guild["policyHash"] = self.policy_hash
        return guild

    def integrity_check(self):
        return self.store.integrity_check()
