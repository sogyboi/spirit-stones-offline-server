"""Recoverable, card-for-card federation trade protocol.

This module deliberately does not expose the archived APK's unsafe Trade
mutation endpoints.  It provides a signed-event state machine which can be
wired to the existing federation transport after both homes are paired.

The swap is staged before either card becomes usable by its new owner:

  offer -> accept -> prepare -> prepared ack -> commit -> committed ack
        -> final ack

Cancellation/expiry is allowed only before ``prepare``.  From ``prepare`` on,
recovery is forward-only: outgoing cards stay locked until both signed halves
finish.  That can temporarily block a card while a peer is offline, but avoids
silently losing or double-spending it.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
import uuid

from federation_domains import split_player_id
from federation_store import canonical_json, signing_bytes


PROTOCOL_VERSION = 1
TRADE_KINDS = frozenset((
    "trade.offer", "trade.accept", "trade.prepare", "trade.commit",
    "trade.ack", "trade.cancel",
))
PROFILE_CLASSES = frozenset(("canonical", "sandbox"))
PREPARED_STATES = frozenset(("prepared", "prepared_ack", "committed", "commit_ack", "completed"))
TERMINAL_STATES = frozenset(("cancelled", "expired", "completed"))
MAX_TRADE_TTL = 24 * 60 * 60
MIN_TRADE_TTL = 5 * 60
MAX_PAYLOAD_BYTES = 24 * 1024
_TOKEN_RE = re.compile(r"^tc1\.[0-9a-f]{64}$")


def _hash(value) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def canonical_trade_id(offerer_player: str, accepter_player: str, nonce: str) -> str:
    if not isinstance(nonce, str) or not 8 <= len(nonce) <= 160:
        raise ValueError("trade nonce must contain 8-160 characters")
    split_player_id(offerer_player)
    split_player_id(accepter_player)
    body = {"domain": "spirit-stones-card-trade-v1", "offerer": offerer_player,
            "accepter": accepter_player, "nonce": nonce}
    return "tr1." + hashlib.sha256(canonical_json(body).encode()).hexdigest()


def _card_key(card: dict) -> str:
    for name in ("itemKey", "cardKey", "key"):
        value = card.get(name)
        if isinstance(value, str) and value:
            return value
    raise ValueError("card has no stable local key")


def _item_equipped(slot) -> bool:
    return isinstance(slot, dict) and int(slot.get("itemId", slot.get("ITEM_ID", slot.get("id", 0))) or 0) != 0


def _provenance_token(provenance: dict) -> str:
    required = {"originHome", "originPlayer", "instanceId"}
    if not isinstance(provenance, dict) or set(provenance) != required:
        raise ValueError("invalid card provenance")
    if split_player_id(provenance["originPlayer"])[0] != provenance["originHome"]:
        raise PermissionError("card provenance home mismatch")
    for value in provenance.values():
        if not isinstance(value, str) or not value or len(value) > 200:
            raise ValueError("invalid card provenance component")
    return "tc1." + hashlib.sha256(canonical_json({"domain": "spirit-stones-card-token-v1", **provenance}).encode()).hexdigest()


def validate_card_descriptor(value: dict, expected_owner: str | None = None) -> dict:
    required = {"tokenId", "ownerPlayer", "ownerHome", "provenance", "cardId", "level", "grade", "class"}
    if not isinstance(value, dict) or set(value) != required:
        raise ValueError("trade card descriptor contains unsupported fields")
    owner = value["ownerPlayer"]
    if not isinstance(owner, str) or split_player_id(owner)[0] != value["ownerHome"]:
        raise PermissionError("trade card owner/home mismatch")
    if expected_owner is not None and owner != expected_owner:
        raise PermissionError("trade card is owned by another player")
    if value["tokenId"] != _provenance_token(value["provenance"]) or not _TOKEN_RE.fullmatch(value["tokenId"]):
        raise PermissionError("trade card token/provenance mismatch")
    for name, low, high in (("cardId", 1, 2_147_483_647), ("level", 1, 10_000),
                            ("grade", 0, 100), ("class", 1, 4)):
        field = value[name]
        if not isinstance(field, int) or isinstance(field, bool) or not low <= field <= high:
            raise ValueError("invalid trade card " + name)
    return value


class JsonCardInventory:
    """Crash-recoverable progression JSON escrow adapter.

    ``template_resolver(card_id)`` must return a locally trusted card template.
    Peer-supplied ATK/HP or arbitrary JSON is never copied into inventory.  The
    resolver may be backed by the recovered APK card catalog.  If it is absent,
    incoming finalization fails closed while reservations remain recoverable.

    The optional ``mutation_lock`` must be the same lock used by the embedding
    game server.  Without a shared serializer this adapter is suitable only for
    an isolated coordinator process/test; callers must not race server.py writes.
    """

    def __init__(self, store, progression_path: str, player_id: str, template_resolver=None,
                 mutation_lock=None, clock=time.time):
        self.store, self.path, self.player_id = store, progression_path, player_id
        self.home_server = split_player_id(player_id)[0]
        self.template_resolver = template_resolver
        self.lock = mutation_lock or threading.RLock()
        self.clock = clock
        store.db.executescript("""
        CREATE TABLE IF NOT EXISTS trade_inventory_reservations(
          trade_id TEXT PRIMARY KEY, owner_player TEXT NOT NULL, token_id TEXT NOT NULL,
          card_key TEXT NOT NULL, descriptor TEXT NOT NULL, state TEXT NOT NULL,
          staged_descriptor TEXT, updated_at INTEGER NOT NULL
        );
        """)

    def _read(self):
        with open(self.path, "r", encoding="utf-8") as handle:
            state = json.load(handle)
        if not isinstance(state, dict):
            raise ValueError("progression state must be an object")
        return state

    def _write(self, state):
        tmp = self.path + "." + uuid.uuid4().hex + ".trade.tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(state, handle, indent=2, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, self.path)

    def _cards(self, state):
        cards = state.setdefault("inventory", {}).setdefault("cards", [])
        if not isinstance(cards, list):
            raise ValueError("inventory.cards must be a list")
        return cards

    def _find(self, state, reference):
        reference = str(reference)
        found = [card for card in self._cards(state) if _card_key(card) == reference or card.get("federationTokenId") == reference]
        if len(found) != 1:
            raise ValueError("trade card reference must resolve to exactly one owned card")
        return found[0]

    def _party_keys(self, state):
        result = set()
        for slots in state.get("parties", {}).values():
            if isinstance(slots, list):
                result.update(str(value) for value in slots if value)
            elif isinstance(slots, dict) and isinstance(slots.get("party"), list):
                for row in slots["party"]:
                    if isinstance(row, dict):
                        value = row.get("cardKey") or row.get("itemKey") or row.get("key")
                        if value:
                            result.add(str(value))
        return result

    def _assert_eligible(self, card, state, trade_id=None):
        key = _card_key(card)
        if key in self._party_keys(state) or bool(card.get("leader")):
            raise PermissionError("party or leader cards cannot be traded")
        if any(bool(card.get(name)) for name in ("archive", "archived", "inArchive", "material", "isMaterial", "nonCombat")):
            raise PermissionError("archive, material, or noncombat cards cannot be traded")
        category = str(card.get("category", card.get("cardType", ""))).strip().lower()
        if category in ("archive", "material", "item", "noncombat", "support"):
            raise PermissionError("noncombat cards cannot be traded")
        card_class = int(card.get("class", card.get("itemClass", card.get("CLASS", 0))) or 0)
        if card_class not in (1, 2, 3, 4):
            raise PermissionError("only combat cards can be traded")
        if int(card.get("cardId", card.get("CARD_ID", card.get("id", 0))) or 0) <= 0:
            raise ValueError("card has no valid catalog ID")
        active_lock = card.get("federationTradeLock")
        if active_lock and active_lock != trade_id:
            raise PermissionError("card is already in another trade")
        if not active_lock and any(bool(card.get(name)) for name in ("lock", "locked", "isLocked")):
            raise PermissionError("locked cards cannot be traded")
        if _item_equipped(card.get("itemSlot1")) or _item_equipped(card.get("itemSlot2")):
            raise PermissionError("cards with equipped items cannot be traded")
        return key

    def _ensure_provenance(self, card):
        provenance = card.get("federationProvenance")
        if provenance is None:
            provenance = {
                "originHome": self.home_server,
                "originPlayer": self.player_id,
                "instanceId": str(uuid.uuid4()),
            }
            card["federationProvenance"] = provenance
        token = _provenance_token(provenance)
        prior = card.get("federationTokenId")
        if prior not in (None, token):
            raise PermissionError("card token does not match immutable provenance")
        card["federationTokenId"] = token
        return provenance, token

    def reserve(self, trade_id, reference):
        with self.lock:
            existing = self.store.db.execute(
                "SELECT descriptor,state FROM trade_inventory_reservations WHERE trade_id=?", (trade_id,)
            ).fetchone()
            if existing:
                if existing[1] in ("reserved", "staged", "finalizing", "finalized"):
                    return json.loads(existing[0])
                raise ValueError("trade reservation is not reusable")
            state = self._read()
            card = self._find(state, reference)
            key = self._assert_eligible(card, state, trade_id)
            provenance, token = self._ensure_provenance(card)
            duplicate = [row for row in self._cards(state) if row is not card and row.get("federationTokenId") == token]
            if duplicate:
                raise PermissionError("duplicate global card token in local inventory")
            active = self.store.db.execute(
                "SELECT trade_id FROM trade_inventory_reservations WHERE token_id=? "
                "AND state NOT IN ('released','aborted','finalized')",
                (token,),
            ).fetchone()
            if active:
                raise PermissionError("global card token is reserved by another trade")
            descriptor = {
                "tokenId": token,
                "ownerPlayer": self.player_id,
                "ownerHome": self.home_server,
                "provenance": provenance,
                "cardId": int(card.get("cardId", card.get("CARD_ID", card.get("id", 0)))),
                "level": max(1, int(card.get("level", card.get("lv", 1)) or 1)),
                "grade": max(0, int(card.get("grade", card.get("GRADE", 0)) or 0)),
                "class": int(card.get("class", card.get("itemClass", card.get("CLASS", 0))) or 0),
            }
            validate_card_descriptor(descriptor, self.player_id)
            now = int(self.clock())
            self.store.db.execute(
                "INSERT INTO trade_inventory_reservations VALUES(?,?,?,?,?,'reserving',NULL,?)",
                (trade_id, self.player_id, token, key, canonical_json(descriptor), now),
            )
            card["federationTradeLock"] = trade_id
            card["federationTradePriorLock"] = int(card.get("lock", 0) or 0)
            card["lock"] = 1
            self._write(state)
            self.store.db.execute(
                "UPDATE trade_inventory_reservations SET state='reserved',updated_at=? WHERE trade_id=?",
                (now, trade_id),
            )
            return descriptor

    def descriptor(self, trade_id):
        row = self.store.db.execute(
            "SELECT descriptor FROM trade_inventory_reservations WHERE trade_id=? AND state NOT IN ('released','aborted')",
            (trade_id,),
        ).fetchone()
        if not row:
            raise ValueError("trade reservation is unavailable")
        return json.loads(row[0])

    def ensure_reserved(self, trade_id, expected_token):
        row = self.store.db.execute(
            "SELECT token_id,state FROM trade_inventory_reservations WHERE trade_id=?", (trade_id,)
        ).fetchone()
        if not row or row[0] != expected_token or row[1] not in ("reserved", "staged", "finalizing", "finalized"):
            raise PermissionError("local card reservation is not durable")
        if row[1] == "finalized":
            return True
        with self.lock:
            state = self._read()
            matches = [card for card in self._cards(state) if card.get("federationTokenId") == expected_token]
            if len(matches) != 1 or matches[0].get("federationTradeLock") != trade_id:
                raise PermissionError("reserved card is no longer locked in inventory")
        return True

    def stage(self, trade_id, incoming_descriptor):
        validate_card_descriptor(incoming_descriptor)
        row = self.store.db.execute(
            "SELECT token_id,state,staged_descriptor FROM trade_inventory_reservations WHERE trade_id=?", (trade_id,)
        ).fetchone()
        if not row or row[1] not in ("reserved", "staged"):
            raise ValueError("trade must have a local reservation before staging")
        encoded = canonical_json(incoming_descriptor)
        if row[2] is not None and row[2] != encoded:
            raise ValueError("trade incoming card changed after staging")
        if row[0] == incoming_descriptor["tokenId"]:
            raise ValueError("a card cannot be traded for itself")
        self.store.db.execute(
            "UPDATE trade_inventory_reservations SET state='staged',staged_descriptor=?,updated_at=? WHERE trade_id=?",
            (encoded, int(self.clock()), trade_id),
        )
        return row[2] is None

    def _build_incoming(self, state, descriptor, trade_id):
        if self.template_resolver is None:
            raise RuntimeError("trusted card template resolver is required to finalize a trade")
        template = self.template_resolver(int(descriptor["cardId"]))
        if not isinstance(template, dict):
            raise ValueError("unknown incoming card catalog ID")
        card = json.loads(json.dumps(template))
        if int(card.get("cardId", card.get("CARD_ID", card.get("id", 0))) or 0) != descriptor["cardId"]:
            raise PermissionError("trusted card template ID mismatch")
        used = {_card_key(row) for row in self._cards(state)}
        base = "federated-" + descriptor["tokenId"][4:20]
        key = base
        index = 1
        while key in used:
            index += 1
            key = base + "-" + str(index)
        card.update({
            "itemKey": key, "cardKey": key, "key": key,
            "cardId": descriptor["cardId"], "level": descriptor["level"], "lv": descriptor["level"],
            "grade": descriptor["grade"], "class": descriptor["class"], "itemClass": descriptor["class"],
            "lock": 0, "trade": False, "leader": 0,
            "itemSlot1": {"itemId": 0, "atk": 0, "hp": 0},
            "itemSlot2": {"itemId": 0, "atk": 0, "hp": 0},
            "federationProvenance": descriptor["provenance"],
            "federationTokenId": descriptor["tokenId"],
            "federationReceivedByTrade": trade_id,
        })
        card.pop("federationTradeLock", None)
        card.pop("federationTradePriorLock", None)
        return card

    def finalize(self, trade_id):
        with self.lock:
            row = self.store.db.execute(
                "SELECT token_id,state,staged_descriptor FROM trade_inventory_reservations WHERE trade_id=?", (trade_id,)
            ).fetchone()
            if not row or not row[2]:
                raise ValueError("trade is not staged locally")
            if row[1] == "finalized":
                return False
            incoming = json.loads(row[2])
            validate_card_descriptor(incoming)
            state = self._read()
            receipts = state.setdefault("federationTradeReceipts", {})
            receipt = receipts.get(trade_id)
            if receipt:
                if receipt.get("outgoingToken") != row[0] or receipt.get("incomingToken") != incoming["tokenId"]:
                    raise PermissionError("trade receipt conflicts with durable reservation")
                self.store.db.execute(
                    "UPDATE trade_inventory_reservations SET state='finalized',updated_at=? WHERE trade_id=?",
                    (int(self.clock()), trade_id),
                )
                return False
            outgoing = [card for card in self._cards(state) if card.get("federationTokenId") == row[0]]
            if len(outgoing) != 1 or outgoing[0].get("federationTradeLock") != trade_id:
                raise PermissionError("outgoing card is not uniquely escrowed")
            if any(card.get("federationTokenId") == incoming["tokenId"] for card in self._cards(state)):
                raise PermissionError("incoming global card token already exists locally")
            self.store.db.execute(
                "UPDATE trade_inventory_reservations SET state='finalizing',updated_at=? WHERE trade_id=?",
                (int(self.clock()), trade_id),
            )
            self._cards(state).remove(outgoing[0])
            self._cards(state).append(self._build_incoming(state, incoming, trade_id))
            receipts[trade_id] = {"outgoingToken": row[0], "incomingToken": incoming["tokenId"],
                                  "finalizedAt": int(self.clock())}
            self._write(state)
            self.store.db.execute(
                "UPDATE trade_inventory_reservations SET state='finalized',updated_at=? WHERE trade_id=?",
                (int(self.clock()), trade_id),
            )
            return True

    def release(self, trade_id):
        with self.lock:
            row = self.store.db.execute(
                "SELECT token_id,state FROM trade_inventory_reservations WHERE trade_id=?", (trade_id,)
            ).fetchone()
            if not row:
                return False
            if row[1] in ("released", "aborted"):
                return False
            if row[1] in ("staged", "finalizing", "finalized"):
                raise PermissionError("prepared/staged trades recover forward and cannot release escrow")
            state = self._read()
            matches = [card for card in self._cards(state) if card.get("federationTokenId") == row[0]]
            if len(matches) == 1 and matches[0].get("federationTradeLock") == trade_id:
                card = matches[0]
                card["lock"] = int(card.pop("federationTradePriorLock", 0) or 0)
                card.pop("federationTradeLock", None)
                self._write(state)
            self.store.db.execute(
                "UPDATE trade_inventory_reservations SET state='released',updated_at=? WHERE trade_id=?",
                (int(self.clock()), trade_id),
            )
            return True

    def recover(self):
        """Finish interrupted JSON/SQLite transitions; never guesses a commit."""
        recovered = 0
        with self.lock:
            state = self._read()
            receipts = state.get("federationTradeReceipts", {})
            for row in self.store.db.execute(
                "SELECT trade_id,token_id,state FROM trade_inventory_reservations WHERE state IN ('reserving','finalizing')"
            ).fetchall():
                if row[2] == "finalizing" and row[0] in receipts:
                    self.store.db.execute(
                        "UPDATE trade_inventory_reservations SET state='finalized',updated_at=? WHERE trade_id=?",
                        (int(self.clock()), row[0]),
                    )
                    recovered += 1
                elif row[2] == "reserving":
                    matches = [card for card in self._cards(state) if card.get("federationTokenId") == row[1]
                               and card.get("federationTradeLock") == row[0]]
                    if len(matches) == 1:
                        self.store.db.execute(
                            "UPDATE trade_inventory_reservations SET state='reserved',updated_at=? WHERE trade_id=?",
                            (int(self.clock()), row[0]),
                        )
                        recovered += 1
                    else:
                        self.store.db.execute(
                            "UPDATE trade_inventory_reservations SET state='aborted',updated_at=? WHERE trade_id=?",
                            (int(self.clock()), row[0]),
                        )
                        recovered += 1
        return recovered


class TradeEngine:
    def __init__(self, store, server_id: str, local_player_id: str, inventory: JsonCardInventory,
                 signer=None, profile_class="canonical", clock=time.time):
        if profile_class not in PROFILE_CLASSES:
            raise ValueError("invalid trade profile class")
        if split_player_id(local_player_id)[0] != server_id:
            raise PermissionError("local trade player is not owned by this home")
        self.store, self.server_id, self.local_player_id = store, server_id, local_player_id
        self.inventory, self.signer, self.profile_class, self.clock = inventory, signer, profile_class, clock
        store.db.executescript("""
        CREATE TABLE IF NOT EXISTS federation_trades(
          trade_id TEXT PRIMARY KEY, profile_class TEXT NOT NULL, authority_home TEXT NOT NULL,
          offerer_player TEXT NOT NULL, offerer_home TEXT NOT NULL, accepter_player TEXT NOT NULL,
          accepter_home TEXT NOT NULL, state TEXT NOT NULL, version INTEGER NOT NULL,
          created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, record TEXT NOT NULL,
          updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS federation_trade_processed(
          event_id TEXT PRIMARY KEY, event_hash TEXT NOT NULL, processed_at INTEGER NOT NULL
        );
        """)
        inventory.recover()

    def _friend(self, a, b):
        pair = ":".join(sorted((a, b)))
        row = self.store.db.execute("SELECT state FROM domain_friends WHERE pair_id=?", (pair,)).fetchone()
        return bool(row and row[0] == "accepted")

    def emit(self, destination, kind, trade_id, version, payload, ttl_seconds=7 * 86400):
        if kind not in TRADE_KINDS:
            raise ValueError("unsupported trade event kind")
        payload = dict(payload, protocolVersion=PROTOCOL_VERSION)
        self._validate_payload(kind, payload)
        event = self.store.enqueue_outbox(
            self.server_id, destination, kind, trade_id, int(version), payload,
            created_at=int(self.clock()), expires_at=int(self.clock()) + int(ttl_seconds),
        )
        if self.signer is not None:
            algorithm = getattr(self.signer, "algorithm", "Ed25519")
            signature = self.signer.sign(signing_bytes(event))
            event["signature"], event["signature_algorithm"] = signature, algorithm
            self.store.db.execute(
                "UPDATE events SET signature=?,signature_algorithm=? WHERE event_id=?",
                (signature, algorithm, event["event_id"]),
            )
        return event

    def _author_event(self, destination, kind, trade_id, version, payload, ttl_seconds=7 * 86400):
        """Atomically persist/sign/apply one locally authored protocol event."""
        self.store.db.execute("SAVEPOINT trade_author")
        try:
            event = self.emit(destination, kind, trade_id, version, payload, ttl_seconds)
            self.apply_local(event)
            self.store.db.execute("RELEASE trade_author")
            return event
        except Exception:
            self.store.db.execute("ROLLBACK TO trade_author")
            self.store.db.execute("RELEASE trade_author")
            raise

    def receive(self, event):
        if event.get("kind") not in TRADE_KINDS:
            raise ValueError("unsupported trade event kind")
        if int(event.get("expires_at") or 0) <= int(self.clock()):
            raise ValueError("expired trade transport event")
        payload = event["payload"] if isinstance(event["payload"], dict) else json.loads(event["payload"])
        self._validate_payload(event["kind"], payload)
        self.store.db.execute("SAVEPOINT trade_receive")
        try:
            inserted = self.store.ingest_inbox(event)
            if not inserted:
                self.store.db.execute("RELEASE trade_receive")
                return False
            result = self._reduce(event, payload, receiving=True)
            self.store.db.execute("RELEASE trade_receive")
            return result
        except Exception:
            self.store.db.execute("ROLLBACK TO trade_receive")
            self.store.db.execute("RELEASE trade_receive")
            raise

    def apply_local(self, event):
        if event.get("origin") != self.server_id:
            raise PermissionError("cannot locally apply a foreign trade event")
        payload = event["payload"] if isinstance(event["payload"], dict) else json.loads(event["payload"])
        self._validate_payload(event["kind"], payload)
        return self._reduce(event, payload, receiving=False)

    def _validate_payload(self, kind, payload):
        if payload.get("protocolVersion") != PROTOCOL_VERSION:
            raise ValueError("incompatible trade protocol")
        if len(canonical_json(payload).encode("utf-8")) > MAX_PAYLOAD_BYTES:
            raise ValueError("trade payload too large")
        required = {
            "trade.offer": {"protocolVersion", "tradeId", "nonce", "authorityHome", "offererPlayer", "offererHome",
                            "accepterPlayer", "accepterHome", "profileClass", "offeredCard", "createdAt", "expiresAt"},
            "trade.accept": {"protocolVersion", "tradeId", "offerHash", "acceptedCard", "acceptedAt"},
            "trade.prepare": {"protocolVersion", "tradeId", "offerHash", "acceptHash", "preparedAt"},
            "trade.commit": {"protocolVersion", "tradeId", "prepareHash", "committedAt"},
            "trade.ack": {"protocolVersion", "tradeId", "phase", "phaseHash", "acknowledgedAt"},
            "trade.cancel": {"protocolVersion", "tradeId", "reason", "cancelledAt"},
        }[kind]
        if set(payload) != required:
            raise ValueError("trade payload contains unsupported fields")
        if not isinstance(payload.get("tradeId"), str) or not re.fullmatch(r"tr1\.[0-9a-f]{64}", payload["tradeId"]):
            raise ValueError("invalid trade ID")
        if kind == "trade.offer":
            for name in ("authorityHome", "offererPlayer", "offererHome", "accepterPlayer", "accepterHome"):
                if not isinstance(payload[name], str) or not payload[name] or len(payload[name]) > 240:
                    raise ValueError("invalid trade participant")
            if payload["authorityHome"] != payload["offererHome"] or split_player_id(payload["offererPlayer"])[0] != payload["offererHome"] or split_player_id(payload["accepterPlayer"])[0] != payload["accepterHome"]:
                raise PermissionError("trade participant/home mismatch")
            if payload["profileClass"] not in PROFILE_CLASSES:
                raise ValueError("invalid trade profile class")
            if payload["tradeId"] != canonical_trade_id(payload["offererPlayer"], payload["accepterPlayer"], payload["nonce"]):
                raise PermissionError("non-canonical trade ID")
            validate_card_descriptor(payload["offeredCard"], payload["offererPlayer"])
            created, expires = payload["createdAt"], payload["expiresAt"]
            if not isinstance(created, int) or not isinstance(expires, int) or not MIN_TRADE_TTL <= expires - created <= MAX_TRADE_TTL:
                raise ValueError("invalid trade lifetime")
        elif kind == "trade.accept":
            validate_card_descriptor(payload["acceptedCard"])
            if not re.fullmatch(r"[0-9a-f]{64}", payload["offerHash"]):
                raise ValueError("invalid offer hash")
        elif kind == "trade.prepare":
            if not all(re.fullmatch(r"[0-9a-f]{64}", payload[name]) for name in ("offerHash", "acceptHash")):
                raise ValueError("invalid prepare hash")
        elif kind == "trade.commit":
            if not re.fullmatch(r"[0-9a-f]{64}", payload["prepareHash"]):
                raise ValueError("invalid prepare hash")
        elif kind == "trade.ack":
            if payload["phase"] not in ("prepared", "committed", "finalized") or not re.fullmatch(r"[0-9a-f]{64}", payload["phaseHash"]):
                raise ValueError("invalid trade acknowledgement")
        else:
            if not isinstance(payload["reason"], str) or not 1 <= len(payload["reason"]) <= 120:
                raise ValueError("invalid trade cancellation reason")
        timestamp = next((payload[name] for name in ("acceptedAt", "preparedAt", "committedAt", "acknowledgedAt", "cancelledAt") if name in payload), None)
        if timestamp is not None and (not isinstance(timestamp, int) or timestamp > int(self.clock()) + 300):
            raise ValueError("invalid trade event timestamp")

    def _row(self, trade_id):
        row = self.store.db.execute("SELECT * FROM federation_trades WHERE trade_id=?", (trade_id,)).fetchone()
        return row, (json.loads(row[11]) if row else None)

    def _save(self, trade_id, state, version, record):
        self.store.db.execute(
            "UPDATE federation_trades SET state=?,version=?,record=?,updated_at=? WHERE trade_id=?",
            (state, int(version), canonical_json(record), int(self.clock()), trade_id),
        )

    def _reduce(self, event, payload, receiving):
        if event["entity_id"] != payload["tradeId"]:
            raise ValueError("trade event/entity mismatch")
        prior = self.store.db.execute("SELECT event_hash FROM federation_trade_processed WHERE event_id=?", (event["event_id"],)).fetchone()
        if prior:
            if prior[0] != event["event_hash"]:
                raise ValueError("trade event ID replayed with different content")
            return False
        kind, version, now = event["kind"], int(event["entity_version"]), int(self.clock())
        row, record = self._row(payload["tradeId"])
        if kind == "trade.offer":
            if row or version != 1:
                raise ValueError("trade offer requires a new transaction at version 1")
            if event["origin"] != payload["offererHome"] or event["destination"] != payload["accepterHome"]:
                raise PermissionError("trade offer routing mismatch")
            if receiving and (payload["accepterHome"] != self.server_id or payload["accepterPlayer"] != self.local_player_id):
                raise PermissionError("trade offer is for another local profile")
            if payload["profileClass"] != self.profile_class:
                raise PermissionError("canonical and sandbox trades are isolated")
            if payload["expiresAt"] <= now or payload["createdAt"] > now + 300:
                raise ValueError("expired or future trade offer")
            if not self._friend(payload["offererPlayer"], payload["accepterPlayer"]):
                raise PermissionError("card trading requires accepted friendship")
            record = {"offer": payload}
            self.store.db.execute(
                "INSERT INTO federation_trades VALUES(?,?,?,?,?,?,?,'offered',1,?,?,?,?)",
                (payload["tradeId"], payload["profileClass"], payload["authorityHome"], payload["offererPlayer"],
                 payload["offererHome"], payload["accepterPlayer"], payload["accepterHome"],
                 payload["createdAt"], payload["expiresAt"], canonical_json(record), now),
            )
        else:
            if not row or row[1] != self.profile_class:
                raise ValueError("unknown trade transaction")
            if row[10] <= now and row[7] not in PREPARED_STATES and kind != "trade.cancel":
                raise ValueError("trade expired before prepare")
            offer = record["offer"]
            offer_hash = _hash(offer)
            if kind == "trade.accept":
                if row[7] != "offered" or version != 2 or event["origin"] != row[6] or event["destination"] != row[4]:
                    raise ValueError("trade accept requires offered state and accepter routing")
                validate_card_descriptor(payload["acceptedCard"], row[5])
                if payload["offerHash"] != offer_hash:
                    raise ValueError("trade accept references another offer")
                if payload["acceptedCard"]["tokenId"] == offer["offeredCard"]["tokenId"]:
                    raise ValueError("trade cannot swap a card for itself")
                record["accept"] = payload
                self._save(payload["tradeId"], "accepted", 2, record)
            elif kind == "trade.prepare":
                if row[7] != "accepted" or version != 3 or event["origin"] != row[2] or event["destination"] != row[6]:
                    raise ValueError("trade prepare requires authority and accepted state")
                if payload["offerHash"] != offer_hash or payload["acceptHash"] != _hash(record["accept"]):
                    raise ValueError("trade prepare transcript hash mismatch")
                record["prepare"] = payload
                self._save(payload["tradeId"], "prepared", 3, record)
            elif kind == "trade.commit":
                if row[7] != "prepared_ack" or version != 5 or event["origin"] != row[2] or event["destination"] != row[6]:
                    raise ValueError("trade commit requires prepared acknowledgement")
                if payload["prepareHash"] != _hash(record["prepare"]):
                    raise ValueError("trade commit transcript hash mismatch")
                record["commit"] = payload
                self._save(payload["tradeId"], "committed", 5, record)
            elif kind == "trade.ack":
                phase = payload["phase"]
                if phase == "prepared":
                    if row[7] != "prepared" or version != 4 or event["origin"] != row[6] or event["destination"] != row[4] or payload["phaseHash"] != _hash(record["prepare"]):
                        raise ValueError("invalid prepared acknowledgement")
                    record["preparedAck"] = payload
                    self._save(payload["tradeId"], "prepared_ack", 4, record)
                elif phase == "committed":
                    if row[7] != "committed" or version != 6 or event["origin"] != row[6] or event["destination"] != row[4] or payload["phaseHash"] != _hash(record["commit"]):
                        raise ValueError("invalid committed acknowledgement")
                    record["commitAck"] = payload
                    self._save(payload["tradeId"], "commit_ack", 6, record)
                else:
                    if row[7] != "commit_ack" or version != 7 or event["origin"] != row[4] or event["destination"] != row[6] or payload["phaseHash"] != _hash(record["commit"]):
                        raise ValueError("invalid final acknowledgement")
                    record["finalAck"] = payload
                    self._save(payload["tradeId"], "completed", 7, record)
            elif kind == "trade.cancel":
                if row[7] in PREPARED_STATES or row[7] in TERMINAL_STATES:
                    raise PermissionError("prepared or terminal trades cannot be cancelled")
                if version != row[8] + 1 or event["destination"] not in (row[4], row[6]) or event["origin"] not in (row[4], row[6]) or event["origin"] == event["destination"]:
                    raise ValueError("invalid trade cancellation routing/version")
                if row[7] == "accepted" and event["origin"] != row[2]:
                    raise PermissionError("authority owns cancellation after acceptance")
                record["cancel"] = payload
                self._save(payload["tradeId"], "cancelled", version, record)
                self.inventory.release(payload["tradeId"])
        self.store.db.execute(
            "INSERT INTO federation_trade_processed VALUES(?,?,?)",
            (event["event_id"], event["event_hash"], now),
        )
        return True

    def offer(self, accepter_player, nonce, card_reference, ttl_seconds=3600):
        accepter_home = split_player_id(accepter_player)[0]
        trade_id = canonical_trade_id(self.local_player_id, accepter_player, nonce)
        offered = self.inventory.reserve(trade_id, card_reference)
        now = int(self.clock())
        payload = {"tradeId": trade_id, "nonce": nonce, "authorityHome": self.server_id,
                   "offererPlayer": self.local_player_id, "offererHome": self.server_id,
                   "accepterPlayer": accepter_player, "accepterHome": accepter_home,
                   "profileClass": self.profile_class, "offeredCard": offered,
                   "createdAt": now, "expiresAt": now + int(ttl_seconds)}
        try:
            return self._author_event(accepter_home, "trade.offer", trade_id, 1, payload)
        except Exception:
            self.inventory.release(trade_id)
            raise

    def accept(self, trade_id, card_reference):
        row, record = self._row(trade_id)
        if not row or row[7] != "offered" or row[6] != self.server_id or row[5] != self.local_player_id:
            raise ValueError("trade is not acceptable by this profile")
        accepted = self.inventory.reserve(trade_id, card_reference)
        payload = {"tradeId": trade_id, "offerHash": _hash(record["offer"]), "acceptedCard": accepted,
                   "acceptedAt": int(self.clock())}
        try:
            return self._author_event(row[4], "trade.accept", trade_id, 2, payload)
        except Exception:
            self.inventory.release(trade_id)
            raise

    def prepare(self, trade_id):
        row, record = self._row(trade_id)
        if not row or row[7] != "accepted" or row[2] != self.server_id:
            raise ValueError("trade is not preparable by this authority")
        self.inventory.ensure_reserved(trade_id, record["offer"]["offeredCard"]["tokenId"])
        payload = {"tradeId": trade_id, "offerHash": _hash(record["offer"]),
                   "acceptHash": _hash(record["accept"]), "preparedAt": int(self.clock())}
        return self._author_event(row[6], "trade.prepare", trade_id, 3, payload)

    def acknowledge_prepare(self, trade_id):
        row, record = self._row(trade_id)
        if not row or row[7] != "prepared" or row[6] != self.server_id:
            raise ValueError("trade prepare is not acknowledgeable by this profile")
        self.inventory.ensure_reserved(trade_id, record["accept"]["acceptedCard"]["tokenId"])
        self.inventory.stage(trade_id, record["offer"]["offeredCard"])
        payload = {"tradeId": trade_id, "phase": "prepared", "phaseHash": _hash(record["prepare"]),
                   "acknowledgedAt": int(self.clock())}
        return self._author_event(row[4], "trade.ack", trade_id, 4, payload)

    def commit(self, trade_id):
        row, record = self._row(trade_id)
        if not row or row[7] != "prepared_ack" or row[2] != self.server_id:
            raise ValueError("trade is not committable by this authority")
        self.inventory.ensure_reserved(trade_id, record["offer"]["offeredCard"]["tokenId"])
        self.inventory.stage(trade_id, record["accept"]["acceptedCard"])
        payload = {"tradeId": trade_id, "prepareHash": _hash(record["prepare"]),
                   "committedAt": int(self.clock())}
        return self._author_event(row[6], "trade.commit", trade_id, 5, payload)

    def acknowledge_commit(self, trade_id):
        row, record = self._row(trade_id)
        if not row or row[7] != "committed" or row[6] != self.server_id:
            raise ValueError("trade commit is not acknowledgeable by this profile")
        self.inventory.finalize(trade_id)
        payload = {"tradeId": trade_id, "phase": "committed", "phaseHash": _hash(record["commit"]),
                   "acknowledgedAt": int(self.clock())}
        return self._author_event(row[4], "trade.ack", trade_id, 6, payload)

    def acknowledge_final(self, trade_id):
        row, record = self._row(trade_id)
        if not row or row[7] != "commit_ack" or row[4] != self.server_id:
            raise ValueError("trade is not finalizable by this authority")
        self.inventory.finalize(trade_id)
        payload = {"tradeId": trade_id, "phase": "finalized", "phaseHash": _hash(record["commit"]),
                   "acknowledgedAt": int(self.clock())}
        return self._author_event(row[6], "trade.ack", trade_id, 7, payload)

    def cancel(self, trade_id, reason="cancelled by player"):
        row, _ = self._row(trade_id)
        if not row or row[7] in PREPARED_STATES or row[7] in TERMINAL_STATES:
            raise ValueError("trade is not cancellable")
        if self.server_id not in (row[4], row[6]):
            raise PermissionError("local home is not a trade participant")
        if row[7] == "accepted" and self.server_id != row[2]:
            raise PermissionError("authority owns cancellation after acceptance")
        destination = row[6] if self.server_id == row[4] else row[4]
        payload = {"tradeId": trade_id, "reason": str(reason)[:120], "cancelledAt": int(self.clock())}
        return self._author_event(destination, "trade.cancel", trade_id, row[8] + 1, payload)

    def expire_due(self):
        now = int(self.clock())
        expired = 0
        for row in self.store.db.execute(
            "SELECT trade_id,state FROM federation_trades WHERE expires_at<=? AND state IN ('offered','accepted')",
            (now,),
        ).fetchall():
            self.store.db.execute(
                "UPDATE federation_trades SET state='expired',updated_at=? WHERE trade_id=?",
                (now, row[0]),
            )
            self.inventory.release(row[0])
            expired += 1
        return expired

    def status(self, trade_id):
        row, record = self._row(trade_id)
        if not row:
            raise KeyError(trade_id)
        return {"tradeId": trade_id, "state": row[7], "version": row[8], "expiresAt": row[10],
                "offererPlayer": row[3], "accepterPlayer": row[5], "record": record}
