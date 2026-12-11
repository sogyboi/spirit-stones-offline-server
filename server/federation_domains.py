"""Version-1 offline federation domain reducers. No transport or game routes."""
import json,base64,hashlib,re,unicodedata
import time
import social_rules

from federation_store import canonical_json


PROTOCOL_VERSION = 1
MAX_PAYLOAD_BYTES = 16 * 1024
MAX_TTL_SECONDS = 30 * 86400
KINDS = frozenset(("profile.snapshot", "ranking.snapshot", "friend.request", "friend.accept", "friend.deny",
                   "friend.remove", "battle.defense", "battle.challenge", "battle.result", "battle.result_ack",
                   "mail.message", "mail.revoke", "trade.discovery"))
MAIL_MIN_TTL_SECONDS = 60
MAIL_MAX_SUBJECT_BYTES = 120
MAIL_MAX_BODY_BYTES = 1024
MAIL_MAX_BODY_CHARS = 500
MAIL_MESSAGE_KEYS = frozenset(("protocolVersion", "messageId", "senderPlayer", "senderHome",
                               "recipientPlayer", "recipientHome", "subject", "body", "createdAt", "expiresAt"))
MAIL_REVOKE_KEYS = frozenset(("protocolVersion", "messageId", "senderPlayer", "senderHome",
                              "recipientPlayer", "recipientHome", "revokedAt"))
BATTLE_CHALLENGE_KEYS = frozenset(("protocolVersion", "matchId", "matchNonce", "challenger",
                                   "challengerHome", "defender", "defenderHome",
                                   "defenseVersion", "defenseHash"))
BATTLE_RESULT_REQUIRED_KEYS = frozenset(("protocolVersion", "matchId", "winner", "score"))
BATTLE_RESULT_OPTIONAL_KEYS = frozenset(("resolverId",))
BATTLE_ACK_KEYS = frozenset(("protocolVersion", "matchId", "resultHash"))
RANKING_SNAPSHOT_KEYS = frozenset(("protocolVersion", "board", "authorityHome", "generatedAt", "expiresAt", "rows"))
RANKING_ROW_KEYS = frozenset(("playerId", "homeServer", "displayName", "score"))
RANKING_MIN_TTL_SECONDS = 60
RANKING_MAX_TTL_SECONDS = 86400
RANKING_MAX_ROWS = 200
TRADE_DISCOVERY_KEYS = frozenset(("protocolVersion", "catalogId", "sellerPlayer", "sellerHome",
                                  "viewerPlayer", "viewerHome", "generatedAt", "expiresAt", "listings"))
TRADE_DISCOVERY_ROW_KEYS = frozenset(("listingId", "slot", "cardId", "displayName", "level", "message"))
TRADE_DISCOVERY_MIN_TTL_SECONDS = 60
TRADE_DISCOVERY_MAX_TTL_SECONDS = 86400
TRADE_DISCOVERY_MAX_ROWS = 3
_B64URL=re.compile(r"^[A-Za-z0-9_-]+$")
def _bounded(value,name):
 if not isinstance(value,str) or not value or len(value.encode("utf-8"))>160:raise ValueError(f"{name} must be 1-160 UTF-8 bytes")
 return value
def _b64(value):return base64.urlsafe_b64encode(_bounded(value,"identity component").encode()).decode().rstrip("=")
def _unb64(value):
 if not isinstance(value,str) or not _B64URL.fullmatch(value) or "=" in value:raise ValueError("non-canonical base64url identity")
 try:decoded=base64.b64decode(value+"="*((4-len(value)%4)%4),altchars=b"-_",validate=True).decode("utf-8")
 except Exception as exc:raise ValueError("invalid UTF-8/base64url identity") from exc
 _bounded(decoded,"identity component")
 if _b64(decoded)!=value:raise ValueError("non-canonical base64url encoding")
 return decoded
def global_player_id(home,local):return "gp1."+_b64(home)+"."+_b64(local)
def split_player_id(value):
 parts=str(value).split(".")
 if len(parts)!=3 or parts[0]!="gp1":raise ValueError("player ID is not globally qualified")
 return _unb64(parts[1]),_unb64(parts[2])
def canonical_match_id(challenger,defender,nonce):
 return "match1."+hashlib.sha256(canonical_json({"challenger":challenger,"defender":defender,"nonce":nonce}).encode()).hexdigest()
def canonical_mail_id(sender,recipient,nonce):
 return "mail1."+hashlib.sha256(canonical_json({"sender":sender,"recipient":recipient,"nonce":_text(nonce,"mail nonce",160)}).encode()).hexdigest()
def canonical_ranking_id(authority_home,board):
 return "ranking1."+hashlib.sha256(canonical_json({"authorityHome":_text(authority_home,"authorityHome"),"board":_text(board,"board",80)}).encode()).hexdigest()
def canonical_trade_catalog_id(seller_player,viewer_player):
 return "tradecatalog1."+hashlib.sha256(canonical_json({"sellerPlayer":_text(seller_player,"sellerPlayer"),"viewerPlayer":_text(viewer_player,"viewerPlayer")}).encode()).hexdigest()
def _mail_text(value,name,maximum_chars,maximum_bytes,allow_empty=False):
 if not isinstance(value,str):raise ValueError(f"{name} must be text")
 value=unicodedata.normalize("NFC",value.replace("\r\n","\n").replace("\r","\n")).strip()
 if (not value and not allow_empty) or len(value)>maximum_chars or len(value.encode("utf-8"))>maximum_bytes:raise ValueError(f"invalid {name} length")
 if any((ord(ch)<32 and ch not in "\n\t") or ord(ch)==127 for ch in value):raise ValueError(f"{name} contains control characters")
 return value
def mail_board_id(message_id):
 value=int(hashlib.sha256(str(message_id).encode()).hexdigest()[:8],16)&0x7fffffff
 return value or 1


def _text(value, name, maximum=160):
    if not isinstance(value, str) or not value or len(value) > maximum:
        raise ValueError(f"{name} must be 1-{maximum} characters")
    return value


class DomainEngine:
    def __init__(self, store, server_id, reward_callback=None, clock=time.time, local_player_id=None):
        self.store, self.server_id, self.reward_callback, self.clock = store, server_id, reward_callback, clock
        self.local_player_id=local_player_id
        self._schema()

    def _schema(self):
        self.store.db.executescript("""
        CREATE TABLE IF NOT EXISTS domain_processed(event_id TEXT PRIMARY KEY, processed_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS domain_profiles(player_id TEXT PRIMARY KEY,home_server TEXT NOT NULL,version INTEGER NOT NULL,payload TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS domain_friends(pair_id TEXT PRIMARY KEY,a TEXT NOT NULL,b TEXT NOT NULL,state TEXT NOT NULL,version INTEGER NOT NULL,requester TEXT,requester_home TEXT);
        CREATE TABLE IF NOT EXISTS domain_defenses(player_id TEXT PRIMARY KEY,home_server TEXT NOT NULL,version INTEGER NOT NULL,payload TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS domain_matches(match_id TEXT PRIMARY KEY,challenger TEXT NOT NULL,challenger_home TEXT NOT NULL,defender TEXT NOT NULL,defender_home TEXT NOT NULL,state TEXT NOT NULL,result TEXT,reward_applied INTEGER NOT NULL DEFAULT 0,challenge_payload TEXT);
        CREATE TABLE IF NOT EXISTS domain_player_authority(player_id TEXT PRIMARY KEY,home_server TEXT NOT NULL,established_event_id TEXT NOT NULL,local_profile TEXT,UNIQUE(home_server,local_profile));
        CREATE TABLE IF NOT EXISTS domain_mail(message_id TEXT PRIMARY KEY,board_id INTEGER NOT NULL UNIQUE,sender_player TEXT NOT NULL,sender_home TEXT NOT NULL,recipient_player TEXT NOT NULL,recipient_home TEXT NOT NULL,subject TEXT NOT NULL,body TEXT NOT NULL,created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,state TEXT NOT NULL,version INTEGER NOT NULL,read_at INTEGER,revoked_at INTEGER,updated_at INTEGER NOT NULL,CHECK(state IN ('active','revoked')));
        CREATE TABLE IF NOT EXISTS domain_rankings(authority_home TEXT NOT NULL,board TEXT NOT NULL,version INTEGER NOT NULL,generated_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,payload TEXT NOT NULL,PRIMARY KEY(authority_home,board));
        CREATE TABLE IF NOT EXISTS domain_trade_catalogs(catalog_id TEXT PRIMARY KEY,seller_player TEXT NOT NULL,seller_home TEXT NOT NULL,viewer_player TEXT NOT NULL,viewer_home TEXT NOT NULL,version INTEGER NOT NULL,generated_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,payload TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS domain_mail_recipient ON domain_mail(recipient_player,state,expires_at,created_at);
        CREATE INDEX IF NOT EXISTS domain_rankings_expiry ON domain_rankings(board,expires_at);
        CREATE INDEX IF NOT EXISTS domain_trade_catalog_viewer ON domain_trade_catalogs(viewer_player,expires_at,generated_at);
        """)
        friend_columns={r[1] for r in self.store.db.execute("PRAGMA table_info(domain_friends)")}
        if "requester" not in friend_columns:self.store.db.execute("ALTER TABLE domain_friends ADD COLUMN requester TEXT")
        if "requester_home" not in friend_columns:self.store.db.execute("ALTER TABLE domain_friends ADD COLUMN requester_home TEXT")
        authority_columns={r[1] for r in self.store.db.execute("PRAGMA table_info(domain_player_authority)")}
        if "local_profile" not in authority_columns:self.store.db.execute("ALTER TABLE domain_player_authority ADD COLUMN local_profile TEXT")
        self.store.db.execute("CREATE UNIQUE INDEX IF NOT EXISTS player_authority_home_local ON domain_player_authority(home_server,local_profile)")
        match_columns={r[1] for r in self.store.db.execute("PRAGMA table_info(domain_matches)")}
        if "challenge_payload" not in match_columns:self.store.db.execute("ALTER TABLE domain_matches ADD COLUMN challenge_payload TEXT")
        mail_columns={r[1] for r in self.store.db.execute("PRAGMA table_info(domain_mail)")}
        if "revoked_at" not in mail_columns:self.store.db.execute("ALTER TABLE domain_mail ADD COLUMN revoked_at INTEGER")

    def emit(self, destination, kind, entity_id, entity_version, payload, ttl_seconds=86400):
        if kind not in KINDS: raise ValueError("unsupported event kind")
        if not 1 <= int(ttl_seconds) <= MAX_TTL_SECONDS: raise ValueError("invalid event TTL")
        now=int(self.clock());expires=now+int(ttl_seconds)
        payload=dict(payload)
        if kind=="mail.message":
            if not MAIL_MIN_TTL_SECONDS<=int(ttl_seconds)<=MAX_TTL_SECONDS:raise ValueError("invalid mail TTL")
            payload.setdefault("createdAt",now);payload.setdefault("expiresAt",expires)
        elif kind=="mail.revoke":payload.setdefault("revokedAt",now)
        elif kind=="trade.discovery":
            if not TRADE_DISCOVERY_MIN_TTL_SECONDS<=int(ttl_seconds)<=TRADE_DISCOVERY_MAX_TTL_SECONDS:raise ValueError("invalid trade discovery TTL")
            payload.setdefault("generatedAt",now);payload.setdefault("expiresAt",expires)
        payload = dict(payload, protocolVersion=PROTOCOL_VERSION)
        self._validate(kind, payload)
        return self.store.enqueue_outbox(self.server_id, destination, kind, entity_id, entity_version,
                                         payload, created_at=now, expires_at=expires)

    def receive(self, event):
        if not str(event.get("kind", "")).startswith("friend."):
            return self._receive_guarded(event)
        with social_rules.FRIENDSHIP_LOCK:
            return self._receive_guarded(event)

    def _receive_guarded(self, event):
        if int(event.get("expires_at") or 0) <= int(self.clock()): raise ValueError("expired federation event")
        payload = event["payload"] if isinstance(event["payload"], dict) else json.loads(event["payload"])
        self._validate(event["kind"], payload)
        self.store.db.execute("SAVEPOINT domain_receive")
        try:
            inserted = self.store.ingest_inbox(event)
            if not inserted:
                self.store.db.execute("RELEASE domain_receive"); return False
            result=self._reduce(event, payload, receiving=True)
            self.store.db.execute("RELEASE domain_receive"); return result
        except Exception:
            self.store.db.execute("ROLLBACK TO domain_receive");self.store.db.execute("RELEASE domain_receive");raise

    def apply_local(self, event):
        """Apply an event authored by this home without duplicating its outbox row."""
        if event["origin"] != self.server_id:
            raise PermissionError("cannot locally apply a foreign event")
        payload = event["payload"] if isinstance(event["payload"], dict) else json.loads(event["payload"])
        self._validate(event["kind"], payload)
        if not str(event.get("kind", "")).startswith("friend."):
            return self._reduce(event, payload, receiving=False)
        with social_rules.FRIENDSHIP_LOCK:
            self.store.db.execute("SAVEPOINT domain_apply_local")
            try:
                result = self._reduce(event, payload, receiving=False)
                self.store.db.execute("RELEASE domain_apply_local")
                return result
            except Exception:
                self.store.db.execute("ROLLBACK TO domain_apply_local")
                self.store.db.execute("RELEASE domain_apply_local")
                raise

    def _require_friend_capacity(self, player):
        count = self.store.db.execute(
            "SELECT COUNT(*) FROM domain_friends WHERE state='accepted' AND (a=? OR b=?)",
            (player, player)).fetchone()[0]
        home, local_profile = split_player_id(player)
        if home == self.server_id:
            count += social_rules.local_mutual_count_from_environment(local_profile)
        social_rules.require_capacity(count)

    def _validate(self, kind, payload):
        if kind not in KINDS: raise ValueError("unsupported event kind")
        if payload.get("protocolVersion") != PROTOCOL_VERSION: raise ValueError("incompatible protocol version")
        if len(canonical_json(payload).encode("utf-8")) > MAX_PAYLOAD_BYTES: raise ValueError("payload too large")
        for key in ("playerId", "homeServer"):
            if key in payload: _text(payload[key], key)
        if kind == "profile.snapshot":
            _text(payload.get("nick"), "nick", 40)
        elif kind == "ranking.snapshot":
            if set(payload) != RANKING_SNAPSHOT_KEYS: raise ValueError("ranking snapshot contains unsupported fields")
            board=_text(payload.get("board"),"board",80);authority=_text(payload.get("authorityHome"),"authorityHome")
            generated,expires=payload.get("generatedAt"),payload.get("expiresAt")
            if not isinstance(generated,int) or isinstance(generated,bool) or not isinstance(expires,int) or isinstance(expires,bool):raise ValueError("ranking timestamps must be integers")
            if not RANKING_MIN_TTL_SECONDS<=expires-generated<=RANKING_MAX_TTL_SECONDS:raise ValueError("invalid ranking snapshot lifetime")
            rows=payload.get("rows")
            if not isinstance(rows,list) or len(rows)>RANKING_MAX_ROWS:raise ValueError("invalid ranking rows")
            seen=set()
            for row in rows:
                if not isinstance(row,dict) or set(row)!=RANKING_ROW_KEYS:raise ValueError("ranking row contains unsupported fields")
                player=_text(row.get("playerId"),"playerId");home=_text(row.get("homeServer"),"homeServer");_text(row.get("displayName"),"displayName",40)
                if player in seen:raise ValueError("duplicate ranking player")
                seen.add(player)
                if split_player_id(player)[0]!=home or home!=authority:raise PermissionError("ranking authority may only publish its home players")
                score=row.get("score")
                if not isinstance(score,int) or isinstance(score,bool) or not 0<=score<=2147483647:raise ValueError("invalid ranking score")
        elif kind.startswith("friend."):
            _text(payload.get("fromPlayer"), "fromPlayer"); _text(payload.get("toPlayer"), "toPlayer")
            _text(payload.get("fromHome"), "fromHome"); _text(payload.get("toHome"), "toHome")
        elif kind == "battle.defense":
            if not isinstance(payload.get("party"), list) or len(payload["party"]) > 8: raise ValueError("invalid defense party")
        elif kind == "battle.challenge":
            if set(payload) != BATTLE_CHALLENGE_KEYS: raise ValueError("Battle challenge contains unsupported fields")
            for key in ("matchId", "challenger", "challengerHome", "defender", "defenderHome"): _text(payload.get(key), key)
            _text(payload.get("matchNonce"), "matchNonce", 160)
            if not isinstance(payload.get("defenseVersion"), int) or payload["defenseVersion"] < 1: raise ValueError("invalid defense version")
            if not isinstance(payload.get("defenseHash"), str) or not re.fullmatch(r"[0-9a-f]{64}", payload["defenseHash"]): raise ValueError("invalid defense hash")
        elif kind == "battle.result":
            keys=set(payload)
            if not BATTLE_RESULT_REQUIRED_KEYS.issubset(keys) or not keys.issubset(BATTLE_RESULT_REQUIRED_KEYS|BATTLE_RESULT_OPTIONAL_KEYS): raise ValueError("Battle result contains unsupported fields")
            _text(payload.get("matchId"), "matchId")
            if payload.get("winner") not in ("challenger", "defender"): raise ValueError("invalid winner")
            if not isinstance(payload.get("score"), int) or isinstance(payload.get("score"), bool) or not 0 <= payload["score"] <= 2147483647: raise ValueError("invalid Battle score")
            if "resolverId" in payload: _text(payload["resolverId"], "resolverId", 80)
        elif kind == "battle.result_ack":
            if set(payload) != BATTLE_ACK_KEYS: raise ValueError("Battle result acknowledgement contains unsupported fields")
            _text(payload.get("matchId"), "matchId")
            if not isinstance(payload.get("resultHash"), str) or not re.fullmatch(r"[0-9a-f]{64}",payload["resultHash"]):raise ValueError("invalid result hash")
        elif kind == "mail.message":
            if set(payload)!=MAIL_MESSAGE_KEYS:raise ValueError("mail message contains unsupported fields")
            for key in ("messageId","senderPlayer","senderHome","recipientPlayer","recipientHome"):_text(payload.get(key),key)
            payload["subject"]=_mail_text(payload.get("subject",""),"mail subject",60,MAIL_MAX_SUBJECT_BYTES,True)
            payload["body"]=_mail_text(payload.get("body"),"mail body",MAIL_MAX_BODY_CHARS,MAIL_MAX_BODY_BYTES)
            if not isinstance(payload.get("createdAt"),int) or not isinstance(payload.get("expiresAt"),int):raise ValueError("mail timestamps must be integers")
            if not MAIL_MIN_TTL_SECONDS<=payload["expiresAt"]-payload["createdAt"]<=MAX_TTL_SECONDS:raise ValueError("invalid mail lifetime")
        elif kind == "mail.revoke":
            if set(payload)!=MAIL_REVOKE_KEYS:raise ValueError("mail revoke contains unsupported fields")
            for key in ("messageId","senderPlayer","senderHome","recipientPlayer","recipientHome"):_text(payload.get(key),key)
            if not isinstance(payload.get("revokedAt"),int):raise ValueError("mail revoke timestamp must be an integer")
        elif kind == "trade.discovery":
            if set(payload)!=TRADE_DISCOVERY_KEYS:raise ValueError("trade discovery contains unsupported fields")
            for key in ("catalogId","sellerPlayer","sellerHome","viewerPlayer","viewerHome"):_text(payload.get(key),key)
            generated,expires=payload.get("generatedAt"),payload.get("expiresAt")
            if not isinstance(generated,int) or isinstance(generated,bool) or not isinstance(expires,int) or isinstance(expires,bool):raise ValueError("trade discovery timestamps must be integers")
            if not TRADE_DISCOVERY_MIN_TTL_SECONDS<=expires-generated<=TRADE_DISCOVERY_MAX_TTL_SECONDS:raise ValueError("invalid trade discovery lifetime")
            listings=payload.get("listings")
            if not isinstance(listings,list) or len(listings)>TRADE_DISCOVERY_MAX_ROWS:raise ValueError("invalid trade discovery listings")
            slots=set();listing_ids=set()
            for row in listings:
                if not isinstance(row,dict) or set(row)!=TRADE_DISCOVERY_ROW_KEYS:raise ValueError("trade discovery row contains unsupported fields")
                listing_id=_text(row.get("listingId"),"listingId",80);display=_mail_text(row.get("displayName"),"displayName",80,160);message=_mail_text(row.get("message",""),"message",160,320,True)
                slot,card_id,level=row.get("slot"),row.get("cardId"),row.get("level")
                if not isinstance(slot,int) or isinstance(slot,bool) or not 0<=slot<TRADE_DISCOVERY_MAX_ROWS:raise ValueError("invalid trade discovery slot")
                if not isinstance(card_id,int) or isinstance(card_id,bool) or not 1<=card_id<=2147483647:raise ValueError("invalid trade discovery card ID")
                if not isinstance(level,int) or isinstance(level,bool) or not 1<=level<=2147483647:raise ValueError("invalid trade discovery card level")
                if slot in slots or listing_id in listing_ids:raise ValueError("duplicate trade discovery listing")
                slots.add(slot);listing_ids.add(listing_id);row["displayName"],row["message"]=display,message

    def _require_origin(self, event, authority):
        if event["origin"] != authority: raise PermissionError("event did not originate from entity home server")

    def register_player_authority(self,player_id,home_server,event_id="local-install"):
        _text(player_id,"playerId");_text(home_server,"homeServer")
        if split_player_id(player_id)[0]!=home_server:raise PermissionError("qualified player ID does not match home")
        row=self.store.db.execute("SELECT home_server FROM domain_player_authority WHERE player_id=?",(player_id,)).fetchone()
        if row and row[0]!=home_server:raise PermissionError("player home authority change requires explicit migration")
        canonical_home,local=split_player_id(player_id)
        self.store.db.execute("INSERT OR IGNORE INTO domain_player_authority(player_id,home_server,established_event_id,local_profile) VALUES(?,?,?,?)",(player_id,canonical_home,event_id,local))
    def _require_player_home(self,player_id,home,event_id,allow_establish=False):
        row=self.store.db.execute("SELECT home_server FROM domain_player_authority WHERE player_id=?",(player_id,)).fetchone()
        if not row:
            if not allow_establish:raise PermissionError("unknown player home authority")
            self.register_player_authority(player_id,home,event_id);return
        if row[0]!=home:raise PermissionError("player home authority mismatch")
    def _reduce(self, event, p, receiving=False):
        db, kind, now = self.store.db, event["kind"], int(self.clock())
        if db.execute("SELECT 1 FROM domain_processed WHERE event_id=?", (event["event_id"],)).fetchone(): return False
        if kind == "profile.snapshot":
            self._require_origin(event, p["homeServer"])
            self._require_player_home(p["playerId"],p["homeServer"],event["event_id"],allow_establish=True)
            if event["entity_id"]!=p["playerId"]:raise ValueError("non-canonical profile entity ID")
            self._versioned("domain_profiles", "player_id", p["playerId"], p["homeServer"], event["entity_version"], p)
        elif kind == "ranking.snapshot":
            self._require_origin(event,p["authorityHome"])
            if event["entity_id"]!=canonical_ranking_id(p["authorityHome"],p["board"]):raise ValueError("non-canonical ranking entity ID")
            if p["generatedAt"]>now+300 or p["expiresAt"]!=int(event["expires_at"]):raise ValueError("ranking envelope timestamp mismatch")
            version=int(event["entity_version"]);encoded=canonical_json(p)
            row=db.execute("SELECT version,payload FROM domain_rankings WHERE authority_home=? AND board=?",(p["authorityHome"],p["board"])).fetchone()
            if row and version<row[0]:pass
            elif row and version==row[0]:
                if encoded!=row[1]:raise ValueError("same-version ranking conflict")
            else:db.execute("INSERT INTO domain_rankings(authority_home,board,version,generated_at,expires_at,payload) VALUES(?,?,?,?,?,?) ON CONFLICT(authority_home,board) DO UPDATE SET version=excluded.version,generated_at=excluded.generated_at,expires_at=excluded.expires_at,payload=excluded.payload",(p["authorityHome"],p["board"],version,p["generatedAt"],p["expiresAt"],encoded))
        elif kind.startswith("friend."):
            authority = p["fromHome"] if kind in ("friend.request", "friend.remove") else p["toHome"]
            self._require_origin(event, authority)
            pair = ":".join(sorted((p["fromPlayer"], p["toPlayer"])))
            if event["entity_id"]!=pair:raise ValueError("non-canonical friend entity ID")
            if receiving:
                local_player=p["toPlayer"] if kind in ("friend.request","friend.remove") else p["fromPlayer"]
                local_home=p["toHome"] if kind in ("friend.request","friend.remove") else p["fromHome"]
                if local_home!=self.server_id or (self.local_player_id and local_player!=self.local_player_id):raise PermissionError("friend event counterparty is not this home/profile")
            self._require_player_home(p["fromPlayer"],p["fromHome"],event["event_id"],allow_establish=p["fromHome"] in (self.server_id,event["origin"]))
            self._require_player_home(p["toPlayer"],p["toHome"],event["event_id"],allow_establish=((not receiving and kind=="friend.request") or p["toHome"] in (self.server_id,event["origin"])))
            state = {"friend.request":"pending", "friend.accept":"accepted", "friend.deny":"denied", "friend.remove":"removed"}[kind]
            row = db.execute("SELECT state,version,requester,requester_home FROM domain_friends WHERE pair_id=?", (pair,)).fetchone()
            version=int(event["entity_version"])
            if kind=="friend.request":
                if row is None:
                    if version!=1:raise ValueError("new friend request requires version 1")
                    db.execute("INSERT INTO domain_friends(pair_id,a,b,state,version,requester,requester_home) VALUES(?,?,?,?,?,?,?)",
                               (pair,min(p["fromPlayer"],p["toPlayer"]),max(p["fromPlayer"],p["toPlayer"]),state,version,p["fromPlayer"],p["fromHome"]))
                else:
                    if row[0]=="pending" and version==row[1]:
                        # Two offline homes may author opposite requests for
                        # the same pair/version before their next sync.  Both
                        # replicas deterministically keep the lexicographically
                        # smaller requester, so exactly one Request tab wins.
                        requester=min(str(row[2]),str(p["fromPlayer"]))
                        requester_home=(row[3] if requester==row[2] else p["fromHome"])
                        db.execute("UPDATE domain_friends SET requester=?,requester_home=? WHERE pair_id=?",
                                   (requester,requester_home,pair))
                    elif row[0] not in ("denied","removed") or version!=row[1]+1:
                        raise ValueError("repeat friend request requires denied/removed state and next version")
                    else:
                        db.execute("UPDATE domain_friends SET state='pending',version=?,requester=?,requester_home=? WHERE pair_id=?",
                                   (version,p["fromPlayer"],p["fromHome"],pair))
            elif kind in ("friend.accept","friend.deny"):
                if not row or row[0]!="pending" or version!=row[1]+1 or p["fromPlayer"]!=row[2] or p["fromHome"]!=row[3] or p["toPlayer"]==row[2]:
                    raise ValueError("friend response requires exact pending requester/accepter orientation and next version")
                if kind == "friend.accept":
                    self._require_friend_capacity(p["fromPlayer"])
                    self._require_friend_capacity(p["toPlayer"])
                db.execute("UPDATE domain_friends SET state=?,version=? WHERE pair_id=?",(state,version,pair))
            else:
                if not row or row[0]!="accepted" or version!=row[1]+1:raise ValueError("friend removal requires accepted state and next version")
                db.execute("UPDATE domain_friends SET state='removed',version=? WHERE pair_id=?",(version,pair))
        elif kind == "battle.defense":
            self._require_origin(event, p["homeServer"])
            self._require_player_home(p["playerId"],p["homeServer"],event["event_id"],allow_establish=False)
            if event["entity_id"]!=p["playerId"]:raise ValueError("non-canonical defense entity ID")
            self._versioned("domain_defenses", "player_id", p["playerId"], p["homeServer"], event["entity_version"], p)
        elif kind == "battle.challenge":
            self._require_origin(event, p["challengerHome"])
            self._require_player_home(p["challenger"],p["challengerHome"],event["event_id"],False);self._require_player_home(p["defender"],p["defenderHome"],event["event_id"],False)
            if event["entity_id"] != p["matchId"] or p["matchId"]!=canonical_match_id(p["challenger"],p["defender"],p.get("matchNonce","")): raise ValueError("match ID mismatch")
            if receiving and (p["defenderHome"]!=self.server_id or (self.local_player_id and p["defender"]!=self.local_player_id)):raise PermissionError("challenge routed to wrong defender home")
            pair=":".join(sorted((p["challenger"],p["defender"])))
            friend=db.execute("SELECT state FROM domain_friends WHERE pair_id=?",(pair,)).fetchone()
            if not friend or friend[0]!="accepted":raise PermissionError("Battle challenge requires accepted friendship")
            defense=db.execute("SELECT version,payload FROM domain_defenses WHERE player_id=?",(p["defender"],)).fetchone()
            expected_hash=hashlib.sha256((defense[1] if defense else "").encode()).hexdigest()
            if not defense or p.get("defenseVersion")!=defense[0] or p.get("defenseHash")!=expected_hash:raise ValueError("challenge defense snapshot/version mismatch")
            row = db.execute("SELECT challenger,defender FROM domain_matches WHERE match_id=?", (p["matchId"],)).fetchone()
            if row and tuple(row) != (p["challenger"], p["defender"]): raise ValueError("immutable match ID collision")
            db.execute("INSERT OR IGNORE INTO domain_matches(match_id,challenger,challenger_home,defender,defender_home,state,challenge_payload) VALUES(?,?,?,?,?,'challenged',?)",
                       (p["matchId"],p["challenger"],p["challengerHome"],p["defender"],p["defenderHome"],canonical_json(p)))
        elif kind == "battle.result":
            if event["entity_id"]!=p["matchId"]:raise ValueError("result entity ID mismatch")
            row = db.execute("SELECT challenger_home,defender_home,state FROM domain_matches WHERE match_id=?", (p["matchId"],)).fetchone()
            if not row or row[2]!="challenged" or int(event["entity_version"])!=2: raise ValueError("result requires challenged match at version 2")
            self._require_origin(event, row[1])
            if receiving and row[0]!=self.server_id:raise PermissionError("result routed to wrong challenger home")
            if any(key in p for key in ("reward","gold","battlePoint","gems")):raise ValueError("peer result may not claim rewards")
            db.execute("UPDATE domain_matches SET state='result',result=? WHERE match_id=?", (canonical_json(p),p["matchId"]))
            if self.server_id==row[0]:
                applied=db.execute("SELECT reward_applied FROM domain_matches WHERE match_id=?",(p["matchId"],)).fetchone()[0]
                if not applied:
                    if self.reward_callback:self.reward_callback(p["matchId"],p)
                    db.execute("UPDATE domain_matches SET reward_applied=1 WHERE match_id=?",(p["matchId"],))
        elif kind == "battle.result_ack":
            if event["entity_id"]!=p["matchId"]:raise ValueError("ack entity ID mismatch")
            row = db.execute("SELECT challenger_home,defender_home,reward_applied,result FROM domain_matches WHERE match_id=?", (p["matchId"],)).fetchone()
            state_row=db.execute("SELECT state FROM domain_matches WHERE match_id=?",(p["matchId"],)).fetchone()
            if not row or not row[3] or not state_row or state_row[0]!="result" or int(event["entity_version"])!=3: raise ValueError("ack requires result match at version 3")
            self._require_origin(event, row[0])
            if receiving and row[1]!=self.server_id:raise PermissionError("ack routed to wrong defender home")
            if p["resultHash"]!=hashlib.sha256(row[3].encode()).hexdigest():raise ValueError("ack result hash mismatch")
            db.execute("UPDATE domain_matches SET state='acknowledged' WHERE match_id=?",(p["matchId"],))
        elif kind in ("mail.message","mail.revoke"):
            self._reduce_mail(event,p,receiving,now)
        elif kind == "trade.discovery":
            self._reduce_trade_discovery(event,p,receiving,now)
        db.execute("INSERT INTO domain_processed VALUES(?,?)", (event["event_id"], now))
        return True

    def _reduce_trade_discovery(self,event,p,receiving,now):
        db=self.store.db
        self._require_origin(event,p["sellerHome"])
        if split_player_id(p["sellerPlayer"])[0]!=p["sellerHome"] or split_player_id(p["viewerPlayer"])[0]!=p["viewerHome"]:raise PermissionError("trade discovery player/home mismatch")
        self._require_player_home(p["sellerPlayer"],p["sellerHome"],event["event_id"],allow_establish=True)
        self._require_player_home(p["viewerPlayer"],p["viewerHome"],event["event_id"],allow_establish=(not receiving or p["viewerHome"]==self.server_id))
        if event["destination"]!=p["viewerHome"]:raise PermissionError("trade discovery destination is not viewer home")
        if receiving and (p["viewerHome"]!=self.server_id or (self.local_player_id and p["viewerPlayer"]!=self.local_player_id)):raise PermissionError("trade discovery routed to wrong home/profile")
        if event["entity_id"]!=p["catalogId"] or p["catalogId"]!=canonical_trade_catalog_id(p["sellerPlayer"],p["viewerPlayer"]):raise ValueError("trade discovery catalog ID mismatch")
        if p["generatedAt"]!=int(event["created_at"]) or p["expiresAt"]!=int(event["expires_at"]) or p["generatedAt"]>now+300:raise ValueError("trade discovery envelope timestamp mismatch")
        pair=":".join(sorted((p["sellerPlayer"],p["viewerPlayer"])))
        friend=db.execute("SELECT state FROM domain_friends WHERE pair_id=?",(pair,)).fetchone()
        if not friend or friend[0]!="accepted":raise PermissionError("trade discovery requires accepted friendship")
        version=int(event["entity_version"]);encoded=canonical_json(p)
        row=db.execute("SELECT version,payload FROM domain_trade_catalogs WHERE catalog_id=?",(p["catalogId"],)).fetchone()
        if row and version<row[0]:return False
        if row and version==row[0]:
            if encoded!=row[1]:raise ValueError("same-version trade discovery conflict")
            return False
        db.execute("INSERT INTO domain_trade_catalogs(catalog_id,seller_player,seller_home,viewer_player,viewer_home,version,generated_at,expires_at,payload) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(catalog_id) DO UPDATE SET seller_player=excluded.seller_player,seller_home=excluded.seller_home,viewer_player=excluded.viewer_player,viewer_home=excluded.viewer_home,version=excluded.version,generated_at=excluded.generated_at,expires_at=excluded.expires_at,payload=excluded.payload",(p["catalogId"],p["sellerPlayer"],p["sellerHome"],p["viewerPlayer"],p["viewerHome"],version,p["generatedAt"],p["expiresAt"],encoded))

    def trade_discovery_rows(self,viewer_player,query="",limit=100):
        home,local=split_player_id(viewer_player)
        if home!=self.server_id or (self.local_player_id and viewer_player!=self.local_player_id):raise PermissionError("trade discovery projection requires explicit local profile")
        if not isinstance(query,str):raise ValueError("trade discovery query must be text")
        query=unicodedata.normalize("NFC",query).strip().casefold()
        if len(query)>80:raise ValueError("trade discovery query is too long")
        limit=max(1,min(100,int(limit)));now=int(self.clock());rows=[]
        for catalog in self.store.db.execute("SELECT seller_player,seller_home,version,generated_at,expires_at,payload FROM domain_trade_catalogs WHERE viewer_player=? AND expires_at>? ORDER BY generated_at DESC,seller_player",(viewer_player,now)):
            pair=":".join(sorted((catalog[0],viewer_player)))
            friend=self.store.db.execute("SELECT state FROM domain_friends WHERE pair_id=?",(pair,)).fetchone()
            if not friend or friend[0]!="accepted":continue
            payload=json.loads(catalog[5])
            for listing in payload["listings"]:
                projected=dict(listing,sellerPlayer=catalog[0],sellerHome=catalog[1],catalogVersion=catalog[2],generatedAt=catalog[3],expiresAt=catalog[4],discoveryOnly=True)
                haystack=" ".join((projected["displayName"],projected["message"],projected["sellerPlayer"])).casefold()
                if not query or query in haystack:rows.append(projected)
        rows.sort(key=lambda row:(-row["generatedAt"],row["sellerPlayer"],row["slot"],row["listingId"]))
        return rows[:limit]

    def _reduce_mail(self,event,p,receiving,now):
        db,kind=self.store.db,event["kind"]
        self._require_origin(event,p["senderHome"])
        if split_player_id(p["senderPlayer"])[0]!=p["senderHome"] or split_player_id(p["recipientPlayer"])[0]!=p["recipientHome"]:raise PermissionError("mail player/home mismatch")
        self._require_player_home(p["senderPlayer"],p["senderHome"],event["event_id"],allow_establish=True)
        self._require_player_home(p["recipientPlayer"],p["recipientHome"],event["event_id"],allow_establish=(not receiving or p["recipientHome"]==self.server_id))
        if event["destination"]!=p["recipientHome"]:raise PermissionError("mail destination is not recipient home")
        if receiving and (p["recipientHome"]!=self.server_id or (self.local_player_id and p["recipientPlayer"]!=self.local_player_id)):raise PermissionError("mail routed to wrong home/profile")
        if event["entity_id"]!=p["messageId"]:raise ValueError("mail entity ID mismatch")
        row=db.execute("SELECT sender_player,sender_home,recipient_player,recipient_home,state,version,subject,body,created_at,expires_at,revoked_at FROM domain_mail WHERE message_id=?",(p["messageId"],)).fetchone()
        parties=(p["senderPlayer"],p["senderHome"],p["recipientPlayer"],p["recipientHome"])
        if kind=="mail.message":
            if int(event["entity_version"])!=1:raise ValueError("mail message must be version 1")
            if p["createdAt"]!=int(event["created_at"]) or p["expiresAt"]!=int(event["expires_at"]):raise ValueError("mail envelope timestamp mismatch")
            if p["createdAt"]>now+300:raise ValueError("mail creation time is too far in the future")
            if row:
                if tuple(row[:4])!=parties:raise ValueError("immutable mail participant mismatch")
                if row[5]>=2:return False
                if tuple(row[6:10])!=(p["subject"],p["body"],p["createdAt"],p["expiresAt"]):raise ValueError("same-version mail content conflict")
                return False
            board_id=mail_board_id(p["messageId"])
            collision=db.execute("SELECT message_id FROM domain_mail WHERE board_id=?",(board_id,)).fetchone()
            if collision and collision[0]!=p["messageId"]:raise ValueError("mail board ID collision")
            db.execute("INSERT INTO domain_mail(message_id,board_id,sender_player,sender_home,recipient_player,recipient_home,subject,body,created_at,expires_at,state,version,read_at,revoked_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,'active',1,NULL,NULL,?)",
                       (p["messageId"],board_id,*parties,p["subject"],p["body"],p["createdAt"],p["expiresAt"],now))
        else:
            if int(event["entity_version"])!=2:raise ValueError("mail revoke must be version 2")
            if p["revokedAt"]!=int(event["created_at"]) or p["revokedAt"]>now+300:raise ValueError("mail revoke timestamp mismatch")
            if row:
                if tuple(row[:4])!=parties:raise ValueError("immutable mail participant mismatch")
                if row[5]>2:raise ValueError("invalid mail version")
                if row[5]==2:
                    if row[10]!=p["revokedAt"]:raise ValueError("same-version mail revoke conflict")
                    return False
                db.execute("UPDATE domain_mail SET state='revoked',version=2,revoked_at=?,updated_at=? WHERE message_id=?",(p["revokedAt"],now,p["messageId"]))
            else:
                board_id=mail_board_id(p["messageId"])
                collision=db.execute("SELECT message_id FROM domain_mail WHERE board_id=?",(board_id,)).fetchone()
                if collision and collision[0]!=p["messageId"]:raise ValueError("mail board ID collision")
                db.execute("INSERT INTO domain_mail(message_id,board_id,sender_player,sender_home,recipient_player,recipient_home,subject,body,created_at,expires_at,state,version,read_at,revoked_at,updated_at) VALUES(?,?,?,?,?,?,'','',?,?, 'revoked',2,NULL,?,?)",
                           (p["messageId"],board_id,*parties,p["revokedAt"],p["revokedAt"],p["revokedAt"],now))

    def mail_rows(self,recipient_player,limit=100):
        home,local=split_player_id(recipient_player)
        if home!=self.server_id or (self.local_player_id and recipient_player!=self.local_player_id):raise PermissionError("mail projection requires explicit local profile")
        limit=max(1,min(100,int(limit)));now=int(self.clock())
        return [dict(row) for row in self.store.db.execute("SELECT * FROM domain_mail WHERE recipient_player=? AND state='active' AND expires_at>? ORDER BY created_at DESC,message_id DESC LIMIT ?",(recipient_player,now,limit))]

    def mark_mail_read(self,recipient_player,board_id):
        home,local=split_player_id(recipient_player)
        if home!=self.server_id or (self.local_player_id and recipient_player!=self.local_player_id):raise PermissionError("mail read requires explicit local profile")
        now=int(self.clock());row=self.store.db.execute("SELECT message_id,read_at FROM domain_mail WHERE recipient_player=? AND board_id=? AND state='active' AND expires_at>?",(recipient_player,int(board_id),now)).fetchone()
        if not row:raise ValueError("unknown active peer mail")
        if row[1] is not None:return False
        self.store.db.execute("UPDATE domain_mail SET read_at=?,updated_at=? WHERE message_id=?",(now,now,row[0]));return True

    def mark_all_mail_read(self,recipient_player):
        home,local=split_player_id(recipient_player)
        if home!=self.server_id or (self.local_player_id and recipient_player!=self.local_player_id):raise PermissionError("mail read-all requires explicit local profile")
        now=int(self.clock())
        return self.store.db.execute("UPDATE domain_mail SET read_at=?,updated_at=? WHERE recipient_player=? AND state='active' AND expires_at>? AND read_at IS NULL",(now,now,recipient_player,now)).rowcount

    def ranking_rows(self,viewer_player,board,limit=100):
        home,local=split_player_id(viewer_player)
        if home!=self.server_id or (self.local_player_id and viewer_player!=self.local_player_id):raise PermissionError("ranking projection requires explicit local profile")
        board=_text(board,"board",80);limit=max(1,min(RANKING_MAX_ROWS,int(limit)));now=int(self.clock());merged={}
        for authority,version,payload_json in self.store.db.execute("SELECT authority_home,version,payload FROM domain_rankings WHERE board=? AND expires_at>? ORDER BY authority_home",(board,now)):
            payload=json.loads(payload_json)
            for source in payload["rows"]:
                row=dict(source,sourceAuthority=authority,snapshotVersion=version)
                prior=merged.get(row["playerId"])
                if prior is None or (row["snapshotVersion"],row["sourceAuthority"])>(prior["snapshotVersion"],prior["sourceAuthority"]):merged[row["playerId"]]=row
        ordered=sorted(merged.values(),key=lambda row:(-row["score"],row["playerId"]))[:limit]
        return [dict(row,rank=index+1) for index,row in enumerate(ordered)]

    def _versioned(self, table, id_col, entity_id, home, version, payload):
        row = self.store.db.execute(f"SELECT version,payload FROM {table} WHERE {id_col}=?", (entity_id,)).fetchone()
        encoded = canonical_json(payload)
        if row and version < row[0]: return False
        if row and version == row[0]:
            if encoded != row[1]: raise ValueError("same-version domain conflict")
            return False
        self.store.db.execute(f"INSERT INTO {table} VALUES(?,?,?,?) ON CONFLICT({id_col}) DO UPDATE SET home_server=excluded.home_server,version=excluded.version,payload=excluded.payload", (entity_id,home,version,encoded))
        return True
