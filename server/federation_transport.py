"""Peer protocol core with no socket/listener implementation."""
import hashlib, hmac, json, time, uuid, threading
from federation_store import canonical_json
from federation_shared_systems import KINDS as SHARED_SYSTEM_KINDS
from federation_trade import TRADE_KINDS
from federation_guild import KINDS as GUILD_KINDS

VERSION=1
MAX_FRAME_BYTES=64*1024
MAX_BATCH=50
OPS=frozenset(("negotiate","heartbeat","push","pull","ack"))

class AuthenticationRequired(PermissionError): pass

def frame_signing_bytes(frame):
    clean=dict(frame); clean.pop("auth",None)
    return canonical_json(clean).encode("utf-8")
def response_signing_bytes(frame):
    clean=dict(frame);clean.pop("responseAuth",None)
    return canonical_json(clean).encode("utf-8")

def encode_frame(frame):
    raw=canonical_json(frame).encode("utf-8")
    if len(raw)>MAX_FRAME_BYTES: raise ValueError("frame too large")
    return len(raw).to_bytes(4,"big")+raw

def decode_frame(raw):
    if not isinstance(raw,(bytes,bytearray)) or len(raw)<4: raise ValueError("malformed frame")
    size=int.from_bytes(raw[:4],"big")
    if size>MAX_FRAME_BYTES or size!=len(raw)-4: raise ValueError("invalid frame length")
    try: value=json.loads(raw[4:])
    except Exception as exc: raise ValueError("invalid frame JSON") from exc
    if not isinstance(value,dict): raise ValueError("frame must be an object")
    return value

class RejectingVerifier:
    def __call__(self, peer_id, message, auth):
        raise AuthenticationRequired("Android Keystore/mTLS verifier is not configured")

class DeterministicTestAuthenticator:
    """TEST ONLY: deterministic HMAC, never suitable for production."""
    def __init__(self, secrets): self.secrets=dict(secrets)
    def sign(self, peer_id, message):
        return {"type":"TEST-HMAC-SHA256","value":hmac.new(self.secrets[peer_id],message,hashlib.sha256).hexdigest()}
    def __call__(self, peer_id, message, auth):
        if not auth or auth.get("type")!="TEST-HMAC-SHA256" or peer_id not in self.secrets: return False
        return hmac.compare_digest(auth.get("value", ""), self.sign(peer_id,message)["value"])

class PeerProtocol:
    def __init__(self,store,server_id,domain_engine=None,verifier=None,clock=time.time,rate_limit=60,identity=None,response_signer=None,shared_systems_engine=None,trade_engine=None,guild_engine=None):
        self.store,self.server_id,self.domain,self.verifier,self.clock=store,server_id,domain_engine,verifier or RejectingVerifier(),clock
        self.shared_systems=shared_systems_engine;self.trade=trade_engine;self.guild=guild_engine
        self.identity=identity; self.response_signer=response_signer; self.rate_limit=rate_limit; self._rates={}; self._lock=threading.RLock(); self._schema()
    def _schema(self):
        self.store.db.executescript("""
        CREATE TABLE IF NOT EXISTS transport_nonces(peer_id TEXT NOT NULL,nonce TEXT NOT NULL,seen_at INTEGER NOT NULL,PRIMARY KEY(peer_id,nonce));
        CREATE TABLE IF NOT EXISTS transport_status(peer_id TEXT PRIMARY KEY,last_seen INTEGER,last_error TEXT NOT NULL DEFAULT '',failures INTEGER NOT NULL DEFAULT 0,next_retry_at INTEGER NOT NULL DEFAULT 0,negotiated_version INTEGER,capabilities TEXT NOT NULL DEFAULT '{}');
        CREATE TABLE IF NOT EXISTS transport_leases(event_id TEXT PRIMARY KEY,peer_id TEXT NOT NULL,leased_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS transport_response_cache(peer_id TEXT NOT NULL,request_id TEXT NOT NULL,nonce TEXT NOT NULL,request_hash TEXT NOT NULL,response BLOB NOT NULL,created_at INTEGER NOT NULL,PRIMARY KEY(peer_id,request_id,nonce));
        """)
    def request(self,op,payload=None,request_id=None,nonce=None):
        return {"version":VERSION,"type":"request","requestId":request_id or str(uuid.uuid4()),"nonce":nonce or str(uuid.uuid4()),"timestamp":int(self.clock()),"sender":self.server_id,"op":op,"payload":payload or {}}
    def handle_bytes(self,raw):
        try:
            request=decode_frame(raw);peer=request.get("sender","");request_hash=hashlib.sha256(canonical_json(request).encode()).hexdigest()
            if not peer or self.verifier(peer,frame_signing_bytes(request),request.get("auth")) is not True:raise AuthenticationRequired("peer authentication failed")
            self._approved(peer);cached=self.store.db.execute("SELECT request_hash,response,created_at FROM transport_response_cache WHERE peer_id=? AND request_id=? AND nonce=?",(peer,request.get("requestId"),request.get("nonce"))).fetchone()
            if cached:
                if cached[2]<int(self.clock())-600:self.store.db.execute("DELETE FROM transport_response_cache WHERE peer_id=? AND request_id=? AND nonce=?",(peer,request.get("requestId"),request.get("nonce")));cached=None
            if cached:
                if cached[0]!=request_hash:raise PermissionError("request identity replay body mismatch")
                return bytes(cached[1])
            self.store.db.execute("SAVEPOINT transport_signed_response")
            try:
                response=self.handle(request,_transaction=False)
                if self.response_signer:
                    response["responder"]=self.server_id;response["responseAuth"]=self.response_signer(response_signing_bytes(response))
                encoded=encode_frame(response);now=int(self.clock())
                self.store.db.execute("DELETE FROM transport_response_cache WHERE created_at<?",(now-600,))
                self.store.db.execute("INSERT INTO transport_response_cache VALUES(?,?,?,?,?,?)",(peer,request["requestId"],request["nonce"],request_hash,encoded,now))
                excess=[r[0:3] for r in self.store.db.execute("SELECT peer_id,request_id,nonce FROM transport_response_cache WHERE peer_id=? ORDER BY created_at DESC,request_id DESC LIMIT -1 OFFSET 512",(peer,))]
                for key in excess:self.store.db.execute("DELETE FROM transport_response_cache WHERE peer_id=? AND request_id=? AND nonce=?",key)
                self.store.db.execute("RELEASE transport_signed_response");return encoded
            except Exception:
                self.store.db.execute("ROLLBACK TO transport_signed_response");self.store.db.execute("RELEASE transport_signed_response");raise
        except (AuthenticationRequired, PermissionError):
            response={"version":VERSION,"type":"response","ok":False,"error":"AuthenticationRequired","message":"peer authentication failed"}
        except Exception as exc:
            response={"version":VERSION,"type":"response","ok":False,"error":type(exc).__name__,"message":str(exc)[:200]}
        if self.response_signer:
            response["responder"]=self.server_id
            response["responseAuth"]=self.response_signer(response_signing_bytes(response))
        return encode_frame(response)
    def handle(self,r,_transaction=True):
        required=("version","type","requestId","nonce","timestamp","sender","op","payload","auth")
        if any(k not in r for k in required): raise ValueError("missing frame field")
        if r["version"]!=VERSION: raise ValueError("protocol version mismatch")
        if r["type"]!="request" or r["op"] not in OPS or not isinstance(r["payload"],dict): raise ValueError("invalid request")
        peer=r["sender"]
        verified=self.verifier(peer,frame_signing_bytes(r),r["auth"])
        if verified is not True: raise AuthenticationRequired("peer authentication failed")
        with self._lock:
            try: self._approved(peer)
            except PermissionError as exc: raise AuthenticationRequired("peer authentication failed") from exc
            if abs(int(self.clock())-int(r["timestamp"]))>300: raise ValueError("stale request")
            self._rate(peer)
            now=int(self.clock())
            if _transaction:self.store.db.execute("SAVEPOINT transport_request")
            try:
                self.store.db.execute("DELETE FROM transport_nonces WHERE seen_at<?",(now-600,))
                try: self.store.db.execute("INSERT INTO transport_nonces VALUES(?,?,?)",(peer,r["nonce"],now))
                except Exception as exc: raise ValueError("replayed request") from exc
                result=getattr(self,"_op_"+r["op"])(peer,r["payload"])
                self.store.db.execute("INSERT INTO transport_status(peer_id,last_seen,last_error,failures,next_retry_at) VALUES(?,?,'',0,0) ON CONFLICT(peer_id) DO UPDATE SET last_seen=excluded.last_seen,last_error='',failures=0,next_retry_at=0",(peer,now))
                if _transaction:self.store.db.execute("RELEASE transport_request")
            except Exception:
                if _transaction:self.store.db.execute("ROLLBACK TO transport_request");self.store.db.execute("RELEASE transport_request")
                raise
        return {"version":VERSION,"type":"response","requestId":r["requestId"],"ok":True,"payload":result}
    def _approved(self,peer):
        row=self.store.db.execute("SELECT state FROM peers WHERE peer_id=?",(peer,)).fetchone()
        if not row or row[0]!="approved": raise PermissionError("unknown or unapproved peer")
    def _rate(self,peer):
        now=int(self.clock()); start,count=self._rates.get(peer,(now,0))
        if now-start>=60: start,count=now,0
        count+=1; self._rates[peer]=(start,count)
        if count>self.rate_limit: raise RuntimeError("peer rate limit exceeded")
    def _op_negotiate(self,peer,p):
        versions=p.get("versions",[])
        if VERSION not in versions: raise ValueError("no compatible protocol version")
        caps=p.get("capabilities",[])
        if not isinstance(caps,list) or len(caps)>32: raise ValueError("invalid capabilities")
        if self.identity is not None:
            row=self.store.db.execute("SELECT public_key,key_algorithm FROM peers WHERE peer_id=?",(peer,)).fetchone()
            from federation_identity import fingerprint
            expected=fingerprint(row[0],row[1]) if row and row[0] else ""
            if (p.get("senderInstallId")!=peer or p.get("senderFingerprint")!=expected or
                p.get("receiverInstallId")!=self.server_id or p.get("receiverFingerprint")!=self.identity.fingerprint):
                raise AuthenticationRequired("negotiation identity binding failed")
        self.store.db.execute("INSERT INTO transport_status(peer_id,negotiated_version,capabilities) VALUES(?,?,?) ON CONFLICT(peer_id) DO UPDATE SET negotiated_version=excluded.negotiated_version,capabilities=excluded.capabilities",(peer,VERSION,canonical_json(caps)))
        capabilities=["events-v1","offline-queue","async-battle-v1","shared-systems-v1"]
        if self.trade is not None:capabilities.append("card-trade-v1")
        if self.guild is not None:capabilities.append("federated-guild-v1")
        return {"version":VERSION,"capabilities":capabilities}
    def _op_heartbeat(self,peer,p): return {"serverTime":int(self.clock()),"mode":self.store.mode()}
    def _op_push(self,peer,p):
        events=p.get("events")
        if not isinstance(events,list) or len(events)>MAX_BATCH: raise ValueError("invalid event batch")
        accepted=[]
        for event in events:
            if event.get("origin")!=peer or event.get("destination")!=self.server_id: raise PermissionError("event peer routing mismatch")
            signature=b""; row=None
            if self.identity is not None:
                from federation_store import signing_bytes
                from federation_identity import verify
                row=self.store.db.execute("SELECT public_key,state,key_algorithm FROM peers WHERE peer_id=?",(peer,)).fetchone()
                signature=event.get("signature")
                if isinstance(signature,str):
                    try: signature=bytes.fromhex(signature)
                    except ValueError: signature=b""
                if not row or row[1]!="approved" or event.get("signature_algorithm")!=row[2] or not verify(row[0],signing_bytes(event),signature or b"",row[2]):
                    raise AuthenticationRequired("event signature failed")
            if event.get("kind") in SHARED_SYSTEM_KINDS:
                if self.shared_systems is None or self.identity is None or not row:
                    raise AuthenticationRequired("shared-system dispatcher requires identity-backed verification")
                normalized=dict(event,signature=signature)
                from federation_identity import verify
                def verified(message,event_signature,algorithm,origin):
                    return origin==peer and algorithm==row[2] and verify(row[0],message,event_signature,algorithm)
                try:
                    ok=self.shared_systems.receive_verified(normalized,verified)
                except (ValueError,PermissionError) as exc:
                    if not str(event.get("kind","")).endswith(".contribution"):
                        raise
                    accepted.append({
                        "eventId":event["event_id"],
                        "status":"rejectedByAuthority",
                        "accepted":False,
                        "reason":type(exc).__name__,
                    })
                    continue
            elif event.get("kind") in TRADE_KINDS:
                if self.trade is None or self.identity is None or not row:
                    raise AuthenticationRequired("card-trade dispatcher requires an enabled identity-backed trade engine")
                ok=self.trade.receive(dict(event,signature=signature))
            elif event.get("kind") in GUILD_KINDS:
                if self.guild is None or self.identity is None or not row:
                    raise AuthenticationRequired("federated-Guild dispatcher requires identity-backed verification")
                normalized=dict(event,signature=signature)
                from federation_identity import verify
                def verified(message,event_signature,algorithm,origin):
                    return origin==peer and algorithm==row[2] and verify(row[0],message,event_signature,algorithm)
                ok=self.guild.receive_verified(normalized,verified)
            else:
                ok=self.domain.receive(event) if self.domain else self.store.ingest_inbox(event)
            accepted.append({"eventId":event["event_id"],"status":"accepted" if ok else "duplicateAlreadyStored","accepted":bool(ok)})
        return {"events":accepted}
    def _op_pull(self,peer,p):
        limit=min(MAX_BATCH,max(1,int(p.get("limit",MAX_BATCH))))
        cutoff=int(self.clock())-60
        stale=[r[0] for r in self.store.db.execute("SELECT event_id FROM transport_leases WHERE leased_at<?",(cutoff,))]
        for event_id in stale:self.store.db.execute("UPDATE events SET state='pending' WHERE event_id=? AND state='delivered'",(event_id,))
        self.store.db.execute("DELETE FROM transport_leases WHERE leased_at<?",(cutoff,))
        leased=[dict(r) for r in self.store.db.execute("SELECT e.* FROM events e JOIN transport_leases l ON l.event_id=e.event_id WHERE l.peer_id=? AND e.direction='outbox' AND e.state='delivered' ORDER BY l.leased_at,e.event_id LIMIT ?",(peer,limit))]
        leased_ids={r["event_id"] for r in leased};rows=leased+[r for r in self.store.due_outbox_for(peer,limit=MAX_BATCH) if r["event_id"] not in leased_ids][:(limit-len(leased))]
        now=int(self.clock())
        for row in rows:
            if row["event_id"] in leased_ids:continue
            changed=self.store.db.execute("UPDATE events SET state='delivered' WHERE event_id=? AND state='pending'",(row["event_id"],)).rowcount
            if changed!=1:raise RuntimeError("failed to lease pulled event")
            self.store.db.execute("INSERT INTO transport_leases VALUES(?,?,?)",(row["event_id"],peer,now))
        for row in rows:
            if isinstance(row.get("signature"),(bytes,bytearray)): row["signature"]=row["signature"].hex()
        return {"events":rows}
    def _op_ack(self,peer,p):
        ids=p.get("eventIds")
        if not isinstance(ids,list) or len(ids)>MAX_BATCH: raise ValueError("invalid acknowledgement batch")
        if len(ids)!=len(set(ids)): raise ValueError("duplicate acknowledgement IDs")
        for event_id in ids:
            row=self.store.db.execute("SELECT e.destination,e.state,l.peer_id FROM events e LEFT JOIN transport_leases l ON l.event_id=e.event_id WHERE e.event_id=? AND e.direction='outbox'",(event_id,)).fetchone()
            if not row or row[0]!=peer or row[1]!="delivered" or row[2]!=peer: raise PermissionError("event was not durably pulled by this peer")
            changed=self.store.db.execute("UPDATE events SET state='acknowledged',acknowledged_at=? WHERE event_id=? AND state='delivered'",(int(self.clock()),event_id)).rowcount
            if changed!=1:raise RuntimeError("acknowledgement lifecycle race")
            self.store.db.execute("DELETE FROM transport_leases WHERE event_id=? AND peer_id=?",(event_id,peer))
        return {"acknowledged":len(ids)}
    def record_disconnect(self,peer,error,base_delay=2,max_delay=300):
        with self._lock:
            row=self.store.db.execute("SELECT failures FROM transport_status WHERE peer_id=?",(peer,)).fetchone(); failures=(row[0] if row else 0)+1
            delay=min(max_delay,base_delay*(2**(failures-1)))
            self.store.db.execute("INSERT INTO transport_status(peer_id,last_error,failures,next_retry_at) VALUES(?,?,?,?) ON CONFLICT(peer_id) DO UPDATE SET last_error=excluded.last_error,failures=excluded.failures,next_retry_at=excluded.next_retry_at",(peer,str(error)[:200],failures,int(self.clock())+delay))
            return delay
