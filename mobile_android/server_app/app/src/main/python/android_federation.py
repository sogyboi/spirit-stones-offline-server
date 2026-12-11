"""Transportless Android federation API. Java owns Keystore and all LAN I/O."""
import json,os,threading,hashlib,uuid,time
from federation_store import FederationStore,signing_bytes,canonical_json
from federation_domains import DomainEngine,global_player_id,split_player_id,canonical_match_id,canonical_mail_id,canonical_ranking_id,canonical_trade_catalog_id
from federation_identity import InstallIdentity,PairingCore,ApprovedPeerVerifier,b64,unb64,verify,auth_envelope,configure_verifier,fingerprint,ED25519,ECDSA_P256_SHA256
from federation_transport import PeerProtocol,frame_signing_bytes,response_signing_bytes,encode_frame,decode_frame
from federation_game_adapter import ExplicitGameAdapter
from federation_shared_systems import SharedSystemsEngine,KINDS as SHARED_SYSTEM_KINDS,ENCOUNTER_TYPES,canonical_contribution_id,MIN_TTL,MAX_TTL,world_boss_block_count
from federation_friend_codes import FriendCodeDirectory,PROFILE_CLASSES,create_friend_card,friend_code,normalize_friend_code,validate_friend_card

LOCAL_ONLY="LOCAL_ONLY";HOST="HOST";JOIN="JOIN";_MODES={LOCAL_ONLY,HOST,JOIN}
SYNC_SESSION_MAX_AGE=240
PEER_MAIL_MIN_TTL=60;PEER_MAIL_MAX_TTL=30*86400
_lock=threading.RLock();_runtime=None

class _KeystoreSigner:
 def __init__(self,callbacks,alias):self.callbacks,self.alias=callbacks,alias
 @property
 def algorithm(self):
  value=str(self.callbacks.signing_algorithm(self.alias))
  if value not in (ED25519,ECDSA_P256_SHA256):raise ValueError("unsupported Keystore signing algorithm")
  return value
 @property
 def public_key(self):
  value=bytes(self.callbacks.public_key(self.alias))
  if (self.algorithm==ED25519 and len(value)!=32) or (self.algorithm==ECDSA_P256_SHA256 and (len(value)!=65 or value[:1]!=b"\x04")):raise ValueError("non-canonical Keystore public key")
  return value
 def sign(self,message):
  value=bytes(self.callbacks.sign_bytes(self.alias,bytes(message)))
  if self.algorithm==ED25519 and len(value)!=64:raise ValueError("invalid Ed25519 signature")
  if self.algorithm==ECDSA_P256_SHA256 and not (8<=len(value)<=72):raise ValueError("invalid DER P-256 signature")
  if self.callbacks.federation_verify(self.algorithm,self.public_key,bytes(message),value) is not True:raise ValueError("Keystore signature failed canonical verification")
  return value

class _Runtime:
 def __init__(self,config,callbacks):
  root=os.path.realpath(os.path.abspath(config["appPrivateRoot"]));self.root=root;self.callbacks=callbacks
  def path(value):
   result=os.path.realpath(os.path.abspath(value));
   if os.path.commonpath((root,result))!=root:raise ValueError("path escaped app-private root")
   return result
  federation_dir=path(config.get("federationDir",os.path.join(root,"federation")));os.makedirs(federation_dir,exist_ok=True)
  self.progression_path=path(config["progressionPath"]);self.social_path=path(config["socialPath"])
  explicit_shared=config.get("sharedStatePath")
  if explicit_shared:self.shared_state_path=path(explicit_shared)
  else:
   default_shared=os.path.join(os.path.dirname(self.social_path),"shared_multiplayer.sqlite")
   inherited_shared=os.environ.get("SPIRIT_STONES_SHARED_STATE_PATH")
   try:self.shared_state_path=path(inherited_shared) if inherited_shared else path(default_shared)
   except ValueError:self.shared_state_path=path(default_shared)
  configure_verifier(callbacks.federation_verify)
  self.store=FederationStore(os.path.join(federation_dir,"state.db"),clock=self.now);self.signer=_KeystoreSigner(callbacks,config.get("keyAlias","spirit_stones_federation_ed25519_v1"))
  self.identity=InstallIdentity(str(config["installId"]),self.signer.public_key,self.signer.algorithm);self.profile_id=str(config["profileId"]);self.profile_class=str(config.get("profileClass","canonical"))
  if self.profile_class not in PROFILE_CLASSES:raise ValueError("invalid federation profile class")
  self.player_id=global_player_id(self.identity.install_id,self.profile_id);self.domain=DomainEngine(self.store,self.identity.install_id,clock=self.now,local_player_id=self.player_id)
  self.shared_systems=SharedSystemsEngine(self.store,self.identity.install_id,clock=self.now)
  self.domain.register_player_authority(self.player_id,self.identity.install_id);self.adapter=ExplicitGameAdapter(self.identity.install_id,self.profile_id,self.progression_path,self.social_path,self.domain);self.domain.reward_callback=self.adapter.reward_callback
  self.pairing=PairingCore(self.store,self.identity,self.signer,clock=self.now);self.friend_codes=FriendCodeDirectory(self.store,self.profile_class,clock=self.now);self.protocol=PeerProtocol(self.store,self.identity.install_id,domain_engine=self.domain,verifier=ApprovedPeerVerifier(self.store),identity=self.identity,response_signer=lambda m:{"type":self.signer.algorithm,"value":b64(self.signer.sign(m))},clock=self.now,shared_systems_engine=self.shared_systems)
  self.store.db.executescript("""CREATE TABLE IF NOT EXISTS android_peer_bindings(peer_id TEXT PRIMARY KEY,signing_algorithm TEXT NOT NULL,signing_fingerprint TEXT NOT NULL,tls_fingerprint TEXT NOT NULL,host TEXT NOT NULL,port INTEGER NOT NULL,approval_state TEXT NOT NULL,generation INTEGER NOT NULL DEFAULT 1,binding_hash TEXT NOT NULL DEFAULT '',updated_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS android_sync_sessions(session_id TEXT PRIMARY KEY,peer_id TEXT NOT NULL,generation INTEGER NOT NULL,stage TEXT NOT NULL,request_json TEXT NOT NULL,event_ids_json TEXT NOT NULL DEFAULT '[]',pull_ids_json TEXT NOT NULL DEFAULT '[]',state TEXT NOT NULL,updated_at INTEGER NOT NULL);""")
  if "signing_algorithm" not in {x[1] for x in self.store.db.execute("PRAGMA table_info(android_peer_bindings)")}:
   self.store.db.execute("ALTER TABLE android_peer_bindings ADD COLUMN signing_algorithm TEXT NOT NULL DEFAULT 'Ed25519'")
  columns={x[1] for x in self.store.db.execute("PRAGMA table_info(android_peer_bindings)")}
  if "generation" not in columns:self.store.db.execute("ALTER TABLE android_peer_bindings ADD COLUMN generation INTEGER NOT NULL DEFAULT 1")
  if "binding_hash" not in columns:self.store.db.execute("ALTER TABLE android_peer_bindings ADD COLUMN binding_hash TEXT NOT NULL DEFAULT ''")
  session_columns={x[1] for x in self.store.db.execute("PRAGMA table_info(android_sync_sessions)")}
  if "abort_reason" not in session_columns:self.store.db.execute("ALTER TABLE android_sync_sessions ADD COLUMN abort_reason TEXT NOT NULL DEFAULT ''")
  self.store.db.execute("UPDATE android_sync_sessions SET state='aborted',abort_reason='process_restart',updated_at=? WHERE state='active'",(int(self.now()),))
  self.mode=LOCAL_ONLY;self.desired_mode=LOCAL_ONLY;self.mode_error="";self.generation=0;self.peer=None;self.store.set_mode("private_offline");self.callbacks.stop_transport(0)
  self.profile_published_peers=set()
 def now(self):
  callback=getattr(self.callbacks,"now_seconds",None);return float(callback()) if callable(callback) else time.time()
 def serialized(self,name,operation):
  # Exact callback is mandatory; no fallback to an independent Java lock.
  bridge=getattr(self.callbacks,"federation_serialized",None)
  if not callable(bridge):raise RuntimeError("authoritative federation serializer callback is unavailable")
  return bridge(name,operation)
 def author(self,kind,destination,entity,version,payload,ttl=86400):
  return self.serialized("federation.author."+kind,lambda:self.author_unserialized(kind,destination,entity,version,payload,ttl))
 def author_unserialized(self,kind,destination,entity,version,payload,ttl=86400):
  event=self.domain.emit(destination,kind,entity,version,payload,ttl_seconds=ttl);signature=self.signer.sign(signing_bytes(event));event["signature"]=signature;event["signature_algorithm"]=self.signer.algorithm
  self.store.db.execute("UPDATE events SET signature=?,signature_algorithm=? WHERE event_id=?",(signature,self.signer.algorithm,event["event_id"]));self.domain.apply_local(event)
  if kind.startswith("friend."):self.reconcile_social()
  return event
 def author_shared(self,kind,destination,entity,epoch,payload,ttl=86400):
  return self.serialized("federation.shared."+kind,lambda:_transaction(self,lambda:self.author_shared_unserialized(kind,destination,entity,epoch,payload,ttl)))
 def author_shared_unserialized(self,kind,destination,entity,epoch,payload,ttl=86400):
  now=int(self.now())
  return _author_shared_exact_unserialized(
   self,kind,destination,entity,epoch,payload,now,now+int(ttl))
 def signed_request(self,op,payload):
  request=self.protocol.request(op,payload);request["auth"]=auth_envelope(self.signer,frame_signing_bytes(request));return request
 def reconcile_social(self):
  with open(self.social_path,"r",encoding="utf-8") as handle:state=json.load(handle)
  profile=self.profile_id;state.setdefault("friends",{}).setdefault(profile,[]);state.setdefault("incoming",{}).setdefault(profile,[]);state.setdefault("outgoing",{}).setdefault(profile,[])
  accepted=state.setdefault("federationFriends",{}).setdefault(profile,{});incoming=state.setdefault("federationIncoming",{}).setdefault(profile,{});outgoing=state.setdefault("federationOutgoing",{}).setdefault(profile,{})
  accepted.clear();incoming.clear();outgoing.clear()
  for a,b,status in self.store.db.execute("SELECT a,b,state FROM domain_friends WHERE a=? OR b=?",(self.player_id,self.player_id)):
   other=b if a==self.player_id else a;home,local=split_player_id(other);record={"globalPlayerId":other,"homeServer":home,"localProfile":local,"displayId":local}
   if status=="accepted":accepted[other]=record
   elif status=="pending":(outgoing if a==self.player_id else incoming)[other]=record
  state["friends"][profile]=sorted({v["displayId"] for v in accepted.values()});state["incoming"][profile]=sorted({v["displayId"] for v in incoming.values()});state["outgoing"][profile]=sorted({v["displayId"] for v in outgoing.values()})
  from federation_game_adapter import _write
  _write(self.social_path,state)

def _r():
 if _runtime is None:raise RuntimeError("android federation is not initialized")
 return _runtime
def _publish_shared_authority(r):
 os.environ["SPIRIT_STONES_SHARED_AUTHORITY_HOME_ID"]=(str(r.peer["peerId"]) if r.mode==JOIN and r.peer else r.identity.install_id)
def _load(value):return json.loads(value) if isinstance(value,str) else value
def _load_response(value):
 if not isinstance(value,str):
  try:value=bytes(value).decode("utf-8")
  except (TypeError,ValueError,UnicodeDecodeError) as exc:raise ValueError("sync response must be UTF-8 JSON bytes") from exc
 try:result=json.loads(value)
 except (TypeError,ValueError) as exc:raise ValueError("sync response must be a JSON object") from exc
 if not isinstance(result,dict):raise ValueError("sync response must be a JSON object")
 return result
def _dump(value):return json.dumps(value,sort_keys=True,separators=(",",":"))
def _transaction(r,operation):
 name="android_federation_"+uuid.uuid4().hex
 r.store.db.execute("SAVEPOINT "+name)
 try:
  value=operation();r.store.db.execute("RELEASE "+name);return value
 except BaseException:
  r.store.db.execute("ROLLBACK TO "+name);r.store.db.execute("RELEASE "+name);raise
def _author_shared_exact_unserialized(r,kind,destination,entity,epoch,payload,created_at,expires_at):
 body=dict(payload,protocolVersion=1);destination=str(destination);entity=str(entity);epoch=int(epoch);created_at=int(created_at);expires_at=int(expires_at)
 if not MIN_TTL<=expires_at-created_at<=MAX_TTL:raise ValueError("invalid exact shared event lifetime")
 identity="shared1."+hashlib.sha256(canonical_json({"destination":destination,"kind":kind,"entity":entity,"epoch":epoch,"payload":body}).encode()).hexdigest()
 existing=r.store.db.execute("SELECT * FROM events WHERE event_id=? AND direction='outbox'",(identity,)).fetchone()
 if existing:
  value=dict(existing);value["payload"]=json.loads(value["payload"])
  if (value["kind"]!=kind or value["destination"]!=destination or value["entity_id"]!=entity or value["entity_version"]!=epoch
      or value["payload"]!=body or int(value["created_at"])!=created_at or int(value["expires_at"])!=expires_at):raise ValueError("shared operation identity conflict")
  return value
 event=r.store.enqueue_outbox(r.identity.install_id,destination,kind,entity,epoch,body,event_id=identity,created_at=created_at,expires_at=expires_at)
 signature=r.signer.sign(signing_bytes(event));event["signature"]=signature;event["signature_algorithm"]=r.signer.algorithm
 r.store.db.execute("UPDATE events SET signature=?,signature_algorithm=? WHERE event_id=?",(signature,r.signer.algorithm,event["event_id"]))
 # A JOIN contribution is speculative until an authority-signed accepted fact
 # arrives. A signed response acknowledges transport only; it does not reduce.
 if not (kind.endswith(".contribution") and str(body.get("authority"))!=r.identity.install_id):r.shared_systems.apply_local(event)
 if destination==r.identity.install_id:r.store.acknowledge(event["event_id"])
 return event
def _public(event):
 value=dict(event)
 if isinstance(value.get("signature"),(bytes,bytearray)):value["signature"]=bytes(value["signature"]).hex()
 return value
def _stored_outbox(r,kind,entity_id,entity_version=None):
 if entity_version is None:
  row=r.store.db.execute("SELECT * FROM events WHERE direction='outbox' AND kind=? AND entity_id=? ORDER BY created_at,event_id LIMIT 1",(kind,str(entity_id))).fetchone()
 else:
  row=r.store.db.execute("SELECT * FROM events WHERE direction='outbox' AND kind=? AND entity_id=? AND entity_version=? ORDER BY created_at,event_id LIMIT 1",(kind,str(entity_id),int(entity_version))).fetchone()
 if not row:return None
 value=dict(row);value["payload"]=json.loads(value["payload"]);return value
def _approved_mail_recipient(r,recipient_profile,recipient_home):
 profile=str(recipient_profile);home=str(recipient_home);recipient=global_player_id(home,profile)
 binding=r.store.db.execute("SELECT p.state,b.approval_state FROM peers p JOIN android_peer_bindings b ON b.peer_id=p.peer_id WHERE p.peer_id=?",(home,)).fetchone()
 if not binding or tuple(binding)!=("approved","approved"):raise PermissionError("peer mail requires an approved recipient home")
 pair=":".join(sorted((r.player_id,recipient)));friend=r.store.db.execute("SELECT state FROM domain_friends WHERE pair_id=?",(pair,)).fetchone()
 if not friend or friend[0]!="accepted":raise PermissionError("peer mail requires an accepted recipient")
 return recipient

def _approved_friend_target(r,profile,home,require_profile=False):
 profile=str(profile);home=str(home);other=global_player_id(home,profile)
 if other==r.player_id:raise ValueError("friend target must be a different global player")
 binding=r.store.db.execute("SELECT p.state,b.approval_state FROM peers p JOIN android_peer_bindings b ON b.peer_id=p.peer_id WHERE p.peer_id=?",(home,)).fetchone()
 if not binding or tuple(binding)!=("approved","approved"):raise PermissionError("friend operation requires an approved peer home")
 if require_profile:
  row=r.store.db.execute("SELECT home_server,payload FROM domain_profiles WHERE player_id=?",(other,)).fetchone()
  if not row or row[0]!=home:raise ValueError("friend search target has no signed profile snapshot")
  public=json.loads(row[1])
  if public.get("playerId")!=other or public.get("homeServer")!=home:raise ValueError("signed friend profile identity mismatch")
 return other

def _approved_shared_peer(r,home):
 home=str(home);row=r.store.db.execute("SELECT p.state,b.approval_state FROM peers p JOIN android_peer_bindings b ON b.peer_id=p.peer_id WHERE p.peer_id=?",(home,)).fetchone()
 if home==r.identity.install_id or not row or tuple(row)!=("approved","approved"):raise PermissionError("shared operation requires a distinct approved peer home")
 return home
def _approved_shared_destinations(r):
 return [str(row[0]) for row in r.store.db.execute(
  "SELECT b.peer_id FROM android_peer_bindings b JOIN peers p ON p.peer_id=b.peer_id "
  "WHERE b.approval_state='approved' AND p.state='approved' ORDER BY b.peer_id")]
def _route_destinations(r):
 peers=_approved_shared_destinations(r)
 # A HOST may begin a signed local round before the first peer arrives. Keep
 # that audit event out of the transport queue while preserving projection.
 return peers if peers else [r.identity.install_id]

def _shared_existing(r,destination,kind,entity,epoch,match_key=None,match_value=None):
 rows=r.store.db.execute("SELECT * FROM events WHERE direction='outbox' AND destination=? AND kind=? AND entity_id=? AND entity_version=? ORDER BY created_at,event_id",(str(destination),kind,str(entity),int(epoch)))
 found=[]
 for row in rows:
  value=dict(row);value["payload"]=json.loads(value["payload"])
  if match_key is None or value["payload"].get(match_key)==match_value:found.append(value)
 if len(found)>1:raise ValueError("ambiguous durable shared operation")
 return found[0] if found else None

def _shared_result(event):return _dump(_public(event))
def _shared_retry_matches(existing,expected):
 if any(existing["payload"].get(key,0 if key=="blockCount" else None)!=value for key,value in expected.items()):raise ValueError("shared operation retry conflict")
 return _shared_result(existing)

def shared_guild_create(destination,guild_id,name):
 r=_r();destination=_approved_shared_peer(r,destination);guild_id=str(guild_id);existing=_shared_existing(r,destination,"guild.create",guild_id,1)
 if existing:return _shared_retry_matches(existing,{"name":str(name),"authority":r.identity.install_id})
 payload={"guildId":guild_id,"authority":r.identity.install_id,"epoch":1,"name":str(name)}
 return _shared_result(r.author_shared("guild.create",destination,guild_id,1,payload))

def _shared_guild_member(kind,destination,guild_id,epoch,player_id,player_home):
 r=_r();destination=_approved_shared_peer(r,destination);guild_id=str(guild_id);epoch=int(epoch);existing=_shared_existing(r,destination,kind,guild_id,epoch)
 if existing:
  expected=(str(player_id),str(player_home),r.identity.install_id)
  if (existing["payload"].get("playerId"),existing["payload"].get("playerHome"),existing["payload"].get("authority"))!=expected:raise ValueError("guild membership retry conflict")
  return _shared_result(existing)
 payload={"guildId":guild_id,"authority":r.identity.install_id,"epoch":epoch,"playerId":str(player_id),"playerHome":str(player_home)}
 return _shared_result(r.author_shared(kind,destination,guild_id,epoch,payload))

def shared_guild_join(destination,guild_id,epoch,player_id,player_home):return _shared_guild_member("guild.member.join",destination,guild_id,epoch,player_id,player_home)
def shared_guild_leave(destination,guild_id,epoch,player_id,player_home):return _shared_guild_member("guild.member.leave",destination,guild_id,epoch,player_id,player_home)

def shared_guild_state(guild_id):
 r=_r();guild=r.store.db.execute("SELECT * FROM shared_guilds WHERE guild_id=?",(str(guild_id),)).fetchone()
 members=[dict(row) for row in r.store.db.execute("SELECT * FROM shared_guild_members WHERE guild_id=? ORDER BY player_id",(str(guild_id),))]
 return _dump({"guild":dict(guild) if guild else None,"members":members})

def shared_guild_battle_open(destination,battle_id,guild_id,epoch,target,closes_at,ttl=86400):
 r=_r();destination=_approved_shared_peer(r,destination);battle_id=str(battle_id);epoch=int(epoch);existing=_shared_existing(r,destination,"guild_battle.open",battle_id,epoch)
 if existing:return _shared_retry_matches(existing,{"guildId":str(guild_id),"target":int(target),"closesAt":int(closes_at),"authority":r.identity.install_id})
 now=int(r.now());payload={"battleId":battle_id,"guildId":str(guild_id),"authority":r.identity.install_id,"epoch":epoch,"target":int(target),"openedAt":now,"closesAt":int(closes_at)}
 return _shared_result(r.author_shared("guild_battle.open",destination,battle_id,epoch,payload,int(ttl)))

def _shared_contribute(kind,destination,entity_id,epoch,amount,nonce,guild_id=None,encounter_type=None,block_count=0):
 if encounter_type=="world_boss":block_count=world_boss_block_count(block_count)
 r=_r();destination=_approved_shared_peer(r,destination);entity_id=str(entity_id);epoch=int(epoch);nonce=str(nonce);contribution_id=canonical_contribution_id(entity_id,epoch,r.player_id,nonce);existing=_shared_existing(r,destination,kind,entity_id,epoch,"contributionId",contribution_id)
 if existing:
  expected={"amount":int(amount),"authority":destination}
  if kind=="guild_battle.contribution":expected["guildId"]=str(guild_id)
  else:expected["encounterType"]=str(encounter_type)
  if encounter_type=="world_boss":expected["blockCount"]=block_count
  return _shared_retry_matches(existing,expected)
 round_row=r.store.db.execute("SELECT authority,guild_id,system_type,epoch,state,opened_at,closes_at FROM shared_rounds WHERE entity_id=?",(entity_id,)).fetchone()
 if not round_row or round_row[0]!=destination or round_row[3]!=epoch or round_row[4]!="open":raise ValueError("shared contribution round unavailable")
 now=int(r.now());payload={"authority":destination,"epoch":epoch,"contributionId":contribution_id,"playerId":r.player_id,"playerHome":r.identity.install_id,"nonce":nonce,"amount":int(amount),"createdAt":now}
 if kind=="guild_battle.contribution":payload.update({"battleId":entity_id,"guildId":str(guild_id)})
 else:payload.update({"encounterId":entity_id,"encounterType":str(encounter_type)})
 if encounter_type=="world_boss" and block_count:payload["blockCount"]=block_count
 return _shared_result(r.author_shared(kind,destination,entity_id,epoch,payload))

def shared_guild_battle_contribute(destination,battle_id,guild_id,epoch,amount,nonce):return _shared_contribute("guild_battle.contribution",destination,battle_id,epoch,amount,nonce,guild_id=guild_id)

def _shared_close(kind,destination,entity_id,epoch,guild_id=None,encounter_type=None):
 r=_r();destination=_approved_shared_peer(r,destination)
 if destination==r.identity.install_id:raise PermissionError("shared close destination must be a peer")
 entity_id=str(entity_id);epoch=int(epoch);existing=_shared_existing(r,destination,kind,entity_id,epoch)
 if existing:
  expected={"authority":r.identity.install_id}
  if kind=="guild_battle.close":expected["guildId"]=str(guild_id)
  else:expected["encounterType"]=str(encounter_type)
  return _shared_retry_matches(existing,expected)
 snapshot=r.shared_systems.round_snapshot(entity_id)
 if not snapshot or snapshot["authority"]!=r.identity.install_id or snapshot["epoch"]!=epoch or snapshot["state"]!="open":raise PermissionError("only local round authority may close")
 total=int(snapshot["contributionTotal"]);outcome="cleared" if total>=int(snapshot["target"]) else "failed";payload={"authority":r.identity.install_id,"epoch":epoch,"finalTotal":total,"outcome":outcome}
 if kind=="guild_battle.close":payload.update({"battleId":entity_id,"guildId":str(guild_id)})
 else:payload.update({"encounterId":entity_id,"encounterType":str(encounter_type)})
 return _shared_result(r.author_shared(kind,destination,entity_id,epoch,payload))

def shared_guild_battle_close(destination,battle_id,guild_id,epoch):return _shared_close("guild_battle.close",destination,battle_id,epoch,guild_id=guild_id)

def shared_encounter_open(destination,encounter_id,encounter_type,epoch,target,closes_at,ttl=86400):
 r=_r();destination=_approved_shared_peer(r,destination);encounter_id=str(encounter_id);encounter_type=str(encounter_type)
 if encounter_type not in ENCOUNTER_TYPES:raise ValueError("invalid shared encounter type")
 existing=_shared_existing(r,destination,"encounter.open",encounter_id,int(epoch))
 if existing:return _shared_retry_matches(existing,{"encounterType":encounter_type,"target":int(target),"closesAt":int(closes_at),"authority":r.identity.install_id})
 now=int(r.now());payload={"encounterId":encounter_id,"encounterType":encounter_type,"authority":r.identity.install_id,"epoch":int(epoch),"target":int(target),"openedAt":now,"closesAt":int(closes_at)}
 return _shared_result(r.author_shared("encounter.open",destination,encounter_id,int(epoch),payload,int(ttl)))

def shared_encounter_contribute(destination,encounter_id,encounter_type,epoch,amount,nonce):return _shared_contribute("encounter.contribution",destination,encounter_id,epoch,amount,nonce,encounter_type=encounter_type)
def shared_encounter_close(destination,encounter_id,encounter_type,epoch):return _shared_close("encounter.close",destination,encounter_id,epoch,encounter_type=encounter_type)
def shared_round_state(entity_id):return _dump(_r().shared_systems.round_snapshot(str(entity_id)))

def shared_world_boss_open(destination,entity_id,epoch,target,closes_at,ttl=86400):return shared_encounter_open(destination,entity_id,"world_boss",epoch,target,closes_at,ttl)
def shared_world_boss_contribute(destination,entity_id,epoch,amount,nonce,block_count=0):return _shared_contribute("encounter.contribution",destination,entity_id,epoch,amount,nonce,encounter_type="world_boss",block_count=block_count)
def shared_world_boss_close(destination,entity_id,epoch):return shared_encounter_close(destination,entity_id,"world_boss",epoch)
def shared_raid_open(destination,entity_id,epoch,target,closes_at,ttl=86400):return shared_encounter_open(destination,entity_id,"raid",epoch,target,closes_at,ttl)
def shared_raid_contribute(destination,entity_id,epoch,amount,nonce):return shared_encounter_contribute(destination,entity_id,"raid",epoch,amount,nonce)
def shared_raid_close(destination,entity_id,epoch):return shared_encounter_close(destination,entity_id,"raid",epoch)
def shared_hellgate_open(destination,entity_id,epoch,target,closes_at,ttl=86400):return shared_encounter_open(destination,entity_id,"hellgate",epoch,target,closes_at,ttl)
def shared_hellgate_contribute(destination,entity_id,epoch,amount,nonce):return shared_encounter_contribute(destination,entity_id,"hellgate",epoch,amount,nonce)
def shared_hellgate_close(destination,entity_id,epoch):return shared_encounter_close(destination,entity_id,"hellgate",epoch)

def world_boss_route_status():
 r=_r();authority=(r.peer["peerId"] if r.mode==JOIN and r.peer else r.identity.install_id)
 return _dump({"mode":r.mode,"localHome":r.identity.install_id,"authorityHome":authority,"twoHomeOnly":True})
def _world_boss_close_unserialized(r,entity_id,epoch,destinations,created_at=None):
 snapshot=r.shared_systems.round_snapshot(entity_id)
 if not snapshot or snapshot["system_type"]!="world_boss" or snapshot["authority"]!=r.identity.install_id or int(snapshot["epoch"])!=int(epoch):raise PermissionError("World Boss close requires local signed authority")
 if snapshot["state"]=="closed":return []
 now=int(r.now()) if created_at is None else int(created_at);total=int(snapshot["contributionTotal"]);target=int(snapshot["target"])
 outcome="cleared" if total>=target else "failed"
 if outcome=="failed" and now<int(snapshot["closes_at"]):raise ValueError("failed World Boss round cannot close before deadline")
 payload={"encounterId":str(entity_id),"encounterType":"world_boss","authority":r.identity.install_id,"epoch":int(epoch),"finalTotal":total,"outcome":outcome}
 results=[]
 for destination in destinations:
  existing=_shared_existing(r,destination,"encounter.close",entity_id,epoch)
  if existing:
   _shared_retry_matches(existing,payload);results.append(existing);continue
  results.append(_author_shared_exact_unserialized(
   r,"encounter.close",destination,entity_id,epoch,payload,now,now+MAX_TTL))
 return results
def world_boss_route_prepare(entity_id,epoch,target,opened_at,closes_at):
 r=_r();entity_id=str(entity_id);epoch=int(epoch);target=int(target);opened_at=int(opened_at);closes_at=int(closes_at)
 if r.mode==LOCAL_ONLY:return _dump({"mode":LOCAL_ONLY,"entityId":entity_id,"state":"local"})
 if r.mode==JOIN:
  authority=r.peer["peerId"] if r.peer else ""
  row=r.shared_systems.round_snapshot(entity_id)
  if not row:return _dump({"mode":JOIN,"entityId":entity_id,"state":"awaitingAuthority","authorityHome":authority})
  if row["system_type"]!="world_boss" or row["authority"]!=authority:raise PermissionError("JOIN World Boss round authority mismatch")
  return _dump({"mode":JOIN,"entityId":entity_id,"state":row["state"],"epoch":int(row["epoch"]),"authorityHome":authority})
 if r.mode!=HOST:raise PermissionError("unsupported World Boss federation mode")
 def operation():
  destinations=_route_destinations(r);prior=r.shared_systems.round_snapshot(entity_id)
  if prior:
   if prior["system_type"]!="world_boss" or prior["authority"]!=r.identity.install_id:raise PermissionError("HOST World Boss authority mismatch")
   if int(prior["epoch"])>epoch:return {"mode":HOST,"entityId":entity_id,"state":prior["state"],"epoch":int(prior["epoch"]),"authorityHome":r.identity.install_id}
   if int(prior["epoch"])==epoch:
    if int(prior["target"])!=target:raise ValueError("World Boss target conflict")
    if prior["state"]=="open":
     payload={"encounterId":entity_id,"encounterType":"world_boss","authority":r.identity.install_id,"epoch":epoch,"target":target,"openedAt":int(prior["opened_at"]),"closesAt":int(prior["closes_at"])}
     for destination in destinations:
      existing=_shared_existing(r,destination,"encounter.open",entity_id,epoch)
      if existing:_shared_retry_matches(existing,payload)
      else:_author_shared_exact_unserialized(r,"encounter.open",destination,entity_id,epoch,payload,int(prior["opened_at"]),int(prior["closes_at"]))
    return {"mode":HOST,"entityId":entity_id,"state":prior["state"],"epoch":epoch,"authorityHome":r.identity.install_id}
   if prior["state"]=="open":_world_boss_close_unserialized(r,entity_id,int(prior["epoch"]),destinations)
  if not MIN_TTL<=closes_at-opened_at<=MAX_TTL or opened_at>int(r.now()) or closes_at<=int(r.now()):raise ValueError("invalid current World Boss window")
  payload={"encounterId":entity_id,"encounterType":"world_boss","authority":r.identity.install_id,"epoch":epoch,"target":target,"openedAt":opened_at,"closesAt":closes_at}
  for destination in destinations:
   existing=_shared_existing(r,destination,"encounter.open",entity_id,epoch)
   if existing:_shared_retry_matches(existing,payload)
   else:_author_shared_exact_unserialized(r,"encounter.open",destination,entity_id,epoch,payload,opened_at,closes_at)
  return {"mode":HOST,"entityId":entity_id,"state":"open","epoch":epoch,"authorityHome":r.identity.install_id}
 return _dump(r.serialized("federation.route.world_boss.prepare",lambda:_transaction(r,operation)))
def world_boss_route_contribute(entity_id,epoch,amount,nonce,block_count=0):
 r=_r();entity_id=str(entity_id);epoch=int(epoch);amount=int(amount);nonce=str(nonce);block_count=world_boss_block_count(block_count)
 if r.mode==LOCAL_ONLY:return _dump({"mode":LOCAL_ONLY,"entityId":entity_id,"state":"local"})
 if r.mode==JOIN:
  if not r.peer:raise PermissionError("JOIN World Boss contribution requires selected authority")
  event=_load(shared_world_boss_contribute(r.peer["peerId"],entity_id,epoch,amount,nonce,block_count))
  event_payload=_load(event["payload"])
  return _dump({"mode":JOIN,"entityId":entity_id,"state":"queued","contributionId":event_payload["contributionId"],"eventId":event["event_id"],"amount":int(event_payload["amount"]),"blockCount":int(event_payload.get("blockCount",0))})
 if r.mode!=HOST:raise PermissionError("unsupported World Boss federation mode")
 def operation():
  r.store.db.execute("CREATE TABLE IF NOT EXISTS android_route_world_boss_contributions(contribution_id TEXT PRIMARY KEY,entity_id TEXT NOT NULL,epoch INTEGER NOT NULL,submitted_amount INTEGER NOT NULL,accepted_amount INTEGER NOT NULL,block_count INTEGER NOT NULL,event_id TEXT NOT NULL)")
  contribution_id=canonical_contribution_id(entity_id,epoch,r.player_id,nonce)
  receipt=r.store.db.execute("SELECT entity_id,epoch,submitted_amount,accepted_amount,block_count,event_id FROM android_route_world_boss_contributions WHERE contribution_id=?",(contribution_id,)).fetchone()
  if receipt:
   if (receipt[0],int(receipt[1]),int(receipt[2]),int(receipt[4]))!=(entity_id,epoch,amount,block_count):raise ValueError("World Boss contribution retry conflict")
   return {"mode":HOST,"entityId":entity_id,"state":"accepted","contributionId":contribution_id,"eventId":receipt[5],"amount":int(receipt[3]),"blockCount":int(receipt[4])}
  destinations=_route_destinations(r);persisted=None
  for destination in destinations:
   existing=_shared_existing(r,destination,"encounter.contribution",entity_id,epoch,"contributionId",contribution_id)
   if existing:
    _shared_retry_matches(existing,{"encounterType":"world_boss","authority":r.identity.install_id,"amount":amount,"blockCount":block_count})
    persisted=persisted or existing
  # Old damage-only facts have no route receipt. Reuse their signed amount
  # and implicit zero blocks; never guess a previously clipped submission.
  if persisted:
   return {"mode":HOST,"entityId":entity_id,"state":"accepted","contributionId":contribution_id,"eventId":persisted["event_id"],"amount":int(persisted["payload"]["amount"]),"blockCount":int(persisted["payload"].get("blockCount",0))}
  snapshot=r.shared_systems.round_snapshot(entity_id)
  if (not snapshot or snapshot["system_type"]!="world_boss" or snapshot["authority"]!=r.identity.install_id
      or int(snapshot["epoch"])!=epoch or snapshot["state"]!="open"):raise ValueError("HOST World Boss contribution round unavailable")
  accepted=min(max(0,amount),max(0,int(snapshot["target"])-int(snapshot["contributionTotal"])))
  if accepted<=0:raise ValueError("World Boss contribution has no remaining authority damage")
  created=int(r.now())
  payload={"encounterId":entity_id,"encounterType":"world_boss","authority":r.identity.install_id,"epoch":epoch,"contributionId":contribution_id,"playerId":r.player_id,"playerHome":r.identity.install_id,"nonce":nonce,"amount":accepted,"createdAt":created}
  if block_count:payload["blockCount"]=block_count
  first=persisted
  for destination in destinations:
   existing=_shared_existing(r,destination,"encounter.contribution",entity_id,epoch,"contributionId",contribution_id)
   event=existing or _author_shared_exact_unserialized(r,"encounter.contribution",destination,entity_id,epoch,payload,created,created+MAX_TTL)
   first=first or event
  r.store.db.execute("INSERT INTO android_route_world_boss_contributions VALUES(?,?,?,?,?,?,?)",(contribution_id,entity_id,epoch,amount,accepted,block_count,first["event_id"]))
  updated=r.shared_systems.round_snapshot(entity_id)
  if updated["state"]=="open" and int(updated["contributionTotal"])>=int(updated["target"]):_world_boss_close_unserialized(r,entity_id,epoch,destinations)
  return {"mode":HOST,"entityId":entity_id,"state":"accepted","contributionId":contribution_id,"eventId":first["event_id"],"amount":accepted,"blockCount":block_count}
 return _dump(r.serialized("federation.route.world_boss.contribute",lambda:_transaction(r,operation)))

ROUTED_ENCOUNTER_TYPES=("raid","hellgate")

def _routed_encounter_type(value):
 value=str(value)
 if value not in ROUTED_ENCOUNTER_TYPES:raise ValueError("unsupported routed encounter type")
 return value

def _routed_encounter_request_ledger(r):
 r.store.db.execute(
  "CREATE TABLE IF NOT EXISTS routed_encounter_requests("
  "contribution_id TEXT PRIMARY KEY,system_type TEXT NOT NULL,"
  "entity_id TEXT NOT NULL,epoch INTEGER NOT NULL,"
  "submitted_amount INTEGER NOT NULL,accepted_amount INTEGER NOT NULL,"
  "event_id TEXT NOT NULL)")

def shared_encounter_route_status(encounter_type):
 encounter_type=_routed_encounter_type(encounter_type);r=_r()
 authority=(r.peer["peerId"] if r.mode==JOIN and r.peer else r.identity.install_id)
 return _dump({"mode":r.mode,"systemType":encounter_type,"localHome":r.identity.install_id,"authorityHome":authority,"twoHomeOnly":True})

def _shared_encounter_route_close_unserialized(r,encounter_type,entity_id,epoch,destinations,created_at=None):
 encounter_type=_routed_encounter_type(encounter_type);entity_id=str(entity_id);epoch=int(epoch)
 snapshot=r.shared_systems.round_snapshot(entity_id)
 if (not snapshot or snapshot["system_type"]!=encounter_type
     or snapshot["authority"]!=r.identity.install_id
     or int(snapshot["epoch"])!=epoch):
  raise PermissionError("shared encounter close requires local signed authority")
 if snapshot["state"]=="closed":return []
 now=int(r.now()) if created_at is None else int(created_at)
 total=int(snapshot["contributionTotal"]);target=int(snapshot["target"])
 outcome="cleared" if total>=target else "failed"
 if outcome=="failed" and now<int(snapshot["closes_at"]):
  raise ValueError("failed shared encounter cannot close before deadline")
 payload={"encounterId":entity_id,"encounterType":encounter_type,"authority":r.identity.install_id,"epoch":epoch,"finalTotal":total,"outcome":outcome}
 results=[]
 for destination in destinations:
  existing=_shared_existing(r,destination,"encounter.close",entity_id,epoch)
  if existing:
   _shared_retry_matches(existing,payload);results.append(existing);continue
  results.append(_author_shared_exact_unserialized(
   r,"encounter.close",destination,entity_id,epoch,payload,now,now+MAX_TTL))
 return results

def shared_encounter_route_prepare(encounter_type,entity_id,epoch,target,opened_at,closes_at):
 encounter_type=_routed_encounter_type(encounter_type);r=_r()
 entity_id=str(entity_id);epoch=int(epoch);target=int(target)
 opened_at=int(opened_at);closes_at=int(closes_at)
 if r.mode==LOCAL_ONLY:
  return _dump({"mode":LOCAL_ONLY,"systemType":encounter_type,"entityId":entity_id,"state":"local"})
 if r.mode==JOIN:
  authority=r.peer["peerId"] if r.peer else ""
  row=r.shared_systems.round_snapshot(entity_id)
  if not row:
   return _dump({"mode":JOIN,"systemType":encounter_type,"entityId":entity_id,"state":"awaitingAuthority","authorityHome":authority})
  if row["system_type"]!=encounter_type or row["authority"]!=authority:
   raise PermissionError("JOIN shared encounter authority mismatch")
  return _dump({"mode":JOIN,"systemType":encounter_type,"entityId":entity_id,"state":row["state"],"epoch":int(row["epoch"]),"authorityHome":authority})
 if r.mode!=HOST:raise PermissionError("unsupported shared encounter federation mode")
 def operation():
  destinations=_route_destinations(r);prior=r.shared_systems.round_snapshot(entity_id)
  if prior:
   if prior["system_type"]!=encounter_type or prior["authority"]!=r.identity.install_id:
    raise PermissionError("HOST shared encounter authority mismatch")
   if int(prior["epoch"])>epoch:
    return {"mode":HOST,"systemType":encounter_type,"entityId":entity_id,"state":prior["state"],"epoch":int(prior["epoch"]),"authorityHome":r.identity.install_id}
   if int(prior["epoch"])==epoch:
    if int(prior["target"])!=target:raise ValueError("shared encounter target conflict")
    if prior["state"]=="open":
     payload={"encounterId":entity_id,"encounterType":encounter_type,"authority":r.identity.install_id,"epoch":epoch,"target":target,"openedAt":int(prior["opened_at"]),"closesAt":int(prior["closes_at"])}
     for destination in destinations:
      existing=_shared_existing(r,destination,"encounter.open",entity_id,epoch)
      if existing:_shared_retry_matches(existing,payload)
      else:_author_shared_exact_unserialized(r,"encounter.open",destination,entity_id,epoch,payload,int(prior["opened_at"]),int(prior["closes_at"]))
    return {"mode":HOST,"systemType":encounter_type,"entityId":entity_id,"state":prior["state"],"epoch":epoch,"authorityHome":r.identity.install_id}
   if prior["state"]=="open":
    _shared_encounter_route_close_unserialized(
     r,encounter_type,entity_id,int(prior["epoch"]),destinations)
  if not MIN_TTL<=closes_at-opened_at<=MAX_TTL or opened_at>int(r.now()) or closes_at<=int(r.now()):
   raise ValueError("invalid current shared encounter window")
  payload={"encounterId":entity_id,"encounterType":encounter_type,"authority":r.identity.install_id,"epoch":epoch,"target":target,"openedAt":opened_at,"closesAt":closes_at}
  for destination in destinations:
   existing=_shared_existing(r,destination,"encounter.open",entity_id,epoch)
   if existing:_shared_retry_matches(existing,payload)
   else:_author_shared_exact_unserialized(r,"encounter.open",destination,entity_id,epoch,payload,opened_at,closes_at)
  return {"mode":HOST,"systemType":encounter_type,"entityId":entity_id,"state":"open","epoch":epoch,"authorityHome":r.identity.install_id}
 return _dump(r.serialized(
  "federation.route."+encounter_type+".prepare",
  lambda:_transaction(r,operation)))

def shared_encounter_route_contribute(encounter_type,entity_id,epoch,amount,nonce):
 encounter_type=_routed_encounter_type(encounter_type);r=_r()
 entity_id=str(entity_id);epoch=int(epoch);amount=int(amount);nonce=str(nonce)
 if r.mode==LOCAL_ONLY:
  return _dump({"mode":LOCAL_ONLY,"systemType":encounter_type,"entityId":entity_id,"state":"local"})
 if r.mode==JOIN:
  if not r.peer:raise PermissionError("JOIN shared encounter contribution requires selected authority")
  event=_load(shared_encounter_contribute(
   r.peer["peerId"],entity_id,encounter_type,epoch,amount,nonce))
  event_payload=_load(event["payload"])
  return _dump({"mode":JOIN,"systemType":encounter_type,"entityId":entity_id,"state":"queued","contributionId":event_payload["contributionId"],"eventId":event["event_id"],"amount":int(event_payload["amount"])})
 if r.mode!=HOST:raise PermissionError("unsupported shared encounter federation mode")
 def operation():
  _routed_encounter_request_ledger(r)
  contribution_id=canonical_contribution_id(
   entity_id,epoch,r.player_id,nonce)
  prior_request=r.store.db.execute(
   "SELECT system_type,entity_id,epoch,submitted_amount,"
   "accepted_amount,event_id FROM routed_encounter_requests "
   "WHERE contribution_id=?",(contribution_id,)).fetchone()
  if prior_request:
   actual=tuple(prior_request)
   expected=(encounter_type,entity_id,epoch,amount)
   if actual[:4]!=expected:
    raise ValueError("shared encounter route retry conflict")
   return {"mode":HOST,"systemType":encounter_type,"entityId":entity_id,"state":"accepted","contributionId":contribution_id,"eventId":actual[5],"amount":int(actual[4])}
  snapshot=r.shared_systems.round_snapshot(entity_id)
  if (not snapshot or snapshot["system_type"]!=encounter_type
      or snapshot["authority"]!=r.identity.install_id
      or int(snapshot["epoch"])!=epoch or snapshot["state"]!="open"):
   raise ValueError("HOST shared encounter contribution round unavailable")
  accepted=min(max(0,amount),max(
   0,int(snapshot["target"])-int(snapshot["contributionTotal"])))
  if accepted<=0:raise ValueError("shared encounter contribution has no remaining authority damage")
  destinations=_route_destinations(r);persisted=None
  for destination in destinations:
   existing=_shared_existing(
    r,destination,"encounter.contribution",entity_id,epoch,
    "contributionId",contribution_id)
   if existing:
    _shared_retry_matches(existing,{"encounterType":encounter_type,"authority":r.identity.install_id,"amount":accepted})
    persisted=persisted or existing
  created=int(persisted["payload"]["createdAt"]) if persisted else int(r.now())
  payload={"encounterId":entity_id,"encounterType":encounter_type,"authority":r.identity.install_id,"epoch":epoch,"contributionId":contribution_id,"playerId":r.player_id,"playerHome":r.identity.install_id,"nonce":nonce,"amount":accepted,"createdAt":created}
  first=persisted
  for destination in destinations:
   existing=_shared_existing(
    r,destination,"encounter.contribution",entity_id,epoch,
    "contributionId",contribution_id)
   event=existing or _author_shared_exact_unserialized(
    r,"encounter.contribution",destination,entity_id,epoch,payload,
    created,created+MAX_TTL)
   first=first or event
  r.store.db.execute(
   "INSERT INTO routed_encounter_requests VALUES(?,?,?,?,?,?,?)",
   (contribution_id,encounter_type,entity_id,epoch,amount,accepted,
    first["event_id"]))
  updated=r.shared_systems.round_snapshot(entity_id)
  if (updated["state"]=="open"
      and int(updated["contributionTotal"])>=int(updated["target"])):
   _shared_encounter_route_close_unserialized(
    r,encounter_type,entity_id,epoch,destinations)
  return {"mode":HOST,"systemType":encounter_type,"entityId":entity_id,"state":"accepted","contributionId":contribution_id,"eventId":first["event_id"],"amount":accepted}
 return _dump(r.serialized(
  "federation.route."+encounter_type+".contribute",
  lambda:_transaction(r,operation)))

def guild_battle_route_status():
 r=_r();authority=(r.peer["peerId"] if r.mode==JOIN and r.peer else r.identity.install_id)
 return _dump({"mode":r.mode,"systemType":"guild_battle","localHome":r.identity.install_id,"authorityHome":authority,"twoHomeOnly":True})

def _routed_guild_battle_request_ledger(r):
 r.store.db.execute(
  "CREATE TABLE IF NOT EXISTS routed_guild_battle_requests("
  "contribution_id TEXT PRIMARY KEY,entity_id TEXT NOT NULL,"
  "guild_id TEXT NOT NULL,epoch INTEGER NOT NULL,"
  "submitted_amount INTEGER NOT NULL,accepted_amount INTEGER NOT NULL,"
  "event_id TEXT NOT NULL)")

def _shared_guild_battle_route_close_unserialized(r,entity_id,guild_id,epoch,destinations,created_at=None):
 entity_id=str(entity_id);guild_id=str(guild_id);epoch=int(epoch)
 snapshot=r.shared_systems.round_snapshot(entity_id)
 if (not snapshot or snapshot["system_type"]!="guild_battle"
     or snapshot["authority"]!=r.identity.install_id
     or str(snapshot.get("guild_id") or "")!=guild_id
     or int(snapshot["epoch"])!=epoch):
  raise PermissionError("Guild Battle close requires local signed authority")
 if snapshot["state"]=="closed":return []
 now=int(r.now()) if created_at is None else int(created_at)
 total=int(snapshot["contributionTotal"]);target=int(snapshot["target"])
 outcome="cleared" if total>=target else "failed"
 if outcome=="failed" and now<int(snapshot["closes_at"]):
  raise ValueError("failed Guild Battle cannot close before deadline")
 payload={"battleId":entity_id,"guildId":guild_id,"authority":r.identity.install_id,"epoch":epoch,"finalTotal":total,"outcome":outcome}
 results=[]
 for destination in destinations:
  existing=_shared_existing(r,destination,"guild_battle.close",entity_id,epoch)
  if existing:
   _shared_retry_matches(existing,payload);results.append(existing);continue
  results.append(_author_shared_exact_unserialized(
   r,"guild_battle.close",destination,entity_id,epoch,payload,
   now,now+MAX_TTL))
 return results

def _shared_guild_route_ensure_local_member_unserialized(r,guild_id,guild_name,destinations):
 guild_id=str(guild_id);guild_name=str(guild_name)[:80] or guild_id
 guild=r.store.db.execute(
  "SELECT authority,epoch,name,state FROM shared_guilds WHERE guild_id=?",
  (guild_id,)).fetchone()
 # Dependency order must survive transport batching, whose stable order is
 # created_at/event_id. Backdate lifecycle prerequisites so guild.create is
 # always reduced before member.join, which is always reduced before open.
 now=int(r.now())-3
 if guild is None:
  payload={"guildId":guild_id,"authority":r.identity.install_id,"epoch":1,"name":guild_name}
  for destination in destinations:
   existing=_shared_existing(r,destination,"guild.create",guild_id,1)
   if existing:_shared_retry_matches(existing,payload)
   else:_author_shared_exact_unserialized(
    r,"guild.create",destination,guild_id,1,payload,now,now+MAX_TTL)
  guild=r.store.db.execute(
   "SELECT authority,epoch,name,state FROM shared_guilds WHERE guild_id=?",
   (guild_id,)).fetchone()
 if (not guild or guild[0]!=r.identity.install_id or guild[3]!="active"):
  raise PermissionError("HOST Guild Battle requires local guild authority")
 member=r.store.db.execute(
  "SELECT player_home,epoch,state FROM shared_guild_members "
  "WHERE guild_id=? AND player_id=?",(guild_id,r.player_id)).fetchone()
 if member is None or tuple((member[0],member[2]))!=(r.identity.install_id,"active"):
  member_epoch=int(guild[1])+1
  payload={"guildId":guild_id,"authority":r.identity.install_id,
           "epoch":member_epoch,"playerId":r.player_id,
           "playerHome":r.identity.install_id}
  for destination in destinations:
   existing=_shared_existing(
    r,destination,"guild.member.join",guild_id,member_epoch,
    "playerId",r.player_id)
   if existing:_shared_retry_matches(existing,payload)
   else:_author_shared_exact_unserialized(
    r,"guild.member.join",destination,guild_id,member_epoch,payload,
    now+1,now+1+MAX_TTL)
 return int(r.store.db.execute(
  "SELECT epoch FROM shared_guilds WHERE guild_id=?",(guild_id,)).fetchone()[0])

def shared_guild_battle_route_prepare(entity_id,guild_id,guild_name,epoch,target,opened_at,closes_at):
 r=_r();entity_id=str(entity_id);guild_id=str(guild_id)
 guild_name=str(guild_name);epoch=int(epoch);target=int(target)
 opened_at=int(opened_at);closes_at=int(closes_at)
 if r.mode==LOCAL_ONLY:
  return _dump({"mode":LOCAL_ONLY,"systemType":"guild_battle","entityId":entity_id,"guildId":guild_id,"state":"local"})
 if r.mode==JOIN:
  authority=r.peer["peerId"] if r.peer else ""
  row=r.shared_systems.round_snapshot(entity_id)
  if not row:
   return _dump({"mode":JOIN,"systemType":"guild_battle","entityId":entity_id,"guildId":guild_id,"state":"awaitingAuthority","authorityHome":authority})
  if (row["system_type"]!="guild_battle" or row["authority"]!=authority
      or str(row.get("guild_id") or "")!=guild_id):
   raise PermissionError("JOIN Guild Battle authority mismatch")
  guild=r.store.db.execute(
   "SELECT authority,state FROM shared_guilds WHERE guild_id=?",
   (guild_id,)).fetchone()
  member=r.store.db.execute(
   "SELECT player_home,state FROM shared_guild_members "
   "WHERE guild_id=? AND player_id=?",(guild_id,r.player_id)).fetchone()
  if (not guild or tuple(guild)!=(authority,"active")
      or not member or tuple(member)!=(r.identity.install_id,"active")):
   raise PermissionError("JOIN Guild Battle requires authority-issued active membership")
  return _dump({"mode":JOIN,"systemType":"guild_battle","entityId":entity_id,"guildId":guild_id,"state":row["state"],"epoch":int(row["epoch"]),"authorityHome":authority})
 if r.mode!=HOST:raise PermissionError("unsupported Guild Battle federation mode")
 def operation():
  destinations=_route_destinations(r)
  _shared_guild_route_ensure_local_member_unserialized(
   r,guild_id,guild_name,destinations)
  prior=r.shared_systems.round_snapshot(entity_id)
  if prior:
   if (prior["system_type"]!="guild_battle"
       or prior["authority"]!=r.identity.install_id
       or str(prior.get("guild_id") or "")!=guild_id):
    raise PermissionError("HOST Guild Battle authority mismatch")
   if int(prior["epoch"])>epoch:
    return {"mode":HOST,"systemType":"guild_battle","entityId":entity_id,"guildId":guild_id,"state":prior["state"],"epoch":int(prior["epoch"]),"authorityHome":r.identity.install_id}
   if int(prior["epoch"])==epoch:
    if int(prior["target"])!=target:raise ValueError("Guild Battle target conflict")
    if prior["state"]=="open":
     payload={"battleId":entity_id,"guildId":guild_id,"authority":r.identity.install_id,"epoch":epoch,"target":target,"openedAt":int(prior["opened_at"]),"closesAt":int(prior["closes_at"])}
     for destination in destinations:
      existing=_shared_existing(r,destination,"guild_battle.open",entity_id,epoch)
      if existing:_shared_retry_matches(existing,payload)
      else:_author_shared_exact_unserialized(
       r,"guild_battle.open",destination,entity_id,epoch,payload,
       int(prior["opened_at"]),int(prior["closes_at"]))
    return {"mode":HOST,"systemType":"guild_battle","entityId":entity_id,"guildId":guild_id,"state":prior["state"],"epoch":epoch,"authorityHome":r.identity.install_id}
   if prior["state"]=="open":
    raise ValueError("previous Guild Battle round is still open")
  if not MIN_TTL<=closes_at-opened_at<=MAX_TTL or opened_at>int(r.now()) or closes_at<=int(r.now()):
   raise ValueError("invalid current Guild Battle window")
  payload={"battleId":entity_id,"guildId":guild_id,"authority":r.identity.install_id,"epoch":epoch,"target":target,"openedAt":opened_at,"closesAt":closes_at}
  for destination in destinations:
   existing=_shared_existing(r,destination,"guild_battle.open",entity_id,epoch)
   if existing:_shared_retry_matches(existing,payload)
   else:_author_shared_exact_unserialized(
    r,"guild_battle.open",destination,entity_id,epoch,payload,
    opened_at,closes_at)
  return {"mode":HOST,"systemType":"guild_battle","entityId":entity_id,"guildId":guild_id,"state":"open","epoch":epoch,"authorityHome":r.identity.install_id}
 return _dump(r.serialized(
  "federation.route.guild_battle.prepare",
  lambda:_transaction(r,operation)))

def shared_guild_battle_route_contribute(entity_id,guild_id,epoch,amount,nonce):
 r=_r();entity_id=str(entity_id);guild_id=str(guild_id)
 epoch=int(epoch);amount=int(amount);nonce=str(nonce)
 if r.mode==LOCAL_ONLY:
  return _dump({"mode":LOCAL_ONLY,"systemType":"guild_battle","entityId":entity_id,"guildId":guild_id,"state":"local"})
 if r.mode==JOIN:
  if not r.peer:raise PermissionError("JOIN Guild Battle contribution requires selected authority")
  authority=r.peer["peerId"]
  snapshot=r.shared_systems.round_snapshot(entity_id)
  member=r.store.db.execute(
   "SELECT player_home,state FROM shared_guild_members "
   "WHERE guild_id=? AND player_id=?",(guild_id,r.player_id)).fetchone()
  if (not snapshot or snapshot["system_type"]!="guild_battle"
      or snapshot["authority"]!=authority
      or str(snapshot.get("guild_id") or "")!=guild_id
      or int(snapshot["epoch"])!=epoch or snapshot["state"]!="open"):
   raise PermissionError("JOIN Guild Battle contribution round unavailable")
  if not member or tuple(member)!=(r.identity.install_id,"active"):
   raise PermissionError("JOIN Guild Battle contribution requires active membership")
  event=_load(shared_guild_battle_contribute(
   authority,entity_id,guild_id,epoch,amount,nonce))
  payload=_load(event["payload"])
  return _dump({"mode":JOIN,"systemType":"guild_battle","entityId":entity_id,"guildId":guild_id,"state":"queued","contributionId":payload["contributionId"],"eventId":event["event_id"],"amount":int(payload["amount"])})
 if r.mode!=HOST:raise PermissionError("unsupported Guild Battle federation mode")
 def operation():
  _routed_guild_battle_request_ledger(r)
  contribution_id=canonical_contribution_id(
   entity_id,epoch,r.player_id,nonce)
  prior=r.store.db.execute(
   "SELECT entity_id,guild_id,epoch,submitted_amount,"
   "accepted_amount,event_id FROM routed_guild_battle_requests "
   "WHERE contribution_id=?",(contribution_id,)).fetchone()
  if prior:
   actual=tuple(prior);expected=(entity_id,guild_id,epoch,amount)
   if actual[:4]!=expected:
    raise ValueError("Guild Battle route retry conflict")
   return {"mode":HOST,"systemType":"guild_battle","entityId":entity_id,"guildId":guild_id,"state":"accepted","contributionId":contribution_id,"eventId":actual[5],"amount":int(actual[4])}
  snapshot=r.shared_systems.round_snapshot(entity_id)
  if (not snapshot or snapshot["system_type"]!="guild_battle"
      or snapshot["authority"]!=r.identity.install_id
      or str(snapshot.get("guild_id") or "")!=guild_id
      or int(snapshot["epoch"])!=epoch or snapshot["state"]!="open"):
   raise ValueError("HOST Guild Battle contribution round unavailable")
  accepted=min(max(0,amount),max(
   0,int(snapshot["target"])-int(snapshot["contributionTotal"])))
  if accepted<=0:raise ValueError("Guild Battle contribution has no remaining authority damage")
  destinations=_route_destinations(r);persisted=None
  for destination in destinations:
   existing=_shared_existing(
    r,destination,"guild_battle.contribution",entity_id,epoch,
    "contributionId",contribution_id)
   if existing:
    _shared_retry_matches(existing,{"guildId":guild_id,"authority":r.identity.install_id,"amount":accepted})
    persisted=persisted or existing
  created=int(persisted["payload"]["createdAt"]) if persisted else int(r.now())
  payload={"battleId":entity_id,"guildId":guild_id,"authority":r.identity.install_id,"epoch":epoch,"contributionId":contribution_id,"playerId":r.player_id,"playerHome":r.identity.install_id,"nonce":nonce,"amount":accepted,"createdAt":created}
  first=persisted
  for destination in destinations:
   existing=_shared_existing(
    r,destination,"guild_battle.contribution",entity_id,epoch,
    "contributionId",contribution_id)
   event=existing or _author_shared_exact_unserialized(
    r,"guild_battle.contribution",destination,entity_id,epoch,payload,
    created,created+MAX_TTL)
   first=first or event
  r.store.db.execute(
   "INSERT INTO routed_guild_battle_requests VALUES(?,?,?,?,?,?,?)",
   (contribution_id,entity_id,guild_id,epoch,amount,accepted,
    first["event_id"]))
  updated=r.shared_systems.round_snapshot(entity_id)
  if (updated["state"]=="open"
      and int(updated["contributionTotal"])>=int(updated["target"])):
   _shared_guild_battle_route_close_unserialized(
    r,entity_id,guild_id,epoch,destinations)
  return {"mode":HOST,"systemType":"guild_battle","entityId":entity_id,"guildId":guild_id,"state":"accepted","contributionId":contribution_id,"eventId":first["event_id"],"amount":accepted}
 return _dump(r.serialized(
  "federation.route.guild_battle.contribute",
  lambda:_transaction(r,operation)))

def _friend_directory_rows(r,query=""):
 query=str(query or "").strip()
 if len(query)>80 or any(ord(ch)<32 or ord(ch)==127 for ch in query):raise ValueError("invalid friend search text")
 needle=query.casefold();rows=[]
 for player_id,home,payload in r.store.db.execute("SELECT player_id,home_server,payload FROM domain_profiles WHERE player_id<>? ORDER BY player_id",(r.player_id,)):
  try:
   canonical_home,local_profile=split_player_id(player_id);public=json.loads(payload)
  except (TypeError,ValueError,json.JSONDecodeError):
   raise ValueError("invalid signed friend directory profile")
  if canonical_home!=home or public.get("playerId")!=player_id or public.get("homeServer")!=home:raise ValueError("signed friend directory identity mismatch")
  approved=r.store.db.execute("SELECT p.state,b.approval_state FROM peers p JOIN android_peer_bindings b ON b.peer_id=p.peer_id WHERE p.peer_id=?",(home,)).fetchone()
  if not approved or tuple(approved)!=("approved","approved"):continue
  pair=":".join(sorted((r.player_id,player_id)))
  relation=r.store.db.execute("SELECT state FROM domain_friends WHERE pair_id=?",(pair,)).fetchone()
  if relation:continue
  searchable=(player_id,home,local_profile,str(public.get("friendCode") or ""),str(public.get("nick") or ""))
  if needle and not any(needle in value.casefold() for value in searchable):continue
  rows.append({"globalPlayerId":player_id,"homeServer":home,"localProfile":local_profile,
               "nick":str(public.get("nick") or local_profile)[:40],"friendCode":str(public.get("friendCode") or "")[:40],
               "level":max(1,int(public.get("level",1))),"leaderCardId":max(0,int(public.get("leaderCardId",0)))})
  if len(rows)>=50:break
 return rows

def initialize(config_json,callbacks):
 global _runtime
 with _lock:
  if _runtime is not None:_runtime.callbacks.stop_transport(_runtime.generation);_runtime.store.close()
  config=_load(config_json);_runtime=_Runtime(config,callbacks)
  federation_dir=str(config.get("federationDir") or os.path.join(str(config["appPrivateRoot"]),"state","federation"))
  federation_path=os.path.join(federation_dir,"state.db")
  os.environ["SPIRIT_STONES_FEDERATION_DB_PATH"]=federation_path
  os.environ["SPIRIT_STONES_FEDERATION_HOME_ID"]=_runtime.identity.install_id
  os.environ["SPIRIT_STONES_SHARED_FEDERATION_SOURCE_PATH"]=federation_path
  os.environ["SPIRIT_STONES_SHARED_STATE_PATH"]=_runtime.shared_state_path
  os.environ["SPIRIT_STONES_SHARED_HOME_ID"]=_runtime.identity.install_id
  _publish_shared_authority(_runtime)
  return status()

def ensure_profile(profile_id,progression_path):
 """Rebind the single-device federation runtime to the game profile in use.

 The local game can retain a legacy ``alt`` login while the server UI starts
 before the first authenticated game request. Preserve the approved peer DB
 and effective HOST/JOIN mode, but never author an event as the wrong player.
 """
 global _runtime
 profile_id=str(profile_id);progression_path=str(progression_path)
 if not profile_id or len(profile_id)>64 or any(not (ch.isalnum() or ch in "-_") for ch in profile_id):raise ValueError("invalid active federation profile")
 with _lock:
  r=_r()
  if r.profile_id==profile_id:
   _publish_active_profile_once(r)
   return status()
  prior_mode=r.mode;prior_peer=dict(r.peer) if isinstance(r.peer,dict) else None
  config={"appPrivateRoot":r.root,"federationDir":os.path.dirname(r.store.path),"progressionPath":progression_path,"socialPath":r.social_path,"sharedStatePath":r.shared_state_path,"installId":r.identity.install_id,"profileId":profile_id,"profileClass":r.profile_class,"keyAlias":r.signer.alias}
  callbacks=r.callbacks
  initialize(_dump(config),callbacks)
  if prior_mode!=LOCAL_ONLY:set_mode(prior_mode,_dump(prior_peer or {}))
  _publish_active_profile_once(_r())
  return status()

def _publish_active_profile_once(r):
 if r.mode not in (HOST,JOIN):return 0
 peers=[str(row[0]) for row in r.store.db.execute("SELECT b.peer_id FROM android_peer_bindings b JOIN peers p ON p.peer_id=b.peer_id WHERE b.approval_state='approved' AND p.state='approved' ORDER BY b.peer_id")]
 published=0
 for peer in peers:
  if peer in r.profile_published_peers:continue
  row=r.store.db.execute("SELECT version FROM domain_profiles WHERE player_id=?",(r.player_id,)).fetchone();version=(int(row[0]) if row else 0)+1
  friend_publish_profile(r.profile_id,peer,version)
  r.profile_published_peers.add(peer);published+=1
 return published
def status():
 r=_r();return _dump({"mode":r.mode,"effectiveMode":r.mode,"desiredMode":r.desired_mode,"modeError":r.mode_error,"generation":r.generation,"identity":r.identity.record(),"playerId":r.player_id,"profileClass":r.profile_class,"friendCode":friend_code(r.player_id,r.identity),"peer":r.peer,"transportOwner":"JAVA","listener":"NONE"})
def set_mode(mode,peer_json=None):
 r=_r();mode=str(mode)
 if mode not in _MODES:raise ValueError("invalid federation mode")
 with _lock:
  r.generation+=1;r.desired_mode=mode;r.mode_error="";r.store.set_mode("private_offline");r.mode=LOCAL_ONLY;r.peer=None
  try:r.callbacks.stop_transport(r.generation)
  except Exception:pass
  r.store.db.execute("UPDATE android_sync_sessions SET state='aborted',abort_reason='mode_generation_changed',updated_at=? WHERE state='active'",(int(r.now()),))
  if mode!=LOCAL_ONLY:
   try:
    if not r.callbacks.wifi_allowed():raise PermissionError("Wi-Fi policy refused federation")
    peer=_load(peer_json) if peer_json else None
    if mode==JOIN:
     if not peer:raise ValueError("JOIN requires explicit peer")
     row=r.store.db.execute("SELECT b.signing_algorithm,b.signing_fingerprint,b.tls_fingerprint,b.host,b.port,b.approval_state,p.state FROM android_peer_bindings b JOIN peers p ON p.peer_id=b.peer_id WHERE b.peer_id=?",(peer.get("peerId"),)).fetchone()
     if not row or row[5]!="approved" or row[6]!="approved":raise PermissionError("JOIN peer binding is not approved")
     supplied={"peerId":str(peer["peerId"]),"host":str(peer["host"]),"port":int(peer["port"]),"algorithm":str(peer["algorithm"]),"fingerprint":str(peer["fingerprint"]),"tlsFingerprint":str(peer["tlsFingerprint"])}
     if (supplied["algorithm"],supplied["fingerprint"],supplied["tlsFingerprint"],supplied["host"],supplied["port"])!=row[:5]:raise PermissionError("JOIN peer binding mismatch")
     r.peer=supplied
    started=r.callbacks.start_transport(mode,_dump(r.peer or {}),r.generation)
    if started is not True:raise RuntimeError("Java transport start did not return true")
    r.store.set_mode("connected");r.mode=mode
   except BaseException as exc:
    try:r.callbacks.stop_transport(r.generation)
    except Exception:pass
    r.store.set_mode("private_offline");r.mode=LOCAL_ONLY;r.peer=None;r.mode_error=type(exc).__name__+": "+str(exc);r.callbacks.mode_changed(LOCAL_ONLY,r.generation)
    _publish_shared_authority(r)
    raise RuntimeError("federation transport start failed; effectiveMode=LOCAL_ONLY: "+r.mode_error) from exc
  else:r.desired_mode=LOCAL_ONLY
  _publish_shared_authority(r);r.callbacks.mode_changed(r.mode,r.generation);return status()
def create_pair_offer(ttl=300):return _dump(_r().pairing.create_qr(int(ttl)))
def friend_code_value(local_profile):
 r=_r()
 if str(local_profile)!=r.profile_id:raise PermissionError("friend code requires the explicit local profile")
 return friend_code(r.player_id,r.identity)
def _friend_code_card(r,code):
 card=r.friend_codes.resolve(str(code));body,identity=validate_friend_card(card,r.profile_class,r.now);return card,body,identity
def _friend_code_summary(body):
 return {"friendCode":body["friendCode"],"playerId":body["playerId"],"profileId":body["profileId"],"homeServer":body["homeServer"],"profileClass":body["profileClass"],"identity":body["identity"],"endpoints":body["endpoints"],"hasPairingOffer":"pairingOffer" in body}
def friend_code_export(local_profile,endpoints_json,version=0,ttl=900,include_pairing=True):
 r=_r();ttl=int(ttl)
 if str(local_profile)!=r.profile_id:raise PermissionError("friend code export requires the explicit local profile")
 endpoints=_load(endpoints_json)
 if not isinstance(endpoints,list):raise ValueError("friend code endpoints must be a list")
 def operation():
  row=r.store.db.execute("SELECT MAX(version) FROM friend_code_cards WHERE profile_class=? AND player_id=?",(r.profile_class,r.player_id)).fetchone();card_version=max(int(version),int(row[0] or 0)+1)
  offer=r.pairing.create_qr(min(300,ttl)) if bool(include_pairing) else None
  card=create_friend_card(r.identity,r.signer,r.player_id,endpoints,r.profile_class,card_version,ttl,offer,r.now)
  r.friend_codes.ingest(card);return _dump(card)
 return r.serialized("federation.api.friend_code.export",lambda:_transaction(r,operation))
def friend_code_ingest(card_json):
 r=_r();card=_load(card_json)
 if isinstance(card,dict) and "card" in card and "body" not in card:card=card["card"]
 def operation():
  changed=r.friend_codes.ingest(card);_card,body,_identity=_friend_code_card(r,card.get("body",{}).get("friendCode",""));return _dump(dict(_friend_code_summary(body),stored=bool(changed)))
 return r.serialized("federation.api.friend_code.ingest",lambda:_transaction(r,operation))
def friend_code_resolve(code):
 _card,body,_identity=_friend_code_card(_r(),code);return _dump(_friend_code_summary(body))
def _friend_code_prefix_card(r,prefix):
 compact="".join(ch for ch in str(prefix).upper() if ch not in " -\t\r\n")
 if not compact.startswith("SS") or not 7<=len(compact)<=14 or not compact.isalnum():raise ValueError("invalid short friend-code prefix")
 matches=[]
 for row in r.store.db.execute("SELECT friend_code,envelope FROM friend_code_cards WHERE profile_class=?",(r.profile_class,)):
  candidate=str(row[0]);candidate_compact="".join(ch for ch in candidate.upper() if ch not in " -\t\r\n")
  if candidate_compact.startswith(compact):matches.append((candidate,str(row[1])))
 if len(matches)!=1:raise ValueError("short friend-code prefix is unknown or ambiguous")
 card=json.loads(matches[0][1]);expires=int(card.get("body",{}).get("expiresAt",0))
 if expires<=0:raise ValueError("short friend-code card has invalid expiry")
 body,identity=validate_friend_card(card,r.profile_class,clock=lambda:expires-1)
 home=body["homeServer"]
 approved=r.store.db.execute("SELECT p.state,p.key_algorithm,p.public_key,b.approval_state,b.signing_algorithm,b.signing_fingerprint FROM peers p JOIN android_peer_bindings b ON b.peer_id=p.peer_id WHERE p.peer_id=?",(home,)).fetchone()
 if not approved or approved[0]!="approved" or approved[3]!="approved" or approved[1]!=identity.algorithm or bytes(approved[2])!=identity.public_key or approved[4]!=identity.algorithm or approved[5]!=identity.fingerprint:raise PermissionError("short friend-code prefix requires its previously approved signed peer")
 return card,body,identity
def friend_code_resolve_prefix(prefix):
 _card,body,_identity=_friend_code_prefix_card(_r(),prefix);return _dump(_friend_code_summary(body))
def _approved_friend_code_body(r,code):
 normalized=normalize_friend_code(str(code));matches=[]
 rows=r.store.db.execute("SELECT p.peer_id,p.key_algorithm,p.public_key,b.tls_fingerprint,b.host,b.port,b.signing_algorithm,b.signing_fingerprint FROM peers p JOIN android_peer_bindings b ON b.peer_id=p.peer_id WHERE p.state='approved' AND b.approval_state='approved'").fetchall()
 for row in rows:
  home=str(row[0]);identity=InstallIdentity(home,bytes(row[2]),str(row[1]))
  profiles=[str(value[0]) for value in r.store.db.execute("SELECT player_id FROM domain_profiles WHERE home_server=?",(home,)).fetchall()]
  if not profiles:profiles=[global_player_id(home,"main")]
  for player in profiles:
   candidate=friend_code(player,identity)
   if candidate==normalized:
    if str(row[6])!=identity.algorithm or str(row[7])!=identity.fingerprint:raise PermissionError("approved friend-code identity binding is inconsistent")
    _peer,profile=split_player_id(player);matches.append((player,profile,identity,row))
 if len(matches)!=1:raise ValueError("friend code does not match exactly one approved peer identity")
 player,profile,identity,row=matches[0]
 body={"friendCode":normalized,"playerId":player,"profileId":profile,"homeServer":identity.install_id,"profileClass":r.profile_class,"identity":identity.record(),"endpoints":[{"kind":"lan","host":str(row[4]),"port":int(row[5]),"tlsFingerprint":str(row[3])}]}
 return body,identity
def friend_code_resolve_approved(code):
 body,_identity=_approved_friend_code_body(_r(),code);return _dump(_friend_code_summary(body))
def friend_code_search(code):return friend_code_resolve(code)
def friend_code_pairing_material(code,endpoint_index=0):
 """Return verified direct binding inputs; relay endpoints need the relay client."""
 _card,body,_identity=_friend_code_card(_r(),code);endpoints=body["endpoints"];index=int(endpoint_index)
 if not 0<=index<len(endpoints):raise ValueError("friend endpoint index is out of range")
 endpoint=endpoints[index];identity=body["identity"]
 if endpoint["kind"]=="relay":return _dump({"relayRequired":True,"friendCode":body["friendCode"],"endpoint":endpoint,"pairingOffer":body.get("pairingOffer")})
 if "pairingOffer" not in body:raise ValueError("friend card has no active pairing offer")
 binding={"peerId":body["homeServer"],"algorithm":identity["algorithm"],"signingFingerprint":identity["fingerprint"],"tlsFingerprint":endpoint["tlsFingerprint"],"host":endpoint["host"],"port":endpoint["port"]}
 return _dump({"relayRequired":False,"friendCode":body["friendCode"],"pairingOffer":body["pairingOffer"],"binding":binding})
def friend_code_begin_invite(code,endpoint_index=0):
 """Explicit approval: atomically accept the signed offer and pin its TLS endpoint."""
 material=json.loads(friend_code_pairing_material(code,endpoint_index))
 if material.get("relayRequired"):raise ValueError("relay friend cards require a separately configured relay client")
 result=json.loads(approve_and_bind(_dump(material["pairingOffer"]),_dump(material["binding"])))
 return _dump(dict(result,friendCode=material["friendCode"],remoteFinalizeRequired=True,transportStarted=False))
def friend_code_finalize_invite(code,transcript_json,endpoint_index=0):
 """Finalize a returned transcript using only the peer's signed/pinned endpoint."""
 _card,body,_identity=_friend_code_card(_r(),code);endpoints=body["endpoints"];index=int(endpoint_index)
 if not 0<=index<len(endpoints):raise ValueError("friend endpoint index is out of range")
 endpoint=endpoints[index]
 if endpoint["kind"]=="relay":raise ValueError("relay friend cards require a separately configured relay client")
 identity=body["identity"];binding={"peerId":body["homeServer"],"algorithm":identity["algorithm"],"signingFingerprint":identity["fingerprint"],"tlsFingerprint":endpoint["tlsFingerprint"],"host":endpoint["host"],"port":endpoint["port"]}
 result=json.loads(finalize_and_bind(transcript_json,_dump(binding)));return _dump(dict(result,friendCode=body["friendCode"],transportStarted=False))
def _friend_code_request_body(r,body,identity):
 home=body["homeServer"];other=body["playerId"]
 row=r.store.db.execute("SELECT p.state,p.key_algorithm,p.public_key,b.approval_state,b.signing_algorithm,b.signing_fingerprint,b.tls_fingerprint,b.host,b.port FROM peers p JOIN android_peer_bindings b ON b.peer_id=p.peer_id WHERE p.peer_id=?",(home,)).fetchone()
 if not row or row[0]!="approved" or row[3]!="approved" or row[1]!=identity.algorithm or bytes(row[2])!=identity.public_key or row[4]!=identity.algorithm or row[5]!=identity.fingerprint:raise PermissionError("friend-code pairing and signing binding must be approved first")
 if not any(endpoint.get("kind") in ("lan","internet") and (endpoint.get("tlsFingerprint"),endpoint.get("host"),int(endpoint.get("port",0)))==(row[6],row[7],row[8]) for endpoint in body["endpoints"]):raise PermissionError("approved TLS endpoint no longer matches the signed friend card")
 if other==r.player_id:raise ValueError("friend target must be a different global player")
 pair=":".join(sorted((r.player_id,other)))
 def operation():
  relation=r.store.db.execute("SELECT state,version,requester FROM domain_friends WHERE pair_id=?",(pair,)).fetchone()
  if relation and relation[0]=="pending" and relation[2]==r.player_id:
   existing=_stored_outbox(r,"friend.request",pair,int(relation[1]))
   if existing:return _dump(dict(_public(existing),friendCode=body["friendCode"],queuedOnly=r.mode==LOCAL_ONLY))
  if relation and relation[0] not in ("denied","removed"):raise ValueError("friend request target already has an active relationship")
  next_version=1 if not relation else int(relation[1])+1
  existing=_stored_outbox(r,"friend.request",pair,next_version)
  if existing:value=_public(existing)
  else:
   payload={"fromPlayer":r.player_id,"toPlayer":other,"fromHome":r.identity.install_id,"toHome":home};value=_public(r.author_unserialized("friend.request",home,pair,next_version,payload))
  value.update({"friendCode":body["friendCode"],"queuedOnly":r.mode==LOCAL_ONLY});return _dump(value)
 return r.serialized("federation.api.friend_code.request",lambda:_transaction(r,operation))
def friend_code_request(code):
 """Queue one idempotent game friend request after signed pairing/binding approval."""
 r=_r();_card,body,identity=_friend_code_card(r,code);return _friend_code_request_body(r,body,identity)
def friend_code_request_prefix(prefix):
 r=_r();_card,body,identity=_friend_code_prefix_card(r,prefix);return _friend_code_request_body(r,body,identity)
def friend_code_request_approved(code):
 r=_r();body,identity=_approved_friend_code_body(r,code);return _friend_code_request_body(r,body,identity)
def export_friend_card(endpoints_json,version=0,ttl=900,include_pairing=True):return friend_code_export(_r().profile_id,endpoints_json,version,ttl,include_pairing)
def ingest_friend_card(card_json):return friend_code_ingest(card_json)
def search_friend_code(code):return friend_code_search(code)
def begin_friend_code_invite(code,endpoint_index=0):return friend_code_begin_invite(code,endpoint_index)
def request_friend_by_code(code):return friend_code_request(code)
def approve_pair_offer(offer_json):raise RuntimeError("approval requires approve_and_bind")
def finalize_pairing(transcript_json):raise RuntimeError("finalization requires finalize_and_bind")
def _bind_peer_unlocked(r,binding_json,allow_new=False):
 r=_r();value=_load(binding_json);peer=str(value["peerId"]);row=r.store.db.execute("SELECT public_key,state,key_algorithm FROM peers WHERE peer_id=?",(peer,)).fetchone()
 algorithm=str(value["algorithm"]);signing=str(value["signingFingerprint"]);tls=str(value["tlsFingerprint"]);host=str(value["host"]);port=int(value["port"])
 if not row or row[1]!="approved" or row[2]!=algorithm or fingerprint(bytes(row[0]),algorithm)!=signing:raise PermissionError("peer signing identity mismatch")
 if len(tls)!=64 or any(c not in "0123456789abcdef" for c in tls) or not host or not 1<=port<=65535:raise ValueError("invalid TLS endpoint binding")
 body={"peerId":peer,"algorithm":algorithm,"signingFingerprint":signing,"tlsFingerprint":tls,"host":host,"port":port,"approvalState":"approved","generation":1};digest=hashlib.sha256(canonical_json(body).encode()).hexdigest();existing=r.store.db.execute("SELECT signing_algorithm,signing_fingerprint,tls_fingerprint,host,port,approval_state,generation,binding_hash FROM android_peer_bindings WHERE peer_id=?",(peer,)).fetchone()
 if existing:
  if tuple(existing[:6])!=(algorithm,signing,tls,host,port,"approved") or (existing[7] and existing[7]!=digest):raise PermissionError("immutable peer binding mismatch; explicit rotation required")
  return peer_binding(peer)
 if not allow_new:raise PermissionError("binding must be committed atomically with pairing approval")
 r.store.db.execute("INSERT INTO android_peer_bindings(peer_id,signing_algorithm,signing_fingerprint,tls_fingerprint,host,port,approval_state,generation,binding_hash,updated_at) VALUES(?,?,?,?,?,?,'approved',1,?,?)",(peer,algorithm,signing,tls,host,port,digest,int(time.time())));return peer_binding(peer)
def bind_peer(binding_json):
 with _lock:return _bind_peer_unlocked(_r(),binding_json,False)
def approve_and_bind(offer_json,binding_json):
 r=_r()
 def operation():
  transcript=r.pairing.accept_qr(_load(offer_json));peer=transcript["body"]["offer"]["identity"]["installId"]
  if _load(binding_json).get("peerId")!=peer:raise PermissionError("pairing/binding peer mismatch")
  _bind_peer_unlocked(r,binding_json,True);return _dump({"transcript":transcript,"binding":json.loads(peer_binding(peer))})
 with _lock:return _transaction(r,operation)
def finalize_and_bind(transcript_json,binding_json):
 r=_r()
 def operation():
  remote=r.pairing.finalize(_load(transcript_json))
  if _load(binding_json).get("peerId")!=remote.install_id:raise PermissionError("pairing/binding peer mismatch")
  _bind_peer_unlocked(r,binding_json,True);return _dump({"identity":remote.record(),"binding":json.loads(peer_binding(remote.install_id))})
 with _lock:return _transaction(r,operation)
def peer_binding(peer_id):
 row=_r().store.db.execute("SELECT peer_id,signing_algorithm,signing_fingerprint,tls_fingerprint,host,port,approval_state,generation,binding_hash,updated_at FROM android_peer_bindings WHERE peer_id=?",(str(peer_id),)).fetchone();return _dump({"peerId":row[0],"algorithm":row[1],"signingFingerprint":row[2],"tlsFingerprint":row[3],"host":row[4],"port":row[5],"approvalState":row[6],"generation":row[7],"bindingHash":row[8],"updatedAt":row[9]} if row else None)
def binding_snapshot():return _dump({"schemaVersion":1,"bindings":[json.loads(peer_binding(row[0])) for row in _r().store.db.execute("SELECT peer_id FROM android_peer_bindings ORDER BY peer_id")]})
def revoke(peer_id):
 r=_r();peer=str(peer_id)
 def operation():
  row=r.store.db.execute("SELECT signing_algorithm,signing_fingerprint,tls_fingerprint,host,port,generation FROM android_peer_bindings WHERE peer_id=?",(peer,)).fetchone()
  if not row:raise ValueError("unknown peer binding")
  generation=row[5]+1;body={"peerId":peer,"algorithm":row[0],"signingFingerprint":row[1],"tlsFingerprint":row[2],"host":row[3],"port":row[4],"approvalState":"revoked","generation":generation};digest=hashlib.sha256(canonical_json(body).encode()).hexdigest();now=int(time.time())
  r.pairing.revoke(peer);r.store.db.execute("UPDATE android_peer_bindings SET approval_state='revoked',generation=?,binding_hash=?,updated_at=? WHERE peer_id=?",(generation,digest,now,peer));r.store.db.execute("UPDATE android_sync_sessions SET state='aborted',updated_at=? WHERE peer_id=? AND state='active'",(now,peer));return list_peers()
 with _lock:return _transaction(r,operation)
def list_peers():
 rows=_r().store.db.execute("SELECT peer_id,state,key_algorithm,updated_at FROM peers ORDER BY peer_id");return _dump([{"peerId":a,"state":b,"algorithm":c,"updatedAt":d} for a,b,c,d in rows])
def _emit_shared_contribution_acceptance_fact_unserialized(r,peer,event):
 payload=_load(event.get("payload") or {})
 kind=str(event.get("kind") or "")
 encounter_type=str(payload.get("encounterType") or "")
 if kind=="encounter.contribution" and encounter_type in ("world_boss","raid","hellgate"):
  fact_kind="encounter.contribution.accepted";entity_id=str(payload["encounterId"])
  identity={"encounterId":entity_id,"encounterType":encounter_type}
 elif kind=="guild_battle.contribution":
  fact_kind="guild_battle.contribution.accepted";entity_id=str(payload["battleId"])
  identity={"battleId":entity_id,"guildId":str(payload["guildId"])}
 else:raise PermissionError("invalid shared contribution acceptance kind")
 if (payload.get("authority")!=r.identity.install_id
     or event.get("origin")!=peer
     or event.get("destination")!=r.identity.install_id):
  raise PermissionError("invalid shared contribution acceptance source")
 contribution_id=str(payload["contributionId"]);epoch=int(payload["epoch"])
 existing=_shared_existing(
  r,peer,fact_kind,entity_id,epoch,"contributionId",contribution_id)
 expected={"authority":r.identity.install_id,"sourceEventId":str(event["event_id"]),"sourceEventHash":str(event["event_hash"]),"amount":int(payload["amount"])}
 if encounter_type=="world_boss":expected["blockCount"]=world_boss_block_count(payload.get("blockCount",0))
 expected.update(identity)
 if existing:return _shared_retry_matches(existing,expected)
 accepted_at=max(int(r.now()),int(payload["createdAt"]))
 fact={**identity,"authority":r.identity.install_id,"epoch":epoch,
       "contributionId":contribution_id,"playerId":str(payload["playerId"]),"playerHome":str(payload["playerHome"]),
       "nonce":str(payload["nonce"]),"amount":int(payload["amount"]),"contributedAt":int(payload["createdAt"]),
       "sourceEventId":str(event["event_id"]),"sourceEventHash":str(event["event_hash"]),"acceptedAt":accepted_at}
 if encounter_type=="world_boss" and payload.get("blockCount",0):fact["blockCount"]=world_boss_block_count(payload["blockCount"])
 return _shared_result(_author_shared_exact_unserialized(
  r,fact_kind,peer,entity_id,epoch,fact,accepted_at,accepted_at+MAX_TTL))

def _emit_world_boss_acceptance_fact_unserialized(r,peer,event):
 return _emit_shared_contribution_acceptance_fact_unserialized(r,peer,event)

def _emit_world_boss_acceptance_facts_unserialized(r,request,response):
 if request.get("op")!="push" or not response.get("ok"):return 0
 dispositions={str(row.get("eventId")):row for row in response.get("payload",{}).get("events",[])}
 emitted=0;accepted_rounds=set();latest_accepted=int(r.now())
 for event in request.get("payload",{}).get("events",[]):
  payload=_load(event.get("payload") or {});result=dispositions.get(str(event.get("event_id")))
  kind=str(event.get("kind") or "")
  is_encounter=(kind=="encounter.contribution"
                and payload.get("encounterType") in ("world_boss","raid","hellgate"))
  is_guild=(kind=="guild_battle.contribution")
  if (not result or not (is_encounter or is_guild)
      or payload.get("authority")!=r.identity.install_id):continue
  if ((result.get("accepted") is True and result.get("status")=="accepted")
      or (result.get("accepted") is False and result.get("status")=="duplicateAlreadyStored")):
   _emit_shared_contribution_acceptance_fact_unserialized(
    r,str(request.get("sender")),event);emitted+=1
   if is_guild:
    accepted_rounds.add((
     "guild_battle",str(payload["battleId"]),int(payload["epoch"]),
     str(payload["guildId"])))
   else:
    accepted_rounds.add((
     str(payload["encounterType"]),str(payload["encounterId"]),
     int(payload["epoch"]),""))
   latest_accepted=max(latest_accepted,int(payload["createdAt"]))
 for encounter_type,entity_id,epoch,guild_id in accepted_rounds:
  snapshot=r.shared_systems.round_snapshot(entity_id)
  if (snapshot and snapshot["state"]=="open"
      and int(snapshot["contributionTotal"])>=int(snapshot["target"])):
   # Sort the close after every accepted fact in the next pull, even when the
   # authority clock has one-second resolution.
   if encounter_type=="world_boss":
    _world_boss_close_unserialized(
     r,entity_id,epoch,[str(request.get("sender"))],latest_accepted+1)
   elif encounter_type=="guild_battle":
    _shared_guild_battle_route_close_unserialized(
     r,entity_id,guild_id,epoch,
     [str(request.get("sender"))],latest_accepted+1)
   else:
    _shared_encounter_route_close_unserialized(
     r,encounter_type,entity_id,epoch,
     [str(request.get("sender"))],latest_accepted+1)
 return emitted
def handle_authenticated_peer_frame(frame_json):
 r=_r()
 if r.mode!=HOST:raise PermissionError("inbound peer frames require HOST mode")
 request=_load(frame_json)
 def operation():
  response=decode_frame(r.protocol.handle_bytes(encode_frame(request)))
  if request.get("op")=="push" and response.get("ok"):
   _emit_world_boss_acceptance_facts_unserialized(r,request,response);r.reconcile_social()
  return _dump(response)
 return r.serialized("federation.inbound."+str(request.get("op","invalid")),operation)
def _session_bundle(row):return _dump({"session":row[0],"stage":row[1],"request":json.loads(row[2]),"generation":row[3],"peer":_r().peer})
def begin_sync(peer_id=None):
 r=_r()
 def operation():
  if r.mode!=JOIN or not r.peer or (peer_id and str(peer_id)!=r.peer["peerId"]):raise PermissionError("outgoing sync requires active JOIN peer")
  peer=r.peer["peerId"];approved=r.store.db.execute("SELECT p.state,b.approval_state FROM peers p JOIN android_peer_bindings b ON b.peer_id=p.peer_id WHERE p.peer_id=?",(peer,)).fetchone()
  if not approved or approved[0]!="approved" or approved[1]!="approved":raise PermissionError("peer approval was revoked")
  now=int(r.now());active=r.store.db.execute("SELECT session_id,stage,request_json,generation,updated_at FROM android_sync_sessions WHERE peer_id=? AND state='active'",(peer,)).fetchone()
  if active:
   if active[3]==r.generation and active[4]>=now-SYNC_SESSION_MAX_AGE:return _session_bundle(active)
   r.store.db.execute("UPDATE android_sync_sessions SET state='aborted',abort_reason='stale_or_generation_mismatch',updated_at=? WHERE session_id=?",(now,active[0]))
  other_active=r.store.db.execute("SELECT session_id,peer_id,generation,updated_at FROM android_sync_sessions WHERE state='active' ORDER BY updated_at DESC LIMIT 1").fetchone()
  if other_active and other_active[1]!=peer:
   if other_active[2]==r.generation and other_active[3]>=now-SYNC_SESSION_MAX_AGE:raise RuntimeError("another federation sync session is active")
   r.store.db.execute("UPDATE android_sync_sessions SET state='aborted',abort_reason='stale_global_session',updated_at=? WHERE session_id=?",(now,other_active[0]))
  binding={"versions":[1],"capabilities":["events-v1","friends-v1","async-battle-v1","rankings-v1","shared-systems-v1"],"senderInstallId":r.identity.install_id,"senderFingerprint":r.identity.fingerprint,"receiverInstallId":peer,"receiverFingerprint":r.peer["fingerprint"]};request=r.signed_request("negotiate",binding);session=uuid.uuid4().hex
  r.store.db.execute("INSERT INTO android_sync_sessions(session_id,peer_id,generation,stage,request_json,state,updated_at) VALUES(?,?,?,?,?,'active',?)",(session,peer,r.generation,"negotiate",canonical_json(request),now))
  return _session_bundle((session,"negotiate",canonical_json(request),r.generation))
 return r.serialized("federation.outgoing.sync",lambda:_transaction(r,operation))
def prepare_outgoing_sync_frames():raise RuntimeError("batch sync removed; use begin_sync/process_response")
def process_response(session,response_bytes):
 r=_r();response=_load_response(response_bytes)
 def operation():
  row=r.store.db.execute("SELECT peer_id,generation,stage,request_json,event_ids_json,pull_ids_json,state,updated_at FROM android_sync_sessions WHERE session_id=?",(str(session),)).fetchone()
  if not row or row[6]!="active":raise ValueError("unknown or inactive sync session")
  peer,generation,stage,request_json,event_json,pull_json,_,updated_at=row;request=json.loads(request_json)
  if row[7]<int(r.now())-SYNC_SESSION_MAX_AGE:
   r.store.db.execute("UPDATE android_sync_sessions SET state='aborted',abort_reason='session_age_exceeded',updated_at=? WHERE session_id=?",(int(r.now()),session));raise RuntimeError("sync session expired; reset required")
  if r.mode!=JOIN or generation!=r.generation or not r.peer or r.peer["peerId"]!=peer:raise RuntimeError("sync cancelled by mode generation")
  key=r.store.db.execute("SELECT p.public_key,p.state,b.approval_state FROM peers p JOIN android_peer_bindings b ON b.peer_id=p.peer_id WHERE p.peer_id=?",(peer,)).fetchone();auth=response.get("responseAuth",{})
  algorithm=r.store.db.execute("SELECT key_algorithm FROM peers WHERE peer_id=?",(peer,)).fetchone()[0]
  if not key or key[1]!="approved" or key[2]!="approved" or response.get("requestId")!=request["requestId"] or response.get("responder")!=peer or auth.get("type")!=algorithm or not verify(key[0],response_signing_bytes(response),unb64(auth.get("value","")),algorithm):raise PermissionError("invalid sync response transcript")
  if not response.get("ok"):raise PermissionError(str(response.get("message","peer refused sync")))
  if stage=="negotiate":
   if response.get("payload",{}).get("version")!=1:raise ValueError("negotiation mismatch")
   events=[_public(e) for e in r.store.due_outbox_for(peer,limit=50)];ids=[e["event_id"] for e in events];next_request=r.signed_request("push",{"events":events});next_stage="push"
   r.store.db.execute("UPDATE android_sync_sessions SET stage=?,request_json=?,event_ids_json=?,updated_at=? WHERE session_id=?",(next_stage,canonical_json(next_request),canonical_json(ids),int(r.now()),session))
  elif stage=="push":
   expected=json.loads(event_json);results=response.get("payload",{}).get("events",[]);ids=[x.get("eventId") for x in results]
   if len(ids)!=len(set(ids)) or set(ids)!=set(expected):raise ValueError("invalid push disposition set")
   dispositions={x["eventId"]:x for x in results}
   for event_id in expected:
    result=dispositions[event_id]
    stored=r.store.db.execute("SELECT * FROM events WHERE event_id=? AND direction='outbox' AND destination=?",(event_id,peer)).fetchone()
    if not stored:raise ValueError("push disposition references an unavailable outbox event")
    event=dict(stored);payload=json.loads(event["payload"])
    authority_contribution=(event["kind"] in SHARED_SYSTEM_KINDS and event["kind"].endswith(".contribution") and event["origin"]==r.identity.install_id and payload.get("authority")==peer)
    world_boss_authority_contribution=(
     authority_contribution and event["kind"]=="encounter.contribution"
     and payload.get("encounterType")=="world_boss")
    accepted=(result.get("accepted") is True and result.get("status")=="accepted")
    duplicate=(result.get("accepted") is False and result.get("status")=="duplicateAlreadyStored")
    rejected=(result.get("accepted") is False and result.get("status")=="rejectedByAuthority" and result.get("reason") in ("ValueError","PermissionError"))
    if accepted or duplicate:
     # World Boss transport acknowledgement is not shared state. That route
     # waits for the durable authority-signed accepted-contribution fact.
     if (authority_contribution and not world_boss_authority_contribution
         and not r.store.db.execute("SELECT 1 FROM shared_processed WHERE event_id=?",(event_id,)).fetchone()):
      event["payload"]=payload;r.shared_systems.apply_local(event)
     r.store.acknowledge(event_id)
    elif rejected and authority_contribution:
     r.store.db.execute("UPDATE events SET state='dead',dead_reason='authority_rejected_contribution',next_attempt_at=NULL WHERE event_id=? AND direction='outbox'",(event_id,))
    else:raise ValueError("invalid push disposition set")
   next_request=r.signed_request("pull",{"limit":50});next_stage="pull";r.store.db.execute("UPDATE android_sync_sessions SET stage=?,request_json=?,updated_at=? WHERE session_id=?",(next_stage,canonical_json(next_request),int(r.now()),session))
  elif stage=="pull":
   events=response.get("payload",{}).get("events",[]);ids=[e.get("event_id") for e in events]
   if len(ids)!=len(set(ids)):raise ValueError("duplicate pulled event IDs")
   for event in events:
    signature=event.get("signature","")
    try:signature=bytes.fromhex(signature) if isinstance(signature,str) else bytes(signature)
    except Exception:signature=b""
    if event.get("origin")!=peer or event.get("destination")!=r.identity.install_id or event.get("signature_algorithm")!=algorithm or not verify(key[0],signing_bytes(event),signature,algorithm):raise PermissionError("invalid pulled event")
    if event.get("kind") in SHARED_SYSTEM_KINDS:
     normalized=dict(event,signature=signature)
     def verified(message,event_signature,event_algorithm,origin):return origin==peer and event_algorithm==algorithm and verify(key[0],message,event_signature,event_algorithm)
     r.shared_systems.receive_verified(normalized,verified)
    else:r.domain.receive(event)
   next_request=r.signed_request("ack",{"eventIds":ids});next_stage="ack";r.store.db.execute("UPDATE android_sync_sessions SET stage=?,request_json=?,pull_ids_json=?,updated_at=? WHERE session_id=?",(next_stage,canonical_json(next_request),canonical_json(ids),int(r.now()),session))
  elif stage=="ack":
   expected=json.loads(pull_json)
   if response.get("payload",{}).get("acknowledged")!=len(expected):raise ValueError("invalid remote ack count")
   r.store.db.execute("UPDATE android_sync_sessions SET state='finished',stage='finished',updated_at=? WHERE session_id=?",(int(r.now()),session));return _dump({"session":session,"finished":True,"pushed":len(json.loads(event_json)),"pulled":len(expected)})
  else:raise ValueError("invalid sync stage")
  current=r.store.db.execute("SELECT session_id,stage,request_json,generation FROM android_sync_sessions WHERE session_id=?",(session,)).fetchone();return _session_bundle(current)
 return r.serialized("federation.outgoing.sync",lambda:_transaction(r,operation))
def abort_sync(session):
 r=_r()
 def operation():r.store.db.execute("UPDATE android_sync_sessions SET state='aborted',abort_reason='explicit_abort',updated_at=? WHERE session_id=? AND state='active'",(int(r.now()),str(session)));return _dump({"session":str(session),"aborted":True})
 return r.serialized("federation.outgoing.sync",lambda:_transaction(r,operation))
def reset_sync(peer_id,reason):
 r=_r();peer=str(peer_id);reason=str(reason)[:120] or "java_transport_reset"
 def operation():
  changed=r.store.db.execute("UPDATE android_sync_sessions SET state='aborted',abort_reason=?,updated_at=? WHERE peer_id=? AND state='active'",(reason,int(r.now()),peer)).rowcount
  return _dump({"peerId":peer,"reset":True,"retiredSessions":changed,"durableQueuesPreserved":True})
 return r.serialized("federation.outgoing.sync",lambda:_transaction(r,operation))
def friend_search(local_profile,query=""):
 r=_r()
 if str(local_profile)!=r.profile_id:raise PermissionError("friend search requires the explicit local profile")
 return _dump({"profileId":r.profile_id,"results":_friend_directory_rows(r,query)})
def friend_publish_profile(local_profile,peer_home,version):
 r=_r()
 if str(local_profile)!=r.profile_id:raise PermissionError("friend profile publish requires the explicit local profile")
 _approved_friend_target(r,"directory-probe",peer_home,False)
 return _dump(_public(r.author("profile.snapshot",str(peer_home),r.player_id,int(version),r.adapter.public_profile_payload())))
def friend_request(profile_id,home):
 r=_r();other=_approved_friend_target(r,profile_id,home,True);pair=":".join(sorted((r.player_id,other)))
 def operation():
  row=r.store.db.execute("SELECT state,version,requester FROM domain_friends WHERE pair_id=?",(pair,)).fetchone()
  if row and row[0]=="pending" and row[2]==r.player_id:
   existing=_stored_outbox(r,"friend.request",pair,int(row[1]))
   if existing:return _dump(_public(existing))
  if row and row[0] not in ("denied","removed"):raise ValueError("friend request target already has an active relationship")
  next_version=1 if not row else int(row[1])+1
  existing=_stored_outbox(r,"friend.request",pair,next_version)
  if existing:return _dump(_public(existing))
  payload={"fromPlayer":r.player_id,"toPlayer":other,"fromHome":r.identity.install_id,"toHome":str(home)}
  return _dump(_public(r.author_unserialized("friend.request",str(home),pair,next_version,payload)))
 return r.serialized("federation.api.friend.request",lambda:_transaction(r,operation))
def friend_accept(profile_id,home):return _friend_transition("friend.accept",profile_id,home)
def friend_deny(profile_id,home):return _friend_transition("friend.deny",profile_id,home)
def friend_remove(profile_id,home):return _friend_transition("friend.remove",profile_id,home)
def ranking_publish(peer_home,board,score,display_name,version,ttl_seconds=3600):
 r=_r();peer_home=str(peer_home);board=str(board);ttl=max(60,min(86400,int(ttl_seconds)));now=int(r.now())
 if r.mode not in (HOST,JOIN):raise PermissionError("ranking publication disabled in Private Offline")
 approved=r.store.db.execute("SELECT p.state,b.approval_state FROM peers p JOIN android_peer_bindings b ON b.peer_id=p.peer_id WHERE p.peer_id=?",(peer_home,)).fetchone()
 if not approved or tuple(approved)!=("approved","approved"):raise PermissionError("ranking publication requires an approved explicit peer")
 if r.mode==JOIN and (not r.peer or peer_home!=r.peer["peerId"]):raise PermissionError("JOIN ranking publication requires its active explicit peer")
 entity=canonical_ranking_id(r.identity.install_id,board);prior=r.store.db.execute("SELECT version FROM domain_rankings WHERE authority_home=? AND board=?",(r.identity.install_id,board)).fetchone()
 if int(version)!=(prior[0]+1 if prior else 1):raise ValueError("ranking snapshot version must be the exact next authority version")
 row={"playerId":r.player_id,"homeServer":r.identity.install_id,"displayName":str(display_name),"score":int(score)}
 payload={"board":board,"authorityHome":r.identity.install_id,"generatedAt":now,"expiresAt":now+ttl,"rows":[row]}
 return _dump(_public(r.author("ranking.snapshot",peer_home,entity,int(version),payload,ttl)))
def ranking_rows(profile_id,board,limit=100):
 r=_r()
 if str(profile_id)!=r.profile_id:raise PermissionError("ranking projection requires the explicit active profile")
 return _dump(r.domain.ranking_rows(r.player_id,str(board),int(limit)))
def trade_discovery_publish(local_profile,viewer_profile,viewer_home,listings,version,ttl_seconds=3600):
 """Publish non-binding card summaries. This never reserves or transfers value."""
 r=_r();local_profile=str(local_profile);viewer_profile=str(viewer_profile);viewer_home=str(viewer_home);version=int(version);ttl=int(ttl_seconds)
 if local_profile!=r.profile_id:raise PermissionError("trade discovery seller must be the explicit local profile")
 viewer=_approved_friend_target(r,viewer_profile,viewer_home,False);pair=":".join(sorted((r.player_id,viewer)))
 friend=r.store.db.execute("SELECT state FROM domain_friends WHERE pair_id=?",(pair,)).fetchone()
 if not friend or friend[0]!="accepted":raise PermissionError("trade discovery requires accepted friendship")
 listings=_load(listings)
 if not isinstance(listings,list):raise ValueError("trade discovery listings must be a list")
 catalog=canonical_trade_catalog_id(r.player_id,viewer)
 def operation():
  existing=r.store.db.execute("SELECT * FROM events WHERE direction='outbox' AND kind='trade.discovery' AND entity_id=? AND entity_version=?",(catalog,version)).fetchone()
  if existing:
   durable=dict(existing);durable["payload"]=json.loads(durable["payload"])
   if durable["payload"].get("listings")!=listings:raise ValueError("trade discovery retry conflict")
   return _dump(_public(durable))
  prior=r.store.db.execute("SELECT version FROM domain_trade_catalogs WHERE catalog_id=?",(catalog,)).fetchone()
  if version!=(prior[0]+1 if prior else 1):raise ValueError("trade discovery version must be the exact next catalog version")
  payload={"catalogId":catalog,"sellerPlayer":r.player_id,"sellerHome":r.identity.install_id,"viewerPlayer":viewer,"viewerHome":viewer_home,"listings":listings}
  return _dump(_public(r.author_unserialized("trade.discovery",viewer_home,catalog,version,payload,ttl)))
 return r.serialized("federation.api.trade.discovery.publish",lambda:_transaction(r,operation))
def trade_discovery_rows(local_profile,query="",limit=100):
 r=_r()
 if str(local_profile)!=r.profile_id:raise PermissionError("trade discovery projection requires the explicit local profile")
 return _dump({"profileId":r.profile_id,"readOnly":True,"results":r.domain.trade_discovery_rows(r.player_id,str(query),int(limit))})
def _friend_transition(kind,profile,home):
 r=_r();other=_approved_friend_target(r,profile,home,False);pair=":".join(sorted((r.player_id,other)))
 if kind not in ("friend.accept","friend.deny","friend.remove"):raise ValueError("unsupported friend transition")
 def operation():
  existing=_stored_outbox(r,kind,pair)
  if existing:return _dump(_public(existing))
  row=r.store.db.execute("SELECT state,version,requester,requester_home FROM domain_friends WHERE pair_id=?",(pair,)).fetchone()
  if kind in ("friend.accept","friend.deny"):
   if not row or row[0]!="pending" or row[2]!=other or row[3]!=str(home):raise ValueError("friend response requires an incoming pending request")
   payload={"fromPlayer":other,"toPlayer":r.player_id,"fromHome":str(home),"toHome":r.identity.install_id}
  else:
   if not row or row[0]!="accepted":raise ValueError("friend removal requires an accepted relationship")
   payload={"fromPlayer":r.player_id,"toPlayer":other,"fromHome":r.identity.install_id,"toHome":str(home)}
  return _dump(_public(r.author_unserialized(kind,str(home),pair,int(row[1])+1,payload)))
 return r.serialized("federation.api."+kind,lambda:_transaction(r,operation))
def peer_mail_send(sender_profile,recipient_profile,recipient_home,body,subject="",nonce=None,ttl=7*86400):
 """Author durable text-only peer mail for one explicit local/accepted profile pair."""
 r=_r();sender_profile=str(sender_profile)
 if sender_profile!=r.profile_id:raise PermissionError("peer mail sender must be the explicit local profile")
 if not isinstance(nonce,str) or not nonce.strip():raise ValueError("peer mail requires a non-empty idempotency nonce")
 if not PEER_MAIL_MIN_TTL<=int(ttl)<=PEER_MAIL_MAX_TTL:raise ValueError("invalid peer mail TTL")
 recipient=_approved_mail_recipient(r,recipient_profile,recipient_home);message_id=canonical_mail_id(r.player_id,recipient,nonce)
 def operation():
  existing=_stored_outbox(r,"mail.message",message_id)
  if existing:return _dump(_public(existing))
  payload={"messageId":message_id,"senderPlayer":r.player_id,"senderHome":r.identity.install_id,"recipientPlayer":recipient,"recipientHome":str(recipient_home),"subject":subject,"body":body}
  return _dump(_public(r.author_unserialized("mail.message",str(recipient_home),message_id,1,payload,int(ttl))))
 return r.serialized("federation.api.mail.send",lambda:_transaction(r,operation))
def peer_mail_revoke(sender_profile,recipient_home,message_id,ttl=30*86400):
 """Revoke previously authored mail; exact retries return the durable revoke."""
 r=_r();sender_profile=str(sender_profile);message_id=str(message_id);recipient_home=str(recipient_home)
 if sender_profile!=r.profile_id:raise PermissionError("peer mail sender must be the explicit local profile")
 if not PEER_MAIL_MIN_TTL<=int(ttl)<=PEER_MAIL_MAX_TTL:raise ValueError("invalid peer mail revoke TTL")
 def operation():
  row=r.store.db.execute("SELECT sender_player,sender_home,recipient_player,recipient_home,state FROM domain_mail WHERE message_id=?",(message_id,)).fetchone()
  if not row or row[0]!=r.player_id or row[1]!=r.identity.install_id:raise PermissionError("only the explicit sender profile may revoke peer mail")
  if row[3]!=recipient_home:raise PermissionError("peer mail recipient home mismatch")
  _approved_mail_recipient(r,split_player_id(row[2])[1],recipient_home)
  existing=_stored_outbox(r,"mail.revoke",message_id)
  if existing:return _dump(_public(existing))
  if row[4]!="active":raise ValueError("peer mail is already revoked without a durable revoke event")
  payload={"messageId":message_id,"senderPlayer":row[0],"senderHome":row[1],"recipientPlayer":row[2],"recipientHome":row[3]}
  return _dump(_public(r.author_unserialized("mail.revoke",recipient_home,message_id,2,payload,int(ttl))))
 return r.serialized("federation.api.mail.revoke",lambda:_transaction(r,operation))
def publish_defense(peer_home,version):return _dump(_public(_r().author("battle.defense",peer_home,_r().player_id,int(version),_r().adapter.defense_payload())))
def battle_challenge(defender_profile,defender_home,nonce,ttl=300):
 r=_r();defender=global_player_id(defender_home,defender_profile);pair=":".join(sorted((r.player_id,defender)));friend=r.store.db.execute("SELECT state FROM domain_friends WHERE pair_id=?",(pair,)).fetchone();defense=r.store.db.execute("SELECT version,payload FROM domain_defenses WHERE player_id=?",(defender,)).fetchone()
 if not friend or friend[0]!="accepted":raise PermissionError("Battle requires accepted friendship")
 if not defense:raise ValueError("defender snapshot unavailable")
 match=canonical_match_id(r.player_id,defender,nonce);payload={"matchId":match,"matchNonce":nonce,"challenger":r.player_id,"challengerHome":r.identity.install_id,"defender":defender,"defenderHome":defender_home,"defenseVersion":defense[0],"defenseHash":hashlib.sha256(defense[1].encode()).hexdigest()}
 return _dump(_public(r.author("battle.challenge",defender_home,match,1,payload,int(ttl))))
def battle_resolve(match_id,winner,score,resolver_id="android-v1"):
 r=_r();row=r.store.db.execute("SELECT challenger_home,defender_home,state FROM domain_matches WHERE match_id=?",(match_id,)).fetchone()
 if not row or row[1]!=r.identity.install_id or row[2]!="challenged":raise ValueError("match not resolvable here")
 return _dump(_public(r.author("battle.result",row[0],match_id,2,{"matchId":match_id,"winner":winner,"score":int(score),"resolverId":str(resolver_id)[:80]})))
def battle_result(match_id):
 row=_r().store.db.execute("SELECT state,result FROM domain_matches WHERE match_id=?",(match_id,)).fetchone();return _dump({"state":row[0],"result":json.loads(row[1]) if row and row[1] else None} if row else None)
def battle_ack(match_id):
 r=_r();row=r.store.db.execute("SELECT challenger_home,defender_home,state,result FROM domain_matches WHERE match_id=?",(match_id,)).fetchone()
 if not row or row[0]!=r.identity.install_id or row[2]!="result":raise ValueError("result not acknowledgeable here")
 if not row[3]:raise ValueError("result payload unavailable")
 return _dump(_public(r.author("battle.result_ack",row[1],match_id,3,{"matchId":match_id,"resultHash":hashlib.sha256(row[3].encode()).hexdigest()})))

# In-app acceptance facade. These calls intentionally reuse the production
# author/reducer APIs above, but never return event payloads, signatures, keys,
# peer homes, install IDs, or reward mutation controls to the UI.
def _acceptance_context():
 r=_r()
 if r.mode not in (HOST,JOIN):raise PermissionError("two-emulator acceptance actions require active HOST or JOIN")
 rows=list(r.store.db.execute("SELECT b.peer_id FROM android_peer_bindings b JOIN peers p ON p.peer_id=b.peer_id WHERE b.approval_state='approved' AND p.state='approved' ORDER BY b.peer_id"))
 if len(rows)!=1:raise PermissionError("two-emulator acceptance requires exactly one approved binding")
 return r,str(rows[0][0])
def _acceptance_text(value,name,maximum,allow_empty=False):
 value=str(value or "").strip()
 if (not value and not allow_empty) or len(value)>maximum or any(ord(ch)<32 or ord(ch)==127 for ch in value):raise ValueError("invalid "+name)
 return value
def _acceptance_mail_body(value):
 value=str(value or "").replace("\r\n","\n").replace("\r","\n").strip()
 if not value or len(value)>500 or len(value.encode("utf-8"))>1024 or any((ord(ch)<32 and ch not in "\n\t") or ord(ch)==127 for ch in value):raise ValueError("invalid mail body")
 return value
def _acceptance_event(value,action):
 event=_load(value);return {"ok":True,"action":action,"eventKind":str(event.get("kind") or action),"version":int(event.get("entity_version") or 0)}
def acceptance_context():
 r,peer=_acceptance_context();return _dump({"mode":r.mode,"profileId":r.profile_id,"approvedPeerCount":1,"results":"selectable and durable; peer identity hidden"})
def acceptance_friend_rows(query=""):
 r,peer=_acceptance_context();needle=_acceptance_text(query,"friend search",80,True).casefold();rows=[]
 for player_id,home,payload in r.store.db.execute("SELECT player_id,home_server,payload FROM domain_profiles WHERE home_server=? ORDER BY player_id",(peer,)):
  canonical_home,profile=split_player_id(player_id);public=json.loads(payload)
  if canonical_home!=peer or home!=peer or public.get("playerId")!=player_id or public.get("homeServer")!=peer:raise ValueError("invalid signed friend profile")
  nick=str(public.get("nick") or profile)[:40]
  if needle and needle not in profile.casefold() and needle not in nick.casefold():continue
  pair=":".join(sorted((r.player_id,player_id)));relation=r.store.db.execute("SELECT state,requester FROM domain_friends WHERE pair_id=?",(pair,)).fetchone()
  state=relation[0] if relation else "available";direction="incoming" if relation and relation[0]=="pending" and relation[1]==player_id else "outgoing" if relation and relation[0]=="pending" else "none"
  rows.append({"profileId":profile,"displayName":nick,"level":max(1,int(public.get("level",1))),"state":state,"direction":direction})
 return _dump({"profileId":r.profile_id,"results":rows})
def acceptance_friend_publish():
 r,peer=_acceptance_context();row=r.store.db.execute("SELECT version FROM domain_profiles WHERE player_id=?",(r.player_id,)).fetchone();version=(row[0] if row else 0)+1
 return _dump(dict(_acceptance_event(friend_publish_profile(r.profile_id,peer,version),"friend.profile.publish"),profileId=r.profile_id))
def _acceptance_friend_action(action,profile):
 r,peer=_acceptance_context();profile=_acceptance_text(profile,"friend profile",160)
 return _dump(dict(_acceptance_event(globals()["friend_"+action](profile,peer),"friend."+action),targetProfile=profile))
def acceptance_friend_request(profile):return _acceptance_friend_action("request",profile)
def acceptance_friend_accept(profile):return _acceptance_friend_action("accept",profile)
def acceptance_friend_deny(profile):return _acceptance_friend_action("deny",profile)
def acceptance_friend_remove(profile):return _acceptance_friend_action("remove",profile)
def acceptance_battle_publish_defense():
 r,peer=_acceptance_context();row=r.store.db.execute("SELECT version FROM domain_defenses WHERE player_id=?",(r.player_id,)).fetchone();version=(row[0] if row else 0)+1
 return _dump(dict(_acceptance_event(publish_defense(peer,version),"battle.defense.publish"),version=version))
def acceptance_battle_rows():
 r,peer=_acceptance_context();rows=[]
 for match_id,challenger,defender,state,result in r.store.db.execute("SELECT match_id,challenger,defender,state,result FROM domain_matches ORDER BY rowid DESC LIMIT 30"):
  parsed=json.loads(result) if result else {};role="challenger" if challenger==r.player_id else "defender" if defender==r.player_id else "unknown"
  rows.append({"matchId":match_id,"localRole":role,"state":state,"winner":parsed.get("winner"),"score":parsed.get("score")})
 return _dump({"profileId":r.profile_id,"results":rows})
def acceptance_battle_challenge(profile,nonce,ttl=300):
 r,peer=_acceptance_context();profile=_acceptance_text(profile,"defender profile",160);nonce=_acceptance_text(nonce,"Battle nonce",160);ttl=max(60,min(3600,int(ttl)))
 event=_load(battle_challenge(profile,peer,nonce,ttl));return _dump({"ok":True,"action":"battle.challenge","matchId":event["entity_id"],"state":"challenged"})
def acceptance_battle_resolve(match_id,winner,score):
 _acceptance_context();match_id=_acceptance_text(match_id,"match ID",100);winner=_acceptance_text(winner,"winner",10)
 if winner not in ("challenger","defender"):raise ValueError("winner must be challenger or defender")
 battle_resolve(match_id,winner,int(score),"in-app-acceptance");return _dump({"ok":True,"action":"battle.resolve","matchId":match_id,"state":"result"})
def acceptance_battle_ack(match_id):
 _acceptance_context();match_id=_acceptance_text(match_id,"match ID",100);battle_ack(match_id);return _dump({"ok":True,"action":"battle.ack","matchId":match_id,"state":"acknowledged"})
def acceptance_mail_rows():
 r,peer=_acceptance_context();rows=[]
 for message_id,board_id,sender_player,recipient_player,state,read_at,created_at in r.store.db.execute("SELECT message_id,board_id,sender_player,recipient_player,state,read_at,created_at FROM domain_mail WHERE sender_player=? OR recipient_player=? ORDER BY created_at DESC,message_id DESC LIMIT 50",(r.player_id,r.player_id)):
  rows.append({"messageId":message_id,"boardId":int(board_id),"direction":"sent" if sender_player==r.player_id else "received","state":state,"read":read_at is not None,"createdAt":int(created_at)})
 return _dump({"profileId":r.profile_id,"results":rows,"contentsHidden":True})
def acceptance_mail_send(profile,subject,body,nonce):
 r,peer=_acceptance_context();profile=_acceptance_text(profile,"recipient profile",160);subject=_acceptance_text(subject,"mail subject",60,True);body=_acceptance_mail_body(body);nonce=_acceptance_text(nonce,"mail nonce",160)
 event=_load(peer_mail_send(r.profile_id,profile,peer,body,subject,nonce));row=r.store.db.execute("SELECT board_id FROM domain_mail WHERE message_id=?",(event["entity_id"],)).fetchone()
 return _dump({"ok":True,"action":"mail.send","messageId":event["entity_id"],"boardId":int(row[0]),"state":"active","contentsHidden":True})
def acceptance_mail_read(board_id):
 r,peer=_acceptance_context();board_id=int(board_id)
 changed=r.serialized("federation.api.mail.read",lambda:r.adapter.mark_mail_read(board_id));return _dump({"ok":True,"action":"mail.read","boardId":board_id,"changed":bool(changed)})
def acceptance_mail_read_all():
 r,peer=_acceptance_context()
 changed=r.serialized("federation.api.mail.read_all",lambda:r.adapter.mark_all_mail_read());return _dump({"ok":True,"action":"mail.read_all","changed":int(changed)})
def acceptance_mail_revoke(message_id):
 r,peer=_acceptance_context();message_id=_acceptance_text(message_id,"message ID",100);peer_mail_revoke(r.profile_id,peer,message_id)
 return _dump({"ok":True,"action":"mail.revoke","messageId":message_id,"state":"revoked"})
def acceptance_ranking_publish(board,score,display_name,ttl=3600):
 r,peer=_acceptance_context();board=_acceptance_text(board,"ranking board",80);display_name=_acceptance_text(display_name,"ranking display name",40);ttl=max(60,min(86400,int(ttl)))
 entity=canonical_ranking_id(r.identity.install_id,board);row=r.store.db.execute("SELECT version FROM domain_rankings WHERE authority_home=? AND board=?",(r.identity.install_id,board)).fetchone();version=(row[0] if row else 0)+1
 ranking_publish(peer,board,int(score),display_name,version,ttl);return _dump({"ok":True,"action":"ranking.publish","board":board,"version":version,"score":int(score)})
def acceptance_ranking_rows(board,limit=50):
 r,peer=_acceptance_context();board=_acceptance_text(board,"ranking board",80);source=_load(ranking_rows(r.profile_id,board,min(100,max(1,int(limit)))));rows=[]
 for row in source:
  home,profile=split_player_id(row["playerId"]);rows.append({"rank":int(row["rank"]),"profileId":profile,"displayName":str(row["displayName"])[:40],"score":int(row["score"]),"local":row["playerId"]==r.player_id})
 return _dump({"profileId":r.profile_id,"board":board,"results":rows})
def _acceptance_shared_result(action,entity_id,state,**extra):return _dump(dict({"ok":True,"action":action,"entityId":entity_id,"state":state},**extra))
def _acceptance_shared_type(value):
 value=_acceptance_text(value,"shared system type",20)
 if value not in ENCOUNTER_TYPES:raise ValueError("system type must be world_boss, raid, or hellgate")
 return value
def _acceptance_round_state(entity_id):
 r,peer=_acceptance_context();entity_id=_acceptance_text(entity_id,"shared round ID",160);row=r.shared_systems.round_snapshot(entity_id)
 if not row:return None
 return {"entityId":entity_id,"systemType":row["system_type"],"guildId":row.get("guild_id"),"epoch":int(row["epoch"]),"state":row["state"],"target":int(row["target"]),"openedAt":int(row["opened_at"]),"closesAt":int(row["closes_at"]),"contributionTotal":int(row["contributionTotal"]),"finalTotal":row.get("final_total"),"finalOutcome":row.get("final_outcome")}
def acceptance_shared_guild_create(guild_id,name):
 r,peer=_acceptance_context();guild_id=_acceptance_text(guild_id,"guild ID",160);name=_acceptance_text(name,"guild name",80);shared_guild_create(peer,guild_id,name)
 return _acceptance_shared_result("guild.create",guild_id,"active",epoch=1,name=name)
def acceptance_shared_guild_join(guild_id,remote_profile):
 r,peer=_acceptance_context();guild_id=_acceptance_text(guild_id,"guild ID",160);remote_profile=_acceptance_text(remote_profile,"remote member profile",160);guild=r.store.db.execute("SELECT authority,epoch,state FROM shared_guilds WHERE guild_id=?",(guild_id,)).fetchone()
 if not guild or guild[0]!=r.identity.install_id or guild[2]!="active":raise PermissionError("only the local active guild authority may add the approved remote profile")
 epoch=int(guild[1])+1;shared_guild_join(peer,guild_id,epoch,global_player_id(peer,remote_profile),peer)
 return _acceptance_shared_result("guild.member.join",guild_id,"active",epoch=epoch,memberProfile=remote_profile)
def acceptance_shared_guild_state(guild_id):
 r,peer=_acceptance_context();guild_id=_acceptance_text(guild_id,"guild ID",160);guild=r.store.db.execute("SELECT guild_id,epoch,name,state FROM shared_guilds WHERE guild_id=?",(guild_id,)).fetchone();members=[]
 for player_id,epoch,state in r.store.db.execute("SELECT player_id,epoch,state FROM shared_guild_members WHERE guild_id=? ORDER BY player_id",(guild_id,)):
  home,profile=split_player_id(player_id);members.append({"profileId":profile,"local":player_id==r.player_id,"epoch":int(epoch),"state":state})
 return _dump({"guild":({"guildId":guild[0],"epoch":int(guild[1]),"name":guild[2],"state":guild[3]} if guild else None),"members":members})
def acceptance_shared_guild_battle_open(battle_id,guild_id,target,duration=3600):
 r,peer=_acceptance_context();battle_id=_acceptance_text(battle_id,"Guild Battle ID",160);guild_id=_acceptance_text(guild_id,"guild ID",160);duration=max(60,min(86400,int(duration)));prior=r.store.db.execute("SELECT epoch,state FROM shared_rounds WHERE entity_id=?",(battle_id,)).fetchone();epoch=(int(prior[0])+1 if prior else 1)
 if prior and prior[1]!="closed":raise ValueError("previous Guild Battle round is still open")
 shared_guild_battle_open(peer,battle_id,guild_id,epoch,int(target),int(r.now())+duration,duration+600)
 return _acceptance_shared_result("guild_battle.open",battle_id,"open",epoch=epoch,guildId=guild_id,target=int(target),durationSeconds=duration)
def acceptance_shared_guild_battle_contribute(battle_id,guild_id,epoch,amount,nonce):
 r,peer=_acceptance_context();battle_id=_acceptance_text(battle_id,"Guild Battle ID",160);guild_id=_acceptance_text(guild_id,"guild ID",160);nonce=_acceptance_text(nonce,"contribution nonce",160);shared_guild_battle_contribute(peer,battle_id,guild_id,int(epoch),int(amount),nonce)
 return _acceptance_shared_result("guild_battle.contribution",battle_id,"queued",epoch=int(epoch),amount=int(amount))
def acceptance_shared_guild_battle_close(battle_id,guild_id,epoch):
 r,peer=_acceptance_context();battle_id=_acceptance_text(battle_id,"Guild Battle ID",160);guild_id=_acceptance_text(guild_id,"guild ID",160);shared_guild_battle_close(peer,battle_id,guild_id,int(epoch));row=_acceptance_round_state(battle_id)
 return _dump(dict(row,ok=True,action="guild_battle.close"))
def acceptance_shared_guild_battle_state(battle_id):return _dump(_acceptance_round_state(battle_id))
def acceptance_shared_encounter_open(system_type,entity_id,target,duration=3600):
 r,peer=_acceptance_context();system_type=_acceptance_shared_type(system_type);entity_id=_acceptance_text(entity_id,"encounter ID",160);duration=max(60,min(86400,int(duration)));prior=r.store.db.execute("SELECT epoch,state FROM shared_rounds WHERE entity_id=?",(entity_id,)).fetchone();epoch=(int(prior[0])+1 if prior else 1)
 if prior and prior[1]!="closed":raise ValueError("previous shared encounter round is still open")
 shared_encounter_open(peer,entity_id,system_type,epoch,int(target),int(r.now())+duration,duration+600)
 return _acceptance_shared_result("encounter.open",entity_id,"open",systemType=system_type,epoch=epoch,target=int(target),durationSeconds=duration)
def acceptance_shared_encounter_contribute(system_type,entity_id,epoch,amount,nonce):
 r,peer=_acceptance_context();system_type=_acceptance_shared_type(system_type);entity_id=_acceptance_text(entity_id,"encounter ID",160);nonce=_acceptance_text(nonce,"contribution nonce",160);shared_encounter_contribute(peer,entity_id,system_type,int(epoch),int(amount),nonce)
 return _acceptance_shared_result("encounter.contribution",entity_id,"queued",systemType=system_type,epoch=int(epoch),amount=int(amount))
def acceptance_shared_encounter_close(system_type,entity_id,epoch):
 r,peer=_acceptance_context();system_type=_acceptance_shared_type(system_type);entity_id=_acceptance_text(entity_id,"encounter ID",160);shared_encounter_close(peer,entity_id,system_type,int(epoch));row=_acceptance_round_state(entity_id)
 return _dump(dict(row,ok=True,action="encounter.close"))
def acceptance_shared_encounter_state(system_type,entity_id):
 _acceptance_shared_type(system_type);row=_acceptance_round_state(entity_id)
 if row and row["systemType"]!=system_type:raise ValueError("shared encounter type mismatch")
 return _dump(row)
