"""Explicit-path signed federation coordinator; intentionally not wired to server.py.

Card trading stays disabled unless the embedder supplies an explicit serialized
inventory adapter with a trusted card-template resolver.
"""
import json,threading,hashlib
from federation_domains import DomainEngine,global_player_id,split_player_id,canonical_match_id,canonical_trade_catalog_id
from federation_game_adapter import ExplicitGameAdapter,_read,_write
from federation_identity import PairingCore,ApprovedPeerVerifier,auth_envelope,verify,unb64,b64
from federation_listener import PeerListener,PeerClient
from federation_transport import PeerProtocol,frame_signing_bytes,response_signing_bytes
from federation_store import signing_bytes
from federation_shared_systems import SharedSystemsEngine,KINDS as SHARED_SYSTEM_KINDS
from federation_friend_codes import FriendCodeDirectory,create_friend_card
from federation_trade import TradeEngine,TRADE_KINDS
from federation_guild import FederationGuildEngine,KINDS as GUILD_KINDS

class FederationCoordinator:
 def __init__(self,store,identity,signer,profile_id,progression_path,social_path,clock=None,trade_inventory=None,profile_class="canonical"):
  self.store,self.identity,self.signer=store,identity,signer
  kwargs={"clock":clock} if clock else {}
  self.player_id=global_player_id(identity.install_id,profile_id)
  self.domain=DomainEngine(store,identity.install_id,local_player_id=self.player_id,**kwargs);self.domain.register_player_authority(self.player_id,identity.install_id)
  self.shared_systems=SharedSystemsEngine(store,identity.install_id,**kwargs)
  self.guild=FederationGuildEngine(store,identity.install_id,**kwargs)
  self.friend_codes=FriendCodeDirectory(store,profile_class=profile_class,**kwargs)
  self.trade=TradeEngine(store,identity.install_id,self.player_id,trade_inventory,signer=signer,profile_class=profile_class,**kwargs) if trade_inventory is not None else None
  self.adapter=ExplicitGameAdapter(identity.install_id,profile_id,progression_path,social_path,self.domain)
  self.domain.reward_callback=self.adapter.reward_callback
  self.pairing=PairingCore(store,identity,signer,**kwargs)
  self.protocol=PeerProtocol(store,identity.install_id,domain_engine=self.domain,verifier=ApprovedPeerVerifier(store),identity=identity,response_signer=lambda m:{"type":getattr(signer,"algorithm","Ed25519"),"value":b64(signer.sign(m))},shared_systems_engine=self.shared_systems,trade_engine=self.trade,guild_engine=self.guild,**kwargs)
  self.listener=None;self.social_path=social_path;self.profile_id=profile_id;self.client=PeerClient();self._mode_lock=threading.RLock();self._generation=0;self.sync_hook=None
  self.store.db.execute("CREATE TABLE IF NOT EXISTS coordinator_reconcile(profile_id TEXT PRIMARY KEY,needed INTEGER NOT NULL)")
  if self.store.db.execute("SELECT needed FROM coordinator_reconcile WHERE profile_id=?",(profile_id,)).fetchone():self.reconcile_social()
 def set_mode(self,mode):
  with self._mode_lock:self.store.set_mode(mode);self._generation+=1
  self.client.close_all()
  if mode=="private_offline" and self.listener:self.listener.set_private_offline();self.listener=None
 def create_pairing_qr(self,ttl=300):return self.pairing.create_qr(ttl)
 def approve_pairing_qr(self,qr):return self.pairing.accept_qr(qr)
 def finalize_pairing(self,transcript):return self.pairing.finalize(transcript)
 def revoke(self,peer_id):self.pairing.revoke(peer_id)
 def start_host(self,host="127.0.0.1",port=0):
  with self._mode_lock:
   if self.store.mode()=="private_offline":raise PermissionError("Private Offline peer listener is disabled")
   self.listener=PeerListener(self.protocol,host,port);return self.listener.start()
 def stop(self):
  with self._mode_lock:
   self._generation+=1;self.client.close_all()
   if self.listener:self.listener.stop();self.listener=None
 def _friend_payload(self,other_profile,other_home):
  return {"fromPlayer":self.player_id,"toPlayer":global_player_id(other_home,other_profile),"fromHome":self.identity.install_id,"toHome":other_home}
 def _next_pair_version(self,a,b):
  pair=":".join(sorted((a,b)));row=self.store.db.execute("SELECT version FROM domain_friends WHERE pair_id=?",(pair,)).fetchone();return (row[0] if row else 0)+1
 def request_friend(self,other_profile,other_home):
  other=global_player_id(other_home,other_profile);p=self._friend_payload(other_profile,other_home);return self._author("friend.request",other_home,self._pair_id(self.player_id,other),self._next_pair_version(self.player_id,other),p)
 def accept_friend(self,requester_profile,requester_home):
  requester=global_player_id(requester_home,requester_profile);p={"fromPlayer":requester,"toPlayer":self.player_id,"fromHome":requester_home,"toHome":self.identity.install_id}
  return self._author("friend.accept",requester_home,self._pair_id(requester,self.player_id),self._next_pair_version(requester,self.player_id),p)
 def deny_friend(self,requester_profile,requester_home):
  requester=global_player_id(requester_home,requester_profile);p={"fromPlayer":requester,"toPlayer":self.player_id,"fromHome":requester_home,"toHome":self.identity.install_id}
  return self._author("friend.deny",requester_home,self._pair_id(requester,self.player_id),self._next_pair_version(requester,self.player_id),p)
 def remove_friend(self,other_profile,other_home):
  other=global_player_id(other_home,other_profile);p=self._friend_payload(other_profile,other_home);return self._author("friend.remove",other_home,self._pair_id(self.player_id,other),self._next_pair_version(self.player_id,other),p)
 def _pair_id(self,a,b):return ":".join(sorted((a,b)))
 def export_friend_card(self,endpoints,version=1,ttl=900,include_pairing=True):
  offer=self.create_pairing_qr(min(300,int(ttl))) if include_pairing else None
  return create_friend_card(self.identity,self.signer,self.player_id,endpoints,self.friend_codes.profile_class,version,ttl,offer,self.friend_codes.clock)
 def search_friend_code(self,code,resolvers=()):return self.friend_codes.search(code,resolvers)
 def begin_friend_code_invite(self,code):
  transcript,endpoints=self.friend_codes.invite_transcript(code,self.pairing);body=self.friend_codes.resolve(code)["body"]
  return {"transcript":transcript,"endpoints":endpoints,"friendCode":body["friendCode"],"profileId":body["profileId"],"homeServer":body["homeServer"],"playerId":body["playerId"]}
 def request_friend_by_code(self,code):
  body=self.friend_codes.resolve(code)["body"]
  peer=self.store.db.execute("SELECT state FROM peers WHERE peer_id=?",(body["homeServer"],)).fetchone()
  if not peer or peer[0]!="approved":raise PermissionError("friend-code pairing must be acknowledged before sending a friend request")
  return self.request_friend(body["profileId"],body["homeServer"])
 def _author(self,kind,destination,entity,version,payload):
  self.store.db.execute("SAVEPOINT coordinator_author")
  try:
   algorithm=getattr(self.signer,"algorithm","Ed25519");event=self.domain.emit(destination,kind,entity,version,payload);signature=self.signer.sign(signing_bytes(event));event["signature"]=signature;event["signature_algorithm"]=algorithm
   self.store.db.execute("UPDATE events SET signature=?,signature_algorithm=? WHERE event_id=?",(signature,algorithm,event["event_id"]));self.domain.apply_local(event)
   self.store.db.execute("INSERT INTO coordinator_reconcile VALUES(?,1) ON CONFLICT(profile_id) DO UPDATE SET needed=1",(self.profile_id,));self.store.db.execute("RELEASE coordinator_author")
  except Exception:
   self.store.db.execute("ROLLBACK TO coordinator_author");self.store.db.execute("RELEASE coordinator_author");raise
  self.reconcile_social();return event
 def _author_domain(self,kind,destination,entity,version,payload,ttl=86400):
  self.store.db.execute("SAVEPOINT coordinator_domain_author")
  try:
   algorithm=getattr(self.signer,"algorithm","Ed25519");event=self.domain.emit(destination,kind,entity,version,payload,ttl_seconds=ttl);signature=self.signer.sign(signing_bytes(event));event["signature"]=signature;event["signature_algorithm"]=algorithm
   self.store.db.execute("UPDATE events SET signature=?,signature_algorithm=? WHERE event_id=?",(signature,algorithm,event["event_id"]));self.domain.apply_local(event);self.store.db.execute("RELEASE coordinator_domain_author");return event
  except Exception:
   self.store.db.execute("ROLLBACK TO coordinator_domain_author");self.store.db.execute("RELEASE coordinator_domain_author");raise
 def publish_profile(self,peer_home,version):return self._author_domain("profile.snapshot",peer_home,self.player_id,version,self.adapter.public_profile_payload())
 def publish_defense(self,peer_home,version):return self._author_domain("battle.defense",peer_home,self.player_id,version,self.adapter.defense_payload())
 def publish_trade_discovery(self,peer_profile,peer_home,version,listings,ttl=3600):
  viewer=global_player_id(peer_home,peer_profile);pair=self._pair_id(self.player_id,viewer)
  friend=self.store.db.execute("SELECT state FROM domain_friends WHERE pair_id=?",(pair,)).fetchone()
  if not friend or friend[0]!="accepted":raise PermissionError("trade discovery requires accepted friendship")
  catalog=canonical_trade_catalog_id(self.player_id,viewer)
  payload={"catalogId":catalog,"sellerPlayer":self.player_id,"sellerHome":self.identity.install_id,"viewerPlayer":viewer,"viewerHome":peer_home,"listings":listings}
  return self._author_domain("trade.discovery",peer_home,catalog,version,payload,ttl)
 def list_trade_discovery(self,query="",limit=100):return self.domain.trade_discovery_rows(self.player_id,query,limit)
 def _require_trade(self):
  if self.trade is None:raise PermissionError("card trading is disabled until a serialized inventory adapter is supplied")
  return self.trade
 def offer_card_trade(self,peer_profile,peer_home,nonce,card_reference,ttl=3600):return self._require_trade().offer(global_player_id(peer_home,peer_profile),nonce,card_reference,ttl)
 def accept_card_trade(self,trade_id,card_reference):return self._require_trade().accept(trade_id,card_reference)
 def prepare_card_trade(self,trade_id):return self._require_trade().prepare(trade_id)
 def acknowledge_card_trade_prepare(self,trade_id):return self._require_trade().acknowledge_prepare(trade_id)
 def commit_card_trade(self,trade_id):return self._require_trade().commit(trade_id)
 def acknowledge_card_trade_commit(self,trade_id):return self._require_trade().acknowledge_commit(trade_id)
 def finalize_card_trade(self,trade_id):return self._require_trade().acknowledge_final(trade_id)
 def cancel_card_trade(self,trade_id,reason="cancelled by player"):return self._require_trade().cancel(trade_id,reason)
 def bootstrap_guild(self,guild_id,epoch,name,badge=0,language="en",comment="",notice=""):
  return self.guild.bootstrap_guild(guild_id,self.identity.install_id,epoch,name,self.player_id,badge,language,comment,notice)
 def author_guild_event(self,destination,kind,guild_id,nonce,fields):
  """Author one signed Guild event, applying local destinations immediately."""
  event=self.guild.author_event(destination,kind,guild_id,self.player_id,nonce,fields,self.signer)
  if destination==self.identity.install_id:
   def local_verify(message,event_signature,algorithm,origin):
    return origin==self.identity.install_id and algorithm==getattr(self.signer,"algorithm","Ed25519") and verify(self.identity.public_key,message,event_signature,algorithm)
   self.guild.receive_verified(event,local_verify)
  else:self.guild.enqueue_authored(event)
  return event
 def challenge(self,defender_local,defender_home,nonce,ttl=300):
  defender=global_player_id(defender_home,defender_local);pair=self._pair_id(self.player_id,defender)
  friend=self.store.db.execute("SELECT state FROM domain_friends WHERE pair_id=?",(pair,)).fetchone()
  if not friend or friend[0]!="accepted":raise PermissionError("Battle challenge requires accepted friendship")
  defense=self.store.db.execute("SELECT version,payload FROM domain_defenses WHERE player_id=?",(defender,)).fetchone()
  if not defense:raise ValueError("defender snapshot unavailable")
  match=canonical_match_id(self.player_id,defender,nonce);payload={"matchId":match,"matchNonce":nonce,"challenger":self.player_id,"challengerHome":self.identity.install_id,"defender":defender,"defenderHome":defender_home,"defenseVersion":defense[0],"defenseHash":hashlib.sha256(defense[1].encode()).hexdigest()}
  return self._author_domain("battle.challenge",defender_home,match,1,payload,ttl)
 def resolve_challenge(self,match_id,resolver):
  row=self.store.db.execute("SELECT challenger_home,defender_home,state,challenge_payload FROM domain_matches WHERE match_id=?",(match_id,)).fetchone()
  if not row or row[1]!=self.identity.install_id or row[2]!="challenged":raise ValueError("match is not resolvable by this defender home")
  decision=resolver(json.loads(row[3]),self.adapter.defense_payload())
  if not isinstance(decision,dict) or decision.get("winner") not in ("challenger","defender"):raise ValueError("resolver returned invalid result")
  payload={"matchId":match_id,"winner":decision["winner"],"score":int(decision.get("score",0)),"resolverId":str(decision.get("resolverId","host-test"))[:80]}
  return self._author_domain("battle.result",row[0],match_id,2,payload)
 def acknowledge_result(self,match_id):
  row=self.store.db.execute("SELECT challenger_home,defender_home,state,result FROM domain_matches WHERE match_id=?",(match_id,)).fetchone()
  if not row or row[0]!=self.identity.install_id or row[2]!="result":raise ValueError("result is not acknowledgeable by this challenger home")
  return self._author_domain("battle.result_ack",row[1],match_id,3,{"matchId":match_id,"resultHash":hashlib.sha256(row[3].encode()).hexdigest()})
 def _signed(self,op,payload):
  req=self.protocol.request(op,payload);req["auth"]=auth_envelope(self.signer,frame_signing_bytes(req));return req
 def _binding(self,peer_id,peer_fingerprint):
  capabilities=["events-v1","friends-v1","shared-systems-v1"]
  capabilities.append("federated-guild-v1")
  if self.trade is not None:capabilities.append("card-trade-v1")
  return {"versions":[1],"capabilities":capabilities,"senderInstallId":self.identity.install_id,"senderFingerprint":self.identity.fingerprint,"receiverInstallId":peer_id,"receiverFingerprint":peer_fingerprint}
 def sync(self,address,peer_id,peer_fingerprint):
  if self.store.mode()=="private_offline":return {"held":True,"pushed":0,"pulled":0}
  with self._mode_lock:generation=self._generation
  with self._mode_lock:self._ensure(generation);self.store.prune_expired_outbox()
  self._ensure(generation);neg=self._exchange(address,peer_id,self._signed("negotiate",self._binding(peer_id,peer_fingerprint)),generation);self._ensure(generation)
  if not neg.get("ok"):raise PermissionError(neg.get("message","peer rejected negotiation"))
  with self._mode_lock:
   self._ensure(generation);rows=self.store.due_outbox_for(peer_id,limit=50)
  for row in rows:
   if isinstance(row.get("signature"),(bytes,bytearray)):row["signature"]=bytes(row["signature"]).hex()
  pushed=0
  if rows:
   response=self._exchange(address,peer_id,self._signed("push",{"events":rows}),generation);self._ensure(generation)
   if not response.get("ok"):raise PermissionError(response.get("message","push rejected"))
   results=response["payload"]["events"];sent=[r["event_id"] for r in rows];ids=[r.get("eventId") for r in results]
   valid=lambda r:(r.get("accepted") is True and r.get("status")=="accepted") or (r.get("accepted") is False and r.get("status")=="duplicateAlreadyStored")
   if len(ids)!=len(set(ids)) or set(ids)!=set(sent) or any(not valid(r) for r in results):raise ValueError("invalid push acknowledgement set")
   with self._mode_lock:
    self._ensure(generation);self.store.db.execute("SAVEPOINT sync_push_ack")
    try:
     for index,event_id in enumerate(ids):
      if self.sync_hook:self.sync_hook("before_push_ack",index)
      self._ensure(generation);self.store.acknowledge(event_id);pushed+=1
     self.store.db.execute("RELEASE sync_push_ack")
    except Exception:
     self.store.db.execute("ROLLBACK TO sync_push_ack");self.store.db.execute("RELEASE sync_push_ack");raise
  response=self._exchange(address,peer_id,self._signed("pull",{"limit":50}),generation);self._ensure(generation)
  if not response.get("ok"):raise PermissionError(response.get("message","pull rejected"))
  ack=[];pulled_events=response["payload"]["events"];pulled_ids=[e.get("event_id") for e in pulled_events]
  if len(pulled_ids)!=len(set(pulled_ids)):raise ValueError("duplicate pulled event IDs")
  with self._mode_lock:
   self._ensure(generation);self.store.db.execute("SAVEPOINT sync_pull_apply")
   try:
    for index,event in enumerate(pulled_events):
     if self.sync_hook:self.sync_hook("before_pull_event",index)
     self._ensure(generation)
     row=self.store.db.execute("SELECT public_key,state,key_algorithm FROM peers WHERE peer_id=?",(peer_id,)).fetchone();signature=event.get("signature","")
     try:signature=bytes.fromhex(signature) if isinstance(signature,str) else bytes(signature)
     except (ValueError,TypeError):signature=b""
     if (not row or row[1]!="approved" or event.get("origin")!=peer_id or event.get("destination")!=self.identity.install_id or
         event.get("signature_algorithm")!=row[2] or not verify(row[0],signing_bytes(event),signature,row[2])):
      raise PermissionError("unsigned or invalid pulled event")
     if event.get("kind") in SHARED_SYSTEM_KINDS:
      normalized=dict(event,signature=signature)
      def verified(message,event_signature,algorithm,origin):return origin==peer_id and algorithm==row[2] and verify(row[0],message,event_signature,algorithm)
      self.shared_systems.receive_verified(normalized,verified)
     elif event.get("kind") in TRADE_KINDS:
      if self.trade is None:raise PermissionError("received card-trade event while trading is disabled")
      self.trade.receive(dict(event,signature=signature))
     elif event.get("kind") in GUILD_KINDS:
      normalized=dict(event,signature=signature)
      def verified(message,event_signature,algorithm,origin):return origin==peer_id and algorithm==row[2] and verify(row[0],message,event_signature,algorithm)
      self.guild.receive_verified(normalized,verified)
     else:self.domain.receive(event)
     ack.append(event["event_id"])
    if self.sync_hook:self.sync_hook("before_pull_reconcile",len(ack))
    self._ensure(generation);self.reconcile_social();self.store.db.execute("RELEASE sync_pull_apply")
   except Exception:
    self.store.db.execute("ROLLBACK TO sync_pull_apply");self.store.db.execute("RELEASE sync_pull_apply");raise
  if ack:
   response=self._exchange(address,peer_id,self._signed("ack",{"eventIds":ack}),generation);self._ensure(generation)
   if not response.get("ok"):raise PermissionError(response.get("message","ack rejected"))
   if response.get("payload",{}).get("acknowledged")!=len(ack):raise ValueError("invalid remote acknowledgement count")
  return {"held":False,"pushed":pushed,"pulled":len(ack)}
 def _ensure(self,generation):
  with self._mode_lock:
   if generation!=self._generation or self.store.mode()=="private_offline":raise RuntimeError("sync cancelled by connection mode change")
 def _exchange(self,address,peer_id,request,generation):
  response=self.client.exchange(address,request,allowed=lambda:self._generation==generation and self.store.mode()!="private_offline",gate=self._mode_lock)
  row=self.store.db.execute("SELECT public_key,state,key_algorithm FROM peers WHERE peer_id=?",(peer_id,)).fetchone();auth=response.get("responseAuth",{})
  if (not row or row[1]!="approved" or response.get("requestId")!=request.get("requestId") or response.get("responder")!=peer_id or
      auth.get("type")!=row[2] or not verify(row[0],response_signing_bytes(response),unb64(auth.get("value","")),row[2])):raise PermissionError("unsigned or invalid peer response")
  return response
 def reconcile_social(self):
  state=_read(self.social_path);state.setdefault("friends",{}).setdefault(self.profile_id,[]);state.setdefault("incoming",{}).setdefault(self.profile_id,[]);state.setdefault("outgoing",{}).setdefault(self.profile_id,[])
  federated=state.setdefault("federationFriends",{}).setdefault(self.profile_id,{})
  fin=state.setdefault("federationIncoming",{}).setdefault(self.profile_id,{})
  fout=state.setdefault("federationOutgoing",{}).setdefault(self.profile_id,{})
  for row in self.store.db.execute("SELECT a,b,state FROM domain_friends WHERE a=? OR b=?",(self.player_id,self.player_id)):
   other_global=row[1] if row[0]==self.player_id else row[0];other_home,other=split_player_id(other_global)
   federated.pop(other_global,None);fin.pop(other_global,None);fout.pop(other_global,None)
   for bucket in (state["friends"][self.profile_id],state["incoming"][self.profile_id],state["outgoing"][self.profile_id]):
    while other in bucket:bucket.remove(other)
   record={"globalPlayerId":other_global,"homeServer":other_home,"localProfile":other,"displayId":other}
   if row[2]=="accepted":federated[other_global]=record
   elif row[2]=="pending":
    (fout if row[0]==self.player_id else fin)[other_global]=record
  state["friends"][self.profile_id]=sorted({row["displayId"] for row in federated.values()})
  state["incoming"][self.profile_id]=sorted({row["displayId"] for row in fin.values()})
  state["outgoing"][self.profile_id]=sorted({row["displayId"] for row in fout.values()})
  _write(self.social_path,state)
  self.store.db.execute("DELETE FROM coordinator_reconcile WHERE profile_id=?",(self.profile_id,))
