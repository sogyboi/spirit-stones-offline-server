"""Android identity core. Signature verification is mandatory Java Security callback."""
import base64,hashlib,json,os,time
from federation_store import canonical_json
ED25519="Ed25519";ECDSA_P256_SHA256="ECDSA_P256_SHA256";ALGORITHMS=(ED25519,ECDSA_P256_SHA256)
_verify_callback=None
def configure_verifier(callback):
 global _verify_callback
 if not callable(callback):raise TypeError("Java federation verifier callback required")
 _verify_callback=callback
def b64(value):return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")
def unb64(value):return base64.urlsafe_b64decode(value+"="*((4-len(value)%4)%4))
def fingerprint(public_key,algorithm=ED25519):return hashlib.sha256(algorithm.encode("ascii")+b"\0"+bytes(public_key)).hexdigest()
def verify(public_key,message,signature,algorithm=ED25519):
 if algorithm not in ALGORITHMS or _verify_callback is None:return False
 try:return _verify_callback(algorithm,bytes(public_key),bytes(message),bytes(signature)) is True
 except Exception:return False
class InstallIdentity:
 def __init__(self,install_id,public_key,algorithm=ED25519):self.install_id,self.public_key,self.algorithm=install_id,bytes(public_key),algorithm
 @property
 def fingerprint(self):return fingerprint(self.public_key,self.algorithm)
 def record(self):return {"installId":self.install_id,"publicKey":b64(self.public_key),"fingerprint":self.fingerprint,"algorithm":self.algorithm}
def signed_envelope(body,signer):return {"body":body,"signature":{"algorithm":signer.algorithm,"value":b64(signer.sign(canonical_json(body).encode()))}}
class PairingCore:
 def __init__(self,store,identity,signer,clock=time.time):
  self.store,self.identity,self.signer,self.clock=store,identity,signer,clock
  if signer.public_key!=identity.public_key or signer.algorithm!=identity.algorithm:raise ValueError("signer does not match install identity")
  store.db.executescript("CREATE TABLE IF NOT EXISTS pairing_tokens(token_hash TEXT PRIMARY KEY,expires_at INTEGER NOT NULL,used_at INTEGER);CREATE TABLE IF NOT EXISTS pairing_transcripts(transcript_hash TEXT PRIMARY KEY,remote_install_id TEXT NOT NULL,approved_at INTEGER NOT NULL);")
 def create_qr(self,ttl_seconds=300):
  if self.store.mode()=="private_offline":raise PermissionError("pairing disabled in Private Offline")
  if not 1<=ttl_seconds<=900:raise ValueError("invalid pairing TTL")
  nonce=b64(os.urandom(24));now=int(self.clock());body={"type":"spirit-stones-pair-v1","protocolVersions":[1],"identity":self.identity.record(),"nonce":nonce,"issuedAt":now,"expiresAt":now+ttl_seconds};self.store.db.execute("INSERT INTO pairing_tokens VALUES(?,?,NULL)",(hashlib.sha256(nonce.encode()).hexdigest(),now+ttl_seconds));return signed_envelope(body,self.signer)
 def accept_qr(self,qr):
  if self.store.mode()=="private_offline":raise PermissionError("pairing disabled in Private Offline")
  body=qr.get("body",{});remote=self._validate_qr(qr);transcript_body={"type":"spirit-stones-approval-v1","protocolVersion":1,"offer":body,"approver":self.identity.record(),"approvedAt":int(self.clock())};transcript=signed_envelope(transcript_body,self.signer);transcript["offerSignature"]=qr["signature"];self._approve_peer(remote);return transcript
 def finalize(self,transcript):
  body=transcript.get("body",{});offer=body.get("offer",{});remote=self._identity(body.get("approver",{}))
  if offer.get("identity",{}).get("installId")!=self.identity.install_id:raise ValueError("approval is for another install")
  self._validate_qr({"body":offer,"signature":transcript.get("offerSignature",{})},allow_self=True)
  if transcript.get("signature",{}).get("algorithm")!=remote.algorithm or not verify(remote.public_key,canonical_json(body).encode(),unb64(transcript.get("signature",{}).get("value","")),remote.algorithm):raise PermissionError("invalid approval signature")
  token=hashlib.sha256(offer.get("nonce","").encode()).hexdigest();now=int(self.clock());row=self.store.db.execute("SELECT expires_at,used_at FROM pairing_tokens WHERE token_hash=?",(token,)).fetchone()
  if not row or row[0]<now or row[1] is not None:raise ValueError("expired, unknown, or used pairing token")
  self.store.db.execute("UPDATE pairing_tokens SET used_at=? WHERE token_hash=?",(now,token));self.store.db.execute("INSERT INTO pairing_transcripts VALUES(?,?,?)",(hashlib.sha256(canonical_json(body).encode()).hexdigest(),remote.install_id,now));self._approve_peer(remote)
  return remote
 def revoke(self,peer_id):self.store.db.execute("UPDATE peers SET state='revoked',updated_at=? WHERE peer_id=?",(int(self.clock()),peer_id))
 def _approve_peer(self,remote):
  row=self.store.db.execute("SELECT public_key,key_algorithm,state FROM peers WHERE peer_id=?",(remote.install_id,)).fetchone()
  if row and (bytes(row[0])!=remote.public_key or row[1]!=remote.algorithm):raise PermissionError("install identity algorithm/key replacement requires explicit rotation")
  if row and row[2] in ("revoked","blocked"):raise PermissionError("revoked peer requires explicit future re-approval flow")
  self.store.upsert_peer(remote.install_id,public_key=remote.public_key,key_algorithm=remote.algorithm,state="approved",capabilities={"protocol":1})
 def _validate_qr(self,qr,allow_self=False):
  body=qr.get("body",{});identity=self._identity(body.get("identity",{}));now=int(self.clock());sig=qr.get("signature",{})
  if body.get("type")!="spirit-stones-pair-v1" or 1 not in body.get("protocolVersions",[]) or body.get("expiresAt",0)<now or body.get("issuedAt",0)>now+30:raise ValueError("invalid pairing payload")
  if sig.get("algorithm")!=identity.algorithm or not verify(identity.public_key,canonical_json(body).encode(),unb64(sig.get("value","")),identity.algorithm):raise PermissionError("invalid pairing signature")
  return identity
 def _identity(self,value):
  install=value.get("installId","");public=unb64(value.get("publicKey",""));algorithm=value.get("algorithm")
  if algorithm not in ALGORITHMS or not install or len(install)>160 or (algorithm==ED25519 and len(public)!=32) or (algorithm==ECDSA_P256_SHA256 and (len(public)!=65 or public[:1]!=b"\x04")) or value.get("fingerprint")!=fingerprint(public,algorithm):raise ValueError("invalid install identity")
  return InstallIdentity(install,public,algorithm)
class ApprovedPeerVerifier:
 def __init__(self,store):self.store=store
 def __call__(self,peer_id,message,auth):
  row=self.store.db.execute("SELECT public_key,key_algorithm,state FROM peers WHERE peer_id=?",(peer_id,)).fetchone()
  return bool(row and row[2]=="approved" and auth and auth.get("type")==row[1] and verify(row[0],message,unb64(auth.get("value","")),row[1]))
def auth_envelope(signer,message):return {"type":signer.algorithm,"value":b64(signer.sign(message))}
