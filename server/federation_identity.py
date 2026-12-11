"""Asymmetric install identity and explicit one-time pairing core."""
import base64, hashlib, json, os, time, uuid
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ec import ECDSA,SECP256R1,EllipticCurvePublicKey,generate_private_key
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature,encode_dss_signature
from federation_store import canonical_json

def b64(value): return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")
def unb64(value): return base64.urlsafe_b64decode(value+"="*((4-len(value)%4)%4))
ED25519="Ed25519";ECDSA_P256_SHA256="ECDSA_P256_SHA256";P256_ORDER=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
def fingerprint(public_key,algorithm=ED25519): return hashlib.sha256(algorithm.encode("ascii")+b"\0"+bytes(public_key)).hexdigest()

class InstallIdentity:
 def __init__(self,install_id,public_key,algorithm=ED25519): self.install_id,self.public_key,self.algorithm=install_id,bytes(public_key),algorithm
 @property
 def fingerprint(self): return fingerprint(self.public_key,self.algorithm)
 def record(self): return {"installId":self.install_id,"publicKey":b64(self.public_key),"fingerprint":self.fingerprint,"algorithm":self.algorithm}

class EphemeralEd25519Signer:
 """Host-test signer. Android production supplies a Keystore callback instead."""
 def __init__(self,key=None): self._key=key or Ed25519PrivateKey.generate()
 @property
 def algorithm(self):return ED25519
 @property
 def public_key(self): return self._key.public_key().public_bytes_raw()
 def sign(self,message): return self._key.sign(message)

class EphemeralP256Signer:
 def __init__(self,key=None):self._key=key or generate_private_key(SECP256R1())
 @property
 def algorithm(self):return ECDSA_P256_SHA256
 @property
 def public_key(self):return self._key.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)
 def sign(self,message):
  r,s=decode_dss_signature(self._key.sign(message,ECDSA(hashes.SHA256())))
  if s>P256_ORDER//2:s=P256_ORDER-s
  return encode_dss_signature(r,s)

def verify(public_key,message,signature,algorithm=ED25519):
 try:
  if algorithm==ED25519:Ed25519PublicKey.from_public_bytes(public_key).verify(signature,message)
  elif algorithm==ECDSA_P256_SHA256:
   if len(public_key)!=65 or public_key[0]!=4: return False
   r,s=decode_dss_signature(signature)
   if not (1<=r<P256_ORDER and 1<=s<=P256_ORDER//2) or encode_dss_signature(r,s)!=bytes(signature):return False
   EllipticCurvePublicKey.from_encoded_point(SECP256R1(),public_key).verify(signature,message,ECDSA(hashes.SHA256()))
  else:return False
  return True
 except Exception:return False

def signed_envelope(body,signer):
 return {"body":body,"signature":{"algorithm":getattr(signer,"algorithm",ED25519),"value":b64(signer.sign(canonical_json(body).encode("utf-8")))}}

class PairingCore:
 def __init__(self,store,identity,signer,clock=time.time):
  self.store,self.identity,self.signer,self.clock=store,identity,signer,clock
  if signer.public_key!=identity.public_key or getattr(signer,"algorithm",ED25519)!=identity.algorithm: raise ValueError("signer does not match install identity")
  store.db.executescript("""CREATE TABLE IF NOT EXISTS pairing_tokens(token_hash TEXT PRIMARY KEY,expires_at INTEGER NOT NULL,used_at INTEGER);
  CREATE TABLE IF NOT EXISTS pairing_transcripts(transcript_hash TEXT PRIMARY KEY,remote_install_id TEXT NOT NULL,approved_at INTEGER NOT NULL);""")
 def create_qr(self,ttl_seconds=300):
  if self.store.mode()=="private_offline": raise PermissionError("pairing disabled in Private Offline")
  if not 1<=ttl_seconds<=900: raise ValueError("invalid pairing TTL")
  nonce=b64(os.urandom(24));now=int(self.clock())
  body={"type":"spirit-stones-pair-v1","protocolVersions":[1],"identity":self.identity.record(),"nonce":nonce,"issuedAt":now,"expiresAt":now+ttl_seconds}
  self.store.db.execute("INSERT INTO pairing_tokens VALUES(?,?,NULL)",(hashlib.sha256(nonce.encode()).hexdigest(),now+ttl_seconds))
  return signed_envelope(body,self.signer)
 def accept_qr(self,qr):
  if self.store.mode()=="private_offline": raise PermissionError("pairing disabled in Private Offline")
  body=qr.get("body",{});remote=self._validate_qr(qr)
  transcript_body={"type":"spirit-stones-approval-v1","protocolVersion":1,"offer":body,"approver":self.identity.record(),"approvedAt":int(self.clock())}
  transcript=signed_envelope(transcript_body,self.signer);transcript["offerSignature"]=qr["signature"]
  self._approve_peer(remote)
  return transcript
 def finalize(self,transcript):
  body=transcript.get("body",{});offer=body.get("offer",{});remote=self._identity(body.get("approver",{}))
  if offer.get("identity",{}).get("installId")!=self.identity.install_id: raise ValueError("approval is for another install")
  self._validate_qr({"body":offer,"signature":transcript.get("offerSignature",{})},allow_self=True)
  signature=unb64(transcript.get("signature",{}).get("value",""))
  if not verify(remote.public_key,canonical_json(body).encode("utf-8"),signature,remote.algorithm): raise PermissionError("invalid approval signature")
  nonce=offer.get("nonce","");token=hashlib.sha256(nonce.encode()).hexdigest();now=int(self.clock())
  row=self.store.db.execute("SELECT expires_at,used_at FROM pairing_tokens WHERE token_hash=?",(token,)).fetchone()
  if not row or row[0]<now: raise ValueError("expired or unknown pairing token")
  if row[1] is not None: raise ValueError("pairing token already used")
  digest=hashlib.sha256(canonical_json(body).encode()).hexdigest()
  self.store.db.execute("UPDATE pairing_tokens SET used_at=? WHERE token_hash=?",(now,token))
  self.store.db.execute("INSERT INTO pairing_transcripts VALUES(?,?,?)",(digest,remote.install_id,now))
  self._approve_peer(remote)
  return remote
 def revoke(self,peer_id):
  self.store.db.execute("UPDATE peers SET state='revoked',updated_at=? WHERE peer_id=?",(int(self.clock()),peer_id))
 def _approve_peer(self,remote):
  row=self.store.db.execute("SELECT public_key,state FROM peers WHERE peer_id=?",(remote.install_id,)).fetchone()
  if row:
   existing=self.store.db.execute("SELECT public_key,key_algorithm,state FROM peers WHERE peer_id=?",(remote.install_id,)).fetchone()
   if existing and (bytes(existing[0])!=remote.public_key or existing[1]!=remote.algorithm): raise PermissionError("install identity algorithm/key replacement requires explicit rotation")
   if row[1] in ("revoked","blocked"): raise PermissionError("revoked peer requires explicit future re-approval flow")
  self.store.upsert_peer(remote.install_id,public_key=remote.public_key,key_algorithm=remote.algorithm,state="approved",capabilities={"protocol":1})
 def _validate_qr(self,qr,allow_self=False):
  body=qr.get("body",{});identity=self._identity(body.get("identity",{}));now=int(self.clock())
  if body.get("type")!="spirit-stones-pair-v1" or 1 not in body.get("protocolVersions",[]): raise ValueError("incompatible pairing payload")
  if body.get("expiresAt",0)<now or body.get("issuedAt",0)>now+30: raise ValueError("expired pairing payload")
  sig=qr.get("signature",{});signature=unb64(sig.get("value",""))
  if sig.get("algorithm")!=identity.algorithm or not verify(identity.public_key,canonical_json(body).encode(),signature,identity.algorithm): raise PermissionError("invalid pairing signature")
  return identity
 def _identity(self,value):
  install=value.get("installId","");public=unb64(value.get("publicKey",""));algorithm=value.get("algorithm")
  if algorithm not in (ED25519,ECDSA_P256_SHA256) or not install or len(install)>160 or (algorithm==ED25519 and len(public)!=32) or (algorithm==ECDSA_P256_SHA256 and (len(public)!=65 or public[:1]!=b"\x04")) or value.get("fingerprint")!=fingerprint(public,algorithm): raise ValueError("invalid install identity")
  return InstallIdentity(install,public,algorithm)

class ApprovedPeerVerifier:
 def __init__(self,store): self.store=store
 def __call__(self,peer_id,message,auth):
  row=self.store.db.execute("SELECT public_key,key_algorithm,state FROM peers WHERE peer_id=?",(peer_id,)).fetchone()
  if not row or row[2]!="approved" or row[1] not in (ED25519,ECDSA_P256_SHA256) or not auth or auth.get("type")!=row[1]: return False
  return verify(row[0],message,unb64(auth.get("value","")),row[1])

def auth_envelope(signer,message): return {"type":getattr(signer,"algorithm",ED25519),"value":b64(signer.sign(message))}
