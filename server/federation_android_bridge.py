"""Host-testable Android lifecycle contract; not wired to Android or game routes."""
import json,os,threading

LOCAL_ONLY="LOCAL_ONLY";HOST="HOST";JOIN="JOIN";MODES={LOCAL_ONLY,HOST,JOIN}

class AndroidKeystoreSigner:
 def __init__(self,callbacks,alias="spirit_stones_federation_ed25519_v1"):
  self.callbacks,self.alias=callbacks,alias
 @property
 def public_key(self):
  value=bytes(self.callbacks.keystore_public_key(self.alias))
  if len(value)!=32:raise ValueError("Android Keystore Ed25519 public key must be 32 bytes")
  return value
 def sign(self,message):
  value=bytes(self.callbacks.keystore_sign(self.alias,bytes(message)))
  if len(value)!=64:raise ValueError("Android Keystore Ed25519 signature must be 64 bytes")
  return value

def app_private_path(root,*parts):
 root=os.path.realpath(os.path.abspath(root));value=os.path.realpath(os.path.abspath(os.path.join(root,*parts)))
 if os.path.commonpath((root,value))!=root:raise ValueError("federation path escaped app-private root")
 return value

class AndroidFederationBridge:
 """Deterministic LOCAL_ONLY/HOST/JOIN wrapper around FederationCoordinator.

 callbacks is the Java boundary. coordinator remains isolated from ordinary
 game HTTP routes; all paths and lifecycle actions are supplied explicitly.
 """
 def __init__(self,coordinator,callbacks,app_private_root,peer_port=37891,wifi_only=True):
  if not 1<=int(peer_port)<=65535:raise ValueError("invalid peer port")
  self.coordinator,self.callbacks=coordinator,callbacks
  self.root=app_private_path(app_private_root);self.config_path=app_private_path(self.root,"federation","android_bridge.json")
  self.peer_port=int(peer_port);self.wifi_only=bool(wifi_only);self._lock=threading.RLock();self._generation=0
  self.mode=LOCAL_ONLY;self.host_address=None;self.join_peer=None
  os.makedirs(os.path.dirname(self.config_path),exist_ok=True)
  self._persist({"lastRequestedMode":LOCAL_ONLY})
  # Safe startup invariant: constructing/restarting the bridge never binds or connects.
  self.coordinator.set_mode("private_offline")
  self._notify("Federation offline",False)
 def _wifi(self):
  state=self.callbacks.network_state()
  if self.wifi_only and (not state.get("connected") or state.get("transport")!="WIFI"):raise PermissionError("federation requires connected Wi-Fi")
  return state
 def _persist(self,extra=None):
  prior={}
  if os.path.exists(self.config_path):
   with open(self.config_path,"r",encoding="utf-8") as handle:prior=json.load(handle)
  prior.update({"schemaVersion":1,"peerPort":self.peer_port,"wifiOnly":self.wifi_only})
  if extra:prior.update(extra)
  tmp=self.config_path+".tmp"
  with open(tmp,"w",encoding="utf-8") as handle:json.dump(prior,handle,sort_keys=True);handle.flush();os.fsync(handle.fileno())
  os.replace(tmp,self.config_path)
 def _notify(self,text,foreground):self.callbacks.update_notification({"mode":self.mode,"text":text,"foreground":bool(foreground),"generation":self._generation})
 def transition(self,target,join_peer=None):
  if target not in MODES:raise ValueError("invalid federation mode")
  with self._lock:
   self._generation+=1
   # Every transition first applies the synchronous kill switch.
   self.coordinator.set_mode("private_offline");self.coordinator.stop();self.callbacks.stop_foreground_service()
   self.mode=LOCAL_ONLY;self.host_address=None;self.join_peer=None
   if target==LOCAL_ONLY:
    self._persist({"lastRequestedMode":LOCAL_ONLY});self._notify("Federation offline",False);return self.status()
   network=self._wifi();self.coordinator.set_mode("connected")
   try:
    if target==HOST:
     self.mode=HOST;self.host_address=self.coordinator.start_host(network.get("bindAddress","0.0.0.0"),self.peer_port)
     self.callbacks.start_foreground_service({"mode":HOST,"peerPort":self.host_address[1]})
     text="Hosting on Wi-Fi"
    else:
     if not isinstance(join_peer,dict):raise ValueError("JOIN requires explicit peer")
     peer_id=str(join_peer.get("peerId", ""));row=self.coordinator.store.db.execute("SELECT state FROM peers WHERE peer_id=?",(peer_id,)).fetchone()
     if not row or row[0]!="approved":raise PermissionError("JOIN peer is not approved")
     self.mode=JOIN;self.join_peer={"peerId":peer_id,"host":str(join_peer["host"]),"port":int(join_peer.get("port",self.peer_port)),"fingerprint":str(join_peer["fingerprint"])}
     self.callbacks.start_foreground_service({"mode":JOIN,"peerId":peer_id})
     text="Joined approved peer on Wi-Fi"
    self._persist({"lastRequestedMode":target});self._notify(text,True);return self.status()
   except Exception:
    self.coordinator.set_mode("private_offline");self.coordinator.stop();self.callbacks.stop_foreground_service();self.mode=LOCAL_ONLY;self._notify("Federation offline",False);raise
 def sync_join(self):
  with self._lock:
   if self.mode!=JOIN or not self.join_peer:raise PermissionError("bridge is not in JOIN mode")
   self._wifi();generation=self._generation;peer=dict(self.join_peer)
  def operation():
   with self._lock:
    if generation!=self._generation or self.mode!=JOIN:raise RuntimeError("JOIN sync cancelled")
   return self.coordinator.sync((peer["host"],peer["port"]),peer["peerId"],peer["fingerprint"])
  return self.callbacks.run_serialized("federation.sync",operation)
 def create_pairing_qr(self,ttl=300):
  if self.mode==LOCAL_ONLY:raise PermissionError("pairing disabled in LOCAL_ONLY")
  return self.coordinator.create_pairing_qr(ttl)
 def approve_pairing_qr(self,qr):
  if self.mode==LOCAL_ONLY:raise PermissionError("pairing disabled in LOCAL_ONLY")
  return self.coordinator.approve_pairing_qr(qr)
 def finalize_pairing(self,transcript):return self.coordinator.finalize_pairing(transcript)
 def revoke(self,peer_id):return self.coordinator.revoke(peer_id)
 def kill_switch(self):return self.transition(LOCAL_ONLY)
 def status(self):return {"mode":self.mode,"generation":self._generation,"hostAddress":self.host_address,"joinPeer":self.join_peer,"wifiOnly":self.wifi_only,"peerPort":self.peer_port}
