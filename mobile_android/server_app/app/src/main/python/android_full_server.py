"""Android lifecycle adapter for the unmodified production server module."""

import importlib
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import sys
import threading
import time
import zipfile
import secrets
import unicodedata

_lock = threading.Lock()
_thread = None
_listener = None
_stop = None
_server = None
_server_source_sha256 = ""
_runtime_instance = None
_status = {"state": "stopped", "error": ""}
_state_root = None
_started_at = 0.0
_last_request = ""
_log_writer = None
_archive_lock = threading.RLock()
_fault_hook = None
_import_plans = {}
_operation_lock = threading.RLock()
_operation_owner = None
_operation_depth = 0
_operation_reason = ""
_operation_generation = 0
_operation_hook = None

# These modules are shipped inside the hash-verified payload rather than the
# Chaquopy application bundle.  Remove the whole dependency set when changing
# payload roots so an app upgrade cannot combine a new server.py with cached
# helpers from the previous APK.
_VERIFIED_PAYLOAD_MODULES = (
    "server", "brikeaz_campaign", "campaign_lands", "campaign_authoring",
    "campaign_balance_policy", "economy_policy", "noncombat_cards",
)

ARCHIVE_FORMAT = 2
STATE_SCHEMA = 1
MAX_ARCHIVE_FILES = 128
MAX_STATE_FILE = 8 * 1024 * 1024
MAX_STATE_TOTAL = 32 * 1024 * 1024
SPACE_RESERVE = 16 * 1024 * 1024
MANIFEST_NAME = "spirit_state_manifest.json"
JOURNAL_NAME = "restore_journal.json"
GENERATION_NAME = "state_generation.txt"
QUARANTINE_KEEP = 3
MANIFEST_KEYS = {"format", "stateSchema", "created", "appVersion", "serverBuild", "reason", "fileCount", "totalBytes", "stateGeneration", "files"}
MANIFEST_FILE_KEYS = {"path", "bytes", "sha256", "kind"}
PORTABLE_FORMAT = 1
PORTABLE_MAX_BYTES = MAX_STATE_TOTAL + 1024 * 1024
PORTABLE_MANIFEST = "portable_manifest.json"
PORTABLE_STATE = "validated_state.zip"
PORTABLE_KEYS = {"format", "created", "stateFormat", "stateSchema", "sourceAppVersion", "sourceBuild", "sourceProfile", "profileSet", "globalIdentity", "stateArchiveBytes", "stateArchiveSha256", "stateManifestSha256", "encryption", "warning"}
HELLGATE_FIXTURE_KIND = "build122-hellgate-phone-test"
HELLGATE_FIXTURE_SEED_VERSION = 1
HELLGATE_FIXTURE_LEVEL = 10
SYSTEM_FIXTURE_KIND = "build122-system-lab"
SYSTEM_FIXTURE_SEED_VERSION = 1
SYSTEM_FIXTURE_LEVEL = 25


def _serialized_archive_action(function):
    def wrapped(*args, **kwargs):
        try:
            with _runtime_operation(function.__name__,True):return function(*args, **kwargs)
        except Exception as error:return json.dumps({"ok":False,"error":f"{function.__name__} refused: {type(error).__name__}: {error}"})
    wrapped.__name__ = function.__name__
    return wrapped


def _required_result(value, operation):
    if isinstance(value, str):
        try: value = json.loads(value)
        except Exception as error: raise RuntimeError(f"{operation} returned malformed JSON") from error
    if not isinstance(value, dict): raise RuntimeError(f"{operation} returned an invalid result")
    if not value.get("ok"): raise RuntimeError(value.get("error") or f"{operation} failed")
    return value

class _runtime_operation:
    def __init__(self,reason,require_stopped,blocking=True,reject_nested=False):
        self.reason,self.require_stopped,self.blocking,self.reject_nested=reason,require_stopped,blocking,reject_nested
        self.generation=None
    def __enter__(self):
        global _operation_owner,_operation_depth,_operation_reason,_operation_generation
        current=threading.get_ident()
        if _operation_owner==current:
            if self.reject_nested:raise RuntimeError("runtime operation busy: "+_operation_reason)
            _operation_depth+=1;return self
        if not _operation_lock.acquire(blocking=self.blocking):raise RuntimeError("runtime operation busy: "+(_operation_reason or "state operation"))
        _operation_owner=current;_operation_depth=1;_operation_reason=self.reason;_operation_generation+=1;self.generation=_operation_generation
        try:
            if self.require_stopped and not _positive_stopped_ownership():raise RuntimeError("positive stopped ownership required before "+self.reason)
            if _operation_hook is not None:_operation_hook("after_proof",self.reason)
            return self
        except BaseException:
            _operation_owner=None;_operation_depth=0;_operation_reason="";_operation_lock.release();raise
    def __exit__(self,kind,value,trace):
        global _operation_owner,_operation_depth,_operation_reason
        _operation_depth-=1
        if _operation_depth==0:_operation_owner=None;_operation_reason="";_operation_lock.release()

def operation_status():return json.dumps({"busy":_operation_owner is not None,"reason":_operation_reason,"generation":_operation_generation})

_FEDERATION_SERIALIZED_SCOPES={
    "federation.author.profile.snapshot":("SOCIAL_STATE_LOCK",),
    "federation.author.ranking.snapshot":("PROGRESSION_LOCK","SOCIAL_STATE_LOCK"),
    "federation.author.friend.request":("SOCIAL_STATE_LOCK",),"federation.author.friend.accept":("SOCIAL_STATE_LOCK",),"federation.author.friend.deny":("SOCIAL_STATE_LOCK",),"federation.author.friend.remove":("SOCIAL_STATE_LOCK",),
    "federation.api.friend.request":("SOCIAL_STATE_LOCK",),"federation.api.friend.accept":("SOCIAL_STATE_LOCK",),"federation.api.friend.deny":("SOCIAL_STATE_LOCK",),"federation.api.friend.remove":("SOCIAL_STATE_LOCK",),
    "federation.api.friend_code.export":(),"federation.api.friend_code.ingest":(),"federation.api.friend_code.request":("SOCIAL_STATE_LOCK",),
    "federation.author.battle.defense":("PROGRESSION_LOCK",),"federation.author.battle.challenge":("PROGRESSION_LOCK",),
    "federation.author.battle.result":("PROGRESSION_LOCK",),"federation.author.battle.result_ack":("PROGRESSION_LOCK",),
    "federation.api.mail.send":("SOCIAL_STATE_LOCK",),"federation.api.mail.revoke":("SOCIAL_STATE_LOCK",),"federation.api.mail.read":("SOCIAL_STATE_LOCK",),"federation.api.mail.read_all":("SOCIAL_STATE_LOCK",),
    "federation.api.trade.discovery.publish":("SOCIAL_STATE_LOCK",),
    "federation.shared.guild.create":("GUILD_STATE_LOCK",),"federation.shared.guild.member.join":("GUILD_STATE_LOCK",),"federation.shared.guild.member.leave":("GUILD_STATE_LOCK",),
    "federation.shared.guild_battle.open":("GUILD_STATE_LOCK",),"federation.shared.guild_battle.contribution":("GUILD_STATE_LOCK",),"federation.shared.guild_battle.close":("GUILD_STATE_LOCK",),
    "federation.shared.encounter.open":("GUILD_STATE_LOCK",),"federation.shared.encounter.contribution":("GUILD_STATE_LOCK",),"federation.shared.encounter.close":("GUILD_STATE_LOCK",),
    "federation.route.world_boss.prepare":("GUILD_STATE_LOCK",),
    "federation.route.world_boss.contribute":("GUILD_STATE_LOCK",),
    "federation.route.raid.prepare":("GUILD_STATE_LOCK",),
    "federation.route.raid.contribute":("GUILD_STATE_LOCK",),
    "federation.route.hellgate.prepare":("GUILD_STATE_LOCK",),
    "federation.route.hellgate.contribute":("GUILD_STATE_LOCK",),
    "federation.route.guild_battle.prepare":("GUILD_STATE_LOCK",),
    "federation.route.guild_battle.contribute":("GUILD_STATE_LOCK",),
    "federation.inbound.negotiate":(),"federation.inbound.heartbeat":(),"federation.inbound.pull":(),"federation.inbound.ack":(),
    # A pushed batch may contain Friends, Battle rewards, and future guild events.
    "federation.inbound.push":("PROGRESSION_LOCK","SOCIAL_STATE_LOCK","GUILD_STATE_LOCK"),
    "federation.outgoing.sync":("PROGRESSION_LOCK","SOCIAL_STATE_LOCK","GUILD_STATE_LOCK"),
}

def federation_serialized(operation_name,callback):
    """Trusted Chaquopy bridge: serialize fixed federation reducers with game writers."""
    if operation_name not in _FEDERATION_SERIALIZED_SCOPES:raise ValueError("unapproved federation operation")
    if not callable(callback):raise TypeError("federation callback must be callable")
    with _runtime_operation(operation_name,False,blocking=False,reject_nested=True):
        runtime=_server
        if runtime is None:raise RuntimeError("production server state owner is unavailable")
        locks=[]
        try:
            for lock_name in _FEDERATION_SERIALIZED_SCOPES[operation_name]:
                lock=getattr(runtime,lock_name,None)
                if lock is None or not hasattr(lock,"acquire"):raise RuntimeError("production writer lock unavailable: "+lock_name)
                if not lock.acquire(timeout=5):raise RuntimeError("production writer lock busy: "+lock_name)
                locks.append(lock)
            _assert_operation_ownership()
            return callback()
        finally:
            for lock in reversed(locks):lock.release()

def _operation_phase(phase):
    if _operation_hook is not None:_operation_hook(phase,_operation_reason)

def _assert_operation_ownership(generation=None,recheck_stopped=False):
    if _operation_owner!=threading.get_ident():raise RuntimeError("runtime operation ownership lost")
    if generation is not None and generation!=_operation_generation:raise RuntimeError("runtime operation generation changed")
    if recheck_stopped and _operation_reason!="start" and not _positive_stopped_ownership():raise RuntimeError("positive stopped ownership lost before apply")

def _positive_stopped_ownership():
    if _status.get("state")!="stopped" or (_thread is not None and _thread.is_alive()) or _listener is not None:return False
    try:
        from java import jclass
        if not bool(jclass('com.spiritstones.offline.server.TlsTerminator').isStopped()):return False
        if not bool(jclass('com.spiritstones.offline.server.ServerService').isStopComplete()):return False
    except ImportError:pass
    return True

def stopped_ownership():return json.dumps({"ok":True,"stopped":_positive_stopped_ownership()})

def _scavenge_portable(root,max_age=24*3600,max_count=16):
    root=Path(root);now=time.time();candidates=[]
    for directory,patterns in ((root,("portable_state_*.zip","portable_merged_*.zip")),(root/"exports",("*.tmp","portable_state_*.zip")),(root/"import_validation",("state_*.zip",))):
        if not directory.exists():continue
        for pattern in patterns:candidates.extend(p for p in directory.glob(pattern) if p.is_file())
    candidates=sorted(set(candidates),key=lambda p:p.stat().st_mtime,reverse=True)
    for index,path in enumerate(candidates):
        if index>=max_count or now-path.stat().st_mtime>max_age:path.unlink(missing_ok=True)


_SECRET_PATTERNS = (
    re.compile(r"(?i)(authorization|token|password|passwd|secret|loginKey|capability)\s*[:=]\s*([^\s&,;]+)"),
    re.compile(r"-----BEGIN [^-]+ PRIVATE KEY-----.*?-----END [^-]+ PRIVATE KEY-----", re.S),
)


def _redact(text):
    value = str(text)
    for pattern in _SECRET_PATTERNS:
        value = pattern.sub(lambda match: (match.group(1) + "=[REDACTED]") if match.lastindex and match.lastindex > 1 else "[REDACTED PRIVATE KEY]", value)
    return value


class _RotatingLog:
    def __init__(self, directory, original, limit=512 * 1024, keep=3):
        self.directory = Path(directory); self.directory.mkdir(parents=True, exist_ok=True)
        self.path = self.directory / "server.log"; self.original = original
        self.limit = limit; self.keep = keep; self.lock = threading.Lock()

    def write(self, text):
        global _last_request
        if not text: return 0
        original_length = len(text)
        text = _redact(text)
        try: self.original.write(text); self.original.flush()
        except Exception: pass
        with self.lock:
            if self.path.exists() and self.path.stat().st_size + len(text.encode("utf-8", "replace")) > self.limit:
                oldest = self.path.with_suffix(f".log.{self.keep}")
                if oldest.exists(): oldest.unlink()
                for number in range(self.keep - 1, 0, -1):
                    source = self.path.with_suffix(f".log.{number}")
                    if source.exists(): source.replace(self.path.with_suffix(f".log.{number + 1}"))
                self.path.replace(self.path.with_suffix(".log.1"))
            with self.path.open("a", encoding="utf-8") as stream: stream.write(text)
        for line in text.splitlines():
            if line.startswith("OK "):
                _last_request = line[3:].split("?", 1)[0][:160]
            elif "REQUEST_ERROR" in line:
                _status["error"] = _redact(line[-300:])
        return original_length

    def flush(self):
        try: self.original.flush()
        except Exception: pass


def _is_reparse(info):
    return bool(getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


def _regular_lstat(path):
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or _is_reparse(info):
        raise ValueError(f"non-regular state path refused: {path}")
    return info


def _state_files():
    if not _state_root: return []
    root = Path(_state_root)
    rows = []
    for name in ("app_version.txt", "control_state.json", "progression_state.json", "social_state.json", "guild_state.json"):
        path = root / name
        if os.path.lexists(path): _regular_lstat(path); rows.append(path)
    profiles = root / "profiles"
    if os.path.lexists(profiles):
        info = os.lstat(profiles)
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or _is_reparse(info):
            raise ValueError("profiles must be a real directory")
        with os.scandir(profiles) as entries:
            for entry in entries:
                path = profiles / entry.name
                if entry.name.endswith(".json.bak") and _safe_state_name("profiles/" + entry.name[:-4]):
                    _regular_lstat(path)
                    continue
                if not entry.name.endswith(".json") or not _safe_state_name("profiles/" + entry.name):
                    raise ValueError(f"unsupported profiles entry: {entry.name}")
                _regular_lstat(path); rows.append(path)
    return sorted(rows, key=lambda p: p.relative_to(root).as_posix())


def _snapshot_file(path, limit=MAX_STATE_FILE):
    before = _regular_lstat(path)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or opened.st_dev != before.st_dev or opened.st_ino != before.st_ino:
            raise ValueError(f"state file changed before open: {path}")
        chunks=[]; total=0
        while True:
            block=os.read(descriptor, min(64*1024, limit+1-total))
            if not block: break
            chunks.append(block);total+=len(block)
            if total>limit: raise ValueError(f"state file too large: {path}")
        after=os.fstat(descriptor)
        if (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns)!=(opened.st_dev,opened.st_ino,opened.st_size,opened.st_mtime_ns):
            raise ValueError(f"state file changed during snapshot: {path}")
        data=b"".join(chunks)
        if len(data)!=after.st_size: raise ValueError(f"state file size changed during snapshot: {path}")
        return data
    finally:
        os.close(descriptor)


def _fsync_dir(path):
    if os.name == "nt": return
    descriptor=os.open(path,os.O_RDONLY|getattr(os,"O_DIRECTORY",0))
    try: os.fsync(descriptor)
    finally: os.close(descriptor)


def _fsync_regular(path):
    _regular_lstat(path);descriptor=os.open(path,(os.O_RDWR if os.name=="nt" else os.O_RDONLY)|getattr(os,"O_BINARY",0)|getattr(os,"O_NOFOLLOW",0))
    try:os.fsync(descriptor)
    finally:os.close(descriptor)


def _write_new_file(path, data):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    flags=os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_BINARY",0)|getattr(os,"O_NOFOLLOW",0)
    descriptor=os.open(path,flags,0o600)
    try:
        view=memoryview(data)
        while view:
            count=os.write(descriptor,view);view=view[count:]
        os.fsync(descriptor)
    finally: os.close(descriptor)


def _atomic_json(path, value):
    path=Path(path);temporary=path.with_name(path.name+"."+secrets.token_hex(12)+".tmp")
    data=json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode("utf-8")
    _write_new_file(temporary,data);os.replace(temporary,path);_fsync_dir(path.parent)


def _generation(root):
    path=Path(root)/GENERATION_NAME
    if not path.exists(): return 0
    data=_snapshot_file(path,64).decode("ascii").strip()
    value=int(data)
    if value<0: raise ValueError("invalid state generation")
    return value


def _write_generation(root,value):
    path=Path(root)/GENERATION_NAME;temporary=path.with_name(path.name+"."+secrets.token_hex(12)+".tmp")
    _write_new_file(temporary,(str(int(value))+"\n").encode("ascii"));os.replace(temporary,path);_fsync_dir(path.parent)


def _sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(64 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _safe_state_name(name):
    value = str(name)
    if unicodedata.normalize("NFC",value)!=value: return False
    if not value or "\\" in value or value.startswith("/") or value.endswith("/"):
        return False
    parts = value.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return False
    if len(parts) == 1:
        return value in {"app_version.txt", "control_state.json", "progression_state.json", "social_state.json", "guild_state.json"}
    return len(parts) == 2 and parts[0] == "profiles" and parts[1].endswith(".json") and len(parts[1]) <= 96


def _json_contract(name, value):
    if not isinstance(value, dict):
        raise ValueError(f"{name}: JSON root must be an object")
    if name == "progression_state.json":
        allowed={"account","clientState","board","collection","economy","emblems","equipment","fusion","inventory","mail","missions","modes","obstacles","parties","popups","quest","requestLedger","requestLedgerHighWater","stats","tutorial"}
        if set(value)-allowed: raise ValueError("progression_state.json: unknown top-level keys")
        account = value.get("account")
        if not isinstance(account, dict):
            raise ValueError("progression_state.json: account object missing")
        for key in ("level", "exp", "gold", "gem", "stamina", "maxStamina", "reqseq"):
            item = account.get(key)
            if not isinstance(item, int) or isinstance(item, bool) or item < 0:
                raise ValueError(f"progression_state.json: invalid account.{key}")
        if account.get("gold")!=account.get("money",account.get("gold")) or account.get("gem")!=account.get("cash",account.get("gem")):
            raise ValueError("progression_state.json: currency aliases disagree")
        client_state=value.get("clientState",{})
        if not isinstance(client_state,dict) or set(client_state)-{"campaignResetToken"}:raise ValueError("progression_state.json: client state invalid")
        reset_token=client_state.get("campaignResetToken","")
        if not isinstance(reset_token,str) or len(reset_token)>128:raise ValueError("progression_state.json: campaign reset token invalid")
        inventory=value.get("inventory");parties=value.get("parties");ledger=value.get("requestLedger");high=value.get("requestLedgerHighWater")
        if not isinstance(inventory,dict) or not isinstance(inventory.get("cards"),list) or not isinstance(inventory.get("items"),list): raise ValueError("progression_state.json: inventory invalid")
        if not isinstance(parties,dict) or not isinstance(ledger,list) or not isinstance(high,int) or high<0: raise ValueError("progression_state.json: parties or request ledger invalid")
        card_keys=set();card_seqs=set()
        for card in inventory["cards"]:
            if not isinstance(card,dict): raise ValueError("progression_state.json: card row invalid")
            key=card.get("key") or card.get("cardKey");seq=card.get("seq")
            if not isinstance(key,str) or not key or len(key)>160 or not isinstance(seq,int) or seq<=0: raise ValueError("progression_state.json: card identity invalid")
            if key in card_keys or seq in card_seqs: raise ValueError("progression_state.json: duplicate card identity")
            card_keys.add(key);card_seqs.add(seq)
        item_keys=set()
        for item in inventory["items"]:
            if not isinstance(item,dict): raise ValueError("progression_state.json: item row invalid")
            key=item.get("key") or item.get("itemKey")
            if not isinstance(key,str) or not key or key in item_keys: raise ValueError("progression_state.json: duplicate/invalid item identity")
            item_keys.add(key)
        def card_ref(row):
            if row in (None,"",0): return
            if isinstance(row,int) and row in card_seqs:return
            if isinstance(row,str) and row in card_keys:return
            if isinstance(row,str) and re.fullmatch(r"offline-card-[1-8]",row):return
            raise ValueError("progression_state.json: party/equipment references missing card")
        for party_value in parties.values():
            if isinstance(party_value,list):
                for ref in party_value: card_ref(ref)
        last_set=value.get("equipment",{}).get("lastSetItem",{})
        if isinstance(last_set,dict) and last_set.get("cardKey") and not last_set.get("unset"): card_ref(last_set["cardKey"])
        seen_req=set();max_req=0
        for row in ledger:
            if not isinstance(row,dict): raise ValueError("progression_state.json: request ledger row invalid")
            req=row.get("reqseq");request_hash=row.get("requestHash")
            if not isinstance(req,int) or req<0 or not isinstance(request_hash,str) or len(request_hash)!=64 or any(c not in "0123456789abcdef" for c in request_hash.lower()): raise ValueError("progression_state.json: request ledger identity invalid")
            if req in seen_req: raise ValueError("progression_state.json: duplicate request ledger sequence")
            seen_req.add(req);max_req=max(max_req,req)
        if high<max_req or account["reqseq"]<high: raise ValueError("progression_state.json: request ledger high-water mismatch")
    elif name == "social_state.json":
        required={"accountKeyIndex","frCodeIndex","friends","incoming","loginKeyIndex","outgoing","profiles"}
        optional={"tombstones","revokedLoginKeyHashes","withdrawnAccountKeyHashes"}
        present=set(value)
        if not required<=present or present-required-optional or not all(isinstance(value[k],dict) for k in present): raise ValueError("social_state.json: schema invalid")
        profiles=value["profiles"]
        for pid,row in profiles.items():
            if not isinstance(pid,str) or not isinstance(row,dict) or row.get("profileId")!=pid: raise ValueError("social_state.json: profile identity mismatch")
        for relation in ("friends","incoming","outgoing"):
            for pid,peers in value[relation].items():
                if pid not in profiles or not isinstance(peers,list) or len(peers)!=len(set(peers)) or any(peer not in profiles or peer==pid for peer in peers): raise ValueError(f"social_state.json: invalid {relation}")
        for pid,peers in value["friends"].items():
            if any(pid not in value["friends"].get(peer,[]) for peer in peers): raise ValueError("social_state.json: asymmetric friendship")
        for index,field in (("frCodeIndex","frCode"),("loginKeyIndex","loginKey")):
            for key,pid in value[index].items():
                if pid not in profiles or profiles[pid].get(field)!=key: raise ValueError(f"social_state.json: stale {index}")
    elif name == "guild_state.json":
        allowed={"guilds","memberships","nextGuildKey","pendingRequests","pendingTransactions","version"}
        if set(value)!=allowed or not isinstance(value["guilds"],dict) or not isinstance(value["memberships"],dict): raise ValueError("guild_state.json: schema invalid")
        if not isinstance(value["version"],int) or value["version"]<1 or not isinstance(value["nextGuildKey"],int): raise ValueError("guild_state.json: metadata invalid")
        for pid,gid in value["memberships"].items():
            if str(gid) not in value["guilds"]: raise ValueError("guild_state.json: membership references missing guild")
            members=value["guilds"][str(gid)].get("members",{})
            if isinstance(members,dict) and pid not in members: raise ValueError("guild_state.json: guild/member index mismatch")
    elif name.startswith("profiles/"):
        allowed={"account","clientState","economy","emblems","inventory","mail","parties","popups","quest","tutorial","board","collection","equipment","fusion","missions","modes","obstacles","requestLedger","requestLedgerHighWater","stats"}
        if set(value)-allowed or not isinstance(value.get("account"),dict):raise ValueError(f"{name}: profile schema invalid")
        account=value["account"]
        for key in ("level","exp","gold","gem","stamina","maxStamina"):
            if not isinstance(account.get(key),int) or isinstance(account.get(key),bool) or account[key]<0:raise ValueError(f"{name}: invalid account.{key}")
        if account.get("gold")!=account.get("money",account["gold"]) or account.get("gem")!=account.get("cash",account["gem"]):raise ValueError(f"{name}: currency aliases disagree")
        client_state=value.get("clientState",{})
        if not isinstance(client_state,dict) or set(client_state)-{"campaignResetToken"}:raise ValueError(f"{name}: client state invalid")
        reset_token=client_state.get("campaignResetToken","")
        if not isinstance(reset_token,str) or len(reset_token)>128:raise ValueError(f"{name}: campaign reset token invalid")
        inventory=value.get("inventory");parties=value.get("parties")
        if not isinstance(inventory,dict) or not isinstance(inventory.get("cards"),list) or not isinstance(inventory.get("items"),list) or not isinstance(parties,dict):raise ValueError(f"{name}: inventory/parties invalid")
        keys=set();seqs=set()
        for card in inventory["cards"]:
            if not isinstance(card,dict):raise ValueError(f"{name}: card invalid")
            key=card.get("key") or card.get("cardKey");seq=card.get("seq")
            if not isinstance(key,str) or not key or not isinstance(seq,int) or seq<=0 or key in keys or seq in seqs:raise ValueError(f"{name}: card identity invalid")
            keys.add(key);seqs.add(seq)
        for party in parties.values():
            if not isinstance(party,list):raise ValueError(f"{name}: party invalid")
            for ref in party:
                if ref in (None,"",0) or ref in keys or (isinstance(ref,int) and ref in seqs) or (isinstance(ref,str) and re.fullmatch(r"offline-card-[1-8]",ref)):continue
                raise ValueError(f"{name}: party references missing card")


def _cross_file_contract(payloads):
    decoded={name:json.loads(data.decode("utf-8")) for name,data in payloads.items() if name.endswith(".json")}
    progression=decoded.get("progression_state.json");social=decoded.get("social_state.json");guild=decoded.get("guild_state.json")
    if progression is None: raise ValueError("progression_state.json missing")
    account=progression["account"]
    if social is not None:
        profiles=social["profiles"]
        matches=[row for row in profiles.values() if row.get("frCode")==account.get("frCode") or row.get("loginKey")==account.get("key")]
        if len(matches)!=1: raise ValueError("progression/social primary profile identity ambiguous")
    if guild is not None and social is not None:
        if any(pid not in social["profiles"] for pid in guild["memberships"]): raise ValueError("guild membership references unknown social profile")


def _space_preflight(root, needed, operation):
    free = shutil.disk_usage(root).free
    required = int(needed) + SPACE_RESERVE
    if free < required:
        raise OSError(f"{operation} needs {required} bytes free; only {free} available")


def _archive_rows(root, paths):
    rows = []
    total = 0
    for path in paths:
        relative = path.relative_to(root).as_posix()
        if not _safe_state_name(relative):
            raise ValueError(f"unsupported state path: {relative}")
        data=_snapshot_file(path)
        size = len(data)
        if size > MAX_STATE_FILE:
            raise ValueError(f"state file too large: {relative}")
        total += size
        if total > MAX_STATE_TOTAL:
            raise ValueError("state total exceeds archive limit")
        if relative.endswith(".json"):
            _json_contract(relative, json.loads(data.decode("utf-8")))
        elif relative == "app_version.txt" and (size == 0 or size > 256):
            raise ValueError("invalid app version metadata")
        rows.append({"path": relative, "bytes": size, "sha256": hashlib.sha256(data).hexdigest(), "kind": "json" if relative.endswith(".json") else "text", "_data": data})
    if not rows or len(rows) > MAX_ARCHIVE_FILES:
        raise ValueError("invalid state file count")
    if not any(row["path"] == "progression_state.json" for row in rows):
        raise ValueError("progression_state.json missing")
    return rows, total


def _progression_loss_evidence(root, paths=None):
    """Return durable evidence that a missing progression file is data loss.

    This is deliberately independent of archive validation: an incomplete or
    corrupt remnant is still evidence that this is not a first run.  Fresh is
    therefore the single all-empty state, rather than a growing list of
    special cases which may accidentally overlook a new recovery artifact.
    """
    root=Path(root);paths=list(_state_files() if paths is None else paths);evidence=[]
    generation=root/GENERATION_NAME
    if os.path.lexists(generation):
        _regular_lstat(generation)
        raw=_snapshot_file(generation,64).decode("ascii","strict").strip()
        try:value=int(raw or "0")
        except ValueError: evidence.append("state-generation-invalid")
        else:
            if value<0:evidence.append("state-generation-invalid")
            elif value>0:evidence.append("state-generation-nonzero")
    names={p.relative_to(root).as_posix() for p in paths}
    if "app_version.txt" in names:evidence.append("app-version")
    for name in ("control_state.json","social_state.json","guild_state.json"):
        if name in names:evidence.append("metadata:"+name)
    profiles=sorted(name for name in names if name.startswith("profiles/"))
    if profiles:evidence.extend("prior-identity:"+name for name in profiles)
    if os.path.lexists(root/JOURNAL_NAME):evidence.append("restore-journal")
    backups=root/"backups"
    if backups.exists() and any(backups.glob("state_*.zip")):evidence.append("backup")
    quarantine=root/"quarantine"
    if quarantine.exists() and any(quarantine.iterdir()):evidence.append("quarantine")
    # Interrupted staging and atomic-write files must not turn an established
    # profile into a blank account merely because the canonical file vanished.
    for child in root.iterdir():
        if child.name.startswith("restore_staging_"):
            evidence.append("restore-staging:"+child.name)
        elif child.name.endswith(".tmp") and child.name.startswith((
                "progression_state.json.","social_state.json.","guild_state.json.",
                "control_state.json.","app_version.txt.",JOURNAL_NAME+".")):
            evidence.append("state-temp:"+child.name)
    return sorted(set(evidence))


def validate_current_state():
    try:
        if not _state_root: raise RuntimeError("state unavailable")
        root = Path(_state_root); paths = _state_files()
        if not (root / "progression_state.json").exists():
            evidence=_progression_loss_evidence(root,paths)
            if evidence:
                raise ValueError("progression missing from established or ambiguous state: "+", ".join(evidence))
            return {"ok": True, "fresh": True, "files": len(paths), "bytes": sum(len(_snapshot_file(p)) for p in paths)}
        rows, total = _archive_rows(root, paths)
        _cross_file_contract({row["path"]:row["_data"] for row in rows})
        return {"ok": True, "fresh": False, "files": len(rows), "bytes": total}
    except Exception as error:
        return {"ok": False, "error": f"{type(error).__name__}: {error}"}


def _reset_server_control_cache():
    for name, value in (
            ("CONTROL_STATE_CACHE", None),
            ("CONTROL_STATE_MTIME_NS", None),
            ("CONTROL_STATE_FINGERPRINT", None),
            ("CONTROL_STATE_LAST_ERROR", "")):
        if hasattr(_server, name):
            setattr(_server, name, value)


def _hellgate_fixture_control():
    return {
        "account": {
            "profile": "hellgate_fixture",
            "level": HELLGATE_FIXTURE_LEVEL,
        },
        "fixture": {
            "kind": HELLGATE_FIXTURE_KIND,
            "seedVersion": HELLGATE_FIXTURE_SEED_VERSION,
            "freshStateOnly": True,
        },
    }


def _require_existing_hellgate_fixture_state(root):
    control_path = root / "control_state.json"
    progress_path = root / "progression_state.json"
    try:
        control = json.loads(_snapshot_file(control_path).decode("utf-8"))
        progress = json.loads(_snapshot_file(progress_path).decode("utf-8"))
    except Exception as error:
        raise RuntimeError(
            "hellgate fixture refused existing state without a readable marker"
        ) from error
    marker = control.get("fixture", {}) if isinstance(control, dict) else {}
    account = progress.get("account", {}) if isinstance(progress, dict) else {}
    if (
            marker.get("kind") != HELLGATE_FIXTURE_KIND
            or marker.get("seedVersion") != HELLGATE_FIXTURE_SEED_VERSION
            or marker.get("freshStateOnly") is not True
            or account.get("profileMode") != "hellgate_fixture"):
        raise RuntimeError(
            "hellgate fixture refused existing unmarked state"
        )
    level = account.get("level")
    max_hell = account.get("maxHellGauge")
    if (
            not isinstance(level, int) or isinstance(level, bool)
            or level < HELLGATE_FIXTURE_LEVEL
            or not isinstance(max_hell, int) or isinstance(max_hell, bool)
            or max_hell < 1):
        raise RuntimeError(
            "hellgate fixture marker does not match a valid level-10 state"
        )
    return {
        "enabled": True,
        "seeded": False,
        "level": level,
        "maxHellGauge": max_hell,
    }


def _prepare_hellgate_fixture_state(validation, enabled=False):
    """Seed the side-by-side phone-test fixture without adopting old state."""
    if type(enabled) is not bool:
        raise ValueError("hellgate fixture flag must be a boolean")
    if not enabled:
        return {"enabled": False, "seeded": False}
    if not _state_root or not isinstance(validation, dict) or not validation.get("ok"):
        raise RuntimeError("hellgate fixture requires validated state ownership")
    root = Path(_state_root)
    if not validation.get("fresh"):
        return _require_existing_hellgate_fixture_state(root)
    if validation.get("files") != 0 or _state_files():
        raise RuntimeError(
            "hellgate fixture requires a completely empty state root"
        )

    progress = _server.default_progress_state()
    account = progress.setdefault("account", {})
    account.update({
        "profileMode": "hellgate_fixture",
        "level": HELLGATE_FIXTURE_LEVEL,
        "exp": 0,
        "nextExp": _server.player_next_exp(HELLGATE_FIXTURE_LEVEL),
    })
    progress = _server.normalize_progress_state(progress)
    account = progress["account"]
    max_stamina = _server.player_max_stamina(HELLGATE_FIXTURE_LEVEL)
    max_battle = _server.player_max_battle_gauge(HELLGATE_FIXTURE_LEVEL)
    max_hell = _server.player_max_hell_gauge(HELLGATE_FIXTURE_LEVEL)
    account.update({
        "profileMode": "hellgate_fixture",
        "level": HELLGATE_FIXTURE_LEVEL,
        "exp": 0,
        "nextExp": _server.player_next_exp(HELLGATE_FIXTURE_LEVEL),
        "maxStamina": max_stamina,
        "stamina": max_stamina,
        "maxBattleGauge": max_battle,
        "battleGauge": max_battle,
        "maxHellGauge": max_hell,
        "hellGauge": max_hell,
    })

    # The marker is committed last. An interrupted partial seed is therefore
    # unmarked and will be refused on the next launch instead of being adopted.
    _server.save_progress_state_unlocked(progress)
    _server.save_social_state_unlocked(_server.default_social_state())
    _server.save_guild_state_unlocked(_server.default_guild_state())
    provisioned = validate_current_state()
    if not provisioned.get("ok") or provisioned.get("fresh"):
        raise RuntimeError(
            "hellgate fixture state validation failed: "
            + provisioned.get("error", "canonical state missing")
        )
    _atomic_json(root / "control_state.json", _hellgate_fixture_control())
    _reset_server_control_cache()
    final = validate_current_state()
    if not final.get("ok") or final.get("fresh"):
        raise RuntimeError(
            "hellgate fixture marker validation failed: "
            + final.get("error", "fixture state missing")
        )
    return {
        "enabled": True,
        "seeded": True,
        "level": account["level"],
        "maxHellGauge": account["maxHellGauge"],
    }


def _system_fixture_control():
    return {
        "account": {
            "profile": "system_fixture",
            "level": SYSTEM_FIXTURE_LEVEL,
        },
        "fixture": {
            "kind": SYSTEM_FIXTURE_KIND,
            "seedVersion": SYSTEM_FIXTURE_SEED_VERSION,
            "freshStateOnly": True,
        },
    }


def _require_existing_system_fixture_state(root):
    control_path = root / "control_state.json"
    progress_path = root / "progression_state.json"
    try:
        control = json.loads(_snapshot_file(control_path).decode("utf-8"))
        progress = json.loads(_snapshot_file(progress_path).decode("utf-8"))
    except Exception as error:
        raise RuntimeError(
            "system fixture refused existing state without a readable marker"
        ) from error
    marker = control.get("fixture", {}) if isinstance(control, dict) else {}
    account = progress.get("account", {}) if isinstance(progress, dict) else {}
    if (
            marker.get("kind") != SYSTEM_FIXTURE_KIND
            or marker.get("seedVersion") != SYSTEM_FIXTURE_SEED_VERSION
            or marker.get("freshStateOnly") is not True
            or account.get("profileMode") != "system_fixture"):
        raise RuntimeError("system fixture refused existing unmarked state")
    level = account.get("level")
    inventory = progress.get("inventory", {})
    cards = inventory.get("cards") if isinstance(inventory, dict) else None
    items = inventory.get("items") if isinstance(inventory, dict) else None
    if (
            not isinstance(level, int) or isinstance(level, bool)
            or level < SYSTEM_FIXTURE_LEVEL
            or not isinstance(cards, list)
            or not isinstance(items, list)
            or any(not isinstance(card, dict) for card in cards)
            or any(not isinstance(item, dict) for item in items)):
        raise RuntimeError(
            "system fixture marker does not match a valid system-lab state"
        )
    return {
        "enabled": True,
        "seeded": False,
        "level": level,
        "cards": len(cards),
        "items": len(items),
    }


def _prepare_system_fixture_state(validation, enabled=False):
    """Seed an isolated system lab, but never adopt pre-existing app state."""
    if type(enabled) is not bool:
        raise ValueError("system fixture flag must be a boolean")
    if not enabled:
        return {"enabled": False, "seeded": False}
    if not _state_root or not isinstance(validation, dict) or not validation.get("ok"):
        raise RuntimeError("system fixture requires validated state ownership")
    root = Path(_state_root)
    if not validation.get("fresh"):
        return _require_existing_system_fixture_state(root)
    if validation.get("files") != 0 or _state_files():
        raise RuntimeError("system fixture requires a completely empty state root")

    progress = _server.default_progress_state()
    account = progress.setdefault("account", {})
    account.update({
        "profileMode": "system_fixture",
        "level": SYSTEM_FIXTURE_LEVEL,
        "exp": 0,
        "nextExp": _server.player_next_exp(SYSTEM_FIXTURE_LEVEL),
    })
    progress = _server.normalize_progress_state(progress)
    account = progress["account"]
    max_stamina = _server.player_max_stamina(SYSTEM_FIXTURE_LEVEL)
    max_battle = _server.player_max_battle_gauge(SYSTEM_FIXTURE_LEVEL)
    max_hell = _server.player_max_hell_gauge(SYSTEM_FIXTURE_LEVEL)
    account.update({
        "profileMode": "system_fixture",
        "level": SYSTEM_FIXTURE_LEVEL,
        "exp": 0,
        "nextExp": _server.player_next_exp(SYSTEM_FIXTURE_LEVEL),
        "gold": 1_000_000,
        "money": 1_000_000,
        "gem": 10_000,
        "cash": 10_000,
        "heart": 200,
        "devilTicket": 100,
        "goldTicket": 100,
        "platinumTicket": 100,
        "itemTicket": 100,
        "battleWine": 100,
        "wine": 100,
        "hellWine": 100,
        "staminaPotion": 100,
        "maxStamina": max_stamina,
        "stamina": max_stamina,
        "maxBattleGauge": max_battle,
        "battleGauge": max_battle,
        "maxHellGauge": max_hell,
        "hellGauge": max_hell,
        "mixStone": {
            color: 100 for color in _server.STAR_STONE_COLORS
        },
    })
    progress.setdefault("quest", {}).setdefault(
        "devilCastleTickets", {})["paid"] = account["devilTicket"]
    attendance = progress.setdefault("modes", {}).setdefault("attendance", {})
    attendance["ticket"] = 100

    inventory = progress.setdefault("inventory", {})
    cards = inventory.setdefault("cards", [])
    cards.extend((
        _server.make_owned_card(
            1001, 572, key_prefix="system-fixture-enhance-target", level=1),
        _server.make_owned_card(
            1002, 377, key_prefix="system-fixture-enhance-material", level=1),
    ))
    recipe = next(
        row for row in _server.fusion_recipe_rows()
        if row["key"] < 900_000 and row["c1"] and row["c2"]
        and _server.NONCOMBAT_POLICY.basic_evolve_ingredient_eligible(
            row["c1"], row["c2"])
        and _server.NONCOMBAT_POLICY.basic_evolve_ingredient_eligible(
            row["c2"], row["c1"])
    )
    cards.extend((
        _server.make_owned_card(
            1003, recipe["c1"], key_prefix="system-fixture-evolve", level=1),
        _server.make_owned_card(
            1004, recipe["c2"], key_prefix="system-fixture-evolve", level=1),
        _server.make_owned_card(
            1005, 351, key_prefix="system-fixture-transform", level=10),
        _server.make_owned_card(
            1006, 351, key_prefix="system-fixture-transform", level=10),
    ))
    inventory["nextCardSeq"] = max(
        int(inventory.get("nextCardSeq", 1) or 1), 1007)
    equipment_ids = _server.summon_equipment_pool_ids(1, 1)
    if not equipment_ids:
        raise RuntimeError("system fixture found no supported equipment item")
    inventory.setdefault("items", []).append(
        _server.make_fused_item(
            progress, equipment_ids[0], key_prefix="system-fixture-item"))

    # The marker is committed last. A partial seed is unmarked and therefore
    # refused on the next launch rather than silently becoming fixture-owned.
    _server.save_progress_state_unlocked(progress)
    _server.save_social_state_unlocked(_server.default_social_state())
    _server.save_guild_state_unlocked(_server.default_guild_state())
    provisioned = validate_current_state()
    if not provisioned.get("ok") or provisioned.get("fresh"):
        raise RuntimeError(
            "system fixture state validation failed: "
            + provisioned.get("error", "canonical state missing")
        )
    _atomic_json(root / "control_state.json", _system_fixture_control())
    _reset_server_control_cache()
    final = validate_current_state()
    if not final.get("ok") or final.get("fresh"):
        raise RuntimeError(
            "system fixture marker validation failed: "
            + final.get("error", "fixture state missing")
        )
    return {
        "enabled": True,
        "seeded": True,
        "level": account["level"],
        "cards": len(cards),
        "items": len(inventory["items"]),
    }


@_serialized_archive_action
def recover_current_state():
    current = validate_current_state()
    if current["ok"]: return {"ok": True, "recovered": False, "validation": current}
    root = Path(_state_root); candidates = sorted((root / "backups").glob("state_*.zip"), key=lambda p: p.stat().st_mtime, reverse=True)
    rejected = []
    for candidate in candidates:
        result = validate_archive(candidate)
        if not result["ok"]:
            rejected.append({"path": str(candidate), "error": result["error"]}); _quarantine_archive(candidate, result["error"]); continue
        _space_preflight(root, result["bytes"] * 2, "corruption recovery")
        staging = root / ("restore_staging_recovery_" + str(time.time_ns()))
        try:
            staged = validate_archive(candidate, staging)
            if not staged["ok"]: raise ValueError(staged["error"])
            quarantine = _apply_staged_restore(root, staging, staged["manifest"])
            return {"ok": True, "recovered": True, "source": str(candidate), "corruptStateQuarantine": str(quarantine), "rejected": rejected, "originalError": current["error"]}
        finally:
            if staging.exists(): shutil.rmtree(staging, ignore_errors=True)
    raise ValueError("mutable state is invalid and no valid internal backup exists: " + current["error"])


def _create_backup(reason):
    try:
        if not _state_root: raise RuntimeError("state unavailable")
        root = Path(_state_root); directory = root / "backups"; directory.mkdir(parents=True, exist_ok=True)
        paths = _state_files(); rows, total = _archive_rows(root, paths)
        _space_preflight(root, total * 2, "backup")
        stamp = time.strftime("%Y%m%d_%H%M%S", time.gmtime())
        safe_reason = re.sub(r"[^A-Za-z0-9_-]", "_", str(reason))[:32] or "manual"
        destination = directory / f"state_{stamp}_{safe_reason}_{secrets.token_hex(8)}.zip"
        temporary = destination.with_suffix(".zip.tmp")
        public_rows=[{key:value for key,value in row.items() if key!="_data"} for row in rows]
        app_row=next((row for row in rows if row["path"]=="app_version.txt"),None)
        manifest = {"format": ARCHIVE_FORMAT, "stateSchema": STATE_SCHEMA, "created": int(time.time()),
                    "appVersion": app_row["_data"].decode("utf-8").strip() if app_row else "unknown",
                    "serverBuild": getattr(_server, "SERVER_BUILD", "not-loaded"), "reason": safe_reason,
                    "fileCount": len(rows), "totalBytes": total, "stateGeneration": _generation(root), "files": public_rows}
        with zipfile.ZipFile(temporary, "w", zipfile.ZIP_DEFLATED, allowZip64=False) as archive:
            archive.writestr(MANIFEST_NAME, json.dumps(manifest, sort_keys=True, separators=(",", ":"),ensure_ascii=False))
            for row in rows: archive.writestr(row["path"],row["_data"])
        _fsync_regular(temporary);os.replace(temporary, destination);_fsync_dir(directory)
        validation = validate_archive(destination)
        if not validation["ok"]:
            destination.unlink(missing_ok=True)
            raise ValueError("created backup failed validation: " + validation["error"])
        existing = sorted(directory.glob("state_*.zip"), key=lambda p: p.stat().st_mtime, reverse=True)
        for old in existing[5:]: old.unlink()
        return json.dumps({"ok": True, "path": str(destination), "bytes": destination.stat().st_size,
                           "format": ARCHIVE_FORMAT, "files": len(rows), "sha256": _sha256(destination)})
    except Exception as error:
        return json.dumps({"ok": False, "error": f"backup failed: {type(error).__name__}: {error}"})


@_serialized_archive_action
def backup(reason="manual"):
    if not _positive_stopped_ownership():return json.dumps({"ok":False,"error":"backup failed: RuntimeError: positive stopped ownership required before backup"})
    return _create_backup(reason)


def _backup_under_owned_start(reason,generation):
    _assert_operation_ownership(generation)
    if _operation_reason!="start":return json.dumps({"ok":False,"error":"backup failed: RuntimeError: owned-start lease required"})
    if _status.get("state")!="stopped" or (_thread is not None and _thread.is_alive()) or _listener is not None:
        return json.dumps({"ok":False,"error":"backup failed: RuntimeError: Python runtime ownership must be stopped during start backup"})
    try:
        from java import jclass
        if not bool(jclass('com.spiritstones.offline.server.TlsTerminator').isStopped()):
            return json.dumps({"ok":False,"error":"backup failed: RuntimeError: TLS ownership must be stopped during start backup"})
    except ImportError:pass
    _assert_operation_ownership(generation)
    return _create_backup(reason)


def validate_archive(path, extract_to=None):
    try:
        archive_path = Path(path)
        if not archive_path.is_file() or archive_path.stat().st_size > MAX_STATE_TOTAL:
            raise ValueError("archive missing or exceeds size limit")
        with zipfile.ZipFile(archive_path) as archive:
            infos = archive.infolist()
            if len(infos) < 2 or len(infos) > MAX_ARCHIVE_FILES + 1:
                raise ValueError("invalid archive entry count")
            names = [row.filename for row in infos]
            if len({unicodedata.normalize("NFC",name).casefold() for name in names}) != len(names):
                raise ValueError("duplicate archive path")
            if names.count(MANIFEST_NAME) != 1:
                raise ValueError("manifest missing or duplicated")
            manifest_info = archive.getinfo(MANIFEST_NAME)
            if manifest_info.file_size > 256 * 1024:
                raise ValueError("manifest too large")
            manifest = json.loads(archive.read(manifest_info).decode("utf-8"))
            canonical=json.dumps(manifest,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode("utf-8")
            if archive.read(manifest_info)!=canonical: raise ValueError("manifest is not canonical JSON")
            if not isinstance(manifest,dict) or set(manifest)!=MANIFEST_KEYS: raise ValueError("manifest keys invalid")
            if manifest.get("format") != ARCHIVE_FORMAT or manifest.get("stateSchema") != STATE_SCHEMA:
                raise ValueError("unsupported archive format or state schema")
            for key in ("created","fileCount","totalBytes","stateGeneration"):
                if not isinstance(manifest.get(key),int) or manifest[key]<0: raise ValueError(f"manifest {key} invalid")
            for key in ("appVersion","serverBuild","reason"):
                if not isinstance(manifest.get(key),str) or not manifest[key] or len(manifest[key])>160: raise ValueError(f"manifest {key} invalid")
            rows = manifest.get("files")
            if not isinstance(rows, list) or manifest.get("fileCount") != len(rows) or not rows or len(rows) > MAX_ARCHIVE_FILES:
                raise ValueError("invalid manifest file count")
            row_names = [row.get("path") for row in rows if isinstance(row, dict)]
            if any(set(row)!=MANIFEST_FILE_KEYS for row in rows): raise ValueError("manifest file keys invalid")
            normalized=[unicodedata.normalize("NFC",str(name)).casefold() for name in row_names]
            if len(row_names) != len(rows) or len(set(normalized)) != len(rows):
                raise ValueError("invalid or duplicate manifest path")
            if set(names) != {MANIFEST_NAME, *row_names}:
                raise ValueError("archive entries do not match manifest")
            total = 0
            for row in rows:
                name = row["path"]
                if not _safe_state_name(name): raise ValueError(f"unsafe state path: {name}")
                if row.get("kind") not in ("json","text") or row["kind"]!=("json" if name.endswith(".json") else "text"): raise ValueError(f"invalid kind: {name}")
                digest=row.get("sha256")
                if not isinstance(digest,str) or len(digest)!=64 or digest.lower()!=digest or any(c not in "0123456789abcdef" for c in digest): raise ValueError(f"invalid hash metadata: {name}")
                info = archive.getinfo(name); size = row.get("bytes")
                if not isinstance(size, int) or size < 0 or size > MAX_STATE_FILE or info.file_size != size:
                    raise ValueError(f"invalid size: {name}")
                total += size
                if total > MAX_STATE_TOTAL: raise ValueError("state total exceeds limit")
                data = archive.read(info)
                if hashlib.sha256(data).hexdigest() != digest:
                    raise ValueError(f"hash mismatch: {name}")
                if name.endswith(".json"):
                    _json_contract(name, json.loads(data.decode("utf-8")))
                elif name == "app_version.txt" and (not data or len(data) > 256):
                    raise ValueError("invalid app version metadata")
            if manifest.get("totalBytes") != total or "progression_state.json" not in row_names:
                raise ValueError("manifest totals or required state invalid")
            payloads={row["path"]:archive.read(row["path"]) for row in rows}
            _cross_file_contract(payloads)
            if extract_to is not None:
                destination = Path(extract_to).resolve(); destination.mkdir(parents=True, exist_ok=False)
                _fsync_dir(destination.parent)
                for row in rows:
                    target = (destination / row["path"]).resolve()
                    if destination != target.parent and destination not in target.parents:
                        raise ValueError("unsafe extraction target")
                    if target.parent!=destination:
                        target.parent.mkdir(parents=True,exist_ok=True)
                        parent_info=os.lstat(target.parent)
                        if not stat.S_ISDIR(parent_info.st_mode) or stat.S_ISLNK(parent_info.st_mode) or _is_reparse(parent_info): raise ValueError("unsafe extraction directory")
                    _write_new_file(target,payloads[row["path"]])
                for directory in sorted({(destination/row["path"]).parent for row in rows},key=lambda p:len(p.parts),reverse=True): _fsync_dir(directory)
            return {"ok": True, "path": str(archive_path), "files": len(rows), "bytes": total,
                    "format": ARCHIVE_FORMAT, "stateSchema": STATE_SCHEMA, "manifest": manifest}
    except Exception as error:
        return {"ok": False, "path": str(path), "error": f"{type(error).__name__}: {error}"}


def _quarantine_archive(path, error):
    source = Path(path); directory = source.parent / "quarantine"; directory.mkdir(parents=True, exist_ok=True)
    target = directory / source.name
    if target.exists(): target = directory / f"{source.stem}_{secrets.token_hex(8)}.zip"
    os.replace(source, target);_fsync_dir(directory)
    sidecar=target.with_suffix(target.suffix + ".error.txt");_write_new_file(sidecar,str(error)[:2000].encode("utf-8"));_fsync_dir(directory)
    rows=sorted(directory.glob("*.zip"),key=lambda p:p.stat().st_mtime,reverse=True)
    for old in rows[10:]:
        old.unlink(missing_ok=True);old.with_suffix(old.suffix+".error.txt").unlink(missing_ok=True)


def _durable_replace(source,target):
    source=Path(source);target=Path(target);target.parent.mkdir(parents=True,exist_ok=True)
    os.replace(source,target);_fsync_dir(source.parent);_fsync_dir(target.parent)


def _journal(root,value): _atomic_json(Path(root)/JOURNAL_NAME,value)


def _set_phase(root,journal,phase):
    journal["phase"]=phase;_journal(root,journal)
    if _fault_hook is not None:_fault_hook(phase)
    _operation_phase("journal_"+phase)


def _load_journal(root):
    path=Path(root)/JOURNAL_NAME
    if not os.path.lexists(path): return None
    data=_snapshot_file(path,256*1024);value=json.loads(data.decode("utf-8"))
    required={"format","txid","phase","staging","quarantine","oldFiles","newFiles","currentGeneration","targetGeneration","manifest"}
    if not isinstance(value,dict) or set(value)!=required or value["format"]!=1 or value["phase"] not in {"PREPARED","OLD_MOVING","OLD_QUARANTINED","NEW_MOVING","NEW_INSTALLED","COMMITTED"}: raise ValueError("restore journal invalid")
    if not isinstance(value["txid"],str) or len(value["txid"])!=32 or any(c not in "0123456789abcdef" for c in value["txid"]): raise ValueError("restore journal txid invalid")
    for key in ("staging","quarantine"):
        if Path(value[key]).name!=value[key] or not value[key].startswith(("restore_staging_","state_")): raise ValueError("restore journal path invalid")
    for key in ("oldFiles","newFiles"):
        if not isinstance(value[key],list) or len(value[key])>MAX_ARCHIVE_FILES or any(not _safe_state_name(name) for name in value[key]): raise ValueError("restore journal file list invalid")
    return value


def _remove_file_durable(path):
    path=Path(path)
    if os.path.lexists(path): _regular_lstat(path);path.unlink();_fsync_dir(path.parent)


def _rollback_journal(root,journal):
    root=Path(root);staging=root/journal["staging"];quarantine=root/"quarantine"/journal["quarantine"]
    for name in journal["newFiles"]:
        live=root/name;staged=staging/name;old=quarantine/name
        if os.path.lexists(live) and (os.path.lexists(old) or not os.path.lexists(staged)): _remove_file_durable(live)
    for name in journal["oldFiles"]:
        old=quarantine/name;live=root/name
        if os.path.lexists(old):
            if os.path.lexists(live): _remove_file_durable(live)
            _durable_replace(old,live)
        elif not os.path.lexists(live): raise ValueError("journal rollback missing old and live state")
    _write_generation(root,journal["currentGeneration"])
    if staging.exists(): shutil.rmtree(staging);_fsync_dir(staging.parent)
    (root/JOURNAL_NAME).unlink();_fsync_dir(root)


def _recover_restore_journal():
    _assert_operation_ownership()
    if not _state_root:return {"ok":True,"recovered":False}
    root=Path(_state_root);journal=_load_journal(root)
    if journal is None:return {"ok":True,"recovered":False}
    if journal["phase"] in {"NEW_INSTALLED","COMMITTED"}:
        current=validate_current_state()
        if current["ok"] and _generation(root)==journal["targetGeneration"]:
            if (root/JOURNAL_NAME).exists():(root/JOURNAL_NAME).unlink();_fsync_dir(root)
            return {"ok":True,"recovered":True,"action":"commit"}
    _rollback_journal(root,journal)
    return {"ok":True,"recovered":True,"action":"rollback","phase":journal["phase"]}


def _prune_quarantine(root):
    directory=Path(root)/"quarantine"
    if not directory.exists():return
    rows=sorted((p for p in directory.iterdir() if p.is_dir() and p.name.startswith("state_")),key=lambda p:p.stat().st_mtime,reverse=True)
    for old in rows[QUARANTINE_KEEP:]:shutil.rmtree(old);_fsync_dir(directory)


def _apply_staged_restore(root, staging, manifest):
    if _operation_owner!=threading.get_ident():
        with _runtime_operation("journal_apply",True):return _apply_staged_restore(root,staging,manifest)
    lease_generation=_operation_generation
    _assert_operation_ownership(lease_generation,True);_operation_phase("before_apply")
    root=Path(root);staging=Path(staging);txid=secrets.token_hex(16);quarantine_name="state_"+txid;quarantine=root/"quarantine"/quarantine_name
    quarantine.mkdir(parents=True,exist_ok=False);_fsync_dir(quarantine.parent)
    old_files=[p.relative_to(root).as_posix() for p in _state_files()];new_files=[row["path"] for row in manifest["files"]]
    current_generation=_generation(root);target_generation=current_generation+1
    journal={"format":1,"txid":txid,"phase":"PREPARED","staging":staging.name,"quarantine":quarantine_name,"oldFiles":old_files,"newFiles":new_files,"currentGeneration":current_generation,"targetGeneration":target_generation,"manifest":hashlib.sha256(json.dumps(manifest,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()}
    _journal(root,journal)
    if _fault_hook is not None:_fault_hook("PREPARED")
    _operation_phase("journal_PREPARED")
    try:
        _set_phase(root,journal,"OLD_MOVING")
        for name in old_files:_durable_replace(root/name,quarantine/name)
        _set_phase(root,journal,"OLD_QUARANTINED")
        _set_phase(root,journal,"NEW_MOVING")
        for name in new_files:_durable_replace(staging/name,root/name)
        _write_generation(root,target_generation)
        _set_phase(root,journal,"NEW_INSTALLED")
        current=validate_current_state()
        if not current["ok"]:raise ValueError("installed state validation failed: "+current["error"])
        _set_phase(root,journal,"COMMITTED")
        (root/JOURNAL_NAME).unlink();_fsync_dir(root)
        if staging.exists():shutil.rmtree(staging);_fsync_dir(root)
        _prune_quarantine(root)
        return quarantine
    except Exception:
        # Catchable failures are rolled back now. Process death leaves the
        # durable journal for deterministic startup recovery.
        _rollback_journal(root,journal)
        raise


@_serialized_archive_action
def restore_last_backup():
    staging = None
    try:
        if not _positive_stopped_ownership():raise RuntimeError("positive stopped ownership required before restore")
        root = Path(_state_root); rows = sorted((root / "backups").glob("state_*.zip"), key=lambda p: p.stat().st_mtime, reverse=True)
        if not rows: raise FileNotFoundError("no backup available")
        selected = None; validation = None; rejected = []
        for candidate in rows:
            result = validate_archive(candidate)
            if result["ok"]: selected, validation = candidate, result; break
            rejected.append({"path": str(candidate), "error": result["error"]})
            _quarantine_archive(candidate, result["error"])
        if selected is None: raise ValueError("no valid backup available")
        live=validate_current_state()
        if not live["ok"]: raise ValueError("current state must be valid before manual restore: "+live["error"])
        _space_preflight(root, live["bytes"] * 2 + validation["bytes"], "restore peak (backup + staging + quarantine)")
        before = json.loads(backup("pre_restore"))
        if not before.get("ok"): raise OSError(before.get("error", "pre-restore backup failed"))
        staging = root / ("restore_staging_" + secrets.token_hex(16))
        result = validate_archive(selected, staging)
        if not result["ok"]: raise ValueError("staging validation failed: " + result["error"])
        quarantine = _apply_staged_restore(root, staging, result["manifest"])
        return json.dumps({"ok": True, "path": str(selected), "files": result["files"],
                           "format": result["format"], "preRestoreBackup": before["path"],
                           "previousStateQuarantine": str(quarantine), "rejected": rejected})
    except Exception as error:
        return json.dumps({"ok": False, "error": f"restore failed: {type(error).__name__}: {error}"})
    finally:
        if staging is not None and staging.exists(): shutil.rmtree(staging, ignore_errors=True)


@_serialized_archive_action
def start_brand_new_account(new_profile_id, previous_profile_id="main"):
    """Back up and atomically replace only playable account state.

    TLS keys, install identity, peer bindings/federation database, Android
    preferences, logs, and networking policy live outside the validated game
    state set and are deliberately preserved. A new profile generation makes
    retained federation rows unreachable by the fresh player without deleting
    the recoverable pre-reset identity.
    """
    staging = None
    try:
        if not _positive_stopped_ownership():
            raise RuntimeError("positive stopped ownership required before new account")
        new_profile_id = str(new_profile_id)
        previous_profile_id = str(previous_profile_id or "main")
        if not re.fullmatch(r"account-[A-Fa-f0-9]{24}", new_profile_id):
            raise ValueError("invalid fresh profile ID")
        live = validate_current_state()
        if not live.get("ok") or live.get("fresh"):
            raise ValueError("current state must be valid and established before reset")
        before = json.loads(_create_backup("pre_new_account"))
        if not before.get("ok"):
            raise OSError(before.get("error", "required pre-reset backup failed"))

        root = Path(_state_root)
        old_social = json.loads(_snapshot_file(root / "social_state.json").decode("utf-8"))
        old_progress = json.loads(_snapshot_file(root / "progression_state.json").decode("utf-8"))
        prior = old_social.get("profiles", {}).get(previous_profile_id, {})
        if not isinstance(prior, dict):
            prior = {}
        retained_login = str(prior.get("loginKey") or old_progress.get("account", {}).get("key") or "offline-key-000")
        retained_account_hash = str(prior.get("accountKeyHash") or "")
        pending_code = "NEW" + new_profile_id[-8:].upper()

        social = _server.default_social_state()
        main = dict(social["profiles"]["main"])
        alt = dict(social["profiles"]["alt"])
        main.update({"loginKey": "reset-placeholder-main", "frCode": "RESETMAIN",
                     "accountKeyHash": "reserved-after-reset", "activePlayer": False})
        alt.update({"loginKey": "reset-placeholder-alt", "frCode": "RESETALT0",
                    "accountKeyHash": "reserved-after-reset", "activePlayer": False})
        active = {
            "profileId": new_profile_id, "nick": "", "frCode": pending_code,
            "loginKey": retained_login, "accountKeyHash": retained_account_hash,
            "loginTime": "2026-01-01 00:00:00", "activePlayer": True,
        }
        social = {
            "profiles": {"main": main, "alt": alt, new_profile_id: active},
            "accountKeyIndex": ({retained_account_hash: new_profile_id} if retained_account_hash else {}),
            "loginKeyIndex": {main["loginKey"]: "main", alt["loginKey"]: "alt", retained_login: new_profile_id},
            "frCodeIndex": {main["frCode"]: "main", alt["frCode"]: "alt", pending_code: new_profile_id},
            "friends": {"main": [], "alt": [], new_profile_id: []},
            "incoming": {"main": [], "alt": [], new_profile_id: []},
            "outgoing": {"main": [], "alt": [], new_profile_id: []},
        }

        base = _server.default_progress_state()
        root_progress = json.loads(json.dumps(base))
        root_progress["account"].update({
            "nick": "Offline", "nickname": "Offline", "frCode": main["frCode"],
            "accountCode": main["frCode"], "key": main["loginKey"],
        })
        active_progress = json.loads(json.dumps(base))
        active_progress["account"].update({
            "nick": "", "nickname": "", "frCode": pending_code,
            "accountCode": pending_code, "key": retained_login,
        })
        guild = {"version": 1, "nextGuildKey": 1, "memberships": {},
                 "pendingRequests": {}, "pendingTransactions": {}, "guilds": {}}

        staging = root / ("restore_staging_new_account_" + secrets.token_hex(16))
        staging.mkdir(parents=True, exist_ok=False)
        for preserved in ("app_version.txt", "control_state.json"):
            source = root / preserved
            if source.exists():
                _write_new_file(staging / preserved, _snapshot_file(source))
        values = {
            "progression_state.json": root_progress,
            "social_state.json": social,
            "guild_state.json": guild,
            "profiles/" + new_profile_id + "_progression.json": active_progress,
        }
        for name, value in values.items():
            _json_contract(name, value)
            _atomic_json(staging / name, value)
        paths = [path for path in staging.rglob("*") if path.is_file()]
        rows, total = _archive_rows(staging, paths)
        payloads = {row["path"]: row["_data"] for row in rows}
        _cross_file_contract(payloads)
        _space_preflight(root, live["bytes"] + total, "new account reset")
        public_rows = [{key: value for key, value in row.items() if key != "_data"} for row in rows]
        manifest = {
            "format": ARCHIVE_FORMAT, "stateSchema": STATE_SCHEMA, "created": int(time.time()),
            "appVersion": "preserved", "serverBuild": getattr(_server, "SERVER_BUILD", "not-loaded"),
            "reason": "new_account", "fileCount": len(rows), "totalBytes": total,
            "stateGeneration": _generation(root) + 1, "files": public_rows,
        }
        quarantine = _apply_staged_restore(root, staging, manifest)
        staging = None
        return json.dumps({
            "ok": True, "profileId": new_profile_id, "backup": before["path"],
            "previousStateQuarantine": str(quarantine), "playerBaseline": "player_test",
            "preserved": ["server preferences", "network endpoint/safety settings", "TLS certificate",
                          "install signing identity", "peer bindings"],
            "reset": ["levels and currency", "cards and items", "missions and parties",
                      "nickname/server profile", "friends", "mail", "guild membership"],
        })
    except Exception as error:
        return json.dumps({"ok": False, "error": f"new account failed: {type(error).__name__}: {error}"})
    finally:
        if staging is not None and staging.exists():
            shutil.rmtree(staging, ignore_errors=True)


def _portable_profile_summary(payloads):
    progression=json.loads(payloads["progression_state.json"].decode("utf-8"));account=progression["account"]
    stable=str(account.get("key") or account.get("frCode") or "")
    if not stable:raise ValueError("portable profile has no stable identity")
    public={"friendCode":str(account.get("frCode") or "")[:80],"level":int(account.get("level",1)),"nick":str(account.get("nick") or "Offline")[:40]}
    public["profileFingerprint"]=hashlib.sha256(("spirit-profile-v1\0"+stable).encode("utf-8")).hexdigest()
    global_identity={"scheme":"standalone-profile-v1","homeFingerprint":hashlib.sha256(("spirit-home-v1\0"+stable).encode("utf-8")).hexdigest(),"playerFingerprint":public["profileFingerprint"]}
    return public,global_identity

def _portable_profile_set(payloads):
    rows=[]
    for name,data in sorted(payloads.items()):
        if name!="progression_state.json" and not name.startswith("profiles/"):continue
        account=json.loads(data.decode("utf-8"))["account"];stable=str(account.get("key") or account.get("frCode") or "")
        if not stable:raise ValueError(f"portable profile has no stable identity: {name}")
        rows.append({"path":name,"fingerprint":hashlib.sha256(("spirit-profile-v1\0"+stable).encode()).hexdigest()})
    encoded=json.dumps(rows,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
    return {"count":len(rows),"fingerprint":hashlib.sha256(b"spirit-profile-set-v1\0"+encoded).hexdigest(),"profiles":rows}


def _portable_manifest(state_path,state_validation):
    with zipfile.ZipFile(state_path) as archive:
        state_manifest_bytes=archive.read(MANIFEST_NAME);payloads={row["path"]:archive.read(row["path"]) for row in state_validation["manifest"]["files"]}
    profile,global_identity=_portable_profile_summary(payloads);profile_set=_portable_profile_set(payloads);state_bytes=Path(state_path).read_bytes()
    return {"format":PORTABLE_FORMAT,"created":int(time.time()),"stateFormat":ARCHIVE_FORMAT,"stateSchema":STATE_SCHEMA,
            "sourceAppVersion":state_validation["manifest"]["appVersion"],"sourceBuild":state_validation["manifest"]["serverBuild"],
            "sourceProfile":profile,"profileSet":profile_set,"globalIdentity":global_identity,"stateArchiveBytes":len(state_bytes),
            "stateArchiveSha256":hashlib.sha256(state_bytes).hexdigest(),"stateManifestSha256":hashlib.sha256(state_manifest_bytes).hexdigest(),
            "encryption":"none","warning":"Contains private playable profile data. Store and share it carefully."}


def _portable_state_archive(source,destination):
    with zipfile.ZipFile(source) as archive:
        manifest=json.loads(archive.read(MANIFEST_NAME));rows=[row for row in manifest["files"] if row["path"]!="control_state.json"]
        manifest=dict(manifest,reason="portable_export",files=rows,fileCount=len(rows),totalBytes=sum(row["bytes"] for row in rows))
        with zipfile.ZipFile(destination,"w",zipfile.ZIP_DEFLATED,allowZip64=False) as output:
            output.writestr(MANIFEST_NAME,json.dumps(manifest,sort_keys=True,separators=(",",":"),ensure_ascii=False))
            for row in rows:output.writestr(row["path"],archive.read(row["path"]))
    _fsync_regular(destination)


def _merge_local_control(source,destination,root):
    control=Path(root)/"control_state.json"
    if not os.path.lexists(control):shutil.copyfile(source,destination);_fsync_regular(destination);return
    data=_snapshot_file(control);_json_contract("control_state.json",json.loads(data.decode("utf-8")))
    with zipfile.ZipFile(source) as archive:
        manifest=json.loads(archive.read(MANIFEST_NAME));rows=[row for row in manifest["files"] if row["path"]!="control_state.json"]
        rows.append({"path":"control_state.json","bytes":len(data),"sha256":hashlib.sha256(data).hexdigest(),"kind":"json"});rows.sort(key=lambda row:row["path"])
        manifest=dict(manifest,files=rows,fileCount=len(rows),totalBytes=sum(row["bytes"] for row in rows))
        with zipfile.ZipFile(destination,"w",zipfile.ZIP_DEFLATED,allowZip64=False) as output:
            output.writestr(MANIFEST_NAME,json.dumps(manifest,sort_keys=True,separators=(",",":"),ensure_ascii=False))
            for row in rows:output.writestr(row["path"],data if row["path"]=="control_state.json" else archive.read(row["path"]))
    _fsync_regular(destination)


@_serialized_archive_action
def create_portable_export():
    state_path=None;temporary=None;destination=None
    try:
        if not _positive_stopped_ownership():raise RuntimeError("positive stopped ownership required before portable export")
        root=Path(_state_root);created=json.loads(backup("portable_export"))
        if not created.get("ok"):raise ValueError(created.get("error","validated state archive failed"))
        internal_state=Path(created["path"]);directory=root/"exports";directory.mkdir(parents=True,exist_ok=True)
        state_path=directory/("portable_state_"+secrets.token_hex(12)+".zip");_portable_state_archive(internal_state,state_path);state_validation=validate_archive(state_path)
        if not state_validation["ok"]:raise ValueError(state_validation["error"])
        manifest=_portable_manifest(state_path,state_validation)
        destination=directory/("spirit_profile_"+secrets.token_hex(12)+".ssp");temporary=destination.with_suffix(".ssp.tmp")
        _space_preflight(root,state_path.stat().st_size+1024*1024,"portable export")
        with zipfile.ZipFile(temporary,"w",zipfile.ZIP_DEFLATED,allowZip64=False) as archive:
            archive.writestr(PORTABLE_MANIFEST,json.dumps(manifest,sort_keys=True,separators=(",",":"),ensure_ascii=False))
            archive.writestr(PORTABLE_STATE,state_path.read_bytes())
        _fsync_regular(temporary);os.replace(temporary,destination);_fsync_dir(directory)
        checked=_validate_portable(destination)
        if not checked["ok"]:destination.unlink(missing_ok=True);raise ValueError("created portable export failed validation: "+checked["error"])
        return json.dumps({"ok":True,"path":str(destination),"bytes":destination.stat().st_size,"sha256":_sha256(destination),"summary":checked["summary"],"warning":manifest["warning"]})
    except Exception as error:
        if destination is not None:Path(destination).unlink(missing_ok=True)
        return json.dumps({"ok":False,"error":f"portable export failed: {type(error).__name__}: {error}"})
    finally:
        for path in (state_path,temporary):
            if path is not None:Path(path).unlink(missing_ok=True)


def _validate_portable(path,state_copy=None):
    temporary=None
    try:
        source=Path(path);_regular_lstat(source)
        if source.stat().st_size<=0 or source.stat().st_size>PORTABLE_MAX_BYTES:raise ValueError("portable archive size invalid")
        with zipfile.ZipFile(source) as archive:
            infos=archive.infolist();names=[row.filename for row in infos]
            if names.count(PORTABLE_MANIFEST)!=1 or names.count(PORTABLE_STATE)!=1 or len(names)!=2 or len(set(name.casefold() for name in names))!=2:raise ValueError("portable archive entries invalid")
            manifest_raw=archive.read(PORTABLE_MANIFEST);manifest=json.loads(manifest_raw.decode("utf-8"));canonical=json.dumps(manifest,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode("utf-8")
            if manifest_raw!=canonical or not isinstance(manifest,dict) or set(manifest)!=PORTABLE_KEYS:raise ValueError("portable manifest invalid")
            if manifest["format"]!=PORTABLE_FORMAT or manifest["stateFormat"]!=ARCHIVE_FORMAT or manifest["stateSchema"]!=STATE_SCHEMA:raise ValueError("portable format or state schema unsupported")
            for key in ("created","stateArchiveBytes"):
                if not isinstance(manifest[key],int) or manifest[key]<0:raise ValueError(f"portable {key} invalid")
            for key in ("sourceAppVersion","sourceBuild","stateArchiveSha256","stateManifestSha256","encryption","warning"):
                if not isinstance(manifest[key],str) or not manifest[key] or len(manifest[key])>512:raise ValueError(f"portable {key} invalid")
            if manifest["encryption"]!="none":raise ValueError("encrypted portable archives are not supported by this build")
            profile=manifest["sourceProfile"];profile_set=manifest["profileSet"];identity=manifest["globalIdentity"]
            if not isinstance(profile,dict) or set(profile)!={"friendCode","level","nick","profileFingerprint"} or not isinstance(profile_set,dict) or set(profile_set)!={"count","fingerprint","profiles"} or not isinstance(identity,dict) or set(identity)!={"scheme","homeFingerprint","playerFingerprint"}:raise ValueError("portable identity metadata invalid")
            if identity["scheme"]!="standalone-profile-v1" or identity["playerFingerprint"]!=profile["profileFingerprint"]:raise ValueError("portable identity binding invalid")
            state_bytes=archive.read(PORTABLE_STATE)
            if len(state_bytes)!=manifest["stateArchiveBytes"] or hashlib.sha256(state_bytes).hexdigest()!=manifest["stateArchiveSha256"]:raise ValueError("portable state archive hash mismatch")
        if state_copy is None:
            directory=Path(_state_root)/"import_validation";directory.mkdir(parents=True,exist_ok=True);temporary=directory/("state_"+secrets.token_hex(12)+".zip")
        else:temporary=Path(state_copy)
        _write_new_file(temporary,state_bytes);state_validation=validate_archive(temporary)
        if not state_validation["ok"]:raise ValueError("embedded state invalid: "+state_validation["error"])
        with zipfile.ZipFile(temporary) as state_archive:
            state_manifest_raw=state_archive.read(MANIFEST_NAME);payloads={row["path"]:state_archive.read(row["path"]) for row in state_validation["manifest"]["files"]}
        if hashlib.sha256(state_manifest_raw).hexdigest()!=manifest["stateManifestSha256"]:raise ValueError("embedded manifest binding mismatch")
        derived_profile,derived_identity=_portable_profile_summary(payloads);derived_set=_portable_profile_set(payloads)
        if derived_profile!=profile or derived_identity!=identity or derived_set!=profile_set:raise ValueError("portable source identity does not match state")
        current=validate_current_state();current_profile=None;current_set=None
        if current.get("ok") and not current.get("fresh"):
            rows,_=_archive_rows(Path(_state_root),_state_files());current_payloads={row["path"]:row["_data"] for row in rows};current_profile,_=_portable_profile_summary(current_payloads);current_set=_portable_profile_set(current_payloads)
        conflict="same_profile_set" if current_set and current_set["fingerprint"]==profile_set["fingerprint"] else ("replace_different_profile_set" if current_profile else "empty_target")
        return {"ok":True,"manifest":manifest,"state":state_validation,"summary":{"sourceAppVersion":manifest["sourceAppVersion"],"sourceBuild":manifest["sourceBuild"],"profile":profile,"profileCount":profile_set["count"],"profileSetFingerprint":profile_set["fingerprint"],"globalIdentity":identity,"conflict":conflict,"files":state_validation["files"],"bytes":state_validation["bytes"]}}
    except Exception as error:return {"ok":False,"error":f"{type(error).__name__}: {error}"}
    finally:
        if state_copy is None and temporary is not None:Path(temporary).unlink(missing_ok=True)


@_serialized_archive_action
def portable_import_dry_run(path):
    result=_validate_portable(path)
    if not result["ok"]:return json.dumps(result)
    digest=_sha256(path);token=secrets.token_urlsafe(24);_import_plans.clear();_import_plans[token]={"path":str(Path(path).resolve()),"sha256":digest,"expires":time.time()+300}
    return json.dumps({"ok":True,"token":token,"summary":result["summary"],"warning":"Import replaces the complete local playable state. Nothing is merged."})


def portable_import_cancel(token):
    return json.dumps({"ok":True,"cancelled":_import_plans.pop(str(token),None) is not None})


@_serialized_archive_action
def portable_import_commit(path,token):
    staging=None;inner=None;merged=None
    try:
        if not _positive_stopped_ownership():raise RuntimeError("positive stopped ownership required before portable import")
        plan=_import_plans.pop(str(token),None);resolved=str(Path(path).resolve())
        if not plan or plan["expires"]<time.time() or plan["path"]!=resolved or plan["sha256"]!=_sha256(path):raise PermissionError("portable import approval expired or source changed")
        root=Path(_state_root);inner=root/("portable_state_"+secrets.token_hex(12)+".zip");checked=_validate_portable(path,inner)
        if not checked["ok"]:raise ValueError(checked["error"])
        live=validate_current_state()
        if not live["ok"]:raise ValueError("current state must be valid before import: "+live["error"])
        _space_preflight(root,live["bytes"]*2+checked["state"]["bytes"]*3+Path(path).stat().st_size,"portable import peak")
        before=json.loads(backup("pre_import"))
        if not before.get("ok"):raise OSError(before.get("error","pre-import backup failed"))
        _operation_phase("after_prebackup")
        merged=root/("portable_merged_"+secrets.token_hex(12)+".zip");_merge_local_control(inner,merged,root)
        _operation_phase("after_merge")
        staging=root/("restore_staging_import_"+secrets.token_hex(16));state_validation=validate_archive(merged,staging)
        if not state_validation["ok"]:raise ValueError(state_validation["error"])
        _operation_phase("after_stage")
        quarantine=_apply_staged_restore(root,staging,state_validation["manifest"])
        return json.dumps({"ok":True,"summary":checked["summary"],"preImportBackup":before["path"],"previousStateQuarantine":str(quarantine)})
    except Exception as error:return json.dumps({"ok":False,"error":f"portable import failed: {type(error).__name__}: {error}"})
    finally:
        if inner is not None:Path(inner).unlink(missing_ok=True)
        if merged is not None:Path(merged).unlink(missing_ok=True)
        if staging is not None and Path(staging).exists():shutil.rmtree(staging,ignore_errors=True)


def metadata_report():
    root = Path(_state_root); directory = root / "diagnostics"; directory.mkdir(parents=True, exist_ok=True)
    files = []
    for path in _state_files():
        files.append({"path": path.relative_to(root).as_posix(), "bytes": path.stat().st_size, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
    report = {"format": 1, "generated": int(time.time()), "status": json.loads(status()), "state_files": files,
              "privacy": "No state contents, certificate keys, tokens, or request bodies are included. Private state paths, sizes, SHA-256 hashes, runtime status, and local output paths are included."}
    output = directory / "diagnostics.json"; output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return json.dumps({"ok": True, "path": str(output), "bytes": output.stat().st_size})

def diagnostics():return metadata_report()


class _StoppableListener:
    def __init__(self, raw, stop_event):
        self.raw = raw
        self.stop_event = stop_event

    def accept(self):
        while True:
            if self.stop_event.is_set():
                raise SystemExit("Android server stopped")
            try:
                return self.raw.accept()
            except socket.timeout:
                # Normal Android stop polling: never leak this into the legacy
                # server's broad exception logger.
                continue
            except OSError:
                if self.stop_event.is_set():
                    raise SystemExit("Android server stopped")
                raise

    def close(self):
        try:
            self.raw.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        return self.raw.close()

    def __getattr__(self, name):
        return getattr(self.raw, name)


def _configure(state_root, app_version, payload_root, capability, proxy_secret, readiness_challenge, private_port=18443, public_port=8443):
    global _state_root, _log_writer
    root = Path(state_root)
    _state_root = str(root)
    _scavenge_portable(root)
    profiles = root / "profiles"
    profiles.mkdir(parents=True, exist_ok=True)
    values = {
        "SPIRIT_STONES_BIND_HOST": "127.0.0.1",
        "SPIRIT_STONES_BIND_PORT": str(private_port),
        "SPIRIT_STONES_ADVERTISE_IP": "127.0.0.1",
        "SPIRIT_STONES_ADVERTISE_PORT": str(public_port),
        "SPIRIT_STONES_DISABLE_TLS": "1",
        # The repository has no original game catalogs. Import the released
        # preview configuration explicitly, as the desktop quick start does.
        "SPIRIT_STONES_ALLOW_MISSING_MASTER_DATA": "1",
        "SPIRIT_STONES_CONTROL_STATE_PATH": str(root / "control_state.json"),
        "SPIRIT_STONES_PROGRESS_STATE_PATH": str(root / "progression_state.json"),
        "SPIRIT_STONES_SOCIAL_STATE_PATH": str(root / "social_state.json"),
        "SPIRIT_STONES_GUILD_STATE_PATH": str(root / "guild_state.json"),
        "SPIRIT_STONES_SHARED_STATE_PATH": str(root / "shared_multiplayer.sqlite"),
        "SPIRIT_STONES_SHARED_FEDERATION_SOURCE_PATH": str(
            root / "federation" / "state.db"
        ),
        "SPIRIT_STONES_PROFILE_STATE_DIR": str(profiles),
        "SPIRIT_STONES_ADMIN_CAPABILITY": capability,
    }
    os.environ.update(values)
    if _log_writer is None:
        _log_writer = _RotatingLog(root / "logs", sys.stdout)
        sys.stdout = _log_writer
        sys.stderr = _log_writer
    server_dir = Path(payload_root) / "server"
    while str(server_dir) in sys.path:
        sys.path.remove(str(server_dir))
    sys.path.insert(0, str(server_dir))


def _load_verified_server(payload_root):
    """Load server.py from the exact SecureApplication-verified directory.

    import_module("server") is insufficient here: Python may return a module
    cached by an earlier app build, and Chaquopy can also expose extracted app
    modules ahead of a newly inserted sys.path entry.  Loading by filename
    binds runtime ownership to the payload which Java just hash-verified.
    """
    global _server, _server_source_sha256
    server_dir = (Path(payload_root) / "server").resolve(strict=True)
    expected = (server_dir / "server.py").resolve(strict=True)
    if expected.parent != server_dir or not expected.is_file():
        raise PermissionError("verified server entrypoint is unavailable")
    server_dir_text = str(server_dir)
    while server_dir_text in sys.path:
        sys.path.remove(server_dir_text)
    sys.path.insert(0, server_dir_text)
    current_file = getattr(_server, "__file__", "") if _server is not None else ""
    if current_file and Path(current_file).resolve() == expected:
        _server_source_sha256 = _sha256(expected)
        return _server

    previous = {name: sys.modules.get(name) for name in _VERIFIED_PAYLOAD_MODULES}
    for name in _VERIFIED_PAYLOAD_MODULES:
        sys.modules.pop(name, None)
    importlib.invalidate_caches()
    spec = importlib.util.spec_from_file_location("server", expected)
    if spec is None or spec.loader is None:
        for name, module in previous.items():
            if module is not None: sys.modules[name] = module
        raise ImportError("verified server entrypoint has no loader")
    candidate = importlib.util.module_from_spec(spec)
    sys.modules["server"] = candidate
    try:
        spec.loader.exec_module(candidate)
        loaded = Path(candidate.__file__).resolve()
        if loaded != expected:
            raise ImportError("verified server origin mismatch")
    except BaseException:
        for name in _VERIFIED_PAYLOAD_MODULES:
            sys.modules.pop(name, None)
        for name, module in previous.items():
            if module is not None: sys.modules[name] = module
        raise
    _server = candidate
    _server_source_sha256 = _sha256(expected)
    return candidate


def _refresh_verified_runtime_endpoint(private_port,public_port,generation):
    """Refresh cached server.py network globals at proven stopped ownership."""
    if _operation_owner!=threading.get_ident() or _operation_reason!="start":
        raise RuntimeError("runtime endpoint refresh requires owned start")
    if generation!=_operation_generation:
        raise RuntimeError("runtime endpoint refresh generation changed")
    if not _positive_stopped_ownership() or _runtime_instance is not None:
        raise RuntimeError("runtime endpoint refresh requires stopped ownership")
    if (_thread is not None and _thread.is_alive()) or _listener is not None:
        raise RuntimeError("runtime endpoint refresh refused with live listener")
    source=Path(getattr(_server,"__file__","")).resolve(strict=True)
    if not _server_source_sha256 or _sha256(source)!=_server_source_sha256:
        raise RuntimeError("runtime endpoint refresh source verification failed")
    private_port=int(private_port);public_port=int(public_port)
    if not 1024<=private_port<=65535 or not 1024<=public_port<=65535 or private_port==public_port:
        raise ValueError("invalid isolated server port assignment")
    if getattr(_server,"DISABLE_TLS",None) is not True:
        raise RuntimeError("cached Android server TLS mode changed")
    _server.BIND_HOST="127.0.0.1";_server.BIND_PORT=private_port
    _server.ADVERTISE_IP="127.0.0.1";_server.ADVERTISE_PORT=public_port


def _run(stop_event,runtime_instance,private_port=18443,public_port=8443):
    global _listener, _started_at, _runtime_instance
    try:
        def capture_factory(*args, **kwargs):
            global _listener
            raw = _server.socket.socket(*args, **kwargs)
            raw.settimeout(0.5)
            _listener = _StoppableListener(raw, stop_event)
            return _listener
        runtime_instance.socket_factory=capture_factory
        _started_at = time.time()
        _status.update(state="running", error="", build=_server.SERVER_BUILD, bind=f"127.0.0.1:{private_port}", publicBind=f"127.0.0.1:{public_port}")
        runtime_instance.serve_forever()
    except SystemExit:
        _status.update(state="stopped", error="")
    except BaseException as exc:
        _status.update(state="failed", error=f"{type(exc).__name__}: {exc}")
    finally:
        runtime_instance.clear_ownership()
        if _runtime_instance is runtime_instance:_runtime_instance=None
        _listener = None


def start(state_root, app_version="unknown", payload_root="", capability="", proxy_secret="", readiness_challenge="", private_port=18443, public_port=8443, hellgate_fixture=False, system_fixture=False):
    global _server, _thread, _stop, _runtime_instance
    with _runtime_operation("start",True,blocking=False,reject_nested=True) as operation:
        with _lock:
            if _thread and _thread.is_alive():
                return status()
            if type(hellgate_fixture) is not bool:
                raise ValueError("hellgate fixture flag must be a boolean")
            if type(system_fixture) is not bool:
                raise ValueError("system fixture flag must be a boolean")
            if hellgate_fixture and system_fixture:
                raise ValueError("fixture modes are mutually exclusive")
            if not payload_root or capability != "android-keystore-token-v1" or len(proxy_secret) < 40 or len(readiness_challenge)<40:
                raise PermissionError("verified payload and per-install capability required")
            private_port=int(private_port);public_port=int(public_port)
            if not 1024<=private_port<=65535 or not 1024<=public_port<=65535 or private_port==public_port:
                raise ValueError("invalid isolated server port assignment")
            _configure(state_root, app_version, payload_root, capability, proxy_secret, readiness_challenge, private_port, public_port)
            _load_verified_server(payload_root)
            _refresh_verified_runtime_endpoint(private_port,public_port,operation.generation)
            _recover_restore_journal()
            recovery = _required_result(recover_current_state(), "state recovery")
            if recovery.get("recovered"):
                _status["error"] = "Recovered invalid mutable state from newest valid internal backup"
            validation = recovery.get("validation", {})
            if (hellgate_fixture or system_fixture) and recovery.get("recovered"):
                validation = _required_result(
                    validate_current_state(), "recovered fixture state validation")
            _prepare_hellgate_fixture_state(validation, hellgate_fixture)
            _prepare_system_fixture_state(validation, system_fixture)
            if validation.get("fresh") and not hellgate_fixture and not system_fixture:
                # A brand-new install has no mutable files to back up yet. Create
                # the canonical defaults once, validate them, and only then run
                # the normal mandatory pre-start backup. Existing or ambiguous
                # state never enters this path and remains fail-closed.
                _server.save_progress_state_unlocked(_server.default_progress_state())
                _server.save_social_state_unlocked(_server.default_social_state())
                _server.save_guild_state_unlocked(_server.default_guild_state())
                provisioned = validate_current_state()
                if not provisioned.get("ok") or provisioned.get("fresh"):
                    raise RuntimeError("fresh-state provisioning failed: " + provisioned.get("error", "canonical state missing"))
            version_file=Path(state_root)/"app_version.txt"
            previous_bytes=_snapshot_file(version_file,256) if version_file.exists() else None
            previous=previous_bytes.decode("utf-8").strip() if previous_bytes is not None else ""
            if previous and previous!=app_version:
                upgrade=json.loads(_backup_under_owned_start("pre_upgrade",operation.generation))
                if not upgrade.get("ok"):raise RuntimeError("required pre-upgrade backup failed: "+upgrade.get("error","unknown error"))
            version_changed=previous!=app_version
            if version_changed:
                temporary=version_file.with_name(version_file.name+"."+secrets.token_hex(12)+".tmp")
                _write_new_file(temporary,(app_version+"\n").encode("utf-8"));os.replace(temporary,version_file);_fsync_dir(version_file.parent)
            pre_start=json.loads(_backup_under_owned_start("pre_start",operation.generation))
            if not pre_start.get("ok"):
                if version_changed:
                    if previous_bytes is None:_remove_file_durable(version_file)
                    else:
                        rollback=version_file.with_name(version_file.name+"."+secrets.token_hex(12)+".rollback")
                        _write_new_file(rollback,previous_bytes);os.replace(rollback,version_file);_fsync_dir(version_file.parent)
                raise RuntimeError("required pre-start backup failed: "+pre_start.get("error","unknown error"))
            _stop = threading.Event()
            _runtime_instance=_server.create_runtime_server(readiness_challenge,proxy_secret,
                _server.socket.socket,operation.generation)
            _status.update(state="starting", error="")
            _thread = threading.Thread(target=_run, args=(_stop,_runtime_instance,private_port,public_port), name="spirit-production", daemon=True)
            _thread.start()
            return status()


def stop():
    global _thread, _runtime_instance
    with _runtime_operation("stop",False,reject_nested=True):
        with _lock:
            runtime_instance=_runtime_instance
            if runtime_instance is not None:runtime_instance.clear_ownership()
            if _stop:_stop.set()
            if _listener:
                try:_listener.close()
                except Exception:pass
            thread=_thread
        if thread:thread.join(5.0)
        if thread and thread.is_alive():_status.update(state="failed",error="listener did not stop within 5 seconds")
        else:
            _thread=None
            if _runtime_instance is runtime_instance:_runtime_instance=None
            if _status["state"]!="failed":_status.update(state="stopped",error="")
        return status()


def status():
    value = dict(_status)
    value["uptimeSeconds"] = int(max(0, time.time() - _started_at)) if value.get("state") == "running" else 0
    value["lastRequest"] = _last_request
    if _server_source_sha256:
        value["serverPayloadSha256"] = _server_source_sha256
    if _state_root:
        root = Path(_state_root)
        usage = shutil.disk_usage(root)
        fingerprint = ""
        try:
            from java import jclass
            fingerprint = str(jclass('com.spiritstones.offline.server.TlsTerminator').getFingerprint())
        except Exception:
            pass
        value.update(storageBytes=sum(p.stat().st_size for p in root.rglob("*") if p.is_file()), freeBytes=usage.free,
                     backupCount=len(list((root / "backups").glob("state_*.zip"))), certReady=len(fingerprint) == 64,
                     tlsLeafSha256=fingerprint)
    return json.dumps(value, sort_keys=True)


def daily_rewards_status():
    """Return a beginner-safe summary of the native Attendance system."""
    if _server is None:
        return json.dumps({"ok": False, "error": "server has not started yet"})
    try:
        state = _server.read_progress_state()
        attendance = state.setdefault("modes", {}).setdefault("attendance", {})
        next_time = _server.attendance_next_time()
        next_refresh = "%02d:%02d:%02d" % (
            max(0, int(next_time.get("Hour", 0))),
            max(0, int(next_time.get("Minute", 0))),
            max(0, int(next_time.get("Second", 0))),
        )
        return json.dumps({
            "ok": True,
            "date": str(attendance.get("date") or ""),
            "claimedToday": bool(int(attendance.get("attendance", 0) or 0)),
            "tickets": max(0, int(attendance.get("ticket", 0) or 0)),
            "totalSelections": max(0, int(attendance.get("selectionCount", 0) or 0)),
            "nextRefresh": next_refresh,
        }, sort_keys=True)
    except Exception as error:
        return json.dumps({"ok": False, "error": f"{type(error).__name__}: {error}"})
