"""Explicit-path bridge between federation v1 and legacy JSON game state."""
import json, os, threading,uuid,time
from federation_domains import global_player_id,canonical_match_id,canonical_mail_id,split_player_id


def _read(path):
    with open(path, "r", encoding="utf-8") as handle: return json.load(handle)


def _write(path, value):
    tmp=path+"."+uuid.uuid4().hex+".tmp"
    with open(tmp,"w",encoding="utf-8") as handle:
        json.dump(value,handle,indent=2,sort_keys=True); handle.flush(); os.fsync(handle.fileno())
    os.replace(tmp,path)
    try:
        descriptor=os.open(os.path.dirname(os.path.abspath(path)),os.O_RDONLY)
        try:os.fsync(descriptor)
        finally:os.close(descriptor)
    except OSError:
        # Some Android/Windows filesystems reject directory fsync; the unique
        # temp + file fsync + atomic replace guarantees process-level safety,
        # while power-loss durability remains filesystem-dependent.
        pass


class ExplicitGameAdapter:
    def __init__(self,home_server,profile_id,progression_path,social_path,domain):
        self.home_server,self.profile_id,self.progression_path,self.social_path,self.domain=home_server,profile_id,progression_path,social_path,domain
        self.global_player_id=global_player_id(home_server,profile_id);self.domain.register_player_authority(self.global_player_id,home_server)
        self._lock=threading.Lock()

    def public_profile_payload(self):
        social,progress=_read(self.social_path),_read(self.progression_path)
        profile=social["profiles"][self.profile_id]; account=progress["account"]
        return {"playerId":self.global_player_id,"homeServer":self.home_server,"nick":str(profile.get("nick") or account.get("nick") or "Offline")[:40],
                "friendCode":str(profile.get("frCode") or account.get("frCode") or "")[:40],"level":max(1,int(account.get("level",1))),
                "leaderCardId":self._defense_cards(progress)[0].get("cardId",0) if self._defense_cards(progress) else 0}

    def defense_payload(self):
        progress=_read(self.progression_path)
        cards=self._defense_cards(progress)
        return {"playerId":self.global_player_id,"homeServer":self.home_server,"party":cards}

    def _defense_cards(self,progress):
        keys=progress.get("parties",{}).get("battle",[])[:8]
        owned={str(card.get("itemKey")):card for card in progress.get("inventory",{}).get("cards",[])}
        return [{"slot":i,"cardId":int(owned[key].get("cardId",0)),"level":int(owned[key].get("level",1)),"hp":int(owned[key].get("hp",0)),"atk":int(owned[key].get("atk",0))}
                for i,key in enumerate(keys) if key in owned]

    def emit_profile(self,destination,version):
        return self.domain.emit(destination,"profile.snapshot",self.global_player_id,version,self.public_profile_payload())

    def emit_defense(self,destination,version):
        return self.domain.emit(destination,"battle.defense",self.global_player_id,version,self.defense_payload())

    def apply_friend(self,other_profile,accepted):
        """Apply an already-authorized reducer outcome to an explicit temp social file."""
        with self._lock:
            state=_read(self.social_path); friends=state.setdefault("friends",{}).setdefault(self.profile_id,[])
            incoming=state.setdefault("incoming",{}).setdefault(self.profile_id,[]); outgoing=state.setdefault("outgoing",{}).setdefault(self.profile_id,[])
            for rows in (incoming,outgoing):
                while other_profile in rows: rows.remove(other_profile)
            if accepted and other_profile not in friends: friends.append(other_profile)
            if not accepted:
                while other_profile in friends: friends.remove(other_profile)
            _write(self.social_path,state)

    def emit_challenge(self,destination,match_nonce,defender,defender_home):
        defender_id=global_player_id(defender_home,defender);match_id=canonical_match_id(self.global_player_id,defender_id,match_nonce)
        pair=":".join(sorted((self.global_player_id,defender_id)))
        friend=self.domain.store.db.execute("SELECT state FROM domain_friends WHERE pair_id=?",(pair,)).fetchone()
        if not friend or friend[0]!="accepted":raise PermissionError("Battle challenge requires accepted friendship")
        defense=self.domain.store.db.execute("SELECT version,payload FROM domain_defenses WHERE player_id=?",(defender_id,)).fetchone()
        if not defense:raise ValueError("defender snapshot unavailable")
        import hashlib
        payload={"matchId":match_id,"matchNonce":match_nonce,"challenger":self.global_player_id,"challengerHome":self.home_server,"defender":defender_id,"defenderHome":defender_home,"defenseVersion":defense[0],"defenseHash":hashlib.sha256(defense[1].encode()).hexdigest()}
        event=self.domain.emit(destination,"battle.challenge",match_id,1,payload)
        self.domain.apply_local(event); return event

    def emit_result(self,destination,match_id,winner,score):
        event=self.domain.emit(destination,"battle.result",match_id,2,{"matchId":match_id,"winner":winner,"score":int(score)})
        self.domain.apply_local(event); return event

    def emit_result_ack(self,destination,match_id):
        import hashlib
        row=self.domain.store.db.execute("SELECT result FROM domain_matches WHERE match_id=?",(match_id,)).fetchone()
        if not row or not row[0]:raise ValueError("Battle result is unavailable")
        return self.domain.emit(destination,"battle.result_ack",match_id,3,{"matchId":match_id,"resultHash":hashlib.sha256(row[0].encode()).hexdigest()})

    def emit_mail(self,destination,recipient_profile,recipient_home,body,subject="",nonce=None,ttl_seconds=7*86400):
        """Create signed text mail only; no Gift claim or reward fields exist."""
        recipient=global_player_id(recipient_home,recipient_profile);nonce=str(nonce or uuid.uuid4().hex)
        message_id=canonical_mail_id(self.global_player_id,recipient,nonce)
        payload={"messageId":message_id,"senderPlayer":self.global_player_id,"senderHome":self.home_server,
                 "recipientPlayer":recipient,"recipientHome":recipient_home,"subject":subject,"body":body}
        event=self.domain.emit(destination,"mail.message",message_id,1,payload,ttl_seconds)
        self.domain.apply_local(event);return event

    def revoke_mail(self,destination,message_id,ttl_seconds=30*86400):
        row=self.domain.store.db.execute("SELECT sender_player,sender_home,recipient_player,recipient_home,state FROM domain_mail WHERE message_id=?",(str(message_id),)).fetchone()
        if not row or row[0]!=self.global_player_id or row[1]!=self.home_server:raise PermissionError("only the explicit sender profile may revoke mail")
        if row[4]!="active":raise ValueError("mail is already revoked")
        payload={"messageId":str(message_id),"senderPlayer":row[0],"senderHome":row[1],"recipientPlayer":row[2],"recipientHome":row[3]}
        event=self.domain.emit(destination,"mail.revoke",str(message_id),2,payload,ttl_seconds)
        self.domain.apply_local(event);return event

    def mail_board_rows(self,limit=100):
        """Project only this adapter's local profile into exact BoardMessageModel rows."""
        rows=[]
        for mail in self.domain.mail_rows(self.global_player_id,limit):
            profile=self.domain.store.db.execute("SELECT payload FROM domain_profiles WHERE player_id=?",(mail["sender_player"],)).fetchone()
            public=json.loads(profile[0]) if profile else {};_,sender_local=split_player_id(mail["sender_player"])
            rows.append({"msgId":int(mail["board_id"]),"type":0,"msg":mail["body"],"read":mail["read_at"] is not None,
                         "frCode":str(public.get("friendCode") or ""),"nick":str(public.get("nick") or sender_local)[:40],
                         "itemList":[],"date":time.strftime("%Y-%m-%d %H:%M:%S",time.localtime(int(mail["created_at"]))),
                         "title":str(mail["subject"] or "Peer message"),"leaderCard":max(0,int(public.get("leaderCardId",0))),
                         "guildKey":"","guildName":""})
        return rows

    def mail_board_payload(self,limit=100):
        rows=self.mail_board_rows(limit);unread=sum(1 for row in rows if not row["read"])
        return {"notices":[],"messageList":rows,"list":rows,"count":len(rows),"totalCount":len(rows),"newCount":unread,"boardNewCount":unread}

    def mail_board_new_count(self,limit=100):
        return {"count":min(99,sum(1 for row in self.mail_board_rows(limit) if not row["read"]))}

    def mark_mail_read(self,board_message_id):
        return self.domain.mark_mail_read(self.global_player_id,int(board_message_id))

    def mark_all_mail_read(self):
        return self.domain.mark_all_mail_read(self.global_player_id)

    def reward_callback(self,match_id,result):
        """Idempotent explicit-file callback; never reads REQUEST_PROFILE."""
        with self._lock:
            state=_read(self.progression_path); ledger=state.setdefault("federationRewards",{})
            if match_id in ledger: return False
            account=state.setdefault("account",{}); won=result.get("winner")=="challenger"
            account["battlePoint"]=int(account.get("battlePoint",0))+(20 if won else 3)
            account["gold"]=account["money"]=int(account.get("gold",account.get("money",0)))+(100 if won else 25)
            ledger[match_id]={"winner":result.get("winner"),"battlePoint":20 if won else 3,"gold":100 if won else 25}
            _write(self.progression_path,state); return True
