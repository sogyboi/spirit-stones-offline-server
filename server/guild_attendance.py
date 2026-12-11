"""Native next-day Giftbox attendance, using explicit local five-tier amounts."""
from copy import deepcopy
import hashlib
import json

POLICY='local-next-day-five-tier-v1'

class API:
    def __init__(self,namespace):self.namespace=namespace
    def __getattr__(self,key):return self.namespace[key]

def day(a,now=None):
    now=a.time.time() if now is None else now
    return a.time.strftime('%Y-%m-%d',a.time.localtime(now))

def profile_days(progress):
    return progress.setdefault('modes',{}).setdefault('guildAttendance',{}).setdefault('days',{})

def close_days(state,today):
    for guild in {**state.get('disbandedGuilds',{}),**state.get('guilds',{})}.values():
        for date,record in guild.get('attendanceDays',{}).items():
            if date>=today or record.get('closed'):continue
            count=len(record.get('participants',{}))
            tiers=[r for r in record['rewardTable'] if int(r['attendanceCount'])<=count]
            selected=max(tiers,key=lambda r:int(r['attendanceCount'])) if tiers else None
            record.update(closed=True,attendanceCount=count,closedOn=today,finalReward=deepcopy(selected))
            record['resultHash']=hashlib.sha256(json.dumps({k:v for k,v in record.items()
                if k!='resultHash'},sort_keys=True).encode()).hexdigest()

def settle(namespace,state,progress,profile_id,today=None):
    a=API(namespace);today=today or day(a);queued=[]
    close_days(state,today)
    for date,entry in profile_days(progress).items():
        if date>=today or entry.get('issued') or entry.get('legacyImmediatePaid'):continue
        key=str(entry.get('guildKey',''))
        guild=state.get('guilds',{}).get(key) or state.get('disbandedGuilds',{}).get(key,{})
        record=guild.get('attendanceDays',{}).get(date)
        if not isinstance(record,dict):
            entry['pendingReason']='Original attendance-day evidence unavailable'
            continue
        if str(profile_id) not in record.get('participants',{}):
            entry['pendingReason']='Profile missing from original attendance-day evidence'
            continue
        reward=record.get('finalReward') or {}
        amount=max(0,int(reward.get('rewardCount',0)))
        identity='guild-attendance:%s:%s:%s'%(key,date,profile_id)
        pending=progress.setdefault('mail',{}).setdefault('pendingGifts',[])
        if amount and identity not in {str(r.get('giftId')) for r in pending if isinstance(r,dict)}:
            now=int(a.time.time());expires=now+14*86400
            pending.append({'giftId':identity,'seq':a.pending_giftbox_seq(identity,pending),
                'kind':'gold','gold':amount,'amount':amount,'title':'Guild Check-in Reward',
                'createdAt':a.now_text(now),'expiresAt':a.now_text(expires),'expiresAtUnix':expires})
            queued.append(identity)
        entry.update(issued=True,giftId=identity,reward=deepcopy(reward),
                     attendanceCount=record['attendanceCount'],resultHash=record['resultHash'],issuedOn=today)
        entry.pop('pendingReason',None)
    return {'queuedAttendanceGifts':queued}

def check_in(namespace,state,progress,profiles,profile_id):
    a=API(namespace);now=int(a.time.time());today=day(a,now)
    settle(namespace,state,progress,profile_id,today)
    key,guild,member=a.require_guild_member(state,profile_id)
    days=profile_days(progress)
    record=guild.setdefault('attendanceDays',{}).get(today)
    if record is None:
        # Already marked members predate this policy and have received the old
        # immediate grant. Never pay those historical check-ins a second time.
        legacy={str(pid):{'legacyImmediatePaid':True} for pid,row in guild.get('members',{}).items()
                if str(row.get('attendedDate'))==today}
        record={'policy':POLICY,'day':today,'guildKey':key,'guildName':str(guild.get('name','Guild')),
                'guildLevel':int(guild.get('level',1)),
                'rewardTable':a.guild_attendance_reward_rows(guild.get('level',1)),
                'participants':legacy,'closed':False}
        guild['attendanceDays'][today]=record
    prior=days.get(today)
    legacy_entry=record['participants'].get(str(profile_id),{}).get('legacyImmediatePaid',False)
    legacy_list=today in progress.get('modes',{}).get('guildAttendance',{}).get('claimedDays',[])
    already=bool(prior or legacy_entry or legacy_list or record.get('closed'))
    if prior is None and (legacy_entry or legacy_list):
        days[today]={'guildKey':key,'policy':'legacy-immediate','legacyImmediatePaid':True}
    elif not already:
        days[today]={'guildKey':key,'policy':POLICY,'issued':False,'checkedInAt':a.now_text(now)}
        record['participants'][str(profile_id)]={'checkedInAt':a.now_text(now),'legacyImmediatePaid':False}
    # One account can help and earn from one guild per local day. Leaving or
    # being removed cannot create another entitlement in a replacement guild.
    selected=days.get(today,{})
    if str(selected.get('guildKey'))==key:
        member['attendedDate']=today
    payload=a.guild_payload_from_state(state,progress,profiles,attendance_day=today)
    count=len(record['participants'])
    payload.update(attend=not already,memberCount=len(guild.get('members',{})),attendanceCount=count,
        rewardTable=deepcopy(record['rewardTable']),
        reward={'card':[],'item':[],'stone':[],'gold':0,'gem':0},
        gem=int(progress.get('account',{}).get('gem',0)),
        attendancePolicy={'id':POLICY,'delivery':'Giftbox after the local day closes',
            'tierAmounts':'existing local five-tier policy; original backend amounts not recovered',
            'oneGuildPerAccountPerDay':True})
    return payload

def has_due(namespace,progress):
    today=day(API(namespace))
    return any(date<today and not row.get('issued') and not row.get('legacyImmediatePaid')
               for date,row in progress.get('modes',{}).get('guildAttendance',{}).get('days',{}).items())
