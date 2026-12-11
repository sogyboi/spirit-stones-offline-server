"""Profile-bound earned Guild Battle results survive membership replacement."""
from copy import deepcopy
import hashlib
import json

class API:
    def __init__(self,namespace):self.namespace=namespace
    def __getattr__(self,key):return self.namespace[key]

def remember(namespace,battle,session,entity,chest_entity,guild_key,shared):
    a=API(namespace)
    identity='%s:%s'%(entity,int(shared['epoch']))
    battle.setdefault('enteredRounds',{}).setdefault(identity,{
        'entity':entity,'chestEntity':chest_entity,'epoch':int(shared['epoch']),
        'guildKey':str(guild_key),'profileId':a.current_profile_id(),
        'openedAt':int(shared.get('opened_at',0)),'closesAt':int(shared.get('closes_at',0)),
        'myCreature':deepcopy(battle.get('myCreature',{})),
        'enemyCreature':deepcopy(session.get('creature') or battle.get('enemyCreature',{})),
        'target':int(shared['target']),'membershipGeneration':session.get('membershipGeneration'),
        'policy':'configured-win50-loss25-gem-rank1-win100-loss25-gold-v1'})
    return identity

def discover_legacy(namespace,battle,guild_state):
    """Recover only epochs already represented in the current or archived guild."""
    a=API(namespace);profile=a.current_profile_id();authority=a.shared_authority()
    entries=battle.setdefault('enteredRounds',{})
    guilds={**guild_state.get('disbandedGuilds',{}),**guild_state.get('guilds',{})}
    for key,guild in guilds.items():
        for version,projection in guild.get('battleCreatureRounds',{}).items():
            entity='guild-battle:%s:v%s'%(key,version)
            identity='%s:%s'%(entity,version)
            if identity in entries:continue
            try: receipt=authority.reward_receipt(entity,'guild_battle',int(version),profile,require_cleared=False)
            except ValueError:continue
            # Current members can view their guild's previous result without
            # earning a participation grant. Old guild recovery requires an
            # actual contribution; membership history alone never awards it.
            if not receipt.get('eligible') and str(guild_state.get('memberships',{}).get(profile))!=str(key):continue
            entries[identity]={'entity':entity,'chestEntity':'guild-chest:%s:v%s'%(key,version),
                'epoch':int(version),'guildKey':str(key),'profileId':profile,
                'openedAt':int(projection.get('openedAt',0)),'closesAt':int(projection.get('closesAt',0)),
                'myCreature':deepcopy(projection.get('myCreature') or a.guild_creatures.defender(guild)),
                'enemyCreature':deepcopy(projection.get('creature') or a.guild_creatures.rival(legacy=True)),
                'target':int(projection.get('target',4000)),
                'policy':'configured-win50-loss25-gem-rank1-win100-loss25-gold-v1','legacyRecovered':True}

def freeze(namespace,battle,entry):
    a=API(namespace)
    if entry.get('final'):return entry['final']
    authority=a.shared_authority();entity=entry['entity'];epoch=entry['epoch'];profile=a.current_profile_id()
    with authority.lock:
        authority.settle_expired(entity)
        receipt=authority.reward_receipt(entity,'guild_battle',epoch,profile,require_cleared=False)
        terminal=authority._shared_pve_round(entity,'guild_battle',epoch)
        if receipt['state']!='closed':return None
        ranked=authority.ranking(entity,'guild_battle',epoch)['rows']
        chest=authority.settle_expired(entry.get('chestEntity',''))
        fully_closed=bool(chest and chest.get('state')=='closed')
    cleared=bool(terminal.get('cleared')) or terminal.get('final_outcome')=='cleared'
    profiles=a.guild_profiles();rows=[]
    for source in ranked:
        meta=profiles.get(str(source.get('profile_id')),{})
        rows.append({'level':max(1,int(meta.get('level',1))),'rank':int(source['rank']),
            'damage':max(0,int(source.get('amount',0))),
            'nick':str(source.get('nick') or meta.get('nick') or source.get('profile_id')),
            'frCode':str(source.get('friend_code') or meta.get('frCode') or source.get('profile_id')),
            'reward':{'rewardType':3,'rewardCount':(100 if cleared else 25) if int(source['rank'])==1 else 0}})
    eligible=bool(receipt.get('eligible') and int(receipt.get('rank',0))>0)
    context={'eligible':eligible,'reason':'' if eligible else 'no-contribution',
        'gem':(50 if cleared else 25) if eligible else 0,
        'gold':(100 if cleared else 25) if eligible and int(receipt.get('rank',0))==1 else 0,
        'rewardPolicy':entry['policy'],'rank':int(receipt.get('rank',0)),
        'damage':int(receipt.get('contribution',0)),'epoch':epoch,'entity':entity,
        'guildKey':entry['guildKey'],'roundVersion':epoch,
        'availableAt':int(entry.get('closesAt',0)), 'delivery':'Giftbox during the battle off-day',
        'claimKey':'%s:%s:%s'%(entity,epoch,profile),'final':fully_closed}
    display={'myCreature':deepcopy(entry['myCreature']),'enemyCreature':deepcopy(entry['enemyCreature']),
        'myMaxHp':int(entry['myCreature'].get('hp',1000)),'myHp':int(entry['myCreature'].get('hp',1000)),
        'enemyMaxHp':int(terminal['target']),'enemyHp':int(terminal['remaining']),'chestPoint':0}
    if chest:display['chestPoint']=int(chest.get('contributionTotal',0))
    final={'context':context,'rows':rows,'win':int(cleared),'myData':a.guild_war_row(display),
           'enemyData':a.guild_war_row(display,enemy=True),'closedAt':entry.get('closesAt',0),
           'resultFinal':fully_closed}
    final['resultHash']=hashlib.sha256(json.dumps(final,sort_keys=True).encode()).hexdigest()
    # A cleared enemy still allows already-paid entrants to hit the chest.
    # Before both lanes close this is a fresh preview, never a durable final.
    if fully_closed:entry['final']=final
    return final

def refresh(namespace,state,guild_state):
    battle=state.setdefault('modes',{}).setdefault('guildBattle',{})
    discover_legacy(namespace,battle,guild_state)
    finals=[]
    for entry in battle.setdefault('enteredRounds',{}).values():
        if API(namespace).guild_battle_federation_route_status().get('mode')!='LOCAL_ONLY':
            a=API(namespace)
            a.reconcile_shared_encounter_federated_attestations(a.shared_authority(),battle,
                'guild_battle',entry['entity'],entry['epoch'])
        try: final=freeze(namespace,battle,entry)
        except ValueError:
            entry['pendingReason']='Original Guild Battle authority evidence unavailable'
            continue
        if final:finals.append(final)
    return sorted(finals,key=lambda f:(f['closedAt'],f['context']['entity'],f['context']['epoch']))

def context(namespace,state,guild_state,entry_entity=None,latest=False):
    finals=refresh(namespace,state,guild_state)
    if entry_entity:finals=[f for f in finals if f['context']['entity']==entry_entity]
    if not finals:return {'eligible':False,'reason':'battle-not-closed','gem':0,'rank':0,'claimKey':''}
    if latest:return deepcopy(finals[-1]['context'])
    claims=set(state.get('modes',{}).get('guildBattle',{}).get('rewardClaims',[]))
    unclaimed=[f for f in finals if f['context']['eligible'] and f['context']['claimKey'] not in claims]
    return deepcopy((unclaimed or finals)[0 if unclaimed else -1]['context'])
