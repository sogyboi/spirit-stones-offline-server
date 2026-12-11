"""Central OG-route authority backed by the federation shared-state reducer.

The original HTTP routes run on one authoritative server, while the lower
level reducer is also used by federated Android homes.  This adapter gives the
OG routes a small, thread-safe API without weakening the reducer's invariants:
shared events contain encounter damage only and can never carry rewards.
"""
import hashlib
import hmac
import json
import os
import sqlite3
import threading
import time
import urllib.parse

from federation_domains import global_player_id, split_player_id
from federation_shared_systems import (
    MAX_TTL,
    MIN_TTL,
    PROTOCOL_VERSION,
    SharedSystemsEngine,
    canonical_contribution_id,
)
from federation_store import FederationStore, canonical_json, event_hash


SHARED_PVE_CONTRACT_VERSION = 'shared-pve-v1'
SHARED_PVE_SYSTEM_TYPES = frozenset((
    'guild_battle', 'world_boss', 'raid', 'hellgate',
))


class LocalSharedAuthority:
    """Serialize local OG mutations into the durable shared reducer."""

    def __init__(self, path, home_id, clock=time.time):
        self.path = os.path.abspath(path)
        requested_home = str(home_id)
        self.clock = clock
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self.store = FederationStore(self.path, clock=clock)
        persisted_home = self.store.db.execute(
            "SELECT value FROM settings WHERE key='shared_route_home_id'"
        ).fetchone()
        if persisted_home is None:
            tables = {
                str(row[0]) for row in self.store.db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            authorities = set()
            if 'shared_rounds' in tables:
                authorities.update(
                    str(row[0]) for row in self.store.db.execute(
                        "SELECT DISTINCT authority FROM shared_rounds"
                    ) if str(row[0])
                )
            if 'shared_guilds' in tables:
                authorities.update(
                    str(row[0]) for row in self.store.db.execute(
                        "SELECT DISTINCT authority FROM shared_guilds"
                    ) if str(row[0])
                )
            # Preserve pre-federation installs in place. A legacy database with
            # durable rounds keeps its original local authority rather than
            # reinterpreting it as an untrusted peer after an app upgrade.
            effective_home = (
                next(iter(authorities)) if len(authorities) == 1
                else requested_home
            )
            self.store.db.execute(
                "INSERT INTO settings(key,value) VALUES('shared_route_home_id',?)",
                (effective_home,),
            )
        else:
            effective_home = str(persisted_home[0])
        self.requested_home_id = requested_home
        self.home_id = effective_home
        self.engine = SharedSystemsEngine(self.store, self.home_id, clock=clock)
        self.lock = threading.RLock()
        self.store.db.executescript("""
        CREATE TABLE IF NOT EXISTS shared_route_metrics(
          contribution_id TEXT PRIMARY KEY,
          profile_id TEXT NOT NULL,
          secondary_amount INTEGER NOT NULL DEFAULT 0,
          nick TEXT NOT NULL DEFAULT '',
          friend_code TEXT NOT NULL DEFAULT '',
          submitted_amount INTEGER NOT NULL DEFAULT 0,
          client_sequence INTEGER,
          global_sequence INTEGER,
          request_hash TEXT NOT NULL DEFAULT '',
          reward_attested INTEGER NOT NULL DEFAULT 1 CHECK(reward_attested IN (0,1)),
          authority_accepted INTEGER NOT NULL DEFAULT 0 CHECK(authority_accepted IN (0,1))
        );
        CREATE TABLE IF NOT EXISTS shared_route_sequences(
          entity_id TEXT PRIMARY KEY,
          epoch INTEGER NOT NULL,
          next_sequence INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS shared_reward_receipts(
          receipt_id TEXT PRIMARY KEY,
          entity_id TEXT NOT NULL,
          system_type TEXT NOT NULL,
          epoch INTEGER NOT NULL,
          profile_id TEXT NOT NULL DEFAULT '',
          player_id TEXT NOT NULL,
          contribution INTEGER NOT NULL,
          secondary_contribution INTEGER NOT NULL DEFAULT 0,
          rank INTEGER NOT NULL,
          target INTEGER NOT NULL,
          final_total INTEGER NOT NULL,
          state TEXT NOT NULL CHECK(state='closed'),
          outcome TEXT NOT NULL,
          cleared INTEGER NOT NULL CHECK(cleared IN (0,1)),
          closed_at INTEGER NOT NULL,
          UNIQUE(entity_id,system_type,epoch,player_id)
        );
        CREATE INDEX IF NOT EXISTS shared_reward_receipt_round
          ON shared_reward_receipts(entity_id,system_type,epoch);
        CREATE TABLE IF NOT EXISTS shared_projection_events(
          event_id TEXT PRIMARY KEY,
          event_hash TEXT NOT NULL,
          source_home TEXT NOT NULL,
          authority_home TEXT NOT NULL,
          projected_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS shared_projection_cursors(
          source_id TEXT NOT NULL,
          authority_home TEXT NOT NULL,
          last_sequence INTEGER NOT NULL,
          updated_at INTEGER NOT NULL,
          PRIMARY KEY(source_id,authority_home)
        );
        CREATE TABLE IF NOT EXISTS local_raid_directory(
          raid_key TEXT PRIMARY KEY,
          owner_profile TEXT NOT NULL,
          opened_at INTEGER NOT NULL,
          closes_at INTEGER NOT NULL,
          policy_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS local_raid_directory_owner
          ON local_raid_directory(owner_profile,closes_at);
        CREATE TABLE IF NOT EXISTS local_raid_support_uses(
          profile_id TEXT NOT NULL,
          friend_code TEXT NOT NULL,
          local_day TEXT NOT NULL,
          contribution_id TEXT NOT NULL UNIQUE,
          amount INTEGER NOT NULL,
          PRIMARY KEY(profile_id,friend_code,local_day)
        );
        """)
        metric_columns = {
            str(row[1]) for row in self.store.db.execute(
                'PRAGMA table_info(shared_route_metrics)')
        }
        if 'reward_attested' not in metric_columns:
            self.store.db.execute("""
                ALTER TABLE shared_route_metrics
                ADD COLUMN reward_attested INTEGER NOT NULL DEFAULT 1
            """)
        if 'authority_accepted' not in metric_columns:
            self.store.db.execute("""
                ALTER TABLE shared_route_metrics
                ADD COLUMN authority_accepted INTEGER NOT NULL DEFAULT 0
            """)
            # Preserve only contributions that this route store itself
            # authoritatively accepted. Historical speculative JOIN rows stay
            # fail-closed until an authority-signed acceptance fact arrives.
            self.store.db.execute("""
                UPDATE shared_route_metrics
                   SET authority_accepted=1
                 WHERE contribution_id IN (
                   SELECT c.contribution_id
                     FROM shared_contributions c
                     JOIN shared_rounds r
                       ON r.entity_id=c.entity_id AND r.epoch=c.epoch
                    WHERE r.authority=?
                 )
            """, (self.home_id,))

    def close(self):
        with self.lock:
            self.store.close()

    def _event(self, kind, entity_id, epoch, payload, origin=None, created_at=None,
               expires_at=None):
        created = int(self.clock()) if created_at is None else int(created_at)
        expires = created + MAX_TTL if expires_at is None else int(expires_at)
        expires = max(created + MIN_TTL, min(created + MAX_TTL, expires))
        origin = str(origin or self.home_id)
        digest = event_hash(origin, self.home_id, kind, entity_id, epoch, payload)
        identity = canonical_json({
            'kind': kind, 'entity': entity_id, 'epoch': int(epoch),
            'origin': origin, 'payload': payload,
        })
        return {
            'event_id': 'sharedlocal1.' + hashlib.sha256(identity.encode('utf-8')).hexdigest(),
            'event_hash': digest,
            'origin': origin,
            'destination': self.home_id,
            'kind': kind,
            'entity_id': entity_id,
            'entity_version': int(epoch),
            'created_at': created,
            'expires_at': expires,
            'payload': payload,
        }

    def _transaction(self, operation):
        with self.lock:
            self.store.db.execute('BEGIN IMMEDIATE')
            try:
                result = operation()
                self.store.db.execute('COMMIT')
                return result
            except Exception:
                self.store.db.execute('ROLLBACK')
                raise

    def _snapshot_unlocked(self, entity_id):
        snapshot = self.engine.round_snapshot(str(entity_id))
        if snapshot is None:
            return None
        result = dict(snapshot)
        target = int(result['target'])
        total = int(result['contributionTotal'])
        result['remaining'] = max(0, target - total)
        result['cleared'] = bool(
            result['state'] == 'closed' and result.get('final_outcome') == 'cleared'
        ) or total >= target
        return result

    def snapshot(self, entity_id):
        with self.lock:
            return self._snapshot_unlocked(entity_id)

    def project_federation(self, source_path, authority_home=None):
        """Replay authenticated federation reductions into this route store.

        The source and destination databases deliberately remain separate.
        ``shared_projection_queue`` is populated in the same transaction as
        the signature-verified source reduction. Replaying those exact signed
        envelopes through the same reducer preserves authority, epoch,
        collision, and peer-economy rejection rules without copying tables.
        """
        source_path = os.path.abspath(str(source_path))
        authority_home = str(authority_home or self.home_id)
        if source_path == self.path:
            raise ValueError('federation projection source must be a separate database')
        if not os.path.isfile(source_path):
            return {'projected': 0, 'duplicates': 0, 'source': source_path}
        source_uri = 'file:' + urllib.parse.quote(
            source_path.replace('\\', '/'), safe='/:') + '?mode=ro'
        source = sqlite3.connect(
            source_uri, uri=True, timeout=30, isolation_level=None,
        )
        source.row_factory = sqlite3.Row
        source.execute('PRAGMA busy_timeout=30000')
        try:
            source.execute('BEGIN')
            tables = {
                str(row[0]) for row in source.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            required = {
                'settings', 'events', 'shared_processed',
                'shared_projection_queue',
            }
            if not required.issubset(tables):
                raise RuntimeError('federation shared projection queue is unavailable')
            source_id_row = source.execute("""
                SELECT value FROM settings
                 WHERE key='shared_projection_source_id'
            """).fetchone()
            if source_id_row is None or not str(source_id_row[0]):
                raise RuntimeError('federation shared projection source ID is unavailable')
            source_id = str(source_id_row[0])
            with self.lock:
                cursor_row = self.store.db.execute("""
                    SELECT last_sequence FROM shared_projection_cursors
                     WHERE source_id=? AND authority_home=?
                """, (source_id, authority_home)).fetchone()
            last_sequence = (
                max(0, int(cursor_row['last_sequence']))
                if cursor_row is not None else 0
            )
            queued = source.execute("""
                SELECT q.sequence,q.event_id,q.event_hash,q.envelope,q.accepted_at
                  FROM shared_projection_queue q
                  JOIN shared_processed p ON p.event_id=q.event_id
                  JOIN events e
                    ON e.event_id=q.event_id AND e.event_hash=q.event_hash
                 WHERE q.sequence>?
                 ORDER BY q.sequence
            """, (last_sequence,)).fetchall()
            invalid_new_rows = int(source.execute("""
                SELECT COUNT(*)
                  FROM shared_projection_queue q
                  LEFT JOIN shared_processed p ON p.event_id=q.event_id
                  LEFT JOIN events e ON e.event_id=q.event_id
                 WHERE q.sequence>?
                   AND (p.event_id IS NULL OR e.event_id IS NULL
                        OR e.event_hash<>q.event_hash)
            """, (last_sequence,)).fetchone()[0])
            if invalid_new_rows:
                raise RuntimeError(
                    'federation shared projection queue lost immutable event binding')
            if not queued:
                return {
                    'projected': 0,
                    'duplicates': 0,
                    'ignoredAuthority': 0,
                    'authority': authority_home,
                    'source': source_path,
                    'sourceId': source_id,
                    'lastSequence': last_sequence,
                }

            def operation():
                projected = 0
                duplicates = 0
                ignored_authority = 0
                advanced_sequence = last_sequence
                for row in queued:
                    event_id = str(row['event_id'])
                    event_digest = str(row['event_hash'])
                    prior = self.store.db.execute("""
                        SELECT event_hash,source_home,authority_home
                          FROM shared_projection_events WHERE event_id=?
                    """, (event_id,)).fetchone()
                    if prior is not None:
                        if (not hmac.compare_digest(str(prior['event_hash']), event_digest)
                                or str(prior['source_home']) != self.home_id):
                            raise ValueError('shared projection event identity collision')
                        duplicates += 1
                        advanced_sequence = int(row['sequence'])
                        continue
                    envelope = json.loads(str(row['envelope']))
                    if (str(envelope.get('event_id')) != event_id
                            or not hmac.compare_digest(
                                str(envelope.get('event_hash')), event_digest)):
                        raise ValueError('shared projection queue envelope mismatch')
                    try:
                        envelope['signature'] = bytes.fromhex(
                            str(envelope.get('signature') or ''))
                    except ValueError as exc:
                        raise ValueError(
                            'shared projection signature is not canonical hex'
                        ) from exc
                    origin = str(envelope.get('origin') or '')
                    destination = str(envelope.get('destination') or '')
                    if origin != self.home_id and destination != self.home_id:
                        raise PermissionError(
                            'shared projection event is unrelated to local home')
                    payload = envelope.get('payload') or {}
                    if str(payload.get('authority') or '') != authority_home:
                        ignored_authority += 1
                        advanced_sequence = int(row['sequence'])
                        continue

                    def attested(candidate_id, candidate_hash):
                        return (
                            hmac.compare_digest(str(candidate_id), event_id)
                            and hmac.compare_digest(
                                str(candidate_hash), event_digest)
                        )

                    self.engine.receive_projected(
                        envelope, attested, accepted_at=int(row['accepted_at']))
                    if str(envelope.get('kind') or '') in (
                            'guild_battle.contribution',
                            'guild_battle.contribution.accepted',
                            'encounter.contribution',
                            'encounter.contribution.accepted'):
                        player_id = str(payload.get('playerId') or '')
                        player_home, profile_id = split_player_id(player_id)
                        if player_home != str(payload.get('playerHome') or ''):
                            raise PermissionError(
                                'projected contribution player identity mismatch')
                        contribution_id = str(payload.get('contributionId') or '')
                        metric = self.store.db.execute("""
                            SELECT profile_id,authority_accepted
                              FROM shared_route_metrics
                             WHERE contribution_id=?
                        """, (contribution_id,)).fetchone()
                        accepted_fact = str(envelope.get('kind') or '') in (
                            'guild_battle.contribution.accepted',
                            'encounter.contribution.accepted',
                        )
                        authority_accepted = int(
                            accepted_fact
                            or (
                                str(payload.get('authority') or '') == self.home_id
                                and origin == self.home_id
                            )
                        )
                        if metric is None:
                            self.store.db.execute("""
                                INSERT INTO shared_route_metrics(
                                  contribution_id,profile_id,secondary_amount,
                                  nick,friend_code,submitted_amount,
                                  client_sequence,global_sequence,request_hash,
                                  reward_attested,authority_accepted
                                ) VALUES(?,?,?,'','',?,NULL,NULL,'',0,?)
                            """, (
                                contribution_id,
                                profile_id if player_home == self.home_id else '',
                                (int(payload.get('blockCount', 0))
                                 if payload.get('encounterType') == 'world_boss'
                                 else 0),
                                max(0, int(payload.get('amount') or 0)),
                                authority_accepted,
                            ))
                        elif (player_home == self.home_id
                              and str(metric['profile_id']) not in ('', profile_id)):
                            raise ValueError(
                                'projected contribution profile collision')
                        elif (accepted_fact
                              and int(metric['authority_accepted']) == 0):
                            self.store.db.execute("""
                                UPDATE shared_route_metrics
                                   SET authority_accepted=1
                                 WHERE contribution_id=?
                            """, (contribution_id,))
                        if payload.get('encounterType') == 'world_boss':
                            # receive_projected already validated the signed
                            # payload and canonical contribution collision.
                            # Never fill this from pending local route metadata.
                            self.store.db.execute("""
                                UPDATE shared_route_metrics
                                   SET secondary_amount=?
                                 WHERE contribution_id=?
                            """, (int(payload.get('blockCount', 0)), contribution_id))
                    if str(envelope.get('kind') or '').endswith('.close'):
                        current = self._snapshot_unlocked(
                            str(envelope.get('entity_id') or ''))
                        self._persist_reward_receipts_unlocked(current)
                    self.store.db.execute("""
                        INSERT INTO shared_projection_events(
                          event_id,event_hash,source_home,authority_home,projected_at
                        ) VALUES(?,?,?,?,?)
                    """, (
                        # Bind the ledger to the event's authority, not the
                        # currently selected HOST/JOIN authority. Historical
                        # rows remain harmless across mode changes.
                        event_id, event_digest, self.home_id,
                        str(payload.get('authority') or ''),
                        int(self.clock()),
                    ))
                    projected += 1
                    advanced_sequence = int(row['sequence'])

                for row in self.store.db.execute(
                        "SELECT entity_id FROM shared_rounds WHERE state='closed'"):
                    self._persist_reward_receipts_unlocked(
                        self._snapshot_unlocked(str(row['entity_id'])))
                self.store.db.execute("""
                    INSERT INTO shared_projection_cursors(
                      source_id,authority_home,last_sequence,updated_at
                    ) VALUES(?,?,?,?)
                    ON CONFLICT(source_id,authority_home) DO UPDATE SET
                      last_sequence=excluded.last_sequence,
                      updated_at=excluded.updated_at
                """, (
                    source_id, authority_home, advanced_sequence,
                    int(self.clock()),
                ))
                return {
                    'projected': projected,
                    'duplicates': duplicates,
                    'ignoredAuthority': ignored_authority,
                    'authority': authority_home,
                    'source': source_path,
                    'sourceId': source_id,
                    'lastSequence': advanced_sequence,
                }

            return self._transaction(operation)
        finally:
            try:
                source.execute('ROLLBACK')
            except sqlite3.Error:
                pass
            source.close()

    def attest_projected_contribution(self, contribution_id, profile_id,
                                       request_hash):
        """Bind projected score evidence to a real local route transaction.

        Federation acceptance/test APIs can create valid score events, but they
        cannot grant local rewards. A route adapter may call this only after it
        has validated the OG session/entry debit and derived the exact request
        hash. Exact retries are harmless and conflicting attestations fail.
        """
        contribution_id = str(contribution_id)
        profile_id = str(profile_id)
        request_hash = str(request_hash)
        if not request_hash or len(request_hash) > 128:
            raise ValueError('local reward attestation requires a request hash')
        expected_player = global_player_id(self.home_id, profile_id)

        def operation():
            row = self.store.db.execute("""
                SELECT c.player_id,m.profile_id,m.request_hash,
                       m.reward_attested,m.authority_accepted
                  FROM shared_contributions c
                  JOIN shared_route_metrics m
                    ON m.contribution_id=c.contribution_id
                 WHERE c.contribution_id=?
            """, (contribution_id,)).fetchone()
            if row is None or str(row['player_id']) != expected_player:
                raise PermissionError(
                    'local reward attestation does not own this contribution')
            if int(row['authority_accepted']) != 1:
                raise PermissionError(
                    'local reward attestation awaits signed authority acceptance')
            prior_hash = str(row['request_hash'] or '')
            if int(row['reward_attested']) == 1:
                if prior_hash and not hmac.compare_digest(
                        prior_hash, request_hash):
                    raise ValueError('local reward attestation collision')
                return False
            if prior_hash and not hmac.compare_digest(prior_hash, request_hash):
                raise ValueError('local reward attestation collision')
            self.store.db.execute("""
                UPDATE shared_route_metrics
                   SET profile_id=?,request_hash=?,reward_attested=1
                 WHERE contribution_id=?
            """, (profile_id, request_hash, contribution_id))
            return True

        return self._transaction(operation)

    def _reward_receipt_id(self, entity_id, epoch, player_id):
        return '%s:%s:e%s:%s' % (
            SHARED_PVE_CONTRACT_VERSION, str(entity_id), int(epoch),
            str(player_id),
        )

    def _persist_reward_receipts_unlocked(self, current):
        """Freeze closed-round reward evidence before its row can rotate.

        This runs inside the same BEGIN IMMEDIATE transaction as contribution
        and close reduction. Contributions remain the durable score source;
        this additive table preserves the terminal outcome/rank metadata that
        ``shared_rounds`` replaces when the next epoch opens.
        """
        if not isinstance(current, dict) or current.get('state') != 'closed':
            return 0
        entity_id = str(current.get('entity_id') or '')
        system_type = str(current.get('system_type') or '')
        if system_type not in SHARED_PVE_SYSTEM_TYPES:
            return 0
        epoch = max(1, int(current.get('epoch') or 1))
        target = max(1, int(current.get('target') or 1))
        final_total = max(0, int(
            current.get('final_total', current.get('contributionTotal', 0)) or 0
        ))
        outcome = str(current.get('final_outcome') or '')
        cleared = 1 if outcome == 'cleared' or final_total >= target else 0
        closed_at = int(self.clock())
        inserted = 0
        for rank, source in enumerate(self.ranking_rows(entity_id, epoch), start=1):
            player_id = str(source.get('player_id') or '')
            if not player_id:
                continue
            cursor = self.store.db.execute("""
                INSERT OR IGNORE INTO shared_reward_receipts(
                  receipt_id,entity_id,system_type,epoch,profile_id,player_id,
                  contribution,secondary_contribution,rank,target,final_total,
                  state,outcome,cleared,closed_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, (
                self._reward_receipt_id(entity_id, epoch, player_id),
                entity_id, system_type, epoch,
                str(source.get('profile_id') or ''), player_id,
                max(0, int(source.get('amount') or 0)),
                max(0, int(source.get('secondary_amount') or 0)),
                rank, target, final_total, 'closed', outcome, cleared, closed_at,
            ))
            inserted += max(0, int(cursor.rowcount or 0))
        return inserted

    def _close_expired_unlocked(self, current):
        """Commit an expired open round before callers inspect or rotate it.

        The reducer intentionally rejects contributions outside the signed
        round window.  Without this authority-owned close, that rejection left
        the row marked open forever and made rotation impossible.
        """
        if current is None:
            return current
        if current['state'] != 'open':
            self._persist_reward_receipts_unlocked(current)
            return current
        if int(self.clock()) < int(current['closes_at']):
            return current
        if str(current.get('authority') or '') != self.home_id:
            # A projected peer-owned round remains readable while offline, but
            # only its authenticated authority may publish the terminal event.
            return current
        entity_id = str(current['entity_id'])
        system_type = str(current['system_type'])
        epoch = int(current['epoch'])
        total = int(current['contributionTotal'])
        outcome = 'cleared' if total >= int(current['target']) else 'failed'
        is_guild = system_type == 'guild_battle'
        payload = {
            'protocolVersion': PROTOCOL_VERSION,
            ('battleId' if is_guild else 'encounterId'): entity_id,
            'authority': self.home_id,
            'epoch': epoch,
            'finalTotal': total,
            'outcome': outcome,
        }
        if is_guild:
            payload['guildId'] = str(current.get('guild_id') or '')
            kind = 'guild_battle.close'
        else:
            payload['encounterType'] = system_type
            kind = 'encounter.close'
        self.engine.apply_local(self._event(kind, entity_id, epoch, payload))
        closed = self._snapshot_unlocked(entity_id)
        self._persist_reward_receipts_unlocked(closed)
        return closed

    def settle_expired(self, entity_id):
        """Lazily terminalize one expired round, exactly once."""
        entity_id = str(entity_id)

        def operation():
            return self._close_expired_unlocked(
                self._snapshot_unlocked(entity_id)
            )

        return self._transaction(operation)

    def _open_encounter_unlocked(self, encounter_type, entity_id, epoch,
                                 target, opened, closes):
        payload = {
            'protocolVersion': PROTOCOL_VERSION,
            'encounterId': entity_id,
            'encounterType': encounter_type,
            'authority': self.home_id,
            'epoch': epoch,
            'target': target,
            'openedAt': opened,
            'closesAt': closes,
        }
        self.engine.apply_local(self._event(
            'encounter.open', entity_id, epoch, payload,
            created_at=opened, expires_at=closes,
        ))
        self.store.db.execute(
            'INSERT INTO shared_route_sequences VALUES(?,?,0) '
            'ON CONFLICT(entity_id) DO UPDATE SET epoch=excluded.epoch,next_sequence=0',
            (entity_id, epoch),
        )
        return self._snapshot_unlocked(entity_id)

    def ensure_encounter(self, encounter_type, entity_id, epoch, target,
                         window_seconds=MAX_TTL):
        encounter_type = str(encounter_type)
        entity_id = str(entity_id)
        epoch = max(1, int(epoch))
        target = max(1, int(target))

        def operation():
            current = self._snapshot_unlocked(entity_id)
            current = self._close_expired_unlocked(current)
            if current is not None:
                if int(current['epoch']) == epoch and int(current['target']) == target:
                    return current
                if str(current.get('authority') or '') != self.home_id:
                    raise PermissionError(
                        'awaiting the federated authority for the next encounter epoch')
                if current['state'] != 'closed' or epoch <= int(current['epoch']):
                    raise ValueError('shared encounter identity conflict')
                self._persist_reward_receipts_unlocked(current)
            opened = int(self.clock())
            closes = opened + max(MIN_TTL, min(MAX_TTL, int(window_seconds)))
            return self._open_encounter_unlocked(
                encounter_type, entity_id, epoch, target, opened, closes,
            )

        return self._transaction(operation)

    def ensure_periodic_encounter(self, encounter_type, entity_id, epoch,
                                  target, opened_at, closes_at):
        """Return the current period, settling and advancing older periods.

        ``epoch`` and the exact window are derived by the server from a stable
        wall-clock boundary.  A legacy round that is still legitimately open
        remains active until its signed deadline; once terminal, any missed
        epochs may be skipped and the current one is opened exactly once.
        """
        encounter_type = str(encounter_type)
        entity_id = str(entity_id)
        epoch = max(1, int(epoch))
        target = max(1, int(target))
        opened = int(opened_at)
        closes = int(closes_at)
        now = int(self.clock())
        if opened > now or closes <= now:
            raise ValueError('periodic encounter window is not current')
        if closes <= opened or closes - opened > MAX_TTL:
            raise ValueError('invalid periodic encounter window')

        def operation():
            current = self._close_expired_unlocked(
                self._snapshot_unlocked(entity_id)
            )
            if current is not None:
                if str(current['system_type']) != encounter_type:
                    raise ValueError('shared encounter type conflict')
                current_epoch = int(current['epoch'])
                if current_epoch == epoch:
                    if int(current['target']) != target:
                        raise ValueError('shared encounter target conflict')
                    return current
                if current_epoch > epoch:
                    # A backward wall-clock adjustment must never reopen an
                    # older epoch or duplicate its contribution namespace.
                    return current
                if current['state'] != 'closed':
                    # Migration from a legacy long window: retain it until the
                    # signed deadline, then advance on the next request.
                    return current
                self._persist_reward_receipts_unlocked(current)
                if str(current.get('authority') or '') != self.home_id:
                    # Offline peers retain their most recent signed terminal
                    # snapshot; they never seize authority for a new period.
                    return current
            return self._open_encounter_unlocked(
                encounter_type, entity_id, epoch, target, opened, closes,
            )

        return self._transaction(operation)

    def register_raid_discovery(self, catalog):
        """Persist an immutable catalog intent read from a committed save."""
        key = str(catalog['key'])
        owner = str(catalog['discovererProfileId'])
        opened, closes = int(catalog['openedAtUnix']), int(catalog['closesAtUnix'])
        if (not key.startswith('quest-raid-') or not owner
                or closes <= opened or closes - opened > MAX_TTL):
            raise ValueError('invalid raid discovery catalog')
        payload = canonical_json(catalog)
        def operation():
            prior = self.store.db.execute(
                'SELECT * FROM local_raid_directory WHERE raid_key=?', (key,)
            ).fetchone()
            if prior is not None:
                if str(prior['owner_profile']) != owner:
                    raise ValueError('raid directory ownership collision')
                return json.loads(prior['policy_json'])
            self.store.db.execute(
                'INSERT INTO local_raid_directory VALUES(?,?,?,?,?)',
                (key, owner, opened, closes, payload))
            return json.loads(payload)
        return self._transaction(operation)

    def visible_raid_discoveries(self, owner_profiles, limit=64):
        """Invitation eligibility is derived by the route from current social state."""
        owners = sorted({str(value) for value in owner_profiles if value})
        if not owners:
            return []
        # Bounded native list; expired encounters stay in per-player history.
        with self.lock:
            placeholders = ','.join('?' for _ in owners)
            rows = self.store.db.execute(
                'SELECT policy_json FROM local_raid_directory '
                'WHERE owner_profile IN (' + placeholders + ') AND closes_at>? '
                'ORDER BY opened_at DESC,raid_key LIMIT ?',
                (*owners, int(self.clock()), max(1, min(64, int(limit)))),
            ).fetchall()
            return [json.loads(row['policy_json']) for row in rows]

    def ensure_discovered_raid(self, raid):
        """Opening a lobby never extends a quest discovery's fixed lifetime."""
        entity = 'raid:' + str(raid['key'])
        epoch = max(1, int(raid.get('sharedEpoch', 1)))
        target = max(1, int(raid['maxHp']))
        opened, closes = int(raid['openedAtUnix']), int(raid['closesAtUnix'])
        def operation():
            current = self._close_expired_unlocked(self._snapshot_unlocked(entity))
            if current is not None:
                if int(current['epoch']) != epoch:
                    raise ValueError('discovered raid epoch cannot rotate')
                return current
            if closes <= int(self.clock()):
                raise ValueError('raid discovery expired before entry')
            return self._open_encounter_unlocked(
                'raid', entity, epoch, target, opened, closes)
        return self._transaction(operation)

    def raid_support_used(self, profile_id, friend_code, local_day):
        with self.lock:
            return self.store.db.execute(
                'SELECT 1 FROM local_raid_support_uses '
                'WHERE profile_id=? AND friend_code=? AND local_day=?',
                (str(profile_id), str(friend_code), str(local_day)),
            ).fetchone() is not None

    def rotate_encounter(self, encounter_type, entity_id, target,
                         window_seconds=MAX_TTL):
        """Open the next epoch only after the previous encounter is closed."""
        encounter_type = str(encounter_type)
        entity_id = str(entity_id)
        target = max(1, int(target))

        def operation():
            current = self._snapshot_unlocked(entity_id)
            current = self._close_expired_unlocked(current)
            if current is None:
                raise ValueError('cannot rotate a missing shared encounter')
            if current['state'] == 'open':
                return current
            self._persist_reward_receipts_unlocked(current)
            if str(current.get('authority') or '') != self.home_id:
                raise PermissionError(
                    'only the federated round authority may rotate this encounter')
            epoch = int(current['epoch']) + 1
            opened = int(self.clock())
            closes = opened + max(MIN_TTL, min(MAX_TTL, int(window_seconds)))
            payload = {
                'protocolVersion': PROTOCOL_VERSION,
                'encounterId': entity_id,
                'encounterType': encounter_type,
                'authority': self.home_id,
                'epoch': epoch,
                'target': target,
                'openedAt': opened,
                'closesAt': closes,
            }
            self.engine.apply_local(self._event(
                'encounter.open', entity_id, epoch, payload,
                created_at=opened, expires_at=closes,
            ))
            self.store.db.execute(
                'INSERT INTO shared_route_sequences VALUES(?,?,0) '
                'ON CONFLICT(entity_id) DO UPDATE SET epoch=excluded.epoch,next_sequence=0',
                (entity_id, epoch),
            )
            return self._snapshot_unlocked(entity_id)

        return self._transaction(operation)

    def _ensure_guild_unlocked(self, guild_id, guild_name, profile_id):
        guild_id = str(guild_id)
        row = self.store.db.execute(
            'SELECT authority,epoch,name,state FROM shared_guilds WHERE guild_id=?',
            (guild_id,),
        ).fetchone()
        if row is None:
            payload = {
                'protocolVersion': PROTOCOL_VERSION,
                'guildId': guild_id,
                'authority': self.home_id,
                'epoch': 1,
                'name': str(guild_name)[:80] or guild_id,
            }
            self.engine.apply_local(self._event('guild.create', guild_id, 1, payload))
            row = self.store.db.execute(
                'SELECT authority,epoch,name,state FROM shared_guilds WHERE guild_id=?',
                (guild_id,),
            ).fetchone()
        if tuple(row)[3] != 'active':
            raise PermissionError('shared guild authority mismatch')

        player_id = global_player_id(self.home_id, str(profile_id))
        member = self.store.db.execute(
            'SELECT player_home,state FROM shared_guild_members WHERE guild_id=? AND player_id=?',
            (guild_id, player_id),
        ).fetchone()
        if tuple(row)[0] != self.home_id:
            if member is not None and tuple(member) == (self.home_id, 'active'):
                return player_id
            raise PermissionError(
                'local profile is not an active member of the federated guild')
        if member is None or tuple(member) != (self.home_id, 'active'):
            next_epoch = int(row['epoch']) + 1
            payload = {
                'protocolVersion': PROTOCOL_VERSION,
                'guildId': guild_id,
                'authority': self.home_id,
                'epoch': next_epoch,
                'playerId': player_id,
                'playerHome': self.home_id,
            }
            self.engine.apply_local(self._event(
                'guild.member.join', guild_id, next_epoch, payload,
            ))
        return player_id

    def ensure_guild_battle(self, battle_id, guild_id, guild_name, profile_id,
                            epoch, target, window_seconds=MAX_TTL, *, closes_at=None):
        battle_id = str(battle_id)
        guild_id = str(guild_id)
        epoch = max(1, int(epoch))
        target = max(1, int(target))

        def operation():
            self._ensure_guild_unlocked(guild_id, guild_name, profile_id)
            current = self._snapshot_unlocked(battle_id)
            current = self._close_expired_unlocked(current)
            if current is not None:
                if int(current['epoch']) == epoch and int(current['target']) == target:
                    return current
                if str(current.get('authority') or '') != self.home_id:
                    raise PermissionError(
                        'awaiting the federated authority for the next guild battle')
                if current['state'] != 'closed' or epoch <= int(current['epoch']):
                    raise ValueError('shared guild battle identity conflict')
                self._persist_reward_receipts_unlocked(current)
            opened = int(self.clock())
            closes = opened + max(MIN_TTL, min(MAX_TTL, int(window_seconds)))
            if closes_at is not None:
                # A local weekly calendar has an exact deadline, including an
                # entry during its final minute. Never move an existing row.
                closes = int(closes_at)
                if not opened < closes <= opened + MAX_TTL:
                    raise ValueError('guild calendar deadline is outside the open window')
            payload = {
                'protocolVersion': PROTOCOL_VERSION,
                'battleId': battle_id,
                'guildId': guild_id,
                'authority': self.home_id,
                'epoch': epoch,
                'target': target,
                'openedAt': opened,
                'closesAt': closes,
            }
            self.engine.apply_local(self._event(
                'guild_battle.open', battle_id, epoch, payload,
                created_at=opened, expires_at=closes,
            ))
            return self._snapshot_unlocked(battle_id)

        return self._transaction(operation)

    def contribute(self, entity_id, system_type, epoch, profile_id, nonce, amount,
                   guild_id=None, secondary_amount=0, nick='', friend_code='',
                   expected_sequence=None, request_hash='', raid_support=None):
        """Apply one exact-once contribution and close a cleared round.

        The returned ``applied`` value is the durable value for this nonce, so
        an HTTP retry receives the original result even after other players
        have changed the shared remaining HP.
        """
        entity_id = str(entity_id)
        system_type = str(system_type)
        profile_id = str(profile_id)
        nonce = str(nonce)
        epoch = max(1, int(epoch))
        requested = max(0, int(amount))
        player_id = global_player_id(self.home_id, profile_id)
        contribution_id = canonical_contribution_id(entity_id, epoch, player_id, nonce)
        expected_sequence = (None if expected_sequence is None
                             else max(0, int(expected_sequence)))
        request_hash = str(request_hash or '')

        def operation():
            current = self._snapshot_unlocked(entity_id)
            if current is None or int(current['epoch']) != epoch:
                raise ValueError('shared contribution round is unavailable')
            current = self._close_expired_unlocked(current)
            existing = self.store.db.execute(
                """SELECT c.amount,m.submitted_amount,m.secondary_amount,
                          m.client_sequence,m.global_sequence,m.request_hash
                   FROM shared_contributions c
                   LEFT JOIN shared_route_metrics m
                     ON m.contribution_id=c.contribution_id
                   WHERE c.contribution_id=?""",
                (contribution_id,),
            ).fetchone()
            if existing is not None:
                if request_hash and existing['request_hash'] and request_hash != existing['request_hash']:
                    raise ValueError('shared contribution nonce collision')
                submitted = int(
                    existing['submitted_amount']
                    if existing['submitted_amount'] is not None
                    else existing['amount']
                )
                if not request_hash and requested != submitted:
                    raise ValueError('shared contribution nonce collision')
                return {
                    'applied': int(existing['amount']), 'duplicate': True,
                    'sequence': existing['global_sequence'],
                    'snapshot': self._snapshot_unlocked(entity_id),
                }
            if str(current.get('authority') or '') != self.home_id:
                raise PermissionError(
                    'projected federation round requires a signed transport contribution')
            sequence_row = self.store.db.execute(
                'SELECT epoch,next_sequence FROM shared_route_sequences WHERE entity_id=?',
                (entity_id,),
            ).fetchone()
            if sequence_row is None:
                self.store.db.execute(
                    'INSERT INTO shared_route_sequences VALUES(?,?,0)',
                    (entity_id, epoch),
                )
                next_sequence = 0
            else:
                if int(sequence_row['epoch']) != epoch:
                    raise ValueError('shared sequence epoch conflict')
                next_sequence = int(sequence_row['next_sequence'])
            if expected_sequence is not None and expected_sequence != next_sequence:
                return {
                    'applied': 0, 'duplicate': False,
                    'stale': expected_sequence < next_sequence,
                    'future': expected_sequence > next_sequence,
                    'sequence': next_sequence,
                    'snapshot': current,
                }
            if current['state'] != 'open' or current['remaining'] <= 0 or requested <= 0:
                return {
                    'applied': 0, 'duplicate': False, 'sequence': next_sequence,
                    'snapshot': current,
                }
            support_amount = 0
            support = raid_support if isinstance(raid_support, dict) else {}
            support_friend = str(support.get('friendCode') or '')
            support_day = str(support.get('day') or '')
            if system_type == 'raid' and support_friend and support_day:
                used = self.store.db.execute(
                    'SELECT 1 FROM local_raid_support_uses '
                    'WHERE profile_id=? AND friend_code=? AND local_day=?',
                    (profile_id, support_friend, support_day),
                ).fetchone()
                if used is None:
                    support_amount = min(
                        max(0, int(support.get('attack', 0))),
                        max(0, int(current['target']) // 20))
            applied = min(int(current['remaining']), requested + support_amount)
            support_applied = max(0, applied - min(requested, int(current['remaining'])))
            created = int(self.clock())
            if system_type == 'guild_battle':
                if not guild_id:
                    raise ValueError('guild battle contribution requires guild')
                kind = 'guild_battle.contribution'
                payload = {
                    'protocolVersion': PROTOCOL_VERSION,
                    'battleId': entity_id,
                    'guildId': str(guild_id),
                    'authority': self.home_id,
                    'epoch': epoch,
                    'contributionId': contribution_id,
                    'playerId': player_id,
                    'playerHome': self.home_id,
                    'nonce': nonce,
                    'amount': applied,
                    'createdAt': created,
                }
            else:
                kind = 'encounter.contribution'
                payload = {
                    'protocolVersion': PROTOCOL_VERSION,
                    'encounterId': entity_id,
                    'encounterType': system_type,
                    'authority': self.home_id,
                    'epoch': epoch,
                    'contributionId': contribution_id,
                    'playerId': player_id,
                    'playerHome': self.home_id,
                    'nonce': nonce,
                    'amount': applied,
                    'createdAt': created,
                }
            self.engine.apply_local(self._event(
                kind, entity_id, epoch, payload, origin=self.home_id,
                created_at=created,
            ))
            if support_applied:
                self.store.db.execute(
                    'INSERT INTO local_raid_support_uses VALUES(?,?,?,?,?)',
                    (profile_id, support_friend, support_day,
                     contribution_id, support_applied))
            global_sequence = next_sequence if expected_sequence is not None else None
            self.store.db.execute("""
                INSERT INTO shared_route_metrics(
                  contribution_id,profile_id,secondary_amount,nick,friend_code,
                  submitted_amount,client_sequence,global_sequence,request_hash,
                  authority_accepted
                ) VALUES(?,?,?,?,?,?,?,?,?,1)
            """, (
                contribution_id, profile_id, max(0, int(secondary_amount)),
                str(nick)[:80], str(friend_code)[:80], requested,
                expected_sequence, global_sequence, request_hash,
            ))
            if expected_sequence is not None:
                self.store.db.execute(
                    'UPDATE shared_route_sequences SET next_sequence=? WHERE entity_id=?',
                    (next_sequence + 1, entity_id),
                )
            updated = self._snapshot_unlocked(entity_id)
            if updated['state'] == 'open' and updated['remaining'] <= 0:
                close_kind = ('guild_battle.close' if system_type == 'guild_battle'
                              else 'encounter.close')
                close_payload = {
                    'protocolVersion': PROTOCOL_VERSION,
                    ('battleId' if system_type == 'guild_battle' else 'encounterId'): entity_id,
                    'authority': self.home_id,
                    'epoch': epoch,
                    'finalTotal': int(updated['contributionTotal']),
                    'outcome': 'cleared',
                }
                if system_type == 'guild_battle':
                    close_payload['guildId'] = str(guild_id)
                else:
                    close_payload['encounterType'] = system_type
                self.engine.apply_local(self._event(
                    close_kind, entity_id, epoch, close_payload,
                ))
                updated = self._snapshot_unlocked(entity_id)
                self._persist_reward_receipts_unlocked(updated)
            return {
                'applied': applied, 'duplicate': False,
                'sequence': (next_sequence + 1 if expected_sequence is not None else next_sequence),
                'acceptedSequence': global_sequence,
                'snapshot': updated,
            }

        return self._transaction(operation)

    def _shared_pve_round(self, entity_id, system_type, epoch):
        """Return live or frozen shared-PvE metadata for one exact epoch.

        PvP intentionally does not use this interface. Its season score and
        opponent contracts are independent from the cooperative damage ledger.
        """
        system_type = str(system_type)
        if system_type not in SHARED_PVE_SYSTEM_TYPES:
            raise ValueError('unsupported shared PvE system type')
        entity_id = str(entity_id)
        epoch = max(1, int(epoch))
        current = self._snapshot_unlocked(entity_id)
        if (current is not None
                and str(current.get('system_type') or '') == system_type
                and int(current.get('epoch') or 0) == epoch):
            if current.get('state') == 'closed':
                self._persist_reward_receipts_unlocked(current)
            current['historical'] = False
            return current
        history = self.store.db.execute("""
            SELECT target,final_total,state,outcome,cleared
              FROM shared_reward_receipts
             WHERE entity_id=? AND system_type=? AND epoch=?
             ORDER BY rank ASC LIMIT 1
        """, (entity_id, system_type, epoch)).fetchone()
        if history is None:
            if (current is not None
                    and str(current.get('system_type') or '') != system_type):
                raise ValueError('shared PvE system type conflict')
            raise ValueError('shared PvE epoch is unavailable')
        target = max(1, int(history['target']))
        final_total = max(0, int(history['final_total']))
        return {
            'entity_id': entity_id,
            'system_type': system_type,
            'epoch': epoch,
            'state': str(history['state']),
            'target': target,
            'final_total': final_total,
            'final_outcome': str(history['outcome']),
            'contributionTotal': final_total,
            'remaining': max(0, target - final_total),
            'cleared': bool(history['cleared']),
            'historical': True,
        }

    def ranking(self, entity_id, system_type, epoch):
        """Return the canonical ranking envelope shared by cooperative modes."""
        entity_id = str(entity_id)
        system_type = str(system_type)
        epoch = max(1, int(epoch))
        with self.lock:
            self._shared_pve_round(entity_id, system_type, epoch)
            rows = self.ranking_rows(entity_id, epoch)
            ranked = []
            for rank, source in enumerate(rows, start=1):
                row = dict(source)
                row['rank'] = rank
                ranked.append(row)
            return {
                'contractVersion': SHARED_PVE_CONTRACT_VERSION,
                'systemType': system_type,
                'entityId': entity_id,
                'epoch': epoch,
                'rows': ranked,
            }

    def reward_receipt(self, entity_id, system_type, epoch, profile_id,
                       contribution_id=None, require_cleared=True):
        """Describe reward eligibility without mutating or granting rewards.

        Route-local state remains the exact-once claim ledger because each OG
        endpoint has a different persisted key and payload contract. This
        receipt standardizes the authority proof those ledgers consume.
        """
        entity_id = str(entity_id)
        system_type = str(system_type)
        epoch = max(1, int(epoch))
        profile_id = str(profile_id)
        player_id = global_player_id(self.home_id, profile_id)
        with self.lock:
            current = self._shared_pve_round(entity_id, system_type, epoch)
            ranking = self.ranking(entity_id, system_type, epoch)
            mine = next((
                row for row in ranking['rows']
                if str(row.get('player_id') or '') == player_id
            ), None)
            stored = self.store.db.execute("""
                SELECT * FROM shared_reward_receipts
                 WHERE entity_id=? AND system_type=? AND epoch=? AND player_id=?
            """, (entity_id, system_type, epoch, player_id)).fetchone()
            contribution_amount = max(0, int(
                (stored['contribution'] if stored is not None
                 else (mine or {}).get('amount')) or 0
            ))
            secondary_amount = max(0, int(
                (stored['secondary_contribution'] if stored is not None
                 else (mine or {}).get('secondary_amount')) or 0
            ))
            attested_amount = max(0, int(self.store.db.execute("""
                SELECT COALESCE(SUM(c.amount),0)
                  FROM shared_contributions c
                  LEFT JOIN shared_route_metrics m
                    ON m.contribution_id=c.contribution_id
                 WHERE c.entity_id=? AND c.epoch=? AND c.player_id=?
                   AND COALESCE(m.reward_attested,1)=1
                   AND COALESCE(m.authority_accepted,0)=1
            """, (entity_id, epoch, player_id)).fetchone()[0]))
            selected_amount = contribution_amount
            selected_attested = attested_amount > 0
            if contribution_id is not None:
                selected = self.store.db.execute(
                    """SELECT c.amount,
                              COALESCE(m.reward_attested,1) AS reward_attested,
                              COALESCE(m.authority_accepted,0) AS authority_accepted
                         FROM shared_contributions c
                         LEFT JOIN shared_route_metrics m
                           ON m.contribution_id=c.contribution_id
                       WHERE c.contribution_id=? AND c.entity_id=? AND c.epoch=?
                         AND c.player_id=?""",
                    (str(contribution_id), entity_id, epoch, player_id),
                ).fetchone()
                selected_amount = 0 if selected is None else max(
                    0, int(selected['amount']))
                selected_attested = bool(
                    selected is not None
                    and int(selected['reward_attested'])
                    and int(selected['authority_accepted']))
            closed = str(current.get('state') or '') == 'closed'
            cleared = bool(current.get('cleared')) or (
                closed and str(current.get('final_outcome') or '') == 'cleared'
            )
            eligible = selected_amount > 0 and selected_attested and (
                cleared if require_cleared else True
            )
            return {
                'contractVersion': SHARED_PVE_CONTRACT_VERSION,
                'systemType': system_type,
                'entityId': entity_id,
                'epoch': epoch,
                'profileId': profile_id,
                'playerId': player_id,
                'receiptId': self._reward_receipt_id(
                    entity_id, epoch, player_id),
                'eligible': bool(eligible),
                'rank': max(0, int((mine or {}).get('rank') or 0)),
                'contribution': contribution_amount,
                'attestedContribution': attested_amount,
                'selectedContribution': selected_amount,
                'rewardAttested': bool(selected_attested),
                'secondaryContribution': secondary_amount,
                'state': str(current.get('state') or ''),
                'outcome': str(current.get('final_outcome') or ''),
                'cleared': bool(cleared),
            }

    def submit_contribution(self, entity_id, system_type, epoch, profile_id,
                            nonce, amount, **kwargs):
        """Apply damage and return the canonical contribution contract."""
        entity_id = str(entity_id)
        system_type = str(system_type)
        epoch = max(1, int(epoch))
        profile_id = str(profile_id)
        if system_type not in SHARED_PVE_SYSTEM_TYPES:
            raise ValueError('unsupported shared PvE system type')
        contribution_id = canonical_contribution_id(
            entity_id, epoch, global_player_id(self.home_id, profile_id),
            str(nonce),
        )
        result = dict(self.contribute(
            entity_id, system_type, epoch, profile_id, nonce, amount, **kwargs
        ))
        result.update({
            'contractVersion': SHARED_PVE_CONTRACT_VERSION,
            'systemType': system_type,
            'entityId': entity_id,
            'epoch': epoch,
            'profileId': profile_id,
            'contributionId': contribution_id,
            'ranking': self.ranking(entity_id, system_type, epoch),
            'rewardReceipt': self.reward_receipt(
                entity_id, system_type, epoch, profile_id,
                contribution_id=contribution_id,
            ),
        })
        return result

    def ranking_rows(self, entity_id, epoch):
        with self.lock:
            rows = self.store.db.execute("""
              SELECT c.player_id,MAX(m.profile_id) AS profile_id,
                     MAX(m.nick) AS nick,MAX(m.friend_code) AS friend_code,
                     SUM(c.amount) AS amount,
                     COALESCE(SUM(m.secondary_amount),0) AS secondary_amount
              FROM shared_contributions c
              LEFT JOIN shared_route_metrics m ON m.contribution_id=c.contribution_id
              WHERE c.entity_id=? AND c.epoch=?
              GROUP BY c.player_id
              ORDER BY amount DESC,c.player_id ASC
            """, (str(entity_id), max(1, int(epoch)))).fetchall()
            return [dict(row) for row in rows]

    def next_sequence(self, entity_id, epoch):
        with self.lock:
            row = self.store.db.execute(
                'SELECT epoch,next_sequence FROM shared_route_sequences WHERE entity_id=?',
                (str(entity_id),),
            ).fetchone()
            if row is None:
                return 0
            if int(row['epoch']) != max(1, int(epoch)):
                raise ValueError('shared sequence epoch conflict')
            return int(row['next_sequence'])

    def integrity_check(self):
        with self.lock:
            return self.store.integrity_check()


_SINGLETON_LOCK = threading.Lock()
_SINGLETON = None
_SINGLETON_KEY = None


def shared_authority(path=None, home_id=None):
    global _SINGLETON, _SINGLETON_KEY
    default_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'shared_multiplayer.sqlite')
    path = path or os.environ.get('SPIRIT_STONES_SHARED_STATE_PATH', default_path)
    home_id = home_id or os.environ.get('SPIRIT_STONES_SHARED_HOME_ID', 'spiritstones-live')
    key = (os.path.abspath(path), str(home_id))
    with _SINGLETON_LOCK:
        if _SINGLETON is None or _SINGLETON_KEY != key:
            if _SINGLETON is not None:
                _SINGLETON.close()
            _SINGLETON = LocalSharedAuthority(key[0], key[1])
            _SINGLETON_KEY = key
        return _SINGLETON


def reset_shared_authority_for_tests():
    global _SINGLETON, _SINGLETON_KEY
    with _SINGLETON_LOCK:
        if _SINGLETON is not None:
            _SINGLETON.close()
        _SINGLETON = None
        _SINGLETON_KEY = None
