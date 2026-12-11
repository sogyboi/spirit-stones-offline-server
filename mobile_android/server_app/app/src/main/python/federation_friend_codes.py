"""Signed, human-enterable federation friend cards and exact-code directory.

Friend codes are stable labels for a *player plus home signing identity*.  They
are not bearer secrets and they do not approve a peer on their own.  A lookup
returns a self-signed, short-lived friend card containing reconnect endpoints
and, optionally, the existing one-time pairing offer.  Explicit user approval
still flows through :class:`federation_identity.PairingCore`.

The directory is transport neutral.  LAN discovery, a user-pasted full friend
card, or a small rendezvous service can all feed ``ingest``.  This matters for
phones behind NAT: a short code cannot locate an arbitrary phone on the public
Internet without a shared rendezvous/relay.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import time
from typing import Iterable

from federation_domains import split_player_id
from federation_identity import (
    ED25519,
    ECDSA_P256_SHA256,
    InstallIdentity,
    b64,
    fingerprint,
    signed_envelope,
    unb64,
    verify,
)
from federation_store import canonical_json


FRIEND_CARD_TYPE = "spirit-stones-friend-card-v1"
PROFILE_CLASSES = frozenset(("canonical", "sandbox"))
ENDPOINT_KINDS = frozenset(("lan", "internet", "relay"))
_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
_CODE_RE = re.compile(r"^[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{12}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")


def _base32ish(raw: bytes, length: int) -> str:
    number = int.from_bytes(raw, "big")
    chars = []
    for _ in range(length):
        chars.append(_ALPHABET[number % len(_ALPHABET)])
        number //= len(_ALPHABET)
    return "".join(reversed(chars))


def normalize_friend_code(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("friend code must be text")
    compact = "".join(ch for ch in value.upper() if ch not in " -\t\r\n")
    if len(compact) == 14 and compact.startswith("SS"):
        compact = compact[2:]
    if not _CODE_RE.fullmatch(compact):
        raise ValueError("invalid Spirit Stones friend code")
    expected = _base32ish(hashlib.sha256(("check:" + compact[:10]).encode()).digest(), 2)
    if compact[10:] != expected:
        raise ValueError("invalid Spirit Stones friend-code checksum")
    return "SS-" + "-".join((compact[:4], compact[4:8], compact[8:]))


def friend_code(player_id: str, identity: InstallIdentity) -> str:
    home, _ = split_player_id(player_id)
    if home != identity.install_id:
        raise ValueError("player and signing home do not match")
    seed = canonical_json({
        "domain": "spirit-stones-friend-code-v1",
        "playerId": player_id,
        "homeServer": home,
        "identityFingerprint": identity.fingerprint,
    }).encode("utf-8")
    body = _base32ish(hashlib.sha256(seed).digest(), 10)
    check = _base32ish(hashlib.sha256(("check:" + body).encode()).digest(), 2)
    return normalize_friend_code(body + check)


def _identity(value: dict) -> InstallIdentity:
    if not isinstance(value, dict):
        raise ValueError("friend card identity must be an object")
    install = value.get("installId", "")
    algorithm = value.get("algorithm", "")
    try:
        public = unb64(value.get("publicKey", ""))
    except Exception as exc:
        raise ValueError("invalid friend card public key") from exc
    if (
        algorithm not in (ED25519, ECDSA_P256_SHA256)
        or not isinstance(install, str)
        or not install
        or len(install) > 160
        or (algorithm == ED25519 and len(public) != 32)
        or (algorithm == ECDSA_P256_SHA256 and (len(public) != 65 or public[:1] != b"\x04"))
        or value.get("fingerprint") != fingerprint(public, algorithm)
    ):
        raise ValueError("invalid friend card identity")
    return InstallIdentity(install, public, algorithm)


def _host(value: object) -> str:
    if not isinstance(value, str) or not value or len(value) > 253:
        raise ValueError("invalid friend endpoint host")
    value = value.strip()
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if not _HOST_RE.fullmatch(value) or ".." in value:
            raise ValueError("invalid friend endpoint host")
        return value.lower()


def normalize_endpoints(rows: Iterable[dict]) -> list[dict]:
    if not isinstance(rows, (list, tuple)) or len(rows) > 4:
        raise ValueError("friend card supports at most four endpoints")
    result = []
    seen = set()
    for source in rows:
        if not isinstance(source, dict) or source.get("kind") not in ENDPOINT_KINDS:
            raise ValueError("invalid friend endpoint kind")
        port = int(source.get("port", 0))
        if not 1 <= port <= 65535:
            raise ValueError("invalid friend endpoint port")
        tls = str(source.get("tlsFingerprint", "")).lower()
        if not re.fullmatch(r"[0-9a-f]{64}", tls):
            raise ValueError("friend endpoints require a SHA-256 TLS fingerprint")
        row = {"kind": source["kind"], "host": _host(source.get("host")), "port": port,
               "tlsFingerprint": tls}
        if source["kind"] == "relay":
            channel = source.get("channel", "")
            if not isinstance(channel, str) or not 8 <= len(channel) <= 160 or not re.fullmatch(r"[A-Za-z0-9_.:-]+", channel):
                raise ValueError("invalid relay channel")
            row["channel"] = channel
        key = canonical_json(row)
        if key in seen:
            raise ValueError("duplicate friend endpoint")
        seen.add(key)
        result.append(row)
    return sorted(result, key=lambda row: (row["kind"], row["host"], row["port"], row.get("channel", "")))


def create_friend_card(identity: InstallIdentity, signer, player_id: str, endpoints: list[dict],
                       profile_class: str = "canonical", version: int = 1,
                       ttl_seconds: int = 900, pairing_offer: dict | None = None,
                       clock=time.time) -> dict:
    if signer.public_key != identity.public_key or getattr(signer, "algorithm", ED25519) != identity.algorithm:
        raise ValueError("friend-card signer does not match install identity")
    if profile_class not in PROFILE_CLASSES:
        raise ValueError("invalid profile class")
    home, profile = split_player_id(player_id)
    if home != identity.install_id:
        raise ValueError("friend-card player is not owned by signing home")
    version = int(version)
    ttl_seconds = int(ttl_seconds)
    if version < 1 or not 60 <= ttl_seconds <= 86400:
        raise ValueError("invalid friend-card version or TTL")
    now = int(clock())
    body = {
        "type": FRIEND_CARD_TYPE,
        "protocolVersion": 1,
        "friendCode": friend_code(player_id, identity),
        "playerId": player_id,
        "profileId": profile,
        "homeServer": home,
        "profileClass": profile_class,
        "identity": identity.record(),
        "endpoints": normalize_endpoints(endpoints),
        "version": version,
        "issuedAt": now,
        "expiresAt": now + ttl_seconds,
    }
    if pairing_offer is not None:
        # PairingCore performs the authoritative nested signature/TTL check.
        if not isinstance(pairing_offer, dict) or pairing_offer.get("body", {}).get("type") != "spirit-stones-pair-v1":
            raise ValueError("invalid embedded pairing offer")
        if pairing_offer.get("body", {}).get("identity") != identity.record():
            raise ValueError("embedded pairing offer belongs to another identity")
        body["pairingOffer"] = pairing_offer
    return signed_envelope(body, signer)


def validate_friend_card(card: dict, expected_profile_class: str = "canonical", clock=time.time) -> tuple[dict, InstallIdentity]:
    if expected_profile_class not in PROFILE_CLASSES:
        raise ValueError("invalid expected profile class")
    if not isinstance(card, dict) or not isinstance(card.get("body"), dict) or not isinstance(card.get("signature"), dict):
        raise ValueError("invalid signed friend card")
    body = card["body"]
    if body.get("type") != FRIEND_CARD_TYPE or body.get("protocolVersion") != 1:
        raise ValueError("unsupported friend card")
    identity = _identity(body.get("identity"))
    home, profile = split_player_id(body.get("playerId", ""))
    if home != identity.install_id or body.get("homeServer") != home or body.get("profileId") != profile:
        raise PermissionError("friend card player/home identity mismatch")
    if body.get("profileClass") != expected_profile_class:
        raise PermissionError("canonical and sandbox friend directories are isolated")
    if normalize_friend_code(body.get("friendCode", "")) != friend_code(body["playerId"], identity):
        raise PermissionError("friend code does not match signed player identity")
    version = int(body.get("version", 0))
    issued = int(body.get("issuedAt", 0))
    expires = int(body.get("expiresAt", 0))
    now = int(clock())
    if version < 1 or issued > now + 300 or expires <= now or expires - issued > 86400 or expires <= issued:
        raise ValueError("expired or invalid friend-card lifetime")
    normalized_endpoints = normalize_endpoints(body.get("endpoints", []))
    if normalized_endpoints != body.get("endpoints"):
        raise ValueError("friend endpoints are not canonically encoded")
    signature = card["signature"]
    if signature.get("algorithm") != identity.algorithm:
        raise PermissionError("friend-card signature algorithm mismatch")
    try:
        raw_signature = unb64(signature.get("value", ""))
    except Exception as exc:
        raise PermissionError("invalid friend-card signature") from exc
    if not verify(identity.public_key, canonical_json(body).encode("utf-8"), raw_signature, identity.algorithm):
        raise PermissionError("invalid friend-card signature")
    if "pairingOffer" in body:
        offer = body["pairingOffer"]
        if not isinstance(offer, dict) or offer.get("body", {}).get("identity") != identity.record():
            raise PermissionError("friend card embeds another identity's pairing offer")
    return body, identity


class FriendCodeDirectory:
    """Durable exact-code cache for verified, expiring friend cards."""

    def __init__(self, store, profile_class="canonical", clock=time.time):
        if profile_class not in PROFILE_CLASSES:
            raise ValueError("invalid profile class")
        self.store, self.profile_class, self.clock = store, profile_class, clock
        store.db.executescript("""
        CREATE TABLE IF NOT EXISTS friend_code_cards(
          profile_class TEXT NOT NULL, friend_code TEXT NOT NULL, player_id TEXT NOT NULL,
          home_server TEXT NOT NULL, identity_fingerprint TEXT NOT NULL, version INTEGER NOT NULL,
          issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, envelope TEXT NOT NULL,
          PRIMARY KEY(profile_class,friend_code), UNIQUE(profile_class,player_id)
        );
        CREATE INDEX IF NOT EXISTS friend_code_expiry ON friend_code_cards(profile_class,expires_at);
        """)

    def ingest(self, card: dict) -> bool:
        body, identity = validate_friend_card(card, self.profile_class, self.clock)
        encoded = canonical_json(card)
        code, player = body["friendCode"], body["playerId"]
        by_code = self.store.db.execute(
            "SELECT player_id,identity_fingerprint,version,envelope FROM friend_code_cards WHERE profile_class=? AND friend_code=?",
            (self.profile_class, code),
        ).fetchone()
        by_player = self.store.db.execute(
            "SELECT friend_code,identity_fingerprint,version,envelope FROM friend_code_cards WHERE profile_class=? AND player_id=?",
            (self.profile_class, player),
        ).fetchone()
        if by_code and (by_code[0] != player or by_code[1] != identity.fingerprint):
            raise PermissionError("friend-code collision or identity replacement")
        if by_player and (by_player[0] != code or by_player[1] != identity.fingerprint):
            raise PermissionError("player friend-code identity replacement")
        prior = by_code or (None if not by_player else (player, by_player[1], by_player[2], by_player[3]))
        if prior and body["version"] < prior[2]:
            return False
        if prior and body["version"] == prior[2]:
            if encoded != prior[3]:
                raise ValueError("same-version friend-card conflict")
            return False
        self.store.db.execute(
            "INSERT INTO friend_code_cards VALUES(?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(profile_class,friend_code) DO UPDATE SET player_id=excluded.player_id,home_server=excluded.home_server,"
            "identity_fingerprint=excluded.identity_fingerprint,version=excluded.version,issued_at=excluded.issued_at,"
            "expires_at=excluded.expires_at,envelope=excluded.envelope",
            (self.profile_class, code, player, body["homeServer"], identity.fingerprint, body["version"],
             body["issuedAt"], body["expiresAt"], encoded),
        )
        return True

    def resolve(self, code: str) -> dict:
        code = normalize_friend_code(code)
        now = int(self.clock())
        row = self.store.db.execute(
            "SELECT envelope FROM friend_code_cards WHERE profile_class=? AND friend_code=? AND expires_at>?",
            (self.profile_class, code, now),
        ).fetchone()
        if not row:
            raise KeyError(code)
        card = json.loads(row[0])
        validate_friend_card(card, self.profile_class, self.clock)
        return card

    def search(self, code: str, resolvers=()) -> dict:
        """Resolve exactly, asking configured LAN/rendezvous resolvers on miss.

        A resolver receives the normalized code and returns either one signed
        friend card or ``None``.  Partial/fuzzy directory enumeration is never
        exposed, which keeps codes from becoming a public player index.
        """
        code = normalize_friend_code(code)
        try:
            return self.resolve(code)
        except KeyError:
            pass
        for resolver in resolvers:
            candidate = resolver(code)
            if candidate is None:
                continue
            body, _ = validate_friend_card(candidate, self.profile_class, self.clock)
            if body["friendCode"] != code:
                raise PermissionError("resolver returned a different friend code")
            self.ingest(candidate)
            return self.resolve(code)
        raise KeyError(code)

    def prune(self) -> int:
        return self.store.db.execute(
            "DELETE FROM friend_code_cards WHERE profile_class=? AND expires_at<=?",
            (self.profile_class, int(self.clock())),
        ).rowcount

    def invite_transcript(self, code: str, pairing_core) -> tuple[dict, list[dict]]:
        """Approve a user-selected code and return the transcript + endpoints.

        The caller must deliver the transcript to one of the signed endpoints;
        the remote home then calls ``PairingCore.finalize``.  Only after that
        acknowledgement should the game emit ``friend.request``.
        """
        card = self.resolve(code)
        body, _ = validate_friend_card(card, self.profile_class, self.clock)
        if "pairingOffer" not in body:
            raise ValueError("friend card has no active pairing offer")
        transcript = pairing_core.accept_qr(body["pairingOffer"])
        return transcript, list(body["endpoints"])
