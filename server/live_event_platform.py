"""Operator-controlled live-event overlay for the Spirit Stones server.

This module is deliberately independent from ``server.py``.  It does not
register routes, alter normal summon/shop behavior, or invent historical live
values.  A host opts in by loading a validated config and calling the mutation
methods from inside its existing durable, idempotent progression transaction.

All configured policy is classified as reconstructed.  UTC windows are
half-open: ``startUtc <= now < endUtc``.  Missing/disabled configuration
projects an empty overlay; malformed configuration fails closed.
"""

from __future__ import annotations

import copy
import datetime as _dt
import hashlib
import json
import os
import random
import re
import threading
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping, MutableMapping, Sequence

try:
    from .safe_json_store import SafeJsonStore, StateMissingError
except ImportError:  # Direct import when ``server`` is placed on sys.path.
    from safe_json_store import SafeJsonStore, StateMissingError


SCHEMA_VERSION = 1
POLICY_CLASSIFICATION = "reconstructed"
RARITIES = ("N", "R", "SR", "UR")
BASE_CURRENCIES = frozenset(("gold", "gem", "heart"))
REWARD_KINDS = frozenset(("card", "item", "gold", "gem", "heart", "event_currency"))
SAFE_BANNER_TARGETS = frozenset({
    ("banner_img_15_%s.jpg", 31),
    ("banner_img_4_%s.jpg", 32),
    ("banner_img_0_%s.jpg", 3),
})
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}$")
_REQUEST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_MAX_AMOUNT = 2_147_483_647
_MAX_OPERATIONS_PER_PROFILE = 512


class LiveEventError(RuntimeError):
    """Base class for event-platform errors."""


class ConfigError(LiveEventError):
    """Configuration is malformed or violates an abuse boundary."""


class ConfigUnavailableError(LiveEventError):
    """The current config generation is malformed and therefore disabled."""


class EventInactiveError(LiveEventError):
    """The requested event component is not active at the supplied UTC time."""


class RequestRejectedError(LiveEventError):
    """A request is invalid, unaffordable, exhausted, or otherwise unsafe."""


@dataclass(frozen=True)
class AssetPolicy:
    """Explicit APK/content allowlists supplied by the integration host."""

    banner_targets: frozenset[tuple[str, int]] = SAFE_BANNER_TARGETS
    card_ids: frozenset[int] = frozenset()
    item_ids: frozenset[int] = frozenset()
    boss_ids: frozenset[int] = frozenset()

    @classmethod
    def from_iterables(
        cls,
        *,
        banner_targets: Iterable[tuple[str, int]] = SAFE_BANNER_TARGETS,
        card_ids: Iterable[int] = (),
        item_ids: Iterable[int] = (),
        boss_ids: Iterable[int] = (),
    ) -> "AssetPolicy":
        return cls(
            frozenset((str(name), int(page)) for name, page in banner_targets),
            frozenset(int(value) for value in card_ids),
            frozenset(int(value) for value in item_ids),
            frozenset(int(value) for value in boss_ids),
        )


def utc_now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0)


def parse_utc(value: Any, path: str = "timestamp") -> _dt.datetime:
    """Parse only canonical second-resolution UTC timestamps."""
    if not isinstance(value, str) or len(value) != 20 or not value.endswith("Z"):
        raise ConfigError(f"{path} must use YYYY-MM-DDTHH:MM:SSZ")
    try:
        parsed = _dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ConfigError(f"{path} must use YYYY-MM-DDTHH:MM:SSZ") from exc
    return parsed.replace(tzinfo=_dt.timezone.utc)


def format_utc(value: _dt.datetime) -> str:
    value = _coerce_now(value)
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def _coerce_now(value: _dt.datetime | str | None) -> _dt.datetime:
    if value is None:
        return utc_now()
    if isinstance(value, str):
        return parse_utc(value, "now")
    if not isinstance(value, _dt.datetime) or value.tzinfo is None:
        raise RequestRejectedError("now must be timezone-aware UTC")
    return value.astimezone(_dt.timezone.utc).replace(microsecond=0)


def _require_id(value: Any, path: str) -> str:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise ConfigError(f"{path} must be a safe identifier of at most 80 characters")
    return value


def _require_request_id(value: Any) -> str:
    if not isinstance(value, str) or not _REQUEST_RE.fullmatch(value):
        raise RequestRejectedError("request_id must be a safe non-empty identifier")
    return value


def _require_int(value: Any, path: str, low: int = 0, high: int = _MAX_AMOUNT) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ConfigError(f"{path} must be an integer from {low} to {high}")
    return value


def _require_text(value: Any, path: str, maximum: int, *, nonempty: bool = True) -> str:
    if not isinstance(value, str) or "\x00" in value or len(value.encode("utf-8")) > maximum:
        raise ConfigError(f"{path} must be safe UTF-8 text of at most {maximum} bytes")
    if nonempty and not value.strip():
        raise ConfigError(f"{path} must not be empty")
    return value


def _window(row: Mapping[str, Any], path: str) -> tuple[_dt.datetime, _dt.datetime]:
    start = parse_utc(row.get("startUtc"), f"{path}.startUtc")
    end = parse_utc(row.get("endUtc"), f"{path}.endUtc")
    if start >= end:
        raise ConfigError(f"{path}.endUtc must be after startUtc")
    return start, end


def _active(row: Mapping[str, Any], now: _dt.datetime) -> bool:
    if row.get("enabled", True) is not True:
        return False
    start = parse_utc(row["startUtc"])
    end = parse_utc(row["endUtc"])
    return start <= now < end


def _component_window(component: Mapping[str, Any], event: Mapping[str, Any]) -> dict[str, Any]:
    row = dict(component)
    row.setdefault("startUtc", event["startUtc"])
    row.setdefault("endUtc", event["endUtc"])
    return row


def _validate_reward(
    reward: Any,
    path: str,
    policy: AssetPolicy,
    currency_ids: set[str],
) -> None:
    if not isinstance(reward, dict):
        raise ConfigError(f"{path} must be an object")
    unknown = set(reward) - {"kind", "id", "amount"}
    if unknown:
        raise ConfigError(f"{path} has unsupported fields: {sorted(unknown)}")
    kind = reward.get("kind")
    if kind not in REWARD_KINDS:
        raise ConfigError(f"{path}.kind is unsupported")
    _require_int(reward.get("amount"), f"{path}.amount", 1, 1_000_000)
    if kind == "card":
        card_id = _require_int(reward.get("id"), f"{path}.id", 1)
        if card_id not in policy.card_ids:
            raise ConfigError(f"{path}.id is not in the supplied card allowlist")
    elif kind == "item":
        item_id = _require_int(reward.get("id"), f"{path}.id", 1)
        if item_id not in policy.item_ids:
            raise ConfigError(f"{path}.id is not in the supplied item allowlist")
    elif kind == "event_currency":
        currency_id = _require_id(reward.get("id"), f"{path}.id")
        if currency_id not in currency_ids:
            raise ConfigError(f"{path}.id names an undeclared event currency")
    elif "id" in reward:
        raise ConfigError(f"{path}.id is only valid for card, item, or event_currency")


def _validate_config(raw: Any, policy: AssetPolicy) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ConfigError("config root must be an object")
    allowed_root = {"schemaVersion", "policyClassification", "revision", "enabled", "events"}
    unknown = set(raw) - allowed_root
    if unknown:
        raise ConfigError(f"config has unsupported fields: {sorted(unknown)}")
    if raw.get("schemaVersion") != SCHEMA_VERSION:
        raise ConfigError(f"schemaVersion must be {SCHEMA_VERSION}")
    if raw.get("policyClassification") != POLICY_CLASSIFICATION:
        raise ConfigError("policyClassification must explicitly be 'reconstructed'")
    _require_id(raw.get("revision"), "revision")
    if type(raw.get("enabled")) is not bool:
        raise ConfigError("enabled must be a boolean")
    events = raw.get("events")
    if not isinstance(events, list) or len(events) > 64:
        raise ConfigError("events must be an array with at most 64 rows")

    seen_events: set[str] = set()
    seen_components: set[tuple[str, str]] = set()
    for ei, event in enumerate(events):
        ep = f"events[{ei}]"
        if not isinstance(event, dict):
            raise ConfigError(f"{ep} must be an object")
        allowed_event = {
            "id", "title", "enabled", "priority", "startUtc", "endUtc", "notice",
            "eventCurrencies", "summonBanners", "timedShops", "bossSeasons", "loginCampaigns",
        }
        unknown = set(event) - allowed_event
        if unknown:
            raise ConfigError(f"{ep} has unsupported fields: {sorted(unknown)}")
        event_id = _require_id(event.get("id"), f"{ep}.id")
        if event_id in seen_events:
            raise ConfigError(f"{ep}.id must be unique")
        seen_events.add(event_id)
        _require_text(event.get("title"), f"{ep}.title", 120)
        if type(event.get("enabled", True)) is not bool:
            raise ConfigError(f"{ep}.enabled must be a boolean")
        _require_int(event.get("priority", 0), f"{ep}.priority", -10_000, 10_000)
        event_start, event_end = _window(event, ep)
        notice = event.get("notice", {})
        if not isinstance(notice, dict) or set(notice) - {"title", "body"}:
            raise ConfigError(f"{ep}.notice must contain only title/body")
        if notice:
            _require_text(notice.get("title"), f"{ep}.notice.title", 120)
            _require_text(notice.get("body"), f"{ep}.notice.body", 2048)

        currencies = event.get("eventCurrencies", [])
        if not isinstance(currencies, list) or len(currencies) > 16:
            raise ConfigError(f"{ep}.eventCurrencies must have at most 16 rows")
        currency_ids: set[str] = set()
        for ci, currency in enumerate(currencies):
            cp = f"{ep}.eventCurrencies[{ci}]"
            if not isinstance(currency, dict) or set(currency) - {"id", "name", "maxBalance"}:
                raise ConfigError(f"{cp} has unsupported shape")
            currency_id = _require_id(currency.get("id"), f"{cp}.id")
            if currency_id in currency_ids or currency_id in BASE_CURRENCIES:
                raise ConfigError(f"{cp}.id must be unique and must not shadow base currency")
            currency_ids.add(currency_id)
            _require_text(currency.get("name"), f"{cp}.name", 80)
            _require_int(currency.get("maxBalance"), f"{cp}.maxBalance", 1, 1_000_000_000)

        for section in ("summonBanners", "timedShops", "bossSeasons", "loginCampaigns"):
            rows = event.get(section, [])
            if not isinstance(rows, list) or len(rows) > 32:
                raise ConfigError(f"{ep}.{section} must have at most 32 rows")
            for index, component in enumerate(rows):
                path = f"{ep}.{section}[{index}]"
                if not isinstance(component, dict):
                    raise ConfigError(f"{path} must be an object")
                component_id = _require_id(component.get("id"), f"{path}.id")
                key = (section, component_id)
                if key in seen_components:
                    raise ConfigError(f"{path}.id must be globally unique within {section}")
                seen_components.add(key)
                if type(component.get("enabled", True)) is not bool:
                    raise ConfigError(f"{path}.enabled must be a boolean")
                row = _component_window(component, event)
                start, end = _window(row, path)
                if start < event_start or end > event_end:
                    raise ConfigError(f"{path} window must be contained by its event")

        for bi, banner in enumerate(event.get("summonBanners", [])):
            bp = f"{ep}.summonBanners[{bi}]"
            allowed = {"id", "title", "enabled", "startUtc", "endUtc", "imageName", "pageNumber",
                       "pools", "weightsBps", "featuredIds", "costs", "pity"}
            if set(banner) - allowed:
                raise ConfigError(f"{bp} has unsupported fields: {sorted(set(banner) - allowed)}")
            _require_text(banner.get("title"), f"{bp}.title", 120)
            target = (banner.get("imageName"), banner.get("pageNumber"))
            if target not in policy.banner_targets:
                raise ConfigError(f"{bp} is not in the supplied APK banner allowlist")
            pools = banner.get("pools")
            if not isinstance(pools, dict) or set(pools) != set(RARITIES):
                raise ConfigError(f"{bp}.pools must contain exactly N, R, SR, and UR")
            all_cards: list[int] = []
            for rarity in RARITIES:
                values = pools[rarity]
                if not isinstance(values, list) or len(values) > 512:
                    raise ConfigError(f"{bp}.pools.{rarity} must be an array with at most 512 IDs")
                for ii, value in enumerate(values):
                    card_id = _require_int(value, f"{bp}.pools.{rarity}[{ii}]", 1)
                    if card_id not in policy.card_ids:
                        raise ConfigError(f"{bp}.pools.{rarity}[{ii}] is not in the card allowlist")
                    all_cards.append(card_id)
            if not all_cards or len(set(all_cards)) != len(all_cards):
                raise ConfigError(f"{bp}.pools must be non-empty and contain no duplicate IDs")
            weights = banner.get("weightsBps")
            if not isinstance(weights, dict) or set(weights) != set(RARITIES):
                raise ConfigError(f"{bp}.weightsBps must contain exactly N, R, SR, and UR")
            total = 0
            for rarity in RARITIES:
                weight = _require_int(weights[rarity], f"{bp}.weightsBps.{rarity}", 0, 10_000)
                if weight and not pools[rarity]:
                    raise ConfigError(f"{bp}.weightsBps.{rarity} requires a non-empty pool")
                total += weight
            if total != 10_000:
                raise ConfigError(f"{bp}.weightsBps must sum to 10000")
            featured = banner.get("featuredIds", [])
            if not isinstance(featured, list) or len(featured) > 64:
                raise ConfigError(f"{bp}.featuredIds must be an array")
            if not set(featured).issubset(set(pools["UR"])):
                raise ConfigError(f"{bp}.featuredIds must be a subset of the UR pool")
            costs = banner.get("costs")
            if not isinstance(costs, list) or not 1 <= len(costs) <= 16:
                raise ConfigError(f"{bp}.costs must contain 1 to 16 rows")
            seen_counts: set[int] = set()
            for ci, cost in enumerate(costs):
                cp = f"{bp}.costs[{ci}]"
                if not isinstance(cost, dict) or set(cost) != {"count", "currency", "amount"}:
                    raise ConfigError(f"{cp} must contain exactly count/currency/amount")
                count = _require_int(cost["count"], f"{cp}.count", 1, 100)
                if count in seen_counts:
                    raise ConfigError(f"{cp}.count must be unique")
                seen_counts.add(count)
                currency = _require_id(cost["currency"], f"{cp}.currency")
                if currency not in BASE_CURRENCIES and currency not in currency_ids:
                    raise ConfigError(f"{cp}.currency is undeclared")
                _require_int(cost["amount"], f"{cp}.amount", 1, 1_000_000_000)
            pity = banner.get("pity")
            if not isinstance(pity, dict) or set(pity) != {
                "carryKey", "hardUr", "featuredRateBps", "featuredGuarantee"
            }:
                raise ConfigError(f"{bp}.pity must define carryKey/hardUr/featuredRateBps/featuredGuarantee")
            _require_id(pity["carryKey"], f"{bp}.pity.carryKey")
            _require_int(pity["hardUr"], f"{bp}.pity.hardUr", 1, 10_000)
            _require_int(pity["featuredRateBps"], f"{bp}.pity.featuredRateBps", 0, 10_000)
            if type(pity["featuredGuarantee"]) is not bool:
                raise ConfigError(f"{bp}.pity.featuredGuarantee must be a boolean")

        for si, shop in enumerate(event.get("timedShops", [])):
            sp = f"{ep}.timedShops[{si}]"
            allowed = {"id", "title", "enabled", "startUtc", "endUtc", "items"}
            if set(shop) - allowed:
                raise ConfigError(f"{sp} has unsupported fields: {sorted(set(shop) - allowed)}")
            _require_text(shop.get("title"), f"{sp}.title", 120)
            items = shop.get("items")
            if not isinstance(items, list) or not 1 <= len(items) <= 128:
                raise ConfigError(f"{sp}.items must contain 1 to 128 rows")
            seen_skus: set[str] = set()
            for ii, item in enumerate(items):
                ip = f"{sp}.items[{ii}]"
                if not isinstance(item, dict) or set(item) != {"sku", "currency", "cost", "maxPurchases", "reward"}:
                    raise ConfigError(f"{ip} has unsupported shape")
                sku = _require_id(item["sku"], f"{ip}.sku")
                if sku in seen_skus:
                    raise ConfigError(f"{ip}.sku must be unique")
                seen_skus.add(sku)
                currency = _require_id(item["currency"], f"{ip}.currency")
                if currency not in BASE_CURRENCIES and currency not in currency_ids:
                    raise ConfigError(f"{ip}.currency is undeclared")
                cost = _require_int(item["cost"], f"{ip}.cost", 1, 1_000_000_000)
                _require_int(item["maxPurchases"], f"{ip}.maxPurchases", 1, 1_000_000)
                _validate_reward(item["reward"], f"{ip}.reward", policy, currency_ids)
                reward = item["reward"]
                if reward["kind"] == "event_currency" and reward.get("id") == currency \
                        and int(reward["amount"]) >= cost:
                    raise ConfigError(f"{ip} would allow same-currency farming")

        for bi, boss in enumerate(event.get("bossSeasons", [])):
            bp = f"{ep}.bossSeasons[{bi}]"
            allowed = {"id", "title", "enabled", "startUtc", "endUtc", "claimEndUtc", "bossId",
                       "maxHp", "maxDamagePerRequest", "rewardTiers"}
            if set(boss) - allowed:
                raise ConfigError(f"{bp} has unsupported fields: {sorted(set(boss) - allowed)}")
            _require_text(boss.get("title"), f"{bp}.title", 120)
            boss_id = _require_int(boss.get("bossId"), f"{bp}.bossId", 1)
            if boss_id not in policy.boss_ids:
                raise ConfigError(f"{bp}.bossId is not in the supplied boss allowlist")
            max_hp = _require_int(boss.get("maxHp"), f"{bp}.maxHp", 1)
            _require_int(boss.get("maxDamagePerRequest"), f"{bp}.maxDamagePerRequest", 1, max_hp)
            claim_end = parse_utc(boss.get("claimEndUtc"), f"{bp}.claimEndUtc")
            season_end = parse_utc(_component_window(boss, event)["endUtc"], f"{bp}.endUtc")
            if claim_end <= season_end or claim_end > event_end:
                raise ConfigError(f"{bp}.claimEndUtc must be after season end and within event")
            tiers = boss.get("rewardTiers")
            if not isinstance(tiers, list) or not 1 <= len(tiers) <= 32:
                raise ConfigError(f"{bp}.rewardTiers must contain 1 to 32 rows")
            last_min = -1
            for ti, tier in enumerate(tiers):
                tp = f"{bp}.rewardTiers[{ti}]"
                if not isinstance(tier, dict) or set(tier) != {"minDamage", "reward"}:
                    raise ConfigError(f"{tp} has unsupported shape")
                minimum = _require_int(tier["minDamage"], f"{tp}.minDamage", 0, max_hp)
                if minimum <= last_min:
                    raise ConfigError(f"{bp}.rewardTiers must be strictly ascending")
                last_min = minimum
                _validate_reward(tier["reward"], f"{tp}.reward", policy, currency_ids)

        for ci, campaign in enumerate(event.get("loginCampaigns", [])):
            cp = f"{ep}.loginCampaigns[{ci}]"
            allowed = {"id", "title", "enabled", "startUtc", "endUtc", "days"}
            if set(campaign) - allowed:
                raise ConfigError(f"{cp} has unsupported fields: {sorted(set(campaign) - allowed)}")
            _require_text(campaign.get("title"), f"{cp}.title", 120)
            days = campaign.get("days")
            if not isinstance(days, list) or not 1 <= len(days) <= 366:
                raise ConfigError(f"{cp}.days must contain 1 to 366 rows")
            for di, day in enumerate(days):
                dp = f"{cp}.days[{di}]"
                if not isinstance(day, dict) or set(day) != {"day", "reward"}:
                    raise ConfigError(f"{dp} has unsupported shape")
                if day["day"] != di + 1:
                    raise ConfigError(f"{dp}.day must be contiguous and one-based")
                _validate_reward(day["reward"], f"{dp}.reward", policy, currency_ids)

    return copy.deepcopy(raw)


def new_state() -> dict[str, Any]:
    return {"schemaVersion": SCHEMA_VERSION, "profiles": {}, "bosses": {}}


def validate_state(value: Any) -> bool:
    """Strict structural and bound checks for persisted live-event state."""
    if not isinstance(value, dict) or set(value) != {"schemaVersion", "profiles", "bosses"}:
        raise ValueError("live-event state has an unsupported root shape")
    if value.get("schemaVersion") != SCHEMA_VERSION:
        raise ValueError("live-event state schemaVersion is unsupported")
    profiles = value.get("profiles")
    bosses = value.get("bosses")
    if not isinstance(profiles, dict) or len(profiles) > 100_000 or not isinstance(bosses, dict) or len(bosses) > 128:
        raise ValueError("live-event state collections are invalid")
    for profile_id, profile in profiles.items():
        if not _REQUEST_RE.fullmatch(str(profile_id)) or not isinstance(profile, dict):
            raise ValueError("live-event profile key/value is invalid")
        expected = {"pity", "currencies", "shops", "login", "bossClaims", "operations"}
        if set(profile) != expected:
            raise ValueError("live-event profile has an unsupported shape")
        for section in ("pity", "currencies", "shops", "login", "bossClaims", "operations"):
            if not isinstance(profile[section], dict):
                raise ValueError(f"live-event profile {section} must be an object")
        if len(profile["operations"]) > _MAX_OPERATIONS_PER_PROFILE:
            raise ValueError("live-event operation ledger exceeds its bound")
        for amount in profile["currencies"].values():
            if type(amount) is not int or not 0 <= amount <= _MAX_AMOUNT:
                raise ValueError("live-event currency balance is invalid")
    for boss_id, boss in bosses.items():
        if not _ID_RE.fullmatch(str(boss_id)) or not isinstance(boss, dict):
            raise ValueError("live-event boss state is invalid")
        if set(boss) != {"maxHp", "hp", "damageByProfile"}:
            raise ValueError("live-event boss state has an unsupported shape")
        max_hp = boss["maxHp"]
        if type(max_hp) is not int or type(boss["hp"]) is not int or not 1 <= max_hp <= _MAX_AMOUNT or not 0 <= boss["hp"] <= max_hp:
            raise ValueError("live-event boss HP is invalid")
        if not isinstance(boss["damageByProfile"], dict):
            raise ValueError("live-event boss damage ledger is invalid")
    json.dumps(value, allow_nan=False)
    return True


def _profile_state(state: MutableMapping[str, Any], profile_id: str) -> MutableMapping[str, Any]:
    if not _REQUEST_RE.fullmatch(profile_id):
        raise RequestRejectedError("profile_id is invalid")
    profiles = state.setdefault("profiles", {})
    return profiles.setdefault(profile_id, {
        "pity": {}, "currencies": {}, "shops": {}, "login": {},
        "bossClaims": {}, "operations": {},
    })


def _cached(profile: MutableMapping[str, Any], operation_key: str) -> dict[str, Any] | None:
    value = profile["operations"].get(operation_key)
    return copy.deepcopy(value) if isinstance(value, dict) else None


def _remember(profile: MutableMapping[str, Any], operation_key: str, result: Mapping[str, Any]) -> dict[str, Any]:
    ledger = profile["operations"]
    ledger[operation_key] = copy.deepcopy(dict(result))
    while len(ledger) > _MAX_OPERATIONS_PER_PROFILE:
        del ledger[next(iter(ledger))]
    return copy.deepcopy(dict(result))


def _atomic_mutation(*, has_balances: bool) -> Callable[[Callable[..., dict[str, Any]]], Callable[..., dict[str, Any]]]:
    """Commit caller-owned dictionaries only after the operation fully passes."""
    def decorate(method: Callable[..., dict[str, Any]]) -> Callable[..., dict[str, Any]]:
        def wrapped(self: Any, state: MutableMapping[str, Any], *args: Any, **kwargs: Any) -> dict[str, Any]:
            working_state = copy.deepcopy(state)
            working_args = list(args)
            original_balances = None
            working_balances = None
            if has_balances:
                if not working_args or not isinstance(working_args[0], MutableMapping):
                    raise RequestRejectedError("balances must be a mutable mapping")
                original_balances = working_args[0]
                working_balances = copy.deepcopy(original_balances)
                working_args[0] = working_balances
            result = method(self, working_state, *working_args, **kwargs)
            validate_state(working_state)
            state.clear()
            state.update(working_state)
            if has_balances and original_balances is not None and working_balances is not None:
                original_balances.clear()
                original_balances.update(working_balances)
            return result
        wrapped.__name__ = method.__name__
        wrapped.__doc__ = method.__doc__
        return wrapped
    return decorate


class LiveEventPlatform:
    """Validated config cache plus pure transactional event operations."""

    def __init__(
        self,
        config_path: str,
        asset_policy: AssetPolicy,
        *,
        clock: Callable[[], _dt.datetime] = utc_now,
    ) -> None:
        self.config_path = os.path.abspath(os.fspath(config_path))
        self.asset_policy = asset_policy
        self.clock = clock
        self._lock = threading.RLock()
        self._config: dict[str, Any] | None = None
        self._fingerprint: str | None = None
        self._last_error = ""
        self._version = 0
        self.reload_if_changed(force=True)

    def reload_if_changed(self, *, force: bool = False) -> bool:
        """Hot-reload by content hash.  Invalid generations replace no policy."""
        with self._lock:
            try:
                with open(self.config_path, "rb") as handle:
                    raw_bytes = handle.read()
            except FileNotFoundError:
                raw_bytes = b""
            fingerprint = hashlib.sha256(raw_bytes).hexdigest()
            if not force and fingerprint == self._fingerprint:
                return False
            self._fingerprint = fingerprint
            try:
                if not raw_bytes:
                    config = {
                        "schemaVersion": SCHEMA_VERSION,
                        "policyClassification": POLICY_CLASSIFICATION,
                        "revision": "missing-disabled",
                        "enabled": False,
                        "events": [],
                    }
                else:
                    config = _validate_config(json.loads(raw_bytes.decode("utf-8")), self.asset_policy)
                self._config = config
                self._last_error = ""
            except Exception as exc:
                self._config = None
                self._last_error = f"{type(exc).__name__}: {exc}"
            self._version += 1
            return True

    def status(self) -> dict[str, Any]:
        self.reload_if_changed()
        with self._lock:
            return {
                "path": self.config_path,
                "available": self._config is not None,
                "enabled": bool(self._config and self._config.get("enabled")),
                "revision": self._config.get("revision") if self._config else None,
                "version": self._version,
                "lastError": self._last_error,
                "failClosed": self._config is None,
            }

    def _require_config(self) -> dict[str, Any]:
        self.reload_if_changed()
        if self._config is None:
            raise ConfigUnavailableError(self._last_error or "live-event config is unavailable")
        return self._config

    def _find(self, section: str, component_id: str, now: _dt.datetime, *, claim: bool = False) -> tuple[dict[str, Any], dict[str, Any]]:
        config = self._require_config()
        if not config.get("enabled"):
            raise EventInactiveError("live-event overlay is disabled")
        for event in config["events"]:
            if event.get("enabled", True) is not True:
                continue
            for component in event.get(section, []):
                if component.get("id") != component_id:
                    continue
                row = _component_window(component, event)
                if claim and section == "bossSeasons":
                    start = parse_utc(row["endUtc"])
                    end = parse_utc(row["claimEndUtc"])
                    if start <= now < end:
                        return event, row
                elif _active(row, now):
                    return event, row
                raise EventInactiveError(f"{section}:{component_id} is outside its UTC window")
        raise EventInactiveError(f"unknown or disabled {section}:{component_id}")

    def project(self, now: _dt.datetime | str | None = None) -> dict[str, Any]:
        """Return active overlays and deterministic Notice rows; never grants value."""
        now_utc = _coerce_now(now or self.clock())
        self.reload_if_changed()
        status = self.status()
        if not status["available"] or not status["enabled"]:
            return {
                "available": status["available"], "enabled": False,
                "revision": status["revision"], "activeEventIds": [],
                "summonBanners": [], "timedShops": [], "bossSeasons": [],
                "loginCampaigns": [], "eventCurrencies": [], "notices": [],
            }
        config = self._require_config()
        active_events = [event for event in config["events"] if _active(event, now_utc)]
        active_events.sort(key=lambda row: (-int(row.get("priority", 0)), row["id"]))
        projection: dict[str, Any] = {
            "available": True, "enabled": True, "revision": config["revision"],
            "activeEventIds": [row["id"] for row in active_events],
            "summonBanners": [], "timedShops": [], "bossSeasons": [],
            "loginCampaigns": [], "eventCurrencies": [], "notices": [],
        }
        for event in active_events:
            projection["eventCurrencies"].extend(
                dict(row, eventId=event["id"]) for row in event.get("eventCurrencies", [])
            )
            active_sections: list[str] = []
            for section in ("summonBanners", "timedShops", "bossSeasons", "loginCampaigns"):
                rows = []
                for component in event.get(section, []):
                    row = _component_window(component, event)
                    if _active(row, now_utc):
                        public = copy.deepcopy(row)
                        public["eventId"] = event["id"]
                        if section == "summonBanners":
                            public.pop("pools", None)
                            public.pop("weightsBps", None)
                            public["eventType"] = 0
                            public["url"] = ""
                        rows.append(public)
                if rows:
                    active_sections.append(section)
                    projection[section].extend(rows)
            notice = event.get("notice") or {}
            seed = f"{config['revision']}:{event['id']}"
            notice_id = int(hashlib.sha256(seed.encode("utf-8")).hexdigest()[:7], 16)
            body = notice.get("body", "Active event: " + ", ".join(active_sections or ["schedule"]))
            projection["notices"].append({
                "noticeId": notice_id, "msgId": notice_id, "type": 0,
                "eventId": event["id"],
                "title": notice.get("title", event["title"]),
                "body": body, "msg": body,
                "date": event["startUtc"].replace("T", " ").removesuffix("Z"),
                "itemList": [],
                "startUtc": event["startUtc"], "endUtc": event["endUtc"],
            })
        return projection

    @_atomic_mutation(has_balances=True)
    def summon(
        self,
        state: MutableMapping[str, Any],
        balances: MutableMapping[str, int],
        profile_id: str,
        banner_id: str,
        count: int,
        request_id: str,
        *,
        now: _dt.datetime | str | None = None,
        rng: random.Random | None = None,
    ) -> dict[str, Any]:
        """Debit, draw from a limited pool, update pity, and cache exact replay."""
        request_id = _require_request_id(request_id)
        now_utc = _coerce_now(now or self.clock())
        _, banner = self._find("summonBanners", banner_id, now_utc)
        profile = _profile_state(state, profile_id)
        op_key = f"summon:{banner_id}:{request_id}"
        replay = _cached(profile, op_key)
        if replay is not None:
            replay["replayed"] = True
            return replay
        cost = next((row for row in banner["costs"] if row["count"] == count), None)
        if cost is None:
            raise RequestRejectedError("unsupported summon count")
        self._spend(profile, balances, banner, cost["currency"], cost["amount"])
        pity_cfg = banner["pity"]
        pity = profile["pity"].setdefault(pity_cfg["carryKey"], {
            "pullsSinceUr": 0, "totalPulls": 0, "featuredGuaranteed": False,
        })
        generator = rng or random.SystemRandom()
        cards: list[int] = []
        rarities: list[str] = []
        hard_triggered = False
        for _ in range(count):
            hard = pity["pullsSinceUr"] >= pity_cfg["hardUr"] - 1
            rarity = "UR" if hard else self._weighted_rarity(banner, generator)
            if hard:
                hard_triggered = True
            card_id = self._draw_card(banner, rarity, pity, generator)
            cards.append(card_id)
            rarities.append(rarity)
            pity["totalPulls"] += 1
            pity["pullsSinceUr"] = 0 if rarity == "UR" else pity["pullsSinceUr"] + 1
        result = {
            "kind": "summon", "bannerId": banner_id, "requestId": request_id,
            "cards": cards, "rarities": rarities, "count": count,
            "cost": copy.deepcopy(cost), "hardPityTriggered": hard_triggered,
            "pity": copy.deepcopy(pity), "replayed": False,
        }
        validate_state(state)
        return _remember(profile, op_key, result)

    @_atomic_mutation(has_balances=True)
    def purchase_shop(
        self, state: MutableMapping[str, Any], balances: MutableMapping[str, int],
        profile_id: str, shop_id: str, sku: str, request_id: str, *,
        now: _dt.datetime | str | None = None,
    ) -> dict[str, Any]:
        request_id = _require_request_id(request_id)
        now_utc = _coerce_now(now or self.clock())
        event, shop = self._find("timedShops", shop_id, now_utc)
        profile = _profile_state(state, profile_id)
        op_key = f"shop:{shop_id}:{request_id}"
        replay = _cached(profile, op_key)
        if replay is not None:
            replay["replayed"] = True
            return replay
        item = next((row for row in shop["items"] if row["sku"] == sku), None)
        if item is None:
            raise RequestRejectedError("unknown timed-shop SKU")
        stock_key = f"{shop_id}:{sku}"
        bought = int(profile["shops"].get(stock_key, 0))
        if bought >= item["maxPurchases"]:
            raise RequestRejectedError("timed-shop purchase limit exhausted")
        self._spend(profile, balances, event, item["currency"], item["cost"])
        grants = self._apply_reward(profile, balances, event, item["reward"])
        profile["shops"][stock_key] = bought + 1
        result = {"kind": "shop", "shopId": shop_id, "sku": sku, "requestId": request_id,
                  "purchases": bought + 1, "grants": grants, "replayed": False}
        validate_state(state)
        return _remember(profile, op_key, result)

    @_atomic_mutation(has_balances=True)
    def claim_login(
        self, state: MutableMapping[str, Any], balances: MutableMapping[str, int],
        profile_id: str, campaign_id: str, day: int, request_id: str, *,
        now: _dt.datetime | str | None = None,
    ) -> dict[str, Any]:
        request_id = _require_request_id(request_id)
        now_utc = _coerce_now(now or self.clock())
        event, campaign = self._find("loginCampaigns", campaign_id, now_utc)
        profile = _profile_state(state, profile_id)
        op_key = f"login:{campaign_id}:{request_id}"
        replay = _cached(profile, op_key)
        if replay is not None:
            replay["replayed"] = True
            return replay
        current_day = int((now_utc - parse_utc(campaign["startUtc"])).total_seconds() // 86400) + 1
        if type(day) is not int or day < 1 or day > min(current_day, len(campaign["days"])):
            raise RequestRejectedError("login-campaign day is not yet claimable")
        claimed = profile["login"].setdefault(campaign_id, [])
        if day in claimed:
            raise RequestRejectedError("login-campaign day already claimed")
        reward = campaign["days"][day - 1]["reward"]
        grants = self._apply_reward(profile, balances, event, reward)
        claimed.append(day)
        result = {"kind": "login", "campaignId": campaign_id, "day": day,
                  "requestId": request_id, "grants": grants, "replayed": False}
        validate_state(state)
        return _remember(profile, op_key, result)

    @_atomic_mutation(has_balances=False)
    def record_boss_damage(
        self, state: MutableMapping[str, Any], profile_id: str, season_id: str,
        damage: int, request_id: str, *, now: _dt.datetime | str | None = None,
    ) -> dict[str, Any]:
        request_id = _require_request_id(request_id)
        now_utc = _coerce_now(now or self.clock())
        _, season = self._find("bossSeasons", season_id, now_utc)
        profile = _profile_state(state, profile_id)
        op_key = f"boss-damage:{season_id}:{request_id}"
        replay = _cached(profile, op_key)
        if replay is not None:
            replay["replayed"] = True
            return replay
        if type(damage) is not int or not 1 <= damage <= season["maxDamagePerRequest"]:
            raise RequestRejectedError("boss damage is outside the configured per-request bound")
        bosses = state.setdefault("bosses", {})
        boss = bosses.setdefault(season_id, {
            "maxHp": season["maxHp"], "hp": season["maxHp"], "damageByProfile": {},
        })
        if boss["maxHp"] != season["maxHp"]:
            raise RequestRejectedError("boss maxHp changed after season state was created")
        applied = min(damage, boss["hp"])
        boss["hp"] -= applied
        boss["damageByProfile"][profile_id] = int(boss["damageByProfile"].get(profile_id, 0)) + applied
        result = {"kind": "bossDamage", "seasonId": season_id, "requestId": request_id,
                  "appliedDamage": applied, "remainingHp": boss["hp"],
                  "profileDamage": boss["damageByProfile"][profile_id], "replayed": False}
        validate_state(state)
        return _remember(profile, op_key, result)

    @_atomic_mutation(has_balances=True)
    def claim_boss_reward(
        self, state: MutableMapping[str, Any], balances: MutableMapping[str, int],
        profile_id: str, season_id: str, request_id: str, *,
        now: _dt.datetime | str | None = None,
    ) -> dict[str, Any]:
        request_id = _require_request_id(request_id)
        now_utc = _coerce_now(now or self.clock())
        event, season = self._find("bossSeasons", season_id, now_utc, claim=True)
        profile = _profile_state(state, profile_id)
        op_key = f"boss-claim:{season_id}:{request_id}"
        replay = _cached(profile, op_key)
        if replay is not None:
            replay["replayed"] = True
            return replay
        if profile["bossClaims"].get(season_id):
            raise RequestRejectedError("boss-season reward already claimed")
        damage = int(state.get("bosses", {}).get(season_id, {}).get("damageByProfile", {}).get(profile_id, 0))
        tier = None
        for candidate in season["rewardTiers"]:
            if damage >= candidate["minDamage"]:
                tier = candidate
        if tier is None:
            raise RequestRejectedError("boss-season minimum damage was not reached")
        grants = self._apply_reward(profile, balances, event, tier["reward"])
        profile["bossClaims"][season_id] = True
        result = {"kind": "bossClaim", "seasonId": season_id, "requestId": request_id,
                  "damage": damage, "minDamage": tier["minDamage"], "grants": grants,
                  "replayed": False}
        validate_state(state)
        return _remember(profile, op_key, result)

    @staticmethod
    def _weighted_rarity(banner: Mapping[str, Any], rng: random.Random) -> str:
        pick = rng.randrange(10_000)
        running = 0
        for rarity in RARITIES:
            running += int(banner["weightsBps"][rarity])
            if pick < running:
                return rarity
        return "UR"

    @staticmethod
    def _draw_card(
        banner: Mapping[str, Any], rarity: str, pity: MutableMapping[str, Any], rng: random.Random,
    ) -> int:
        candidates = list(banner["pools"][rarity])
        if rarity == "UR" and banner["featuredIds"]:
            featured = list(banner["featuredIds"])
            nonfeatured = [value for value in candidates if value not in featured]
            force = bool(pity.get("featuredGuaranteed") and banner["pity"]["featuredGuarantee"])
            hit = force or rng.randrange(10_000) < banner["pity"]["featuredRateBps"] or not nonfeatured
            if hit:
                pity["featuredGuaranteed"] = False
                candidates = featured
            else:
                pity["featuredGuaranteed"] = True
                candidates = nonfeatured
        return int(candidates[rng.randrange(len(candidates))])

    @staticmethod
    def _currency_def(event: Mapping[str, Any], currency: str) -> Mapping[str, Any] | None:
        return next((row for row in event.get("eventCurrencies", []) if row["id"] == currency), None)

    def _spend(
        self, profile: MutableMapping[str, Any], balances: MutableMapping[str, int],
        event: Mapping[str, Any], currency: str, amount: int,
    ) -> None:
        wallet = balances if currency in BASE_CURRENCIES else profile["currencies"]
        current = wallet.get(currency, 0)
        if type(current) is not int or current < amount:
            raise RequestRejectedError(f"insufficient {currency}")
        wallet[currency] = current - amount

    def _apply_reward(
        self, profile: MutableMapping[str, Any], balances: MutableMapping[str, int],
        event: Mapping[str, Any], reward: Mapping[str, Any],
    ) -> list[dict[str, Any]]:
        reward = copy.deepcopy(dict(reward))
        kind = reward["kind"]
        amount = int(reward["amount"])
        if kind in BASE_CURRENCIES:
            current = balances.get(kind, 0)
            if type(current) is not int or current < 0 or current > _MAX_AMOUNT - amount:
                raise RequestRejectedError(f"{kind} reward would overflow")
            balances[kind] = current + amount
        elif kind == "event_currency":
            definition = self._currency_def(event, reward["id"])
            if definition is None:
                raise RequestRejectedError("reward names an unavailable event currency")
            current = int(profile["currencies"].get(reward["id"], 0))
            if current + amount > definition["maxBalance"]:
                raise RequestRejectedError("event-currency reward would exceed maxBalance")
            profile["currencies"][reward["id"]] = current + amount
        return [reward]


class LiveEventStateStore:
    """Optional standalone durable store using the repo's crash-safe JSON layer."""

    def __init__(self, path: str) -> None:
        self.store = SafeJsonStore(path, validator=validate_state)
        self._lock = threading.RLock()

    def load_or_initialize(self) -> dict[str, Any]:
        with self._lock:
            try:
                return self.store.load()
            except StateMissingError:
                return self.store.save(new_state())

    def transact(self, operation: Callable[[dict[str, Any]], Any]) -> Any:
        """Run one mutation and durable save under a process-local lock."""
        with self._lock:
            state = self.load_or_initialize()
            working = copy.deepcopy(state)
            result = operation(working)
            validate_state(working)
            self.store.save(working)
            return result


__all__ = [
    "AssetPolicy", "ConfigError", "ConfigUnavailableError", "EventInactiveError",
    "LiveEventError", "LiveEventPlatform", "LiveEventStateStore",
    "RequestRejectedError", "SAFE_BANNER_TARGETS", "format_utc", "new_state",
    "parse_utc", "validate_state",
]
