"""Versioned no-IAP economy policy for the offline Spirit Stones server.

This module is intentionally independent from ``server.py`` and profile I/O.
It owns prices, rarity-first draw planning, pity/featured state, renewable Gem
amounts, IAP fail-closed classification, and canonical quest-clear identity.
Callers are responsible for committing the returned plan in one locked profile
transaction and storing the resulting response in the native reqseq ledger.
"""

from __future__ import annotations

import copy
import random
from typing import Any, Mapping, MutableMapping, Sequence


POLICY_VERSION = 5
RARITY_ORDER = ("N", "HN", "R", "SR", "UR")
RARITY_RANK = {name: index for index, name in enumerate(RARITY_ORDER)}
CANONICAL_BUNDLE_PRICES = {1: 30, 5: 145, 10: 270, 20: 520}
SILVER_CARD_GOLD_PRICES = {2: 5_000, 3: 50_000, 4: 100_000}
GOLD_CARD_TICKET_PRICES = {1: 1, 2: 5, 3: 10}
GOLD_ITEM_TICKET_PRICES = {1: 1, 2: 5, 3: 10}
# The stock client has a Platinum Ticket counter and localized "use ticket"
# prompt. Keep the ticket redemption on the already-recovered Platinum Card
# Pack endpoint: one ticket buys its one-card SKU, while the two bundle SKUs
# remain Gem purchases. This prevents achievement type 17 from becoming a
# durable but unusable account counter.
PLATINUM_CARD_TICKET_PRICES = {1: 1}
PLATINUM_CARD_GEM_PRICES = {2: 750, 3: 1_500}
FAVORITE_CARD_PACK_GEM_PRICE = 300
# Equipment uses the renewable Gold economy, not premium Gems.  These bundle
# prices stay above the deterministic OG sell value of every item produced by
# the corresponding 1/5/10/20 offline pack (500/5,500/11,500/25,000 Gold), so
# buying and immediately selling a pack can never break even.
CANONICAL_EQUIPMENT_BUNDLE_PRICES = {1: 2_000, 5: 9_500, 10: 18_000, 20: 34_000}
NORMAL_CHEST_GOLD_PRICES = {1: 5_000, 11: 50_000}

# The retired service owned the historical banner table, so these thresholds
# are an explicit offline reconstruction from the recovered seven-step client
# flow.  They are deliberately internal policy: the stock APK receives its
# ordinary card/balance response and never has to parse a new step-up field.
PREMIUM_GEM_STEP_MAX = 7
PREMIUM_GEM_STEP_WEIGHTS = {
    # Early paid Gem pulls cannot fall back to R.  This is the low-SR floor
    # testers remember from the original Platinum banner.
    1: {"SR": 100.0},
    2: {"SR": 100.0},
    3: {"SR": 100.0},
    # The middle band keeps the SR floor while adding an escalating UR chance.
    4: {"SR": 85.0, "UR": 15.0},
    5: {"SR": 85.0, "UR": 15.0},
    6: {"SR": 85.0, "UR": 15.0},
    # The seventh paid Gem pull is the durable ceiling.
    7: {"UR": 100.0},
}


_PROFILES: dict[str, dict[str, Any]] = {
    "canonical": {
        "bundle_prices": CANONICAL_BUNDLE_PRICES,
        "equipment_bundle_prices": CANONICAL_EQUIPMENT_BUNDLE_PRICES,
        "standard_weights": {"N": 62.0, "HN": 25.0, "R": 11.0, "SR": 2.0, "UR": 0.0},
        "premium_weights": {"N": 0.0, "HN": 0.0, "R": 77.5, "SR": 20.0, "UR": 2.5},
        "guaranteed_sr": {1: 0, 5: 0, 10: 1, 20: 2},
        "hard_pity": 40,
        "featured_rate": 0.5,
        "requires_reqseq": True,
        "daily_free_summons": 1,
        "renewable_gems": {
            "daily_login": 5,
            "daily_mission": 5,
            "weekly_solo": 60,
            "guild_attendance": 1,
            "worldboss_attendance": 1,
        },
        "daily_dungeon_gems": {1: 2, 2: 3, 3: 0, 4: 0},
        "weekly_solo_target": 60,
    },
    # Keeps test progression brisk while preserving real debit, replay, pity,
    # and insufficient-balance behavior.
    "accelerated": {
        "bundle_prices": {1: 5, 5: 20, 10: 35, 20: 60},
        "equipment_bundle_prices": CANONICAL_EQUIPMENT_BUNDLE_PRICES,
        "standard_weights": {"N": 45.0, "HN": 30.0, "R": 20.0, "SR": 5.0, "UR": 0.0},
        "premium_weights": {"N": 0.0, "HN": 0.0, "R": 75.0, "SR": 20.0, "UR": 5.0},
        "guaranteed_sr": {1: 0, 5: 1, 10: 2, 20: 4},
        "hard_pity": 10,
        "featured_rate": 0.5,
        "requires_reqseq": True,
        "daily_free_summons": 1,
        "renewable_gems": {
            "daily_login": 15,
            "daily_mission": 15,
            "weekly_solo": 180,
            "guild_attendance": 3,
            "worldboss_attendance": 3,
        },
        "daily_dungeon_gems": {1: 6, 2: 9, 3: 0, 4: 0},
        "weekly_solo_target": 180,
    },
    # Explicit tester mode: free draws and no reqseq requirement. It must be
    # selected deliberately and is never inferred from a player's wealth.
    "sandbox": {
        "bundle_prices": {1: 0, 5: 0, 10: 0, 20: 0},
        "equipment_bundle_prices": {1: 0, 5: 0, 10: 0, 20: 0},
        "standard_weights": {"N": 20.0, "HN": 20.0, "R": 30.0, "SR": 25.0, "UR": 5.0},
        "premium_weights": {"N": 0.0, "HN": 0.0, "R": 40.0, "SR": 40.0, "UR": 20.0},
        "guaranteed_sr": {1: 0, 5: 1, 10: 2, 20: 4},
        "hard_pity": 5,
        "featured_rate": 1.0,
        "requires_reqseq": False,
        "daily_free_summons": 1,
        "renewable_gems": {
            "daily_login": 0,
            "daily_mission": 0,
            "weekly_solo": 0,
            "guild_attendance": 0,
            "worldboss_attendance": 0,
        },
        "daily_dungeon_gems": {1: 0, 2: 0, 3: 0, 4: 0},
        "weekly_solo_target": 0,
    },
}


def normalize_profile(value: Any, default: str = "canonical") -> str:
    name = str(value or "").strip().lower()
    if name in _PROFILES:
        return name
    fallback = str(default or "canonical").strip().lower()
    return fallback if fallback in _PROFILES else "canonical"


def profile_policy(profile: Any) -> dict[str, Any]:
    return copy.deepcopy(_PROFILES[normalize_profile(profile)])


def _bundle_sum(prices: Mapping[int, int], count: int) -> int:
    """Price an uncommon count by exact 20/10/5/1 bundle composition."""
    remaining = max(1, int(count))
    total = 0
    for size in (20, 10, 5, 1):
        bundles, remaining = divmod(remaining, size)
        total += bundles * max(0, int(prices[size]))
    return total


def summon_price(profile: Any, count: int) -> int:
    policy = _PROFILES[normalize_profile(profile)]
    return _bundle_sum(policy["bundle_prices"], count)


def equipment_summon_price(profile: Any, count: int) -> int:
    policy = _PROFILES[normalize_profile(profile)]
    return _bundle_sum(policy["equipment_bundle_prices"], count)


def is_equipment_endpoint(path: Any) -> bool:
    name = endpoint_name(path)
    return any(token in name for token in (
        "itempack", "itemchest", "silveritem", "golditem",
        "platinumitem", "favoriteitem",
    ))


def purchase_quote(profile: Any, path: Any, sku: Any, count: Any) -> dict[str, Any]:
    """Quote the native summon currency before an atomic debit/grant.

    Historical Gold and Heart products are kept distinct from Gem banners.
    Sandbox makes every quote free without disguising its native currency,
    which lets response builders keep the balance fields the APK expects.
    """
    profile_name = normalize_profile(profile)
    name = endpoint_name(path)
    try:
        sku_number = int(sku or 0)
    except (TypeError, ValueError):
        sku_number = 0
    try:
        draw_count = max(1, int(count))
    except (TypeError, ValueError):
        draw_count = 1

    daily_free = name == "shop_silvercardpack" and sku_number == 5
    if name in ("shop_goldcardpack", "shop_platinumcardpack") and sku_number not in (1, 2, 3):
        raise ValueError("Unsupported card pack product")
    if name == "shop_silvercardpack" and sku_number not in (1, 2, 3, 4, 5):
        raise ValueError("Unsupported Silver Pack product")
    if name == "shop_golditempack":
        if sku_number not in GOLD_ITEM_TICKET_PRICES:
            raise ValueError("Unsupported Gold Equipment Pack product")
        currency = "itemTicket"
        amount = GOLD_ITEM_TICKET_PRICES[sku_number]
        response_fields = ("itemTicket", "gem", "money")
    elif name == "shop_itemchest":
        # The legacy Item Chest callback calls the paid balance ``dollar``.
        # It is the Gem wallet (not the Gold used by the ShopNew equipment
        # packs).  Keep the existing reconstructed equipment quote unchanged;
        # only route it through its recovered native currency contract.
        currency = "gem"
        amount = equipment_summon_price(profile_name, draw_count)
        response_fields = ("dollar", "gem", "cash")
    elif is_equipment_endpoint(name):
        currency = "gold"
        amount = equipment_summon_price(profile_name, draw_count)
        response_fields = ("money", "gold")
    elif "normalchest" in name:
        currency = "gold"
        amount = NORMAL_CHEST_GOLD_PRICES.get(draw_count, 5_000 * draw_count)
        response_fields = ("money", "gold", "heart")
    elif name == "shop_silvercardpack" and sku_number == 1:
        currency = "heart"
        amount = 10
        response_fields = ("heart", "gem", "money")
    elif name == "shop_silvercardpack" and sku_number in SILVER_CARD_GOLD_PRICES:
        currency = "gold"
        amount = SILVER_CARD_GOLD_PRICES[sku_number]
        response_fields = ("money", "gold", "heart")
    elif name == "shop_goldcardpack":
        currency = "goldTicket"
        amount = GOLD_CARD_TICKET_PRICES[sku_number]
        response_fields = ("goldTicket", "gem", "money")
    elif name == "shop_platinumcardpack":
        if sku_number in PLATINUM_CARD_TICKET_PRICES:
            currency = "platinumTicket"
            amount = PLATINUM_CARD_TICKET_PRICES[sku_number]
            response_fields = ("platinumTicket", "gem", "cash", "money")
        else:
            currency = "gem"
            amount = PLATINUM_CARD_GEM_PRICES[sku_number]
            response_fields = ("gem", "cash", "goldTicket", "money")
    elif name == "shop_favoritecardpack":
        currency = "gem"
        amount = FAVORITE_CARD_PACK_GEM_PRICE
        response_fields = ("gem", "cash", "money")
    elif name == "shop_cardchestbymoney":
        # This is a Gold product. Using the 30-Gem quote as 30 Gold enabled
        # unlimited buy/sell profit even for the cheapest base card.
        currency = "gold"
        amount = NORMAL_CHEST_GOLD_PRICES.get(draw_count, 5_000 * draw_count)
        response_fields = ("money", "gold")
    elif name == "shop_friendcardchest":
        # friendPoint is a distinct Heart/friend-summon counter.  The native
        # callback stores this returned post-debit balance in AccountModel.
        currency = "friendPoint"
        amount = summon_price(profile_name, draw_count)
        response_fields = ("friendPoint",)
    elif daily_free:
        currency = "free"
        amount = 0
        response_fields = ("heart", "gem", "money")
    else:
        currency = "gem"
        amount = summon_price(profile_name, draw_count)
        response_fields = ("gem", "cash")

    tester_free = profile_name == "sandbox"
    if tester_free:
        amount = 0
    return {
        "profile": profile_name,
        "currency": currency,
        "amount": max(0, int(amount)),
        "count": draw_count,
        "sku": sku_number,
        "dailyFree": daily_free,
        "testerFree": tester_free,
        "responseFields": list(response_fields),
    }


def guaranteed_sr_count(profile: Any, count: int) -> int:
    policy = _PROFILES[normalize_profile(profile)]
    count = max(1, int(count))
    exact = policy["guaranteed_sr"].get(count)
    if exact is not None:
        return max(0, int(exact))
    # Unusual legacy counts compose their guarantees like their price.
    remaining = count
    total = 0
    for size in (20, 10, 5, 1):
        bundles, remaining = divmod(remaining, size)
        total += bundles * max(0, int(policy["guaranteed_sr"].get(size, 0)))
    return total


def summon_weights(profile: Any, pool: str = "premium") -> dict[str, float]:
    policy = _PROFILES[normalize_profile(profile)]
    key = "premium_weights" if str(pool).lower() == "premium" else "standard_weights"
    return dict(policy[key])


def hard_pity_count(profile: Any) -> int:
    return max(1, int(_PROFILES[normalize_profile(profile)]["hard_pity"]))


def requires_reqseq(profile: Any) -> bool:
    return bool(_PROFILES[normalize_profile(profile)]["requires_reqseq"])


def daily_free_summons(profile: Any) -> int:
    return max(0, int(_PROFILES[normalize_profile(profile)]["daily_free_summons"]))


def renewable_gems(profile: Any, source: str, units: int = 1) -> int:
    policy = _PROFILES[normalize_profile(profile)]
    source = str(source).strip().lower()
    if source == "daily_dungeon":
        # For this source, units is the native 1..4 difficulty level rather
        # than a multiplier. This keeps the tier reward decision centralized.
        return daily_dungeon_gems(profile, units)
    table = policy["renewable_gems"]
    return max(0, int(table.get(source, 0))) * max(0, int(units))


def daily_dungeon_gems(profile: Any, tier: int) -> int:
    policy = _PROFILES[normalize_profile(profile)]
    tier = max(1, min(4, int(tier)))
    return max(0, int(policy["daily_dungeon_gems"].get(tier, 0)))


def weekly_solo_target(profile: Any) -> int:
    policy = _PROFILES[normalize_profile(profile)]
    return max(0, int(policy["weekly_solo_target"]))


_IAP_ENDPOINTS = frozenset({
    "shop_dollar",
    "shop_onedayeventdollar",
    "shop_paymentpack",
    "shop_startpackage",
    "shop_emeraldpack1",
})


def endpoint_name(path: Any) -> str:
    return str(path or "").lower().split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1]


def is_iap_endpoint(path: Any) -> bool:
    name = endpoint_name(path)
    if name in _IAP_ENDPOINTS:
        return True
    return any(token in name for token in ("receipt", "billing", "purchasevalidation", "validatepurchase", "_iap"))


def validate_stage_identity(
    supplied_stage_id: Any,
    canonical_stage_id: Any,
    native_stage_id: Any,
) -> dict[str, int]:
    canonical = int(canonical_stage_id)
    native = int(native_stage_id)
    supplied = int(supplied_stage_id or canonical)
    allowed = {canonical, native}
    if supplied not in allowed:
        raise ValueError(
            f"stageId {supplied} does not match canonical {canonical} or native {native}"
        )
    return {
        "stageId": canonical,
        "nativeStageId": native if supplied == native else canonical,
        "suppliedStageId": supplied,
    }


def canonical_replay_key(stage_data: Mapping[str, Any] | None, canonical_stage_id: Any) -> str:
    first_clear = stage_data.get("first_clear", {}) if isinstance(stage_data, Mapping) else {}
    value = first_clear.get("replay_key") if isinstance(first_clear, Mapping) else None
    return str(value or f"quest_stage:{int(canonical_stage_id)}")


def normalize_tracker(value: MutableMapping[str, Any] | None = None) -> dict[str, Any]:
    source = value if isinstance(value, MutableMapping) else {}
    return {
        "policyVersion": POLICY_VERSION,
        "totalPulls": max(0, int(source.get("totalPulls", 0) or 0)),
        "premiumPulls": max(0, int(source.get("premiumPulls", 0) or 0)),
        "pullsSinceUr": max(0, int(source.get("pullsSinceUr", 0) or 0)),
        "featuredGuaranteed": bool(source.get("featuredGuaranteed", False)),
        "lastFeaturedCardId": max(0, int(source.get("lastFeaturedCardId", 0) or 0)),
        "gemStep": max(1, min(
            PREMIUM_GEM_STEP_MAX,
            int(source.get("gemStep", 1) or 1),
        )),
    }


def _weighted_rarity(
    weights: Mapping[str, float],
    pools: Mapping[str, Sequence[int]],
    rng: random.Random,
) -> str:
    rows = [
        (rarity, max(0.0, float(weights.get(rarity, 0.0))))
        for rarity in RARITY_ORDER
        if pools.get(rarity) and float(weights.get(rarity, 0.0)) > 0
    ]
    if not rows:
        rows = [(rarity, 1.0) for rarity in RARITY_ORDER if pools.get(rarity)]
    if not rows:
        raise ValueError("summon pool has no eligible cards")
    total = sum(weight for _, weight in rows)
    pick = rng.random() * total
    running = 0.0
    for rarity, weight in rows:
        running += weight
        if pick < running:
            return rarity
    return rows[-1][0]


def _choice(values: Sequence[int], rng: random.Random) -> int:
    if not values:
        raise ValueError("cannot choose from an empty summon pool")
    return int(values[rng.randrange(len(values))])


def plan_summon(
    profile: Any,
    count: int,
    pools: Mapping[str, Sequence[int]],
    tracker: MutableMapping[str, Any] | None = None,
    *,
    pool: str = "premium",
    featured_ids: Sequence[int] = (),
    rng: random.Random | None = None,
    weights_override: Mapping[str, float] | None = None,
    guarantee_override: int | None = None,
    guarantee_ur_override: int | None = None,
    pity_enabled: bool = True,
    progressive_gem: bool = False,
) -> dict[str, Any]:
    """Plan card IDs and the next pity state without mutating caller state."""
    profile_name = normalize_profile(profile)
    policy = _PROFILES[profile_name]
    rng = rng or random.SystemRandom()
    count = max(1, int(count))
    next_tracker = normalize_tracker(tracker)
    weights = dict(weights_override or summon_weights(profile_name, pool))
    pity_limit = hard_pity_count(profile_name)
    rarities: list[str] = []
    hard_flags: list[bool] = []
    starting_gem_step = next_tracker["gemStep"]

    for _ in range(count):
        hard = bool(pity_enabled and pools.get("UR") and next_tracker["pullsSinceUr"] >= pity_limit - 1)
        draw_weights = weights
        if progressive_gem and str(pool).lower() == "premium":
            draw_weights = PREMIUM_GEM_STEP_WEIGHTS[next_tracker["gemStep"]]
        rarity = "UR" if hard else _weighted_rarity(draw_weights, pools, rng)
        rarities.append(rarity)
        hard_flags.append(hard)
        next_tracker["totalPulls"] += 1
        if pity_enabled:
            next_tracker["premiumPulls"] += 1
            if rarity == "UR":
                next_tracker["pullsSinceUr"] = 0
            else:
                next_tracker["pullsSinceUr"] += 1
        if progressive_gem:
            next_tracker["gemStep"] = (
                1 if rarity == "UR"
                else min(PREMIUM_GEM_STEP_MAX, next_tracker["gemStep"] + 1)
            )

    guarantee = guaranteed_sr_count(profile_name, count) if guarantee_override is None else max(0, int(guarantee_override))
    current_high = sum(RARITY_RANK.get(rarity, -1) >= RARITY_RANK["SR"] for rarity in rarities)
    for _ in range(max(0, guarantee - current_high)):
        replacement = next(
            (index for index in range(len(rarities) - 1, -1, -1) if RARITY_RANK.get(rarities[index], -1) < RARITY_RANK["SR"]),
            None,
        )
        if replacement is None:
            break
        rarities[replacement] = "SR" if pools.get("SR") else "UR"

    guaranteed_ur = max(0, int(guarantee_ur_override or 0))
    current_ur = sum(rarity == "UR" for rarity in rarities)
    for _ in range(max(0, guaranteed_ur - current_ur)):
        replacement = next(
            (index for index in range(len(rarities) - 1, -1, -1) if rarities[index] != "UR"),
            None,
        )
        if replacement is None or not pools.get("UR"):
            break
        rarities[replacement] = "UR"

    # Guaranteed replacements are part of the real pull result. Recompute the
    # premium pity tail so an inserted UR resets the next-pull counter.
    if pity_enabled:
        trailing_non_ur = 0
        for rarity in reversed(rarities):
            if rarity == "UR":
                break
            trailing_non_ur += 1
        next_tracker["pullsSinceUr"] = trailing_non_ur

    # Guarantee insertion changes the real result.  Rebuild the persisted step
    # from the final rarity sequence so a 10+1 UR guarantee and an exact reqseq
    # replay cannot leave the next session on a stale pre-guarantee step.
    if progressive_gem:
        gem_step = starting_gem_step
        for rarity in rarities:
            gem_step = 1 if rarity == "UR" else min(PREMIUM_GEM_STEP_MAX, gem_step + 1)
        next_tracker["gemStep"] = gem_step

    featured = {int(value) for value in featured_ids}
    ur_pool = [int(value) for value in pools.get("UR", ())]
    featured_pool = [value for value in ur_pool if value in featured]
    nonfeatured_pool = [value for value in ur_pool if value not in featured]
    cards: list[int] = []
    featured_hits: list[int] = []
    for index, rarity in enumerate(rarities):
        candidates = [int(value) for value in pools.get(rarity, ())]
        if rarity == "UR" and featured_pool:
            force_featured = bool(hard_flags[index] or next_tracker["featuredGuaranteed"])
            choose_featured = force_featured or rng.random() < float(policy["featured_rate"])
            if choose_featured or not nonfeatured_pool:
                card_id = _choice(featured_pool, rng)
                next_tracker["featuredGuaranteed"] = False
                next_tracker["lastFeaturedCardId"] = card_id
                featured_hits.append(index)
            else:
                card_id = _choice(nonfeatured_pool, rng)
                next_tracker["featuredGuaranteed"] = True
        else:
            card_id = _choice(candidates, rng)
        cards.append(card_id)

    return {
        "profile": profile_name,
        "policyVersion": POLICY_VERSION,
        "count": count,
        "price": summon_price(profile_name, count),
        "rarities": rarities,
        "cardIds": cards,
        "guaranteedSr": guarantee,
        "guaranteedUr": guaranteed_ur,
        "hardPityTriggered": any(hard_flags),
        "featuredHitIndexes": featured_hits,
        "tracker": next_tracker,
    }
