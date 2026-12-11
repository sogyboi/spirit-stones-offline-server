"""Private in-process dispatcher for Spirit Ops operator requests.

The game listener remains the only process allowed to touch live player state.
`server.py` admits this dispatcher only for loopback requests carrying the
dedicated operator capability.  Host tooling reaches it with `docker exec`, so
the capability and player data never transit the public dashboard.
"""

from __future__ import annotations

import urllib.parse
from typing import Any


API_PREFIX = "/operator/v1"
# Keep the existing wire version stable.  V2 is a read-model expansion inside
# the already-deployed private V1 transport, rather than a second listener or
# a compatibility-breaking URL namespace.
API_VERSION = 1
READ_MODEL_VERSION = 2


class OperatorRequestError(ValueError):
    """A bounded operator request failed validation."""


def _method(value: str) -> str:
    method = str(value or "").strip().upper()
    if method not in {"GET", "POST"}:
        raise OperatorRequestError("operator method is not allowed")
    return method


def _path(value: str) -> tuple[str, dict[str, list[str]]]:
    parsed = urllib.parse.urlsplit(str(value or ""))
    # Route matching is case-insensitive like the established game listener,
    # while query *values* remain untouched. Profile identifiers may be
    # case-sensitive, so lowercasing the full request target would turn a
    # support lookup into a false "unknown profile" result.
    path = parsed.path.casefold().rstrip("/") or "/"
    if not path.startswith(API_PREFIX + "/"):
        raise OperatorRequestError("operator path is outside the private API")
    # Normalize keys so mixed-case contract names such as profileId survive
    # while identifier values retain their original spelling.
    raw_query = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)
    query = {str(key).casefold(): values for key, values in raw_query.items()}
    return path, query


def _has(server: Any, name: str) -> bool:
    return name in server if isinstance(server, dict) else hasattr(server, name)


def _get(server: Any, name: str, default: Any = None) -> Any:
    return server.get(name, default) if isinstance(server, dict) else getattr(server, name, default)


def _capabilities(server: Any) -> dict[str, bool]:
    """Advertise only code paths installed in this exact immutable release."""
    return {
        "players": _has(server, "operator_player_search"),
        "playerDetail": _has(server, "operator_player_detail"),
        "presence": _has(server, "operator_player_search"),
        "staleAccounts": _has(server, "operator_stale_accounts"),
        "playerExport": _has(server, "operator_export_players"),
        "notices": _has(server, "operator_notice_request"),
        "mail": _has(server, "operator_mail_request"),
        "inventoryAdjustments": _has(server, "operator_inventory_request"),
        "audit": _has(server, "operator_audit_rows"),
        # V2 read contracts.  They are separate capabilities so an older
        # immutable server release leaves the dashboard in an honest locked
        # state instead of returning a guessed/local approximation.
        "playerTimeline": _has(server, "operator_player_timeline"),
        "playerFilterMetadata": _has(server, "operator_player_filter_metadata"),
        "inventoryExplorer": _has(server, "operator_inventory_explorer"),
        "staleAccountEvidence": _has(server, "operator_stale_account_evidence"),
        "masterData": _has(server, "operator_master_data_lookup"),
        "campaignMailReceipts": _has(server, "operator_campaign_mail_receipts"),
        "gameplayTelemetry": _has(server, "operator_gameplay_telemetry"),
        "crashRouteTelemetry": _has(server, "operator_crash_route_telemetry"),
        "configurationPreview": _has(server, "operator_configuration_preview"),
        "releaseMetadata": _has(server, "operator_release_metadata"),
        "releaseSafety": _has(server, "operator_release_safety"),
        "campaignControls": _has(server, "operator_campaign_controls"),
        "operationalInsights": _has(server, "operator_operational_insights"),
        "commandCenter": _has(server, "operator_command_center"),
        # Test Lab is deliberately a local-fixture capability.  Merely
        # importing the read function is insufficient: the server must also
        # attest that it is running under the managed disposable fixture.
        "testLab": (
            _has(server, "operator_test_lab")
            and bool(_get(server, "OPERATOR_TEST_LAB_ENABLED", False))
        ),
        "commandCenterCommands": (
            _has(server, "operator_command_center_command_request")
            and bool(_get(server, "OPERATOR_COMMAND_CENTER_ACTIONS_ENABLED", False))
        ),
        "attention": _has(server, "operator_attention_items"),
    }


def _contracts(server: Any) -> dict[str, Any]:
    """Describe the bounded private surface without disclosing server state.

    The dashboard uses this to explain a missing feature as a release/capability
    gap.  Route records deliberately contain only static contract facts; they
    never reveal a filesystem path, capability value, peer address, or raw
    persistence field.
    """
    capabilities = _capabilities(server)
    route_specs = (
        ("players", f"{API_PREFIX}/players", "GET", "sanitized_player_directory"),
        ("playerDetail", f"{API_PREFIX}/player", "GET", "sanitized_player_instances"),
        ("staleAccounts", f"{API_PREFIX}/stale-accounts", "GET", "activity_classification"),
        ("playerTimeline", f"{API_PREFIX}/player-timeline", "GET", "retained_player_provenance"),
        ("playerFilterMetadata", f"{API_PREFIX}/player-filter-metadata", "GET", "allowlisted_player_filter_contract"),
        ("inventoryExplorer", f"{API_PREFIX}/inventory-explorer", "GET", "authorized_exact_inventory_instances"),
        ("staleAccountEvidence", f"{API_PREFIX}/stale-account-evidence", "GET", "coverage_aware_activity_checklist"),
        ("masterData", f"{API_PREFIX}/master-data", "GET", "version_bound_master_catalog"),
        ("campaignMailReceipts", f"{API_PREFIX}/campaign-mail-receipts", "GET", "campaign_and_mail_receipts"),
        ("gameplayTelemetry", f"{API_PREFIX}/telemetry", "GET", "aggregate_operational_telemetry"),
        ("crashRouteTelemetry", f"{API_PREFIX}/crash-route-telemetry", "GET", "bounded_operational_route_evidence"),
        ("configurationPreview", f"{API_PREFIX}/configuration-preview", "GET", "validated_non_authoritative_configuration_descriptor"),
        ("releaseMetadata", f"{API_PREFIX}/release", "GET", "in_process_release_metadata"),
        ("releaseSafety", f"{API_PREFIX}/release-safety", "GET", "evidence_bound_release_safety"),
        ("campaignControls", f"{API_PREFIX}/campaign-controls", "GET", "bounded_campaign_preview_contracts"),
        ("operationalInsights", f"{API_PREFIX}/operational-insights", "GET", "privacy_bounded_operational_insights"),
        ("commandCenter", f"{API_PREFIX}/command-center", "GET", "durable_redacted_command_center_projection"),
        ("testLab", f"{API_PREFIX}/test-lab", "GET", "fixture_only_disposable_test_lab_evidence"),
        ("attention", f"{API_PREFIX}/attention", "GET", "bounded_attention_projection"),
        ("audit", f"{API_PREFIX}/audit", "GET", "sanitized_audit_rows"),
    )
    routes = []
    for capability, path, method, model in route_specs:
        available = bool(capabilities.get(capability, False))
        routes.append({
            "capability": capability,
            "path": path,
            "method": method,
            "model": model,
            "available": available,
            "availability": "available" if available else "not_installed_in_server_release",
            "mutatesState": False,
        })
    if _has(server, "operator_command_center_command_request"):
        available = bool(capabilities.get("commandCenterCommands", False))
        routes.append({
            "capability": "commandCenterCommands",
            "path": f"{API_PREFIX}/command-center-commands",
            "method": "POST",
            "model": "sealed_plan_command_ledger_transition",
            "available": available,
            "availability": "available" if available else "explicitly_disarmed",
            "mutatesState": True,
        })
    return {
        "readModelVersion": READ_MODEL_VERSION,
        "routes": routes,
        "boundary": {
            "transport": "private_loopback_capability",
            "rawState": "never_exposed",
            "scheduledMutationAuthority": False,
        },
    }


def dispatch(server: Any, method: str, target: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
    """Dispatch one already-authenticated request against the live server."""
    method = _method(method)
    path, query = _path(target)
    body = body if isinstance(body, dict) else {}

    if path == f"{API_PREFIX}/health" and method == "GET":
        return {
            "ok": True,
            "apiVersion": API_VERSION,
            "readModelVersion": READ_MODEL_VERSION,
            "build": str(_get(server, "SERVER_BUILD", "unknown")),
            "capabilities": _capabilities(server),
        }
    if path == f"{API_PREFIX}/capabilities" and method == "GET":
        return {
            "apiVersion": API_VERSION,
            "readModelVersion": READ_MODEL_VERSION,
            "capabilities": _capabilities(server),
            "contracts": _contracts(server),
        }

    if path == f"{API_PREFIX}/players" and method == "GET" and _has(server, "operator_player_search"):
        return _get(server, "operator_player_search")(
            query.get("q", [""])[0], query.get("limit", ["100"])[0],
            query.get("offset", ["0"])[0])
    if path == f"{API_PREFIX}/player" and method == "GET" and _has(server, "operator_player_detail"):
        return _get(server, "operator_player_detail")(
            query.get("profileid", [""])[0])
    if path == f"{API_PREFIX}/stale-accounts" and method == "GET" and _has(server, "operator_stale_accounts"):
        return _get(server, "operator_stale_accounts")(
            query.get("status", ["all"])[0], query.get("limit", ["100"])[0])
    if path == f"{API_PREFIX}/player-export" and method == "POST" and _has(server, "operator_export_players"):
        return _get(server, "operator_export_players")(body)
    if path == f"{API_PREFIX}/notices" and _has(server, "operator_notice_request"):
        return _get(server, "operator_notice_request")(method, body)
    if path == f"{API_PREFIX}/mail" and method == "POST" and _has(server, "operator_mail_request"):
        return _get(server, "operator_mail_request")(body)
    if path == f"{API_PREFIX}/inventory" and method == "POST" and _has(server, "operator_inventory_request"):
        return _get(server, "operator_inventory_request")(body)
    if path == f"{API_PREFIX}/audit" and method == "GET" and _has(server, "operator_audit_rows"):
        return {"rows": _get(server, "operator_audit_rows")(query.get("limit", ["100"])[0])}

    if (path == f"{API_PREFIX}/player-timeline" and method == "GET"
            and _has(server, "operator_player_timeline")):
        return _get(server, "operator_player_timeline")(
            query.get("profileid", [""])[0], query.get("limit", ["100"])[0])
    if (path == f"{API_PREFIX}/player-filter-metadata" and method == "GET"
            and _has(server, "operator_player_filter_metadata")):
        return _get(server, "operator_player_filter_metadata")()
    if (path == f"{API_PREFIX}/inventory-explorer" and method == "GET"
            and _has(server, "operator_inventory_explorer")):
        return _get(server, "operator_inventory_explorer")(
            query.get("profileid", [""])[0], query.get("kind", ["all"])[0],
            query.get("limit", ["100"])[0], query.get("offset", ["0"])[0])
    if (path == f"{API_PREFIX}/stale-account-evidence" and method == "GET"
            and _has(server, "operator_stale_account_evidence")):
        return _get(server, "operator_stale_account_evidence")(
            query.get("profileid", [""])[0])
    if path == f"{API_PREFIX}/master-data" and method == "GET" and _has(server, "operator_master_data_lookup"):
        return _get(server, "operator_master_data_lookup")(
            query.get("kind", [""])[0], query.get("q", [""])[0],
            query.get("limit", ["100"])[0], query.get("offset", ["0"])[0])
    if (path in (f"{API_PREFIX}/campaign-mail-receipts", f"{API_PREFIX}/receipts")
            and method == "GET" and _has(server, "operator_campaign_mail_receipts")):
        return _get(server, "operator_campaign_mail_receipts")(
            query.get("profileid", [""])[0], query.get("limit", ["100"])[0],
            query.get("offset", ["0"])[0])
    if path == f"{API_PREFIX}/telemetry" and method == "GET" and _has(server, "operator_gameplay_telemetry"):
        return _get(server, "operator_gameplay_telemetry")()
    if (path == f"{API_PREFIX}/crash-route-telemetry" and method == "GET"
            and _has(server, "operator_crash_route_telemetry")):
        return _get(server, "operator_crash_route_telemetry")()
    if (path == f"{API_PREFIX}/configuration-preview" and method == "GET"
            and _has(server, "operator_configuration_preview")):
        return _get(server, "operator_configuration_preview")()
    if path == f"{API_PREFIX}/release" and method == "GET" and _has(server, "operator_release_metadata"):
        return _get(server, "operator_release_metadata")()
    if path == f"{API_PREFIX}/release-safety" and method == "GET" and _has(server, "operator_release_safety"):
        return _get(server, "operator_release_safety")()
    if path == f"{API_PREFIX}/campaign-controls" and method == "GET" and _has(server, "operator_campaign_controls"):
        return _get(server, "operator_campaign_controls")()
    if path == f"{API_PREFIX}/operational-insights" and method == "GET" and _has(server, "operator_operational_insights"):
        return _get(server, "operator_operational_insights")()
    if path == f"{API_PREFIX}/command-center" and method == "GET" and _has(server, "operator_command_center"):
        return _get(server, "operator_command_center")()
    if (path == f"{API_PREFIX}/test-lab" and method == "GET"
            and _has(server, "operator_test_lab")
            and bool(_get(server, "OPERATOR_TEST_LAB_ENABLED", False))):
        return _get(server, "operator_test_lab")()
    if (path == f"{API_PREFIX}/command-center-commands" and method == "POST"
            and _has(server, "operator_command_center_command_request")):
        return _get(server, "operator_command_center_command_request")(body)
    if path == f"{API_PREFIX}/attention" and method == "GET" and _has(server, "operator_attention_items"):
        return _get(server, "operator_attention_items")(query.get("limit", ["100"])[0])

    raise OperatorRequestError("operator route or capability is unavailable")
