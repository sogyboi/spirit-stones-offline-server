#!/usr/bin/env python3
"""Fail closed unless the immutable server has an explicit live configuration.

The workstation source deliberately keeps convenient local defaults for the
LAN emulator.  A production container must start through this entrypoint so a
missing state mount, certificate, public authority, or player-safe control
file cannot silently turn into a LAN/default-server launch.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile


CODE_ROOT = Path(__file__).resolve().parent

REQUIRED_VALUES = (
    "SPIRIT_STONES_BIND_HOST",
    "SPIRIT_STONES_BIND_PORT",
    "SPIRIT_STONES_ADVERTISE_IP",
    "SPIRIT_STONES_ADVERTISE_PORT",
    "SPIRIT_STONES_CERT",
    "SPIRIT_STONES_KEY",
    "SPIRIT_STONES_CONTROL_STATE_PATH",
    "SPIRIT_STONES_PROGRESS_STATE_PATH",
    "SPIRIT_STONES_SOCIAL_STATE_PATH",
    "SPIRIT_STONES_GUILD_STATE_PATH",
    "SPIRIT_STONES_PROFILE_STATE_DIR",
    "SPIRIT_STONES_SHARED_STATE_PATH",
    "SPIRIT_STONES_DIAGNOSTICS_DB_PATH",
    "SPIRIT_STONES_WITHDRAWAL_ARCHIVE_DIR",
    "SPIRIT_STONES_LOG_PATH",
    "SPIRIT_STONES_SHARED_HOME_ID",
)

# The public Zima image is deliberately a stdlib-only server runtime.  The
# Android in-process federation bridge and the older desktop federation mail
# adapter are separate products with their own cryptographic dependency set;
# silently accepting their configuration here would make a slim Zima payload
# appear complete until a player opened one of those routes.
UNSUPPORTED_ZIMA_RUNTIME_VALUES = (
    "SPIRIT_STONES_FEDERATION_DB_PATH",
    "SPIRIT_STONES_FEDERATION_HOME_ID",
)


class ProductionConfigurationError(RuntimeError):
    """An operator configuration is missing or would enable a local fixture."""


SERVER184_REQUIRED_RUNTIME_FLAGS = {
    # Server184 is intentionally self-arming for the existing restricted
    # Zima deploy lane.  The live Server183 container predates these variables,
    # so a release restart cannot depend on a host-admin compose edit.  An
    # explicit conflicting value still fails closed.
    "SPIRIT_STONES_REQUIRE_PARENT_FSYNC": "1",
    "SPIRIT_STONES_ENABLE_PRODUCTION_CANDIDATE_CRASH_DIAGNOSTICS": "1",
}


def arm_server184_runtime_policy() -> None:
    """Require Server184 durability and tester diagnostics in this process.

    Missing values are supplied by the immutable Server184 entrypoint so the
    existing restricted deploy controller can safely restart the older
    container.  A host value that tries to disable or alter either policy is
    rejected rather than silently overridden.
    """
    for name, required_value in SERVER184_REQUIRED_RUNTIME_FLAGS.items():
        configured = str(os.environ.get(name) or "").strip()
        if configured not in ("", required_value):
            raise ProductionConfigurationError(f"{name} must be {required_value}")
        os.environ[name] = required_value


def _required(name: str) -> str:
    value = str(os.environ.get(name) or "").strip()
    if not value:
        raise ProductionConfigurationError(f"missing required environment: {name}")
    return value


def _absolute_path(name: str) -> Path:
    path = Path(_required(name))
    if not path.is_absolute():
        raise ProductionConfigurationError(f"{name} must be an absolute path")
    return path.resolve(strict=False)


def _outside_code_root(name: str, path: Path) -> None:
    try:
        path.relative_to(CODE_ROOT)
    except ValueError:
        return
    raise ProductionConfigurationError(
        f"{name} must be mounted outside the immutable release payload")


def _nearest_existing_parent(path: Path) -> Path:
    current = path if path.is_dir() else path.parent
    while not current.exists() and current != current.parent:
        current = current.parent
    return current


def _require_writable_parent(name: str, path: Path) -> None:
    parent = _nearest_existing_parent(path)
    if not parent.is_dir() or not os.access(parent, os.W_OK):
        raise ProductionConfigurationError(f"{name} parent is not writable")


def _validate_port(name: str, *, allow_privileged: bool = False) -> None:
    try:
        value = int(_required(name))
    except ValueError as exc:
        raise ProductionConfigurationError(f"{name} must be an integer port") from exc
    minimum = 1 if allow_privileged else 1024
    if not minimum <= value <= 65535:
        raise ProductionConfigurationError(
            f"{name} must be between {minimum} and 65535")


def _validate_public_advertise_host(value: str) -> None:
    lower = value.strip().lower().rstrip(".")
    if lower in {"localhost", "localhost.localdomain"} or not lower:
        raise ProductionConfigurationError("SPIRIT_STONES_ADVERTISE_IP must be a public host")
    try:
        parsed = ipaddress.ip_address(lower)
    except ValueError:
        if any(character.isspace() for character in lower) or "/" in lower or "\\" in lower:
            raise ProductionConfigurationError("SPIRIT_STONES_ADVERTISE_IP is not a hostname")
        return
    if not parsed.is_global:
        raise ProductionConfigurationError("SPIRIT_STONES_ADVERTISE_IP must not be a private/reserved address")


def _load_control_state(path: Path) -> dict:
    if not path.is_file() or path.is_symlink():
        raise ProductionConfigurationError(
            "SPIRIT_STONES_CONTROL_STATE_PATH must be an existing regular JSON file")
    try:
        value = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProductionConfigurationError("control-state JSON is unreadable") from exc
    if not isinstance(value, dict):
        raise ProductionConfigurationError("control-state root must be an object")
    return value


def validate_zima_runtime_profile() -> None:
    for name in UNSUPPORTED_ZIMA_RUNTIME_VALUES:
        if str(os.environ.get(name) or "").strip():
            raise ProductionConfigurationError(
                f"{name} belongs to the Android/full-federation runtime, not the stdlib Zima image")


def _section(value: dict, name: str) -> dict:
    section = value.get(name)
    if not isinstance(section, dict):
        raise ProductionConfigurationError(f"control-state requires a {name} object")
    return section


def _validate_player_safe_control_state(value: dict) -> None:
    account = _section(value, "account")
    economy = _section(value, "economy")
    battle = _section(value, "battle")
    identity = _section(value, "identity")
    mail = _section(value, "mail")
    hellgate_reward_view = _section(value, "hellgate_reward_view")
    if str(account.get("profile") or "").strip().lower() == "qa":
        raise ProductionConfigurationError("control-state account.profile must not be qa")
    if str(economy.get("profile") or "").strip().lower() != "canonical":
        raise ProductionConfigurationError("control-state economy.profile must be canonical")
    if battle.get("all_systems_accessible") is not False:
        raise ProductionConfigurationError(
            "control-state battle.all_systems_accessible must be false for live progression")
    if identity.get("reject_unknown_login_keys") is not True:
        raise ProductionConfigurationError(
            "control-state identity.reject_unknown_login_keys must be true")
    if mail.get("seed_test_gifts") is not False:
        raise ProductionConfigurationError("control-state mail.seed_test_gifts must be false")
    if hellgate_reward_view.get("raid_enabled") is not False:
        raise ProductionConfigurationError(
            "control-state hellgate_reward_view.raid_enabled must remain false")
    try:
        safe_reward_card_id = int(hellgate_reward_view.get("card_id", 0))
    except (TypeError, ValueError) as exc:
        raise ProductionConfigurationError(
            "control-state hellgate_reward_view.card_id must be an integer") from exc
    if safe_reward_card_id != 6:
        raise ProductionConfigurationError(
            "control-state hellgate_reward_view.card_id must remain APK-safe card 6")


def validate_configuration() -> None:
    validate_zima_runtime_profile()
    for name in REQUIRED_VALUES:
        _required(name)
    _validate_port("SPIRIT_STONES_BIND_PORT")
    _validate_port("SPIRIT_STONES_ADVERTISE_PORT", allow_privileged=True)
    if _required("SPIRIT_STONES_BIND_HOST") not in {"0.0.0.0"}:
        raise ProductionConfigurationError("SPIRIT_STONES_BIND_HOST must be 0.0.0.0")
    _validate_public_advertise_host(_required("SPIRIT_STONES_ADVERTISE_IP"))
    for name in ("SPIRIT_STONES_CERT", "SPIRIT_STONES_KEY"):
        path = _absolute_path(name)
        _outside_code_root(name, path)
        if not path.is_file() or path.is_symlink():
            raise ProductionConfigurationError(f"{name} must name an existing regular secret file")
    control_path = _absolute_path("SPIRIT_STONES_CONTROL_STATE_PATH")
    _outside_code_root("SPIRIT_STONES_CONTROL_STATE_PATH", control_path)
    control_state = _load_control_state(control_path)
    _validate_player_safe_control_state(control_state)
    for name in (
        "SPIRIT_STONES_PROGRESS_STATE_PATH",
        "SPIRIT_STONES_SOCIAL_STATE_PATH",
        "SPIRIT_STONES_GUILD_STATE_PATH",
        "SPIRIT_STONES_PROFILE_STATE_DIR",
        "SPIRIT_STONES_SHARED_STATE_PATH",
        "SPIRIT_STONES_DIAGNOSTICS_DB_PATH",
        "SPIRIT_STONES_WITHDRAWAL_ARCHIVE_DIR",
        "SPIRIT_STONES_LOG_PATH",
    ):
        path = _absolute_path(name)
        _outside_code_root(name, path)
        _require_writable_parent(name, path)
    expected = {
        "SPIRIT_STONES_REQUIRE_MASTER_DATA": "1",
        "SPIRIT_STONES_REJECT_UNKNOWN_LOGIN_KEYS": "1",
        "SPIRIT_STONES_RANDOMIZE_LOGIN_KEYS": "1",
        # SafeJsonStore defaults to best-effort directory fsync so Windows
        # development remains usable.  A production candidate must opt into
        # the fail-closed durability policy before it may open a listener.
        "SPIRIT_STONES_REQUIRE_PARENT_FSYNC": "1",
    }
    for name, required_value in expected.items():
        if str(os.environ.get(name) or "").strip() != required_value:
            raise ProductionConfigurationError(f"{name} must be {required_value}")
    if str(os.environ.get("SPIRIT_STONES_TEST_AUTO_ACCEPT_FRIENDS") or "").strip() == "1":
        raise ProductionConfigurationError("SPIRIT_STONES_TEST_AUTO_ACCEPT_FRIENDS must not be enabled")
    if str(os.environ.get("SPIRIT_STONES_DISABLE_TLS") or "").strip() == "1":
        raise ProductionConfigurationError("SPIRIT_STONES_DISABLE_TLS must not be enabled")
    operator_enabled = str(
        os.environ.get("SPIRIT_STONES_OPERATOR_ENABLED") or "").strip() == "1"
    if operator_enabled:
        if str(os.environ.get("SPIRIT_STONES_ADMIN_CAPABILITY") or "").strip():
            raise ProductionConfigurationError(
                "production operator capability must use a secret file, not an environment value")
        capability_path = _absolute_path("SPIRIT_STONES_ADMIN_CAPABILITY_FILE")
        _outside_code_root("SPIRIT_STONES_ADMIN_CAPABILITY_FILE", capability_path)
        if not capability_path.is_file() or capability_path.is_symlink():
            raise ProductionConfigurationError(
                "SPIRIT_STONES_ADMIN_CAPABILITY_FILE must be a regular non-symlink file")
        try:
            capability = capability_path.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError) as exc:
            raise ProductionConfigurationError(
                "SPIRIT_STONES_ADMIN_CAPABILITY_FILE is unreadable") from exc
        if not 32 <= len(capability) <= 4096 or any(character.isspace() for character in capability):
            raise ProductionConfigurationError(
                "operator capability must contain 32-4096 non-whitespace characters")
        if os.name != "nt" and capability_path.stat().st_mode & 0o007:
            raise ProductionConfigurationError(
                "operator capability must not be accessible to other users")


def _release_manifest_identity() -> dict:
    """Bind the startup proof to the immutable restricted-deploy release."""
    manifest_path = CODE_ROOT.parent.parent / "manifest.json"
    if (not manifest_path.is_file() or manifest_path.is_symlink()
            or manifest_path.parent.name.startswith(".staging-")):
        raise ProductionConfigurationError(
            "Server184 must start from a staged immutable release manifest")
    try:
        raw = manifest_path.read_bytes()
        manifest = json.loads(raw.decode("utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProductionConfigurationError(
            "Server184 release manifest is unreadable") from exc
    build_id = manifest.get("buildId") if isinstance(manifest, dict) else None
    if (not isinstance(build_id, str) or not build_id
            or len(build_id) > 80
            or any(character not in (
                "abcdefghijklmnopqrstuvwxyz"
                "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                "0123456789._-"
            ) for character in build_id)):
        raise ProductionConfigurationError("Server184 release build ID is invalid")
    return {
        "releaseBuildId": build_id,
        "releaseManifestSha256": hashlib.sha256(raw).hexdigest(),
    }


def _server184_state_root() -> Path:
    """Resolve the common external state mount without disclosing it."""
    profiles = _absolute_path("SPIRIT_STONES_PROFILE_STATE_DIR")
    state_root = profiles.parent
    if (not state_root.is_dir() or state_root.is_symlink()
            or not os.access(state_root, os.W_OK)):
        raise ProductionConfigurationError(
            "Server184 target state filesystem is unavailable")
    for name in (
        "SPIRIT_STONES_CONTROL_STATE_PATH",
        "SPIRIT_STONES_PROGRESS_STATE_PATH",
        "SPIRIT_STONES_SOCIAL_STATE_PATH",
        "SPIRIT_STONES_GUILD_STATE_PATH",
        "SPIRIT_STONES_PROFILE_STATE_DIR",
        "SPIRIT_STONES_SHARED_STATE_PATH",
        "SPIRIT_STONES_DIAGNOSTICS_DB_PATH",
        "SPIRIT_STONES_WITHDRAWAL_ARCHIVE_DIR",
    ):
        candidate = _absolute_path(name)
        try:
            candidate.relative_to(state_root)
        except ValueError as exc:
            raise ProductionConfigurationError(
                f"{name} must use the Server184 state filesystem") from exc
    return state_root


def prove_server184_parent_directory_sync() -> dict:
    """Exercise the actual target state mount before a listener is opened."""
    if not (sys.platform.startswith("linux") and os.name == "posix"):
        raise ProductionConfigurationError(
            "Server184 target parent-directory sync requires Linux")
    state_root = _server184_state_root()
    from safe_json_store import SafeJsonStore

    phases: list[str] = []
    probe_root = Path(tempfile.mkdtemp(
        prefix=".server184-parent-sync-probe-", dir=state_root))
    try:
        store = SafeJsonStore(
            probe_root / "state.json",
            validator=lambda value: isinstance(value, dict),
            phase_hook=lambda phase, _path: phases.append(phase),
            require_parent_fsync=True,
        )
        store.save({"generation": 1})
        store.save({"generation": 2})
        if store.load() != {"generation": 2}:
            raise ProductionConfigurationError(
                "Server184 target state probe did not reload its committed value")
        filesystem_device = os.stat(probe_root).st_dev
    except ProductionConfigurationError:
        raise
    except Exception as exc:
        raise ProductionConfigurationError(
            "Server184 target parent-directory sync probe failed") from exc
    finally:
        try:
            shutil.rmtree(probe_root)
            descriptor = os.open(state_root, os.O_RDONLY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        except OSError as exc:
            raise ProductionConfigurationError(
                "Server184 target state probe cleanup was not durable") from exc
    required_phases = {
        "new_temp_fsynced",
        "backup_temp_fsynced",
        "backup_replaced",
        "backup_parent_sync_attempted",
        "backup_parent_sync_succeeded",
        "backup_parent_synced",
        "primary_replaced",
        "primary_parent_sync_attempted",
        "primary_parent_sync_succeeded",
        "primary_parent_synced",
    }
    if not required_phases.issubset(set(phases)):
        raise ProductionConfigurationError(
            "Server184 target parent-directory sync phases are incomplete")
    safe_store_path = CODE_ROOT / "safe_json_store.py"
    return {
        "schema": "spiritstones.server184.startup_parent_sync.v1",
        "generatedAt": datetime.now(timezone.utc).replace(
            microsecond=0).isoformat(),
        "platform": "linux",
        "targetRole": "zima_live_state_filesystem",
        "targetStateRootIncluded": False,
        "filesystemDevice": f"device:{filesystem_device}",
        "safeStoreSha256": hashlib.sha256(safe_store_path.read_bytes()).hexdigest(),
        "requiredDurabilityPhasesObserved": True,
        "parentDirectorySyncAllSucceeded": True,
        "passed": True,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="validate configuration without opening a listener")
    args = parser.parse_args(argv)
    try:
        arm_server184_runtime_policy()
        validate_configuration()
        release_identity = _release_manifest_identity()
        durability = prove_server184_parent_directory_sync()
    except ProductionConfigurationError as exc:
        print(f"SPIRIT_STONES_PRODUCTION_CONFIG_FAILED {exc}", file=sys.stderr)
        return 2
    proof = {
        **durability,
        **release_identity,
        "productionCandidateDiagnosticsV2Required": True,
        "tlsRequired": True,
    }
    # This is a sanitized startup receipt: no state path, player identifier,
    # request body, token, environment value, or secret is included.
    print(
        "SPIRIT_STONES_SERVER184_STARTUP_PROOF "
        + json.dumps(proof, sort_keys=True, separators=(",", ":")),
        flush=True,
    )
    if args.check:
        print("SPIRIT_STONES_PRODUCTION_CONFIG_OK")
        return 0
    os.environ["SPIRIT_STONES_SERVER184_STARTUP_PARENT_SYNC_PROVEN"] = "1"
    import server
    runtime_safety = server.server184_runtime_safety()
    expected_runtime_safety = {
        "parentFsyncRequired": True,
        "startupParentSyncProven": True,
        "crashDiagnosticsV2Enabled": True,
        "diagnosticsTransport": "tls",
    }
    if runtime_safety != expected_runtime_safety:
        print(
            "SPIRIT_STONES_PRODUCTION_CONFIG_FAILED "
            "Server184 diagnostics v2 did not initialize",
            file=sys.stderr,
        )
        return 2
    print(
        "SPIRIT_STONES_SERVER184_RUNTIME_READY "
        + json.dumps({
            **release_identity,
            "server184Safety": runtime_safety,
        }, sort_keys=True, separators=(",", ":")),
        flush=True,
    )
    server.serve_forever(os.environ.get("SPIRIT_STONES_PROXY_SECRET", ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
