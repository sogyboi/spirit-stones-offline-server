"""Run the public server preview on the local machine."""
import argparse
import os
from pathlib import Path


def local_environment(state: Path, port: int) -> dict[str, str]:
    return {
        "SPIRIT_STONES_BIND_HOST": "127.0.0.1",
        "SPIRIT_STONES_BIND_PORT": str(port),
        "SPIRIT_STONES_ADVERTISE_IP": "127.0.0.1",
        "SPIRIT_STONES_DISABLE_TLS": "1",
        "SPIRIT_STONES_ALLOW_MISSING_MASTER_DATA": "1",
        "SPIRIT_STONES_RANDOMIZE_LOGIN_KEYS": "1",
        "SPIRIT_STONES_SHARED_HOME_ID": "spiritstones-local",
        "SPIRIT_STONES_CONTROL_STATE_PATH": str(state / "control_state.json"),
        "SPIRIT_STONES_PROGRESS_STATE_PATH": str(state / "progression_state.json"),
        "SPIRIT_STONES_SOCIAL_STATE_PATH": str(state / "social_state.json"),
        "SPIRIT_STONES_GUILD_STATE_PATH": str(state / "guild_state.json"),
        "SPIRIT_STONES_PROFILE_STATE_DIR": str(state / "profiles"),
        "SPIRIT_STONES_DIAGNOSTICS_DB_PATH": str(state / "client_diagnostics.sqlite"),
        "SPIRIT_STONES_SHARED_STATE_PATH": str(state / "shared_multiplayer.sqlite"),
        "SPIRIT_STONES_WITHDRAWAL_ARCHIVE_DIR": str(state / "withdrawn_profiles"),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", type=Path, default=Path("local-state"))
    parser.add_argument("--port", type=int, default=8443)
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("--port must be between 0 and 65535")
    state = args.state_dir.resolve()
    state.mkdir(parents=True, exist_ok=True)

    # Avoid picking up live paths or credentials from a developer's shell.
    for name in tuple(os.environ):
        if name.startswith("SPIRIT_STONES_"):
            del os.environ[name]
    os.environ.update(local_environment(state, args.port))

    # Runtime settings are read at import time.
    from server import serve_forever

    try:
        serve_forever("")
    except KeyboardInterrupt:
        print("Local server stopped.")


if __name__ == "__main__":
    main()
