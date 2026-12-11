"""Build the Android server's verified source payload without local runtime state."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import zipfile

ANDROID_OVERRIDES = {
    "federation_domains.py",
    "federation_friend_codes.py",
    "federation_game_adapter.py",
    "federation_identity.py",
    "federation_shared_systems.py",
    "federation_store.py",
    "federation_transport.py",
}
SERVER_DATA = (
    "server/federation_guild_policy.json",
    "server/live_event_config.schema.json",
    "server/state_schema.json",
    "server/campaign_data/lands_1_3.schema.json",
)
ABIS = {"arm64-v8a", "x86_64"}


def build_payload(root: Path, output: Path, native_hash_file: Path) -> None:
    server = root / "server"
    sources = [path for path in sorted(server.glob("*.py")) if path.name not in ANDROID_OVERRIDES]
    entrypoint = server / "server.py"
    match = re.search(r"^SERVER_BUILD\s*=\s*['\"]([^'\"]+)['\"]", entrypoint.read_text(encoding="utf-8-sig"), re.M)
    if match is None:
        raise ValueError("Server entrypoint has no SERVER_BUILD.")
    sources.extend(root / name for name in SERVER_DATA if (root / name).is_file())

    native = json.loads(native_hash_file.read_text(encoding="utf-8"))
    if set(native) != ABIS or any(
        not entries or any(
            not re.fullmatch(r"lib[A-Za-z0-9_.-]+\.so", name) or not re.fullmatch(r"[0-9a-f]{64}", digest)
            for name, digest in entries.items()
        ) for entries in native.values()
    ):
        raise ValueError("Invalid Chaquopy native dependency hash manifest.")

    output.mkdir(parents=True, exist_ok=True)
    archive = output / "server_payload.zip"
    rows = []
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as package:
        for path in sources:
            name = path.relative_to(root).as_posix()
            data = path.read_bytes()
            rows.append({"path": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
            entry = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.external_attr = 0o644 << 16
            package.writestr(entry, data)

    manifest = {
        "format": 1,
        "serverBuild": match.group(1),
        "sourceRoot": "public-development",
        "payload": rows,
        "assets": {"security/server_payload.zip": hashlib.sha256(archive.read_bytes()).hexdigest()},
        "nativeLibraries": native,
    }
    (output / "payload_runtime_manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8",
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--native-hashes", required=True, type=Path)
    args = parser.parse_args()
    build_payload(args.source_root, args.output, args.native_hashes)
