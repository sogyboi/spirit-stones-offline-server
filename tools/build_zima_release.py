#!/usr/bin/env python3
"""Build a versioned, hash-manifested Zima release archive."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import tarfile
import tempfile


BUILD_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
FORBIDDEN_PARTS = {"state", "data", "logs", "backups", "secrets"}
SKIPPED_PARTS = {"__pycache__", ".git"}
FORBIDDEN_SUFFIXES = {".key", ".pem", ".p12", ".pfx", ".jks", ".keystore"}
FORBIDDEN_NAMES = {"control_state.json", "control_tasks.json", "dashboard_events.jsonl"}
PRIVATE_KEY_PATTERN = re.compile(
    rb"-----BEGIN(?: [A-Z0-9]+)* PRIVATE KEY-----", re.IGNORECASE)
WINDOWS_ABSOLUTE_PATH = re.compile(
    rb"(?<![A-Za-z0-9_])[A-Za-z]:[\\/](?!/)")
# Require hostname/share-like components so Python escape literals such as
# ``replace('\\\\', '/')`` are not mistaken for a UNC path.
UNC_PATH = re.compile(
    rb"(?<![A-Za-z0-9_])\\\\[A-Za-z0-9][A-Za-z0-9_.-]{0,252}[\\/]"
    rb"[A-Za-z0-9][A-Za-z0-9_. $-]{0,252}")
JSON_ESCAPED_UNC_PATH = re.compile(
    rb"(?<![A-Za-z0-9_])\\\\\\\\[A-Za-z0-9][A-Za-z0-9_.-]{0,252}\\\\"
    rb"[A-Za-z0-9][A-Za-z0-9_. $-]{0,252}")
SCAN_OVERLAP = 4096


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def contains_forbidden_content(path: Path) -> bool:
    """Return whether a secret marker or workstation path occurs in *path*."""
    tail = b""
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            probe = tail + chunk
            if PRIVATE_KEY_PATTERN.search(probe):
                return True
            if (WINDOWS_ABSOLUTE_PATH.search(probe)
                    or UNC_PATH.search(probe)
                    or JSON_ESCAPED_UNC_PATH.search(probe)):
                return True
            tail = probe[-SCAN_OVERLAP:]
    return False


def safe_files(source: Path) -> list[Path]:
    files: list[Path] = []
    for path in source.rglob("*"):
        relative = path.relative_to(source)
        if path.is_symlink():
            raise ValueError(f"release source contains a symlink: {relative}")
        lowered_parts = {part.lower() for part in relative.parts}
        if lowered_parts & SKIPPED_PARTS:
            continue
        if lowered_parts & FORBIDDEN_PARTS:
            raise ValueError(f"mutable or secret directory is forbidden: {relative}")
        if not path.is_file() or path.suffix.lower() in {".pyc", ".pyo"}:
            continue
        lower_name = path.name.lower()
        if lower_name in FORBIDDEN_NAMES or lower_name.startswith("progression_state.") or ".bak" in lower_name:
            raise ValueError(f"mutable state or backup file is forbidden: {relative}")
        if path.suffix.lower() in FORBIDDEN_SUFFIXES:
            raise ValueError(f"private key/container file is forbidden: {relative}")
        if contains_forbidden_content(path):
            raise ValueError(f"secret material or workstation path is forbidden: {relative}")
        files.append(path)
    return sorted(files, key=lambda value: value.relative_to(source).as_posix())


def parse_json_check(value: str) -> dict:
    try:
        path_selector, minimum_text, kind = value.rsplit(":", 2)
        minimum = int(minimum_text)
    except (ValueError, TypeError) as exc:
        raise argparse.ArgumentTypeError("JSON check must be PATH:MINIMUM:list|dict") from exc
    if minimum < 0 or kind not in ("list", "dict"):
        raise argparse.ArgumentTypeError("JSON check must be PATH:MINIMUM:list|dict")
    if "#" in path_selector:
        path_text, selector = path_selector.rsplit("#", 1)
        if not selector or any(part in ("", ".", "..") for part in selector.split(".")):
            raise argparse.ArgumentTypeError("JSON selector must be dot-separated object keys")
    else:
        path_text, selector = path_selector, ""
    path = PurePosixPath(path_text).as_posix().lstrip("/")
    result = {"path": f"payload/{path}", "minCount": minimum, "kind": kind}
    if selector:
        result["selector"] = selector
    return result


def build_release(
    source: Path,
    output: Path,
    build_id: str,
    *,
    required: list[str],
    json_checks: list[dict],
) -> dict:
    if not BUILD_ID_RE.fullmatch(build_id):
        raise ValueError("build ID must contain only letters, digits, dot, underscore, or dash")
    source = source.resolve()
    if not source.is_dir():
        raise ValueError(f"source is not a directory: {source}")
    files = safe_files(source)
    if not files:
        raise ValueError("release source contains no files")
    entries = []
    packaged: set[str] = set()
    for path in files:
        name = f"payload/{path.relative_to(source).as_posix()}"
        packaged.add(name)
        entries.append({"path": name, "size": path.stat().st_size, "sha256": sha256_file(path)})
    required_paths = [f"payload/{PurePosixPath(value).as_posix().lstrip('/')}" for value in required]
    for name in [*required_paths, *[check["path"] for check in json_checks]]:
        if name not in packaged:
            raise ValueError(f"required release file is missing: {name}")
    manifest = {
        "schemaVersion": 1,
        "buildId": build_id,
        "createdUtc": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "files": entries,
        "requiredPaths": required_paths,
        "jsonChecks": json_checks,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="zima-release-") as temporary:
        manifest_path = Path(temporary) / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        with tarfile.open(output, "w:gz", format=tarfile.PAX_FORMAT) as archive:
            archive.add(manifest_path, arcname="manifest.json", recursive=False)
            for path, entry in zip(files, entries):
                archive.add(path, arcname=entry["path"], recursive=False)
    archive_hash = sha256_file(output)
    output.with_name(output.name + ".sha256").write_text(f"{archive_hash}  {output.name}\n", encoding="ascii")
    return {"archive": str(output), "sha256": archive_hash, "manifest": manifest}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--build-id", required=True)
    parser.add_argument("--require", action="append", default=[])
    parser.add_argument("--json-check", action="append", default=[], type=parse_json_check)
    args = parser.parse_args()
    try:
        result = build_release(
            args.source,
            args.output,
            args.build_id,
            required=args.require,
            json_checks=args.json_check,
        )
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps({"archive": result["archive"], "buildId": args.build_id, "sha256": result["sha256"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
