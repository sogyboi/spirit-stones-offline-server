#!/usr/bin/env python3
"""Validate and safely stage immutable Spirit Stones release archives."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sys
import tarfile
from typing import BinaryIO, Iterable


SCHEMA_VERSION = 1
BUILD_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_FILES = 10_000
DEFAULT_MAX_FILE_BYTES = 128 * 1024 * 1024
DEFAULT_MAX_TOTAL_BYTES = 768 * 1024 * 1024


class ValidationError(RuntimeError):
    pass


def _safe_relative_path(value: object, *, prefix: str | None = None) -> str:
    if not isinstance(value, str) or not value:
        raise ValidationError("manifest contains an empty or non-string path")
    if "\\" in value or "\x00" in value:
        raise ValidationError(f"unsafe path: {value!r}")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
        raise ValidationError(f"unsafe path: {value!r}")
    normalized = path.as_posix()
    if prefix is not None and not normalized.startswith(prefix.rstrip("/") + "/"):
        raise ValidationError(f"release file must be below {prefix}/: {normalized}")
    return normalized


def _sha256_stream(stream: BinaryIO) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    while True:
        chunk = stream.read(1024 * 1024)
        if not chunk:
            break
        digest.update(chunk)
        size += len(chunk)
    return digest.hexdigest(), size


def sha256_file(path: Path) -> str:
    with path.open("rb") as stream:
        return _sha256_stream(stream)[0]


def load_manifest_bytes(raw: bytes, *, expected_build: str | None = None) -> dict:
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ValidationError("manifest is too large")
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationError(f"manifest is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(manifest, dict) or manifest.get("schemaVersion") != SCHEMA_VERSION:
        raise ValidationError(f"manifest schemaVersion must be {SCHEMA_VERSION}")
    build_id = manifest.get("buildId")
    if not isinstance(build_id, str) or not BUILD_ID_RE.fullmatch(build_id):
        raise ValidationError("manifest buildId is invalid")
    if expected_build is not None and build_id != expected_build:
        raise ValidationError(f"expected build {expected_build!r}, found {build_id!r}")
    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        raise ValidationError("manifest files must be a non-empty list")
    seen: set[str] = set()
    normalized_files: list[dict] = []
    for entry in files:
        if not isinstance(entry, dict):
            raise ValidationError("manifest file entry must be an object")
        name = _safe_relative_path(entry.get("path"), prefix="payload")
        if name in seen:
            raise ValidationError(f"duplicate manifest path: {name}")
        seen.add(name)
        digest = entry.get("sha256")
        size = entry.get("size")
        if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
            raise ValidationError(f"invalid SHA-256 for {name}")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise ValidationError(f"invalid size for {name}")
        normalized_files.append({"path": name, "sha256": digest, "size": size})
    manifest["files"] = normalized_files

    required = manifest.get("requiredPaths", [])
    if not isinstance(required, list):
        raise ValidationError("requiredPaths must be a list")
    for value in required:
        name = _safe_relative_path(value, prefix="payload")
        if name not in seen:
            raise ValidationError(f"required path is not packaged: {name}")

    checks = manifest.get("jsonChecks", [])
    if not isinstance(checks, list):
        raise ValidationError("jsonChecks must be a list")
    for check in checks:
        if not isinstance(check, dict):
            raise ValidationError("jsonChecks entry must be an object")
        name = _safe_relative_path(check.get("path"), prefix="payload")
        if name not in seen:
            raise ValidationError(f"JSON check path is not packaged: {name}")
        if check.get("kind") not in ("list", "dict"):
            raise ValidationError(f"invalid JSON check kind for {name}")
        minimum = check.get("minCount")
        if not isinstance(minimum, int) or isinstance(minimum, bool) or minimum < 0:
            raise ValidationError(f"invalid JSON minimum count for {name}")
        selector = check.get("selector", "")
        if not isinstance(selector, str) or (selector and any(
            part in ("", ".", "..") for part in selector.split(".")
        )):
            raise ValidationError(f"invalid JSON selector for {name}")
    return manifest


def _archive_members(
    archive: tarfile.TarFile,
    *,
    max_files: int,
    max_file_bytes: int,
    max_total_bytes: int,
) -> tuple[dict[str, tarfile.TarInfo], int]:
    members: dict[str, tarfile.TarInfo] = {}
    total = 0
    for member in archive.getmembers():
        name = _safe_relative_path(member.name)
        if name in members:
            raise ValidationError(f"duplicate archive member: {name}")
        if not (member.isdir() or member.isfile()):
            raise ValidationError(f"links and special archive members are forbidden: {name}")
        if member.isfile():
            if member.size > max_file_bytes:
                raise ValidationError(f"archive member exceeds size limit: {name}")
            total += member.size
            if total > max_total_bytes:
                raise ValidationError("archive uncompressed size exceeds limit")
        members[name] = member
        if len(members) > max_files:
            raise ValidationError("archive member count exceeds limit")
    return members, total


def inspect_archive(
    archive_path: Path,
    *,
    expected_build: str | None = None,
    max_files: int = DEFAULT_MAX_FILES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
) -> tuple[dict, dict[str, tarfile.TarInfo]]:
    try:
        with tarfile.open(archive_path, "r:gz") as archive:
            members, _ = _archive_members(
                archive,
                max_files=max_files,
                max_file_bytes=max_file_bytes,
                max_total_bytes=max_total_bytes,
            )
            manifest_member = members.get("manifest.json")
            if manifest_member is None or not manifest_member.isfile():
                raise ValidationError("archive is missing manifest.json")
            stream = archive.extractfile(manifest_member)
            if stream is None:
                raise ValidationError("cannot read manifest.json")
            manifest = load_manifest_bytes(stream.read(MAX_MANIFEST_BYTES + 1), expected_build=expected_build)
            expected = {"manifest.json", *[entry["path"] for entry in manifest["files"]]}
            actual_files = {name for name, member in members.items() if member.isfile()}
            extras = sorted(actual_files - expected)
            missing = sorted(expected - actual_files)
            if extras:
                raise ValidationError(f"unexpected archive file: {extras[0]}")
            if missing:
                raise ValidationError(f"archive file is missing: {missing[0]}")
            by_name = {entry["path"]: entry for entry in manifest["files"]}
            for name, entry in by_name.items():
                member = members[name]
                if member.size != entry["size"]:
                    raise ValidationError(f"size mismatch for {name}")
                stream = archive.extractfile(member)
                if stream is None:
                    raise ValidationError(f"cannot read {name}")
                digest, size = _sha256_stream(stream)
                if size != entry["size"] or digest != entry["sha256"]:
                    raise ValidationError(f"SHA-256 mismatch for {name}")
            return manifest, members
    except (tarfile.TarError, OSError) as exc:
        if isinstance(exc, ValidationError):
            raise
        raise ValidationError(f"cannot inspect release archive: {exc}") from exc


def _check_json(root: Path, manifest: dict) -> None:
    for check in manifest.get("jsonChecks", []):
        path = root / PurePosixPath(check["path"])
        try:
            # OG master files commonly carry a UTF-8 BOM.  Accept both BOM
            # and plain UTF-8 while still rejecting other encodings.
            value = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValidationError(f"JSON readiness check failed for {check['path']}: {exc}") from exc
        selector = check.get("selector", "")
        if selector:
            for part in selector.split("."):
                if not isinstance(value, dict) or part not in value:
                    raise ValidationError(
                        f"JSON readiness selector {selector!r} is missing for {check['path']}"
                    )
                value = value[part]
        expected_type = list if check["kind"] == "list" else dict
        if not isinstance(value, expected_type):
            raise ValidationError(f"JSON readiness type mismatch for {check['path']}")
        if len(value) < check["minCount"]:
            raise ValidationError(
                f"JSON readiness count for {check['path']} is {len(value)}, "
                f"minimum is {check['minCount']}"
            )


def validate_directory(root: Path, *, expected_build: str | None = None) -> dict:
    manifest_path = root / "manifest.json"
    try:
        manifest = load_manifest_bytes(manifest_path.read_bytes(), expected_build=expected_build)
    except OSError as exc:
        raise ValidationError(f"cannot read staged manifest: {exc}") from exc
    expected_files = {entry["path"]: entry for entry in manifest["files"]}
    actual_files: set[str] = set()
    for path in root.rglob("*"):
        if path.is_symlink():
            raise ValidationError(f"staged release contains a symlink: {path.relative_to(root)}")
        if path.is_file():
            actual_files.add(path.relative_to(root).as_posix())
    permitted = {"manifest.json", *expected_files}
    extra = sorted(actual_files - permitted)
    missing = sorted(permitted - actual_files)
    if extra:
        raise ValidationError(f"unexpected staged file: {extra[0]}")
    if missing:
        raise ValidationError(f"missing staged file: {missing[0]}")
    for name, entry in expected_files.items():
        path = root / PurePosixPath(name)
        if path.stat().st_size != entry["size"] or sha256_file(path) != entry["sha256"]:
            raise ValidationError(f"staged checksum mismatch for {name}")
    _check_json(root, manifest)
    server_py = root / "payload" / "server" / "server.py"
    if server_py.exists():
        try:
            compile(server_py.read_bytes(), str(server_py), "exec")
        except (OSError, SyntaxError) as exc:
            raise ValidationError(f"server.py compile check failed: {exc}") from exc
    return manifest


def stage_archive(archive_path: Path, destination: Path, *, expected_build: str | None = None) -> dict:
    manifest, _ = inspect_archive(archive_path, expected_build=expected_build)
    if destination.exists():
        raise ValidationError(f"staging destination already exists: {destination}")
    destination.mkdir(parents=True, mode=0o750)
    try:
        with tarfile.open(archive_path, "r:gz") as archive:
            selected = ["manifest.json", *[entry["path"] for entry in manifest["files"]]]
            for name in selected:
                member = archive.getmember(name)
                target = destination / PurePosixPath(name)
                target.parent.mkdir(parents=True, exist_ok=True)
                stream = archive.extractfile(member)
                if stream is None:
                    raise ValidationError(f"cannot extract {name}")
                with target.open("xb") as output:
                    shutil.copyfileobj(stream, output, 1024 * 1024)
                os.chmod(target, 0o750 if member.mode & 0o111 else 0o640)
        return validate_directory(destination, expected_build=expected_build)
    except Exception:
        shutil.rmtree(destination, ignore_errors=True)
        raise


def receive_stream(output: Path, *, expected_sha256: str, max_bytes: int, stream: BinaryIO) -> int:
    if not SHA256_RE.fullmatch(expected_sha256):
        raise ValidationError("expected archive SHA-256 is invalid")
    if max_bytes <= 0:
        raise ValidationError("receive size limit must be positive")
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_name(output.name + ".partial")
    digest = hashlib.sha256()
    size = 0
    try:
        with temporary.open("xb") as target:
            while True:
                chunk = stream.read(min(1024 * 1024, max_bytes + 1 - size))
                if not chunk:
                    break
                size += len(chunk)
                if size > max_bytes:
                    raise ValidationError("release stream exceeds configured size limit")
                digest.update(chunk)
                target.write(chunk)
            target.flush()
            os.fsync(target.fileno())
        if size == 0:
            raise ValidationError("release stream is empty")
        if digest.hexdigest() != expected_sha256:
            raise ValidationError("release stream SHA-256 mismatch")
        os.replace(temporary, output)
        return size
    except Exception:
        temporary.unlink(missing_ok=True)
        raise


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    archive = sub.add_parser("validate-archive")
    archive.add_argument("archive", type=Path)
    archive.add_argument("--expected-build")
    directory = sub.add_parser("validate-dir")
    directory.add_argument("directory", type=Path)
    directory.add_argument("--expected-build")
    stage = sub.add_parser("stage")
    stage.add_argument("archive", type=Path)
    stage.add_argument("destination", type=Path)
    stage.add_argument("--expected-build")
    receive = sub.add_parser("receive")
    receive.add_argument("output", type=Path)
    receive.add_argument("--sha256", required=True)
    receive.add_argument("--max-bytes", type=int, required=True)
    return parser


def main(argv: Iterable[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "validate-archive":
            manifest, _ = inspect_archive(args.archive, expected_build=args.expected_build)
            print(f"VALID build={manifest['buildId']} files={len(manifest['files'])}")
        elif args.command == "validate-dir":
            manifest = validate_directory(args.directory, expected_build=args.expected_build)
            print(f"VALID build={manifest['buildId']} files={len(manifest['files'])}")
        elif args.command == "stage":
            manifest = stage_archive(args.archive, args.destination, expected_build=args.expected_build)
            print(f"STAGED build={manifest['buildId']} files={len(manifest['files'])}")
        else:
            size = receive_stream(
                args.output,
                expected_sha256=args.sha256,
                max_bytes=args.max_bytes,
                stream=sys.stdin.buffer,
            )
            print(f"RECEIVED bytes={size}")
        return 0
    except ValidationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
