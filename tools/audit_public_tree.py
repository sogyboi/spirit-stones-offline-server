"""Check the exact contents staged for a public Git commit."""

import ipaddress
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys


FORBIDDEN_SUFFIXES = {
    ".7z", ".aab", ".aar", ".apk", ".apks", ".bak", ".db", ".dex", ".dll",
    ".dmp", ".exe", ".gz", ".idsig", ".jar", ".jks", ".key", ".keystore",
    ".log", ".p12", ".pdb", ".pem", ".pfx", ".pyc", ".rar", ".so", ".sqlite",
    ".sqlite3", ".tar", ".zip",
}
FORBIDDEN_DIRS = {
    ".codex", ".git", ".gradle", ".local", ".next", ".venv", ".wrangler",
    "__pycache__", "archive", "artifacts", "build", "captures",
    "ext_sdt", "lib_extract", "local-state", "node_modules", "smali_extract",
    "sp files", "tmp_assets", "user_inputs",
}
FORBIDDEN_NAMES = {
    ".env", ".npmrc", "control_state.json", "guild_state.json", "local.properties",
    "prefs.xml", "progression_state.json", "social_state.json",
}
IMAGE_SUFFIXES = {".gif", ".ico", ".jpeg", ".jpg", ".png", ".webp"}
MAX_BYTES = 8 * 1024 * 1024
PATTERNS = {
    "private key block": rb"(?m)^\s*-{5}BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-{5}",
    "service credential": (
        rb"\b(?:AKIA[A-Z0-9]{16}|ASIA[A-Z0-9]{16}|AIza[A-Za-z0-9_-]{35}"
        rb"|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{50,}"
        rb"|xox[baprs]-[A-Za-z0-9-]{12,})\b"
    ),
    "Discord webhook": rb"discord(?:app)?\.com/api/webhooks/\d{12,}/[A-Za-z0-9_-]{25,}",
    "credential in URL": rb"https?://[^/\s:@<>]{1,128}:[^/\s@<>]{4,128}@",
    "encoded auth token": rb"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{15,}\b",
    "encoded key payload": rb"\b(?:LS0tLS1CRUdJTi[A-Za-z0-9+/=]{22,}|eyJ[A-Za-z0-9+/=_-]{100,})\b",
    "absolute home path": rb"(?i)(?:[a-z]:[/\\]+Users[/\\]+|/(?:home|Users)/)[\w@.-]+",
    "Windows machine name": rb"(?i)\b(?:desktop|laptop)-[a-z0-9]{5,}\b",
}
IP_PATTERN = re.compile(rb"(?<![\d.])(?!(?:10\.0\.0\.0/8|172\.16\.0\.0/12|192\.168\.0\.0/16))(?:10|172|192)(?:\.\d{1,3}){3}(?![\d.])")
ANDROID_EMULATOR_HOST = ipaddress.ip_address("10.0.2.2")
PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


def git(*args):
    return subprocess.check_output(["git", *args])


def path_problems(path, mode):
    lower = PurePosixPath(path.as_posix().lower())
    name = lower.name
    if mode not in {b"100644", b"100755"}:
        yield "non-regular file or submodule"
    game_data = lower.parts[:2] == ("server", "game_data") and name != "readme.md"
    campaign_data = (
        lower.parts[:2] == ("server", "campaign_data")
        and lower.suffix == ".json"
        and not name.endswith(".schema.json")
    )
    if any(part in FORBIDDEN_DIRS for part in lower.parts[:-1]) or game_data or campaign_data:
        yield "local or generated directory"
    if (
        name in FORBIDDEN_NAMES
        or name.endswith(".env") and not name.endswith(".example.env")
        or name.startswith(".env.") and not name.endswith((".example", ".template", ".sample"))
        or ".bak_" in name
        or lower.suffix in FORBIDDEN_SUFFIXES
    ):
        yield "local, private, or generated file type"


def blob_problems(data, suffix, identity_pattern):
    if suffix not in IMAGE_SUFFIXES:
        try:
            data.decode("utf-8-sig")
        except UnicodeDecodeError:
            yield "unexpected binary or non-UTF-8 file"
        for label, pattern in PATTERNS.items():
            if re.search(pattern, data):
                yield label
        for match in IP_PATTERN.finditer(data):
            try:
                address = ipaddress.ip_address(match.group().decode("ascii"))
            except ValueError:
                continue
            if address != ANDROID_EMULATOR_HOST and any(address in network for network in PRIVATE_NETWORKS):
                yield "private network address"
                break
    if identity_pattern and identity_pattern.search(data):
        yield "local identity"


def audit(repo):
    os.chdir(repo)
    identities = {
        os.environ.get(name, "").encode("utf-8")
        for name in ("COMPUTERNAME", "USERNAME", "HOSTNAME", "USER")
    }
    identities = {x for x in identities if len(x) >= 5 and x.lower() not in {b"runner", b"root"}}
    identity_pattern = (
        re.compile(rb"(?<![\w-])(?:" + b"|".join(map(re.escape, identities)) + rb")(?![\w-])", re.I)
        if identities else None
    )
    tracked = git("ls-files", "--stage", "-z").split(b"\0")
    failures = 0
    entries = 0
    with subprocess.Popen(
        ["git", "cat-file", "--batch"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    ) as blobs:
        for record in filter(None, tracked):
            header, raw_path = record.split(b"\t", 1)
            mode, oid, stage = header.split()
            path = PurePosixPath(os.fsdecode(raw_path))
            entries += 1
            problems = list(path_problems(path, mode))
            if stage != b"0":
                problems.append("unmerged index entry")
            if identity_pattern and identity_pattern.search(raw_path):
                problems.append("local identity in filename")
            if not problems:
                blobs.stdin.write(oid + b"\n")
                blobs.stdin.flush()
                blob_header = blobs.stdout.readline().split()
                if len(blob_header) != 3 or blob_header[1] != b"blob":
                    raise RuntimeError("Git did not return the staged blob")
                size = int(blob_header[2])
                if size > MAX_BYTES:
                    problems.append("file exceeds the source audit size limit")
                    while size:
                        chunk = blobs.stdout.read(min(size, 1024 * 1024))
                        if not chunk:
                            raise RuntimeError("Git returned a truncated blob")
                        size -= len(chunk)
                else:
                    data = blobs.stdout.read(size)
                    if len(data) != size:
                        raise RuntimeError("Git returned a truncated blob")
                    problems.extend(blob_problems(data, path.suffix.lower(), identity_pattern))
                if blobs.stdout.read(1) != b"\n":
                    raise RuntimeError("Git returned an invalid blob terminator")
            if problems:
                failures += 1
                safe_path = raw_path
                if identity_pattern:
                    safe_path = identity_pattern.sub(b"[local identity]", safe_path)
                safe_path = re.sub(rb"(?i)[a-z0-9_-]{32,}", b"[long identifier]", safe_path)
                print(f"{os.fsdecode(safe_path)!r}  {', '.join(problems)}")
        blobs.stdin.close()
        if blobs.wait():
            raise RuntimeError("Git blob reader failed")
    if not entries:
        print("The Git index is empty. Stage the public files before running this audit.")
        return 1
    print(f"Reviewed {entries} indexed files. Flagged {failures}.")
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(audit(Path(__file__).resolve().parent.parent))
