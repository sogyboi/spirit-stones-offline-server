"""Verify the source-only server against a temporary local preview."""
import argparse
from http.client import HTTPConnection
import json
from pathlib import Path
from queue import Empty, Queue
import re
import subprocess
import sys
import tempfile
from threading import Thread
import time


READY = re.compile(r"HTTP 127\.0\.0\.1:(\d+) READY")
ACCOUNT_PREFIX = "/tmxhswmm11/tmxhsaccount/"


def read_output(process, messages):
    for line in process.stdout:
        messages.put(line.rstrip())
    messages.put(None)


def listening_port(messages):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        try:
            line = messages.get(timeout=max(0, deadline - time.monotonic()))
        except Empty:
            break
        if line is None:
            raise RuntimeError("Preview exited before opening its listener")
        ready = READY.fullmatch(line)
        if ready:
            return int(ready.group(1))
    raise RuntimeError("Preview did not open its loopback listener in time")


def request(port, method, route, expected_status):
    conn = HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, route, body=b"" if method == "POST" else None)
        response = conn.getresponse()
        payload = json.loads(response.read())
        if response.status != expected_status or payload.get("error"):
            raise RuntimeError(
                f"{method} {route} returned HTTP {response.status}; expected {expected_status}"
            )
        return payload["data"]
    finally:
        conn.close()


def run_smoke(state: Path) -> None:
    launcher = Path(__file__).with_name("run_local.py")
    with subprocess.Popen(
        [sys.executable, "-B", str(launcher), "--state-dir", str(state), "--port", "0"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        encoding="utf-8", errors="replace",
    ) as process:
        messages = Queue()
        reader = Thread(target=read_output, args=(process, messages), daemon=True)
        reader.start()
        try:
            port = listening_port(messages)
            health = request(port, "GET", "/healthz", 503)
            if health.get("status") != "unhealthy":
                raise RuntimeError("Source-only preview reported full gameplay readiness")
            login = request(port, "POST", ACCOUNT_PREFIX + "account_login", 200)
            if not login.get("loginInfo"):
                raise RuntimeError("Preview omitted the synthetic login payload")
            user = request(port, "POST", ACCOUNT_PREFIX + "account_getUserInfos", 200)
            if not isinstance(user.get("userInfo"), dict):
                raise RuntimeError("Preview omitted its synthetic user information")
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
            reader.join(timeout=5)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work-dir", type=Path, help="Parent directory for temporary test state")
    args = parser.parse_args()
    if args.work_dir:
        args.work_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="spirit-stones-preview-", dir=args.work_dir) as state:
        run_smoke(Path(state))
    print("PASS: Loopback readiness and synthetic account login and read routes")


if __name__ == "__main__":
    main()
