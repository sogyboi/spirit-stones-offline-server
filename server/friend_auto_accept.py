#!/usr/bin/env python3
"""Auto-accept pending Spirit Stones tester friend requests.

This helper intentionally uses the live game API for mutations instead of
writing social_state.json itself.  The server therefore remains the only
writer and keeps its normal locking/atomic-save behavior.
"""

from __future__ import annotations

import argparse
import fcntl
import http.client
import json
import os
import ssl
import sys
import time
import urllib.parse


SERVER_DIR = os.path.dirname(os.path.abspath(__file__))
STATE_PATH = os.environ.get(
    "SPIRIT_STONES_SOCIAL_STATE_PATH", os.path.join(SERVER_DIR, "social_state.json")
)
HOST = os.environ.get("SPIRIT_STONES_AUTO_ACCEPT_HOST", "127.0.0.1")
PORT = int(os.environ.get("SPIRIT_STONES_BIND_PORT", "443"))
LOG_PATH = os.environ.get(
    "SPIRIT_STONES_AUTO_ACCEPT_LOG", "/app/server/logs/friend_auto_accept.log"
)
LOCK_PATH = os.environ.get(
    "SPIRIT_STONES_AUTO_ACCEPT_LOCK", "/tmp/spiritstones_friend_auto_accept.lock"
)
ACCEPT_PATH = "/tmxhswmm11/tmxhsfriends/accept_friend"


def log(message: str) -> None:
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    with open(LOG_PATH, "a", encoding="utf-8") as handle:
        handle.write(f"{stamp} {message}\n")


def read_social_state() -> dict:
    for attempt in range(3):
        try:
            with open(STATE_PATH, "r", encoding="utf-8") as handle:
                payload = json.load(handle)
            return payload if isinstance(payload, dict) else {}
        except (FileNotFoundError, json.JSONDecodeError):
            if attempt == 2:
                raise
            time.sleep(0.2)
    return {}


def accept_request(login_key: str, sender_code: str) -> bool:
    context = ssl._create_unverified_context()
    connection = http.client.HTTPSConnection(HOST, PORT, context=context, timeout=10)
    body = urllib.parse.urlencode({"loginKey": login_key, "frCode": sender_code})
    try:
        connection.request(
            "POST",
            ACCEPT_PATH,
            body,
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        response = connection.getresponse()
        payload = json.loads(response.read().decode("utf-8"))
    finally:
        connection.close()
    return response.status == 200 and payload.get("error") in ("", None)


def accept_all_pending() -> int:
    state = read_social_state()
    profiles = state.get("profiles", {})
    incoming = state.get("incoming", {})
    friends = state.get("friends", {})
    accepted = 0
    for recipient_id, sender_ids in list(incoming.items()):
        recipient = profiles.get(str(recipient_id), {})
        login_key = str(recipient.get("loginKey") or "")
        if not login_key or not isinstance(sender_ids, list):
            continue
        for sender_id in list(sender_ids):
            if str(sender_id) in friends.get(str(recipient_id), []):
                continue
            sender = profiles.get(str(sender_id), {})
            sender_code = str(sender.get("frCode") or "")
            if not sender_code:
                continue
            if accept_request(login_key, sender_code):
                accepted += 1
                log(
                    "accepted request "
                    f"{sender.get('nick', sender_id)!r} -> "
                    f"{recipient.get('nick', recipient_id)!r}"
                )
    return accepted


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--interval", type=max_one, default=60)
    args = parser.parse_args()

    lock_handle = open(LOCK_PATH, "w", encoding="utf-8")
    try:
        fcntl.flock(lock_handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return 0
    lock_handle.write(str(os.getpid()))
    lock_handle.flush()
    if not args.once:
        log(f"watcher started: checking every {args.interval} seconds")

    while True:
        try:
            count = accept_all_pending()
            if args.once:
                print(json.dumps({"accepted": count}))
                return 0
        except Exception as exc:  # keep the minute watcher alive after transient errors
            log(f"check failed: {type(exc).__name__}: {exc}")
            if args.once:
                raise
        time.sleep(args.interval)


def max_one(value: str) -> int:
    return max(1, int(value))


if __name__ == "__main__":
    sys.exit(main())
