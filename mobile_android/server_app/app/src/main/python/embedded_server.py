"""Minimal embedded-runtime acceptance server used before the full payload."""

import hashlib
import json
import socket
import ssl
import threading
import zlib

_lock = threading.Lock()
_stop = threading.Event()
_thread = None
_listener = None
_status = {"state": "stopped", "error": ""}


def runtime_report():
    import _hashlib
    import _ssl
    return {
        "build": "android-chaquopy-runtime-prototype-001",
        "python": __import__("sys").version.split()[0],
        "ssl": ssl.OPENSSL_VERSION,
        "modules": {"_ssl": bool(_ssl), "_hashlib": bool(_hashlib), "zlib": bool(zlib)},
        "bind": "127.0.0.1:18443",
    }


def _response(path):
    if path in ("/debug_build", "/health"):
        body = json.dumps(runtime_report(), sort_keys=True).encode()
        status = b"200 OK"
    else:
        body = b'{"error":"not found"}'
        status = b"404 Not Found"
    return b"HTTP/1.1 " + status + b"\r\nContent-Type: application/json\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body


def _serve(cert, key):
    global _listener
    try:
        report = runtime_report()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.settimeout(0.5)
        listener.bind(("127.0.0.1", 18443))
        listener.listen(8)
        _listener = listener
        _status.update(state="running", error="", report=report)
        while not _stop.is_set():
            try:
                raw, _ = listener.accept()
            except socket.timeout:
                continue
            try:
                with context.wrap_socket(raw, server_side=True) as conn:
                    request = conn.recv(8192).decode("iso-8859-1", "replace")
                    first = request.splitlines()[0].split() if request else []
                    conn.sendall(_response(first[1] if len(first) > 1 else "/"))
            except Exception:
                try: raw.close()
                except Exception: pass
    except Exception as exc:
        _status.update(state="failed", error=f"{type(exc).__name__}: {exc}")
    finally:
        if _listener:
            try: _listener.close()
            except Exception: pass
        _listener = None
        if _status["state"] != "failed": _status.update(state="stopped", error="")


def start(cert, key):
    global _thread
    with _lock:
        if _thread and _thread.is_alive(): return status()
        _stop.clear(); _status.update(state="starting", error="")
        _thread = threading.Thread(target=_serve, args=(cert, key), name="spirit-tls", daemon=True)
        _thread.start()
        return status()


def stop():
    _stop.set()
    listener = _listener
    if listener:
        try: listener.close()
        except Exception: pass
    thread = _thread
    if thread: thread.join(3.0)
    return status()


def status():
    return json.dumps(dict(_status), sort_keys=True)
