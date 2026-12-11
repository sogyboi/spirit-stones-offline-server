#!/usr/bin/env python3
"""V2: Raw SSL/TLS echo server — captures raw ClientHello BEFORE SSL handshake.

The game rejects self-signed certs. This version reads raw bytes first,
parses the ClientHello, THEN tries SSL wrapping.

Listens on:
  - Port 80:  plain TCP echo
  - Port 443: reads raw ClientHello first, then does SSL; also logs TLS version from raw bytes
"""

import socket
import ssl
import threading
import sys
import os
import datetime
import binascii
import struct

CERT = os.path.join(os.path.dirname(__file__), "cert.pem")
KEY  = os.path.join(os.path.dirname(__file__), "key.pem")
RESULTS_LOG = os.path.join(os.path.dirname(__file__), "..", "docs", "tls_echo_results.md")

def ts() -> str:
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def _hexline(data: bytes, offset: int) -> str:
    chunk = data[offset:offset+16]
    hex_part = " ".join(f"{b:02x}" for b in chunk).ljust(47)
    ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
    return f"  {offset:08x}  {hex_part}  |{ascii_part}|"

def hexdump(data: bytes, title: str = "RAW DATA") -> str:
    lines = [f"--- {title} ({len(data)} bytes) ---"]
    for i in range(0, len(data), 16):
        lines.append(_hexline(data, i))
    lines.append("--- END ---")
    return "\n".join(lines)

def log(msg: str) -> None:
    print(f"[{ts()}] {msg}", flush=True)


# ── TLS parsing ──────────────────────────────────────────────────────────────

TLS_VERSION_NAMES = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}

def tls_ver_name(ver: int) -> str:
    return TLS_VERSION_NAMES.get(ver, f"unknown(0x{ver:04x})")

def parse_tls_record(data: bytes) -> dict:
    """Parse first TLS record from raw bytes. Returns dict with parsed fields."""
    result = {"raw_len": len(data)}

    if len(data) < 5:
        result["error"] = "too short for TLS record"
        return result

    content_type = data[0]
    record_ver = struct.unpack(">H", data[1:3])[0]
    record_len = struct.unpack(">H", data[3:5])[0]

    result["content_type"] = content_type
    result["record_version"] = record_ver
    result["record_version_name"] = tls_ver_name(record_ver)
    result["record_length"] = record_len

    type_names = {20: "ChangeCipherSpec", 21: "Alert", 22: "Handshake", 23: "ApplicationData"}
    result["content_type_name"] = type_names.get(content_type, f"unknown({content_type})")

    if content_type != 22:  # Handshake
        return result

    if len(data) < 9:
        result["error"] = "too short for handshake header"
        return result

    hs_type = data[5]
    hs_len = struct.unpack(">I", b'\x00' + data[6:9])[0]
    result["handshake_type"] = hs_type
    result["handshake_length"] = hs_len
    result["handshake_type_name"] = {1: "ClientHello", 2: "ServerHello", 11: "Certificate",
                                      12: "ServerKeyExchange", 14: "ServerHelloDone",
                                      16: "ClientKeyExchange"}.get(hs_type, f"unknown({hs_type})")

    if hs_type != 1:  # Not ClientHello
        return result

    # ClientHello parsing
    if len(data) < 11:
        result["error"] = "too short for ClientHello version"
        return result

    client_ver = struct.unpack(">H", data[9:11])[0]
    result["client_version"] = client_ver
    result["client_version_name"] = tls_ver_name(client_ver)

    # Random (32 bytes starting at offset 11)
    result["random_hex"] = data[11:43].hex()

    # Session ID
    if len(data) <= 43:
        return result
    sid_len = data[43]
    result["session_id_length"] = sid_len
    offset = 44 + sid_len

    # Cipher suites
    if len(data) <= offset + 2:
        return result
    cs_len = struct.unpack(">H", data[offset:offset+2])[0]
    offset += 2
    result["cipher_suites_length"] = cs_len
    cs_data = data[offset:offset+cs_len]
    ciphers = []
    for i in range(0, len(cs_data) - 1, 2):
        cs = struct.unpack(">H", cs_data[i:i+2])[0]
        ciphers.append(cs)
    result["cipher_suites"] = ciphers
    result["cipher_count"] = len(ciphers)
    offset += cs_len

    # Compression
    if len(data) <= offset:
        return result
    comp_len = data[offset]
    offset += 1 + comp_len

    # Extensions
    if len(data) > offset + 2:
        ext_len = struct.unpack(">H", data[offset:offset+2])[0]
        offset += 2
        result["extensions_length"] = ext_len

        ext_end = min(offset + ext_len, len(data))
        extensions = []
        pos = offset
        while pos + 4 <= ext_end:
            ext_type = struct.unpack(">H", data[pos:pos+2])[0]
            ext_size = struct.unpack(">H", data[pos+2:pos+4])[0]
            ext_info = {"type": ext_type, "size": ext_size}

            if ext_type == 0x0000:  # SNI
                if pos + 4 + 5 <= ext_end:
                    sni_pos = pos + 4
                    sni_list_len = struct.unpack(">H", data[sni_pos:sni_pos+2])[0]
                    sni_pos += 2
                    if sni_pos + 3 <= ext_end:
                        entry_type = data[sni_pos]
                        entry_len = struct.unpack(">H", data[sni_pos+1:sni_pos+3])[0]
                        sni_pos += 3
                        if entry_type == 0 and sni_pos + entry_len <= ext_end:
                            ext_info["sni_hostname"] = data[sni_pos:sni_pos+entry_len].decode("utf-8", errors="replace")

            elif ext_type == 0x002b:  # supported_versions (TLS 1.3)
                if pos + 4 + 1 <= ext_end:
                    sv_len = data[pos+4]
                    sv_pos = pos + 5
                    vers = []
                    for j in range(0, sv_len, 2):
                        if sv_pos + j + 2 <= ext_end:
                            v = struct.unpack(">H", data[sv_pos+j:sv_pos+j+2])[0]
                            vers.append(tls_ver_name(v))
                    ext_info["supported_versions"] = vers

            elif ext_type == 0x000a:  # supported_groups
                ext_info["name"] = "supported_groups"
            elif ext_type == 0x000d:  # signature_algorithms
                ext_info["name"] = "signature_algorithms"
            elif ext_type == 0x0010:  # ALPN
                ext_info["name"] = "ALPN"
                if pos + 4 + 2 <= ext_end:
                    alpn_len = struct.unpack(">H", data[pos+4:pos+6])[0]
                    alpn_pos = pos + 6
                    alpn_end = min(alpn_pos + alpn_len, ext_end)
                    protos = []
                    while alpn_pos + 1 <= alpn_end:
                        plen = data[alpn_pos]
                        alpn_pos += 1
                        if alpn_pos + plen <= alpn_end:
                            protos.append(data[alpn_pos:alpn_pos+plen].decode("utf-8", errors="replace"))
                            alpn_pos += plen
                    ext_info["alpn_protocols"] = protos

            extensions.append(ext_info)
            pos += 4 + ext_size

        result["extensions"] = extensions

    return result


# ── Port 80 plain TCP ────────────────────────────────────────────────────────

def handle_plain_80(client_sock: socket.socket, addr: tuple) -> None:
    log(f"[80] Connection from {addr[0]}:{addr[1]}")
    try:
        client_sock.settimeout(3.0)
        data = b""
        try:
            while True:
                chunk = client_sock.recv(4096)
                if not chunk:
                    break
                data += chunk
                if len(data) > 0:
                    client_sock.settimeout(0.3)
        except socket.timeout:
            pass
        except Exception as e:
            log(f"[80] Read error: {e}")

        if data:
            log(f"[80] Received {len(data)} bytes")
            print(hexdump(data, f"PORT 80 from {addr}"))
            if data[:1] == b'\x16':
                log(f"[80] *** TLS DETECTED on port 80! ***")
                info = parse_tls_record(data)
                log(f"[80] Parsed TLS: {info.get('record_version_name','?')} / {info.get('handshake_type_name','?')}")
            # Echo back
            client_sock.sendall(data)
            log(f"[80] Echoed {len(data)} bytes back")
        else:
            log(f"[80] Received 0 bytes")
    except Exception as e:
        log(f"[80] Error: {e}")
    finally:
        try:
            client_sock.close()
        except Exception:
            pass


# ── Port 443: capture raw first, then SSL ────────────────────────────────────

def handle_ssl_443(raw_sock: socket.socket, addr: tuple) -> None:
    log(f"[443] Raw connection from {addr[0]}:{addr[1]}")

    # === STEP 1: Read raw ClientHello bytes FIRST ===
    raw_data = b""
    try:
        raw_sock.settimeout(3.0)
        while True:
            try:
                chunk = raw_sock.recv(4096)
                if not chunk:
                    break
                raw_data += chunk
                raw_sock.settimeout(0.5)
            except socket.timeout:
                break
    except Exception as e:
        log(f"[443] Raw read error: {e}")

    if raw_data:
        log(f"[443] Captured {len(raw_data)} raw bytes BEFORE SSL wrapping")
        print(hexdump(raw_data, f"PORT 443 RAW CLIENT DATA from {addr}"))

        # Parse ClientHello
        info = parse_tls_record(raw_data)
        if "error" not in info:
            log(f"[443] ClientHello: record_ver={info.get('record_version_name','?')}, "
                f"client_ver={info.get('client_version_name','?')}, "
                f"ciphers={info.get('cipher_count','?')} suites, "
                f"sni={info.get('extensions', [{}])[0].get('sni_hostname', '?') if info.get('extensions') else '?'}")

            # Print full parsed info
            print(f"\n--- PARSED CLIENTHELLO ---")
            for k, v in info.items():
                if k in ("random_hex", "cipher_suites", "extensions"):
                    continue  # print separately
                print(f"  {k}: {v}")
            if info.get("cipher_suites"):
                cs_names = [f"0x{cs:04x}" for cs in info["cipher_suites"]]
                print(f"  cipher_suites ({len(cs_names)}): {', '.join(cs_names[:30])}{'...' if len(cs_names) > 30 else ''}")
            if info.get("extensions"):
                for ext in info["extensions"]:
                    ext_name = ext.get("name", f"0x{ext['type']:04x}")
                    extras = ""
                    if "sni_hostname" in ext:
                        extras = f" -> {ext['sni_hostname']}"
                    elif "supported_versions" in ext:
                        extras = f" -> {ext['supported_versions']}"
                    elif "alpn_protocols" in ext:
                        extras = f" -> {ext['alpn_protocols']}"
                    print(f"  extension: {ext_name} (size={ext['size']}){extras}")
            print(f"--- END PARSED ---\n")
    else:
        log(f"[443] No raw data received from client")

    # === STEP 2: Attempt SSL wrapping ===
    ssl_sock = None
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(CERT, KEY)
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        ctx.maximum_version = ssl.TLSVersion.MAXIMUM_SUPPORTED
        ctx.verify_mode = ssl.CERT_NONE

        ssl_sock = ctx.wrap_socket(raw_sock, server_side=True)
        tls_ver = ssl_sock.version()
        cipher = ssl_sock.cipher()
        log(f"[443] TLS handshake OK — version={tls_ver}, cipher={cipher[0]}")

        # Read application data
        ssl_sock.settimeout(2.0)
        app_data = b""
        while True:
            try:
                chunk = ssl_sock.recv(4096)
                if not chunk:
                    break
                app_data += chunk
                ssl_sock.settimeout(0.3)
            except socket.timeout:
                break
            except Exception as e:
                log(f"[443] SSL read error: {e}")
                break

        if app_data:
            log(f"[443] App data: {len(app_data)} bytes")
            print(hexdump(app_data, f"PORT 443 APP DATA from {addr}"))
            try:
                text = app_data.decode("utf-8", errors="replace")
                print(f"\n--- DECODED ---\n{text[:2000]}\n--- END ---")
            except:
                pass
            ssl_sock.sendall(app_data)
            log(f"[443] Echoed {len(app_data)} bytes back")

    except ssl.SSLError as e:
        log(f"[443] SSL handshake FAILED: {e}")
        # raw_data was already captured above
    except Exception as e:
        log(f"[443] Error: {e}")
    finally:
        try:
            if ssl_sock:
                ssl_sock.close()
            else:
                raw_sock.close()
        except Exception:
            pass


# ── Server main ──────────────────────────────────────────────────────────────

def start_server(port: int, handler, label: str) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", port))
    sock.listen(10)
    log(f"[{label}] Listening on 0.0.0.0:{port}")
    while True:
        try:
            client, addr = sock.accept()
            t = threading.Thread(target=handler, args=(client, addr), daemon=True)
            t.start()
        except Exception as e:
            log(f"[{label}] Accept error: {e}")


def main() -> None:
    print("=" * 70)
    print("  Spirit Stones TLS Echo Capture Server V2")
    print("  Captures raw ClientHello BEFORE SSL wrapping")
    print(f"  Cert: {CERT}")
    print(f"  Key:  {KEY}")
    print("=" * 70)

    os.makedirs(os.path.dirname(RESULTS_LOG), exist_ok=True)
    with open(RESULTS_LOG, "w") as f:
        f.write(f"# TLS Echo Results (V2 — raw capture)\n\nStarted: {ts()}\n\n")

    log("Starting servers...")
    t80 = threading.Thread(target=start_server, args=(80, handle_plain_80, "80"), daemon=True)
    t80.start()
    t443 = threading.Thread(target=start_server, args=(443, handle_ssl_443, "443"), daemon=True)
    t443.start()
    log("Both listeners active. Press Ctrl+C to stop.")
    try:
        while True:
            threading.Event().wait(1)
    except KeyboardInterrupt:
        log("Shutting down.")


if __name__ == "__main__":
    main()
