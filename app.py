#!/usr/bin/env python3
"""MikroTik Wi-Fi Signal Meter — RouterOS API (8728/8729) + HTTP/HTML dashboard."""

from __future__ import annotations

import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import socket
import ssl
import sys
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlparse


BASE_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = BASE_DIR / "config.json"
IFACE_RE = re.compile(r"^[A-Za-z0-9._:@/-]{1,64}$")
HOST_RE = re.compile(r"^[A-Za-z0-9._:\[\]-]{1,253}$")
MAX_CONFIG_BODY = 8192


def encode_len(length: int) -> bytes:
    """Encode a RouterOS API word byte length."""
    if length < 0x80:
        return bytes([length])
    if length < 0x4000:
        return (length | 0x8000).to_bytes(2, "big")
    if length < 0x200000:
        return (length | 0xC00000).to_bytes(3, "big")
    if length < 0x10000000:
        return (length | 0xE0000000).to_bytes(4, "big")
    return b"\xf0" + length.to_bytes(4, "big")


def read_len(sock: socket.socket) -> int:
    """Decode a RouterOS API word byte length from socket."""
    first = sock.recv(1)
    if not first:
        raise EOFError("RouterOS API connection closed")
    val = first[0]
    if val < 0x80:
        return val
    if val < 0xC0:
        return int.from_bytes(first + _recv_exact(sock, 1), "big") & ~0x8000
    if val < 0xE0:
        return int.from_bytes(first + _recv_exact(sock, 2), "big") & ~0xC00000
    if val < 0xF0:
        return int.from_bytes(first + _recv_exact(sock, 3), "big") & ~0xE0000000
    return int.from_bytes(_recv_exact(sock, 4), "big")


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    """Read exact byte count from socket."""
    chunks = bytearray()
    while len(chunks) < size:
        part = sock.recv(size - len(chunks))
        if not part:
            raise EOFError("Unexpected EOF reading RouterOS API frame")
        chunks.extend(part)
    return bytes(chunks)


def _to_int(val: str | None) -> int | None:
    if val is None or val == "":
        return None
    head = val.split("@", 1)[0].split("dBm", 1)[0].strip()
    try:
        return int(float(head))
    except ValueError:
        return None


def _to_bool(val: Any, default: bool = False) -> bool:
    if isinstance(val, bool):
        return val
    if val is None:
        return default
    return str(val).strip().lower() in ("1", "true", "yes", "on")


def legacy_md5_response(password: str, challenge_hex: str) -> str:
    """Build RouterOS <6.43 MD5 challenge login response."""
    # RouterOS <6.43 API protocol requires MD5 challenge-response
    digest = hashlib.md5(b"\x00" + password.encode("utf-8") + bytes.fromhex(challenge_hex), usedforsecurity=False).hexdigest()
    return f"00{digest}"


def parse_sentence(words: list[str]) -> dict[str, str]:
    """Convert RouterOS '=key=value' words into a dict."""
    out: dict[str, str] = {}
    for word in words:
        if word.startswith("=") and "=" in word[1:]:
            k, v = word[1:].split("=", 1)
            out[k] = v
    return out


def parse_monitor(raw: dict[str, str]) -> dict[str, Any]:
    """Normalize RouterOS /interface/wireless/monitor and /interface/wifi/monitor output."""
    p_tput = _to_int(raw.get("p-throughput"))
    signal = _to_int(raw.get("signal-strength") or raw.get("signal"))
    return {
        "status": raw.get("status") or raw.get("state") or "unknown",
        "ssid": raw.get("ssid", ""),
        "bssid": raw.get("bssid") or raw.get("mac-address", ""),
        "radio_name": raw.get("radio-name", ""),
        "channel": raw.get("channel") or raw.get("frequency", ""),
        "protocol": raw.get("wireless-protocol") or raw.get("protocol", ""),
        "signal": signal,
        "ch0": _to_int(raw.get("signal-strength-ch0")),
        "ch1": _to_int(raw.get("signal-strength-ch1")),
        "tx_signal": _to_int(raw.get("tx-signal-strength")),
        "noise_floor": _to_int(raw.get("noise-floor")),
        "snr": _to_int(raw.get("signal-to-noise") or raw.get("snr")),
        "tx_ccq": _to_int(raw.get("tx-ccq")),
        "rx_ccq": _to_int(raw.get("rx-ccq")),
        "overall_tx_ccq": _to_int(raw.get("overall-tx-ccq")),
        "tx_rate": raw.get("tx-rate", ""),
        "rx_rate": raw.get("rx-rate", ""),
        "p_throughput_mbps": round(p_tput / 1000, 1) if p_tput is not None else None,
        "auth": raw.get("authentication-type", ""),
        "encryption": raw.get("encryption", ""),
        "routeros_version": raw.get("routeros-version", ""),
        "registered_clients": _to_int(raw.get("registered-clients")),
    }


def merge_registration_fallback(mon: dict[str, Any], reg_rows: list[dict[str, str]]) -> dict[str, Any]:
    """Fill missing AP-mode signal metrics from registration-table entries."""
    if mon.get("signal") is not None or not reg_rows:
        return mon

    def _sig_key(row: dict[str, str]) -> int:
        sig = _to_int(row.get("signal-strength") or row.get("signal"))
        return sig if sig is not None else -999

    best = max(reg_rows, key=_sig_key)
    out = dict(mon)
    out["signal"] = _to_int(best.get("signal-strength") or best.get("signal"))
    if out.get("ch0") is None:
        out["ch0"] = _to_int(best.get("signal-strength-ch0"))
    if out.get("ch1") is None:
        out["ch1"] = _to_int(best.get("signal-strength-ch1"))
    if out.get("tx_signal") is None:
        out["tx_signal"] = _to_int(best.get("tx-signal-strength"))
    if out.get("snr") is None:
        out["snr"] = _to_int(best.get("signal-to-noise"))
    if out.get("tx_ccq") is None:
        out["tx_ccq"] = _to_int(best.get("tx-ccq"))
    if out.get("rx_ccq") is None:
        out["rx_ccq"] = _to_int(best.get("rx-ccq"))
    if not out.get("tx_rate"):
        out["tx_rate"] = best.get("tx-rate", "")
    if not out.get("rx_rate"):
        out["rx_rate"] = best.get("rx-rate", "")
    if not out.get("bssid"):
        out["bssid"] = best.get("mac-address", "")
    if not out.get("ssid"):
        out["ssid"] = best.get("ssid") or best.get("radio-name") or f"AP ({len(reg_rows)} klientů)"
    out["registered_clients"] = len(reg_rows)
    return out


def parse_scan(rows: list[dict[str, str]]) -> list[dict[str, Any]]:
    """Deduplicate and sort RouterOS wireless/wifi scan results by signal."""
    by_bssid: dict[str, dict[str, Any]] = {}
    for row in rows:
        bssid = row.get("address") or row.get("bssid", "")
        if not bssid:
            continue
        sig = _to_int(row.get("sig") or row.get("signal"))
        entry = {
            "bssid": bssid,
            "ssid": row.get("ssid", "") or "<skryté SSID>",
            "channel": row.get("channel") or row.get("frequency", ""),
            "sig": sig,
            "nf": _to_int(row.get("nf") or row.get("noise-floor")),
            "snr": _to_int(row.get("snr")),
            "routeros": row.get("routeros-version", "") != "" or "R" in row.get("flags", ""),
        }
        prev = by_bssid.get(bssid)
        if prev is None or (sig is not None and (prev["sig"] is None or sig > prev["sig"])):
            by_bssid[bssid] = entry
    return sorted(by_bssid.values(), key=lambda x: x["sig"] if x["sig"] is not None else -999, reverse=True)


def pick_wireless_iface(rows: list[dict[str, str]]) -> str | None:
    """Pick the best wireless interface name from print rows."""
    named = [r for r in rows if r.get("name")]
    if not named:
        return None
    for pred in (
        lambda r: r.get("running") == "true" and r.get("disabled") != "true",
        lambda r: r.get("disabled") != "true",
        lambda _: True,
    ):
        for row in named:
            if pred(row):
                return row["name"]
    return None


def load_config(config_path: Path | None, env: dict[str, str] | None = None) -> dict[str, Any]:
    """Load config from JSON file and environment variables (env overrides file)."""
    env_map = os.environ if env is None else env
    file_cfg: dict[str, Any] = {}
    if config_path is not None and config_path.exists():
        raw = json.loads(config_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError(f"Config {config_path} must be a JSON object")
        file_cfg = raw

    tls_val = _to_bool(env_map.get("MT_TLS", file_cfg.get("tls", False)))
    default_api_port = 8729 if tls_val else 8728

    return {
        "host": env_map.get("MT_HOST", file_cfg.get("host", "")),
        "api_port": int(env_map.get("MT_API_PORT", file_cfg.get("api_port", default_api_port))),
        "user": env_map.get("MT_USER", file_cfg.get("user", "admin")),
        "password": env_map.get("MT_PASS", file_cfg.get("password", "")),
        "iface": env_map.get("MT_IFACE", file_cfg.get("iface", "auto")),
        "backend": env_map.get("MT_BACKEND", file_cfg.get("backend", "auto")),
        "tls": tls_val,
        "tls_verify": _to_bool(env_map.get("MT_TLS_VERIFY", file_cfg.get("tls_verify", True)), default=True),
        "http_host": env_map.get("MT_HTTP_HOST", file_cfg.get("http_host", "127.0.0.1")),
        "http_port": int(env_map.get("MT_HTTP_PORT", file_cfg.get("http_port", 8765))),
        "scan_duration": int(env_map.get("MT_SCAN_DURATION", file_cfg.get("scan_duration", 2))),
        "timeout": float(env_map.get("MT_TIMEOUT", file_cfg.get("timeout", 5.0))),
    }


def _validate_iface_name(name: str) -> str:
    if not IFACE_RE.match(name):
        raise ValueError("Neplatný název rozhraní")
    return name


def _validate_host(host: str) -> str:
    cleaned = host.strip()
    if not cleaned or not HOST_RE.match(cleaned):
        raise ValueError("Neplatná adresa MikroTiku (host/IP)")
    return cleaned


def save_config(path: Path, cfg: dict[str, Any]) -> None:
    """Write config JSON with owner-only permissions (0600)."""
    payload = (json.dumps(cfg, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, payload)
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


class RouterOSClient:
    """Thread-safe persistent RouterOS binary API client (wireless + wifi stacks)."""

    def __init__(
        self,
        host: str,
        port: int,
        user: str,
        password: str,
        iface: str = "auto",
        backend: str = "auto",
        tls: bool = False,
        tls_verify: bool = True,
        timeout: float = 5.0,
    ) -> None:
        self.host = host
        self.port = port
        self.user = user
        self.password = password
        self.iface = iface
        self.backend = backend  # "auto", "wireless", or "wifi"
        self.tls = tls
        self.tls_verify = tls_verify
        self.timeout = timeout
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._iface_backends: dict[str, str] = {}

    def public_config(self) -> dict[str, Any]:
        with self._lock:
            return {
                "configured": bool(self.host),
                "host": self.host,
                "api_port": self.port,
                "user": self.user,
                "has_password": bool(self.password),
                "iface": self.iface,
                "backend": self.backend,
                "tls": self.tls,
                "tls_verify": self.tls_verify,
                "timeout": self.timeout,
            }

    def configure(
        self,
        *,
        host: str,
        port: int,
        user: str,
        password: str | None = None,
        clear_password: bool = False,
        iface: str = "auto",
        backend: str = "auto",
        tls: bool = False,
        tls_verify: bool = True,
    ) -> dict[str, Any]:
        clean_host = _validate_host(host)
        if not (1 <= int(port) <= 65535):
            raise ValueError("API port musí být v rozsahu 1–65535")
        clean_iface = "auto" if not iface or iface.strip() == "auto" else _validate_iface_name(iface.strip())
        if backend not in ("auto", "wireless", "wifi"):
            raise ValueError("Backend musí být auto, wireless nebo wifi")
        clean_user = (user or "").strip()
        if not clean_user:
            raise ValueError("Uživatelské jméno nesmí být prázdné")

        with self._lock:
            self._close()
            self.host = clean_host
            self.port = int(port)
            self.user = clean_user
            if clear_password:
                self.password = ""
            elif password is not None:
                self.password = password
            self.iface = clean_iface
            self.backend = backend
            self.tls = bool(tls)
            self.tls_verify = bool(tls_verify)
            self._iface_backends.clear()
            return {
                "host": self.host,
                "api_port": self.port,
                "user": self.user,
                "password": self.password,
                "iface": self.iface,
                "backend": self.backend,
                "tls": self.tls,
                "tls_verify": self.tls_verify,
                "timeout": self.timeout,
            }

    def _close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def _connect(self) -> socket.socket:
        if self._sock is not None:
            return self._sock
        raw_sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        raw_sock.settimeout(self.timeout)
        if self.tls:
            ctx = ssl.create_default_context()
            if not self.tls_verify:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            sock: socket.socket = ctx.wrap_socket(raw_sock, server_hostname=self.host)
        else:
            sock = raw_sock
        self._sock = sock

        res = self._talk_unlocked(["/login", f"=name={self.user}", f"=password={self.password}"])
        if any(s and s[0] in ("!trap", "!fatal") for s in res):
            msg = next(
                (parse_sentence(s[1:]).get("message", "Login rejected") for s in res if s and s[0] in ("!trap", "!fatal")),
                "Login rejected",
            )
            self._close()
            raise RuntimeError(f"RouterOS login failed: {msg}")

        # RouterOS <6.43 challenge-response fallback
        done_attrs = next((parse_sentence(s[1:]) for s in res if s and s[0] == "!done"), {})
        challenge = done_attrs.get("ret")
        if challenge:
            resp = legacy_md5_response(self.password, challenge)
            res2 = self._talk_unlocked(["/login", f"=name={self.user}", f"=response={resp}"])
            if any(s and s[0] in ("!trap", "!fatal") for s in res2):
                msg = next(
                    (parse_sentence(s[1:]).get("message", "Login rejected") for s in res2 if s and s[0] in ("!trap", "!fatal")),
                    "Login rejected",
                )
                self._close()
                raise RuntimeError(f"RouterOS login failed: {msg}")
        return sock

    def _talk_unlocked(self, words: list[str]) -> list[list[str]]:
        if self._sock is None:
            raise RuntimeError("RouterOS socket is not connected")
        frame = b"".join(encode_len(len(w.encode("utf-8"))) + w.encode("utf-8") for w in words) + b"\x00"
        self._sock.sendall(frame)
        sentences: list[list[str]] = []
        while True:
            sentence: list[str] = []
            while True:
                n = read_len(self._sock)
                if n == 0:
                    break
                sentence.append(_recv_exact(self._sock, n).decode("utf-8", "replace"))
            sentences.append(sentence)
            if sentence and sentence[0] in ("!done", "!fatal"):
                return sentences

    def talk(self, words: list[str]) -> list[list[str]]:
        with self._lock:
            for attempt in range(2):
                try:
                    self._connect()
                    return self._talk_unlocked(words)
                except (OSError, EOFError):
                    self._close()
                    if attempt == 1:
                        raise
            return []

    def list_interfaces(self) -> list[dict[str, Any]]:
        """List wireless/wifi interfaces across supported RouterOS stacks."""
        backends = ["wireless", "wifi"] if self.backend == "auto" else [self.backend]
        found: list[dict[str, Any]] = []
        for backend in backends:
            sentences = self.talk([f"/interface/{backend}/print"])
            if any(s and s[0] == "!trap" for s in sentences):
                continue
            rows = [parse_sentence(s[1:]) for s in sentences if s and s[0] == "!re"]
            for row in rows:
                name = row.get("name", "")
                if not name:
                    continue
                self._iface_backends[name] = backend
                found.append({
                    "name": name,
                    "backend": backend,
                    "running": row.get("running") == "true",
                    "disabled": row.get("disabled") == "true",
                    "mode": row.get("mode") or row.get("configuration.mode", ""),
                    "ssid": row.get("ssid") or row.get("configuration.ssid", ""),
                })
        return found

    def detect_iface(self) -> str:
        ifaces = self.list_interfaces()
        rows = [
            {"name": i["name"], "running": str(i["running"]).lower(), "disabled": str(i["disabled"]).lower()}
            for i in ifaces
        ]
        picked = pick_wireless_iface(rows)
        if not picked:
            raise RuntimeError("Na MikroTiku nebylo nalezeno žádné bezdrátové rozhraní (wireless ani wifi)")
        self.iface = picked
        return picked

    def _resolve_iface(self, requested: str | None = None) -> tuple[str, str]:
        if requested and requested != "auto":
            iface = _validate_iface_name(requested)
        elif not self.iface or self.iface == "auto":
            iface = self.detect_iface()
        else:
            iface = _validate_iface_name(self.iface)

        backend = self._iface_backends.get(iface)
        if backend is None:
            if self.backend != "auto":
                backend = self.backend
            else:
                self.list_interfaces()
                backend = self._iface_backends.get(iface, "wireless")
        return iface, backend

    def _get_reg_table(self, iface: str, backend: str) -> list[dict[str, str]]:
        sentences = self.talk([f"/interface/{backend}/registration-table/print", f"?interface={iface}"])
        if any(s and s[0] == "!trap" for s in sentences):
            return []
        return [parse_sentence(s[1:]) for s in sentences if s and s[0] == "!re"]

    def get_signal(self, requested_iface: str | None = None) -> dict[str, Any]:
        for attempt in range(2):
            iface, backend = self._resolve_iface(requested_iface)
            sentences = self.talk([f"/interface/{backend}/monitor", f"=numbers={iface}", "=once="])
            trap_msg: str | None = None
            for sent in sentences:
                if sent and sent[0] == "!re":
                    data = parse_monitor(parse_sentence(sent[1:]))
                    if data.get("signal") is None:
                        data = merge_registration_fallback(data, self._get_reg_table(iface, backend))
                    data["iface"] = iface
                    data["backend"] = backend
                    data["host"] = self.host
                    return data
                if sent and sent[0] == "!trap":
                    trap_msg = parse_sentence(sent[1:]).get("message", "Monitor trap")
            if trap_msg and "no such item" in trap_msg.lower() and attempt == 0 and not requested_iface:
                self.detect_iface()
                continue
            if trap_msg:
                raise RuntimeError(trap_msg)
            raise RuntimeError(f"Rozhraní {iface} nevrátilo data")
        raise RuntimeError(f"Rozhraní {self.iface} nevrátilo data")

    def scan(self, duration: int = 2, requested_iface: str | None = None) -> list[dict[str, Any]]:
        dur = max(1, min(10, int(duration)))
        for attempt in range(2):
            iface, backend = self._resolve_iface(requested_iface)
            num_arg = f"=number={iface}" if backend == "wifi" else f"=numbers={iface}"
            sentences = self.talk([f"/interface/{backend}/scan", num_arg, f"=duration={dur}"])
            trap_msg = next(
                (parse_sentence(s[1:]).get("message", "Scan trap") for s in sentences if s and s[0] == "!trap"),
                None,
            )
            if trap_msg and "no such item" in trap_msg.lower() and attempt == 0 and not requested_iface:
                self.detect_iface()
                continue
            if trap_msg:
                raise RuntimeError(trap_msg)
            rows = [parse_sentence(s[1:]) for s in sentences if s and s[0] == "!re"]
            return parse_scan(rows)
        return []


def make_handler(client: RouterOSClient, scan_duration: int = 2, config_path: Path | None = None):
    html_bytes = (BASE_DIR / "index.html").read_bytes()
    state = {"scan_duration": max(1, min(10, int(scan_duration)))}
    save_target = config_path or DEFAULT_CONFIG_PATH

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send(self, code: int, body: bytes, content_type: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:",
            )
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            self._send(code, json.dumps(payload).encode("utf-8"), "application/json; charset=utf-8")

        def _check_origin(self) -> bool:
            origin = self.headers.get("Origin")
            if not origin:
                return True
            parsed_origin = urlparse(origin)
            host_hdr = (self.headers.get("Host") or "").lower()
            origin_host = (parsed_origin.netloc or "").lower()
            if origin_host and host_hdr and origin_host == host_hdr:
                return True
            return parsed_origin.hostname in ("127.0.0.1", "localhost", "::1")

        def _read_json_body(self) -> dict[str, Any]:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError as exc:
                raise ValueError("Neplatný Content-Length") from exc
            if length <= 0 or length > MAX_CONFIG_BODY:
                raise ValueError("Neplatná velikost požadavku")
            raw = self.rfile.read(length)
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("JSON tělo musí být objekt")
            return data

        def _query_iface(self, parsed_qs: dict[str, list[str]]) -> str | None:
            vals = parsed_qs.get("iface")
            if not vals or not vals[0]:
                return None
            return _validate_iface_name(vals[0])

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            if parsed.path == "/":
                self._send(200, html_bytes, "text/html; charset=utf-8")
                return
            if parsed.path == "/api/health":
                self._send_json(200, {
                    "ok": True,
                    "configured": bool(client.host),
                    "host": client.host,
                    "iface": client.iface,
                    "tls": client.tls,
                })
                return
            if parsed.path == "/api/config":
                cfg = client.public_config()
                cfg["scan_duration"] = state["scan_duration"]
                self._send_json(200, {"ok": True, "config": cfg})
                return
            if parsed.path == "/api/interfaces":
                if not client.host:
                    self._send_json(200, {"ok": True, "configured": False, "interfaces": [], "active": client.iface})
                    return
                try:
                    ifaces = client.list_interfaces()
                    self._send_json(200, {"ok": True, "configured": True, "interfaces": ifaces, "active": client.iface})
                except Exception as exc:
                    self._send_json(502, {"ok": False, "error": str(exc)})
                return
            if parsed.path == "/api/signal":
                if not client.host:
                    self._send_json(400, {"ok": False, "unconfigured": True, "ts": time.time(), "error": "Není nastavena adresa MikroTiku"})
                    return
                try:
                    req_iface = self._query_iface(qs)
                    data = client.get_signal(requested_iface=req_iface)
                    self._send_json(200, {"ok": True, "ts": time.time(), "data": data})
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "ts": time.time(), "error": str(exc)})
                except Exception as exc:
                    self._send_json(502, {"ok": False, "ts": time.time(), "error": str(exc)})
                return
            self._send_json(404, {"ok": False, "error": "Not found"})

        def do_POST(self) -> None:
            if not self._check_origin():
                self._send_json(403, {"ok": False, "error": "Forbidden origin"})
                return
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            if parsed.path == "/api/config":
                try:
                    body = self._read_json_body()
                    tls = _to_bool(body.get("tls", False))
                    port_raw = body.get("api_port", 8729 if tls else 8728)
                    full_cfg = client.configure(
                        host=str(body.get("host", "")),
                        port=int(port_raw),
                        user=str(body.get("user", "admin")),
                        password=body["password"] if "password" in body and body["password"] is not None else None,
                        clear_password=_to_bool(body.get("clear_password", False)),
                        iface=str(body.get("iface", "auto")),
                        backend=str(body.get("backend", "auto")),
                        tls=tls,
                        tls_verify=_to_bool(body.get("tls_verify", True), default=True),
                    )
                    if "scan_duration" in body and body["scan_duration"] is not None:
                        state["scan_duration"] = max(1, min(10, int(body["scan_duration"])))
                    full_cfg["scan_duration"] = state["scan_duration"]
                    saved = False
                    if _to_bool(body.get("save", False)):
                        save_config(save_target, full_cfg)
                        saved = True
                    pub = client.public_config()
                    pub["scan_duration"] = state["scan_duration"]
                    self._send_json(200, {"ok": True, "saved": saved, "config": pub})
                except (ValueError, json.JSONDecodeError) as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})
                return
            if parsed.path == "/api/scan":
                if not client.host:
                    self._send_json(400, {"ok": False, "unconfigured": True, "ts": time.time(), "error": "Není nastavena adresa MikroTiku"})
                    return
                try:
                    req_iface = self._query_iface(qs)
                    aps = client.scan(duration=state["scan_duration"], requested_iface=req_iface)
                    self._send_json(200, {"ok": True, "ts": time.time(), "aps": aps})
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "ts": time.time(), "error": str(exc)})
                except Exception as exc:
                    self._send_json(502, {"ok": False, "ts": time.time(), "error": str(exc)})
                return
            self._send_json(404, {"ok": False, "error": "Not found"})

    return Handler


def build_arg_parser(defaults: dict[str, Any]) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="MikroTik Wi-Fi Signal Meter")
    parser.add_argument("--config", help="Path to JSON config file (default: ./config.json if present)")
    parser.add_argument("--host", default=defaults["host"], help="MikroTik host/IP (or MT_HOST)")
    parser.add_argument("--api-port", type=int, default=defaults["api_port"], help="RouterOS API port (8728 or 8729)")
    parser.add_argument("--user", default=defaults["user"], help="RouterOS API user (or MT_USER)")
    parser.add_argument("--password", default=defaults["password"], help="RouterOS API password (or MT_PASS)")
    parser.add_argument("--iface", default=defaults["iface"], help="Wireless interface name or 'auto'")
    parser.add_argument(
        "--backend",
        choices=("auto", "wireless", "wifi"),
        default=defaults["backend"],
        help="RouterOS wireless stack (auto, wireless, wifi)",
    )
    parser.add_argument("--tls", action="store_true", default=defaults["tls"], help="Use RouterOS API-SSL (TLS)")
    parser.add_argument(
        "--tls-insecure",
        action="store_true",
        default=not defaults["tls_verify"],
        help="Skip TLS certificate verification (for self-signed router certs)",
    )
    parser.add_argument("--http-host", default=defaults["http_host"], help="Local HTTP bind address")
    parser.add_argument("--http-port", type=int, default=defaults["http_port"], help="Local HTTP port")
    parser.add_argument("--scan-duration", type=int, default=defaults["scan_duration"], help="Scan duration in seconds")
    parser.add_argument("--timeout", type=float, default=defaults["timeout"], help="Socket timeout in seconds")
    return parser


def main(argv: list[str] | None = None) -> None:
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--config", default=os.environ.get("MT_CONFIG"))
    pre_args, _ = pre.parse_known_args(argv)

    cfg_path = Path(pre_args.config) if pre_args.config else (DEFAULT_CONFIG_PATH if DEFAULT_CONFIG_PATH.exists() else None)
    defaults = load_config(cfg_path)
    args = build_arg_parser(defaults).parse_args(argv)

    api_port = args.api_port
    if args.tls and "--api-port" not in (argv or sys.argv[1:]) and "MT_API_PORT" not in os.environ and not defaults["tls"]:
        api_port = 8729

    client = RouterOSClient(
        host=args.host,
        port=api_port,
        user=args.user,
        password=args.password,
        iface=args.iface,
        backend=args.backend,
        tls=args.tls,
        tls_verify=not args.tls_insecure,
        timeout=args.timeout,
    )
    server = ThreadingHTTPServer(
        (args.http_host, args.http_port),
        make_handler(client, args.scan_duration, config_path=cfg_path or DEFAULT_CONFIG_PATH),
    )
    scheme = "api-ssl" if args.tls else "api"
    target_info = f"{scheme}://{args.host}:{api_port} iface={args.iface} backend={args.backend}" if args.host else "unconfigured (set in UI)"
    print(
        f"MikroTik Signal Meter running on http://{args.http_host}:{args.http_port} ({target_info})",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
