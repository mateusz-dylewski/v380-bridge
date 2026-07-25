"""Cloud dispatch: resolve V380 relay server IP for a device ID."""

from __future__ import annotations

import hashlib
import json
import logging
import socket
import time
import urllib.error
import urllib.request

log = logging.getLogger("v380.dispatch")

DISPATCH_URL = "http://dispa1.av380.net:8001/api/v1/get_stream_server"
# Salt appended to sign string (from V380Decoder / APK RE)
SIGN_SALT = "hsdata2022"
PLATFORM = 10001  # standard camera; 20001 = pano


def _sign(device_id: int, platform: int, timestamp: int) -> str:
    base = f"dev_id={device_id}&platform={platform}&timestamp={timestamp}{SIGN_SALT}"
    return hashlib.sha1(base.encode("utf-8")).hexdigest()


def _reachable(ip: str, port: int, timeout: float = 3.0) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def get_relay_ip(device_id: int, stream_port: int = 8800, timeout: float = 15.0) -> str:
    """Ask Macro-Video dispatch API for a reachable relay IP.

    Returns empty string on failure.
    """
    timestamp = int(time.time())
    body = {
        "dev_id": int(device_id),
        "platform": PLATFORM,
        "timestamp": timestamp,
        "sign": _sign(int(device_id), PLATFORM, timestamp),
    }
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        DISPATCH_URL,
        data=data,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "okhttp/3.12.1",
            "Accept": "*/*",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, json.JSONDecodeError) as exc:
        log.error("Dispatch request failed: %s", exc)
        return ""

    if payload.get("code") != 2000:
        log.error("Dispatch rejected: %s", payload)
        return ""

    servers = payload.get("data") or []
    for item in servers:
        ip = (item.get("ip") or item.get("domain") or "").strip()
        if not ip:
            continue
        log.info("Trying relay %s:%s ...", ip, stream_port)
        if _reachable(ip, stream_port):
            log.info("Selected relay %s", ip)
            return ip
        log.warning("Relay %s not reachable on port %s", ip, stream_port)

    # Fall back to first IP even if TCP probe failed (firewall may block probe)
    if servers:
        fallback = (servers[0].get("ip") or servers[0].get("domain") or "").strip()
        log.warning("No relay passed TCP probe; using first candidate %s", fallback)
        return fallback
    return ""
