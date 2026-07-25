"""V380 Pro cloud account API (email/password → access_token).

Password is AES-ECB encrypted before signing (from V380 Pro APK OkHttpUtil.accountLogin).
Device password is NOT used for account login.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

log = logging.getLogger("v380.account")

MAPI_HTTPS = "https://mapi.av380.net/"
MAPI_HTTP = "http://mapi.av380.net:8002/"
AES_KEY = b"1234567890123456"
SIGN_SALT = "hsshop2016"
APP_TYPE = "V380Pro"


@dataclass
class AccountSession:
    access_token: str
    user_id: int
    ecs_ip: str = ""
    ecs_port: int = 0
    user_position: str = ""
    raw: dict[str, Any] | None = None


def _aes_hex_password(password: str) -> str:
    cipher = AES.new(AES_KEY, AES.MODE_ECB)
    return cipher.encrypt(pad(password.encode("utf-8"), 16)).hex()


def _md5(text: str) -> str:
    return hashlib.md5(text.encode("utf-8")).hexdigest()


def login(
    username: str,
    password: str,
    *,
    phonetoken: str = "200",
    timeout: float = 20.0,
) -> AccountSession:
    """Login with account email/phone + password. Returns access_token session.

    Use phonetoken other than \"100\" (e.g. \"200\") so a parallel session does not
    kick the official app, which typically logs in with phonetoken=100.
    """
    pwd_hex = _aes_hex_password(password)
    ts = str(int(time.time()))
    # Fixed field order from APK (not alphabetical):
    # password=...&phonetoken=...&timestamp=...&username=...hsshop2016
    sign_base = f"password={pwd_hex}&phonetoken={phonetoken}&timestamp={ts}&username={username}{SIGN_SALT}"
    form = {
        "username": username,
        "password": pwd_hex,
        "phonetoken": phonetoken,
        "timestamp": ts,
        "sign": _md5(sign_base),
    }
    data = urllib.parse.urlencode(form).encode("utf-8")
    last_err: Exception | None = None
    for base in (MAPI_HTTPS, MAPI_HTTP):
        req = urllib.request.Request(
            base + "user/login",
            data=data,
            headers={
                "User-Agent": "okhttp/3.12.1",
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, json.JSONDecodeError) as exc:
            last_err = exc
            log.warning("Login via %s failed: %s", base, exc)
            continue

        if payload.get("result") != 0:
            raise RuntimeError(f"Account login rejected: {payload}")

        data_obj = payload.get("data") or {}
        token = data_obj.get("access_token") or ""
        user_id = int(data_obj.get("user_id") or 0)
        if not token or not user_id:
            raise RuntimeError(f"Account login missing token/user_id: {payload}")

        return AccountSession(
            access_token=token,
            user_id=user_id,
            ecs_ip=str(data_obj.get("ecs_ip") or ""),
            ecs_port=int(data_obj.get("ecs_port") or 0),
            user_position=str(payload.get("user_position") or ""),
            raw=payload,
        )

    raise RuntimeError(f"Account login failed: {last_err}")


def _signed_json(
    token: str,
    path: str,
    fields: dict[str, Any],
    sign_string: str,
    timeout: float = 20.0,
) -> dict[str, Any]:
    body = dict(fields)
    body["accesstoken"] = token
    body["sign"] = _md5(sign_string)
    data = json.dumps(body, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(
        MAPI_HTTPS + path,
        data=data,
        headers={
            "User-Agent": "okhttp/3.12.1",
            "Content-Type": "application/json; charset=utf-8",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def device_list(token: str, language: str = "en", timeout: float = 20.0) -> dict[str, Any]:
    """Fetch bound + shared devices for the account."""
    ts = int(time.time())
    registration_id = "pythonclient"
    sign = (
        f"accesstoken={token}&from_app={APP_TYPE}&get_sub_server=10"
        f"&language={language}&registrationid={registration_id}"
        f"&timestamp={ts}&type=all&ver=1008{SIGN_SALT}"
    )
    return _signed_json(
        token,
        "device/list",
        {
            "from_app": APP_TYPE,
            "get_sub_server": 10,
            "language": language,
            "registrationid": registration_id,
            "timestamp": ts,
            "type": "all",
            "ver": 1008,
        },
        sign,
        timeout=timeout,
    )
