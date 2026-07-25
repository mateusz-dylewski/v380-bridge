"""MQTT + TRS live path for V380 Pro pver≥5 / platform 20001 (4G share account).

Sequence (must keep):
  1. account login phonetoken=200
  2. MQTT HTTP login with pver=3
  3. /v1/app/create → use create uuid
  4. Curve25519 wake AppCallDeviceWakeUp (rk) on CID/.../call
  5. Parallel TCP forward 1100 → 1101/1000
  6. keyExchange 196872 (isMR wrap 1200); response pubkC
  7. ability 197386 (secureType=2)
  8. LIVE_CTRL 197122 params {up:{quality,video,audio,IDRreq}}
  9. Decrypt CMD_MEDIA with session AES-CBC → Annex-B H.264

Handoff: kill phone V380 Pro first (MQTT client id UID{uid} is exclusive),
run this client, disconnect MQTT when done.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import socket
import ssl
import struct
import threading
import time
import urllib.parse
import urllib.request
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from nacl.bindings import crypto_scalarmult, crypto_scalarmult_base
from nacl.utils import random as nacl_random
from paho.mqtt.client import CallbackAPIVersion, Client, MQTTv5
from paho.mqtt.packettypes import PacketTypes
from paho.mqtt.properties import Properties

from . import iot_proto as P

log = logging.getLogger("v380.mqtt_live")

AES_LOGIN = b"1234567890123456"


@dataclass
class LiveSession:
    sock: socket.socket
    skey: bytes
    sid: int
    mqtt: Client
    user_id: int
    device_id: int
    session_uuid: str
    ability: dict[str, Any] | None = None
    media_info: dict[str, Any] | None = None
    pending: deque[tuple[dict[str, Any], bytes]] = field(default_factory=deque)


def _unset_proxy() -> None:
    for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "all_proxy"):
        os.environ.pop(k, None)


def account_login(email: str, password: str, phonetoken: str = "200") -> tuple[str, int]:
    pwd = AES.new(AES_LOGIN, AES.MODE_ECB).encrypt(pad(password.encode(), 16)).hex()
    ts = str(int(time.time()))
    sign = f"password={pwd}&phonetoken={phonetoken}&timestamp={ts}&username={email}hsshop2016"
    data = urllib.parse.urlencode(
        {
            "username": email,
            "password": pwd,
            "phonetoken": phonetoken,
            "timestamp": ts,
            "sign": P.md5_hex(sign),
        }
    ).encode()
    req = urllib.request.Request(
        "https://mapi.av380.net/user/login",
        data=data,
        headers={"User-Agent": "okhttp/3.12.1", "Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as r:
        d = json.loads(r.read().decode())["data"]
    return d["access_token"], int(d["user_id"])


def dispatch_stream_server(device_id: int) -> dict[str, Any]:
    ts = int(time.time())
    base = f"dev_id={device_id}&platform=20001&timestamp={ts}hsdata2022"
    body = {
        "dev_id": device_id,
        "platform": 20001,
        "timestamp": ts,
        "sign": __import__("hashlib").sha1(base.encode()).hexdigest(),
    }
    req = urllib.request.Request(
        "http://sm_disp_uk.av380.net:8001/api/v1/get_stream_server",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "okhttp/3.12.1"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=12) as r:
        return json.loads(r.read().decode())["data"][0]


def mr_post(host: str, port: int, path: str, params: dict) -> dict:
    ts = int(time.time())
    obj = {"mr": {"params": params}, "timestamp": ts}
    body = json.dumps(obj, separators=(",", ":"))
    sig = P.md5_hex(P.md5_hex(body + str(ts)) + "2021Mr")
    req = urllib.request.Request(
        f"http://{host}:{port}{path}",
        data=body.encode(),
        headers={"Content-Type": "application/json", "Signature": sig, "User-Agent": "okhttp/3.12.1"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=12) as r:
        return json.loads(r.read().decode())


def mqtt_http_login(mqsl: str, user_id: int, token: str) -> dict:
    """pver must be 3 (not device pver 5)."""
    client = {"AV": "6.3.2.250422", "SV": "Android13", "BR": "samsung"}
    body_obj = {"UID": user_id, "atoken": token, "pver": 3, "client": client}
    body = json.dumps(body_obj, separators=(",", ":"))
    ts_ms = int(time.time() * 1000)
    sig = P.md5_hex(P.md5_hex(body + "oplatformV1") + str(ts_ms))
    url = f"https://{mqsl}/v1/app/login?signature={sig}&timestamp={ts_ms}"
    req = urllib.request.Request(
        url,
        data=body.encode(),
        headers={"Content-Type": "application/json", "User-Agent": "okhttp/3.12.1"},
        method="POST",
    )
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=20, context=ctx) as r:
        return json.loads(r.read().decode())


def send_iot(
    sock: socket.socket,
    method: int,
    params: dict,
    sid: int,
    skey: bytes | None,
    *,
    secure: int = P.SECURE_AES_CBC,
    req_id: int | None = None,
) -> int:
    rid = req_id or P.random_id()
    sock.sendall(
        P.build_iot_json(
            is_mr=True,
            method_id=method,
            params=params,
            req_id=rid,
            sid=sid,
            secure_type=secure if skey else P.SECURE_NONE,
            skey=skey,
            chn=1,
        )
    )
    return rid


def open_live_session(
    *,
    email: str,
    password: str,
    device_id: int,
    rk: str,
    mqsl: str,
    phonetoken: str = "200",
) -> LiveSession:
    """Full wake → forward → keyex. Phone app must be closed."""
    _unset_proxy()
    token, user_id = account_login(email, password, phonetoken)
    log.info("account login uid=%s", user_id)

    seed = nacl_random(32)
    pub = crypto_scalarmult_base(seed)
    pub_b64 = base64.b64encode(pub).decode()
    mid = int(time.time()) % 100000 + 10

    srv = dispatch_stream_server(device_id)
    chost, cport = srv["ip"], int(srv["tp"]["call_port"])
    create = mr_post(chost, cport, "/v1/app/create", {"access_token": token, "device_id": device_id})
    res = create["mr"]["result"]
    hdl = int(res["channel_handle"])
    ctoken = res["channel_token"]
    trs_ip = res["trs_ip"]
    trs_port = int(res["trs_port"])
    session_uuid = res["uuid"]
    turn_host = res.get("domain") or trs_ip
    log.info("create uuid=%s turn=%s:%s hdl=%s", session_uuid, turn_host, trs_port, hdl)

    mq = mqtt_http_login(mqsl, user_id, token)
    if mq.get("code") != 5600:
        raise RuntimeError(f"mqtt http login failed: {mq}")
    data = mq["data"]
    mqtt_url = data["url"]
    mhost, mport = mqtt_url.replace("mqtts://", "").replace("mqtt://", "").split(":")
    mport = int(mport)

    connected = threading.Event()
    published = threading.Event()

    def on_connect(client, userdata, flags, reason_code, properties):
        log.info("mqtt connect %s", reason_code)
        connected.set()
        client.subscribe(f"UID/UID{user_id}/+/+/call", qos=1)

    def on_publish(client, userdata, mid_p, reason_code, properties):
        published.set()

    client = Client(
        CallbackAPIVersion.VERSION2,
        client_id=str(data.get("cid") or f"UID{user_id}"),
        protocol=MQTTv5,
    )
    client.username_pw_set(data["user"], data["pass"])
    client.tls_set(cert_reqs=ssl.CERT_NONE)
    client.tls_insecure_set(True)
    client.on_connect = on_connect
    client.on_publish = on_publish
    client.connect(mhost, mport, keepalive=30)
    client.loop_start()
    if not connected.wait(15):
        raise TimeoutError("mqtt connect timeout")

    wake_json = {
        "call": 1,
        "mid": mid,
        "ctx": {
            "turn": {"host": turn_host, "port": trs_port, "hdl": hdl},
            "auth": {"uuid": session_uuid, "pubKC": pub_b64},
        },
    }
    payload = P.encrypt_mqtt_payload(
        f"CID{device_id}", f"UID{user_id}", rk, json.dumps(wake_json, separators=(",", ":"))
    )
    props = Properties(PacketTypes.PUBLISH)
    props.ResponseTopic = f"WakeUp/{mid}"
    client.publish(f"CID/CID{device_id}/UID/UID{user_id}/call", payload, qos=1, properties=props)

    s = socket.create_connection((trs_ip, trs_port), timeout=10)
    s.sendall(P.forward_request(device_id, hdl, ctoken))
    resp = P.recv_exact(s, 64, 10)
    cmd, result = struct.unpack_from("<II", resp, 0)
    log.info("forward cmd=%s result=%s", cmd, result)
    if cmd != P.CMD_FORWARD_RESP or result != 1000:
        raise RuntimeError(f"forward failed: cmd={cmd} result={result}")
    published.wait(10)

    params = {"uuid": session_uuid, "cS": base64.b64encode(P.sha256_bytes(pub)).decode()}
    s.sendall(P.build_iot_json(is_mr=True, method_id=P.METHOD_KEY_EX_REQ, params=params, req_id=mid))
    h, body = P.read_frame(s, timeout=20)
    j = P.decode_json_body(body, h["secure"], None)
    peer = P.find_pubkc(j)
    code = ((j or {}).get("result") or {}).get("code") if isinstance(j, dict) else None
    if not peer or code != 1000:
        raise RuntimeError(f"keyex failed: {j}")
    shared = crypto_scalarmult(seed, base64.b64decode(peer))
    sid = int((j.get("data") or {}).get("sid") or 0)
    log.info("keyex ok sid=%s", sid)

    return LiveSession(
        sock=s,
        skey=shared,
        sid=sid,
        mqtt=client,
        user_id=user_id,
        device_id=device_id,
        session_uuid=session_uuid,
    )


def start_live(session: LiveSession, *, quality: int = 1, audio: int = 1) -> dict[str, Any]:
    """ability + LIVE_CTRL preview. Returns ability JSON."""
    send_iot(session.sock, P.METHOD_ABILITY_REQ, {}, session.sid, session.skey)
    h, body = P.read_frame(session.sock, 15)
    ability = P.decode_json_body(body, h["secure"], session.skey)
    session.ability = ability if isinstance(ability, dict) else None
    code = ((ability or {}).get("result") or {}).get("code") if isinstance(ability, dict) else None
    log.info("ability code=%s", code)

    params = P.live_ctrl_preview_params(quality=quality, audio=audio)
    send_iot(session.sock, P.METHOD_LIVE_CTRL_REQ, params, session.sid, session.skey)
    deadline = time.time() + 12
    while time.time() < deadline:
        h, body = P.read_frame(session.sock, max(0.5, deadline - time.time()))
        if h["cmd"] == P.CMD_IOT:
            j = P.decode_json_body(body, h["secure"], session.skey)
            mid = (j or {}).get("method_id") if isinstance(j, dict) else None
            if mid == P.METHOD_LIVE_CTRL_RESP:
                log.info("live_ctrl %s", j)
                return ability if isinstance(ability, dict) else {}
            continue
        if h["cmd"] == P.CMD_NOTIFY:
            j = P.decode_json_body(body, h["secure"], session.skey)
            if isinstance(j, dict) and j.get("method_id") == P.METHOD_LIVE_INFO:
                session.media_info = j.get("params")
                log.info("live_info %s", session.media_info)
            continue
        if h["cmd"] == P.CMD_MEDIA:
            session.pending.append((h, body))
            continue
    raise TimeoutError("LIVE_CTRL response timeout")


def pump_live(
    session: LiveSession,
    *,
    on_video: Callable[[dict[str, Any]], None] | None = None,
    on_audio: Callable[[dict[str, Any]], None] | None = None,
    stop_flag: Callable[[], bool] | None = None,
    echo_interval: float = 3.0,
) -> None:
    """Read TRS frames until stop. Sends P2P echo keepalives."""
    stop = stop_flag or (lambda: False)
    last_echo = 0.0

    def handle(h: dict[str, Any], body: bytes) -> bool:
        """Return False to stop pumping."""
        if h["cmd"] == P.CMD_SHUTDOWN:
            log.warning("device shutdown")
            return False
        if h["cmd"] == P.CMD_MEDIA:
            try:
                frame = P.decrypt_media_frame(body, session.skey)
            except Exception as e:
                log.debug("media decrypt fail: %s", e)
                return True
            if frame["type"] in (P.MEDIA_TYPE_VIDEO_KEY, P.MEDIA_TYPE_VIDEO_P):
                if on_video:
                    on_video(frame)
            elif frame["type"] == P.MEDIA_TYPE_AUDIO:
                if on_audio:
                    on_audio(frame)
            return True
        if h["cmd"] in (P.CMD_IOT, P.CMD_NOTIFY):
            j = P.decode_json_body(body, h["secure"], session.skey)
            mid = (j or {}).get("method_id") if isinstance(j, dict) else None
            if mid == P.METHOD_LIVE_INFO and isinstance(j, dict):
                session.media_info = j.get("params")
                log.info("live_info update %s", session.media_info)
        return True

    while not stop():
        now = time.time()
        if now - last_echo >= echo_interval:
            try:
                send_iot(
                    session.sock,
                    P.METHOD_LIVE_P2P_ECHO,
                    {"flag": 2, "tms1": 0, "decode_tms": 0},
                    session.sid,
                    session.skey,
                )
            except OSError:
                break
            last_echo = now

        if session.pending:
            h, body = session.pending.popleft()
        else:
            try:
                h, body = P.read_frame(session.sock, timeout=5)
            except Exception:
                if stop():
                    break
                continue
        if not handle(h, body):
            break


def close_session(session: LiveSession) -> None:
    try:
        session.sock.close()
    except OSError:
        pass
    try:
        session.mqtt.loop_stop()
        session.mqtt.disconnect()
    except Exception:
        pass
