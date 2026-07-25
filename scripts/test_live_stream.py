#!/usr/bin/env python3
"""Probe ability + LIVE_CTRL after successful MQTT wake/keyex. Phone app must be closed."""

from __future__ import annotations

import base64
import json
import os
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

# Allow running as scripts/… without install
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from nacl.bindings import crypto_scalarmult, crypto_scalarmult_base
from nacl.utils import random as nacl_random
from paho.mqtt.client import CallbackAPIVersion, Client, MQTTv5
from paho.mqtt.packettypes import PacketTypes
from paho.mqtt.properties import Properties

from v380_cloud import iot_proto as P

EMAIL = os.environ.get("V380_EMAIL", "")
PASSWORD = os.environ.get("V380_PASSWORD", "")
DID = int(os.environ.get("V380_DID", "0") or 0)
RK = os.environ.get("V380_RK", "")
MQSL = os.environ.get("V380_MQSL", "")
PT = os.environ.get("V380_PHONETOKEN", "200")
AES_LOGIN = b"1234567890123456"
OUT_H264 = Path(__file__).resolve().parents[1] / "out_live.h264"


def _require_creds() -> None:
    missing = [n for n, v in [
        ("V380_EMAIL", EMAIL), ("V380_PASSWORD", PASSWORD),
        ("V380_DID", DID), ("V380_RK", RK), ("V380_MQSL", MQSL),
    ] if not v]
    if missing:
        raise SystemExit(f"Set env: {', '.join(missing)}")


def account_login() -> tuple[str, int]:
    pwd = AES.new(AES_LOGIN, AES.MODE_ECB).encrypt(pad(PASSWORD.encode(), 16)).hex()
    ts = str(int(time.time()))
    sign = f"password={pwd}&phonetoken={PT}&timestamp={ts}&username={EMAIL}hsshop2016"
    data = urllib.parse.urlencode(
        {
            "username": EMAIL,
            "password": pwd,
            "phonetoken": PT,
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


def dispatch() -> dict[str, Any]:
    ts = int(time.time())
    base = f"dev_id={DID}&platform=20001&timestamp={ts}hsdata2022"
    body = {
        "dev_id": DID,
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


def mqtt_http_login(user_id: int, token: str) -> dict:
    client = {"AV": "6.3.2.250422", "SV": "Android13", "BR": "samsung"}
    body_obj = {"UID": user_id, "atoken": token, "pver": 3, "client": client}
    body = json.dumps(body_obj, separators=(",", ":"))
    ts_ms = int(time.time() * 1000)
    sig = P.md5_hex(P.md5_hex(body + "oplatformV1") + str(ts_ms))
    url = f"https://{MQSL}/v1/app/login?signature={sig}&timestamp={ts_ms}"
    req = urllib.request.Request(
        url,
        data=body.encode(),
        headers={"Content-Type": "application/json", "User-Agent": "okhttp/3.12.1"},
        method="POST",
    )
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=20, context=ctx) as r:
        return json.loads(r.read().decode())


def open_session() -> tuple[socket.socket, bytes, int, Any]:
    """Login → create → MQTT wake → forward → keyex. Returns (sock, skey, sid, mqtt_client)."""
    _require_creds()
    token, user_id = account_login()
    print("login uid", user_id)

    seed = nacl_random(32)
    pub = crypto_scalarmult_base(seed)
    pub_b64 = base64.b64encode(pub).decode()
    mid = int(time.time()) % 100000 + 10

    srv = dispatch()
    chost, cport = srv["ip"], int(srv["tp"]["call_port"])
    create = mr_post(chost, cport, "/v1/app/create", {"access_token": token, "device_id": DID})
    res = create["mr"]["result"]
    hdl = int(res["channel_handle"])
    ctoken = res["channel_token"]
    trs_ip = res["trs_ip"]
    trs_port = int(res["trs_port"])
    session_uuid = res["uuid"]
    turn_host = res.get("domain") or trs_ip
    print("create", session_uuid, turn_host, trs_port, hdl)

    mq = mqtt_http_login(user_id, token)
    assert mq.get("code") == 5600, mq
    data = mq["data"]
    mqtt_url = data["url"]
    mhost, mport = mqtt_url.replace("mqtts://", "").replace("mqtt://", "").split(":")
    mport = int(mport)

    connected = threading.Event()
    published = threading.Event()

    def on_connect(client, userdata, flags, reason_code, properties):
        print("mqtt", reason_code)
        connected.set()
        client.subscribe(f"UID/UID{user_id}/+/+/call", qos=1)

    def on_publish(client, userdata, mid_p, reason_code, properties):
        published.set()

    client = Client(CallbackAPIVersion.VERSION2, client_id=str(data.get("cid") or f"UID{user_id}"), protocol=MQTTv5)
    client.username_pw_set(data["user"], data["pass"])
    client.tls_set(cert_reqs=ssl.CERT_NONE)
    client.tls_insecure_set(True)
    client.on_connect = on_connect
    client.on_publish = on_publish
    client.connect(mhost, mport, keepalive=30)
    client.loop_start()
    assert connected.wait(15), "mqtt connect timeout"

    wake_json = {
        "call": 1,
        "mid": mid,
        "ctx": {
            "turn": {"host": turn_host, "port": trs_port, "hdl": hdl},
            "auth": {"uuid": session_uuid, "pubKC": pub_b64},
        },
    }
    wake_text = json.dumps(wake_json, separators=(",", ":"))
    payload = P.encrypt_mqtt_payload(f"CID{DID}", f"UID{user_id}", RK, wake_text)
    props = Properties(PacketTypes.PUBLISH)
    props.ResponseTopic = f"WakeUp/{mid}"
    client.publish(f"CID/CID{DID}/UID/UID{user_id}/call", payload, qos=1, properties=props)

    s = socket.create_connection((trs_ip, trs_port), timeout=10)
    s.sendall(P.forward_request(DID, hdl, ctoken))
    resp = P.recv_exact(s, 64, 10)
    cmd, result = struct.unpack_from("<II", resp, 0)
    print("forward", cmd, result)
    assert cmd == P.CMD_FORWARD_RESP and result == 1000

    published.wait(10)

    params = {"uuid": session_uuid, "cS": base64.b64encode(P.sha256_bytes(pub)).decode()}
    rid = mid
    s.sendall(P.build_iot_json(is_mr=True, method_id=P.METHOD_KEY_EX_REQ, params=params, req_id=rid))
    h, body = P.read_frame(s, timeout=20)
    print("keyex hdr", h)
    j = P.decode_json_body(body, h["secure"], None)
    print("keyex json", j)
    peer = P.find_pubkc(j)
    assert peer and isinstance(j, dict) and (j.get("result") or {}).get("code") == 1000
    shared = crypto_scalarmult(seed, base64.b64decode(peer))
    sid = int((j.get("data") or {}).get("sid") or 0)
    print("SHARED ok sid", sid, "key", shared.hex()[:32], "...")
    return s, shared, sid, client


def send_iot(sock: socket.socket, method: int, params: dict, sid: int, skey: bytes, req_id: int | None = None) -> int:
    rid = req_id or P.random_id()
    pkt = P.build_iot_json(
        is_mr=True,
        method_id=method,
        params=params,
        req_id=rid,
        sid=sid,
        secure_type=P.SECURE_AES_CBC,
        skey=skey,
    )
    sock.sendall(pkt)
    return rid


def main() -> None:
    unset_proxy = ["http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "all_proxy"]
    for k in unset_proxy:
        os.environ.pop(k, None)

    sock, skey, sid, mqtt = open_session()
    print("=== ability ===")
    try:
        send_iot(sock, P.METHOD_ABILITY_REQ, {}, sid, skey)
        h, body = P.read_frame(sock, timeout=12)
        j = P.decode_json_body(body, h["secure"], skey)
        print("ability hdr", h)
        print("ability", json.dumps(j, ensure_ascii=False)[:800] if j else None)
    except Exception as e:
        print("ability fail", e)

    candidates = [
        {},
        {"code": 0},
        {"code": 1},
        {"code": 1, "audio": 1},
        {"code": 0, "audio": 1},
        {"opt": 1},
        {"act": 1},
        {"stream": 0},
        {"stream": 1, "audio": 1},
        {"vs": 0, "audio": 1},
        {"vs": 1, "audio": 1},
        {"quality": 1, "audio": 1},
    ]

    video_bytes = bytearray()
    got_live = False

    for params in candidates:
        print(f"=== live_ctrl {params} ===")
        try:
            send_iot(sock, P.METHOD_LIVE_CTRL_REQ, params, sid, skey)
        except Exception as e:
            print("send fail", e)
            continue

        deadline = time.time() + 8
        while time.time() < deadline:
            try:
                h, body = P.read_frame(sock, timeout=max(0.5, deadline - time.time()))
            except Exception as e:
                print("  read", type(e).__name__, e)
                break
            print("  frame cmd", h["cmd"], "secure", h["secure"], "sid", h["sid"], "size", h["data_size"], "body", len(body))
            if h["cmd"] == P.CMD_SHUTDOWN:
                print("  SHUTDOWN")
                break
            if h["cmd"] == P.CMD_IOT:
                j = P.decode_json_body(body, h["secure"], skey)
                mid = (j or {}).get("method_id") if isinstance(j, dict) else None
                print("  iot method", mid, "keys", list(j.keys()) if isinstance(j, dict) else j)
                if mid == P.METHOD_LIVE_CTRL_RESP:
                    code = ((j.get("result") or {}) if isinstance(j, dict) else {}).get("code")
                    print("  LIVE_CTRL_RESP code", code, j)
                    if code == 1000:
                        got_live = True
                        # drain media for a bit with this working params
                        drain_until = time.time() + 15
                        while time.time() < drain_until:
                            try:
                                h2, b2 = P.read_frame(sock, timeout=3)
                            except Exception:
                                break
                            print("  media cmd", h2["cmd"], "size", h2["data_size"], "body", len(b2))
                            if h2["cmd"] in (P.CMD_MEDIA, P.CMD_IOT, P.CMD_NOTIFY):
                                # Try extract annex-B
                                raw = b2
                                if h2["secure"] and skey:
                                    try:
                                        raw = P.cipher_json(False, h2["secure"], b2, skey)
                                    except Exception:
                                        raw = b2
                                if b"\x00\x00\x00\x01" in raw or b"\x00\x00\x01" in raw:
                                    video_bytes.extend(raw)
                                    print("  H264 startcodes found, total", len(video_bytes))
                                elif isinstance(P.decode_json_body(b2, h2["secure"], skey), dict):
                                    jj = P.decode_json_body(b2, h2["secure"], skey)
                                    print("  json", str(jj)[:300])
                                else:
                                    # binary media — save as-is
                                    video_bytes.extend(b2)
                                    print("  bin appended", len(b2), "total", len(video_bytes))
                        break
                if mid == P.METHOD_LIVE_INFO:
                    print("  LIVE_INFO", str(j)[:400])
                    got_live = True
            elif h["cmd"] == P.CMD_MEDIA:
                got_live = True
                video_bytes.extend(body)
                print("  CMD_MEDIA bytes", len(body), "total", len(video_bytes))
        if got_live and len(video_bytes) > 0:
            break

    if video_bytes:
        OUT_H264.write_bytes(video_bytes)
        print("WROTE", OUT_H264, "bytes", len(video_bytes))
    else:
        print("NO VIDEO BYTES yet; got_live=", got_live)

    try:
        sock.close()
    except Exception:
        pass
    mqtt.loop_stop()
    mqtt.disconnect()
    print("done")


if __name__ == "__main__":
    main()
