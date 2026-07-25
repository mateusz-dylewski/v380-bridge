#!/usr/bin/env python3
"""Test: account → create TRS → MQTT wake → forward → Curve25519 key exchange."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import ssl
import struct
import threading
import time
import urllib.parse
import urllib.request
import uuid as uuidlib
from typing import Any

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from nacl.bindings import crypto_scalarmult, crypto_scalarmult_base
from nacl.utils import random as nacl_random
from paho.mqtt.client import CallbackAPIVersion, Client, MQTT_ERR_SUCCESS, MQTTv5
from paho.mqtt.packettypes import PacketTypes
from paho.mqtt.properties import Properties

EMAIL = os.environ.get("V380_EMAIL", "")
PASSWORD = os.environ.get("V380_PASSWORD", "")
DID = int(os.environ.get("V380_DID", "0") or 0)
RK = os.environ.get("V380_RK", "")
MQSL = os.environ.get("V380_MQSL", "")
PT = os.environ.get("V380_PHONETOKEN", "200")

AES_LOGIN = b"1234567890123456"
CMD_IOT = 939722776
METHOD_KEY_EX_REQ = 196872
METHOD_KEY_EX_RESP = 196873


def md5_hex(s: str) -> str:
    return hashlib.md5(s.encode()).hexdigest()


def md5_bytes(s: str) -> bytes:
    return hashlib.md5(s.encode()).digest()


def sha1_bytes(data: bytes) -> bytes:
    return hashlib.sha1(data).digest()


def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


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
            "sign": md5_hex(sign),
        }
    ).encode()
    req = urllib.request.Request(
        "https://mapi.av380.net/user/login",
        data=data,
        headers={
            "User-Agent": "okhttp/3.12.1",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as r:
        payload = json.loads(r.read().decode())
    d = payload["data"]
    return d["access_token"], int(d["user_id"])


def dispatch() -> dict[str, Any]:
    ts = int(time.time())
    base = f"dev_id={DID}&platform=20001&timestamp={ts}hsdata2022"
    body = {
        "dev_id": DID,
        "platform": 20001,
        "timestamp": ts,
        "sign": hashlib.sha1(base.encode()).hexdigest(),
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
    sig = md5_hex(md5_hex(body + str(ts)) + "2021Mr")
    req = urllib.request.Request(
        f"http://{host}:{port}{path}",
        data=body.encode(),
        headers={
            "Content-Type": "application/json",
            "Signature": sig,
            "User-Agent": "okhttp/3.12.1",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=12) as r:
        return json.loads(r.read().decode())


def mqtt_http_login(user_id: int, token: str) -> dict:
    # Official MqttHelper.connect hardcodes pver=3 (NOT device pver=5).
    # Client AV/SV/BR come from PhoneBaseInfoCollectUtil → ClientInfo.
    client = {"AV": "6.3.2.250422", "SV": "Android13", "BR": "samsung"}
    # Java JSONObject put order: UID, atoken, pver, client
    body_obj = {
        "UID": user_id,
        "atoken": token,
        "pver": 3,
        "client": client,
    }
    body = json.dumps(body_obj, separators=(",", ":"))
    ts_ms = int(time.time() * 1000)
    sig = md5_hex(md5_hex(body + "oplatformV1") + str(ts_ms))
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


def totp6(key: bytes, unix_s: int, step: int = 30) -> str:
    counter = unix_s // step
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (
        ((digest[offset] & 0x7F) << 24)
        | ((digest[offset + 1] & 0xFF) << 16)
        | ((digest[offset + 2] & 0xFF) << 8)
        | (digest[offset + 3] & 0xFF)
    )
    return f"{code % 1_000_000:06d}"


def message_topic(cid_or_uid: str) -> str:
    if cid_or_uid.startswith("CID"):
        return "D" + cid_or_uid[3:]
    if cid_or_uid.startswith("UID"):
        return "U" + cid_or_uid[3:]
    return "MUL"


def new_message_load(dev_topic: str, user_topic: str, rk: str, plaintext: str) -> bytes:
    """Match MessagePayloadTools.newMessageLoad (propsLen=0)."""
    sub1 = dev_topic[3:]
    sub2 = user_topic[3:]
    topic_key = sha1_bytes((rk + "2025&N+E+W" + sub1 + "&" + sub2).encode())
    totp = totp6(topic_key, int(time.time()))
    totp_i = int(totp)
    aes_key = md5_bytes(rk + message_topic(dev_topic) + message_topic(user_topic) + str(totp_i))
    cipher = AES.new(aes_key, AES.MODE_CBC, iv=aes_key)
    enc = cipher.encrypt(pad(plaintext.encode("utf-8"), 16))
    hdr = bytes([2, 0]) + struct.pack("<I", totp_i) + struct.pack("<H", 0)
    return hdr + enc


def decrypt_device_payload(payload: bytes, topic: str, rk: str) -> str | None:
    if len(payload) < 8 or payload[0] != 2:
        return None
    totp_i = struct.unpack_from("<I", payload, 2)[0]
    props_len = struct.unpack_from("<H", payload, 6)[0]
    cipher_b = payload[8 : len(payload) - props_len] if props_len else payload[8:]
    parts = [p for p in topic.split("/") if p.startswith(("CID", "UID")) and len(p) > 3]
    if len(parts) < 2:
        return None
    t1, t2 = message_topic(parts[0]), message_topic(parts[1])
    aes_key = md5_bytes(rk + t1 + t2 + str(totp_i))
    try:
        from Crypto.Util.Padding import unpad

        pt = unpad(AES.new(aes_key, AES.MODE_CBC, iv=aes_key).decrypt(cipher_b), 16)
        return pt.decode("utf-8")
    except Exception as e:
        print("decrypt fail", e)
        return None


def forward_buf(did: int, hdl: int, token: str) -> bytes:
    buf = bytearray(1500)
    struct.pack_into("<I", buf, 0, 1100)
    struct.pack_into("<I", buf, 4, did)
    struct.pack_into("<I", buf, 8, hdl)
    tb = token.encode()[:36]
    buf[12 : 12 + len(tb)] = tb
    return bytes(buf)


def iot_json_request(is_mr: bool, method_id: int, params: dict, random_id: int) -> bytes:
    header = {
        "id": random_id,
        "method_id": method_id,
        "chn": 1,
        "ts": int(time.time()),
        "params": params,
    }
    raw = json.dumps(header, separators=(",", ":")).encode()
    inner = bytearray(16 + len(raw))
    struct.pack_into("<I", inner, 0, CMD_IOT)
    inner[4] = 1  # version
    inner[5] = 0  # secure
    inner[6] = 0  # sid
    inner[7] = 0  # magic
    struct.pack_into("<I", inner, 12, len(raw))
    inner[16:] = raw
    if not is_mr:
        return bytes(inner)
    out = bytearray(64 + len(inner))
    struct.pack_into("<I", out, 0, 1200)
    struct.pack_into("<I", out, 4, len(inner))
    out[64:] = inner
    return bytes(out)


def parse_iot_header(buf: bytes) -> dict:
    return {
        "cmd": struct.unpack_from("<I", buf, 0)[0],
        "version": buf[4],
        "secure": buf[5],
        "sid": buf[6],
        "magic": buf[7],
        "data_size": struct.unpack_from("<I", buf, 12)[0],
    }


def main() -> None:
    import socket

    missing = [n for n, v in [
        ("V380_EMAIL", EMAIL), ("V380_PASSWORD", PASSWORD),
        ("V380_DID", DID), ("V380_RK", RK), ("V380_MQSL", MQSL),
    ] if not v]
    if missing:
        raise SystemExit(f"Set env: {', '.join(missing)}")

    print("=== login ===")
    token, user_id = account_login()
    print("user_id", user_id)

    # Curve25519 keypair (ED25519Utils is Curve25519; same key for wake pubKC + keyex cS)
    seed = nacl_random(32)
    pub = crypto_scalarmult_base(seed)
    pub_b64 = base64.b64encode(pub).decode()
    # mid = MqttHelper thread id used as WakeUp/{mid} ResponseTopic
    mid = int(time.time()) % 100000 + 10
    print("mid", mid, "pub", pub_b64[:20], "...")

    print("=== dispatch + create (before wake; APK uses create uuid) ===")
    srv = dispatch()
    chost, cport = srv["ip"], int(srv["tp"]["call_port"])
    create = mr_post(chost, cport, "/v1/app/create", {"access_token": token, "device_id": DID})
    res = create["mr"]["result"]
    print("create", res)
    hdl = int(res["channel_handle"])
    ctoken = res["channel_token"]
    trs_ip = res["trs_ip"]
    trs_port = int(res["trs_port"])
    # Official loginForNewPlatformMqDevice uses create's uuid, NOT randomUUID
    session_uuid = res.get("uuid") or str(uuidlib.uuid4())
    # Prefer domain over trs_ip when present (createCallInWakeUp)
    turn_host = res.get("domain") or trs_ip
    print("uuid(from create)", session_uuid, "turn_host", turn_host, "trs", trs_ip, trs_port)

    print("=== mqtt http login (pver=3 hardcoded like app) ===")
    mq = mqtt_http_login(user_id, token)
    print("mqtt login code", mq.get("code"), list((mq.get("data") or {}).keys()))
    if mq.get("code") != 5600:
        print("MQTT login failed", mq)
        return
    data = mq["data"]
    mqtt_url = data["url"]  # mqtts://host:port
    mqtt_user = data["user"]
    mqtt_pass = data["pass"]
    mqtt_cid = data.get("cid") or f"UID{user_id}"
    print("mqtt", mqtt_url, "cid", mqtt_cid)

    hostport = mqtt_url.replace("mqtts://", "").replace("mqtt://", "")
    mhost, mport = hostport.split(":")
    mport = int(mport)

    # MQTT connect + wake
    got = {"pub_ok": False, "msgs": [], "pub_reason": None}
    connected = threading.Event()
    published = threading.Event()

    def on_connect(client, userdata, flags, reason_code, properties):
        print("mqtt connected", reason_code)
        connected.set()
        # MqttHelper.subscribeCall for pver>=5
        client.subscribe(f"UID/UID{user_id}/+/+/call", qos=1)
        client.subscribe(f"WakeUp/{mid}", qos=1)

    def on_message(client, userdata, msg):
        print("mqtt msg", msg.topic, "len", len(msg.payload), msg.payload[:40])
        plain = decrypt_device_payload(msg.payload, msg.topic, RK)
        if plain:
            print("mqtt decrypted", plain[:300])
        got["msgs"].append((msg.topic, msg.payload, plain))

    def on_publish(client, userdata, mid_p, reason_code, properties):
        print("mqtt published", mid_p, reason_code)
        got["pub_ok"] = True
        got["pub_reason"] = reason_code
        published.set()

    client = Client(
        CallbackAPIVersion.VERSION2,
        client_id=str(mqtt_cid),
        protocol=MQTTv5,
    )
    client.username_pw_set(mqtt_user, mqtt_pass)
    client.tls_set(cert_reqs=ssl.CERT_NONE)
    client.tls_insecure_set(True)
    client.on_connect = on_connect
    client.on_message = on_message
    client.on_publish = on_publish
    client.connect(mhost, mport, keepalive=30)
    client.loop_start()
    if not connected.wait(15):
        print("MQTT connect timeout")
        return

    # Match createCallInWakeUp: port/hdl are numbers (JSONObject.put int)
    wake_json = {
        "call": 1,
        "mid": mid,
        "ctx": {
            "turn": {"host": turn_host, "port": trs_port, "hdl": hdl},
            "auth": {"uuid": session_uuid, "pubKC": pub_b64},
        },
    }
    wake_text = json.dumps(wake_json, separators=(",", ":"))
    payload = new_message_load(f"CID{DID}", f"UID{user_id}", RK, wake_text)
    topic = f"CID/CID{DID}/UID/UID{user_id}/call"
    props = Properties(PacketTypes.PUBLISH)
    props.ResponseTopic = f"WakeUp/{mid}"
    print("=== wake publish ===", topic, "payload", len(payload), "plain", wake_text)
    info = client.publish(topic, payload, qos=1, properties=props)

    # Official: start mqExchangePublish THEN connect TRS + forward in parallel,
    # then wait for deliveryComplete CallComplete(0) before keyex.
    print("=== forward (parallel with wake, like APK) ===", turn_host, trs_port)
    s = socket.create_connection((trs_ip, trs_port), timeout=10)
    s.settimeout(20)
    s.sendall(forward_buf(DID, hdl, ctoken))
    resp = s.recv(64)
    cmd, result = struct.unpack_from("<II", resp, 0)
    print("forward", cmd, result)
    if cmd != 1101 or result != 1000:
        print("forward failed")
        s.close()
        client.loop_stop()
        return

    info.wait_for_publish(timeout=10)
    if not published.wait(5):
        print("publish ack timeout")
    print("publish rc", info.rc, "pub_ok", got["pub_ok"], "reason", got["pub_reason"])

    # Low-power 4G may need time after broker ACK before TRS peer appears.
    # Official keyex readBuffer timeout is 18000ms — keep socket open that long.
    print("=== key exchange (create uuid) ===")
    params = {"uuid": session_uuid, "cS": base64.b64encode(sha256_bytes(pub)).decode()}
    rid = mid
    pkt = iot_json_request(True, METHOD_KEY_EX_REQ, params, rid)
    print("send keyex", len(pkt), params)
    s.settimeout(20)
    s.sendall(pkt)

    hdr = b""
    while len(hdr) < 16:
        chunk = s.recv(16 - len(hdr))
        if not chunk:
            break
        hdr += chunk
    print("keyex hdr", hdr.hex(), parse_iot_header(hdr) if len(hdr) == 16 else None)
    if len(hdr) == 16:
        h = parse_iot_header(hdr)
        body = b""
        # Outer MR wrapper cmd 1200: 64-byte header then inner IoT frame
        if h["cmd"] == 1200:
            while len(hdr) < 64:
                chunk = s.recv(64 - len(hdr))
                if not chunk:
                    break
                hdr += chunk
            body_len = struct.unpack_from("<I", hdr, 4)[0]
            wrap = b""
            while len(wrap) < body_len:
                chunk = s.recv(body_len - len(wrap))
                if not chunk:
                    break
                wrap += chunk
            print("unwrapped 1200 len", len(wrap), wrap[:32].hex() if wrap else None)
            if len(wrap) >= 16:
                h = parse_iot_header(wrap[:16])
                print("inner hdr", h)
                body = wrap[16 : 16 + h["data_size"]]
        elif h["data_size"] > 0:
            while len(body) < h["data_size"]:
                chunk = s.recv(h["data_size"] - len(body))
                if not chunk:
                    break
                body += chunk
        if body:
            print("keyex body", body[:500])
            try:
                print("keyex json", body.decode())
            except Exception:
                pass
            try:
                j = json.loads(body.decode())

                def find_pub(o):
                    if isinstance(o, dict):
                        for k, v in o.items():
                            if k.lower() == "pubkc" and isinstance(v, str):
                                return v
                            r = find_pub(v)
                            if r:
                                return r
                    return None

                peer = find_pub(j)
                if peer:
                    peer_raw = base64.b64decode(peer)
                    shared = crypto_scalarmult(seed, peer_raw)
                    print("sid", (j.get("data") or {}).get("sid"))
                    print("SHARED KEY", shared.hex())
                    print("SUCCESS: key exchange matched official live-start path")
                else:
                    print("parsed keys", j.keys() if isinstance(j, dict) else type(j), j.get("data"))
            except Exception as e:
                print("parse body err", e)
        else:
            print("keyex empty body (cmd=%s) — device likely never joined TRS" % h.get("cmd"))

    s.settimeout(3)
    try:
        more = s.recv(4096)
        print("more", len(more), more[:80])
    except Exception as e:
        print("more", e)

    print("mqtt msgs count", len(got["msgs"]))
    s.close()
    client.loop_stop()
    client.disconnect()
    print("done")


if __name__ == "__main__":
    main()
