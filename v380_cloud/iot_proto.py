"""IoT/MR protocol helpers for V380 Pro pver≥5 MQTT+TRS path.

Matches APK Protocol.createCommonJsonRequestBuffer / cipherJsonData /
MessagePayloadTools / AppCallDeviceWakeUp.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import socket
import struct
import time
from typing import Any

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

CMD_IOT = 939722776
CMD_MEDIA = 939722784
CMD_NOTIFY = 939722786
CMD_SHUTDOWN = 199056
CMD_FORWARD_WRAP = 1200
CMD_FORWARD_REQ = 1100
CMD_FORWARD_RESP = 1101

METHOD_KEY_EX_REQ = 196872
METHOD_KEY_EX_RESP = 196873
METHOD_LIVE_P2P_ECHO = 197120
METHOD_LIVE_CTRL_REQ = 197122
METHOD_LIVE_CTRL_RESP = 197123
METHOD_LIVE_INFO = 197124
METHOD_ABILITY_REQ = 197386
METHOD_ABILITY_RESP = 197387

SECURE_NONE = 0
SECURE_AES_ECB = 1
SECURE_AES_CBC = 2

# Media frame header type (byte 1 of decrypted 32-byte header)
MEDIA_TYPE_VIDEO_KEY = 1
MEDIA_TYPE_VIDEO_P = 2
MEDIA_TYPE_AUDIO = 4


def md5_hex(s: str) -> str:
    return hashlib.md5(s.encode()).hexdigest()


def md5_bytes(s: str) -> bytes:
    return hashlib.md5(s.encode()).digest()


def sha1_bytes(data: bytes) -> bytes:
    return hashlib.sha1(data).digest()


def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def random_id() -> int:
    return secrets.randbelow(0x7FFFFFFF) or 1


def totp6(key: bytes, unix_s: int, step: int = 30) -> int:
    counter = unix_s // step
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (
        ((digest[offset] & 0x7F) << 24)
        | ((digest[offset + 1] & 0xFF) << 16)
        | ((digest[offset + 2] & 0xFF) << 8)
        | (digest[offset + 3] & 0xFF)
    )
    return code % 1_000_000


def message_topic(cid_or_uid: str) -> str:
    if cid_or_uid.startswith("CID"):
        return "D" + cid_or_uid[3:]
    if cid_or_uid.startswith("UID"):
        return "U" + cid_or_uid[3:]
    return "MUL"


def encrypt_mqtt_payload(dev_topic: str, user_topic: str, rk: str, plaintext: str) -> bytes:
    """MessagePayloadTools.newMessageLoad (propsLen=0)."""
    sub1 = dev_topic[3:]
    sub2 = user_topic[3:]
    topic_key = sha1_bytes((rk + "2025&N+E+W" + sub1 + "&" + sub2).encode())
    totp_i = totp6(topic_key, int(time.time()))
    aes_key = md5_bytes(rk + message_topic(dev_topic) + message_topic(user_topic) + str(totp_i))
    enc = AES.new(aes_key, AES.MODE_CBC, iv=aes_key).encrypt(pad(plaintext.encode("utf-8"), 16))
    return bytes([2, 0]) + struct.pack("<I", totp_i) + struct.pack("<H", 0) + enc


def cipher_json(encrypt: bool, secure_type: int, data: bytes, skey: bytes) -> bytes:
    """HSMediaLibrary.cipherJsonData: key=skey[:16], iv=skey[16:32]."""
    if len(skey) < 32:
        raise ValueError("skey must be ≥32 bytes")
    key, iv = skey[:16], skey[16:32]
    if secure_type == SECURE_AES_ECB:
        cipher = AES.new(key, AES.MODE_ECB)
        if encrypt:
            return cipher.encrypt(pad(data, 16))
        return unpad(cipher.decrypt(data), 16)
    if secure_type == SECURE_AES_CBC:
        cipher = AES.new(key, AES.MODE_CBC, iv=iv)
        if encrypt:
            return cipher.encrypt(pad(data, 16))
        return unpad(cipher.decrypt(data), 16)
    return data


def build_iot_json(
    *,
    is_mr: bool,
    method_id: int,
    params: dict[str, Any],
    req_id: int,
    sid: int = 0,
    secure_type: int = SECURE_NONE,
    skey: bytes | None = None,
    chn: int = 1,
) -> bytes:
    """Protocol.createCommonJsonRequestBuffer."""
    header = {
        "id": req_id,
        "method_id": method_id,
        "chn": chn,
        "ts": int(time.time()),
        "params": params,
    }
    raw = json.dumps(header, separators=(",", ":")).encode()
    if secure_type in (SECURE_AES_ECB, SECURE_AES_CBC):
        if not skey:
            raise ValueError("skey required for secureType>0")
        body = cipher_json(True, secure_type, raw, skey)
    else:
        body = raw

    inner = bytearray(16 + len(body))
    struct.pack_into("<I", inner, 0, CMD_IOT)
    inner[4] = 1  # version
    inner[5] = secure_type & 0xFF
    inner[6] = sid & 0xFF
    inner[7] = 0  # magic
    struct.pack_into("<I", inner, 12, len(body))
    inner[16:] = body

    if not is_mr:
        return bytes(inner)
    out = bytearray(64 + len(inner))
    struct.pack_into("<I", out, 0, CMD_FORWARD_WRAP)
    struct.pack_into("<I", out, 4, len(inner))
    out[64:] = inner
    return bytes(out)


def forward_request(did: int, hdl: int, token: str) -> bytes:
    buf = bytearray(1500)
    struct.pack_into("<I", buf, 0, CMD_FORWARD_REQ)
    struct.pack_into("<I", buf, 4, did)
    struct.pack_into("<I", buf, 8, hdl)
    tb = token.encode()[:36]
    buf[12 : 12 + len(tb)] = tb
    return bytes(buf)


def parse_header(buf: bytes) -> dict[str, Any]:
    return {
        "cmd": struct.unpack_from("<I", buf, 0)[0],
        "version": buf[4],
        "secure": buf[5],
        "sid": buf[6],
        "magic": buf[7],
        "data_size": struct.unpack_from("<I", buf, 12)[0],
    }


def recv_exact(sock: socket.socket, n: int, timeout: float = 20.0) -> bytes:
    sock.settimeout(timeout)
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return bytes(buf)


def read_frame(sock: socket.socket, timeout: float = 20.0) -> tuple[dict[str, Any], bytes]:
    """Read one IoT/media frame (handles optional 1200 wrap)."""
    hdr = recv_exact(sock, 16, timeout)
    if len(hdr) < 16:
        raise TimeoutError("short header")
    h = parse_header(hdr)
    if h["cmd"] == CMD_FORWARD_WRAP:
        wrap_len = struct.unpack_from("<I", hdr, 4)[0]
        # 64-byte wrap header total
        rest = recv_exact(sock, 48, timeout)
        if len(rest) < 48:
            raise TimeoutError("short wrap header")
        payload = recv_exact(sock, wrap_len, timeout)
        if len(payload) >= 16:
            return parse_header(payload[:16]), payload[16:]
        return h, payload

    body = b""
    if h["data_size"] > 0:
        body = recv_exact(sock, h["data_size"], timeout)
    return h, body


def decode_json_body(body: bytes, secure: int, skey: bytes | None) -> Any:
    if not body:
        return None
    raw = body
    if secure in (SECURE_AES_ECB, SECURE_AES_CBC) and skey:
        try:
            raw = cipher_json(False, secure, body, skey)
        except Exception:
            # fall through to try plain
            pass
    try:
        return json.loads(raw.decode("utf-8", errors="replace"))
    except Exception:
        return {"_raw": raw[:200].hex(), "_len": len(raw)}


def find_pubkc(obj: Any) -> str | None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k.lower() == "pubkc" and isinstance(v, str):
                return v
            found = find_pubkc(v)
            if found:
                return found
    return None


def decrypt_media_frame(body: bytes, skey: bytes) -> dict[str, Any]:
    """Decrypt CMD_MEDIA body (secureType=2).

    Layout (iotc_ms_frame_cipher):
      1) AES-CBC decrypt 32-byte header (iv=skey[16:32], key=skey[:16])
      2) optional plaintext `offset`
      3) AES-CBC (continued IV) decrypt `blockalign` bytes
      4) if skip==0xFFFFFFFF: remainder is plaintext
         else: copy `skip` plaintext bytes, repeat from (3)
    """
    if len(skey) < 32:
        raise ValueError("skey must be ≥32 bytes")
    if len(body) < 32:
        raise ValueError("media body too short")
    key, iv = skey[:16], skey[16:32]
    cipher = AES.new(key, AES.MODE_CBC, iv=iv)
    hdr = cipher.decrypt(body[:32])
    length = struct.unpack_from("<I", hdr, 6)[0]
    offset = struct.unpack_from("<I", hdr, 18)[0]
    blockalign = struct.unpack_from("<I", hdr, 22)[0]
    skip_raw = struct.unpack_from("<I", hdr, 26)[0]
    data = body[32:]
    out = bytearray()
    pos = 0
    if offset:
        out += data[pos : pos + offset]
        pos += offset

    def decrypt_ba() -> bool:
        nonlocal pos
        if blockalign <= 0 or pos + blockalign > len(data):
            return False
        if blockalign % 16 != 0:
            # fall back: decrypt aligned prefix
            n = blockalign - (blockalign % 16)
            if n <= 0:
                return False
            out.extend(cipher.decrypt(data[pos : pos + n]))
            pos += n
            return True
        out.extend(cipher.decrypt(data[pos : pos + blockalign]))
        pos += blockalign
        return True

    if skip_raw == 0xFFFFFFFF:
        # One encrypted region of blockalign, rest plaintext (common for live video).
        decrypt_ba()
        if pos < len(data):
            out += data[pos:]
    else:
        while decrypt_ba():
            if skip_raw > 0:
                n = min(skip_raw, len(data) - pos)
                out += data[pos : pos + n]
                pos += n
                if n < skip_raw:
                    break
        if pos < len(data):
            out += data[pos:]

    payload = bytes(out)
    if length and length <= len(payload):
        payload = payload[:length]
    return {
        "quality": hdr[0],
        "type": hdr[1],
        "seq": struct.unpack_from("<I", hdr, 2)[0],
        "len": length,
        "ts_ms": struct.unpack_from("<Q", hdr, 10)[0],
        "offset": offset,
        "blockalign": blockalign,
        "skip": 0 if skip_raw == 0xFFFFFFFF else skip_raw,
        "stream": hdr[30],
        "payload": payload,
        "header": hdr,
    }


def live_ctrl_preview_params(*, quality: int = 1, video: int = 1, audio: int = 1, idr: int = 1) -> dict[str, Any]:
    """Native HSLiveDataV3Transmitter initial LIVE_CTRL (method 197122)."""
    return {"up": {"quality": quality, "video": video, "audio": audio, "IDRreq": idr}}
