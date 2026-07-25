#!/usr/bin/env python3
"""Live probe with native LIVE_CTRL shape from HSLiveDataV3Transmitter.

Native preview request (method 197122):
  params = {"up": {"quality": <0|1|2>, "video": 1, "audio": 1, "IDRreq": 1}}
optional: "vsspec" when vs channel != 0xff
"""

from __future__ import annotations

import json
import os
import struct
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.test_live_stream import open_session, send_iot
from v380_cloud import iot_proto as P

OUT_H264 = Path(__file__).resolve().parents[1] / "out_live.h264"
OUT_RAW = Path(__file__).resolve().parents[1] / "out_live_raw.bin"


def main() -> None:
    for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "all_proxy"):
        os.environ.pop(k, None)

    sock, skey, sid, mqtt = open_session()

    print("=== ability ===")
    send_iot(sock, P.METHOD_ABILITY_REQ, {}, sid, skey)
    h, body = P.read_frame(sock, 12)
    ability = P.decode_json_body(body, h["secure"], skey)
    print(json.dumps(ability, ensure_ascii=False)[:800])

    # Native initial preview LIVE_CTRL
    params = {
        "up": {
            "quality": 1,
            "video": 1,
            "audio": 1,
            "IDRreq": 1,
        }
    }
    print("=== live_ctrl preview", params, "===")
    send_iot(sock, P.METHOD_LIVE_CTRL_REQ, params, sid, skey)

    stop = threading.Event()
    video = bytearray()
    raw_meta = bytearray()

    def keepalive():
        while not stop.wait(3.0):
            try:
                echo = {"flag": 2, "tms1": 0, "decode_tms": 0}
                send_iot(sock, P.METHOD_LIVE_P2P_ECHO, echo, sid, skey)
                print("echo sent")
            except Exception as e:
                print("echo fail", e)
                return

    t = threading.Thread(target=keepalive, daemon=True)
    t.start()

    deadline = time.time() + 30
    while time.time() < deadline:
        try:
            h, body = P.read_frame(sock, timeout=4)
        except Exception as e:
            print("read", type(e).__name__, e)
            continue

        print(
            "frame cmd=%s ver=%s sec=%s sid=%s dsz=%s body=%s"
            % (h["cmd"], h["version"], h["secure"], h["sid"], h["data_size"], len(body))
        )
        raw_meta.extend(struct.pack("<I", h["cmd"]))
        raw_meta.extend(body[: min(64, len(body))])

        if h["cmd"] == P.CMD_IOT:
            j = P.decode_json_body(body, h["secure"], skey)
            mid = (j or {}).get("method_id") if isinstance(j, dict) else None
            print("  iot mid", mid, str(j)[:500])
        elif h["cmd"] == P.CMD_MEDIA:
            print("  MEDIA first48", body[:48].hex())
            payload = body
            if h["secure"] and skey:
                # try JSON-style CBC first (unlikely for media)
                try:
                    payload = P.cipher_json(False, h["secure"], body, skey)
                    print("  decrypted via cipher_json len", len(payload))
                except Exception:
                    # media uses iotc_ms_frame_cipher — try CBC on whole body
                    try:
                        from Crypto.Cipher import AES
                        from Crypto.Util.Padding import unpad

                        key, iv = skey[:16], skey[16:32]
                        payload = unpad(AES.new(key, AES.MODE_CBC, iv=iv).decrypt(body), 16)
                        print("  decrypted CBC raw len", len(payload))
                    except Exception as e2:
                        print("  decrypt fail", e2)
                        payload = body
            if b"\x00\x00\x00\x01" in payload or b"\x00\x00\x01" in payload:
                video.extend(payload)
                print("  H264 startcodes, total", len(video))
            else:
                # keep binary anyway; may have custom header before NAL
                video.extend(payload)
                print("  bin media appended", len(payload), "total", len(video))
                # scan for startcodes after likely header
                for skip in (0, 4, 8, 16, 20, 24, 32, 40, 48, 64):
                    if skip < len(payload) and (
                        payload[skip : skip + 4] == b"\x00\x00\x00\x01"
                        or payload[skip : skip + 3] == b"\x00\x00\x01"
                    ):
                        print("  startcode at offset", skip)
        elif h["cmd"] == P.CMD_NOTIFY:
            j = P.decode_json_body(body, h["secure"], skey)
            print("  notify", str(j)[:400])
        elif h["cmd"] == P.CMD_SHUTDOWN:
            print("  SHUTDOWN")
            break

    stop.set()
    if video:
        OUT_H264.write_bytes(video)
        print("WROTE", OUT_H264, len(video))
    else:
        print("NO VIDEO BYTES")
    OUT_RAW.write_bytes(raw_meta)
    print("raw meta", OUT_RAW, len(raw_meta))
    sock.close()
    mqtt.loop_stop()
    mqtt.disconnect()


if __name__ == "__main__":
    main()
