#!/usr/bin/env python3
"""MQTT/TRS live → RTSP or raw H.264. Phone V380 Pro must be closed.

Env (preferred; do not commit secrets):
  V380_EMAIL V380_PASSWORD V380_DID V380_RK V380_MQSL V380_PHONETOKEN
"""

from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from v380_cloud.mqtt_live import close_session, open_live_session, pump_live, start_live
from v380_cloud.rtsp_server import Frame, RtspServer


def main() -> int:
    p = argparse.ArgumentParser(description="V380 MQTT live → RTSP / H.264")
    p.add_argument("--email", default=os.environ.get("V380_EMAIL", ""))
    p.add_argument("--password", default=os.environ.get("V380_PASSWORD", ""))
    p.add_argument("--id", type=int, default=int(os.environ.get("V380_DID", "0") or 0))
    p.add_argument("--rk", default=os.environ.get("V380_RK", ""))
    p.add_argument("--mqsl", default=os.environ.get("V380_MQSL", ""))
    p.add_argument("--phonetoken", default=os.environ.get("V380_PHONETOKEN", "200"))
    p.add_argument("--output", choices=["rtsp", "video"], default="rtsp")
    p.add_argument("--rtsp-port", type=int, default=8554)
    p.add_argument("--save", default="out_live.h264")
    p.add_argument("--quality", type=int, default=1, help="0/1/2 (native stream quality)")
    p.add_argument("--seconds", type=float, default=0, help="Stop after N seconds (0=until Ctrl-C)")
    p.add_argument("--debug", action="store_true")
    args = p.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
        stream=sys.stderr,
    )
    log = logging.getLogger("v380")

    missing = [n for n, v in [
        ("--email/V380_EMAIL", args.email),
        ("--password/V380_PASSWORD", args.password),
        ("--id/V380_DID", args.id),
        ("--rk/V380_RK", args.rk),
        ("--mqsl/V380_MQSL", args.mqsl),
    ] if not v]
    if missing:
        log.error("Missing: %s", ", ".join(missing))
        return 2

    log.info("Handoff: ensure phone V380 Pro is CLOSED (MQTT UID{uid} is exclusive)")
    stop = threading.Event()

    def _stop(*_a):
        log.info("stopping…")
        stop.set()

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    rtsp = None
    out_f = None
    video_frames = 0
    video_bytes = 0

    if args.output == "rtsp":
        rtsp = RtspServer(port=args.rtsp_port)
        rtsp.start()
        log.info("Open: ffplay -rtsp_transport tcp rtsp://127.0.0.1:%s/live", args.rtsp_port)
    else:
        out_f = open(args.save, "wb")
        log.info("Writing H.264 to %s", args.save)

    session = open_live_session(
        email=args.email,
        password=args.password,
        device_id=args.id,
        rk=args.rk,
        mqsl=args.mqsl,
        phonetoken=args.phonetoken,
    )
    try:
        start_live(session, quality=args.quality)
        # Start duration clock after live is up (login/wake can take several seconds).
        deadline = time.time() + args.seconds if args.seconds > 0 else None

        def on_video(frame: dict) -> None:
            nonlocal video_frames, video_bytes
            payload = frame["payload"]
            video_frames += 1
            video_bytes += len(payload)
            if video_frames == 1 or video_frames % 60 == 0:
                log.info(
                    "video frames=%s bytes=%s type=%s seq=%s",
                    video_frames,
                    video_bytes,
                    frame["type"],
                    frame["seq"],
                )
            if rtsp:
                rtsp.push_video(
                    Frame(
                        is_keyframe=(frame["type"] == 1),
                        timestamp_ms=int(frame["ts_ms"] & 0xFFFFFFFF),
                        payload=payload,
                    )
                )
            if out_f:
                out_f.write(payload)

        def should_stop() -> bool:
            if stop.is_set():
                return True
            if deadline is not None and time.time() >= deadline:
                stop.set()
                return True
            return False

        pump_live(session, on_video=on_video, stop_flag=should_stop)
    finally:
        close_session(session)
        if out_f:
            out_f.close()
        if rtsp:
            rtsp.stop()
        log.info("done video_frames=%s video_bytes=%s", video_frames, video_bytes)
        log.info("MQTT disconnected — phone app can reconnect")
    return 0 if video_frames > 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
