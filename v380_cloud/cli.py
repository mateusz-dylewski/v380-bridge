"""CLI: V380 Pro cloud/LAN → RTSP / raw H.264 / file."""

from __future__ import annotations

import argparse
import logging
import signal
import sys
import threading

from . import __version__
from .client import Output, Source, V380Client
from .dispatch import get_relay_ip
from .rtsp_server import RtspServer


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="v380-cloud",
        description=(
            "Połącz się z kamerą V380 Pro (cloud relay, LAN, lub MQTT/TRS 4G), "
            "odszyfruj strumień H.264 i wystaw lokalny RTSP."
        ),
    )
    p.add_argument("--id", required=True, type=int, help="Device ID kamery (cloud ID)")
    p.add_argument("--user", "--username", dest="user", default="admin", help="Nazwa użytkownika (domyślnie admin)")
    p.add_argument("--password", default="", help="Hasło kamery (relay/LAN) lub hasło konta (--source mqtt)")
    p.add_argument("--ip", default="", help="IP kamery (wymagane przy --source lan)")
    p.add_argument("--port", type=int, default=8800, help="Port protokołu V380 (domyślnie 8800)")
    p.add_argument(
        "--source",
        choices=["cloud", "lan", "mqtt"],
        default="cloud",
        help="Źródło: cloud relay :8800 | lan | mqtt (4G share/account)",
    )
    p.add_argument("--email", default="", help="Email konta V380 (--source mqtt)")
    p.add_argument("--rk", default="", help="Device rk z listy urządzeń (--source mqtt)")
    p.add_argument("--mqsl", default="", help="Host:port MQTT login (z listy urządzeń), np. YOUR_MQTT_HOST:8443")
    p.add_argument("--phonetoken", default="200", help="phonetoken logowania konta (prefer 200)")
    p.add_argument(
        "--output",
        choices=["rtsp", "video", "audio"],
        default="rtsp",
        help="Tryb wyjścia: rtsp | video (raw .h264) | audio (PCMA)",
    )
    p.add_argument("--rtsp-port", type=int, default=8554, help="Port lokalnego RTSP (domyślnie 8554)")
    p.add_argument("--save", default="", help="Ścieżka pliku dla --output video/audio (domyślnie stdout)")
    p.add_argument("--quality", choices=["hd", "sd"], default="hd", help="Jakość strumienia (relay/LAN)")
    p.add_argument("--debug", action="store_true", help="Szczegółowe logi")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _run_mqtt(args, log) -> int:
    from .mqtt_live import close_session, open_live_session, pump_live, start_live
    from .rtsp_server import Frame

    email = args.email or args.user
    if not email or not args.password or not args.rk or not args.mqsl:
        log.error("mqtt wymaga: --email/--user, --password, --rk, --mqsl, --id")
        return 2

    log.info("Handoff: zamknij aplikację V380 Pro na telefonie (MQTT UID jest exclusive)")
    stop = threading.Event()

    def _stop(*_a):
        log.info("Zatrzymywanie...")
        stop.set()

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    rtsp = None
    out_f = None
    if args.output == "rtsp":
        rtsp = RtspServer(port=args.rtsp_port)
        rtsp.start()
        log.info("Otwórz w VLC/ffplay: rtsp://127.0.0.1:%s/live", args.rtsp_port)
    elif args.output == "video":
        path = args.save or "out_live.h264"
        out_f = open(path, "wb")
        log.info("Zapis H.264 → %s", path)
    else:
        log.error("mqtt: --output audio jeszcze nie (AAC type=4); użyj rtsp/video")
        return 2

    q = 1 if args.quality == "hd" else 2
    session = open_live_session(
        email=email,
        password=args.password,
        device_id=args.id,
        rk=args.rk,
        mqsl=args.mqsl,
        phonetoken=args.phonetoken,
    )
    frames = 0
    try:
        start_live(session, quality=q)

        def on_video(frame: dict) -> None:
            nonlocal frames
            frames += 1
            payload = frame["payload"]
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

        pump_live(session, on_video=on_video, stop_flag=stop.is_set)
    finally:
        close_session(session)
        if out_f:
            out_f.close()
        if rtsp:
            rtsp.stop()
        log.info("MQTT disconnected — telefon może się ponownie połączyć; frames=%s", frames)
    return 0 if frames else 1


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
        stream=sys.stderr,
    )
    log = logging.getLogger("v380")

    if args.source == "mqtt":
        if not args.password:
            log.error("--password wymagane")
            return 2
        return _run_mqtt(args, log)

    if not args.password:
        log.error("--password wymagane")
        return 2

    source = Source.CLOUD if args.source == "cloud" else Source.LAN
    output = Output(args.output)

    host = args.ip
    if source == Source.CLOUD:
        log.info("Resolving cloud relay for device %s ...", args.id)
        host = get_relay_ip(args.id, stream_port=args.port)
        if not host:
            log.error(
                "Nie udało się pobrać IP serwera relay.\n"
                "Sprawdź:\n"
                "  1) czy kamera jest online w aplikacji V380 Pro\n"
                "  2) czy Device ID jest poprawne\n"
                "  3) czy masz dostęp do http://dispa1.av380.net:8001\n"
                "  4) czy firewall nie blokuje wyjścia TCP :8800\n"
                "Możesz też spróbować trybu LAN: --source lan --ip <IP_KAMERY>\n"
                "Dla 4G / konta share: --source mqtt --email … --rk … --mqsl …"
            )
            return 2
        log.info("Using relay %s:%s", host, args.port)
    else:
        if not host:
            log.error("Dla --source lan podaj --ip adres_kamery")
            return 2

    stop = threading.Event()

    def _stop(*_a):
        log.info("Zatrzymywanie...")
        stop.set()

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    rtsp = None
    if output == Output.RTSP:
        rtsp = RtspServer(port=args.rtsp_port)
        rtsp.start()
        log.info("Otwórz w VLC: rtsp://127.0.0.1:%s/live", args.rtsp_port)
        log.info("FFplay: ffplay -rtsp_transport tcp rtsp://127.0.0.1:%s/live", args.rtsp_port)

    client = V380Client(
        host=host,
        port=args.port,
        device_id=args.id,
        username=args.user,
        password=args.password,
        source=source,
        quality_hd=(args.quality == "hd"),
    )

    try:
        client.run(
            output=output,
            rtsp=rtsp,
            video_path=args.save or None,
            stop_flag=stop.is_set,
        )
    finally:
        if rtsp:
            rtsp.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
