"""Minimal interleaved RTSP server (H.264 + PCMA) for local playback."""

from __future__ import annotations

import logging
import re
import socket
import struct
import threading
from base64 import b64encode
from dataclasses import dataclass
from typing import Callable

log = logging.getLogger("v380.rtsp")


@dataclass
class Frame:
    is_keyframe: bool
    timestamp_ms: int
    payload: bytes  # Annex-B H.264 or raw PCMA


def _find_start_codes(data: bytes) -> list[tuple[int, int]]:
    """Return list of (start_code_pos, nal_start_pos)."""
    out: list[tuple[int, int]] = []
    i = 0
    n = len(data)
    while i + 3 < n:
        if data[i] == 0 and data[i + 1] == 0:
            if data[i + 2] == 1:
                out.append((i, i + 3))
                i += 3
                continue
            if data[i + 2] == 0 and i + 3 < n and data[i + 3] == 1:
                out.append((i, i + 4))
                i += 4
                continue
        i += 1
    return out


def iter_nals(data: bytes):
    starts = _find_start_codes(data)
    for idx, (_sc, nal_start) in enumerate(starts):
        nal_end = starts[idx + 1][0] if idx + 1 < len(starts) else len(data)
        if nal_start >= nal_end:
            continue
        yield data[nal_start:nal_end]


class RtspSession:
    def __init__(self, sid: int, conn: socket.socket, server: "RtspServer") -> None:
        self.sid = sid
        self.conn = conn
        self.server = server
        self.ns = conn.makefile("rwb")
        self.playing = False
        self.alive = True
        self.video_ch = 0
        self.audio_ch = 2
        self.video_seq = 0
        self.audio_seq = 0
        self.video_ssrc = 0x12345678 ^ sid
        self.audio_ssrc = 0x87654321 ^ sid
        self._lock = threading.Lock()
        self.on_close: Callable[[], None] | None = None

    def start(self) -> None:
        threading.Thread(target=self._read_loop, name=f"rtsp-{self.sid}", daemon=True).start()

    def close(self) -> None:
        self.alive = False
        self.playing = False
        try:
            self.conn.close()
        except OSError:
            pass
        if self.on_close:
            self.on_close()

    def _read_loop(self) -> None:
        buf = b""
        try:
            while self.alive:
                chunk = self.conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
                while b"\r\n\r\n" in buf:
                    req, buf = buf.split(b"\r\n\r\n", 1)
                    self._handle(req.decode("ascii", errors="ignore") + "\r\n\r\n")
        except OSError:
            pass
        finally:
            self.close()

    def _handle(self, req: str) -> None:
        lines = req.split("\r\n")
        if not lines or not lines[0]:
            return
        parts = lines[0].split(" ")
        method = parts[0]
        url = parts[1] if len(parts) > 1 else ""
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        cseq = headers.get("cseq", "0")
        transport = headers.get("transport", "")

        if method == "OPTIONS":
            self._reply(cseq, "Public: OPTIONS,DESCRIBE,SETUP,PLAY,TEARDOWN")
        elif method == "DESCRIBE":
            sdp = self.server.build_sdp()
            body = sdp.encode("ascii")
            self._send(
                f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n"
                f"Content-Type: application/sdp\r\nContent-Length: {len(body)}\r\n\r\n"
            )
            self._send_raw(body)
        elif method == "SETUP":
            is_audio = "trackID=1" in url
            ch = 2 if is_audio else 0
            m = re.search(r"interleaved=(\d+)-(\d+)", transport)
            if m:
                ch = int(m.group(1))
            if is_audio:
                self.audio_ch = ch
            else:
                self.video_ch = ch
            self._reply(
                cseq,
                f"Transport: RTP/AVP/TCP;unicast;interleaved={ch}-{ch + 1}",
                "Session: 1",
            )
        elif method == "PLAY":
            self._reply(
                cseq,
                "Session: 1",
                f"RTP-Info: url={url}/trackID=0;seq={self.video_seq},"
                f"url={url}/trackID=1;seq={self.audio_seq}",
            )
            self.playing = True
            log.info("RTSP#%s PLAY", self.sid)
        elif method == "TEARDOWN":
            self._reply(cseq, "Session: 1")
            self.close()
        else:
            self._send(f"RTSP/1.0 501 Not Implemented\r\nCSeq: {cseq}\r\n\r\n")

    def _reply(self, cseq: str, *extra: str) -> None:
        msg = f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n" + "".join(h + "\r\n" for h in extra) + "\r\n"
        self._send(msg)

    def _send(self, text: str) -> None:
        self._send_raw(text.encode("ascii"))

    def _send_raw(self, data: bytes) -> None:
        try:
            with self._lock:
                self.conn.sendall(data)
        except OSError:
            self.alive = False

    def push_video(self, frame: Frame) -> None:
        if not self.playing:
            return
        rts = int(frame.timestamp_ms * 90) & 0xFFFFFFFF
        for nal in iter_nals(frame.payload):
            self._send_h264_nal(nal, rts)

    def push_audio(self, frame: Frame) -> None:
        if not self.playing:
            return
        rts = int(frame.timestamp_ms * 8) & 0xFFFFFFFF
        chunk = 160
        payload = frame.payload
        for off in range(0, len(payload), chunk):
            part = payload[off : off + chunk]
            self._send_rtp(self.audio_ch, 8, self.audio_seq, rts, self.audio_ssrc, part, marker=False)
            self.audio_seq = (self.audio_seq + 1) & 0xFFFF
            rts = (rts + len(part)) & 0xFFFFFFFF

    def _send_h264_nal(self, nal: bytes, rts: int) -> None:
        mtu = 1400
        if len(nal) <= mtu:
            self._send_rtp(self.video_ch, 96, self.video_seq, rts, self.video_ssrc, nal, marker=True)
            self.video_seq = (self.video_seq + 1) & 0xFFFF
            return
        nal_hdr = nal[0]
        fu_ind = (nal_hdr & 0xE0) | 28
        offset = 1
        first = True
        while offset < len(nal):
            chunk = min(mtu - 2, len(nal) - offset)
            last = offset + chunk >= len(nal)
            fu_hdr = nal_hdr & 0x1F
            if first:
                fu_hdr |= 0x80
            if last:
                fu_hdr |= 0x40
            frag = bytes([fu_ind, fu_hdr]) + nal[offset : offset + chunk]
            self._send_rtp(self.video_ch, 96, self.video_seq, rts, self.video_ssrc, frag, marker=last)
            self.video_seq = (self.video_seq + 1) & 0xFFFF
            offset += chunk
            first = False

    def _send_rtp(
        self,
        channel: int,
        pt: int,
        seq: int,
        ts: int,
        ssrc: int,
        payload: bytes,
        marker: bool,
    ) -> None:
        rtp = bytearray(12 + len(payload))
        rtp[0] = 0x80
        rtp[1] = (0x80 if marker else 0) | (pt & 0x7F)
        struct.pack_into(">H", rtp, 2, seq & 0xFFFF)
        struct.pack_into(">I", rtp, 4, ts & 0xFFFFFFFF)
        struct.pack_into(">I", rtp, 8, ssrc & 0xFFFFFFFF)
        rtp[12:] = payload
        frame = bytearray(4 + len(rtp))
        frame[0] = 0x24
        frame[1] = channel & 0xFF
        struct.pack_into(">H", frame, 2, len(rtp))
        frame[4:] = rtp
        self._send_raw(frame)


class RtspServer:
    def __init__(self, port: int = 8554) -> None:
        self.port = port
        self._sessions: dict[int, RtspSession] = {}
        self._next_id = 0
        self._lock = threading.Lock()
        self._sps: bytes | None = None
        self._pps: bytes | None = None
        self._listener: socket.socket | None = None
        self._running = False

    def start(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", self.port))
        sock.listen(10)
        self._listener = sock
        self._running = True
        threading.Thread(target=self._accept_loop, name="rtsp-accept", daemon=True).start()
        log.info("RTSP listening on rtsp://127.0.0.1:%s/live", self.port)

    def stop(self) -> None:
        self._running = False
        try:
            if self._listener:
                self._listener.close()
        except OSError:
            pass
        with self._lock:
            sessions = list(self._sessions.values())
        for s in sessions:
            s.close()

    def _accept_loop(self) -> None:
        assert self._listener is not None
        while self._running:
            try:
                conn, _addr = self._listener.accept()
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                with self._lock:
                    self._next_id += 1
                    sid = self._next_id
                session = RtspSession(sid, conn, self)

                def _cleanup(sid=sid):
                    with self._lock:
                        self._sessions.pop(sid, None)

                session.on_close = _cleanup
                with self._lock:
                    self._sessions[sid] = session
                session.start()
            except OSError:
                if self._running:
                    continue
                break

    def push_video(self, frame: Frame) -> None:
        if frame.is_keyframe:
            self._cache_sps_pps(frame.payload)
        with self._lock:
            sessions = list(self._sessions.values())
        for s in sessions:
            s.push_video(frame)

    def push_audio(self, frame: Frame) -> None:
        with self._lock:
            sessions = list(self._sessions.values())
        for s in sessions:
            s.push_audio(frame)

    def _cache_sps_pps(self, data: bytes) -> None:
        if self._sps and self._pps:
            return
        for nal in iter_nals(data):
            if not nal:
                continue
            ntype = nal[0] & 0x1F
            if ntype == 7 and self._sps is None:
                self._sps = nal
            elif ntype == 8 and self._pps is None:
                self._pps = nal

    def build_sdp(self) -> str:
        fmtp = ""
        if self._sps and self._pps:
            sps_b64 = b64encode(self._sps).decode("ascii")
            pps_b64 = b64encode(self._pps).decode("ascii")
            pli = "".join(f"{b:02X}" for b in self._sps[:3]) if len(self._sps) >= 3 else "64001F"
            fmtp = (
                f"a=fmtp:96 packetization-mode=1;"
                f"sprop-parameter-sets={sps_b64},{pps_b64};"
                f"profile-level-id={pli}\r\n"
            )
        return (
            "v=0\r\n"
            "o=- 1 1 IN IP4 0.0.0.0\r\n"
            "s=V380 Live\r\n"
            "t=0 0\r\n"
            "a=recvonly\r\n"
            "m=video 0 RTP/AVP 96\r\n"
            "a=rtpmap:96 H264/90000\r\n"
            f"{fmtp}"
            "a=control:trackID=0\r\n"
            "m=audio 0 RTP/AVP 8\r\n"
            "a=rtpmap:8 PCMA/8000/1\r\n"
            "a=control:trackID=1\r\n"
        )
