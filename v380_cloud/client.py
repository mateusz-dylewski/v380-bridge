"""V380 Pro TCP protocol client (LAN + cloud relay).

Protocol reverse-engineered from:
  - PyanSofyan/V380Decoder (C#)
  - prsyahmi/v380 (C++)
  - dunderhay/CCTV-v380-pro (research notes)
"""

from __future__ import annotations

import logging
import socket
import struct
import time
from dataclasses import dataclass
from enum import Enum
from typing import BinaryIO, Callable

from . import crypto
from .rtsp_server import Frame, RtspServer

log = logging.getLogger("v380.client")


class Source(str, Enum):
    LAN = "lan"
    CLOUD = "cloud"


class Output(str, Enum):
    RTSP = "rtsp"
    VIDEO = "video"  # raw Annex-B H.264 to file/stdout
    AUDIO = "audio"  # raw PCMA to file/stdout


@dataclass
class AuthResult:
    ticket: int
    session_id: int
    device_version: int


def _u32(buf: bytes | bytearray, off: int) -> int:
    return struct.unpack_from("<I", buf, off)[0]


def _u16(buf: bytes | bytearray, off: int) -> int:
    return struct.unpack_from("<H", buf, off)[0]


def _u64(buf: bytes | bytearray, off: int) -> int:
    return struct.unpack_from("<Q", buf, off)[0]


def _put_u32(buf: bytearray, off: int, value: int) -> None:
    struct.pack_into("<I", buf, off, value & 0xFFFFFFFF)


def _put_u16(buf: bytearray, off: int, value: int) -> None:
    struct.pack_into("<H", buf, off, value & 0xFFFF)


class V380Client:
    def __init__(
        self,
        host: str,
        port: int,
        device_id: int,
        username: str,
        password: str,
        source: Source = Source.CLOUD,
        quality_hd: bool = True,
    ) -> None:
        self.host = host
        self.port = port
        self.device_id = int(device_id)
        self.username = username
        self.password = password
        self.source = source
        self.quality_hd = quality_hd

        self.auth_ticket = 0
        self.session_id = 0
        self.device_version = 0
        self.communication_version = 0
        self.aes_key = b"\x00" * 16
        self.frame_width = 1280
        self.frame_height = 720
        self._need_reconnect = False

    # ── sockets ────────────────────────────────────────────────────
    def _connect(self, timeout: float = 5.0) -> socket.socket:
        sock = socket.create_connection((self.host, self.port), timeout=timeout)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 0x8000)
        return sock

    def _recv_exact(self, sock: socket.socket, n: int, timeout: float = 8.0) -> bytes | None:
        sock.settimeout(timeout)
        buf = bytearray()
        deadline = time.time() + timeout
        while len(buf) < n:
            if time.time() > deadline:
                self._need_reconnect = True
                return None
            try:
                chunk = sock.recv(n - len(buf))
            except socket.timeout:
                self._need_reconnect = True
                return None
            if not chunk:
                self._need_reconnect = True
                return None
            buf.extend(chunk)
        return bytes(buf)

    def _recv_some(self, sock: socket.socket, max_len: int, timeout: float = 5.0) -> bytes | None:
        sock.settimeout(timeout)
        buf = bytearray()
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                chunk = sock.recv(max_len - len(buf))
            except socket.timeout:
                if buf:
                    break
                continue
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) >= 16:
                break
        return bytes(buf) if buf else None

    # ── auth (cmd 1167 / 1168) ─────────────────────────────────────
    def _build_auth_cmd(self, unknown1: int) -> bytes:
        """Build command 1167.

        unknown1 values from RE:
          120  = LAN (LoginFromServerEX)
          1002 = cloud MR relay (LoginFromMRServerEX) — older clients
          1022 = cloud variant used by V380Decoder
        """
        enc_pw = crypto.encrypt_password(self.password)
        user_b = self.username.encode("ascii")[:32]
        cmd = bytearray(520)
        _put_u32(cmd, 0, 1167)
        _put_u32(cmd, 4, unknown1)
        cmd[8] = 31
        _put_u32(cmd, 9, 1)
        _put_u32(cmd, 13, self.device_id)

        if self.source == Source.LAN:
            cmd[49 : 49 + len(user_b)] = user_b
            cmd[81 : 81 + len(enc_pw)] = enc_pw
        else:
            host_b = f"{self.device_id}.nvdvr.net".encode("ascii")[:50]
            cmd[17 : 17 + len(host_b)] = host_b
            _put_u32(cmd, 67, self.port)
            cmd[71 : 71 + len(user_b)] = user_b
            cmd[103 : 103 + len(enc_pw)] = enc_pw
        return bytes(cmd)

    def _auth_once(self, unknown1: int) -> AuthResult | None | str:
        """Returns AuthResult, None (network/protocol error), or 'fatal' for bad credentials."""
        cmd = self._build_auth_cmd(unknown1)
        sock = self._connect()
        try:
            sock.sendall(cmd)
            resp = self._recv_some(sock, 256)
        finally:
            sock.close()

        if not resp or len(resp) < 22:
            log.error("AUTH: empty/short response (unknown1=%s)", unknown1)
            return None

        if _u32(resp, 0) != 1168:
            log.error("AUTH: unexpected cmd %s", _u32(resp, 0))
            return None

        login_result = _u32(resp, 4)
        if login_result != 1001:
            messages = {
                1002: "device offline / not on this relay (or wrong cloud mode)",
                1011: "invalid username",
                1012: "invalid password",
                1018: "invalid device id",
            }
            msg = messages.get(login_result, "unknown")
            log.warning("AUTH: login failed (%s): %s [unknown1=%s]", login_result, msg, unknown1)
            # Hard credential / ID errors — do not retry other modes
            if login_result in (1011, 1012, 1018):
                return "fatal"
            return None

        version = resp[12]
        ticket = _u32(resp, 13)
        session = _u32(resp, 17)
        self.device_version = version
        self.auth_ticket = ticket
        self.session_id = session
        log.info(
            "AUTH OK ticket=%s deviceVersion=%s session=%s unknown1=%s",
            ticket,
            version,
            session,
            unknown1,
        )
        return AuthResult(ticket=ticket, session_id=session, device_version=version)

    def authenticate(self) -> AuthResult | None:
        if self.source == Source.LAN:
            modes = [120]
        else:
            # Try V380Decoder mode first, then classic MR server mode
            modes = [1022, 1002]

        for unknown1 in modes:
            result = self._auth_once(unknown1)
            if isinstance(result, AuthResult):
                return result
            if result == "fatal":
                return None
        return None

    # ── stream login (cmd 301 / 401) ───────────────────────────────
    def stream_login(self, sock: socket.socket) -> bool:
        cmd = bytearray(256)
        _put_u32(cmd, 0, 301)
        if self.source == Source.LAN:
            _put_u32(cmd, 4, self.device_id)
            _put_u32(cmd, 8, 0)
            _put_u16(cmd, 12, 20)
            _put_u32(cmd, 14, self.auth_ticket)
            _put_u32(cmd, 22, 4097)  # audio on
            _put_u32(cmd, 26, 1 if self.quality_hd else 0)
        else:
            _put_u32(cmd, 4, 1022)
            host_b = f"{self.device_id}.nvdvr.net".encode("ascii")[:50]
            cmd[8 : 8 + len(host_b)] = host_b
            _put_u32(cmd, 58, self.port)
            _put_u32(cmd, 62, self.device_id)
            _put_u32(cmd, 66, self.auth_ticket)
            _put_u32(cmd, 70, self.session_id)
            _put_u32(cmd, 74, 1 if self.quality_hd else 0)
            cmd[78] = 20
            _put_u32(cmd, 79, 1)

        sock.sendall(cmd)
        # Relays often return less than 412 bytes; wait until we have ≥16 bytes.
        resp = self._recv_some(sock, 412, timeout=8.0)
        if not resp or len(resp) < 8:
            log.error("STREAM login: no response")
            return False
        if _u32(resp, 0) != 401:
            log.error("STREAM login: unexpected cmd %s (len=%s)", _u32(resp, 0), len(resp))
            return False
        result = struct.unpack_from("<i", resp, 4)[0]
        if result in (-11, -12):
            log.error("STREAM login failed result=%s (camera offline / busy?)", result)
            return False

        if len(resp) >= 25:
            # LAN replies usually carry resolution; cloud may omit some fields.
            self.communication_version = _u16(resp, 8)
            w, h = _u32(resp, 10), _u32(resp, 14)
            if 16 <= w <= 7680 and 16 <= h <= 4320:
                self.frame_width = w
                self.frame_height = h
                log.info("STREAM resolution %sx%s commVersion=%s", w, h, self.communication_version)

        if self.device_version > 30:
            self.aes_key = crypto.media_key_from_ticket(self.auth_ticket)
            log.debug("AES key=%s", self.aes_key.hex())

        log.info("STREAM login OK")
        return True

    def start_stream(self, sock: socket.socket) -> bool:
        cmd = bytearray(256)
        _put_u32(cmd, 0, 303)
        _put_u16(cmd, 4, 0x3001)
        sock.sendall(cmd)
        log.info("STREAM start sent (cmd 303)")
        return True

    # ── receive loop ───────────────────────────────────────────────
    def receive_frames(
        self,
        sock: socket.socket,
        *,
        on_video: Callable[[Frame], None] | None = None,
        on_audio: Callable[[Frame], None] | None = None,
        video_out: BinaryIO | None = None,
        audio_out: BinaryIO | None = None,
        stop_flag: Callable[[], bool] | None = None,
    ) -> None:
        need_decrypt = self.device_version > 30
        video_frags: bytearray = bytearray()
        audio_frags: bytearray = bytearray()
        video_total = 0
        audio_total = 0

        log.info(
            "RECV mode decrypt=%s commVersion=%s",
            need_decrypt,
            self.communication_version,
        )

        while True:
            if stop_flag and stop_flag():
                break
            if self._need_reconnect:
                log.warning("STREAM lost — reconnecting")
                try:
                    sock.close()
                except OSError:
                    pass
                sock = self._connect()
                if not self.stream_login(sock) or not self.start_stream(sock):
                    time.sleep(2)
                    continue
                self._need_reconnect = False

            header = self._recv_exact(sock, 12, timeout=10.0)
            if header is None:
                continue
            if header[0] != 0x7F:
                continue

            ftype = header[1]
            total = _u16(header, 3)
            cur = _u16(header, 5)
            pay_len = _u16(header, 7)
            if pay_len == 0 or pay_len > 20000 or total == 0 or cur >= total:
                continue

            payload = self._recv_exact(sock, pay_len, timeout=5.0)
            if payload is None:
                continue

            # Video I/P
            if ftype in (0x00, 0x01):
                if cur == 0:
                    video_frags = bytearray()
                    video_total = total
                if total != video_total:
                    video_frags = bytearray()
                    video_total = total
                video_frags.extend(payload)
                if cur != total - 1:
                    continue
                if len(video_frags) < 16:
                    video_frags.clear()
                    continue

                full = video_frags
                video_frags = bytearray()
                ts = _u64(full, 8)
                media = bytearray(full[16:])
                if need_decrypt:
                    if self.communication_version == 21:
                        crypto.decrypt_media_pre2k(media, self.aes_key, 1)
                    else:
                        crypto.decrypt_video_frame(media, self.aes_key)

                if len(media) < 4 or media[0:4] != b"\x00\x00\x00\x01":
                    log.warning("VIDEO bad start code len=%s", len(media))
                    continue

                frame = Frame(is_keyframe=(ftype == 0x00), timestamp_ms=ts, payload=bytes(media))
                if video_out is not None:
                    video_out.write(frame.payload)
                    video_out.flush()
                if on_video:
                    on_video(frame)

            # Audio PCMA
            elif ftype == 0x1A:
                if cur == 0:
                    audio_frags = bytearray()
                    audio_total = total
                if total != audio_total:
                    audio_frags = bytearray()
                    audio_total = total
                audio_frags.extend(payload)
                if cur != total - 1:
                    continue
                if len(audio_frags) < 16:
                    audio_frags.clear()
                    continue

                full = audio_frags
                audio_frags = bytearray()
                ts = _u64(full, 8)
                media = bytearray(full[16:])
                if need_decrypt:
                    if self.communication_version == 21:
                        crypto.decrypt_media_pre2k(media, self.aes_key, 1)
                    else:
                        crypto.decrypt_audio_frame(media, self.aes_key)

                frame = Frame(is_keyframe=False, timestamp_ms=ts, payload=bytes(media))
                if audio_out is not None:
                    audio_out.write(frame.payload)
                    audio_out.flush()
                if on_audio:
                    on_audio(frame)

            elif ftype == 0x5B:
                continue
            else:
                log.debug("unknown frame type=0x%02X len=%s", ftype, pay_len)

    def run(
        self,
        *,
        output: Output = Output.RTSP,
        rtsp: RtspServer | None = None,
        video_path: str | None = None,
        stop_flag: Callable[[], bool] | None = None,
    ) -> None:
        while True:
            if stop_flag and stop_flag():
                return
            try:
                if self.authenticate() is None:
                    return  # hard auth error (bad credentials)

                sock = self._connect()
                try:
                    if not self.stream_login(sock):
                        sock.close()
                        time.sleep(2)
                        continue
                    if not self.start_stream(sock):
                        sock.close()
                        time.sleep(2)
                        continue

                    video_out = None
                    audio_out = None
                    on_video = None
                    on_audio = None

                    if output == Output.RTSP:
                        assert rtsp is not None
                        on_video = rtsp.push_video
                        on_audio = rtsp.push_audio
                    elif output == Output.VIDEO:
                        video_out = open(video_path or "/dev/stdout", "wb", buffering=0)
                    elif output == Output.AUDIO:
                        audio_out = open(video_path or "/dev/stdout", "wb", buffering=0)

                    try:
                        self.receive_frames(
                            sock,
                            on_video=on_video,
                            on_audio=on_audio,
                            video_out=video_out,
                            audio_out=audio_out,
                            stop_flag=stop_flag,
                        )
                    finally:
                        if video_out and video_path:
                            video_out.close()
                        if audio_out and video_path:
                            audio_out.close()
                finally:
                    try:
                        sock.close()
                    except OSError:
                        pass
            except KeyboardInterrupt:
                raise
            except Exception as exc:
                log.exception("Fatal stream error: %s", exc)
                time.sleep(3)
