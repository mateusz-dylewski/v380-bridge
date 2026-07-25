"""AES helpers for V380 password and media stream decryption.

Based on reverse engineering from:
  - https://github.com/PyanSofyan/V380Decoder
  - https://github.com/prsyahmi/v380
"""

from __future__ import annotations

import random
import string
import struct

from Crypto.Cipher import AES

# Hardcoded static key from V380 / Macro-Video protocol
STATIC_PASSWORD_KEY = b"macrovideo+*#!^@"

# Constants used to derive the per-session media AES key from auth ticket
MEDIA_KEY_MID = 0x618123462C14795C
MEDIA_KEY_TAIL = 0x82800DF0


def _aes_ecb(key: bytes, data: bytes, encrypt: bool) -> bytes:
    cipher = AES.new(key, AES.MODE_ECB)
    if encrypt:
        return cipher.encrypt(data)
    return cipher.decrypt(data)


def encrypt_password(password: str) -> bytes:
    """Encrypt camera password for auth command 1167 (64-byte blob).

    Layout: [16-byte random key][48-byte double-AES-ECB encrypted password pad]
    First pass uses static key, second pass uses the random key.
    """
    random_key = "".join(random.choices(string.ascii_letters + string.digits, k=16)).encode("ascii")
    pad = password.encode("ascii")[:48].ljust(48, b"\x00")
    pad = _aes_ecb(STATIC_PASSWORD_KEY, pad, encrypt=True)
    pad = _aes_ecb(random_key, pad, encrypt=True)
    return random_key + pad


def media_key_from_ticket(ticket: int) -> bytes:
    """Derive 16-byte AES key used to decrypt video/audio when deviceVersion > 30."""
    return struct.pack("<I", ticket & 0xFFFFFFFF) + struct.pack("<Q", MEDIA_KEY_MID) + struct.pack(
        "<I", MEDIA_KEY_TAIL
    )


def decrypt_video_frame(data: bytearray | memoryview, key: bytes) -> None:
    """Decrypt video in-place (AES-ECB): every 80 bytes, decrypt first 64."""
    cipher = AES.new(key, AES.MODE_ECB)
    length = len(data)
    offset = 0
    while offset + 64 <= length:
        block = bytes(data[offset : offset + 64])
        data[offset : offset + 64] = cipher.decrypt(block)
        offset += 80


def decrypt_audio_frame(data: bytearray | memoryview, key: bytes) -> None:
    """Decrypt entire audio payload in-place (16-byte aligned AES-ECB)."""
    aligned = (len(data) // 16) * 16
    if aligned == 0:
        return
    cipher = AES.new(key, AES.MODE_ECB)
    data[:aligned] = cipher.decrypt(bytes(data[:aligned]))


def decrypt_media_pre2k(data: bytearray | memoryview, key: bytes, mode: int = 1) -> None:
    """Older communicationVersion==21 path (less common / less tested)."""
    if mode == 0 and len(data) > 2048:
        decrypt_len = 2048
    else:
        decrypt_len = (len(data) // 16) * 16
    if decrypt_len <= 0:
        return
    cipher = AES.new(key, AES.MODE_ECB)
    data[:decrypt_len] = cipher.decrypt(bytes(data[:decrypt_len]))
