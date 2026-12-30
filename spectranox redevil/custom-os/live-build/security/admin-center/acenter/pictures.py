"""Profile pictures: of administrators (each sets their own) and of the people behind the
licences (set on the website by the person, or here by an administrator who may change users).

The page crops and shrinks a picture before it sends it: a square of 256 pixels, encoded again,
which also drops what a camera writes into a photo (where and when it was taken, with what).
This server takes only a small PNG or JPEG whose header it can read, keeps it in its own
database, and sends it back only to someone signed in who may see that person."""
from __future__ import annotations

import base64
import binascii
import hashlib
import struct

MAX_BYTES = 300 * 1024
MIN_SIDE, MAX_SIDE = 32, 1024
KINDS = ("admin", "user")
# JPEG frame headers: they carry the picture's size. 0xC4 (Huffman tables) and 0xC8 are not frames.
_SOF = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}


class PictureError(ValueError):
    """What is wrong with a picture, in words for the person who sent it."""


def _png_size(data: bytes) -> tuple[int, int] | None:
    if len(data) < 33 or not data.startswith(b"\x89PNG\r\n\x1a\n") or data[12:16] != b"IHDR":
        return None
    return struct.unpack(">II", data[16:24])


def _jpeg_size(data: bytes) -> tuple[int, int] | None:
    if not data.startswith(b"\xff\xd8"):
        return None
    i = 2
    while i + 9 <= len(data):
        if data[i] != 0xFF:
            return None
        marker = data[i + 1]
        if marker == 0xFF:                       # padding before a marker
            i += 1
            continue
        if marker == 0x01 or 0xD0 <= marker <= 0xD8:
            i += 2
            continue
        length = struct.unpack(">H", data[i + 2:i + 4])[0]
        if length < 2:
            return None
        if marker in _SOF:
            height, width = struct.unpack(">HH", data[i + 5:i + 9])
            return width, height
        if marker == 0xDA:                       # the picture itself began before any frame header
            return None
        i += 2 + length
    return None


def parse(value) -> tuple[str, bytes]:
    """(content type, bytes) of a picture sent as base64 text, or as a data: address."""
    if not isinstance(value, str) or not value.strip():
        raise PictureError("Send the picture as base64 text.")
    text = value.strip()
    if text.startswith("data:"):
        head, _, text = text.partition(",")
        if ";base64" not in head:
            raise PictureError("Send the picture as base64 text.")
    if len(text) > MAX_BYTES * 4 // 3 + 8:
        raise PictureError("The picture is too large: at most 300 KB.")
    try:
        data = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise PictureError("The picture is not valid base64 text.") from None
    if len(data) > MAX_BYTES:
        raise PictureError("The picture is too large: at most 300 KB.")
    mime, size = "image/png", _png_size(data)
    if size is None:
        mime, size = "image/jpeg", _jpeg_size(data)
    if size is None:
        raise PictureError("Only PNG and JPEG pictures are taken.")
    width, height = size
    if not (MIN_SIDE <= width <= MAX_SIDE and MIN_SIDE <= height <= MAX_SIDE):
        raise PictureError(f"A picture must be {MIN_SIDE} to {MAX_SIDE} pixels on each side.")
    if mime == "image/jpeg" and not data.rstrip(b"\x00").endswith(b"\xff\xd9"):
        raise PictureError("The JPEG picture is cut short.")
    return mime, data


def tag(data: bytes) -> str:
    """A short name for this picture's content: it changes when the picture does."""
    return hashlib.sha256(data).hexdigest()[:16]
