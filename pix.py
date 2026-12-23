#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["cryptography>=45", "zxing-cpp", "Pillow"]
# [tool.uv]
# python-preference = "only-managed"
# ///
"""Encode and decode Brazilian Pix BR Codes."""
from __future__ import annotations

from dataclasses import dataclass

EXIT_OK, EXIT_INPUT, EXIT_SECURITY, EXIT_NETWORK = 0, 1, 2, 3
PIX_GUI = "br.gov.bcb.pix"
TEMPLATE_IDS = frozenset([str(i) for i in range(26, 52)] + ["62", "80"])


class PixError(Exception):
    def __init__(self, message: str, exit_code: int = EXIT_INPUT):
        super().__init__(message)
        self.message = message
        self.exit_code = exit_code


# ---- brcode ----


def crc16(data: str) -> str:
    """CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF) as 4 uppercase hex digits."""
    crc = 0xFFFF
    for byte in data.encode("utf-8"):
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021 if crc & 0x8000 else crc << 1) & 0xFFFF
    return f"{crc:04X}"


@dataclass(frozen=True)
class Field:
    id: str
    value: str
    children: tuple["Field", ...] = ()


def tlv(id: str, value: str) -> str:
    if len(value) > 99:
        raise PixError(f"value for field {id} too long ({len(value)} > 99)")
    return f"{id}{len(value):02d}{value}"


def _parse(s: str, top: bool, by_bytes: bool) -> list[Field]:
    data = s.encode("utf-8") if by_bytes else s
    fields: list[Field] = []
    pos = 0
    while pos < len(data):
        header = data[pos:pos + 4]
        if by_bytes:
            header = header.decode("ascii", errors="replace")
        if len(header) < 4 or not (header[:2].isascii() and header[:2].isdigit()):
            raise PixError(f"malformed TLV at offset {pos}")
        if not (header[2:].isascii() and header[2:].isdigit()):
            raise PixError(f"malformed TLV at offset {pos}")
        fid, length = header[:2], int(header[2:])
        end = pos + 4 + length
        if end > len(data):
            raise PixError(f"malformed TLV: field {fid} truncated at offset {pos}")
        value = data[pos + 4:end]
        if by_bytes:
            try:
                value = value.decode("utf-8")
            except UnicodeDecodeError:
                raise PixError(f"malformed TLV: field {fid} splits a UTF-8 character") from None
        children = tuple(_parse(value, False, by_bytes)) if top and fid in TEMPLATE_IDS else ()
        fields.append(Field(fid, value, children))
        pos = end
    return fields


def parse_tlv(s: str) -> list[Field]:
    """Parse TLV text, counting characters; fall back to UTF-8 byte counting."""
    try:
        return _parse(s, True, False)
    except PixError as char_err:
        try:
            return _parse(s, True, True)
        except PixError:
            raise char_err from None


# ---- qr ----

# ---- fetch ----

# ---- verify ----

# ---- cli ----
