#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["cryptography>=45", "zxing-cpp", "Pillow"]
# [tool.uv]
# python-preference = "only-managed"
# ///
"""Encode and decode Brazilian Pix BR Codes."""
from __future__ import annotations

import re
import subprocess
import unicodedata
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Literal

import zxingcpp
from PIL import Image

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


LOCATION_RE = re.compile(r"^(?P<host>(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63})(?P<path>/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)$")
TXID_RE = re.compile(r"^[A-Za-z0-9]{1,25}$")


def validate_location(location: str) -> str:
    """Check a BR Code location (no scheme, <= 77 chars, valid host); return the host."""
    if "://" in location:
        raise PixError("location must not include a scheme (https://)")
    if len(location) > 77:
        raise PixError(f"location too long ({len(location)} > 77 characters)")
    m = LOCATION_RE.fullmatch(location)
    if not m:
        raise PixError(f"invalid location {location!r}: expected host.example/path")
    return m.group("host")


def ascii_fold(text: str) -> str:
    """Transliterate to ASCII (NFKD, drop combining marks); reject anything left."""
    folded = "".join(c for c in unicodedata.normalize("NFKD", text) if not unicodedata.combining(c))
    if not folded.isascii():
        raise PixError(f"cannot convert {text!r} to ASCII")
    return folded


def parse_amount(text: str) -> Decimal:
    text = text.strip()
    if "," in text and "." in text:
        raise PixError("use '.' or ',' as decimal separator, not both")
    if "," in text:
        text = text.replace(",", ".", 1)
    try:
        d = Decimal(text)
    except InvalidOperation:
        raise PixError(f"invalid amount {text!r}") from None
    if not d.is_finite() or d <= 0:
        raise PixError("amount must be a positive number")
    if d.as_tuple().exponent < -2:
        raise PixError("amount must have at most 2 decimal places")
    if len(f"{d:.2f}") > 13:
        raise PixError("amount too large (max 13 characters)")
    return d


def _require_ascii(name: str, value: str | None) -> None:
    if value is not None and not value.isascii():
        raise PixError(f"{name} must be ASCII")


@dataclass
class PixCode:
    name: str
    city: str
    key: str | None = None
    url: str | None = None
    rec_url: str | None = None
    amount: Decimal | None = None
    txid: str = "***"
    info: str | None = None
    fss: str | None = None
    cep: str | None = None
    raw_fields: list[Field] = field(default_factory=list)

    @property
    def kind(self) -> Literal["static", "dynamic", "composite"]:
        if self.rec_url:
            return "composite"
        return "dynamic" if self.url else "static"

    @classmethod
    def from_string(cls, s: str) -> PixCode:
        s = s.strip()
        if len(s) < 8 or s[-8:-4] != "6304":
            raise PixError("missing CRC field (63) at end of code")
        expected, got = crc16(s[:-4]), s[-4:]
        if expected != got.upper():
            raise PixError(f"CRC mismatch: expected {expected}, got {got}")
        fields = parse_tlv(s)
        top = {f.id: f for f in fields}

        def req(fid: str, what: str) -> Field:
            if fid not in top:
                raise PixError(f"missing required field {fid} ({what})")
            return top[fid]

        if req("00", "payload format").value != "01":
            raise PixError("payload format indicator (00) must be 01")
        tmpl = next((f for f in fields if f.id in TEMPLATE_IDS - {"62", "80"}
                     and any(c.id == "00" and c.value == PIX_GUI for c in f.children)), None)
        if tmpl is None:
            raise PixError(f"no merchant account template (26-51) with GUI {PIX_GUI}")
        if req("53", "currency").value != "986":
            raise PixError("currency (53) must be 986")
        if req("58", "country").value != "BR":
            raise PixError("country (58) must be BR")
        name, city = req("59", "name").value, req("60", "city").value
        child = {c.id: c.value for c in tmpl.children}
        rec_url = None
        if "80" in top:
            rec = {c.id: c.value for c in top["80"].children}
            if rec.get("00") == PIX_GUI:
                rec_url = rec.get("25")
        amount = None
        if "54" in top:
            try:
                amount = Decimal(top["54"].value)
            except InvalidOperation:
                raise PixError(f"invalid amount field 54: {top['54'].value!r}") from None
        txid = "***"
        if "62" in top:
            txid = next((c.value for c in top["62"].children if c.id == "05"), "***")
        return cls(name=name, city=city, key=child.get("01"), url=child.get("25"), rec_url=rec_url,
                   amount=amount, txid=txid, info=child.get("02"), fss=child.get("03"),
                   cep=top["61"].value if "61" in top else None, raw_fields=fields)

    def encode(self) -> str:
        if self.rec_url:
            raise PixError("encoding composite codes is not supported")
        dynamic = bool(self.url)
        if dynamic == bool(self.key):
            raise PixError("exactly one of key or url is required")
        for label, value in (("key", self.key), ("info", self.info), ("txid", self.txid),
                             ("url", self.url), ("fss", self.fss), ("cep", self.cep)):
            _require_ascii(label, value)
        name, city = ascii_fold(self.name), ascii_fold(self.city)
        if not 1 <= len(name) <= 25:
            raise PixError("name must be 1 to 25 characters")
        if not 1 <= len(city) <= 15:
            raise PixError("city must be 1 to 15 characters")
        if self.fss is not None and not re.fullmatch(r"[0-9]{8}", self.fss):
            raise PixError("fss must be exactly 8 digits")
        if self.cep is not None and not re.fullmatch(r"[0-9]{8}", self.cep):
            raise PixError("cep must be exactly 8 digits")
        if dynamic:
            if self.txid != "***" or self.info is not None or self.fss is not None:
                raise PixError("txid, info and fss are not allowed for dynamic codes (txid must be ***)")
            validate_location(self.url)
            account = tlv("25", self.url)
        else:
            if self.txid != "***" and not TXID_RE.fullmatch(self.txid):
                raise PixError("txid must be 1 to 25 letters or digits")
            account = tlv("01", self.key)
            if self.info is not None:
                account += tlv("02", self.info)
            if self.fss is not None:
                account += tlv("03", self.fss)
        out = tlv("00", "01")
        if dynamic:
            out += tlv("01", "12")
        out += tlv("26", tlv("00", PIX_GUI) + account) + tlv("52", "0000") + tlv("53", "986")
        if self.amount is not None:
            out += tlv("54", f"{parse_amount(str(self.amount)):.2f}")
        out += tlv("58", "BR") + tlv("59", name) + tlv("60", city)
        if self.cep is not None:
            out += tlv("61", self.cep)
        out += tlv("62", tlv("05", self.txid)) + "6304"
        return out + crc16(out)


# ---- qr ----


def _qrencode(code: str, *args: str) -> str:
    try:
        r = subprocess.run(["qrencode", "-l", "M", *args], input=code, capture_output=True, text=True)
    except FileNotFoundError:
        raise PixError("qrencode not found; install it or run with ', qrencode'") from None
    if r.returncode != 0:
        raise PixError(f"qrencode failed: {r.stderr.strip()}")
    return r.stdout


def render_terminal(code: str) -> str:
    return _qrencode(code, "-t", "ANSIUTF8", "-o", "-")


def write_image(code: str, path: Path) -> None:
    kind = {".png": "PNG", ".svg": "SVG"}.get(path.suffix.lower())
    if kind is None:
        raise PixError(f"unsupported image type {path.suffix!r} (use .png or .svg)")
    _qrencode(code, "-t", kind, "-o", str(path))


def read_image(path: Path) -> str:
    try:
        with Image.open(path) as img:
            results = zxingcpp.read_barcodes(img.convert("RGBA"), formats=zxingcpp.BarcodeFormat.QRCode)
    except (OSError, ValueError) as e:  # Image.open: missing file, not an image
        raise PixError(f"cannot read image {path}: {e}") from None
    if not results:
        raise PixError(f"no QR code found in {path}")
    if len(results) > 1:
        raise PixError(f"more than one QR code in {path}")
    return results[0].text

# ---- fetch ----

# ---- verify ----

# ---- cli ----
