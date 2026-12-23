#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["cryptography>=45", "zxing-cpp", "Pillow"]
# [tool.uv]
# python-preference = "only-managed"
# ///
"""Encode and decode Brazilian Pix BR Codes."""
from __future__ import annotations

import argparse
import base64
import binascii
import dataclasses
import hashlib
import hmac
import http.client
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import unicodedata
import urllib.parse
import warnings
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Callable, Literal, NoReturn

import zxingcpp
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.utils import CryptographyDeprecationWarning
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.x509.verification import (
    Criticality, ExtensionPolicy, PolicyBuilder, Store, VerificationError)
from PIL import Image

EXIT_OK, EXIT_INPUT, EXIT_SECURITY, EXIT_NETWORK = 0, 1, 2, 3
PIX_GUI = "br.gov.bcb.pix"
MERCHANT_ACCOUNT_IDS = frozenset(str(i) for i in range(26, 52))
TEMPLATE_IDS = MERCHANT_ACCOUNT_IDS | {"62", "64", "80"}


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
    length: int = field(default=-1, compare=False)  # declared length (bytes in fallback mode); -1 = len(value)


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
        fields.append(Field(fid, value, children, length))
        pos = end
    return fields


def parse_tlv(s: str) -> list[Field]:
    """Parse TLV text, counting characters; fall back to UTF-8 byte counting.

    A code that is valid both ways but reads differently is rejected: decoders that count
    bytes would show its user other fields (e.g. another Pix key) than the ones we show."""
    try:
        by_chars = _parse(s, True, False)
    except PixError as char_err:
        try:
            return _parse(s, True, True)
        except PixError:
            raise char_err from None
    try:
        by_bytes = _parse(s, True, True)
    except PixError:
        return by_chars
    if by_bytes != by_chars:
        raise PixError("ambiguous TLV: lengths counted as characters and as UTF-8 bytes give different fields")
    return by_chars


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


_AMOUNT_RE = re.compile(r"[0-9]+(?:\.[0-9]*)?|\.[0-9]+")  # plain decimal: no sign, exponent, '_', NaN


def check_amount(d: Decimal) -> Decimal:
    if not d.is_finite() or d <= 0:
        raise PixError("amount must be a positive number")
    if d.as_tuple().exponent < -2:
        raise PixError("amount must have at most 2 decimal places")
    if len(f"{d:.2f}") > 13:
        raise PixError("amount too large (max 13 characters)")
    return d


def parse_amount(text: str) -> Decimal:
    text = text.strip()
    if "," in text and "." in text:
        raise PixError("use '.' or ',' as decimal separator, not both")
    if "," in text:
        text = text.replace(",", ".", 1)
    if not _AMOUNT_RE.fullmatch(text):
        raise PixError(f"invalid amount {text!r}")
    return check_amount(Decimal(text))


def _has_control(text: str) -> bool:
    return any(ord(c) < 0x20 or ord(c) == 0x7F for c in text)


def _require_ascii(name: str, value: str | None) -> None:
    if value is not None and not value.isascii():
        raise PixError(f"{name} must be ASCII")


def is_pix_template(f: Field) -> bool:
    """Whether template `f` carries the Pix GUI (exact match, as Pix codes are generated)."""
    return any(c.id == "00" and c.value == PIX_GUI for c in f.children)


def _reject_duplicates(fields: list[Field], prefix: str = "") -> None:
    """Repeated IDs read differently across decoders (first vs last wins), so refuse them."""
    seen: set[str] = set()
    for f in fields:
        if f.id in seen:
            raise PixError(f"duplicate field {prefix}{f.id}")
        seen.add(f.id)
        _reject_duplicates(list(f.children), f"{prefix}{f.id}.")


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
        if fields[-1].id != "63" or len(fields[-1].value) != 4:
            raise PixError("CRC field (63) must be the last field")
        _reject_duplicates(fields)
        top = {f.id: f for f in fields}

        def req(fid: str, what: str) -> Field:
            if fid not in top:
                raise PixError(f"missing required field {fid} ({what})")
            return top[fid]

        if req("00", "payload format").value != "01":
            raise PixError("payload format indicator (00) must be 01")
        if "01" in top and top["01"].value not in ("11", "12"):
            raise PixError(f"point of initiation method (01) must be 11 or 12, got {top['01'].value!r}")
        pix_tmpls = [f for f in fields if f.id in MERCHANT_ACCOUNT_IDS and is_pix_template(f)]
        if not pix_tmpls:
            raise PixError(f"no merchant account template (26-51) with GUI {PIX_GUI}")
        if len(pix_tmpls) > 1:
            raise PixError(f"more than one merchant account template with GUI {PIX_GUI}")
        tmpl = pix_tmpls[0]
        if req("53", "currency").value != "986":
            raise PixError("currency (53) must be 986")
        if req("58", "country").value != "BR":
            raise PixError("country (58) must be BR")
        name, city = req("59", "name").value, req("60", "city").value
        child = {c.id: c.value for c in tmpl.children}
        rec_url = None
        if "80" in top and is_pix_template(top["80"]):
            rec_url = next((c.value for c in top["80"].children if c.id == "25"), None)
        amount = None
        if "54" in top:
            raw = top["54"].value
            if not _AMOUNT_RE.fullmatch(raw) or len(raw) > 13:
                raise PixError(f"invalid amount field 54: {raw!r}")
            try:
                amount = check_amount(Decimal(raw))
            except PixError as e:
                raise PixError(f"invalid amount field 54: {raw!r} ({e.message})") from None
        txid = "***"
        if "62" in top:
            txid = next((c.value for c in top["62"].children if c.id == "05"), "***")
        return cls(name=name, city=city, key=child.get("01"), url=child.get("25"), rec_url=rec_url,
                   amount=amount, txid=txid, info=child.get("02"), fss=child.get("03"),
                   cep=top["61"].value if "61" in top else None, raw_fields=fields)

    def encode(self) -> str:
        if self.rec_url:
            raise PixError("encoding composite codes is not supported")
        for label, value in (("name", self.name), ("city", self.city), ("key", self.key), ("url", self.url),
                             ("info", self.info), ("txid", self.txid), ("fss", self.fss), ("cep", self.cep)):
            if value is not None and _has_control(value):
                raise PixError(f"{label} must not contain control characters")
        if (self.key is None) == (self.url is None):
            raise PixError("exactly one of key or url is required")
        dynamic = self.url is not None
        for label, value in (("key", self.key), ("info", self.info)):
            if value == "":
                raise PixError(f"{label} must not be empty")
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
            out += tlv("54", f"{check_amount(self.amount):.2f}")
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


def image_type(path: Path) -> str:
    """qrencode output type for `path`, from its suffix."""
    kind = {".png": "PNG", ".svg": "SVG"}.get(path.suffix.lower())
    if kind is None:
        raise PixError(f"unsupported image type {path.suffix!r} (use .png or .svg)")
    return kind


def write_image(code: str, path: Path) -> None:
    _qrencode(code, "-t", image_type(path), "-o", str(path))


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


@dataclass
class Response:
    body: bytes
    content_type: str
    peer_chain: list[bytes]  # DER, leaf first
    tls_version: str


def _has_ctl(text: str) -> bool:
    return any(ord(c) <= 0x20 or ord(c) == 0x7F for c in text)


def _split_https_url(url: str) -> tuple[urllib.parse.SplitResult, str, int | None]:
    """Vet an https URL; return (parts, host, port). ValueError's reason reads after "URL"."""
    if _has_ctl(url) or not url.isascii():
        raise ValueError("contains whitespace, control or non-ASCII characters")
    try:
        parts = urllib.parse.urlsplit(url)
        port, host = parts.port, parts.hostname
    except ValueError:
        raise ValueError("is malformed") from None
    if parts.scheme != "https":
        raise ValueError("is not https")
    if "@" in parts.netloc:
        raise ValueError("contains userinfo")
    if not host:
        raise ValueError("has no host")
    return parts, host, port


_READ_CHUNK = 64 * 1024


class _Watchdog:
    """Shuts a connection down once `seconds` pass, whatever it is doing at the time.

    Socket timeouts bound each operation only, so a peer sending a byte at a time during the
    handshake, the headers or the body could otherwise keep a fetch alive indefinitely."""

    def __init__(self, seconds: float):
        self.fired = False
        self._sock: socket.socket | None = None
        self._lock = threading.Lock()
        self._timer = threading.Timer(seconds, self._fire)
        self._timer.daemon = True
        self._timer.start()

    def watch(self, sock: socket.socket) -> None:
        # Keep a duplicate descriptor: shutdown() acts on the connection itself, and the copy
        # stays open (so its number cannot be reused under us) until close().
        with self._lock:
            self._sock = sock.dup()
            if self.fired:
                self._shutdown()

    def _fire(self) -> None:
        with self._lock:
            self.fired = True
            if self._sock is not None:
                self._shutdown()

    def _shutdown(self) -> None:
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def close(self) -> None:
        self._timer.cancel()
        with self._lock:
            if self._sock is not None:
                self._sock.close()
                self._sock = None


def https_get(url: str, accept: str, *, context: ssl.SSLContext | None = None,
              timeout: float = 10.0, deadline: float = 30.0, max_bytes: int = 1 << 20) -> Response:
    """GET over verified TLS. `timeout` bounds each socket operation; `deadline` bounds the
    whole fetch (each TCP connect attempt, before there is a socket to stop, by `timeout`)."""

    def fail(msg: str) -> NoReturn:
        raise PixError(msg, EXIT_NETWORK)

    try:
        parts, host, port = _split_https_url(url)
    except ValueError as e:
        fail(f"refusing URL that {e}")
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")

    ctx = context if context is not None else ssl.create_default_context()
    if ctx.minimum_version < ssl.TLSVersion.TLSv1_2:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    timed_out = f"timed out fetching from {host} (over {deadline:g} s)"
    watchdog = _Watchdog(deadline)
    conn = resp = None
    try:
        conn = http.client.HTTPSConnection(host, port, timeout=min(timeout, deadline), context=ctx)
        create_connection = conn._create_connection

        def watched_connection(*args, **kwargs) -> socket.socket:
            sock = create_connection(*args, **kwargs)
            watchdog.watch(sock)  # before the TLS handshake, which the peer can stall too
            return sock
        conn._create_connection = watched_connection
        conn.request("GET", path, headers={"Accept": accept, "User-Agent": "pix.py"})
        # The handshake finished in request(); read TLS state before getresponse(), which
        # closes the socket for HTTP/1.0 or "Connection: close" replies.
        sock = conn.sock
        chain = list(sock.get_verified_chain())  # DER bytes, leaf first
        tls_version = sock.version() or ""
        resp = conn.getresponse()
        if resp.status != 200:
            fail(f"HTTP {resp.status} from {host}")
        declared = resp.getheader("Content-Length")
        if declared is not None and declared.strip().isdigit() and int(declared) > max_bytes:
            fail(f"response too large from {host}")
        chunks: list[bytes] = []
        size = 0
        while chunk := resp.read1(_READ_CHUNK):
            size += len(chunk)
            if size > max_bytes:
                fail(f"response too large from {host}")
            chunks.append(chunk)
        if watchdog.fired:  # a shut-down connection reads as EOF: the body may be cut short
            fail(timed_out)
        return Response(b"".join(chunks), resp.getheader("Content-Type") or "", chain, tls_version)
    except (OSError, ssl.SSLError, TimeoutError, http.client.HTTPException, UnicodeError) as e:
        if watchdog.fired:
            fail(timed_out)
        raise PixError(f"cannot fetch from {host}: {e}", EXIT_NETWORK) from e
    finally:  # the response holds its own reference to the socket: close both
        watchdog.close()
        if resp is not None:
            resp.close()
        if conn is not None:
            conn.close()


def tls_context(trust: list[x509.Certificate]) -> ssl.SSLContext:
    """TLS context trusting exactly `trust`, so TLS and x5c share the same anchors."""
    if not trust:
        raise PixError("no trusted CA certificates found", EXIT_NETWORK)
    pem = "".join(c.public_bytes(serialization.Encoding.PEM).decode("ascii") for c in trust)
    return ssl.create_default_context(cadata=pem)


def fetch_jws(location: str, params: dict[str, str] | None = None, **kw) -> Response:
    validate_location(location)
    query = "?" + urllib.parse.urlencode(params) if params else ""
    return https_get("https://" + location + query, "application/jose", **kw)


def fetch_jwks(jku: str, **kw) -> bytes:
    return https_get(jku, "application/json", **kw).body


# ---- verify ----


class CheckFailed(Exception):
    def __init__(self, name: str, detail: str):
        super().__init__(f"{name}: {detail}")
        self.name = name
        self.detail = detail


ALGS: dict[str, tuple[str, hashes.HashAlgorithm]] = {
    f"{fam}{bits}": (fam, h())
    for fam in ("RS", "PS", "ES")
    for bits, h in (("256", hashes.SHA256), ("384", hashes.SHA384), ("512", hashes.SHA512))
}
_EC_CURVES = {"ES256": ("P-256", "secp256r1", 32), "ES384": ("P-384", "secp384r1", 48),
              "ES512": ("P-521", "secp521r1", 66)}
_B64URL_RE = re.compile(r"[A-Za-z0-9_-]*")


def b64url_decode(s: str) -> bytes:
    """Decode unpadded base64url; anything outside [A-Za-z0-9_-] (incl. '=') is rejected."""
    if not isinstance(s, str) or not _B64URL_RE.fullmatch(s):
        raise ValueError("not base64url")
    try:
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except binascii.Error as e:
        raise ValueError(str(e)) from None


def parse_jws(data: bytes) -> tuple[dict, bytes, bytes, bytes]:
    try:
        text = data.decode("ascii")
    except (UnicodeDecodeError, AttributeError):
        raise CheckFailed("jws-format", "not ASCII text") from None
    parts = text.split(".")
    if len(parts) != 3:
        raise CheckFailed("jws-format", f"expected 3 segments, got {len(parts)}")
    if not all(parts):
        raise CheckFailed("jws-format", "empty segment")
    try:
        raw_header, payload, signature = (b64url_decode(p) for p in parts)
    except ValueError:
        raise CheckFailed("jws-format", "segment is not base64url") from None
    try:
        header = json.loads(raw_header)
    except (ValueError, RecursionError):
        raise CheckFailed("jws-format", "header is not valid JSON") from None
    if not isinstance(header, dict):
        raise CheckFailed("jws-format", "header is not a JSON object")
    return header, payload, signature, f"{parts[0]}.{parts[1]}".encode("ascii")


def check_alg(header: dict) -> str:
    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in ALGS:
        raise CheckFailed("jws-alg", f"unsupported alg {alg!r}")
    return alg


def _nonempty_str(v) -> bool:
    return isinstance(v, str) and bool(v)


def check_header(header: dict) -> None:
    if "crit" in header:
        raise CheckFailed("jws-header", f"unsupported critical header parameters: {header['crit']!r}")
    for name in ("jku", "kid"):
        if not _nonempty_str(header.get(name)):
            raise CheckFailed("jws-header", f"missing {name}")
    if not (_nonempty_str(header.get("x5t")) or _nonempty_str(header.get("x5t#S256"))):
        raise CheckFailed("jws-header", "missing x5t / x5t#S256")


_THUMBPRINTS = (("x5t", hashlib.sha1), ("x5t#S256", hashlib.sha256))  # noqa: S324 (x5t is SHA-1 by RFC 7515)


def select_jwk(jwks: dict, header: dict, alg: str) -> dict:
    def fail(detail: str) -> NoReturn:
        raise CheckFailed("jwk-select", detail)

    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list):
        fail("JWK Set has no 'keys' array")
    kid = header.get("kid")
    matches = [k for k in keys if isinstance(k, dict) and k.get("kid") == kid]
    if len(matches) != 1:
        fail(f"expected exactly one key with kid {kid!r}, found {len(matches)}")
    jwk = matches[0]
    present = [n for n, _ in _THUMBPRINTS if n in header]
    if not present:
        fail("header has neither x5t nor x5t#S256")
    for n in present:
        if not (isinstance(header[n], str) and isinstance(jwk.get(n), str)
                and hmac.compare_digest(header[n].encode(), jwk[n].encode())):
            fail(f"JWK {n} does not match the header")
    ops = jwk.get("key_ops")
    if not isinstance(ops, list) or "verify" not in ops:
        fail("key_ops does not contain 'verify'")
    x5c = jwk.get("x5c")
    if not isinstance(x5c, list) or not x5c or not all(isinstance(c, str) for c in x5c):
        fail("JWK has no x5c certificate chain")
    family = ALGS[alg][0]
    kty = jwk.get("kty")
    if kty != ("EC" if family == "ES" else "RSA"):
        fail(f"kty {kty!r} does not fit alg {alg}")
    if family == "ES" and jwk.get("crv") != _EC_CURVES[alg][0]:
        fail(f"crv {jwk.get('crv')!r} does not fit alg {alg}")
    try:
        key = jwk_public_key(jwk)
    except (ValueError, TypeError, KeyError, UnsupportedAlgorithm):
        fail("malformed key parameters")
    if isinstance(key, rsa.RSAPublicKey) and key.key_size < 2048:
        fail(f"RSA modulus is {key.key_size} bits, need at least 2048")
    return jwk


def check_thumbprint(cert: x509.Certificate, header: dict) -> None:
    der = cert.public_bytes(serialization.Encoding.DER)
    checked = False
    for name, h in _THUMBPRINTS:
        if name not in header:
            continue
        checked = True
        try:
            expected = b64url_decode(header[name])
        except ValueError:
            raise CheckFailed("x5c-thumbprint", f"{name} is not base64url") from None
        if not hmac.compare_digest(expected, h(der).digest()):
            raise CheckFailed("x5c-thumbprint", f"{name} does not match x5c[0]")
    if not checked:
        raise CheckFailed("x5c-thumbprint", "header has neither x5t nor x5t#S256")


def _b64url_int(s) -> int:
    return int.from_bytes(b64url_decode(s), "big")


def jwk_public_key(jwk: dict):
    kty = jwk.get("kty")
    if kty == "RSA":
        return rsa.RSAPublicNumbers(_b64url_int(jwk["e"]), _b64url_int(jwk["n"])).public_key()
    if kty == "EC":
        curve = {"P-256": ec.SECP256R1, "P-384": ec.SECP384R1, "P-521": ec.SECP521R1}.get(jwk.get("crv"))
        if curve is None:
            raise ValueError(f"unsupported crv {jwk.get('crv')!r}")
        return ec.EllipticCurvePublicNumbers(
            _b64url_int(jwk["x"]), _b64url_int(jwk["y"]), curve()).public_key()
    raise ValueError(f"unsupported kty {kty!r}")


def check_jwk_matches_cert(jwk: dict, cert: x509.Certificate) -> None:
    spki = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    try:
        jwk_spki = jwk_public_key(jwk).public_bytes(*spki)
    except (ValueError, TypeError, KeyError, UnsupportedAlgorithm):
        raise CheckFailed("jwk-matches-cert", "malformed JWK key") from None
    try:
        cert_spki = cert.public_key().public_bytes(*spki)
    except (ValueError, UnsupportedAlgorithm) as e:
        raise CheckFailed("jwk-matches-cert", f"cannot read x5c[0] public key: {e}") from None
    if not hmac.compare_digest(jwk_spki, cert_spki):
        raise CheckFailed("jwk-matches-cert", "JWK public key differs from x5c[0]")


def _require_digital_signature(policy, cert, ku) -> None:
    if not ku.digital_signature:
        raise ValueError("KeyUsage lacks digitalSignature")


def _forbid_ca(policy, cert, bc) -> None:
    if bc is not None and bc.ca:  # may_be_present passes None when the extension is absent
        raise ValueError("signing certificate must not be a CA")


def _ca_policy() -> ExtensionPolicy:
    # webpki_defaults_ca() requires an EKU on CAs; real PSPs sign under serverAuth-only
    # intermediates, so accept any EKU (or none). BasicConstraints/KeyUsage rules stay.
    return ExtensionPolicy.webpki_defaults_ca().may_be_present(
        x509.ExtendedKeyUsage, Criticality.AGNOSTIC, None)


def verify_chain(x5c: list[str], trust: list[x509.Certificate], now: datetime) -> None:
    try:
        if not isinstance(x5c, list) or not x5c:
            raise ValueError("empty x5c")
        certs = [x509.load_der_x509_certificate(base64.b64decode(c, validate=True)) for c in x5c]
        ee = ExtensionPolicy.permit_all().require_present(
            x509.KeyUsage, Criticality.AGNOSTIC, _require_digital_signature
        ).may_be_present(x509.BasicConstraints, Criticality.AGNOSTIC, _forbid_ca)
        verifier = (PolicyBuilder().store(Store(trust)).time(now)
                    .extension_policies(ee_policy=ee, ca_policy=_ca_policy())
                    .build_client_verifier())
        verifier.verify(certs[0], certs[1:])
    except VerificationError as e:
        raise CheckFailed("x5c-chain", str(e)) from None
    except (ValueError, TypeError, UnsupportedAlgorithm) as e:  # bad base64 / DER, empty store, ...
        raise CheckFailed("x5c-chain", f"{type(e).__name__}: {e}") from None


def verify_signature(alg: str, key, signing_input: bytes, signature: bytes) -> None:
    family, h = ALGS[alg]
    try:
        if family == "ES":
            if not isinstance(key, ec.EllipticCurvePublicKey):
                raise CheckFailed("signature", f"{alg} needs an EC key")
            _, curve_name, size = _EC_CURVES[alg]
            if key.curve.name != curve_name:
                raise CheckFailed("signature", f"key curve {key.curve.name} does not fit {alg}")
            if len(signature) != 2 * size:
                raise CheckFailed("signature", f"{alg} signature must be {2 * size} bytes")
            der = encode_dss_signature(int.from_bytes(signature[:size], "big"),
                                       int.from_bytes(signature[size:], "big"))
            key.verify(der, signing_input, ec.ECDSA(h))
        else:
            if not isinstance(key, rsa.RSAPublicKey):
                raise CheckFailed("signature", f"{alg} needs an RSA key")
            pad = (padding.PKCS1v15() if family == "RS"
                   else padding.PSS(padding.MGF1(h), salt_length=h.digest_size))
            key.verify(signature, signing_input, pad, h)
    except InvalidSignature:
        raise CheckFailed("signature", "signature does not verify") from None


@dataclass
class Check:
    name: str
    status: str
    detail: str = ""


@dataclass
class Report:
    checks: list[Check]
    payload: dict | None = None

    @property
    def failed(self) -> bool:
        return any(c.status == "FAIL" for c in self.checks)

    @property
    def trusted(self) -> bool:
        """Signature verified and no check failed anywhere."""
        return not self.failed and any(c.name == "signature" and c.status == "PASS" for c in self.checks)


def location_kind(location: str) -> Literal["cob", "cobv", "rec"]:
    segments = location.split("/")[1:]
    if "cobv" in segments:
        return "cobv"
    if "rec" in segments:
        return "rec"
    return "cob"


def _location_host(location: str) -> str:
    return location.split("/", 1)[0].lower()


def check_host(location: str, allow_homolog: bool) -> Check:
    host = _location_host(location).rsplit("@", 1)[-1].split(":", 1)[0]
    if not host.split(".", 1)[0].endswith("-h"):
        return Check("host-production", "PASS")
    if allow_homolog:
        return Check("host-production", "WARN", f"{host} looks like a homologation (test) host")
    return Check("host-production", "FAIL",
                 f"{host} looks like a homologation (test) host; use --allow-homolog to accept")


_EV_OID = x509.ObjectIdentifier("2.23.140.1.1")


def _site_checks(resp: Response) -> list[Check]:
    ev_name, wc_name = "site-cert-ev", "site-cert-no-wildcard"
    try:
        if not resp.peer_chain:
            raise ValueError("no peer certificate")
        leaf = x509.load_der_x509_certificate(resp.peer_chain[0])
    except Exception as e:
        detail = f"cannot read site certificate: {e}"
        return [Check(ev_name, "FAIL", detail), Check(wc_name, "FAIL", detail)]
    try:
        pols = leaf.extensions.get_extension_for_class(x509.CertificatePolicies).value
        ev = any(p.policy_identifier == _EV_OID for p in pols)
        ev_check = (Check(ev_name, "PASS") if ev else
                    Check(ev_name, "FAIL", "certificate policies lack the EV OID 2.23.140.1.1"))
    except x509.ExtensionNotFound:
        ev_check = Check(ev_name, "FAIL", "certificate has no CertificatePolicies extension")
    except Exception as e:  # e.g. x509.DuplicateExtension from a hostile certificate
        ev_check = Check(ev_name, "FAIL", f"cannot read certificate policies: {e}")
    try:
        names = []
        try:
            san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            names += san.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            pass
        names += [a.value for a in leaf.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)]
        wild = [n for n in names if isinstance(n, str) and n.startswith("*.")]
        wc_check = (Check(wc_name, "FAIL", f"wildcard name: {wild[0]}") if wild else Check(wc_name, "PASS"))
    except Exception as e:
        wc_check = Check(wc_name, "FAIL", f"cannot read certificate names: {e}")
    return [ev_check, wc_check]


def _jku_host_check(jku, location: str) -> None:
    def fail(detail: str) -> NoReturn:
        raise CheckFailed("jku-host", detail)

    if not isinstance(jku, str):
        fail("jku is not a string")
    try:
        _, hostname, port = _split_https_url(jku)
    except ValueError as e:
        fail(f"jku URL {e}")
    if port not in (None, 443):
        fail(f"jku port {port} is not allowed")
    if hostname.lower() != _location_host(location):
        fail(f"jku host {hostname!r} differs from the location host")


def _parse_ts(value) -> datetime:
    if not isinstance(value, str):
        raise ValueError("not a string")
    dt = datetime.fromisoformat(value)
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _int_field(cal: dict, name: str, default: int) -> int:
    v = cal.get(name, default)
    if isinstance(v, bool) or not isinstance(v, int) or v < 0:
        raise ValueError(f"{name} is not a non-negative integer")
    return v


def _expiry_check(payload: dict, kind: str, now: datetime) -> Check:
    name = "payload-expiry"
    try:
        cal = payload.get("calendario")
        if not isinstance(cal, dict):
            raise ValueError("missing calendario")
        if kind == "cobv":
            due = date.fromisoformat(cal["dataDeVencimento"])
            last = due + timedelta(days=_int_field(cal, "validadeAposVencimento", 30))
            ok, detail = last >= now.date(), f"expired on {last}"
        else:
            end = _parse_ts(cal["criacao"]) + timedelta(seconds=_int_field(cal, "expiracao", 86400))
            ok, detail = end > now, f"expired at {end.isoformat()}"
    except (KeyError, ValueError, TypeError, OverflowError) as e:
        return Check(name, "WARN", f"cannot determine expiry: {e!r}")
    return Check(name, "PASS") if ok else Check(name, "WARN", detail)


def _payload_checks(payload: dict, kind: str, qr_txid: str, now: datetime) -> list[Check]:
    txid = payload.get("txid")
    if _nonempty_str(txid) and (qr_txid == "***" or txid == qr_txid):
        txid_check = Check("payload-txid", "PASS")
    elif not _nonempty_str(txid):
        txid_check = Check("payload-txid", "WARN", "payload has no txid")
    else:
        txid_check = Check("payload-txid", "WARN", f"payload txid {txid!r} differs from the QR code's {qr_txid!r}")
    st = payload.get("status")
    status_check = (Check("payload-status", "PASS") if st == "ATIVA"
                    else Check("payload-status", "WARN", f"status is {st!r}, expected 'ATIVA'"))
    key_check = (Check("payload-key", "PASS") if _nonempty_str(payload.get("chave"))
                 else Check("payload-key", "WARN", "payload has no chave"))
    return [txid_check, status_check, _expiry_check(payload, kind, now), key_check]


def _run_step(name: str, fn) -> Check:
    try:
        fn()
    except CheckFailed as e:
        assert e.name == name, f"step {name!r} raised CheckFailed for {e.name!r}"
        return Check(name, "FAIL", e.detail)
    except (AssertionError, PixError):  # programming errors; network errors (exit 3)
        raise
    except Exception as e:  # anything a hostile server can provoke must still yield a report
        return Check(name, "FAIL", f"{type(e).__name__}: {e}")
    return Check(name, "PASS")


_PAYLOAD_STEPS = ("payload-txid", "payload-status", "payload-expiry", "payload-key")


def verify_dynamic(location: str, resp: Response, fetch_jwks: Callable[[str], bytes],
                   trust: list[x509.Certificate], now: datetime, qr_txid: str = "***",
                   kind: Literal["cob", "cobv", "rec"] | None = None) -> Report:
    kind = kind or location_kind(location)
    checks: list[Check] = []
    checks.append(Check("tls", "PASS") if resp.tls_version in ("TLSv1.2", "TLSv1.3")
                  else Check("tls", "FAIL", f"TLS version {resp.tls_version!r} is below 1.2"))
    checks += _site_checks(resp)
    checks.append(Check("site-cert-registered", "SKIPPED",
                        "Pix certificate registry is only available to Pix participants"))
    mime = (resp.content_type or "").split(";", 1)[0].strip().lower()
    checks.append(Check("content-type", "PASS") if mime == "application/jose"
                  else Check("content-type", "WARN", f"expected application/jose, got {resp.content_type!r}"))

    state: dict = {}

    def step_format():
        state["header"], state["payload"], state["sig"], state["si"] = parse_jws(resp.body.strip(b" \t\r\n\x0b\x0c"))

    def step_alg():
        state["alg"] = check_alg(state["header"])

    def step_select():
        try:
            jwks = json.loads(fetch_jwks(state["header"]["jku"]))
        except (ValueError, RecursionError):
            raise CheckFailed("jwk-select", "JWK Set is not valid JSON") from None
        if not isinstance(jwks, dict):
            raise CheckFailed("jwk-select", "JWK Set is not a JSON object")
        state["jwk"] = select_jwk(jwks, state["header"], state["alg"])

    def step_thumb():
        jwk = state["jwk"]
        try:
            cert = x509.load_der_x509_certificate(base64.b64decode(jwk["x5c"][0], validate=True))
        except (ValueError, TypeError, KeyError, IndexError, UnsupportedAlgorithm) as e:
            raise CheckFailed("x5c-thumbprint", f"x5c[0] is not a valid certificate: {e}") from None
        state["cert"] = cert
        check_thumbprint(cert, state["header"])

    def step_signature():
        try:
            verify_signature(state["alg"], jwk_public_key(state["jwk"]), state["si"], state["sig"])
        except (ValueError, TypeError, KeyError, UnsupportedAlgorithm) as e:
            raise CheckFailed("signature", f"{type(e).__name__}: {e}") from None

    steps = [
        ("jws-format", step_format),
        ("jws-alg", step_alg),
        ("jws-header", lambda: check_header(state["header"])),
        ("jku-host", lambda: _jku_host_check(state["header"]["jku"], location)),
        ("jwk-select", step_select),
        ("x5c-thumbprint", step_thumb),
        ("jwk-matches-cert", lambda: check_jwk_matches_cert(state["jwk"], state["cert"])),
        ("x5c-chain", lambda: verify_chain(state["jwk"]["x5c"], trust, now)),
        ("signature", step_signature),
    ]
    failed_name: str | None = None
    for name, fn in steps:
        if failed_name is not None:
            checks.append(Check(name, "SKIPPED", f"skipped: {failed_name} failed"))
            continue
        c = _run_step(name, fn)
        checks.append(c)
        if c.status != "PASS":
            failed_name = name
    sig_ok = failed_name is None

    report = Report(checks)
    if not sig_ok:
        checks += [Check(n, "SKIPPED", f"skipped: {failed_name} failed") for n in _PAYLOAD_STEPS]
        return report
    try:
        payload = json.loads(state["payload"])
    except (ValueError, RecursionError):
        payload = None
    if not isinstance(payload, dict):
        checks.append(Check("payload-txid", "FAIL", "payload is not a JSON object"))
        checks += [Check(n, "SKIPPED", "skipped: payload-txid failed") for n in _PAYLOAD_STEPS[1:]]
        return report
    report.payload = payload
    if kind == "rec":
        checks += [Check(n, "SKIPPED", "not applicable to recurrence payloads") for n in _PAYLOAD_STEPS]
    else:
        checks += _payload_checks(payload, kind, qr_txid, now)
    return report


def _read_certs(data: bytes) -> list[x509.Certificate]:
    try:
        return x509.load_pem_x509_certificates(data)
    except ValueError:
        return []


def load_trust_store() -> list[x509.Certificate]:
    """CAs from the CA file/dir Python's ssl uses (SSL_CERT_FILE/SSL_CERT_DIR or OpenSSL's
    defaults). Only if those hold none, the PIX_FALLBACK_CA_FILE bundle (set by packaging)."""
    paths = ssl.get_default_verify_paths()
    files = [os.environ.get("SSL_CERT_FILE"), paths.cafile]
    dirs = [os.environ.get("SSL_CERT_DIR"), paths.capath]
    certs: dict[bytes, x509.Certificate] = {}

    def add(path: Path) -> None:
        try:
            data = path.read_bytes()
        except OSError:
            return
        with warnings.catch_warnings():  # some system CAs have non-conforming serial numbers
            warnings.simplefilter("ignore", CryptographyDeprecationWarning)
            loaded = _read_certs(data)
        for c in loaded:
            certs.setdefault(c.public_bytes(serialization.Encoding.DER), c)

    for f in filter(None, files):
        if Path(f).is_file():
            add(Path(f))
    for d in filter(None, dirs):
        if Path(d).is_dir():
            for p in sorted(Path(d).iterdir()):
                if p.is_file():  # follows symlinks (hashed *.0 names)
                    add(p)
    fallback = os.environ.get("PIX_FALLBACK_CA_FILE")
    if not certs and fallback and Path(fallback).is_file():
        add(Path(fallback))
    if not certs:
        raise PixError("no trusted CA certificates found", EXIT_NETWORK)
    return list(certs.values())


# ---- cli ----


_ESCAPED_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp"})  # controls, format chars, line/para separators
_NAMED_ESCAPES = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _escape_char(c: str) -> str:
    if c in _NAMED_ESCAPES:
        return _NAMED_ESCAPES[c]
    o = ord(c)
    return f"\\x{o:02x}" if o < 0x100 else f"\\u{o:04x}" if o < 0x10000 else f"\\U{o:08x}"


def printable(text: object) -> str:
    """Escape characters that could break lines or drive the terminal (untrusted text output)."""
    return "".join(_escape_char(c) if unicodedata.category(c) in _ESCAPED_CATEGORIES else c
                   for c in str(text))


_TAG_NAMES = {
    "00": "Payload Format Indicator", "01": "Point of Initiation Method",
    "52": "Merchant Category Code", "53": "Transaction Currency", "54": "Transaction Amount",
    "55": "Tip or Convenience Indicator", "56": "Value of Convenience Fee Fixed",
    "57": "Value of Convenience Fee Percentage", "58": "Country Code", "59": "Merchant Name",
    "60": "Merchant City", "61": "Postal Code", "62": "Additional Data Field Template",
    "63": "CRC16", "64": "Merchant Information - Language Template",
}
# Readable name, then the Pix manual's own field name in parentheses.
_PIX_ACCOUNT_NAMES = {"01": "Pix key (chave)", "02": "Additional information (infoAdicional)",
                      "03": "Withdrawal facilitator ISPB (fss)", "25": "Payload location (URL)"}
_PIX_REC_NAMES = {"25": "Recurrence location (URL)"}
_LANGUAGE_TEMPLATE_NAMES = {"00": "Language Preference", "01": "Merchant Name - Alternate Language",
                            "02": "Merchant City - Alternate Language"}
_ADDITIONAL_DATA_NAMES = {
    "01": "Bill Number", "02": "Mobile Number", "03": "Store Label", "04": "Loyalty Number",
    "05": "Reference Label (txid)", "06": "Customer Label", "07": "Terminal Label",
    "08": "Purpose of Transaction", "09": "Additional Consumer Data Request",
}


def tag_name(f: Field, parent: Field | None = None) -> str:
    """Human-readable EMV MPM / BR Code name of field `f` (inside `parent`, if nested)."""
    n = int(f.id)
    if parent is None:
        if f.id in _TAG_NAMES:
            return _TAG_NAMES[f.id]
        pix = " - Pix" if is_pix_template(f) else ""
        if 2 <= n <= 51:
            return "Merchant Account Information" + pix
        if 80 <= n <= 99:
            return "Unreserved Templates" + (pix and " - Pix Automatico")
        return "RFU for EMVCo" if 65 <= n <= 79 else "Unknown"
    if parent.id == "62":
        return _ADDITIONAL_DATA_NAMES.get(f.id) or (
            "RFU for EMVCo" if n < 50 else "Payment System Specific Template")
    if parent.id == "64":
        return _LANGUAGE_TEMPLATE_NAMES.get(f.id, "RFU for EMVCo")
    if f.id == "00":
        return "Globally Unique Identifier (GUI)"
    account = int(parent.id) <= 51
    if is_pix_template(parent):
        name = (_PIX_ACCOUNT_NAMES if account else _PIX_REC_NAMES).get(f.id)
        if name:
            return name
    return "Payment network specific" if account else "Context specific data"


def _field_dict(f: Field, parent: Field | None = None) -> dict:
    return {"id": f.id, "name": tag_name(f, parent), "length": f.length if f.length >= 0 else len(f.value),
            "value": f.value, "children": [_field_dict(c, f) for c in f.children]}


def _friendly_value(fid: str, value: str) -> str:
    """Display form of a top-level field value (text output only; JSON keeps the raw value)."""
    match fid:
        case "01":
            return {"11": "Reusable (11)", "12": "Single use (12)"}.get(value, value)
        case "53" if value == "986":
            return "BRL (Real Brasileiro)"
        case "54":
            return f"R$ {value}"
        case "58" if value == "BR":
            return "Brasil"
        case "61" if len(value) == 8 and value.isdigit():
            return f"{value[:5]}-{value[5:]}"
    return value


def decode_result(code: str, p: PixCode, locations: list[dict]) -> dict:
    """Build the decode result shared by the text and JSON formatters."""
    return {
        "code": code.strip(),
        "kind": p.kind,
        "fields": {
            "name": p.name, "city": p.city, "key": p.key, "url": p.url, "rec_url": p.rec_url,
            "amount": None if p.amount is None else str(p.amount),
            "txid": p.txid, "info": p.info, "fss": p.fss, "cep": p.cep,
        },
        "tlv": [_field_dict(f) for f in p.raw_fields],
        "locations": locations,
    }


def _format_tlv(nodes: list[dict], depth: int = 1) -> list[str]:
    lines: list[str] = []
    for n in nodes:
        line = f"{'  ' * depth}{printable(n['id'])} {n['name']} ({n['length']})"
        if not n["children"]:
            value = _friendly_value(n["id"], n["value"]) if depth == 1 else n["value"]
            line = f"{line}: {printable(value)}".rstrip()
        lines.append(line)
        lines.extend(_format_tlv(n["children"], depth + 1))
    return lines


_VERIFIED = "Signature verified (certificate chain validated; Pix certificate registry not checked)"


def _format_location(loc: dict) -> list[str]:
    lines = [f"location: {printable(loc['location'])} ({printable(loc['kind'])})"]
    for c in loc.get("checks", []):
        detail = f"  {printable(c['detail'])}" if c["detail"] else ""
        lines.append(f"  [{printable(c['status'])}] {printable(c['name'])}{detail}")
    payload = loc.get("payload")
    dump = json.dumps(payload, indent=2, ensure_ascii=False) if payload is not None else None
    checks = loc.get("checks", [])
    if loc.get("trusted"):
        lines.append(f"  {_VERIFIED}")
    else:
        nfail = sum(c["status"] == "FAIL" for c in checks)
        sig_ok = any(c["name"] == "signature" and c["status"] == "PASS" for c in checks)
        lines.append(f"  UNTRUSTED: signature is valid but {nfail} check(s) failed" if sig_ok and nfail
                     else "  UNTRUSTED: signature not verified")
    if dump is not None:
        lines += ["  " + printable(ln) for ln in dump.split("\n")]  # json escapes C0, not C1/U+2028
    return lines


def format_text(result: dict) -> str:
    lines = [f"kind: {printable(result['kind'])}"]
    lines += [f"{k}: {printable(v)}" for k, v in result["fields"].items() if v not in (None, "")]
    lines.append("tlv:")
    lines += _format_tlv(result["tlv"])
    for loc in result["locations"]:
        lines += _format_location(loc)
    return "\n".join(lines)


class _Parser(argparse.ArgumentParser):
    def error(self, message: str):
        raise PixError(message, EXIT_INPUT)


def _cod_mun(value: str) -> str:
    if not re.fullmatch(r"[0-9]{7}", value):
        raise argparse.ArgumentTypeError("must be exactly 7 digits")
    return value


def _iso_date(value: str) -> str:
    try:
        date.fromisoformat(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a date as YYYY-MM-DD") from None
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        raise argparse.ArgumentTypeError("must be a date as YYYY-MM-DD")
    return value


_EXIT_CODES = """\
exit codes:
  0  success: all security checks passed, or nothing was fetched
  1  invalid input: bad arguments, malformed code, CRC mismatch
  2  a security check failed; the payload, if any, is shown as UNTRUSTED
  3  network or TLS error"""
_DEBUG_HELP = "show tracebacks for unexpected errors"


def _build_parser() -> argparse.ArgumentParser:
    common = dict(epilog=_EXIT_CODES, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap = _Parser(prog="pix.py", description="Encode and decode Brazilian Pix BR Codes.", **common)
    ap.add_argument("--debug", action="store_true", help=_DEBUG_HELP)
    # Also accepted after the subcommand; SUPPRESS keeps the subparser from resetting it to False.
    debug = _Parser(add_help=False)
    debug.add_argument("--debug", action="store_true", default=argparse.SUPPRESS, help=_DEBUG_HELP)
    sub = ap.add_subparsers(dest="command", required=True, metavar="COMMAND", title="commands",
                            help="run 'pix.py COMMAND --help' for its options")

    enc = sub.add_parser("encode", parents=[debug], help="build a BR Code", **common, description=(
        "Build a static (--key) or dynamic (--url) Pix BR Code and print it to stdout."))
    g = enc.add_mutually_exclusive_group(required=True)
    g.add_argument("--key", help="Pix key (CPF/CNPJ, phone, e-mail or random key): static code")
    g.add_argument("--url", metavar="LOCATION",
                   help="payload location without https://, at most 77 characters: dynamic code")
    enc.add_argument("--name", required=True,
                     help="receiver name, 1-25 characters; accents are transliterated to ASCII")
    enc.add_argument("--city", required=True,
                     help="receiver city, 1-15 characters; accents are transliterated to ASCII")
    enc.add_argument("--amount", type=parse_amount_arg, metavar="12.34",
                     help="amount, e.g. 12.34 or 12,34 (omit to let the payer choose)")
    enc.add_argument("--txid", help="transaction id, 1-25 letters/digits (static codes only; default ***)")
    enc.add_argument("--info", help="additional free-text information for the payer (static codes only)")
    enc.add_argument("--fss", metavar="ISPB",
                     help="8-digit ISPB of the withdrawal/change service provider (static codes only)")
    enc.add_argument("--cep", help="receiver postal code (CEP), 8 digits")
    enc.add_argument("--qr", action="store_true", help="also render the QR code in the terminal (needs qrencode)")
    enc.add_argument("-o", dest="output", metavar="FILE.png|FILE.svg", type=Path,
                     help="also write the QR code to an image file (needs qrencode)")

    dec = sub.add_parser("decode", parents=[debug], help="parse and verify a BR Code", **common, description=(
        "Parse a BR Code from CODE, stdin or a QR image. For dynamic and composite\n"
        "codes, fetch the payload over HTTPS and verify its signed JWS per the Banco\n"
        "Central security manual (unless --offline)."))
    dec.add_argument("code", nargs="?", metavar="CODE",
                     help="BR Code; '-' (or nothing, with piped input) reads it from stdin")
    dec.add_argument("--image", type=Path, metavar="FILE", help="read the BR Code from a QR code image")
    dec.add_argument("--json", action="store_true", help="print one JSON object instead of text")
    dec.add_argument("--offline", action="store_true", help="do not fetch/verify dynamic payloads")
    dec.add_argument("--cod-mun", type=_cod_mun, metavar="NNNNNNN",
                     help="payer's 7-digit IBGE municipality code, sent only to /cobv/ locations")
    dec.add_argument("--dpp", type=_iso_date, metavar="YYYY-MM-DD",
                     help="intended payment date YYYY-MM-DD, sent only to /cobv/ locations")
    dec.add_argument("--allow-homolog", action="store_true",
                     help="allow homologation hosts ending in -h (reported as WARN)")
    return ap


def parse_amount_arg(text: str) -> Decimal:
    try:
        return parse_amount(text)
    except PixError as e:
        raise argparse.ArgumentTypeError(e.message) from None


def _cmd_encode(args: argparse.Namespace) -> int:
    if args.output:
        image_type(args.output)  # fail before printing anything
    code = PixCode(name=args.name, city=args.city, key=args.key, url=args.url, amount=args.amount,
                   txid=args.txid if args.txid is not None else "***",
                   info=args.info, fss=args.fss, cep=args.cep).encode()
    print(code)
    if args.qr:
        print(render_terminal(code), end="")
    if args.output:
        write_image(code, args.output)
    return EXIT_OK


def _verify_locations(p: PixCode, args: argparse.Namespace) -> list[dict]:
    locations: list[dict] = []
    trust, ctx = None, None
    # The tag decides the kind: 26.25 holds cob/cobv locations, 80.25 recurrence ones.
    account_kind = "cobv" if p.url and location_kind(p.url) == "cobv" else "cob"
    for loc, kind in [(u, k) for u, k in ((p.url, account_kind), (p.rec_url, "rec")) if u]:
        host = check_host(loc, args.allow_homolog)
        report = Report([host])
        if host.status != "FAIL":
            if trust is None:  # loaded only when something will be fetched
                trust = load_trust_store()
                ctx = tls_context(trust)
            params = None
            if kind == "cobv":
                params = {k: v for k, v in (("codMun", args.cod_mun), ("DPP", args.dpp)) if v}
            resp = fetch_jws(loc, params, context=ctx)
            report = verify_dynamic(loc, resp, lambda jku: fetch_jwks(jku, context=ctx), trust,
                                    datetime.now(UTC), qr_txid=p.txid, kind=kind)
            report.checks.insert(0, host)
        locations.append({"location": loc, "kind": kind,
                          "checks": [dataclasses.asdict(c) for c in report.checks],
                          "payload": report.payload, "trusted": report.trusted})
    return locations


def _cmd_decode(args: argparse.Namespace) -> int:
    if args.image:
        code = read_image(args.image)
    elif args.code == "-" or (args.code is None and sys.stdin is not None and not sys.stdin.isatty()):
        code = sys.stdin.read()
    else:
        code = args.code or ""
    if not code.strip():
        raise PixError("no BR Code given (pass CODE, '-', or --image)")
    p = PixCode.from_string(code)
    result = decode_result(code, p, [] if args.offline else _verify_locations(p, args))
    # ensure_ascii: untrusted strings may hold C1/bidi controls a terminal would act on.
    print(json.dumps(result, indent=2, ensure_ascii=True) if args.json else format_text(result))
    return EXIT_SECURITY if any(
        c["status"] == "FAIL" for l in result["locations"] for c in l["checks"]) else EXIT_OK


def main(argv: list[str] | None = None) -> int:
    debug = "--debug" in (sys.argv[1:] if argv is None else argv)
    try:
        args = _build_parser().parse_args(argv)
        debug = args.debug
        return _cmd_encode(args) if args.command == "encode" else _cmd_decode(args)
    except PixError as e:
        print(f"error: {printable(e.message)}", file=sys.stderr)
        return e.exit_code
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    except Exception as e:
        if debug:
            raise
        print(f"error: {type(e).__name__}: {printable(e)}", file=sys.stderr)
        return EXIT_INPUT


if __name__ == "__main__":
    sys.exit(main())
