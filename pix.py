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
import hashlib
import hmac
import json
import re
import subprocess
import sys
import unicodedata
from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Literal

import zxingcpp
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.x509.verification import (
    Criticality, ExtensionPolicy, PolicyBuilder, Store, VerificationError)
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


def _b64url_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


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
    def fail(detail):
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
    except (ValueError, TypeError, KeyError):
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
    try:
        jwk_spki = jwk_public_key(jwk).public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    except (ValueError, TypeError, KeyError):
        raise CheckFailed("jwk-matches-cert", "malformed JWK key") from None
    cert_spki = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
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
    except (ValueError, TypeError) as e:  # bad base64 / DER, empty trust store, ...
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

# ---- cli ----


def _field_dict(f: Field) -> dict:
    return {"id": f.id, "value": f.value, "children": [_field_dict(c) for c in f.children]}


def decode_result(code: str, locations: list[dict]) -> dict:
    """Build the decode result shared by the text and JSON formatters."""
    p = PixCode.from_string(code)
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
        lines.append(f"{'  ' * depth}{n['id']}: {n['value'] if not n['children'] else ''}".rstrip())
        lines.extend(_format_tlv(n["children"], depth + 1))
    return lines


def _format_location(loc: dict) -> list[str]:
    """Per-location section; extended when network verification is added."""
    return [f"location: {loc['location']} ({loc['kind']})"]


def format_text(result: dict) -> str:
    lines = [f"kind: {result['kind']}"]
    lines += [f"{k}: {v}" for k, v in result["fields"].items() if v not in (None, "")]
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


def _build_parser() -> argparse.ArgumentParser:
    ap = _Parser(prog="pix.py", description="Encode and decode Brazilian Pix BR Codes.")
    ap.add_argument("--debug", action="store_true", help="show tracebacks")
    sub = ap.add_subparsers(dest="command", required=True)

    enc = sub.add_parser("encode", help="build a BR Code")
    g = enc.add_mutually_exclusive_group(required=True)
    g.add_argument("--key", help="Pix key (static code)")
    g.add_argument("--url", metavar="LOCATION", help="payload location without scheme (dynamic code)")
    enc.add_argument("--name", required=True)
    enc.add_argument("--city", required=True)
    enc.add_argument("--amount", type=parse_amount_arg, metavar="12.34")
    enc.add_argument("--txid")
    enc.add_argument("--info")
    enc.add_argument("--fss", metavar="ISPB")
    enc.add_argument("--cep")
    enc.add_argument("--qr", action="store_true", help="also render the QR code in the terminal")
    enc.add_argument("-o", dest="output", metavar="FILE.png|FILE.svg", type=Path)

    dec = sub.add_parser("decode", help="parse a BR Code")
    dec.add_argument("code", nargs="?", metavar="CODE", help="BR Code, or - for stdin")
    dec.add_argument("--image", type=Path, metavar="FILE")
    dec.add_argument("--json", action="store_true")
    dec.add_argument("--offline", action="store_true")
    dec.add_argument("--cod-mun", type=_cod_mun, metavar="NNNNNNN")
    dec.add_argument("--dpp", type=_iso_date, metavar="YYYY-MM-DD")
    dec.add_argument("--allow-homolog", action="store_true")
    return ap


def parse_amount_arg(text: str) -> Decimal:
    try:
        return parse_amount(text)
    except PixError as e:
        raise argparse.ArgumentTypeError(e.message) from None


def _cmd_encode(args: argparse.Namespace) -> int:
    code = PixCode(name=args.name, city=args.city, key=args.key, url=args.url, amount=args.amount,
                   txid=args.txid if args.txid is not None else "***",
                   info=args.info, fss=args.fss, cep=args.cep).encode()
    print(code)
    if args.qr:
        print(render_terminal(code), end="")
    if args.output:
        write_image(code, args.output)
    return EXIT_OK


def _cmd_decode(args: argparse.Namespace) -> int:
    if args.image:
        code = read_image(args.image)
    elif args.code and args.code != "-":
        code = args.code
    else:
        code = sys.stdin.read()
    if not code.strip():
        raise PixError("no BR Code given")
    result = decode_result(code, [])
    print(json.dumps(result, indent=2, ensure_ascii=False) if args.json else format_text(result))
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    debug = "--debug" in (sys.argv[1:] if argv is None else argv)
    try:
        args = _build_parser().parse_args(argv)
        debug = args.debug
        return _cmd_encode(args) if args.command == "encode" else _cmd_decode(args)
    except PixError as e:
        print(f"error: {e.message}", file=sys.stderr)
        return e.exit_code
    except Exception as e:
        if debug:
            raise
        print(f"error: {type(e).__name__}: {e}", file=sys.stderr)
        return EXIT_INPUT


if __name__ == "__main__":
    sys.exit(main())
