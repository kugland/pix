# /// script
# requires-python = ">=3.13"
# dependencies = ["cryptography>=45", "zxing-cpp", "Pillow", "pytest"]
# [tool.uv]
# python-preference = "only-managed"
# ///
import argparse
import base64
import contextlib
import dataclasses
import functools
import gc
import hashlib
import http.client
import http.server
import io
import itertools
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import warnings
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from PIL import Image

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pix  # noqa: E402

STATIC = "00020126580014br.gov.bcb.pix0136123e4567-e12b-12d1-a456-4266554400005204000053039865802BR5913Fulano de Tal6008BRASILIA62070503***63041D3D"
DYNAMIC = "00020101021226700014br.gov.bcb.pix2548pix.example.com/8b3da2f39a4140d1a91abd93113bd4415204000053039865802BR5913Fulano de Tal6008BRASILIA62070503***630464E4"
COMPOSITE = "00020126180014br.gov.bcb.pix5204000053039865802BR5913Fulano de Tal6008BRASILIA62070503***80740014br.gov.bcb.pix2552pix.example.com/rec/2353c790eefb11eaadc10242ac1200026304F2DA"


def test_crc16_golden():
    for code in (STATIC, DYNAMIC, COMPOSITE):
        assert pix.crc16(code[:-4]) == code[-4:]


def test_parse_tlv_dynamic_tree():
    fields = pix.parse_tlv(DYNAMIC)
    assert [f.id for f in fields] == ["00", "01", "26", "52", "53", "58", "59", "60", "62", "63"]
    t26 = fields[2]
    assert [(c.id, c.value) for c in t26.children] == [
        ("00", "br.gov.bcb.pix"), ("25", "pix.example.com/8b3da2f39a4140d1a91abd93113bd441")]
    assert fields[8].children == (pix.Field("05", "***"),)


@pytest.mark.parametrize("bad", ["0002", "00020", "0A0201", "000201260"])
def test_parse_tlv_malformed(bad):
    with pytest.raises(pix.PixError, match="malformed"):
        pix.parse_tlv(bad)


def test_parse_tlv_utf8_byte_lengths():
    # "São Paulo" is 9 chars / 10 UTF-8 bytes; length written as 10
    s = "5910São Paulo6002SP"
    assert [(f.id, f.value) for f in pix.parse_tlv(s)] == [("59", "São Paulo"), ("60", "SP")]


def test_tlv_too_long():
    with pytest.raises(pix.PixError):
        pix.tlv("26", "x" * 100)


def test_decode_static():
    p = pix.PixCode.from_string(STATIC)
    assert (p.kind, p.key, p.name, p.city, p.txid, p.amount) == (
        "static", "123e4567-e12b-12d1-a456-426655440000", "Fulano de Tal", "BRASILIA", "***", None)


def test_decode_dynamic_and_composite():
    assert pix.PixCode.from_string(DYNAMIC).url == "pix.example.com/8b3da2f39a4140d1a91abd93113bd441"
    c = pix.PixCode.from_string(COMPOSITE)
    assert (c.kind, c.rec_url, c.key, c.url) == (
        "composite", "pix.example.com/rec/2353c790eefb11eaadc10242ac120002", None, None)


@pytest.mark.parametrize("code", ["STATIC", "DYNAMIC"])
def test_roundtrip_golden(code):
    s = globals()[code]
    assert pix.PixCode.from_string(s).encode() == s


def test_decode_whitespace_and_lowercase_crc():
    assert pix.PixCode.from_string(f"  {STATIC[:-4]}{STATIC[-4:].lower()}\n").key


def test_decode_crc_mismatch():
    with pytest.raises(pix.PixError, match="CRC mismatch"):
        pix.PixCode.from_string(STATIC[:-4] + "0000")


def test_decode_missing_gui():
    body = STATIC.replace("br.gov.bcb.pix", "br.gov.bcb.xyz")[:-4]
    with pytest.raises(pix.PixError, match="br.gov.bcb.pix"):
        pix.PixCode.from_string(body + pix.crc16(body))


def _pix_account(key: str) -> str:
    return pix.tlv("26", pix.tlv("00", "br.gov.bcb.pix") + pix.tlv("01", key))


_REST = "".join(pix.tlv(i, v) for i, v in (("52", "0000"), ("53", "986"), ("58", "BR"), ("59", "N"),
                                            ("60", "C"))) + pix.tlv("62", pix.tlv("05", "***"))


def _with_crc(body: str) -> str:
    return body + "6304" + pix.crc16(body + "6304")


def test_decode_rejects_code_read_differently_by_byte_length_decoders():
    # Field 02 holds k 'é' (2 bytes each) followed by a Pix template with key EVIL. Counting
    # characters, 02 swallows that template; counting bytes, 02 ends after the 'é's and EVIL
    # becomes the first Pix template. Both readings are valid TLV, so the code is ambiguous.
    hidden = _pix_account("EVIL")
    k = len(hidden)
    code = _with_crc(pix.tlv("00", "01") + f"02{2 * k:02d}" + "é" * k + hidden + _pix_account("REAL") + _REST)
    with pytest.raises(pix.PixError, match="ambiguous"):
        pix.PixCode.from_string(code)


def test_decode_accepts_non_ascii_whichever_way_lengths_are_counted():
    for length in (9, 10):  # "São Paulo": 9 characters, 10 UTF-8 bytes
        code = _with_crc(pix.tlv("00", "01") + _pix_account("k") + _REST.replace("5901N", f"59{length:02d}São Paulo"))
        assert pix.PixCode.from_string(code).name == "São Paulo"


@pytest.mark.parametrize("body, msg", [
    (pix.tlv("00", "01") + _pix_account("k") + pix.tlv("54", "1.00") + pix.tlv("54", "9999.00") + _REST,
     "duplicate field 54"),
    (pix.tlv("00", "01") + pix.tlv("26", pix.tlv("00", "br.gov.bcb.pix") + pix.tlv("01", "a") + pix.tlv("01", "b"))
     + _REST, "duplicate field 26.01"),
    (pix.tlv("00", "01") + _pix_account("a") + _pix_account("b").replace("26", "27", 1) + _REST,
     "more than one"),
])
def test_decode_rejects_fields_other_decoders_may_read_differently(body, msg):
    with pytest.raises(pix.PixError, match=msg):
        pix.PixCode.from_string(_with_crc(body))


def test_decode_requires_a_real_crc_field():
    # The trailing "6304" + CRC sit inside field 99's value: no field 63 exists.
    prefix = pix.tlv("00", "01") + _pix_account("k") + _REST + "9912abcd6304"
    with pytest.raises(pix.PixError, match="CRC field"):
        pix.PixCode.from_string(prefix + pix.crc16(prefix))


def test_only_the_exact_pix_gui_is_labelled_pix():
    # from_string ignores a template whose GUI differs in case; the TLV tree must not call it Pix.
    other = pix.tlv("27", pix.tlv("00", "BR.GOV.BCB.PIX") + pix.tlv("01", "b"))
    code = _with_crc(pix.tlv("00", "01") + _pix_account("a") + other + _REST)
    p = pix.PixCode.from_string(code)
    t27 = next(n for n in pix.decode_result(code, p, [])["tlv"] if n["id"] == "27")
    assert p.key == "a"
    assert (t27["name"], t27["children"][1]["name"]) == ("Merchant Account Information", "Payment network specific")


def test_encode_static_full():
    p = pix.PixCode(name="José Açaí", city="São Paulo", key="a@b.co",
                    amount=Decimal("10"), txid="Pedido42", info="obrigado", cep="01310100")
    s = p.encode()
    q = pix.PixCode.from_string(s)
    assert (q.name, q.city, q.amount, q.txid, q.info, q.cep) == (
        "Jose Acai", "Sao Paulo", Decimal("10.00"), "Pedido42", "obrigado", "01310100")
    assert "540510.00" in s and not s.startswith("000201010212")


@pytest.mark.parametrize("kwargs, msg", [
    (dict(name="x" * 26), "name"), (dict(city="x" * 16), "city"),
    (dict(txid="has space"), "txid"), (dict(txid="x" * 26), "txid"),
    (dict(key="k" * 70, info="i" * 30), "99"), (dict(fss="123"), "fss"),
    (dict(cep="0131-010"), "cep"), (dict(name="名前"), "ASCII"),
    (dict(info="ação"), "ASCII"), (dict(txid="abc\n"), "txid"),
])
def test_encode_rejects(kwargs, msg):
    base = dict(name="N", city="C", key="k")
    with pytest.raises(pix.PixError, match=msg):
        pix.PixCode(**{**base, **kwargs}).encode()


def _raw_code(amount=None, poi=None) -> str:
    t = pix.tlv
    body = (t("00", "01") + ("" if poi is None else t("01", poi))
            + t("26", t("00", "br.gov.bcb.pix") + t("01", "k")) + t("52", "0000") + t("53", "986")
            + ("" if amount is None else t("54", amount))
            + t("58", "BR") + t("59", "N") + t("60", "C") + t("62", t("05", "***")) + "6304")
    return body + pix.crc16(body)


@pytest.mark.parametrize("amount", ["10", "10.5", "10.50", "0.01", "1234567890.12"])
def test_decode_accepts_amount(amount):
    assert pix.PixCode.from_string(_raw_code(amount=amount)).amount == Decimal(amount)


@pytest.mark.parametrize("amount", ["NaN", "-5", "1e3", "1_0", "Infinity", "+5", " 5", "1,00", "",
                                    "0", "0.00", "1.005", "12345678901.00", "\u0661"])
def test_decode_rejects_bad_amount(amount):
    with pytest.raises(pix.PixError, match="amount"):
        pix.PixCode.from_string(_raw_code(amount=amount))


@pytest.mark.parametrize("poi", ["11", "12"])
def test_decode_accepts_point_of_initiation(poi):
    assert pix.PixCode.from_string(_raw_code(poi=poi)).key == "k"


@pytest.mark.parametrize("poi", ["13", "1", "", "ab", "011"])
def test_decode_rejects_bad_point_of_initiation(poi):
    with pytest.raises(pix.PixError, match="01"):
        pix.PixCode.from_string(_raw_code(poi=poi))


def test_cli_decode_bad_amount_is_exit_1(capsys):
    assert pix.main(["decode", _raw_code(amount="NaN")]) == 1
    assert capsys.readouterr().err.startswith("error: ")


@pytest.mark.parametrize("kwargs", [dict(name="N\x01"), dict(city="C\x7f"), dict(key="k\n"),
                                    dict(info="i\x1b"), dict(txid="T\t1"),
                                    dict(key=None, url="pix.example.com/a\x00")])
def test_encode_rejects_control_characters(kwargs):
    with pytest.raises(pix.PixError, match="control"):
        pix.PixCode(**{**dict(name="N", city="C", key="k"), **kwargs}).encode()


@pytest.mark.parametrize("kwargs, msg", [(dict(key=""), "key must not be empty"),
                                         (dict(info=""), "info must not be empty")])
def test_encode_rejects_empty_key_and_info(kwargs, msg):
    with pytest.raises(pix.PixError, match=msg):
        pix.PixCode(**{**dict(name="N", city="C", key="k"), **kwargs}).encode()


def test_cli_encode_empty_info_is_exit_1(capsys):
    assert pix.main(["encode", "--key", "k", "--name", "N", "--city", "C", "--info", ""]) == 1
    cap = capsys.readouterr()
    assert cap.out == "" and "info must not be empty" in cap.err


def test_encode_dynamic():
    s = pix.PixCode(name="N", city="C", url="pix.example.com/abc").encode()
    assert s.startswith("000201010212") and "62070503***" in s
    with pytest.raises(pix.PixError, match="77"):
        pix.PixCode(name="N", city="C", url="h.example.com/" + "a" * 70).encode()
    with pytest.raises(pix.PixError, match="txid"):
        pix.PixCode(name="N", city="C", url="pix.example.com/abc", txid="T1").encode()


@pytest.mark.parametrize("text, expected", [("10", "10.00"), ("12,5", "12.50"), ("0.01", "0.01")])
def test_parse_amount_ok(text, expected):
    assert f"{pix.parse_amount(text):.2f}" == expected


@pytest.mark.parametrize("text", ["0", "-1", "1.234,56", "1.005", "abc", "99999999999.00",
                                  "1e3", "1_0", "NaN", "+5", "Infinity"])
def test_parse_amount_bad(text):
    with pytest.raises(pix.PixError):
        pix.parse_amount(text)


@pytest.mark.parametrize("loc", ["https://pix.example.com/x", "localhost/x", "pix.example.com",
                                 "pix.example.com/" + "a" * 70, "pix.exa mple.com/x", "pix.example.com/x\n"])
def test_validate_location_rejects(loc):
    with pytest.raises(pix.PixError):
        pix.validate_location(loc)


def test_validate_location_ok():
    assert pix.validate_location("pix.example.com/cobv/8b3da2f3") == "pix.example.com"


needs_qrencode = pytest.mark.skipif(shutil.which("qrencode") is None, reason="qrencode missing")


@needs_qrencode
def test_qr_png_roundtrip(tmp_path):
    out = tmp_path / "q.png"
    pix.write_image(DYNAMIC, out)
    assert pix.read_image(out) == DYNAMIC


@needs_qrencode
def test_qr_svg_and_terminal(tmp_path):
    pix.write_image(STATIC, tmp_path / "q.svg")
    assert (tmp_path / "q.svg").read_text().lstrip().startswith("<?xml")
    assert "\u2580" in pix.render_terminal(STATIC) or "\u2584" in pix.render_terminal(STATIC)


def test_write_image_bad_suffix(tmp_path):
    with pytest.raises(pix.PixError, match="unsupported"):
        pix.write_image(STATIC, tmp_path / "q.jpg")


def test_read_image_no_qr(tmp_path):
    p = tmp_path / "blank.png"
    Image.new("L", (64, 64), 255).save(p)
    with pytest.raises(pix.PixError, match="no QR"):
        pix.read_image(p)


def test_read_image_unreadable(tmp_path):
    (tmp_path / "x.png").write_text("not an image")
    for p in (tmp_path / "x.png", tmp_path / "missing.png"):
        with pytest.raises(pix.PixError, match="cannot read image"):
            pix.read_image(p)


def test_qrencode_missing(monkeypatch):
    monkeypatch.setenv("PATH", "")
    with pytest.raises(pix.PixError, match="qrencode not found"):
        pix.render_terminal(STATIC)


def test_cli_encode_prints_code(capsys):
    assert pix.main(["encode", "--key", "123e4567-e12b-12d1-a456-426655440000",
                     "--name", "Fulano de Tal", "--city", "BRASILIA"]) == 0
    assert capsys.readouterr().out.strip() == STATIC


def test_cli_encode_key_url_exclusive(capsys):
    assert pix.main(["encode", "--key", "k", "--url", "a.b/c", "--name", "N", "--city", "C"]) == 1
    assert capsys.readouterr().err.startswith("error: ")


@needs_qrencode
def test_cli_encode_output_file(tmp_path, capsys):
    out = tmp_path / "x.png"
    assert pix.main(["encode", "--key", "k", "--name", "N", "--city", "C", "-o", str(out)]) == 0
    assert pix.read_image(out) == capsys.readouterr().out.strip()


@needs_qrencode
def test_cli_encode_qr_prints_code_then_qr(capsys):
    assert pix.main(["encode", "--key", "k", "--name", "N", "--city", "C", "--qr"]) == 0
    out = capsys.readouterr().out
    code = out.splitlines()[0]
    assert code.startswith("000201") and ("\u2580" in out or "\u2584" in out)


def test_cli_encode_bad_input(capsys):
    assert pix.main(["encode", "--key", "k", "--name", "x" * 30, "--city", "C"]) == 1
    assert capsys.readouterr().err.startswith("error: ")


def test_cli_decode_json(capsys):
    assert pix.main(["decode", "--json", "--offline", COMPOSITE]) == 0
    r = json.loads(capsys.readouterr().out)
    assert r["kind"] == "composite" and r["fields"]["rec_url"].endswith("ac120002")
    assert r["tlv"][-1] == {"id": "63", "name": "CRC16", "length": 4, "value": "F2DA", "children": []}
    assert r["tlv"][-2]["name"] == "Unreserved Templates - Pix Automatico"
    assert r["tlv"][-2]["children"][1] == {"id": "25", "name": "Recurrence location (URL)", "length": 52,
                                           "value": "pix.example.com/rec/2353c790eefb11eaadc10242ac120002",
                                           "children": []}
    assert r["locations"] == []


def _tlv_section(out: str) -> list[str]:
    lines = out.splitlines()
    start = lines.index("tlv:") + 1
    return lines[start:start + next((i for i, ln in enumerate(lines[start:]) if not ln.startswith("  ")),
                                    len(lines) - start)]


def test_cli_text_tlv_has_names_lengths_and_friendly_values(capsys):
    t = pix.tlv
    body = (t("00", "01") + t("26", t("00", "br.gov.bcb.pix") + t("01", "123e4567-e12b-12d1-a456-426655440000")
                              + t("02", "FLEXPAG*TEST") + t("03", "12345678"))
            + t("52", "0000") + t("53", "986") + t("54", "582.50") + t("58", "BR") + t("59", "RGE")
            + t("60", "SAO LEOPOLDO") + t("61", "93010000") + t("62", t("05", "ABC123")) + "6304")
    code = body + pix.crc16(body)
    assert pix.main(["decode", "--offline", code]) == 0
    assert _tlv_section(capsys.readouterr().out) == [
        "  00 Payload Format Indicator (2): 01",
        "  26 Merchant Account Information - Pix (86)",
        "    00 Globally Unique Identifier (GUI) (14): br.gov.bcb.pix",
        "    01 Pix key (chave) (36): 123e4567-e12b-12d1-a456-426655440000",
        "    02 Additional information (infoAdicional) (12): FLEXPAG*TEST",
        "    03 Withdrawal facilitator ISPB (fss) (8): 12345678",
        "  52 Merchant Category Code (4): 0000",
        "  53 Transaction Currency (3): BRL (Real Brasileiro)",
        "  54 Transaction Amount (6): R$ 582.50",
        "  58 Country Code (2): Brasil",
        "  59 Merchant Name (3): RGE",
        "  60 Merchant City (12): SAO LEOPOLDO",
        "  61 Postal Code (8): 93010-000",
        "  62 Additional Data Field Template (10)",
        "    05 Reference Label (txid) (6): ABC123",
        f"  63 CRC16 (4): {code[-4:]}",
    ]


def test_cli_text_tlv_names_dynamic_and_unknown_tags(capsys):
    t = pix.tlv
    body = (t("00", "01") + t("01", "12") + t("26", t("00", "br.gov.bcb.pix") + t("25", "h.example.com/cob/x"))
            + t("27", t("00", "com.example") + t("01", "x"))
            + t("52", "0000") + t("53", "986") + t("58", "BR") + t("59", "N") + t("60", "C")
            + t("62", t("05", "***") + t("50", "zz")) + t("65", "r") + t("99", "u") + "6304")
    assert pix.main(["decode", "--offline", body + pix.crc16(body)]) == 0
    tlv = _tlv_section(capsys.readouterr().out)
    for line in ["  01 Point of Initiation Method (2): Single use (12)",
                 "    25 Payload location (URL) (19): h.example.com/cob/x",
                 "  27 Merchant Account Information (20)",
                 "    00 Globally Unique Identifier (GUI) (11): com.example",
                 "    01 Payment network specific (1): x",
                 "    50 Payment System Specific Template (2): zz",
                 "  65 RFU for EMVCo (1): r",
                 "  99 Unreserved Templates (1): u"]:
        assert line in tlv


def _code_with_64(lang_template: str) -> str:
    t = pix.tlv
    body = (t("00", "01") + t("26", t("00", "br.gov.bcb.pix") + t("01", "k")) + t("52", "0000")
            + t("53", "986") + t("58", "BR") + t("59", "N") + t("60", "C") + t("62", t("05", "***"))
            + t("64", lang_template) + "6304")
    return body + pix.crc16(body)


def test_cli_text_tlv_language_template_subfields(capsys):
    t = pix.tlv
    code = _code_with_64(t("00", "PT") + t("01", "Fulano Ltda") + t("02", "Brasilia") + t("03", "x"))
    assert pix.main(["decode", "--offline", code]) == 0
    assert _tlv_section(capsys.readouterr().out)[-6:-1] == [
        "  64 Merchant Information - Language Template (38)",
        "    00 Language Preference (2): PT",
        "    01 Merchant Name - Alternate Language (11): Fulano Ltda",
        "    02 Merchant City - Alternate Language (8): Brasilia",
        "    03 RFU for EMVCo (1): x",
    ]


def test_language_template_is_never_the_pix_merchant_account():
    t = pix.tlv
    body = (t("00", "01") + t("52", "0000") + t("53", "986") + t("58", "BR") + t("59", "N") + t("60", "C")
            + t("62", t("05", "***")) + t("64", t("00", "br.gov.bcb.pix") + t("01", "k")) + "6304")
    with pytest.raises(pix.PixError, match="no merchant account template"):
        pix.PixCode.from_string(body + pix.crc16(body))


def test_malformed_language_template_is_a_decode_error(capsys):
    assert pix.main(["decode", "--offline", _code_with_64("00XX")]) == 1
    assert capsys.readouterr().err.startswith("error: malformed TLV")


def test_cli_text_tlv_length_is_the_declared_byte_length(capsys):
    t = pix.tlv
    body = (t("00", "01") + t("26", t("00", "br.gov.bcb.pix") + t("01", "k")) + t("52", "0000")
            + t("53", "986") + t("58", "BR") + "5905Jos\u00e9" + t("60", "C") + t("62", t("05", "***")) + "6304")
    assert pix.main(["decode", "--offline", body + pix.crc16(body)]) == 0
    assert "  59 Merchant Name (5): Jos\u00e9" in _tlv_section(capsys.readouterr().out)


def test_cli_decode_stdin_text(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(STATIC + "\n"))
    assert pix.main(["decode", "--offline"]) == 0
    out = capsys.readouterr().out
    assert "Fulano de Tal" in out and "static" in out


def test_cli_decode_dash_reads_stdin(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(STATIC + "\n"))
    assert pix.main(["decode", "-"]) == 0
    assert "Fulano de Tal" in capsys.readouterr().out


def test_cli_decode_crc_error(capsys):
    assert pix.main(["decode", STATIC[:-4] + "0000"]) == 1
    assert "CRC mismatch" in capsys.readouterr().err


def test_cli_decode_image_without_qr(tmp_path, capsys):
    p = tmp_path / "blank.png"; Image.new("L", (64, 64), 255).save(p)
    assert pix.main(["decode", "--image", str(p)]) == 1
    assert "Traceback" not in capsys.readouterr().err


@needs_qrencode
def test_cli_decode_image_non_pix(tmp_path, capsys):
    p = tmp_path / "url.png"
    subprocess.run(["qrencode", "-o", str(p), "https://example.com"], check=True)
    assert pix.main(["decode", "--image", str(p)]) == 1
    assert capsys.readouterr().err.startswith("error: ")


@pytest.mark.parametrize("flag, value", [("--cod-mun", "123"), ("--cod-mun", "12345678"),
                                         ("--cod-mun", "abcdefg"), ("--dpp", "2026-13-01"),
                                         ("--dpp", "23/12/2026")])
def test_cli_decode_rejects_bad_flag_values(flag, value, capsys):
    assert pix.main(["decode", flag, value, STATIC]) == 1
    assert capsys.readouterr().err.startswith("error: ")


def test_cli_decode_accepts_good_flag_values(capsys):
    assert pix.main(["decode", "--offline", "--cod-mun", "5300108", "--dpp", "2026-12-23",
                     "--allow-homolog", STATIC]) == 0


def test_cli_usage_error_is_exit_1_and_help_is_0(capsys):
    assert pix.main(["bogus"]) == 1
    assert capsys.readouterr().err.startswith("error: ")
    with pytest.raises(SystemExit) as e:
        pix.main(["--help"])
    assert e.value.code == 0


def test_cli_unexpected_exception_has_no_traceback(monkeypatch, capsys):
    def boom(s):
        raise RuntimeError("kaboom")
    monkeypatch.setattr(pix.PixCode, "from_string", staticmethod(boom))
    assert pix.main(["decode", STATIC]) == 1
    err = capsys.readouterr().err
    assert err.strip() == "error: RuntimeError: kaboom" and "Traceback" not in err
    with pytest.raises(RuntimeError):
        pix.main(["--debug", "decode", STATIC])


def test_cli_decode_help_mentions_ibge_and_exit_codes(capsys):
    with pytest.raises(SystemExit) as e:
        pix.main(["decode", "--help"])
    assert e.value.code == 0
    out = capsys.readouterr().out
    assert "IBGE" in out and "/cobv/" in out and "--debug" in out
    assert "exit codes:" in out and "3  network or TLS error" in out
    assert "2  a security check failed" in out and "1  invalid input" in out


def test_cli_every_option_and_subcommand_is_documented():
    ap = pix._build_parser()
    sub = next(a for a in ap._actions if isinstance(a, argparse._SubParsersAction))
    assert set(sub.choices) == {"encode", "decode"}
    for parser in (ap, *sub.choices.values()):
        assert parser.description and "exit codes:" in parser.epilog
        for action in parser._actions:
            assert action.help, f"{parser.prog}: {action.option_strings or action.dest} has no help"


@pytest.mark.parametrize("argv", [["--debug", "decode", STATIC], ["decode", "--debug", STATIC],
                                  ["decode", STATIC, "--debug"]])
def test_cli_debug_before_or_after_subcommand(argv, monkeypatch):
    def boom(s):
        raise RuntimeError("kaboom")
    monkeypatch.setattr(pix.PixCode, "from_string", staticmethod(boom))
    with pytest.raises(RuntimeError):
        pix.main(argv)


def test_cli_debug_after_encode_subcommand(capsys):
    assert pix.main(["encode", "--key", "k", "--name", "N", "--city", "C", "--debug"]) == 0


class _TTY(io.StringIO):
    def isatty(self):
        return True


def test_cli_decode_without_code_on_a_tty_is_an_error(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", _TTY(STATIC))  # must not be read
    assert pix.main(["decode"]) == 1
    assert capsys.readouterr().err == "error: no BR Code given (pass CODE, '-', or --image)\n"


def test_cli_decode_empty_code_does_not_read_stdin(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(STATIC))
    assert pix.main(["decode", ""]) == 1
    assert capsys.readouterr().err == "error: no BR Code given (pass CODE, '-', or --image)\n"


def test_cli_ctrl_c_exits_130(monkeypatch, capsys):
    def interrupted(s):
        raise KeyboardInterrupt
    monkeypatch.setattr(pix.PixCode, "from_string", staticmethod(interrupted))
    assert pix.main(["decode", STATIC]) == 130
    assert capsys.readouterr() == ("", "interrupted\n")


def test_cli_encode_bad_output_suffix_prints_nothing(tmp_path, capsys):
    assert pix.main(["encode", "--key", "k", "--name", "N", "--city", "C", "--qr",
                     "-o", str(tmp_path / "x.jpg")]) == 1
    cap = capsys.readouterr()
    assert cap.out == "" and "unsupported image type '.jpg'" in cap.err
    assert not (tmp_path / "x.jpg").exists()


def _forged_city_code() -> str:
    t = pix.tlv
    city = ("SP\nlocation: pix.bank.com/cob/1 (cob)\n  [PASS] signature\n  " + pix._VERIFIED)[:99]
    body = (t("00", "01") + t("26", t("00", "br.gov.bcb.pix") + t("01", "k")) + t("52", "0000")
            + t("53", "986") + t("58", "BR") + t("59", "N\x1b[2J\u009b31m") + t("60", city)
            + t("62", t("05", "***")) + "6304")
    return body + pix.crc16(body)


def test_cli_text_output_cannot_forge_lines_or_reach_the_terminal(capsys):
    assert pix.main(["decode", _forged_city_code()]) == 0
    out = capsys.readouterr().out
    lines = out.splitlines()
    assert not any(ln.startswith(("location:", "  [PASS] signature", "  Signature verified")) for ln in lines)
    assert "\x1b" not in out and "\u009b" not in out
    assert "city: SP\\nlocation: pix.bank.com" in out and "name: N\\x1b[2J\\x9b31m" in out
    assert "\n  60 Merchant City (99): SP\\nlocation:" in out  # TLV tree escaped too


def test_cli_json_output_is_ascii_so_controls_cannot_reach_the_terminal(capsys):
    t = pix.tlv
    name = "Jos\u00e9\u009b2K\u202e\u2028"  # accent, C1 CSI, bidi override, line separator
    body = (t("00", "01") + t("26", t("00", "br.gov.bcb.pix") + t("01", "k")) + t("52", "0000")
            + t("53", "986") + t("58", "BR") + t("59", name) + t("60", "SP")
            + t("62", t("05", "***")) + "6304")
    assert pix.main(["decode", "--json", "--offline", body + pix.crc16(body)]) == 0
    out = capsys.readouterr().out
    assert out.isascii()
    assert json.loads(out)["fields"]["name"] == name  # still lossless JSON


def test_format_location_escapes_untrusted_strings():
    loc = {"location": "h.example.com/x\n  [PASS] signature", "kind": "cob",
           "checks": [{"name": "site-cert-no-wildcard", "status": "FAIL",
                       "detail": "wildcard name: *.a\r  Signature verified"}],
           "payload": {"chave": "k\x1b\u009b2J\u2028\u2029\u202e\U000e0001"}, "trusted": False}
    lines = pix._format_location(loc)
    text = "\n".join(lines)
    for ch in "\x1b\u009b\u2028\u2029\u202e\r\U000e0001":
        assert ch not in text
    assert lines[0] == "location: h.example.com/x\\n  [PASS] signature (cob)"
    assert lines[1] == "  [FAIL] site-cert-no-wildcard  wildcard name: *.a\\r  Signature verified"
    assert '"chave": "k\\u001b\\x9b2J\\u2028\\u2029\\u202e\\U000e0001"' in text
    assert len(lines) == 6  # location, check, verdict, 3 payload lines


def test_cli_error_message_is_escaped(capsys):
    assert pix.main(["decode", STATIC[:-4] + "\x1b[2J"]) == 1
    err = capsys.readouterr().err
    assert "\x1b" not in err and "got \\x1b[2J" in err


# ---- verify primitives: PKI helpers ----

NOW = datetime(2026, 12, 23, 10, 30, tzinfo=UTC)
_CURVES = {"ES256": ec.SECP256R1, "ES384": ec.SECP384R1, "ES512": ec.SECP521R1}
_HASHES = {"256": hashes.SHA256, "384": hashes.SHA384, "512": hashes.SHA512}
_slots = itertools.count()


@functools.lru_cache
def _rsa_key(slot):
    return rsa.generate_private_key(65537, 2048)


def _sign_key_for(alg):
    if alg.startswith("ES"):
        return ec.generate_private_key(_CURVES[alg]())  # cheap, always fresh
    return _rsa_key(next(_slots) % 4)  # pool: consecutive make_pki() calls get distinct keys


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(subject, issuer_cert, issuer_key, key, exts):
    issuer_name = issuer_cert.subject if issuer_cert else subject
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer_name)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(datetime(2020, 1, 1)).not_valid_after(datetime(2099, 1, 1))
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False))
    if issuer_cert:
        b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), False)
    for ext, critical in exts:
        b = b.add_extension(ext, critical)
    return b.sign(issuer_key, hashes.SHA256())


_CA_KU = x509.KeyUsage(False, False, False, False, False, True, True, False, False)
_DS_KU = x509.KeyUsage(True, False, False, False, False, False, False, False, False)


@dataclasses.dataclass
class PKI:
    root: x509.Certificate
    inter: x509.Certificate
    site_cert: x509.Certificate
    site_key: object
    sign_cert: x509.Certificate
    sign_key: object
    trust: list
    x5c: list
    alg: str


def make_pki(alg="PS256", site_host="pix.example.com", ev=True, wildcard=False, sign_ca=False,
             sign_bc=True, inter_eku=None, sign_eku=None, inter_ca=True) -> PKI:
    # Every call builds a fresh root (unique key + name) so two PKIs never trust each other.
    nonce = base64.b16encode((x509.random_serial_number() & (2**64 - 1)).to_bytes(8, "big")).decode()
    root_key, inter_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca_bc = (x509.BasicConstraints(ca=True, path_length=None), True)
    root = _cert(_name(f"Test Root {nonce}"), None, root_key, root_key, [ca_bc, (_CA_KU, True)])
    inter_exts = [(x509.BasicConstraints(ca=inter_ca, path_length=None), True), (_CA_KU, True)]
    if inter_eku:
        inter_exts.append((x509.ExtendedKeyUsage(inter_eku), False))
    inter = _cert(_name(f"Test Inter {nonce}"), root, root_key, inter_key, inter_exts)
    site_key = ec.generate_private_key(ec.SECP256R1())
    san = x509.SubjectAlternativeName([x509.DNSName("*.example.com" if wildcard else site_host)])
    site_exts = [(san, False), (x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False),
                 (x509.BasicConstraints(ca=False, path_length=None), True)]
    if ev:
        pols = x509.CertificatePolicies([x509.PolicyInformation(x509.ObjectIdentifier("2.23.140.1.1"), None)])
        site_exts.append((pols, False))
    site_cert = _cert(_name(site_host), inter, inter_key, site_key, site_exts)
    sign_key = _sign_key_for(alg)
    sign_cert = _cert(_name(f"Signer {nonce}"), inter, inter_key, sign_key,
                      ([(x509.BasicConstraints(ca=sign_ca, path_length=None), True)] if sign_bc else [])
                      + [(_DS_KU, True)]
                      + ([(x509.ExtendedKeyUsage(sign_eku), False)] if sign_eku else []))
    der = lambda c: base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode()
    return PKI(root, inter, site_cert, site_key, sign_cert, sign_key, [root],
               [der(sign_cert), der(inter), der(root)], alg)


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _int_b64u(n: int, size: int | None = None) -> str:
    return _b64u(n.to_bytes(size or (n.bit_length() + 7) // 8, "big"))


def make_jwk(pki, kid="k1") -> dict:
    pub = pki.sign_cert.public_key()
    jwk = {"kid": kid, "key_ops": ["verify"], "x5c": list(pki.x5c),
           "x5t": _b64u(hashlib.sha1(pki.sign_cert.public_bytes(serialization.Encoding.DER)).digest())}
    if isinstance(pub, rsa.RSAPublicKey):
        n = pub.public_numbers()
        jwk.update(kty="RSA", n=_int_b64u(n.n), e=_int_b64u(n.e))
    else:
        n, size = pub.public_numbers(), (pub.curve.key_size + 7) // 8
        crv = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}[pub.curve.name]
        jwk.update(kty="EC", crv=crv, x=_int_b64u(n.x, size), y=_int_b64u(n.y, size))
    return jwk


def make_jws(pki, payload: dict, alg="PS256", **header_overrides) -> bytes:
    """Sign with `alg`; `alg_override` rewrites only the header's alg; None deletes a header key."""
    header = {"alg": alg, "jku": "https://pix.example.com/jwks", "kid": "k1",
              "x5t": make_jwk(pki)["x5t"]}
    if "alg_override" in header_overrides:
        header["alg"] = header_overrides.pop("alg_override")
    header.update(header_overrides)
    header = {k: v for k, v in header.items() if v is not None}
    h = _HASHES[alg[2:]]()
    signing_input = (_b64u(json.dumps(header).encode()) + "." + _b64u(json.dumps(payload).encode())).encode()
    key = pki.sign_key
    if alg.startswith("RS"):
        sig = key.sign(signing_input, padding.PKCS1v15(), h)
    elif alg.startswith("PS"):
        sig = key.sign(signing_input, padding.PSS(padding.MGF1(h), h.digest_size), h)
    else:
        r, s = decode_dss_signature(key.sign(signing_input, ec.ECDSA(h)))
        size = (key.curve.key_size + 7) // 8
        sig = r.to_bytes(size, "big") + s.to_bytes(size, "big")
    return signing_input + b"." + _b64u(sig).encode()


# ---- verify primitives: tests ----

@pytest.mark.parametrize("alg", ["PS256", "RS256", "ES256", "ES384"])
def test_primitives_valid_chain(alg):
    pki = make_pki(alg)
    header, payload, sig, signing_input = pix.parse_jws(make_jws(pki, {"txid": "t"}, alg=alg))
    assert pix.check_alg(header) == alg
    pix.check_header(header)
    jwk = pix.select_jwk({"keys": [make_jwk(pki)]}, header, alg)
    cert = x509.load_der_x509_certificate(base64.b64decode(jwk["x5c"][0]))
    pix.check_thumbprint(cert, header)
    pix.check_jwk_matches_cert(jwk, cert)
    pix.verify_chain(jwk["x5c"], pki.trust, NOW)
    pix.verify_signature(alg, pix.jwk_public_key(jwk), signing_input, sig)
    assert json.loads(payload) == {"txid": "t"}


def test_primitives_es512_and_x5t_s256():
    pki = make_pki("ES512")
    der = pki.sign_cert.public_bytes(serialization.Encoding.DER)
    s256 = _b64u(hashlib.sha256(der).digest())
    header, _, sig, si = pix.parse_jws(make_jws(pki, {}, alg="ES512", x5t=None, **{"x5t#S256": s256}))
    pix.check_header(header)
    jwk = make_jwk(pki)
    del jwk["x5t"]; jwk["x5t#S256"] = s256
    assert pix.select_jwk({"keys": [jwk]}, header, "ES512") is jwk
    pix.check_thumbprint(pki.sign_cert, header)
    pix.verify_signature("ES512", pix.jwk_public_key(jwk), si, sig)


def test_thumbprint_checks_both_when_both_present():
    pki = make_pki()
    der = pki.sign_cert.public_bytes(serialization.Encoding.DER)
    good1, good2 = _b64u(hashlib.sha1(der).digest()), _b64u(hashlib.sha256(der).digest())
    pix.check_thumbprint(pki.sign_cert, {"x5t": good1, "x5t#S256": good2})
    for h in ({"x5t": good1, "x5t#S256": good1}, {"x5t": good2, "x5t#S256": good2}, {}):
        with pytest.raises(pix.CheckFailed) as e:
            pix.check_thumbprint(pki.sign_cert, h)
        assert e.value.name == "x5c-thumbprint"


@pytest.mark.parametrize("alg", ["none", "HS256", "RS1", None, "", "ps256", ["PS256"], 5])
def test_check_alg_rejects(alg):
    with pytest.raises(pix.CheckFailed) as e:
        pix.check_alg({} if alg is None else {"alg": alg})
    assert e.value.name == "jws-alg"


@pytest.mark.parametrize("data", [b"a.b", b"!!.e30.sig", b"W10.e30.c2ln", b"e30.e30.", b"e30.e30.c2ln.x",
                                  b"e30=.e30.c2ln", b"e30.e30.c2+n", b" e30.e30.c2ln", b"e30.e30.c2ln\n",
                                  b"\xff.e30.c2ln", b"e.e30.c2ln"])
def test_parse_jws_rejects(data):
    with pytest.raises(pix.CheckFailed) as e:
        pix.parse_jws(data)
    assert e.value.name == "jws-format"


@pytest.mark.parametrize("bad", ["e30=", "a+b", "a/b", "ab cd", "ab\n", "é", "a", "a b="])
def test_b64url_decode_rejects(bad):
    with pytest.raises(ValueError):
        pix.b64url_decode(bad)


def test_b64url_decode_accepts_unpadded():
    assert pix.b64url_decode("e30") == b"{}"
    assert pix.b64url_decode("_-8") == b"\xff\xef"
    assert pix.b64url_decode("") == b""


def test_tampered_payload_fails_signature():
    pki = make_pki()
    h, p, s, si = pix.parse_jws(make_jws(pki, {"v": "1.00"}))
    forged = si.split(b".")[0] + b"." + base64.urlsafe_b64encode(b'{"v":"9.00"}').rstrip(b"=")
    with pytest.raises(pix.CheckFailed) as e:
        pix.verify_signature("PS256", pix.jwk_public_key(make_jwk(pki)), forged, s)
    assert e.value.name == "signature"


def test_signature_wrong_length_and_key_type_mismatch():
    es, rs = make_pki("ES256"), make_pki("RS256")
    _, _, sig, si = pix.parse_jws(make_jws(es, {}, alg="ES256"))
    key = pix.jwk_public_key(make_jwk(es))
    pix.verify_signature("ES256", key, si, sig)
    for bad in (sig[:-1], sig + b"\0", b"", sig[:32], sig + sig):
        with pytest.raises(pix.CheckFailed) as e:
            pix.verify_signature("ES256", key, si, bad)
        assert e.value.name == "signature"
    padded = sig[:32] + b"\0" + sig[32:]  # same r, s numerically: only the length check rejects it
    with pytest.raises(pix.CheckFailed) as e:
        pix.verify_signature("ES256", key, si, padded)
    assert e.value.name == "signature"
    flipped = bytes([sig[0] ^ 1]) + sig[1:]
    with pytest.raises(pix.CheckFailed):
        pix.verify_signature("ES256", key, si, flipped)
    # alg family vs key type
    _, _, rsig, rsi = pix.parse_jws(make_jws(rs, {}, alg="RS256"))
    rkey = pix.jwk_public_key(make_jwk(rs))
    pix.verify_signature("RS256", rkey, rsi, rsig)
    for alg, k, s_, i in [("ES256", rkey, rsig, rsi), ("RS256", key, sig, si), ("PS256", key, sig, si)]:
        with pytest.raises(pix.CheckFailed) as e:
            pix.verify_signature(alg, k, i, s_)
        assert e.value.name == "signature"
    # RS signature must not verify as PS and vice versa
    with pytest.raises(pix.CheckFailed):
        pix.verify_signature("PS256", rkey, rsi, rsig)
    # ES384 signature from a P-256 key does not verify under ES384 (curve/alg mismatch)
    with pytest.raises(pix.CheckFailed):
        pix.verify_signature("ES384", key, si, sig + sig[:16])


def test_ps256_requires_digest_size_salt():
    pki = make_pki("PS256")
    si = b"e30.e30"
    h = hashes.SHA256()
    key = pix.jwk_public_key(make_jwk(pki))
    pix.verify_signature("PS256", key, si, pki.sign_key.sign(si, padding.PSS(padding.MGF1(h), 32), h))
    for salt in (0, 20, 64):
        sig = pki.sign_key.sign(si, padding.PSS(padding.MGF1(h), salt), h)
        with pytest.raises(pix.CheckFailed) as e:
            pix.verify_signature("PS256", key, si, sig)
        assert e.value.name == "signature"


def test_select_jwk_failures():
    pki = make_pki(); jwk = make_jwk(pki); h = {"kid": "k1", "x5t": jwk["x5t"]}
    no_x5c = {k: v for k, v in jwk.items() if k != "x5c"}
    for jwks, header in [({"keys": [jwk]}, {**h, "kid": "other"}),
                         ({"keys": [{**jwk, "x5t": "AAAA"}]}, h),
                         ({"keys": [{**jwk, "key_ops": ["sign"]}]}, h),
                         ({"keys": [{k: v for k, v in jwk.items() if k != "key_ops"}]}, h),
                         ({"keys": [jwk, dict(jwk)]}, h),                       # duplicate kid
                         ({"keys": [no_x5c]}, h), ({"keys": [{**jwk, "x5c": []}]}, h),
                         ({"keys": [{**jwk, "kty": "EC"}]}, h),                 # kty vs alg
                         ({"keys": [{**jwk, "n": "!!"}]}, h),
                         ({"keys": "x"}, h), ({"keys": [1]}, h), ([], h),
                         ({"nokeys": []}, h)]:
        with pytest.raises(pix.CheckFailed) as e:
            pix.select_jwk(jwks, header, "PS256")
        assert e.value.name == "jwk-select"
    # x5t in header missing from jwk, and header with neither
    for header in ({"kid": "k1", "x5t#S256": "AAAA"}, {"kid": "k1"}):
        with pytest.raises(pix.CheckFailed) as e:
            pix.select_jwk({"keys": [jwk]}, header, "PS256")
        assert e.value.name == "jwk-select"


def test_select_jwk_ec_curve_must_match_alg():
    pki = make_pki("ES256"); jwk = make_jwk(pki); h = {"kid": "k1", "x5t": jwk["x5t"]}
    assert pix.select_jwk({"keys": [jwk]}, h, "ES256") is jwk
    for alg in ("ES384", "ES512", "PS256"):
        with pytest.raises(pix.CheckFailed) as e:
            pix.select_jwk({"keys": [jwk]}, h, alg)
        assert e.value.name == "jwk-select"
    with pytest.raises(pix.CheckFailed):
        pix.select_jwk({"keys": [{**jwk, "x": _int_b64u(5, 32)}]}, h, "ES256")  # point not on curve


def test_check_header():
    ok = {"jku": "https://x/y", "kid": "k", "x5t": "a"}
    pix.check_header(ok)
    pix.check_header({**{k: v for k, v in ok.items() if k != "x5t"}, "x5t#S256": "a"})
    for missing in ("jku", "kid", "x5t"):
        with pytest.raises(pix.CheckFailed) as e:
            pix.check_header({k: v for k, v in ok.items() if k != missing})
        assert e.value.name == "jws-header"


def test_thumbprint_and_key_mismatch():
    a, b = make_pki(), make_pki()
    with pytest.raises(pix.CheckFailed) as e:
        pix.check_thumbprint(a.sign_cert, {"x5t": make_jwk(b)["x5t"]})
    assert e.value.name == "x5c-thumbprint"
    with pytest.raises(pix.CheckFailed) as e:
        pix.check_jwk_matches_cert(make_jwk(b), a.sign_cert)
    assert e.value.name == "jwk-matches-cert"


def test_verify_chain_untrusted_and_expired():
    a, b = make_pki(), make_pki()
    with pytest.raises(pix.CheckFailed):
        pix.verify_chain(make_jwk(a)["x5c"], b.trust, NOW)              # broken chain
    with pytest.raises(pix.CheckFailed):
        pix.verify_chain(make_jwk(a)["x5c"], a.trust, datetime(2100, 1, 1, tzinfo=UTC))


def test_verify_chain_error_mapping_and_ku():
    pki = make_pki()
    x5c = make_jwk(pki)["x5c"]
    pix.verify_chain(x5c, pki.trust, NOW)
    pix.verify_chain(x5c[:2], pki.trust, NOW)  # root not sent: still trusted via store
    for bad in ([], ["!!!"], ["AAAA"], [x5c[0] + "x"], x5c[1:], [x5c[1]], [5]):
        with pytest.raises(pix.CheckFailed) as e:
            pix.verify_chain(bad, pki.trust, NOW)
        assert e.value.name == "x5c-chain"
    with pytest.raises(pix.CheckFailed) as e:
        pix.verify_chain(x5c, [], NOW)
    assert e.value.name == "x5c-chain"
    # a leaf lacking digitalSignature is rejected (the site cert has no KeyUsage at all)
    site = base64.b64encode(pki.site_cert.public_bytes(serialization.Encoding.DER)).decode()
    with pytest.raises(pix.CheckFailed) as e:
        pix.verify_chain([site, *x5c[1:]], pki.trust, NOW)
    assert e.value.name == "x5c-chain"


def test_check_header_rejects_crit():
    ok = {"jku": "https://x/y", "kid": "k", "x5t": "a"}
    for crit in (["exp"], [], None, "x"):
        with pytest.raises(pix.CheckFailed) as e:
            pix.check_header({**ok, "crit": crit})
        assert e.value.name == "jws-header"


def test_verify_chain_rejects_ca_signing_cert():
    pki = make_pki(sign_ca=True)
    with pytest.raises(pix.CheckFailed) as e:
        pix.verify_chain(make_jwk(pki)["x5c"], pki.trust, NOW)
    assert e.value.name == "x5c-chain"


def test_verify_chain_signing_cert_without_basic_constraints_ok():
    pki = make_pki(sign_bc=False)
    with pytest.raises(x509.ExtensionNotFound):
        pki.sign_cert.extensions.get_extension_for_class(x509.BasicConstraints)
    pix.verify_chain(make_jwk(pki)["x5c"], pki.trust, NOW)


def test_verify_chain_eku_handling():
    sa = [ExtendedKeyUsageOID.SERVER_AUTH]
    for kw in ({"inter_eku": sa}, {"sign_eku": sa}, {"inter_eku": [ExtendedKeyUsageOID.CODE_SIGNING]}):
        pki = make_pki(**kw)
        pix.verify_chain(make_jwk(pki)["x5c"], pki.trust, NOW)
    pki = make_pki(inter_eku=sa, inter_ca=False)  # intermediate not a CA: still rejected
    with pytest.raises(pix.CheckFailed) as e:
        pix.verify_chain(make_jwk(pki)["x5c"], pki.trust, NOW)
    assert e.value.name == "x5c-chain"
    a, b = make_pki(inter_eku=sa), make_pki(inter_eku=sa)  # still must reach the trust store
    with pytest.raises(pix.CheckFailed):
        pix.verify_chain(make_jwk(a)["x5c"], b.trust, NOW)


def test_parse_jws_deeply_nested_header():
    deep = _b64u(b"[" * 100000 + b"]" * 100000)
    with pytest.raises(pix.CheckFailed) as e:
        pix.parse_jws(f"{deep}.e30.c2ln".encode())
    assert e.value.name == "jws-format"


def test_select_jwk_rejects_small_rsa():
    key = rsa.generate_private_key(65537, 1024)
    n = key.public_key().public_numbers()
    jwk = {"kid": "k1", "kty": "RSA", "n": _int_b64u(n.n), "e": _int_b64u(n.e),
           "key_ops": ["verify"], "x5c": ["AA=="], "x5t": "AAAA"}
    with pytest.raises(pix.CheckFailed) as e:
        pix.select_jwk({"keys": [jwk]}, {"kid": "k1", "x5t": "AAAA"}, "PS256")
    assert e.value.name == "jwk-select"


def test_rsa_key_pool_gives_consecutive_pkis_distinct_keys():
    a, b = make_pki("RS256"), make_pki("PS256")
    assert a.sign_cert.public_key().public_numbers() != b.sign_cert.public_key().public_numbers()


def test_make_jws_alg_override_and_delete():
    pki = make_pki()
    h, *_ = pix.parse_jws(make_jws(pki, {}, alg="PS256", alg_override="none", kid=None))
    assert h["alg"] == "none" and "kid" not in h


# ---- verify_dynamic: tests ----

DER = serialization.Encoding.DER


def run_verify(pki=None, payload=None, location="pix.example.com/cob/abc",
               content_type="application/jose", body=None, resp_kw=None, qr_txid="***", **jws_kw):
    pki = pki or make_pki()
    payload = payload or {"txid": "t1", "status": "ATIVA", "chave": "k",
                          "calendario": {"criacao": "2026-12-23T10:00:00Z", "expiracao": 3600}}
    resp = pix.Response(make_jws(pki, payload, **jws_kw) if body is None else body, content_type,
                        [pki.site_cert.public_bytes(DER)], "TLSv1.3")
    for k, v in (resp_kw or {}).items():
        setattr(resp, k, v)
    jwks = json.dumps({"keys": [make_jwk(pki)]}).encode()
    return pix.verify_dynamic(location, resp, lambda url: jwks, pki.trust, NOW, qr_txid)


def status(report): return {c.name: c.status for c in report.checks}


def test_verify_all_pass():
    r = run_verify()
    s = status(r)
    assert s.pop("site-cert-registered") == "SKIPPED"
    assert set(s.values()) == {"PASS"} and r.trusted and not r.failed
    assert list(status(r)) == ["tls", "site-cert-ev", "site-cert-no-wildcard", "site-cert-registered",
        "content-type", "jws-format", "jws-alg", "jws-header", "jku-host", "jwk-select",
        "x5c-thumbprint", "jwk-matches-cert", "x5c-chain", "signature",
        "payload-txid", "payload-status", "payload-expiry", "payload-key"]
    assert r.payload["txid"] == "t1"


def test_verify_jku_other_host_cascades():
    r = run_verify(jku="https://evil.example.net/jwks")
    s = status(r)
    assert s["jku-host"] == "FAIL"
    assert s["jwk-select"] == s["signature"] == s["payload-status"] == "SKIPPED"
    assert not r.trusted and r.payload is None
    assert [c for c in r.checks if c.name == "signature"][0].detail == "skipped: jku-host failed"


@pytest.mark.parametrize("jku", ["https://pix.example.com:8443/jwks", "https://u:p@pix.example.com/jwks",
                                 "https://u@pix.example.com/jwks", "http://pix.example.com/jwks",
                                 "https://pix.example.com:bad/jwks", "//pix.example.com/jwks"])
def test_verify_jku_host_rejects(jku):
    r = run_verify(jku=jku)
    assert status(r)["jku-host"] == "FAIL" and not r.trusted


def test_verify_jku_host_accepts_443_and_case():
    assert status(run_verify(jku="https://PIX.Example.com:443/jwks"))["signature"] == "PASS"


@pytest.mark.parametrize("kw, check", [
    (dict(alg_override="none"), "jws-alg"),
    (dict(kid="nope"), "jwk-select"),
    (dict(x5t=None), "jws-header"),
    (dict(jku=5), "jws-header"),
])
def test_verify_header_failures(kw, check):
    assert status(run_verify(**kw))[check] == "FAIL"


def test_verify_site_cert_failures_do_not_block_signature():
    r = run_verify(pki=make_pki(ev=False, wildcard=True))
    s = status(r)
    assert s["site-cert-ev"] == s["site-cert-no-wildcard"] == "FAIL" and s["signature"] == "PASS"
    assert r.failed and not r.trusted  # trusted means signature PASS and no FAIL anywhere


def test_verify_empty_peer_chain_and_garbage_leaf():
    for chain in ([], [b"junk"]):
        s = status(run_verify(resp_kw={"peer_chain": chain}))
        assert s["site-cert-ev"] == s["site-cert-no-wildcard"] == "FAIL" and s["signature"] == "PASS"


def test_verify_tls_version():
    assert status(run_verify(resp_kw={"tls_version": "TLSv1.1"}))["tls"] == "FAIL"
    assert status(run_verify(resp_kw={"tls_version": "TLSv1.2"}))["tls"] == "PASS"


def test_verify_body_trailing_newline():
    pki = make_pki()
    body = make_jws(pki, {"txid": "t"})
    r = run_verify(pki=pki, body=body + b"\r\n")
    assert r.trusted


def test_verify_payload_warnings():
    r = run_verify(payload={"txid": "t1", "status": "CONCLUIDA", "chave": "k",
                            "calendario": {"criacao": "2026-12-20T00:00:00Z", "expiracao": 60}})
    s = status(r)
    assert s["payload-status"] == s["payload-expiry"] == "WARN" and not r.failed


def test_verify_non_object_payload_is_untrusted_content_but_signed():
    for pl in ([], "x", 5, None):
        pki = make_pki()
        h = {"alg": "PS256", "jku": "https://pix.example.com/jwks", "kid": "k1", "x5t": make_jwk(pki)["x5t"]}
        si = (_b64u(json.dumps(h).encode()) + "." + _b64u(json.dumps(pl).encode())).encode()
        hh = hashes.SHA256()
        sig = pki.sign_key.sign(si, padding.PSS(padding.MGF1(hh), 32), hh)
        r = run_verify(pki=pki, body=si + b"." + _b64u(sig).encode())
        s = status(r)
        assert s["signature"] == "PASS" and not r.trusted and r.payload is None
        assert s["payload-txid"] == "FAIL" and s["payload-status"] == s["payload-key"] == "SKIPPED"


def test_verify_txid_check():
    pl = {"txid": "t1", "status": "ATIVA", "chave": "k", "calendario": {"criacao": "2026-12-23T10:00:00Z"}}
    assert status(run_verify(payload=pl, qr_txid="t1"))["payload-txid"] == "PASS"
    assert status(run_verify(payload=pl, qr_txid="t2"))["payload-txid"] == "WARN"
    assert status(run_verify(payload={**pl, "txid": ""}))["payload-txid"] == "WARN"
    assert status(run_verify(payload={**pl, "txid": 7}))["payload-txid"] == "WARN"


def test_verify_expiry_never_raises():
    base = {"txid": "t", "status": "ATIVA", "chave": "k"}
    for cal in (None, {}, {"criacao": 5}, {"criacao": "garbage"}, {"criacao": "2026-12-23T10:00:00Z", "expiracao": "x"},
                {"criacao": "2026-12-23T10:00:00Z", "expiracao": 10**30}, {"criacao": "2026-12-23T10:00:00Z", "expiracao": True}):
        r = run_verify(payload={**base, "calendario": cal})
        assert status(r)["payload-expiry"] == "WARN" and r.trusted
    naive = {**base, "calendario": {"criacao": "2026-12-23T10:00:00"}}  # naive => UTC, default 24h
    assert status(run_verify(payload=naive))["payload-expiry"] == "PASS"


def test_verify_cobv_expiry_and_rec_skips():
    pl = {"txid": "t", "status": "ATIVA", "chave": "k",
          "calendario": {"dataDeVencimento": "2026-12-01", "validadeAposVencimento": 30}}
    assert status(run_verify(payload=pl, location="pix.example.com/cobv/x"))["payload-expiry"] == "PASS"
    pl["calendario"]["validadeAposVencimento"] = 5
    assert status(run_verify(payload=pl, location="pix.example.com/cobv/x"))["payload-expiry"] == "WARN"
    assert status(run_verify(location="pix.example.com/rec/x"))["payload-status"] == "SKIPPED"


def test_verify_content_type():
    assert status(run_verify(content_type="text/plain"))["content-type"] == "WARN"
    assert status(run_verify(content_type="application/jose; charset=utf-8"))["content-type"] == "PASS"


def test_verify_bad_jwks_bytes_and_fetch_error():
    pki = make_pki()
    resp = pix.Response(make_jws(pki, {}), "application/jose", [], "TLSv1.3")
    for raw in (b"not json", b"[]", b"\xff"):
        r = pix.verify_dynamic("pix.example.com/cob/a", resp, lambda u: raw, pki.trust, NOW)
        assert status(r)["jwk-select"] == "FAIL" and not r.trusted
    def boom(u): raise pix.PixError("down", pix.EXIT_NETWORK)
    with pytest.raises(pix.PixError):
        pix.verify_dynamic("pix.example.com/cob/a", resp, boom, pki.trust, NOW)


def test_verify_fetch_not_called_when_jku_fails():
    pki = make_pki()
    resp = pix.Response(make_jws(pki, {}, jku="https://evil.example.net/j"), "application/jose", [], "TLSv1.3")
    def boom(u): raise AssertionError("fetched")
    assert status(pix.verify_dynamic("pix.example.com/cob/a", resp, boom, pki.trust, NOW))["jku-host"] == "FAIL"


def test_verify_untrusted_chain_and_wrong_key_not_trusted():
    a, b = make_pki(), make_pki()
    resp = pix.Response(make_jws(a, {"txid": "t"}), "application/jose", [], "TLSv1.3")
    jwks = json.dumps({"keys": [make_jwk(a)]}).encode()
    r = pix.verify_dynamic("pix.example.com/cob/a", resp, lambda u: jwks, b.trust, NOW)
    assert status(r)["x5c-chain"] == "FAIL" and not r.trusted
    # JWK key swapped for another key but a's x5c: must fail jwk-matches-cert
    bad = {**make_jwk(a), **{k: v for k, v in make_jwk(b).items() if k in ("n", "e")}}
    r = pix.verify_dynamic("pix.example.com/cob/a", resp, lambda u: json.dumps({"keys": [bad]}).encode(), a.trust, NOW)
    assert status(r)["jwk-matches-cert"] == "FAIL" and not r.trusted


def _dup_extension_leaf(pki) -> bytes:
    pols = pki.site_cert.extensions.get_extension_for_class(x509.CertificatePolicies).value
    fake = x509.ObjectIdentifier("2.5.29.33")  # same encoded length as certificatePolicies (2.5.29.32)
    b = (x509.CertificateBuilder().subject_name(pki.site_cert.subject).issuer_name(pki.inter.subject)
         .public_key(pki.site_key.public_key()).serial_number(1)
         .not_valid_before(datetime(2020, 1, 1)).not_valid_after(datetime(2099, 1, 1))
         .add_extension(pols, False)
         .add_extension(x509.UnrecognizedExtension(fake, pols.public_bytes()), False))
    der = b.sign(pki.site_key, hashes.SHA256()).public_bytes(DER)
    assert der.count(b"\x55\x1d\x21") == 1
    return der.replace(b"\x55\x1d\x21", b"\x55\x1d\x20")


def test_verify_duplicate_extension_site_cert_does_not_crash():
    pki = make_pki()
    leaf = _dup_extension_leaf(pki)
    with pytest.raises(x509.DuplicateExtension):
        x509.load_der_x509_certificate(leaf).extensions
    r = run_verify(pki=pki, resp_kw={"peer_chain": [leaf]})
    s = status(r)
    assert s["site-cert-ev"] == s["site-cert-no-wildcard"] == "FAIL" and s["signature"] == "PASS"
    assert not r.trusted


def test_verify_rec_payload_parsed_but_content_checks_skipped():
    r = run_verify(location="pix.example.com/rec/x", payload={"idRec": "R1"})
    s = status(r)
    assert r.trusted and r.payload == {"idRec": "R1"}
    assert s["payload-status"] == s["payload-expiry"] == s["payload-key"] == s["payload-txid"] == "SKIPPED"
    assert [c for c in r.checks if c.name == "payload-key"][0].detail == "not applicable to recurrence payloads"


def test_verify_rec_non_object_payload():
    pki = make_pki()
    h = {"alg": "PS256", "jku": "https://pix.example.com/jwks", "kid": "k1", "x5t": make_jwk(pki)["x5t"]}
    si = (_b64u(json.dumps(h).encode()) + "." + _b64u(b"[]")).encode()
    hh = hashes.SHA256()
    sig = pki.sign_key.sign(si, padding.PSS(padding.MGF1(hh), 32), hh)
    r = run_verify(pki=pki, location="pix.example.com/rec/x", body=si + b"." + _b64u(sig).encode())
    assert not r.trusted and r.payload is None and status(r)["payload-txid"] == "FAIL"


def _assert_untrusted_signature(r):
    s = status(r)
    assert s["signature"] == "FAIL" and not r.trusted and r.payload is None
    assert s["x5c-chain"] == "PASS"
    for n in ("payload-txid", "payload-status", "payload-expiry", "payload-key"):
        c = [c for c in r.checks if c.name == n][0]
        assert (c.status, c.detail) == ("SKIPPED", "skipped: signature failed")


def test_verify_tampered_payload_is_untrusted():
    pki = make_pki()
    h, p, sig, si = pix.parse_jws(make_jws(pki, {"txid": "t1", "chave": "k"}))
    forged = si.split(b".")[0] + b"." + _b64u(b'{"txid":"t1","chave":"evil"}').encode()
    _assert_untrusted_signature(run_verify(pki=pki, body=forged + b"." + _b64u(sig).encode()))


def test_verify_wrong_signer_same_key_type_is_untrusted():
    pki, other = make_pki(), make_pki()
    assert type(pki.sign_key) is type(other.sign_key)
    jws = make_jws(pki, {"txid": "t1"})
    si, _, _ = jws.rpartition(b".")
    hh = hashes.SHA256()
    sig = other.sign_key.sign(si, padding.PSS(padding.MGF1(hh), 32), hh)
    _assert_untrusted_signature(run_verify(pki=pki, body=si + b"." + _b64u(sig).encode()))


def test_verify_step_name_mismatch_is_a_programming_error():
    with pytest.raises(AssertionError):
        pix._run_step("jws-alg", lambda: (_ for _ in ()).throw(pix.CheckFailed("signature", "x")))


def _unknown_spki_jwk(pki) -> dict:
    """JWK whose x5c[0] has an unknown SPKI algorithm OID (x5t updated, JWK key unchanged)."""
    der = pki.sign_cert.public_bytes(DER)
    rsa_oid = bytes.fromhex("06092A864886F70D010101")  # rsaEncryption
    assert der.count(rsa_oid) == 1
    bad = der.replace(rsa_oid, bytes.fromhex("06092A864886F70D01017F"))
    jwk = make_jwk(pki)
    jwk["x5c"] = [base64.b64encode(bad).decode()] + jwk["x5c"][1:]
    jwk["x5t"] = _b64u(hashlib.sha1(bad).digest())
    return jwk


def test_verify_unknown_spki_algorithm_is_a_failed_check():
    pki = make_pki("PS256")
    jwk = _unknown_spki_jwk(pki)
    resp = pix.Response(make_jws(pki, {"txid": "t"}, x5t=jwk["x5t"]), "application/jose",
                        [pki.site_cert.public_bytes(DER)], "TLSv1.3")
    r = pix.verify_dynamic("pix.example.com/cob/a", resp, lambda u: json.dumps({"keys": [jwk]}).encode(),
                           pki.trust, NOW)
    s = status(r)
    assert s["x5c-thumbprint"] == "PASS" and s["jwk-matches-cert"] == "FAIL"
    assert s["x5c-chain"] == s["signature"] == "SKIPPED" and not r.trusted


def test_primitives_map_unknown_spki_algorithm():
    pki = make_pki("PS256")
    jwk = _unknown_spki_jwk(pki)
    cert = x509.load_der_x509_certificate(base64.b64decode(jwk["x5c"][0]))
    with pytest.raises(pix.CheckFailed) as e:
        pix.check_jwk_matches_cert(jwk, cert)
    assert e.value.name == "jwk-matches-cert"
    with pytest.raises(pix.CheckFailed) as e:
        pix.verify_chain(jwk["x5c"], pki.trust, NOW)
    assert e.value.name == "x5c-chain"


def test_cli_unknown_spki_algorithm_reports_and_exits_2(monkeypatch, capsys):
    pki = make_pki("PS256")
    jwk = _unknown_spki_jwk(pki)
    resp = pix.Response(make_jws(pki, {"txid": "t"}, x5t=jwk["x5t"]), "application/jose",
                        [pki.site_cert.public_bytes(DER)], "TLSv1.3")
    monkeypatch.setattr(pix, "fetch_jws", lambda loc, params=None, **kw: resp)
    monkeypatch.setattr(pix, "fetch_jwks", lambda jku, **kw: json.dumps({"keys": [jwk]}).encode())
    monkeypatch.setattr(pix, "load_trust_store", lambda: pki.trust)
    code = pix.PixCode(name="N", city="C", url="pix.example.com/cob/abc").encode()
    assert pix.main(["decode", code]) == 2
    out = capsys.readouterr().out
    assert "[FAIL] jwk-matches-cert" in out and "UNTRUSTED: signature not verified" in out


def test_run_step_maps_unexpected_exceptions_to_fail():
    c = pix._run_step("signature", lambda: 1 / 0)
    assert (c.name, c.status, c.detail) == ("signature", "FAIL", "ZeroDivisionError: division by zero")
    def network(): raise pix.PixError("down", pix.EXIT_NETWORK)
    with pytest.raises(pix.PixError):  # network errors still abort with exit 3
        pix._run_step("jwk-select", network)
    def assertion(): raise AssertionError("bug")
    with pytest.raises(AssertionError):
        pix._run_step("jwk-select", assertion)


def test_check_host_homolog():
    assert pix.check_host("qrcode-h.banco.com.br/x", False).status == "FAIL"
    assert pix.check_host("qrcode-h.banco.com.br/x", True).status == "WARN"
    assert pix.check_host("qrcode.banco.com.br/x", False).status == "PASS"
    assert pix.check_host("QRCODE-H.banco.com.br:8443/x", False).status == "FAIL"


def test_location_kind():
    assert pix.location_kind("h.com/cobv/x") == "cobv"
    assert pix.location_kind("h.com/pix/rec/x") == "rec"
    assert pix.location_kind("h.com/cob/x") == "cob"


@pytest.mark.skipif(not (os.environ.get("SSL_CERT_FILE") or Path("/etc/ssl/certs").exists()),
                    reason="no system CA store")
def test_load_trust_store_nonempty():
    assert len(pix.load_trust_store()) > 10


def test_load_trust_store_env_and_empty(tmp_path, monkeypatch):
    pki = make_pki()
    pem = pki.root.public_bytes(serialization.Encoding.PEM)
    (tmp_path / "a.pem").write_bytes(pem + pem)
    (tmp_path / "junk.crt").write_bytes(b"not a cert")
    d = tmp_path / "dir"; d.mkdir()
    (d / "hash.0").symlink_to(tmp_path / "a.pem")
    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "a.pem"))
    monkeypatch.setenv("SSL_CERT_DIR", str(d))
    assert len(pix.load_trust_store()) >= 1
    assert pki.root in pix.load_trust_store()
    empty = tmp_path / "empty"; empty.mkdir()
    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "junk.crt"))
    monkeypatch.setenv("SSL_CERT_DIR", str(empty))
    monkeypatch.setattr(pix.ssl, "get_default_verify_paths",
                        lambda: type("P", (), {"cafile": None, "capath": None})())
    with pytest.raises(pix.PixError) as e:
        pix.load_trust_store()
    assert e.value.exit_code == pix.EXIT_NETWORK


# ---- fetch ----

@contextlib.contextmanager
def tls_server(pki, routes):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            route = routes.get(self.path, (404, {}, b""))
            if callable(route):  # custom behaviour, e.g. a slow body
                return route(self)
            status, headers, body = route
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            if "Content-Length" not in headers:
                self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    with tempfile.TemporaryDirectory() as d:
        chain, key = Path(d, "chain.pem"), Path(d, "key.pem")
        chain.write_bytes(b"".join(c.public_bytes(serialization.Encoding.PEM) for c in (pki.site_cert, pki.inter)))
        key.write_bytes(pki.site_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                   serialization.NoEncryption()))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(chain, key)
    class Server(http.server.ThreadingHTTPServer):
        def handle_error(self, request, client_address):  # clients abort on purpose in some tests
            pass

    srv = Server(("127.0.0.1", 0), Handler)
    srv.daemon_threads = True
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield srv.server_address[1]
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(5)


def client_ctx(pki):
    return ssl.create_default_context(cadata=pki.root.public_bytes(serialization.Encoding.PEM).decode())


def test_https_get_ok_returns_chain():
    pki = make_pki(site_host="localhost")
    with tls_server(pki, {"/p": (200, {"Content-Type": "application/jose"}, b"abc")}) as port:
        r = pix.https_get(f"https://localhost:{port}/p", "application/jose", context=client_ctx(pki))
    assert (r.body, r.content_type, r.tls_version in ("TLSv1.2", "TLSv1.3")) == (b"abc", "application/jose", True)
    assert r.peer_chain[0] == pki.site_cert.public_bytes(DER)
    assert r.peer_chain[1] == pki.inter.public_bytes(DER)


@pytest.mark.parametrize("route, match", [((302, {"Location": "/x"}, b""), "302"),
                                          ((200, {}, b"x" * 2048), "large")])
def test_https_get_errors(route, match):
    pki = make_pki(site_host="localhost")
    with tls_server(pki, {"/p": route}) as port:
        with pytest.raises(pix.PixError, match=match) as e:
            pix.https_get(f"https://localhost:{port}/p", "x", context=client_ctx(pki), max_bytes=1024)
    assert e.value.exit_code == pix.EXIT_NETWORK


@pytest.mark.parametrize("route", [(302, {"Location": "/x"}, b""), (200, {}, b"x" * 2048),
                                   (200, {"Content-Length": "2048"}, b"")])
def test_https_get_error_paths_close_the_socket(route):
    pki = make_pki(site_host="localhost")
    with tls_server(pki, {"/p": route}) as port, warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        cycle = []
        try:
            pix.https_get(f"https://localhost:{port}/p", "x", context=client_ctx(pki), max_bytes=1024)
        except pix.PixError as e:
            cycle += [e, cycle]  # free the traceback's frames via the cyclic GC, as pytest.raises does
        assert cycle, "expected PixError"
        del cycle
        gc.collect()
    assert [str(w.message) for w in caught if issubclass(w.category, ResourceWarning)] == []


def test_https_get_untrusted_cert():
    pki, other = make_pki(site_host="localhost"), make_pki()
    with tls_server(pki, {"/p": (200, {}, b"")}) as port:
        with pytest.raises(pix.PixError) as e:
            pix.https_get(f"https://localhost:{port}/p", "x", context=client_ctx(other))
    assert e.value.exit_code == pix.EXIT_NETWORK


def test_https_get_content_length_too_large_rejected_early():
    pki = make_pki(site_host="localhost")
    # Content-Length claims 2048 but no body follows: only the header check can yield "large".
    routes = {"/p": (200, {"Content-Length": "2048"}, b"")}
    with tls_server(pki, routes) as port:
        with pytest.raises(pix.PixError, match="large") as e:
            pix.https_get(f"https://localhost:{port}/p", "x", context=client_ctx(pki), max_bytes=10)
    assert e.value.exit_code == pix.EXIT_NETWORK


def test_https_get_total_deadline_stops_a_slow_drip():
    pki = make_pki(site_host="localhost")

    def drip(handler):  # 1000 bytes, one every 50 ms: each read is fast, the whole body is not
        handler.send_response(200)
        handler.send_header("Content-Length", "1000")
        handler.end_headers()
        for _ in range(1000):
            handler.wfile.write(b"x")
            time.sleep(0.05)
    with tls_server(pki, {"/p": drip}) as port:
        start = time.monotonic()
        with pytest.raises(pix.PixError, match="timed out") as e:
            pix.https_get(f"https://localhost:{port}/p", "x", context=client_ctx(pki), deadline=0.5)
        assert time.monotonic() - start < 2
    assert e.value.exit_code == pix.EXIT_NETWORK


def test_https_get_total_deadline_stops_slow_headers():
    pki = make_pki(site_host="localhost")

    def drip(handler):  # each header byte arrives well within the per-read timeout
        handler.wfile.write(b"HTTP/1.1 200 OK\r\n")
        for _ in range(40):
            handler.wfile.write(b"X")
            handler.wfile.flush()
            time.sleep(0.05)
        handler.wfile.write(b": y\r\nContent-Length: 2\r\n\r\nok")
    with tls_server(pki, {"/p": drip}) as port:
        start = time.monotonic()
        with pytest.raises(pix.PixError, match=r"over 0\.5 s") as e:
            pix.https_get(f"https://localhost:{port}/p", "x", context=client_ctx(pki), timeout=5, deadline=0.5)
        assert time.monotonic() - start < 1.5
    assert e.value.exit_code == pix.EXIT_NETWORK


def test_https_get_total_deadline_stops_a_stalled_handshake():
    with socket.create_server(("127.0.0.1", 0)) as srv:  # accepts TCP, never speaks TLS
        port = srv.getsockname()[1]
        start = time.monotonic()
        with pytest.raises(pix.PixError, match=r"over 0\.5 s"):
            pix.https_get(f"https://localhost:{port}/p", "x", timeout=5, deadline=0.5)
        assert time.monotonic() - start < 1.5


def test_https_get_deadline_never_returns_a_truncated_body():
    pki = make_pki(site_host="localhost")

    def drip(handler):  # no Content-Length: the body ends when the connection closes
        handler.send_response(200)
        handler.end_headers()
        for _ in range(40):
            handler.wfile.write(b"x")
            handler.wfile.flush()
            time.sleep(0.05)
    with tls_server(pki, {"/p": drip}) as port:
        with pytest.raises(pix.PixError, match="timed out"):
            pix.https_get(f"https://localhost:{port}/p", "x", context=client_ctx(pki), timeout=5, deadline=0.5)


def test_https_get_reads_body_in_chunks_up_to_the_cap():
    pki = make_pki(site_host="localhost")
    body = os.urandom(200_000)  # several 64 KiB reads
    with tls_server(pki, {"/p": (200, {}, body)}) as port:
        assert pix.https_get(f"https://localhost:{port}/p", "x", context=client_ctx(pki)).body == body
        with pytest.raises(pix.PixError, match="large"):
            pix.https_get(f"https://localhost:{port}/p", "x", context=client_ctx(pki), max_bytes=100_000)


def test_https_get_missing_content_type_is_empty_and_query_sent():
    pki = make_pki(site_host="localhost")
    with tls_server(pki, {"/p?a=1": (200, {}, b"q")}) as port:
        r = pix.https_get(f"https://localhost:{port}/p?a=1", "x", context=client_ctx(pki))
    assert (r.body, r.content_type) == (b"q", "")


def test_https_get_sends_accept_and_user_agent():
    pki = make_pki(site_host="localhost")
    seen = {}

    orig = http.client.HTTPSConnection.request

    def spy(self, method, url, body=None, headers={}, **kw):
        seen.update(headers)
        return orig(self, method, url, body, headers, **kw)
    with tls_server(pki, {"/": (200, {}, b"")}) as port:
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(http.client.HTTPSConnection, "request", spy)
            pix.https_get(f"https://localhost:{port}", "application/jose", context=client_ctx(pki))
    assert seen == {"Accept": "application/jose", "User-Agent": "pix.py"}


def test_https_get_enforces_tls12_minimum_without_lowering():
    pki = make_pki(site_host="localhost")
    low = client_ctx(pki)
    low.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    strict = client_ctx(pki)
    strict.minimum_version = ssl.TLSVersion.TLSv1_3
    with tls_server(pki, {"/": (200, {}, b"")}) as port:
        pix.https_get(f"https://localhost:{port}/", "x", context=low)
        assert low.minimum_version == ssl.TLSVersion.TLSv1_2
        pix.https_get(f"https://localhost:{port}/", "x", context=strict)
        assert strict.minimum_version == ssl.TLSVersion.TLSv1_3


@pytest.mark.parametrize("url", ["http://localhost/p", "ftp://localhost/p", "https://u:p@localhost/p",
                                 "https://u@localhost/p", "https://local host/p", "https://localhost/p\tq",
                                 "https://localhost/p\nq", " https://localhost/p", "https://localhost/\x7f",
                                 "https://localhost/\x00", "localhost/p", "https:///p",
                                 "https://localhost:1/\u00e9"])
def test_https_get_rejects_bad_urls_before_connecting(url, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("must not connect")
    monkeypatch.setattr(http.client, "HTTPSConnection", boom)
    with pytest.raises(pix.PixError) as e:
        pix.https_get(url, "x")
    assert e.value.exit_code == pix.EXIT_NETWORK


@pytest.mark.parametrize("url", ["https://" + "a" * 64 + ".example/x", "https://a..b/x"])
def test_https_get_bad_idna_host_is_network_error(url):
    with pytest.raises(pix.PixError) as e:
        pix.https_get(url, "x")
    assert e.value.exit_code == pix.EXIT_NETWORK


def test_https_get_connection_refused_names_host():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    with pytest.raises(pix.PixError, match="127.0.0.1") as e:
        pix.https_get(f"https://127.0.0.1:{port}/", "x", timeout=2)
    assert e.value.exit_code == pix.EXIT_NETWORK


def test_https_get_http_exception_mapped(monkeypatch):
    class Boom:
        _create_connection = None  # https_get wraps it to watch the socket; request() fails first
        def __init__(self, *a, **k): pass
        def request(self, *a, **k): raise http.client.RemoteDisconnected("bye")
        def close(self): pass
    monkeypatch.setattr(http.client, "HTTPSConnection", Boom)
    with pytest.raises(pix.PixError, match="example.com") as e:
        pix.https_get("https://example.com/", "x")
    assert e.value.exit_code == pix.EXIT_NETWORK


def test_fetch_jws_and_jwks(monkeypatch):
    calls = []
    monkeypatch.setattr(pix, "https_get", lambda url, accept, **kw: calls.append((url, accept)) or
                        pix.Response(b"B", "", [], "TLSv1.3"))
    assert pix.fetch_jws("pix.example.com/cob/abc", {"a": "b c"}).body == b"B"
    assert pix.fetch_jws("pix.example.com/cob/abc").body == b"B"
    assert pix.fetch_jwks("https://pix.example.com/jwks") == b"B"
    assert calls == [("https://pix.example.com/cob/abc?a=b+c", "application/jose"),
                     ("https://pix.example.com/cob/abc", "application/jose"),
                     ("https://pix.example.com/jwks", "application/json")]


def test_fetch_jws_validates_location(monkeypatch):
    monkeypatch.setattr(pix, "https_get", lambda *a, **k: pytest.fail("must not fetch"))
    with pytest.raises(pix.PixError):
        pix.fetch_jws("https://pix.example.com/x")


@pytest.mark.parametrize("jku", [" https://pix.example.com/jwks", "https://pix.exa\tmple.com/jwks",
                                 "https://pix.example.com/jw\nks", "https://pix.example.com/jwks\x7f",
                                 "https://pix.example.com/jwks ",
                                 "https://pix.example.com/j\u00e9", "https://p\u00edx.example.com/jwks"])
def test_verify_jku_host_rejects_whitespace_and_control(jku):
    pki = make_pki()
    resp = pix.Response(make_jws(pki, {}, jku=jku), "application/jose", [], "TLSv1.3")
    def boom(url):
        raise AssertionError("must not fetch")
    r = pix.verify_dynamic("pix.example.com/cob/a", resp, boom, pki.trust, NOW)
    assert status(r)["jku-host"] == "FAIL" and not r.trusted


# ---- online decode ----

def fake_online(monkeypatch, pki, payload, seen):
    def fetch_jws(loc, params=None, **kw):
        seen.append((loc, params))
        return pix.Response(make_jws(pki, payload), "application/jose",
                            [pki.site_cert.public_bytes(serialization.Encoding.DER)], "TLSv1.3")
    monkeypatch.setattr(pix, "fetch_jws", fetch_jws)
    monkeypatch.setattr(pix, "fetch_jwks", lambda jku, **kw: json.dumps({"keys": [make_jwk(pki)]}).encode())
    monkeypatch.setattr(pix, "load_trust_store", lambda: pki.trust)


def _good_payload():
    return {"txid": "t", "status": "ATIVA", "chave": "k",
            "calendario": {"criacao": datetime.now(UTC).isoformat(), "expiracao": 3600}}


def test_cli_online_valid(monkeypatch, capsys):
    seen = []
    fake_online(monkeypatch, make_pki(), _good_payload(), seen)
    code = pix.PixCode(name="N", city="C", url="pix.example.com/cob/abc").encode()
    assert pix.main(["decode", "--json", code]) == 0
    loc = json.loads(capsys.readouterr().out)["locations"][0]
    assert loc["trusted"] and loc["checks"][0]["name"] == "host-production"
    assert loc["payload"]["txid"] == "t"
    assert seen == [("pix.example.com/cob/abc", None)]


def test_cli_online_text_trusted(monkeypatch, capsys):
    fake_online(monkeypatch, make_pki(), _good_payload(), [])
    code = pix.PixCode(name="N", city="C", url="pix.example.com/cob/abc").encode()
    assert pix.main(["decode", code]) == 0
    out = capsys.readouterr().out
    assert "[PASS] host-production" in out
    assert "Signature verified (certificate chain validated; Pix certificate registry not checked)" in out
    assert '"status": "ATIVA"' in out and "UNTRUSTED" not in out
    assert "safe" not in out.lower() and "authentic" not in out.lower()


def test_cli_online_cobv_params(monkeypatch, capsys):
    seen = []
    fake_online(monkeypatch, make_pki(), {"txid": "t"}, seen)
    code = pix.PixCode(name="N", city="C", url="pix.example.com/cobv/abc").encode()
    pix.main(["decode", "--cod-mun", "3550308", "--dpp", "2027-01-15", code])
    assert seen == [("pix.example.com/cobv/abc", {"codMun": "3550308", "DPP": "2027-01-15"})]


def test_cli_online_security_failure(monkeypatch, capsys):
    fake_online(monkeypatch, make_pki(ev=False), {"txid": "t"}, [])
    code = pix.PixCode(name="N", city="C", url="pix.example.com/cob/abc").encode()
    assert pix.main(["decode", code]) == 2
    out = capsys.readouterr().out
    assert "[FAIL] site-cert-ev" in out
    assert "Signature verified" not in out
    assert "UNTRUSTED: signature is valid but 1 check(s) failed" in out


def test_cli_online_security_failure_json_untrusted(monkeypatch, capsys):
    fake_online(monkeypatch, make_pki(ev=False), {"txid": "t"}, [])
    code = pix.PixCode(name="N", city="C", url="pix.example.com/cob/abc").encode()
    assert pix.main(["decode", "--json", code]) == 2
    loc = json.loads(capsys.readouterr().out)["locations"][0]
    assert loc["trusted"] is False and loc["payload"] == {"txid": "t"}


def test_cli_online_failed_signature_is_untrusted(monkeypatch, capsys):
    pki = make_pki()
    fake_online(monkeypatch, pki, {"txid": "t"}, [])
    monkeypatch.setattr(pix, "load_trust_store", lambda: make_pki().trust)  # unrelated root
    code = pix.PixCode(name="N", city="C", url="pix.example.com/cob/abc").encode()
    assert pix.main(["decode", code]) == 2
    out = capsys.readouterr().out
    assert "UNTRUSTED" in out and "Signature verified" not in out


def test_cli_online_homolog_not_fetched(monkeypatch, capsys):
    seen = []
    fake_online(monkeypatch, make_pki(), {}, seen)
    code = pix.PixCode(name="N", city="C", url="qrcode-h.banco.com.br/cob/abc").encode()
    assert pix.main(["decode", code]) == 2 and seen == []
    assert "UNTRUSTED" in capsys.readouterr().out
    assert pix.main(["decode", "--json", code]) == 2 and seen == []
    loc = json.loads(capsys.readouterr().out)["locations"][0]
    assert [c["name"] for c in loc["checks"]] == ["host-production"]
    assert loc["trusted"] is False and loc["payload"] is None


def test_cli_online_network_error(monkeypatch, capsys):
    def boom(*a, **k): raise pix.PixError("connection refused", pix.EXIT_NETWORK)
    monkeypatch.setattr(pix, "fetch_jws", boom)
    monkeypatch.setattr(pix, "load_trust_store", lambda: make_pki().trust)
    assert pix.main(["decode", DYNAMIC]) == 3
    assert "error: connection refused" in capsys.readouterr().err


@pytest.mark.parametrize("args", [[], ["--offline"]])
def test_cli_static_or_offline_never_touches_network(monkeypatch, capsys, args):
    def boom(*a, **k): raise AssertionError("must not be called")
    for n in ("load_trust_store", "fetch_jws", "fetch_jwks"):
        monkeypatch.setattr(pix, n, boom)
    assert pix.main(["decode", *args, STATIC]) == 0
    assert pix.main(["decode", "--offline", DYNAMIC]) == 0


PEM = serialization.Encoding.PEM


def _only_cert_dir(monkeypatch, d: Path):
    """Make `d` (no hashed *.0 links) the only CA source, like this NixOS host's /etc/ssl/certs."""
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.setenv("SSL_CERT_DIR", str(d))
    monkeypatch.setattr(pix.ssl, "get_default_verify_paths",
                        lambda: type("P", (), {"cafile": None, "capath": None})())


def test_load_trust_store_uses_the_fallback_bundle_only_without_system_cas(tmp_path, monkeypatch):
    system, packaged = make_pki(), make_pki()
    (tmp_path / "packaged.crt").write_bytes(packaged.root.public_bytes(PEM))
    monkeypatch.setenv("PIX_FALLBACK_CA_FILE", str(tmp_path / "packaged.crt"))
    empty = tmp_path / "empty"; empty.mkdir()
    _only_cert_dir(monkeypatch, empty)
    assert pix.load_trust_store() == [packaged.root]
    full = tmp_path / "full"; full.mkdir()
    (full / "ca.crt").write_bytes(system.root.public_bytes(PEM))
    _only_cert_dir(monkeypatch, full)
    assert pix.load_trust_store() == [system.root]


def test_tls_context_trusts_exactly_the_x5c_trust_store(tmp_path, monkeypatch):
    pki = make_pki(site_host="localhost")
    (tmp_path / "ca-bundle.crt").write_bytes(pki.root.public_bytes(PEM))
    _only_cert_dir(monkeypatch, tmp_path)
    trust = pix.load_trust_store()
    ctx = pix.tls_context(trust)
    assert ctx.cert_store_stats()["x509_ca"] == len(trust) == 1
    with tls_server(pki, {"/p": (200, {}, b"ok")}) as port:
        assert pix.https_get(f"https://localhost:{port}/p", "x", context=ctx).body == b"ok"


def test_tls_context_empty_trust_is_network_error():
    with pytest.raises(pix.PixError) as e:
        pix.tls_context([])
    assert e.value.exit_code == pix.EXIT_NETWORK


@contextlib.contextmanager
def routed_to(port):
    """Send every HTTPSConnection to 127.0.0.1:port while keeping its host name for SNI/verification."""
    real = socket.create_connection
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(socket, "create_connection", lambda addr, *a, **k: real(("127.0.0.1", port), *a, **k))
        yield


def test_cli_online_end_to_end_over_local_tls(tmp_path, monkeypatch, capsys):
    pki = make_pki()  # site cert for pix.example.com, signed by pki.root
    routes = {"/cob/abc": (200, {"Content-Type": "application/jose"}, make_jws(pki, _good_payload())),
              "/jwks": (200, {"Content-Type": "application/json"},
                        json.dumps({"keys": [make_jwk(pki)]}).encode())}
    (tmp_path / "ca-bundle.crt").write_bytes(pki.root.public_bytes(PEM))
    _only_cert_dir(monkeypatch, tmp_path)
    code = pix.PixCode(name="N", city="C", url="pix.example.com/cob/abc").encode()
    with tls_server(pki, routes) as port, routed_to(port):
        rc = pix.main(["decode", "--json", code])
    cap = capsys.readouterr()
    assert rc == 0, cap.err
    loc = json.loads(cap.out)["locations"][0]
    assert loc["trusted"] and loc["payload"]["status"] == "ATIVA"
    assert {c["status"] for c in loc["checks"] if c["name"] != "site-cert-registered"} == {"PASS"}


def test_cli_composite_two_locations_in_order(monkeypatch, capsys):
    seen = []
    fake_online(monkeypatch, make_pki(), _good_payload(), seen)
    tlv = pix.tlv
    body = (tlv("00", "01") + tlv("26", tlv("00", "br.gov.bcb.pix") + tlv("25", "pix.example.com/cob/abc"))
            + tlv("52", "0000") + tlv("53", "986") + tlv("58", "BR") + tlv("59", "N") + tlv("60", "C")
            + tlv("62", tlv("05", "***"))
            + tlv("80", tlv("00", "br.gov.bcb.pix") + tlv("25", "pix.example.com/rec/xyz")) + "6304")
    code = body + pix.crc16(body)
    pix.main(["decode", "--json", code])
    locs = json.loads(capsys.readouterr().out)["locations"]
    assert [(l["location"], l["kind"]) for l in locs] == [
        ("pix.example.com/cob/abc", "cob"), ("pix.example.com/rec/xyz", "rec")]
    assert [s[0] for s in seen] == ["pix.example.com/cob/abc", "pix.example.com/rec/xyz"]


def test_cli_location_kind_follows_the_tag_not_the_path(monkeypatch, capsys):
    # 26.25 is a cob/cobv location even with a /rec/ segment; 80.25 is a rec location without one.
    fake_online(monkeypatch, make_pki(), _good_payload(), [])
    tlv = pix.tlv
    body = (tlv("00", "01") + tlv("26", tlv("00", "br.gov.bcb.pix") + tlv("25", "pix.example.com/rec/abc"))
            + tlv("52", "0000") + tlv("53", "986") + tlv("58", "BR") + tlv("59", "N") + tlv("60", "C")
            + tlv("62", tlv("05", "***"))
            + tlv("80", tlv("00", "br.gov.bcb.pix") + tlv("25", "pix.example.com/r/xyz")) + "6304")
    pix.main(["decode", "--json", body + pix.crc16(body)])
    cob, rec = json.loads(capsys.readouterr().out)["locations"]
    payload_status = lambda loc: next(c for c in loc["checks"] if c["name"] == "payload-status")
    assert (cob["kind"], payload_status(cob)["status"]) == ("cob", "PASS")
    assert (rec["kind"], payload_status(rec)["detail"]) == ("rec", "not applicable to recurrence payloads")


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, *sys.argv[1:]]))
