# /// script
# requires-python = ">=3.13"
# dependencies = ["cryptography>=45", "zxing-cpp", "Pillow", "pytest"]
# [tool.uv]
# python-preference = "only-managed"
# ///
import shutil
import sys
from decimal import Decimal
from pathlib import Path

import pytest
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


@pytest.mark.parametrize("text", ["0", "-1", "1.234,56", "1.005", "abc", "99999999999.00"])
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


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, *sys.argv[1:]]))
