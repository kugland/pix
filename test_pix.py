# /// script
# requires-python = ">=3.13"
# dependencies = ["cryptography>=45", "zxing-cpp", "Pillow", "pytest"]
# [tool.uv]
# python-preference = "only-managed"
# ///
import sys
from pathlib import Path

import pytest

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


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, *sys.argv[1:]]))
