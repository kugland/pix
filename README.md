# pix

A command-line tool to encode and decode Brazilian Pix BR Codes (the
"copia e cola" strings behind Pix QR codes).

- **encode** builds a static (`--key`) or dynamic (`--url`) BR Code, and can
  also render it as a QR code in the terminal or as a PNG/SVG file.
- **decode** reads a BR Code from the command line, stdin or a QR image,
  checks its CRC and fields, and shows its TLV structure. For dynamic and
  composite (Pix Automático) codes it fetches the receiver's signed payload
  over HTTPS and verifies it following the Banco Central security manual:
  TLS, EV site certificate, JWS signature, JWK/x5c certificate chain, and the
  payload's txid, status and expiry. Use `--offline` to skip the fetch.

The check that the site certificate is registered with Pix is always skipped,
because that registry is available only to Pix participants.

## Disclaimer

This was written quickly, with the help of Claude Opus 5.5, mainly for my
personal use. It might contain bugs. Do not rely on it as your only check
before paying anyone.

## Usage

```sh
pix encode --key 123e4567-e12b-12d1-a456-426655440000 \
  --name "Fulano de Tal" --city BRASILIA --amount 12.34 --qr

pix decode '00020126580014br.gov.bcb.pix0136123e4567-e12b-12d1-a456-4266554400005204000053039865802BR5913Fulano de Tal6008BRASILIA62070503***63041D3D'
pix decode --image qr.png --json
```

Run `pix COMMAND --help` for all options.

Exit codes: `0` success, `1` invalid input, `2` a security check failed (the
payload, if any, is shown as UNTRUSTED), `3` network or TLS error.

## Running it

With Nix:

```sh
nix run . -- decode --image qr.png
nix build              # also runs the test suite
nix develop            # shell with Python, dependencies, qrencode and uv
```

Without Nix, `pix.py` is a self-contained [uv](https://docs.astral.sh/uv/)
script (Python 3.13+). Rendering QR codes needs `qrencode` on the `PATH`.

```sh
./pix.py decode --image qr.png
uv run test_pix.py     # test suite
```
