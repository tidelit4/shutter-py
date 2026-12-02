# shutter-py

Pure-Python implementation of [Shutter](https://shutter.network) threshold encryption
(identity-based encryption over BLS12-381), byte-compatible with the official TypeScript SDK
[`@shutter-network/shutter-sdk`](https://github.com/shutter-network/shutter-sdk), plus a small client
for the [Shutter API](https://github.com/shutter-network/shutter-api) and a command line tool.

Use it to time-lock a message ("nobody can read this before 18:00 UTC"), or for commit-reveal
(sealed bids, votes) from a Python backend, without a Node sidecar.

**Status: early (0.2.0), not audited, not on PyPI.** See [Limitations](#limitations).

## What is tested

All checks run in GitHub Actions ([`test.yml`](.github/workflows/test.yml)):

- **SDK test vectors:** all 18 official vectors from shutter-sdk (9 encryption, 9 decryption) match
  byte for byte (`tests/test_vectors.py`; the fixture is copied from the SDK).
- **Interop with the TypeScript SDK:** Python-made ciphertexts are decrypted by the SDK, and
  SDK-made ciphertexts by Python (`interop/`, the `interop` job).
- **Live round trip on Chiado** (opt-in [`live.yml`](.github/workflows/live.yml)): register an identity
  through the API, encrypt locally, wait for the keypers to release the key, decrypt locally. The
  server's own `/decrypt_commitment` returns the same plaintext for the Python-made ciphertext.
- Python 3.9 to 3.13; round-trip, padding-edge, tamper, mocked-API and CLI tests.

## Install

```bash
pip install git+https://github.com/tidelit4/shutter-py
```

Dependencies: [`py_ecc`](https://github.com/ethereum/py_ecc) and `pycryptodome`. No compiler is needed.

## Quick start (Python)

```python
import secrets, time
from shutter import encrypt, decrypt
from shutter.api import ShutterClient

api = ShutterClient("chiado")            # or "gnosis"; ShutterClient("gnosis", api_key=...) for higher limits

# 1. Register an identity that unlocks in 2 minutes (the API's account pays the gas).
reg = api.time_register_identity(int(time.time()) + 120, secrets.token_bytes(32))

# 2. Encrypt locally. Nothing secret leaves your machine.
ciphertext = encrypt(b"sealed bid: 42", reg.identity, reg.eon_key)

# 3. After the timestamp, the keypers release the key for that identity.
key = api.time_get_decryption_key(reg.identity).decryption_key   # raises NotFound before release
print(decrypt(ciphertext, key))          # b'sealed bid: 42'
```

Lower-level pieces: `encrypt(message, identity_preimage, eon_key, sigma=None)` and
`decrypt(ciphertext, epoch_secret_key)` take bytes or `0x` hex. The `encrypt_hex` / `decrypt_hex`
variants mirror the SDK's `encryptData` / `decrypt`. `ShutterClient` covers all 9 API endpoints
(time-based, event-based, and `/decrypt_commitment`). Errors are `ShutterAPIError`, `NotFound` (404)
and `RateLimited` (429).

## Command line

Installed as `shutter`; `python -m shutter` works too.

```bash
# time-lock a message for 10 minutes on Chiado; prints a JSON envelope
shutter encrypt --at +10m --message "sealed bid: 42" > note.json

shutter status note.json             # released yet?
shutter decrypt note.json --wait 900 # poll for the key, then decrypt locally

# fully offline, with keys you already have
python -m shutter encrypt-offline --identity-preimage 0x... --eon-key 0x... -m "hi"
python -m shutter decrypt-offline --ciphertext 0x03... --key 0x...
```

`--at` takes unix seconds, `+90` / `+10m` / `+2h` / `+1d`, or ISO 8601 (UTC if no zone).
`--network gnosis` uses mainnet; `--api-key` or `$SHUTTER_API_KEY` sends a Bearer key.
Without a key, Gnosis mainnet allows only a few calls per day per IP. Chiado is unlimited.

## Implementation notes

- Wire format, same as the SDK: `0x03 || C1 (G2, 96 B) || C2 (32 B) || C3 (32 B blocks)`.
  Hash-to-curve DST is `SHUTTER_V01_BLS12381G1_XMD:SHA-256_SSWU_RO_`.
- **GT serialization:** C2 hashes the pairing result in blst's byte order. py_ecc's pairing output `x`
  relates to blst's by `blst = x^-3`, serialized as the Fp2 coefficients of w^0..w^5 (re, im; 48 B
  big-endian each). This was found by searching against the SDK vectors (`tests/test_diagnostic_gt.py`).
- **Decryption is stricter than the SDK:** C1 must be in G2, the padding is checked in full, and C1 is
  recomputed from the recovered sigma and message (`verify_c1=True`). Ciphertexts the SDK would
  accept with malformed padding are rejected here.

## Limitations

- Pure-Python pairing: about 0.35 s per encrypt or decrypt on a CI runner. That is fine for backends and
  CLIs, but not for bulk work.
- Not audited. The GT exponent above is empirical (it matches all vectors and live keypers), and
  the blst-side derivation has not been written up.
- Event-based endpoints are covered by mocked tests only. The live test uses time-based triggers.
- Not published on PyPI yet.

## License

MIT; see [LICENSE](LICENSE). The crypto is a port of shutter-sdk (MIT, Copyright (c) 2025 Shutter
Network; its notice is reproduced in [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES)), and the test vectors are copied from it.
This is an independent project and is not affiliated with or endorsed by Shutter Network.

Written with help from an AI coding assistant (Claude); every result above comes from CI runs.
