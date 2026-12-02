# shutter-py

Pure-Python implementation of Shutter threshold encryption (identity-based encryption over
BLS12-381), the scheme used by the Shutter API and `@shutter-network/shutter-sdk`.

Status (0.1.0, early):
- All 18 official shutter-sdk test vectors (9 encryption, 9 decryption) pass byte for byte in CI
  (`tests/test_vectors.py`, fixture copied from shutter-sdk).
- `shutter.api` is a standard-library client for the 9 Shutter API endpoints, with offline mocked tests.
- `tests/test_live_chiado.py` is an opt-in live test (`live-chiado` workflow). It registers an identity on
  Chiado through the API (no key, no gas), encrypts locally, waits for the keypers' key and
  decrypts locally. The server's `/decrypt_commitment` returns the same plaintext.
- There is no CLI yet, and nothing is published to PyPI.

GT serialization note: py_ecc's pairing output `x` relates to blst's (used by the SDK) by
`blst = x^-3`, serialized as the Fp2 coefficients of w^0..w^5 (re, im; 48 B big-endian each).
This was determined empirically against the vectors (`tests/test_diagnostic_gt.py`).

```python
from shutter import encrypt, decrypt

ct = encrypt(b"hello", identity_preimage, eon_key)   # eon_key: 96-byte compressed G2
pt = decrypt(ct, epoch_secret_key)                    # epoch_secret_key: 48-byte compressed G1
```

Dependencies: `py_ecc`, `pycryptodome`. Speed: about 0.35 s per encrypt or decrypt on a
GitHub Actions runner (pure-Python pairing).

Differences from the TS SDK (decrypt side, stricter): C1 is checked to be in G2, padding is checked
in full, and C1 is recomputed from the recovered sigma and message (`verify_c1=True`).

License: MIT. The crypto is ported from shutter-sdk (ISC).
