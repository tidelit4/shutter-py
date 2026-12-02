# shutter-py

Pure-Python implementation of Shutter threshold encryption (identity-based encryption over
BLS12-381), the scheme used by the Shutter API and `@shutter-network/shutter-sdk`.

Status: work in progress. See the CI results for what currently passes against the SDK's
official test vectors (`tests/fixtures/test-data.json`).

```python
from shutter import encrypt, decrypt

ct = encrypt(b"hello", identity_preimage, eon_key)   # eon_key: 96-byte compressed G2
pt = decrypt(ct, epoch_secret_key)                    # epoch_secret_key: 48-byte compressed G1
```

Dependencies: `py_ecc`, `pycryptodome`. Speed: roughly a second or more per operation
(pure Python pairing).

Differences from the TS SDK (decrypt side, stricter): C1 is checked to be in G2, padding is checked
in full, and C1 is recomputed from the recovered sigma and message (`verify_c1=True`).

License: MIT. The crypto is ported from shutter-sdk (ISC).
