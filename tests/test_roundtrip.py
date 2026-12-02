"""Round-trip and rejection tests with a locally generated key pair.

The test acts as a single keyper: eon secret s, eon key = s*G2, epoch secret key = s*H(id).
"""

import os

import pytest

from shutter import crypto
from shutter.crypto import (
    G2,
    Q,
    ShutterCryptoError,
    _encode_g1,
    _encode_g2,
    compute_identity,
    decrypt,
    encrypt,
    multiply,
    pad,
    unpad,
)

SECRET = int.from_bytes(os.urandom(32), "big") % Q or 1
PREIMAGE = os.urandom(52)
EON_KEY = _encode_g2(multiply(G2, SECRET))
ESK = _encode_g1(multiply(compute_identity(PREIMAGE), SECRET))


@pytest.mark.parametrize("n", [0, 1, 31, 32, 33, 100])
def test_roundtrip(n):
    msg = os.urandom(n)
    ct = encrypt(msg, PREIMAGE, EON_KEY)
    assert len(ct) == 1 + 96 + 32 + 32 * (n // 32 + 1)
    assert decrypt(ct, ESK) == msg


def test_sigma_randomized():
    a = encrypt(b"x", PREIMAGE, EON_KEY)
    b = encrypt(b"x", PREIMAGE, EON_KEY)
    assert a != b


def test_wrong_key_fails():
    ct = encrypt(b"secret", PREIMAGE, EON_KEY)
    other = _encode_g1(multiply(compute_identity(os.urandom(52)), SECRET))
    with pytest.raises(ShutterCryptoError):
        decrypt(ct, other)


def test_bad_version():
    ct = bytearray(encrypt(b"hi", PREIMAGE, EON_KEY))
    ct[0] = 2
    with pytest.raises(ShutterCryptoError):
        decrypt(bytes(ct), ESK)


def test_tampered_c3_rejected():
    ct = bytearray(encrypt(b"A" * 40, PREIMAGE, EON_KEY))
    ct[130] ^= 1
    with pytest.raises(ShutterCryptoError):
        decrypt(bytes(ct), ESK)


def test_tampered_c1_rejected():
    ct = bytearray(encrypt(b"hi", PREIMAGE, EON_KEY))
    ct[50] ^= 1
    with pytest.raises(ShutterCryptoError):
        decrypt(bytes(ct), ESK)


def test_bad_length():
    with pytest.raises(ShutterCryptoError):
        decrypt(b"\x03" + b"\x00" * 140, ESK)


def test_pad_unpad():
    for n in range(0, 70):
        m = bytes(range(n % 256))[:n]
        p = pad(m)
        assert len(p) % 32 == 0 and len(p) > len(m)
        assert unpad(p) == m


def test_unpad_strict():
    good = pad(b"abc")
    bad = good[:-2] + bytes([good[-2] ^ 1]) + good[-1:]
    with pytest.raises(ShutterCryptoError):
        unpad(bad)
    with pytest.raises(ShutterCryptoError):
        unpad(b"\x00" * 32)
