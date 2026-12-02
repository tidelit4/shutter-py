"""Shutter threshold-IBE encryption over BLS12-381 (pure Python).

A port of ``src/crypto/crypto.ts`` from ``@shutter-network/shutter-sdk``
(ISC license). It is meant to be byte-for-byte compatible with that SDK and with the
Go implementation (``shlib/shcrypto``).

Wire format::

    0x03 || C1 (G2, compressed, 96 B) || C2 (32 B) || C3 (n * 32 B)

    identity = hash_to_G1(0x01 || identity_preimage, DST)
    r        = keccak256(0x03 || sigma || msg) mod q
    C1       = r * G2
    C2       = sigma XOR keccak256(0x02 || GT_bytes(e(identity, eon_key)^r))
    C3[i]    = block_i XOR keccak256(0x04 || sigma || be_min(i))      (PKCS-padded 32 B blocks)

Decryption uses e(epoch_secret_key, C1), which equals e(identity, eon_key)^r.

Differences from the SDK, both on the decrypt side and stricter only:
* C1 must decode to a point in the G2 subgroup.
* Every padding byte is checked, not just the last one.
"""

from __future__ import annotations

import hashlib
import secrets
from typing import List, Optional, Sequence, Tuple, Union

from Crypto.Hash import keccak as _keccak
from py_ecc.bls.hash_to_curve import hash_to_G1
from py_ecc.bls.point_compression import (
    compress_G1,
    compress_G2,
    decompress_G1,
    decompress_G2,
)
from py_ecc.optimized_bls12_381 import (
    FQ12,
    G2,
    curve_order,
    field_modulus,
    is_inf,
    multiply,
    pairing,
)

__all__ = [
    "VERSION",
    "DST",
    "ShutterCryptoError",
    "encrypt",
    "decrypt",
    "encrypt_hex",
    "decrypt_hex",
    "compute_identity",
    "gt_to_bytes",
]

VERSION = 0x03
DST = b"SHUTTER_V01_BLS12381G1_XMD:SHA-256_SSWU_RO_"
BLOCK_SIZE = 32
C1_LEN = 96
C2_LEN = 32
HEADER_LEN = 1 + C1_LEN + C2_LEN

P = field_modulus
Q = curve_order

BytesLike = Union[bytes, bytearray, memoryview, str]


class ShutterCryptoError(ValueError):
    """Raised for malformed ciphertexts, keys or padding."""


# --------------------------------------------------------------------------- helpers


def _b(x: BytesLike) -> bytes:
    """Accept bytes or a hex string with or without 0x."""
    if isinstance(x, str):
        h = x[2:] if x[:2] in ("0x", "0X") else x
        if len(h) % 2:
            h = "0" + h  # same as viem hexToBytes
        return bytes.fromhex(h)
    return bytes(x)


def keccak256(data: bytes) -> bytes:
    return _keccak.new(digest_bits=256, data=data).digest()


def _xor(a: bytes, b: bytes) -> bytes:
    if len(a) != len(b):
        raise ShutterCryptoError("xor operands differ in length")
    return bytes(x ^ y for x, y in zip(a, b))


# --------------------------------------------------------------------------- GT serialization
#
# blst ``PT.to_bendian`` (blst_bendian_from_fp12) writes 12 * 48 bytes:
#     for i in 0..2 (Fp6 coeff), j in 0..1 (Fp12 coeff): a[j][i].re, a[j][i].im
# With Fp12 = Fp6[w]/(w^2 - v), Fp6 = Fp2[v]/(v^3 - (1+u)), a[j][i] is the Fp2 coefficient
# of w^(2i+j), so the output is the Fp2 coefficients of w^0 .. w^5 in order.
#
# py_ecc FQ12 is Fp[w]/(w^12 - 2 w^6 + 2) with u = w^6 - 1 (u^2 = -1, w^6 = 1 + u). An element
# sum_n c_n w^n therefore has Fp2 coefficient (c_k + c_{k+6}) + c_{k+6} u for w^k (k = 0..5).
#
# GT_LAYOUT selects (byte order, exponent). tests/test_diagnostic_gt.py searched 6 byte
# orders x 36 exponents (k * p^i, k in +-1,+-2,+-3) against the SDK vectors (CI run
# 46864563591). Exactly one matched: order "blst" with exponent -3. In other words,
# blst_value == py_ecc_value^-3. Most likely explanation, not verified in the source: the cube
# is from blst's final-exponentiation hard part (a multiple of (p^4-p^2+1)/r), and the inverse
# is from the conjugation convention for the negative BLS parameter x.

GT_LAYOUT: Tuple[str, int] = ("blst", -3)


def _conj(x: FQ12) -> FQ12:
    """x^(p^6), i.e. w -> -w. For unitary (cyclotomic) elements this is x^-1."""
    return FQ12([(-int(c) if n % 2 else int(c)) % P for n, c in enumerate(x.coeffs)])


def to_blst_gt(x: FQ12) -> FQ12:
    """Map a py_ecc pairing output to the GT element blst would produce (x^-3)."""
    y = _conj(x)
    return y * y * y


def _fp2_coeffs(x: FQ12) -> List[Tuple[int, int]]:
    c = [int(v) % P for v in x.coeffs]
    return [((c[k] + c[k + 6]) % P, c[k + 6]) for k in range(6)]


def _serialize(x: FQ12, order: str) -> bytes:
    a = _fp2_coeffs(x)
    if order == "blst":  # w^0..w^5, each (re, im)
        seq = [v for k in range(6) for v in a[k]]
    elif order == "blst_imre":  # w^0..w^5, each (im, re)
        seq = [v for k in range(6) for v in (a[k][1], a[k][0])]
    elif order == "tower":  # c0.(d0,d1,d2), c1.(d0,d1,d2), each (re, im)
        seq = [v for k in (0, 2, 4, 1, 3, 5) for v in a[k]]
    elif order == "tower_imre":
        seq = [v for k in (0, 2, 4, 1, 3, 5) for v in (a[k][1], a[k][0])]
    elif order == "pyecc":  # raw py_ecc polynomial coefficients
        seq = [int(v) % P for v in x.coeffs]
    elif order == "pyecc_rev":
        seq = [int(v) % P for v in x.coeffs][::-1]
    else:
        raise ValueError(order)
    return b"".join(v.to_bytes(48, "big") for v in seq)


def gt_to_bytes(x: FQ12, layout: Optional[Tuple[str, int]] = None) -> bytes:
    order, exp = layout or GT_LAYOUT
    if exp == -3:
        x = to_blst_gt(x)
    elif exp != 1:
        x = x ** (exp % Q)
    return _serialize(x, order)


def _hash2(gt: FQ12) -> bytes:
    return keccak256(b"\x02" + gt_to_bytes(gt))


def _hash3(data: bytes) -> int:
    return int.from_bytes(keccak256(b"\x03" + data), "big") % Q


def _hash4(data: bytes) -> bytes:
    return keccak256(b"\x04" + data)


# --------------------------------------------------------------------------- building blocks


def compute_identity(identity_preimage: BytesLike):
    """identity = hash_to_G1(0x01 || preimage) as a py_ecc optimized G1 point."""
    return hash_to_G1(b"\x01" + _b(identity_preimage), DST, hashlib.sha256)


def _decode_g2(data: bytes):
    if len(data) != 96:
        raise ShutterCryptoError("G2 point must be 96 bytes")
    try:
        pt = decompress_G2((int.from_bytes(data[:48], "big"), int.from_bytes(data[48:], "big")))
    except Exception as e:  # py_ecc raises ValueError on bad encodings
        raise ShutterCryptoError(f"invalid G2 point: {e}") from e
    if not is_inf(multiply(pt, Q)):
        raise ShutterCryptoError("G2 point not in subgroup")
    return pt


def _decode_g1(data: bytes):
    if len(data) != 48:
        raise ShutterCryptoError("G1 point must be 48 bytes")
    try:
        pt = decompress_G1(int.from_bytes(data, "big"))
    except Exception as e:
        raise ShutterCryptoError(f"invalid G1 point: {e}") from e
    if not is_inf(multiply(pt, Q)):
        raise ShutterCryptoError("G1 point not in subgroup")
    return pt


def _encode_g2(pt) -> bytes:
    z1, z2 = compress_G2(pt)
    return z1.to_bytes(48, "big") + z2.to_bytes(48, "big")


def _encode_g1(pt) -> bytes:
    return compress_G1(pt).to_bytes(48, "big")


def _block_keys(sigma: bytes, n: int) -> List[bytes]:
    keys = []
    for i in range(n):
        suffix = i.to_bytes(4, "big")
        # SDK strips up to 3 leading zero bytes, so at least one byte remains (i=0 -> b"\x00").
        j = 0
        while j < 3 and suffix[j] == 0:
            j += 1
        keys.append(_hash4(sigma + suffix[j:]))
    return keys


def pad(msg: bytes) -> bytes:
    n = BLOCK_SIZE - (len(msg) % BLOCK_SIZE)
    return msg + bytes([n]) * n


def unpad(data: bytes) -> bytes:
    if not data or len(data) % BLOCK_SIZE:
        raise ShutterCryptoError("padded data must be a non-empty multiple of 32 bytes")
    n = data[-1]
    if n == 0 or n > BLOCK_SIZE or n > len(data):
        raise ShutterCryptoError(f"invalid padding length: {n}")
    if data[-n:] != bytes([n]) * n:
        raise ShutterCryptoError("invalid padding bytes")
    return data[:-n]


def compute_c1(sigma: bytes, msg: bytes) -> bytes:
    return _encode_g2(multiply(G2, _hash3(sigma + msg)))


def compute_c3(sigma: bytes, msg: bytes) -> bytes:
    padded = pad(msg)
    blocks = [padded[i : i + BLOCK_SIZE] for i in range(0, len(padded), BLOCK_SIZE)]
    keys = _block_keys(sigma, len(blocks))
    return b"".join(_xor(k, b) for k, b in zip(keys, blocks))


def gt_for_encryption(identity_preimage: BytesLike, eon_key: BytesLike, r: int) -> FQ12:
    """e(identity, eon_key)^r, computed as e(r * identity, eon_key)."""
    identity = compute_identity(identity_preimage)
    eon = _decode_g2(_b(eon_key))
    return pairing(eon, multiply(identity, r))


# --------------------------------------------------------------------------- public API


def encrypt(
    message: BytesLike,
    identity_preimage: BytesLike,
    eon_key: BytesLike,
    sigma: Optional[BytesLike] = None,
) -> bytes:
    """Encrypt ``message`` for ``identity_preimage`` under the eon public key (G2, 96 B).

    ``sigma`` (32 random bytes) is generated with ``secrets`` if omitted. Pass it only for tests.
    """
    msg = _b(message)
    sig = secrets.token_bytes(32) if sigma is None else _b(sigma)
    if len(sig) != 32:
        raise ShutterCryptoError("sigma must be 32 bytes")
    r = _hash3(sig + msg)
    c1 = _encode_g2(multiply(G2, r))
    c2 = _xor(sig, _hash2(gt_for_encryption(identity_preimage, eon_key, r)))
    c3 = compute_c3(sig, msg)
    return bytes([VERSION]) + c1 + c2 + c3


def decode(ciphertext: BytesLike) -> Tuple[bytes, bytes, bytes]:
    ct = _b(ciphertext)
    if len(ct) < HEADER_LEN + BLOCK_SIZE or (len(ct) - HEADER_LEN) % BLOCK_SIZE:
        raise ShutterCryptoError("ciphertext has invalid length")
    if ct[0] != VERSION:
        raise ShutterCryptoError(f"invalid version: {ct[0]}")
    return ct[1 : 1 + C1_LEN], ct[1 + C1_LEN : HEADER_LEN], ct[HEADER_LEN:]


def decrypt(ciphertext: BytesLike, epoch_secret_key: BytesLike, verify_c1: bool = True) -> bytes:
    """Decrypt with the epoch secret key (G1, 48 B) released by the keypers.

    With ``verify_c1`` (the default), C1 is recomputed from the recovered (sigma, msg), which
    rejects tampered ciphertexts. The TS SDK does not do this check.
    """
    c1b, c2, c3 = decode(ciphertext)
    c1 = _decode_g2(c1b)
    esk = _decode_g1(_b(epoch_secret_key))
    sigma = _xor(c2, _hash2(pairing(c1, esk)))
    keys = _block_keys(sigma, len(c3) // BLOCK_SIZE)
    padded = b"".join(_xor(c3[i * 32 : (i + 1) * 32], k) for i, k in enumerate(keys))
    msg = unpad(padded)
    # Fujisaki-Okamoto style check: C1 must be re-derivable from (sigma, msg).
    if verify_c1 and compute_c1(sigma, msg) != c1b:
        raise ShutterCryptoError("ciphertext integrity check failed (C1 mismatch)")
    return msg


def encrypt_hex(message_hex: str, identity_preimage_hex: str, eon_key_hex: str, sigma_hex: Optional[str] = None) -> str:
    return "0x" + encrypt(message_hex, identity_preimage_hex, eon_key_hex, sigma_hex).hex()


def decrypt_hex(ciphertext_hex: str, epoch_secret_key_hex: str) -> str:
    return "0x" + decrypt(ciphertext_hex, epoch_secret_key_hex).hex()
