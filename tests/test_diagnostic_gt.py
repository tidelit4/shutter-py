"""Diagnostic: find which GT byte layout / exponent convention matches blst.

For an encryption vector, keccak256(0x02 || GT_bytes) == C2 XOR sigma, so candidate
serializations can be checked without C3. Also checks that the py_ecc GT computed on the
encryption side (hash-to-G1 identity, eon key) equals the one on the decryption side
(epoch secret key, C1). That equality validates the hash-to-G1 prefix and DST on their own.
Run with ``pytest -rA`` to see the printed report.
"""

import itertools

from conftest import load_vectors
from shutter import crypto
from shutter.crypto import P, Q, _b, _hash3, _serialize, keccak256

ORDERS = ["blst", "blst_imre", "tower", "tower_imre", "pyecc", "pyecc_rev"]


def _enc_gt(t):
    sigma, msg = _b(t["sigma"]), _b(t["message"])
    r = _hash3(sigma + msg)
    return crypto.gt_for_encryption(t["epoch_id"], t["eon_public_key"], r)


def _dec_gt(t):
    c1b, _, _ = crypto.decode(t["cipher"])
    return crypto.pairing(crypto._decode_g2(c1b), crypto._decode_g1(_b(t["epoch_secret_key"])))


def test_gt_layout_search():
    enc = load_vectors("encryption")[0]["test_data"]
    exp = _b(enc["expected"])
    target = bytes(a ^ b for a, b in zip(exp[97:129], _b(enc["sigma"])))
    gt = _enc_gt(enc)

    matches = []
    for k, i in itertools.product([1, -1, 2, -2, 3, -3], range(6)):
        e = (k * pow(P, i, Q)) % Q
        x = gt if e == 1 else gt ** e
        for order in ORDERS:
            if keccak256(b"\x02" + _serialize(x, order)) == target:
                matches.append((order, k, i, e))
    print("GT_LAYOUT_SEARCH current=%r matches=%r" % (crypto.GT_LAYOUT, matches))
    assert matches, "no candidate GT layout matched; see report"
    assert [(m[0], m[1] * pow(P, m[2], Q) % Q) for m in matches] == [
        (crypto.GT_LAYOUT[0], crypto.GT_LAYOUT[1] % Q)
    ]
    # the fast conjugate-cube path equals the generic exponentiation
    assert crypto.to_blst_gt(gt) == gt ** (-3 % Q)


def test_gt_enc_equals_dec():
    """For each encryption vector whose ciphertext appears as a decryption vector, the py_ecc
    GT values must be equal. This needs hash_to_G1(0x01||preimage, DST) to be right."""
    enc = load_vectors("encryption")
    dec = {v["test_data"]["cipher"].lower(): v["test_data"] for v in load_vectors("decryption")}
    checked = 0
    for v in enc[:2]:
        t = v["test_data"]
        d = dec.get(t["expected"].lower())
        if d is None:
            continue
        g1, g2 = _enc_gt(t), _dec_gt(d)
        same = g1 == g2
        inv = g1 * g2 == g1.one()
        print("GT_ENC_DEC %s equal=%s inverse=%s" % (v["name"], same, inv))
        assert same
        checked += 1
    assert checked > 0
