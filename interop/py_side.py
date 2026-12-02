"""Cross-implementation check against the official TypeScript SDK (@shutter-network/shutter-sdk).

    python interop/py_side.py gen  cases.json          # keys + Python ciphertexts
    node   interop/ts_side.mjs     cases.json ts.json  # TS decrypts ours, encrypts its own
    python interop/py_side.py check cases.json ts.json # Python decrypts TS output, compares all

A throwaway eon secret stands in for the keypers, so the epoch secret key is known.
"""

import json
import secrets
import sys

from py_ecc.optimized_bls12_381 import G2, curve_order, multiply

from shutter.crypto import _encode_g1, _encode_g2, compute_identity, decrypt, encrypt

LENGTHS = [0, 1, 31, 32, 33, 64, 100, 319, 320, 321, 1000]


def gen(path):
    s = secrets.randbelow(curve_order - 1) + 1
    preimage = secrets.token_bytes(32)
    eon_key = _encode_g2(multiply(G2, s))
    epoch_key = _encode_g1(multiply(compute_identity(preimage), s))
    cases = []
    for n in LENGTHS:
        msg, sigma = secrets.token_bytes(n), secrets.token_bytes(32)
        cases.append({"msg": "0x" + msg.hex(), "sigma": "0x" + sigma.hex(),
                      "py_ct": "0x" + encrypt(msg, preimage, eon_key, sigma).hex()})
    json.dump({"identity_preimage": "0x" + preimage.hex(), "eon_key": "0x" + eon_key.hex(),
               "epoch_secret_key": "0x" + epoch_key.hex(), "cases": cases}, open(path, "w"), indent=1)
    print(f"generated {len(cases)} cases")


def check(cases_path, ts_path):
    c = json.load(open(cases_path))
    ts = json.load(open(ts_path))
    fails = 0
    for i, (case, t) in enumerate(zip(c["cases"], ts["results"])):
        n = (len(case["msg"]) - 2) // 2
        same_bytes = t["ts_ct_same_sigma"] == case["py_ct"]
        ts_read_ours = t["ts_decrypt_of_py"] == case["msg"]
        py_read_theirs = "0x" + decrypt(t["ts_ct_fresh_sigma"], c["epoch_secret_key"]).hex() == case["msg"]
        ok = same_bytes and ts_read_ours and py_read_theirs
        fails += not ok
        print(f"len={n:5d}  identical-ciphertext={same_bytes}  TS-decrypts-Python={ts_read_ours}  "
              f"Python-decrypts-TS={py_read_theirs}  {'OK' if ok else 'FAIL'}")
    assert len(ts["results"]) == len(c["cases"]), "case count mismatch"
    print(f"sdk {ts['sdk_version']}: {len(c['cases']) - fails}/{len(c['cases'])} cases OK")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    {"gen": lambda: gen(sys.argv[2]), "check": lambda: check(sys.argv[2], sys.argv[3])}[sys.argv[1]]()
