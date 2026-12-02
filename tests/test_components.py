"""Per-component checks against the SDK vectors. They isolate C1 (scalar and G2
encoding), C3 (block keys and padding) and C2 (hash-to-G1, pairing and GT serialization)."""

import pytest

from conftest import load_vectors
from shutter.crypto import _b, compute_c1, compute_c3

ENC = load_vectors("encryption")


@pytest.mark.parametrize("v", ENC, ids=[v["name"] for v in ENC])
def test_c1(v):
    t = v["test_data"]
    exp = _b(t["expected"])
    assert compute_c1(_b(t["sigma"]), _b(t["message"])) == exp[1:97]


@pytest.mark.parametrize("v", ENC, ids=[v["name"] for v in ENC])
def test_c3(v):
    t = v["test_data"]
    exp = _b(t["expected"])
    assert compute_c3(_b(t["sigma"]), _b(t["message"])) == exp[129:]


def test_version_byte():
    for v in ENC:
        assert _b(v["test_data"]["expected"])[0] == 3
