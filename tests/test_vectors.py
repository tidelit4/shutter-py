"""Official shutter-sdk test vectors (tests/fixtures/test-data.json, copied from
shutter-network/shutter-sdk, ISC). These must match byte for byte."""

import pytest

from conftest import load_vectors
from shutter.crypto import decrypt_hex, encrypt_hex

ENC = load_vectors("encryption")
DEC = load_vectors("decryption")


def test_fixture_counts():
    assert len(ENC) == 9 and len(DEC) == 9


@pytest.mark.parametrize("v", ENC, ids=[v["name"] for v in ENC])
def test_encryption_vector(v):
    t = v["test_data"]
    got = encrypt_hex(t["message"], t["epoch_id"], t["eon_public_key"], t["sigma"])
    assert got == t["expected"].lower()


@pytest.mark.parametrize("v", DEC, ids=[v["name"] for v in DEC])
def test_decryption_vector(v):
    t = v["test_data"]
    got = decrypt_hex(t["cipher"], t["epoch_secret_key"])
    assert got == t["expected"].lower()
