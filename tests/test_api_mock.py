"""Offline tests for shutter.api using a fake transport, plus checks of saved real API
responses (Chiado and Gnosis, captured 2026-12-02)."""

import json
import pathlib

import pytest

from shutter.api import (
    NETWORKS,
    NotFound,
    RateLimited,
    ShutterAPIError,
    ShutterClient,
    identity_from_prefix,
)
from shutter.crypto import _encode_g1, compute_identity

FIX = pathlib.Path(__file__).parent / "fixtures"


class FakeTransport:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url, headers, json.loads(body) if body else None))
        status, payload = self.responses.pop(0)
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        return status, raw


def client(*responses, **kw):
    t = FakeTransport(responses)
    return ShutterClient("chiado", transport=t, **kw), t


def test_get_data_for_encryption_unwraps_and_defaults_address():
    saved = json.loads((FIX / "chiado_get_data_for_encryption.json").read_text())
    c, t = client((200, saved))
    d = c.time_get_data_for_encryption()
    assert d.eon == 16 and d.identity == saved["message"]["identity"]
    method, url, headers, body = t.calls[0]
    assert method == "GET" and body is None
    assert url.startswith(NETWORKS["chiado"].base_url + "/time/get_data_for_encryption?")
    assert "address=" + NETWORKS["chiado"].api_registrar in url
    assert "identityPrefix" not in url
    assert "Authorization" not in headers


def test_identity_prefix_bytes_are_hexed():
    c, t = client((200, {"message": {"eon": 1}}))
    c.time_get_data_for_encryption(identity_prefix=b"\x01" * 32)
    assert "identityPrefix=0x" + "01" * 32 in t.calls[0][1]


def test_register_identity_body_and_bearer():
    resp = {"eon": 3, "eon_key": "0xaa", "identity": "0xbb", "identity_prefix": "0xcc", "tx_hash": "0xdd"}
    c, t = client((200, {"message": resp}), api_key="KEY")
    r = c.time_register_identity(1735044061, "0xcc")
    assert r.tx_hash == "0xdd" and r.eon == 3
    method, url, headers, body = t.calls[0]
    assert method == "POST" and url.endswith("/time/register_identity")
    assert body == {"decryptionTimestamp": 1735044061, "identityPrefix": "0xcc"}
    assert headers["Authorization"] == "Bearer KEY"
    assert headers["Content-Type"] == "application/json"


def test_get_decryption_key():
    c, t = client((200, {"message": {"decryption_key": "0x99", "identity": "0x8c", "decryption_timestamp": 5}}))
    k = c.time_get_decryption_key("0x8c")
    assert k.decryption_key == "0x99" and k.decryption_timestamp == 5
    assert t.calls[0][1].endswith("/time/get_decryption_key?identity=0x8c")


def test_not_found_and_rate_limit():
    err = {"description": "decryption key not found", "metadata": "", "statusCode": 404}
    c, _ = client((404, err), (429, {"description": "rate limited", "statusCode": 429}), (500, b"oops"))
    with pytest.raises(NotFound) as e:
        c.time_get_decryption_key("0x1")
    assert e.value.status == 404 and "not found" in e.value.description
    with pytest.raises(RateLimited):
        c.time_get_decryption_key("0x1")
    with pytest.raises(ShutterAPIError) as e:
        c.time_get_decryption_key("0x1")
    assert e.value.status == 500


def test_decrypt_commitment_int_array():
    c, t = client((200, {"message": list(b"hello")}))
    assert c.decrypt_commitment("0x01", b"\x03\x04", eon=2) == b"hello"
    url = t.calls[0][1]
    assert "encryptedCommitment=0x0304" in url and "eon=2" in url


def test_event_endpoints():
    c, t = client(
        (200, {"message": {"trigger_definition": "0xtd"}}),
        (200, {"message": {"eon": 1, "identity": "0xi"}}),
        (200, {"message": {"eon": 1, "identity": "0xi", "tx_hash": "0xt"}}),
        (200, {"message": {"decryption_key": "0xk", "identity": "0xi"}}),
        (200, {"message": {"expiration_block_number": 123}}),
    )
    args = [{"name": "amount", "op": "gte", "number": "2"}]
    assert c.event_compile_trigger_definition("0xc", "Transfer(uint256 amount)", args).trigger_definition == "0xtd"
    assert c.event_get_data_for_encryption("0xtd", b"\x02").identity == "0xi"
    assert c.event_register_identity("0xp", "0xtd", 100).tx_hash == "0xt"
    assert c.event_get_decryption_key("0xi", eon=1).decryption_key == "0xk"
    assert c.event_get_trigger_expiration_block(1, "0xi") == 123
    assert t.calls[0][3] == {"contract": "0xc", "eventSig": "Transfer(uint256 amount)", "arguments": args}
    assert t.calls[2][3] == {"identityPrefix": "0xp", "triggerDefinition": "0xtd", "ttl": 100}
    assert "/event/get_trigger_expiration_block?eon=1&identity=0xi" in t.calls[4][1]


@pytest.mark.parametrize("net", ["chiado", "gnosis"])
def test_saved_api_response_semantics(net):
    """Real API responses: identity = keccak(prefix || registrar), and epoch_id is
    compress(hash_to_G1(0x01 || identity)). This ties our identity derivation to the server."""
    d = json.loads((FIX / f"{net}_get_data_for_encryption.json").read_text())["message"]
    assert identity_from_prefix(d["identity_prefix"], NETWORKS[net].api_registrar) == d["identity"]
    assert "0x" + _encode_g1(compute_identity(d["identity"])).hex() == d["epoch_id"]
