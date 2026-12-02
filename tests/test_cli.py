"""Offline tests for the ``shutter`` CLI: a fake API backed by a locally generated keyper key."""

import io
import json

import pytest
from py_ecc.optimized_bls12_381 import G2, multiply

from shutter.api import ShutterClient
from shutter.cli import main, parse_when
from shutter.crypto import _encode_g1, _encode_g2, compute_identity

EON_SECRET = 0x1234567890ABCDEF
EON_KEY = "0x" + _encode_g2(multiply(G2, EON_SECRET)).hex()
IDENTITY = "0x" + "ab" * 32
NOW = 1_800_000_000


def epoch_key(identity):
    return "0x" + _encode_g1(multiply(compute_identity(identity), EON_SECRET)).hex()


class FakeAPI:
    """Stands in for the transport. ``released`` decides what get_decryption_key answers."""

    def __init__(self, released=True, early=()):
        self.released = released
        self.early = list(early)  # statuses to return before the key, e.g. [400, 404]
        self.calls = []

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url, json.loads(body) if body else None))
        if url.endswith("/time/register_identity"):
            b = json.loads(body)
            return 200, json.dumps({"message": {
                "eon": 7, "eon_key": EON_KEY, "identity": IDENTITY,
                "identity_prefix": b["identityPrefix"], "tx_hash": "0x" + "cd" * 32,
            }}).encode()
        if "/time/get_decryption_key" in url:
            if self.early:
                st = self.early.pop(0)
                return st, json.dumps({"description": "not yet"}).encode()
            if not self.released:
                return 404, json.dumps({"description": "decryption key doesnt exist"}).encode()
            return 200, json.dumps({"message": {
                "decryption_key": epoch_key(IDENTITY), "identity": IDENTITY, "decryption_timestamp": NOW + 60,
            }}).encode()
        return 500, b"{}"


def run(argv, api, clock=None):
    clock = clock or [NOW]
    out = io.StringIO()
    slept = []

    def sleep(s):
        slept.append(s)
        clock[0] += s

    rc = main(argv, client_factory=lambda net, api_key=None: ShutterClient(net, api_key=api_key, transport=api),
              sleep=sleep, now=lambda: clock[0], out=out)
    return rc, out.getvalue(), slept


@pytest.mark.parametrize("value,expected", [
    ("1796208931", 1796208931),
    ("+90", NOW + 90),
    ("+10m", NOW + 600),
    ("+2h", NOW + 7200),
    ("+1d", NOW + 86400),
    ("2027-01-15T12:00:00Z", 1800014400),
    ("2027-01-15T12:00:00", 1800014400),
    ("2027-01-15T13:00:00+01:00", 1800014400),
])
def test_parse_when(value, expected):
    assert parse_when(value, NOW) == expected


def test_encrypt_then_decrypt_roundtrip(tmp_path):
    api = FakeAPI()
    rc, out, _ = run(["encrypt", "--at", "+60", "-m", "sealed bid: 42"], api)
    assert rc == 0
    env = json.loads(out)
    assert env["decryption_timestamp"] == NOW + 60 and env["identity"] == IDENTITY and env["eon"] == 7
    reg = api.calls[0]
    assert reg[0] == "POST" and reg[2]["decryptionTimestamp"] == NOW + 60
    assert len(bytes.fromhex(reg[2]["identityPrefix"][2:])) == 32
    p = tmp_path / "note.json"
    p.write_text(out)
    rc, out, _ = run(["decrypt", str(p)], api)
    assert rc == 0 and out == "sealed bid: 42\n"


def test_decrypt_waits_through_400_and_404():
    api = FakeAPI(early=[400, 404, 404])
    env_ct = run(["encrypt-offline", "--identity-preimage", IDENTITY, "--eon-key", EON_KEY, "--hex", "0xdeadbeef"],
                 api)[1].strip()
    rc, out, slept = run(["decrypt", "--identity", IDENTITY, "--ciphertext", env_ct, "--wait", "60", "--as-hex"], api)
    assert rc == 0 and out.strip() == "0xdeadbeef"
    assert len(slept) == 3


def test_decrypt_not_released_returns_3():
    api = FakeAPI(released=False)
    rc, out, slept = run(["decrypt", "--identity", IDENTITY, "--ciphertext", "0x03"], api)
    assert rc == 3 and out == "" and slept == []


def test_status_reports_release(tmp_path):
    p = tmp_path / "e.json"
    p.write_text(json.dumps({"network": "chiado", "identity": IDENTITY, "decryption_timestamp": NOW + 30}))
    rc, out, _ = run(["status", str(p)], FakeAPI(released=False))
    assert rc == 3 and json.loads(out) == {"identity": IDENTITY, "released": False, "seconds_left": 30}
    rc, out, _ = run(["status", str(p)], FakeAPI())
    assert rc == 0 and json.loads(out)["decryption_key"] == epoch_key(IDENTITY)


def test_other_api_errors_are_not_retried():
    class Boom(FakeAPI):
        def __call__(self, method, url, headers, body):
            return 500, b'{"description": "internal"}'

    rc, _, slept = run(["decrypt", "--identity", IDENTITY, "--ciphertext", "0x03", "--wait", "60"], Boom())
    assert rc == 2 and slept == []


def test_offline_roundtrip_and_tamper_rejected():
    ct = run(["encrypt-offline", "--identity-preimage", IDENTITY, "--eon-key", EON_KEY, "-m", "hi"], FakeAPI())[1]
    ct = ct.strip()
    rc, out, _ = run(["decrypt-offline", "--ciphertext", ct, "--key", epoch_key(IDENTITY)], FakeAPI())
    assert rc == 0 and out == "hi\n"
    bad = ct[:-2] + ("00" if ct[-2:] != "00" else "01")
    rc, out, _ = run(["decrypt-offline", "--ciphertext", bad, "--key", epoch_key(IDENTITY)], FakeAPI())
    assert rc == 2


def test_encrypt_rejects_past_time():
    with pytest.raises(SystemExit):
        run(["encrypt", "--at", str(NOW - 1), "-m", "x"], FakeAPI())


def test_api_key_from_env(monkeypatch):
    monkeypatch.setenv("SHUTTER_API_KEY", "K")
    seen = {}

    def factory(net, api_key=None):
        seen["key"] = api_key
        return ShutterClient(net, api_key=api_key, transport=FakeAPI())

    main(["encrypt", "--at", "+60", "-m", "x"], client_factory=factory, now=lambda: NOW, out=io.StringIO())
    assert seen["key"] == "K"


def test_python_dash_m_decrypts_sdk_vector():
    """``python -m shutter decrypt-offline`` on the SDK's 'A message' vector, in a real subprocess."""
    import subprocess
    import sys

    from conftest import load_vectors

    vec = [v for v in load_vectors("decryption") if v["test_data"]["expected"] == "0x41206d657373616765"][0]
    td = vec["test_data"]
    res = subprocess.run(
        [sys.executable, "-m", "shutter", "decrypt-offline",
         "--ciphertext", td["cipher"], "--key", td["epoch_secret_key"]],
        capture_output=True, text=True, timeout=120,
    )
    assert res.returncode == 0, res.stderr
    assert res.stdout.strip() == "A message"
