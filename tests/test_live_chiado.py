"""Live round trip against the Shutter API (opt-in: SHUTTER_LIVE=1, ``-m live``).

Network from $SHUTTER_NETWORK: ``chiado`` (default, unlimited) or ``gnosis`` (keyless mainnet is rate limited).

get_data_for_encryption -> register identity (+2 min, API pays gas) -> encrypt locally ->
wait -> get_decryption_key -> decrypt locally, and compare with the server's
/decrypt_commitment. Writes a JSON transcript to $SHUTTER_TRANSCRIPT (default live-transcript.json).
"""

import json
import os
import time

import pytest

from shutter import decrypt, encrypt
from shutter.api import NETWORKS, NotFound, ShutterAPIError, ShutterClient, identity_from_prefix
from shutter.crypto import _encode_g1, compute_identity

pytestmark = pytest.mark.live

LEAD = int(os.environ.get("SHUTTER_LEAD_SECONDS", "120"))
TIMEOUT = int(os.environ.get("SHUTTER_WAIT_TIMEOUT", "600"))
NETWORK = os.environ.get("SHUTTER_NETWORK", "chiado")


def _now():
    return int(time.time())


@pytest.mark.skipif(os.environ.get("SHUTTER_LIVE") != "1", reason="set SHUTTER_LIVE=1")
def test_live_round_trip():
    log = {"network": NETWORK, "events": []}

    def ev(name, **kw):
        kw.update(event=name, t=_now())
        log["events"].append(kw)
        print("LIVE", json.dumps(kw))

    out = os.environ.get("SHUTTER_TRANSCRIPT", "live-transcript.json")
    api = ShutterClient(NETWORK)
    prefix = os.urandom(32)
    msg = b"shutter-py live round trip " + str(_now()).encode()
    try:
        gd = api.time_get_data_for_encryption(identity_prefix=prefix)
        ev("get_data_for_encryption", eon=gd.eon, identity=gd.identity, identity_prefix=gd.identity_prefix,
           epoch_id=gd.epoch_id)
        assert gd.identity == identity_from_prefix(prefix, NETWORKS[NETWORK].api_registrar)
        assert "0x" + _encode_g1(compute_identity(gd.identity)).hex() == gd.epoch_id

        ts = _now() + LEAD
        reg = api.time_register_identity(ts, prefix)
        ev("register_identity", decryption_timestamp=ts, eon=reg.eon, identity=reg.identity, tx_hash=reg.tx_hash)
        assert reg.identity == gd.identity

        ct = encrypt(msg, reg.identity, reg.eon_key)
        ev("encrypt_local", message=msg.decode(), ciphertext="0x" + ct.hex())

        try:
            k = api.time_get_decryption_key(reg.identity)
            ev("early_key_UNEXPECTED", key=k.decryption_key)
            pytest.fail("decryption key released before timestamp")
        except ShutterAPIError as e:
            ev("early_key_refused", status=e.status, description=e.description)

        while _now() < ts:
            time.sleep(min(10, max(1, ts - _now())))
        key = None
        deadline = ts + TIMEOUT
        while _now() < deadline:
            try:
                key = api.time_get_decryption_key(reg.identity)
                break
            except ShutterAPIError as e:
                ev("key_not_yet", status=e.status, description=e.description)
                time.sleep(10)
        assert key is not None, "decryption key not released within timeout"
        ev("got_key", decryption_key=key.decryption_key, decryption_timestamp=key.decryption_timestamp,
           delay_after_ts=_now() - ts)

        pt = decrypt(ct, key.decryption_key)
        ev("decrypt_local", plaintext=pt.decode(errors="replace"), match=(pt == msg))
        assert pt == msg

        server_pt = api.decrypt_commitment(reg.identity, ct)
        ev("decrypt_commitment_server", plaintext=server_pt.decode(errors="replace"), match=(server_pt == msg))
        assert server_pt == msg
        log["result"] = "PASS"
    except BaseException as e:
        log["result"] = f"FAIL: {type(e).__name__}: {e}"
        raise
    finally:
        with open(out, "w") as f:
            json.dump(log, f, indent=2)
