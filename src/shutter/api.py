"""Typed client for the Shutter API (https://github.com/shutter-network/shutter-api).

Standard library only (urllib). It covers all 9 endpoints from the API's swagger
(``/api/docs/doc.json``). Responses are unwrapped from the ``{"message": ...}`` envelope.

    from shutter.api import ShutterClient
    from shutter import encrypt, decrypt

    api = ShutterClient("chiado")
    reg = api.time_register_identity(decryption_timestamp=int(time.time()) + 120,
                                     identity_prefix=os.urandom(32))
    ct = encrypt(b"hello", reg.identity, reg.eon_key)
    ...  # after the timestamp
    key = api.time_get_decryption_key(reg.identity)
    assert decrypt(ct, key.decryption_key) == b"hello"
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

__all__ = [
    "NETWORKS",
    "Network",
    "ShutterClient",
    "ShutterAPIError",
    "RateLimited",
    "NotFound",
    "EncryptionData",
    "Registration",
    "DecryptionKey",
    "EventTriggerDefinition",
]


@dataclass(frozen=True)
class Network:
    name: str
    base_url: str
    api_registrar: str  # address the API uses when registering identities for you


NETWORKS: Dict[str, Network] = {
    "chiado": Network(
        "chiado",
        "https://shutter-api.chiado.staging.shutter.network/api",
        "0xd150bbf86C686de1a25820A94c2C2397e0bC54ab",
    ),
    "gnosis": Network(
        "gnosis",
        "https://shutter-api.shutter.network/api",
        "0x228DefCF37Da29475F0EE2B9E4dfAeDc3b0746bc",
    ),
}


class ShutterAPIError(Exception):
    def __init__(self, status: int, description: str = "", metadata: str = "", body: Any = None):
        super().__init__(f"HTTP {status}: {description}" + (f" ({metadata})" if metadata else ""))
        self.status = status
        self.description = description
        self.metadata = metadata
        self.body = body


class RateLimited(ShutterAPIError):
    """HTTP 429. The keyless mainnet API is rate limited per IP per 24h."""


class NotFound(ShutterAPIError):
    """HTTP 404, e.g. a decryption key that has not been released (yet)."""


@dataclass(frozen=True)
class EncryptionData:
    eon: int
    eon_key: str
    identity: str
    identity_prefix: str
    epoch_id: str


@dataclass(frozen=True)
class Registration:
    eon: int
    eon_key: str
    identity: str
    identity_prefix: str
    tx_hash: str


@dataclass(frozen=True)
class DecryptionKey:
    decryption_key: str
    identity: str
    decryption_timestamp: Optional[int] = None


@dataclass(frozen=True)
class EventTriggerDefinition:
    trigger_definition: str


# transport(method, url, headers, body) -> (status, response_bytes)
Transport = Callable[[str, str, Dict[str, str], Optional[bytes]], Tuple[int, bytes]]


def urllib_transport(timeout: float = 30.0) -> Transport:
    def _send(method: str, url: str, headers: Dict[str, str], body: Optional[bytes]) -> Tuple[int, bytes]:
        req = urllib.request.Request(url, data=body, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    return _send


def _hex(x: Union[str, bytes, bytearray]) -> str:
    if isinstance(x, (bytes, bytearray)):
        return "0x" + bytes(x).hex()
    return x if x.startswith("0x") else "0x" + x


def identity_from_prefix(identity_prefix: Union[str, bytes], registrar: str) -> str:
    """identity = keccak256(identityPrefix || registrar address), as computed by ShutterRegistry.

    Checked offline against saved Chiado and Gnosis API responses (tests/test_api_mock.py).
    """
    from .crypto import _b, keccak256

    return "0x" + keccak256(_b(identity_prefix) + _b(registrar)).hex()


def _pick(cls, d: Dict[str, Any]):
    names = cls.__dataclass_fields__.keys()
    return cls(**{k: d.get(k) for k in names})


class ShutterClient:
    """Client for one Shutter API deployment.

    ``network`` is ``"chiado"``, ``"gnosis"``, a :class:`Network`, or a base URL.
    ``api_key`` is optional. It is sent as ``Authorization: Bearer <key>`` and raises the mainnet limits.
    """

    def __init__(
        self,
        network: Union[str, Network] = "chiado",
        api_key: Optional[str] = None,
        transport: Optional[Transport] = None,
        user_agent: str = "shutter-py/0.1",
    ):
        if isinstance(network, Network):
            self.network = network
        elif network in NETWORKS:
            self.network = NETWORKS[network]
        else:
            self.network = Network("custom", network.rstrip("/"), "")
        self.api_key = api_key
        self.transport = transport or urllib_transport()
        self.user_agent = user_agent

    # ------------------------------------------------------------------ plumbing
    def _request(self, method: str, path: str, query: Optional[Dict[str, Any]] = None, body: Any = None) -> Any:
        url = self.network.base_url + path
        if query:
            q = {k: v for k, v in query.items() if v is not None}
            if q:
                url += "?" + urllib.parse.urlencode(q)
        headers = {"Accept": "application/json", "User-Agent": self.user_agent}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        status, raw = self.transport(method, url, headers, data)
        try:
            payload = json.loads(raw.decode() or "null")
        except ValueError:
            payload = raw.decode(errors="replace")
        if status >= 400:
            desc = meta = ""
            if isinstance(payload, dict):
                desc = str(payload.get("description", payload.get("message", "")))
                meta = str(payload.get("metadata", "") or "")
            else:
                desc = str(payload)[:300]
            exc = {429: RateLimited, 404: NotFound}.get(status, ShutterAPIError)
            raise exc(status, desc, meta, payload)
        if isinstance(payload, dict) and set(payload) == {"message"}:
            payload = payload["message"]
        return payload

    # ------------------------------------------------------------------ time-based
    def time_get_data_for_encryption(
        self, address: Optional[str] = None, identity_prefix: Union[str, bytes, None] = None
    ) -> EncryptionData:
        """GET /time/get_data_for_encryption. ``address`` defaults to the API registrar."""
        q = {
            "address": address or self.network.api_registrar,
            "identityPrefix": _hex(identity_prefix) if identity_prefix is not None else None,
        }
        return _pick(EncryptionData, self._request("GET", "/time/get_data_for_encryption", q))

    def time_register_identity(self, decryption_timestamp: int, identity_prefix: Union[str, bytes]) -> Registration:
        """POST /time/register_identity. The API account registers, so we pay no gas."""
        body = {"decryptionTimestamp": int(decryption_timestamp), "identityPrefix": _hex(identity_prefix)}
        return _pick(Registration, self._request("POST", "/time/register_identity", body=body))

    def time_get_decryption_key(self, identity: Union[str, bytes]) -> DecryptionKey:
        """GET /time/get_decryption_key. Raises :class:`NotFound` or another error before release."""
        return _pick(DecryptionKey, self._request("GET", "/time/get_decryption_key", {"identity": _hex(identity)}))

    # ------------------------------------------------------------------ event-based
    def event_compile_trigger_definition(
        self, contract: str, event_sig: str, arguments: List[Dict[str, Any]]
    ) -> EventTriggerDefinition:
        body = {"contract": contract, "eventSig": event_sig, "arguments": arguments}
        return _pick(EventTriggerDefinition, self._request("POST", "/event/compile_trigger_definition", body=body))

    def event_get_data_for_encryption(
        self, trigger_definition: str, identity_prefix: Union[str, bytes, None] = None
    ) -> EncryptionData:
        q = {
            "triggerDefinition": trigger_definition,
            "identityPrefix": _hex(identity_prefix) if identity_prefix is not None else None,
        }
        return _pick(EncryptionData, self._request("GET", "/event/get_data_for_encryption", q))

    def event_register_identity(
        self, identity_prefix: Union[str, bytes], trigger_definition: str, ttl: int
    ) -> Registration:
        body = {"identityPrefix": _hex(identity_prefix), "triggerDefinition": trigger_definition, "ttl": int(ttl)}
        return _pick(Registration, self._request("POST", "/event/register_identity", body=body))

    def event_get_decryption_key(self, identity: Union[str, bytes], eon: Optional[int] = None) -> DecryptionKey:
        q = {"identity": _hex(identity), "eon": eon}
        return _pick(DecryptionKey, self._request("GET", "/event/get_decryption_key", q))

    def event_get_trigger_expiration_block(self, eon: int, identity: Union[str, bytes]) -> int:
        d = self._request("GET", "/event/get_trigger_expiration_block", {"eon": eon, "identity": _hex(identity)})
        return int(d["expiration_block_number"])

    # ------------------------------------------------------------------ server-side decrypt
    def decrypt_commitment(
        self, identity: Union[str, bytes], encrypted_commitment: Union[str, bytes], eon: Optional[int] = None
    ) -> bytes:
        """GET /decrypt_commitment. The server decrypts with the released key and returns plaintext bytes."""
        q = {"identity": _hex(identity), "encryptedCommitment": _hex(encrypted_commitment), "eon": eon}
        d = self._request("GET", "/decrypt_commitment", q)
        if isinstance(d, list):
            return bytes(d)
        if isinstance(d, str):
            return bytes.fromhex(d[2:] if d.startswith("0x") else d)
        if isinstance(d, dict):
            for k in ("decrypted_message", "message", "data"):
                if k in d:
                    v = d[k]
                    return bytes(v) if isinstance(v, list) else bytes.fromhex(v[2:] if v.startswith("0x") else v)
        raise ShutterAPIError(200, "unexpected decrypt_commitment response", body=d)
