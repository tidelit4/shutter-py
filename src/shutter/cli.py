"""``shutter`` command line: time-lock a message with the Shutter API, then decrypt it later.

    shutter encrypt --at +10m --message "sealed bid: 42" > note.json
    shutter status note.json
    shutter decrypt note.json --wait 900

``encrypt`` registers a fresh identity through the API (the API's account pays the gas),
encrypts locally and prints a JSON envelope. ``decrypt`` fetches the released key and
decrypts locally. ``encrypt-offline`` / ``decrypt-offline`` never touch the network.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import secrets
import sys
import time
from typing import Any, Callable, Dict, List, Optional

from . import __version__
from .api import NETWORKS, NotFound, ShutterAPIError, ShutterClient
from .crypto import ShutterCryptoError, _b, decrypt, encrypt

ENVELOPE_VERSION = 1
_REL = re.compile(r"^\+(\d+)([smhd]?)$")
_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_when(value: str, now: float) -> int:
    """Unix seconds from ``1796208931``, ``+90``, ``+10m``, ``+2h``, ``+1d`` or ISO 8601 (UTC if no zone)."""
    v = value.strip()
    if v.isdigit():
        return int(v)
    m = _REL.match(v)
    if m:
        return int(now) + int(m.group(1)) * _UNITS[m.group(2)]
    try:
        dt = _dt.datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        raise argparse.ArgumentTypeError(f"cannot parse time {value!r}") from None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=_dt.timezone.utc)
    return int(dt.timestamp())


def _message(args) -> bytes:
    given = [x is not None for x in (args.message, args.file, args.hex)]
    if sum(given) > 1:
        raise SystemExit("give only one of --message, --file, --hex")
    if args.message is not None:
        return args.message.encode()
    if args.hex is not None:
        return _b(args.hex)
    if args.file is not None and args.file != "-":
        with open(args.file, "rb") as f:
            return f.read()
    return sys.stdin.buffer.read()


def _load_envelope(path: str) -> Dict[str, Any]:
    if path == "-":
        return json.load(sys.stdin)
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _network_arg(args, env: Optional[Dict[str, Any]] = None) -> str:
    if args.network:
        return args.network
    if env:
        return env.get("network") if env.get("network") in NETWORKS else env.get("base_url") or "chiado"
    return "chiado"


def _identity_and_ct(args) -> Dict[str, Any]:
    env: Dict[str, Any] = {}
    if args.envelope:
        env = _load_envelope(args.envelope)
    if args.identity:
        env["identity"] = args.identity
    if getattr(args, "ciphertext", None):
        env["ciphertext"] = args.ciphertext
    if not env.get("identity"):
        raise SystemExit("need an envelope file or --identity")
    return env


def _not_released_yet(exc: ShutterAPIError) -> bool:
    # Before release the API answers 404 ("decryption key doesnt exist") or, right after
    # registration, 400 ("identity has not been registerd yet"). Both mean: try again later.
    return isinstance(exc, NotFound) or exc.status == 400


class _App:
    def __init__(self, client_factory: Callable[..., ShutterClient], sleep, now, out):
        self.client_factory = client_factory
        self.sleep = sleep
        self.now = now
        self.out = out

    def client(self, network: str, api_key: Optional[str]) -> ShutterClient:
        return self.client_factory(network, api_key=api_key or os.environ.get("SHUTTER_API_KEY"))

    def emit(self, obj: Any) -> None:
        self.out.write(json.dumps(obj, indent=2) + "\n")

    # ---------------------------------------------------------------- commands
    def cmd_encrypt(self, args) -> int:
        msg = _message(args)
        ts = parse_when(args.at, self.now())
        if ts <= int(self.now()):
            raise SystemExit("--at must be in the future")
        api = self.client(_network_arg(args), args.api_key)
        prefix = secrets.token_bytes(32)
        reg = api.time_register_identity(ts, prefix)
        ct = encrypt(msg, reg.identity, reg.eon_key)
        self.emit({
            "shutter_envelope": ENVELOPE_VERSION,
            "network": api.network.name,
            "base_url": api.network.base_url,
            "decryption_timestamp": ts,
            "decryption_time_utc": _dt.datetime.fromtimestamp(ts, _dt.timezone.utc).isoformat(),
            "eon": reg.eon,
            "eon_key": reg.eon_key,
            "identity": reg.identity,
            "identity_prefix": reg.identity_prefix,
            "tx_hash": reg.tx_hash,
            "ciphertext": "0x" + ct.hex(),
        })
        return 0

    def _fetch_key(self, api: ShutterClient, identity: str, wait: float) -> Optional[str]:
        deadline = self.now() + wait
        delay = 2.0
        while True:
            try:
                return api.time_get_decryption_key(identity).decryption_key
            except ShutterAPIError as e:
                if not _not_released_yet(e):
                    raise
                if self.now() + delay > deadline:
                    return None
            self.sleep(delay)
            delay = min(delay * 1.5, 30.0)

    def cmd_status(self, args) -> int:
        env = _identity_and_ct(args)
        api = self.client(_network_arg(args, env), args.api_key)
        key = self._fetch_key(api, env["identity"], 0)
        res = {"identity": env["identity"], "released": key is not None}
        if env.get("decryption_timestamp"):
            res["seconds_left"] = max(0, int(env["decryption_timestamp"]) - int(self.now()))
        if key:
            res["decryption_key"] = key
        self.emit(res)
        return 0 if key else 3

    def cmd_decrypt(self, args) -> int:
        env = _identity_and_ct(args)
        if not env.get("ciphertext"):
            raise SystemExit("need a ciphertext (envelope file or --ciphertext)")
        api = self.client(_network_arg(args, env), args.api_key)
        key = args.key or self._fetch_key(api, env["identity"], args.wait)
        if key is None:
            sys.stderr.write("decryption key not released yet (use --wait SECONDS)\n")
            return 3
        msg = decrypt(env["ciphertext"], key)
        return self._write_plain(msg, args)

    def cmd_encrypt_offline(self, args) -> int:
        ct = encrypt(_message(args), args.identity_preimage, args.eon_key, args.sigma)
        self.out.write("0x" + ct.hex() + "\n")
        return 0

    def cmd_decrypt_offline(self, args) -> int:
        return self._write_plain(decrypt(args.ciphertext, args.key), args)

    def _write_plain(self, msg: bytes, args) -> int:
        if args.out:
            with open(args.out, "wb") as f:
                f.write(msg)
        elif args.as_hex:
            self.out.write("0x" + msg.hex() + "\n")
        else:
            self.out.write(msg.decode("utf-8", errors="replace") + "\n")
        return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="shutter", description=__doc__.split("\n\n")[0])
    p.add_argument("--version", action="version", version=f"shutter-py {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def net(sp):
        sp.add_argument("--network", help="chiado (default), gnosis, or an API base URL")
        sp.add_argument("--api-key", help="Shutter API key (default: $SHUTTER_API_KEY)")

    def msg(sp):
        g = sp.add_argument_group("message (default: stdin)")
        g.add_argument("--message", "-m", help="UTF-8 text")
        g.add_argument("--file", "-f", help="read bytes from a file ('-' = stdin)")
        g.add_argument("--hex", help="0x-prefixed bytes")

    def plain_out(sp):
        sp.add_argument("--out", "-o", help="write plaintext bytes to this file")
        sp.add_argument("--as-hex", action="store_true", help="print plaintext as hex")

    e = sub.add_parser("encrypt", help="register an identity and time-lock a message")
    e.add_argument("--at", required=True, help="unix seconds, +90 / +10m / +2h / +1d, or ISO 8601")
    msg(e)
    net(e)

    for name, hlp in (("status", "is the key released yet?"), ("decrypt", "fetch the key and decrypt")):
        s = sub.add_parser(name, help=hlp)
        s.add_argument("envelope", nargs="?", help="envelope JSON from 'shutter encrypt' ('-' = stdin)")
        s.add_argument("--identity", help="identity (instead of an envelope)")
        net(s)
        if name == "decrypt":
            s.add_argument("--ciphertext", help="ciphertext hex (instead of an envelope)")
            s.add_argument("--key", help="use this epoch secret key instead of asking the API")
            s.add_argument("--wait", type=float, default=0, help="poll up to this many seconds for the key")
            plain_out(s)

    eo = sub.add_parser("encrypt-offline", help="encrypt with a known identity preimage and eon key")
    eo.add_argument("--identity-preimage", required=True)
    eo.add_argument("--eon-key", required=True)
    eo.add_argument("--sigma", help="32-byte hex (tests only)")
    msg(eo)

    do = sub.add_parser("decrypt-offline", help="decrypt with a known epoch secret key")
    do.add_argument("--ciphertext", required=True)
    do.add_argument("--key", required=True)
    plain_out(do)
    return p


def main(
    argv: Optional[List[str]] = None,
    client_factory: Callable[..., ShutterClient] = ShutterClient,
    sleep: Callable[[float], None] = time.sleep,
    now: Callable[[], float] = time.time,
    out=None,
) -> int:
    args = build_parser().parse_args(argv)
    app = _App(client_factory, sleep, now, out or sys.stdout)
    try:
        return getattr(app, "cmd_" + args.cmd.replace("-", "_"))(args)
    except (ShutterAPIError, ShutterCryptoError, argparse.ArgumentTypeError) as e:
        sys.stderr.write(f"shutter: {e}\n")
        return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
